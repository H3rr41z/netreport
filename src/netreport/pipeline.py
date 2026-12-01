from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path

from netreport.config import Settings
from netreport.domain.models import ReportBundle, ScanResult
from netreport.exporters.json_exporter import JsonExporter
from netreport.exporters.xml_legacy import XmlLegacyExporter
from netreport.ports import RunContext, Stage, Summarizer
from netreport.progress import (
    NullProgressReporter,
    ProgressReporter,
    SummaryFinished,
    SummaryStarted,
)
from netreport.renderers.pdf import PdfRenderer
from netreport.stages.nmap import NmapStage
from netreport.stages.nuclei import NucleiStage
from netreport.summarizers.gemini import GeminiSummarizer
from netreport.summarizers.groq import GroqSummarizer
from netreport.summarizers.offline import OfflineSummarizer

logger = logging.getLogger(__name__)


class TargetNotAllowedError(RuntimeError):
    pass


def build_summarizer_chain(config: Settings) -> list[Summarizer]:
    """Orden de intento según provider_order; se omite cualquiera sin clave."""
    chain: list[Summarizer] = []
    cfg = config.app.summarizer
    for provider in cfg.provider_order:
        if provider == "groq" and config.secrets.groq_api_key:
            chain.append(
                GroqSummarizer(config.secrets.groq_api_key, cfg.groq.model, cfg.max_retries)
            )
        elif provider == "gemini" and config.secrets.gemini_api_key:
            chain.append(
                GeminiSummarizer(config.secrets.gemini_api_key, cfg.gemini.model, cfg.max_retries)
            )
        elif provider == "offline":
            chain.append(OfflineSummarizer())
    if not chain:
        chain.append(OfflineSummarizer())
    return chain


def summarize_with_fallback(
    chain: list[Summarizer], result: ScanResult, reporter: ProgressReporter
) -> ReportBundle:
    last_error: Exception | None = None
    for summarizer in chain:
        reporter.emit(SummaryStarted(provider_hint=summarizer.name))
        try:
            logger.info("Generando resumen con '%s'...", summarizer.name)
            summary = summarizer.summarize(result)
            reporter.emit(SummaryFinished(provider=summarizer.name, ok=True))
            return summary
        except Exception as e:  # cualquier fallo del proveedor -> probar el siguiente
            logger.warning("Summarizer '%s' falló: %s", summarizer.name, e)
            reporter.emit(SummaryFinished(provider=summarizer.name, ok=False))
            last_error = e
    raise RuntimeError(f"Todos los summarizers fallaron: {last_error}")


def run(
    target: str,
    config: Settings,
    output_dir: Path,
    reporter: ProgressReporter | None = None,
) -> dict[str, Path]:
    reporter = reporter or NullProgressReporter()
    if not config.app.is_target_allowed(target):
        raise TargetNotAllowedError(
            f"'{target}' no está en allowed_targets de config.yaml. "
            "Añádelo explícitamente antes de escanear."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    ctx = RunContext(target=target, output_dir=output_dir, config=config, reporter=reporter)
    result = ScanResult(target=target, started_at=datetime.now(UTC))

    stages: list[Stage] = [NmapStage()]
    if config.app.nuclei.enabled:
        stages.append(NucleiStage())

    for stage in stages:
        try:
            result = stage.run(ctx, result)
        except Exception as e:
            result.errors.append(f"{stage.name}: error inesperado: {e}")
            logger.exception("Fallo en stage '%s'", stage.name)

    chain = build_summarizer_chain(config)
    summary = summarize_with_fallback(chain, result, reporter)

    # Con hora y segundos: dos ejecuciones el mismo día no deben pisarse
    # los ficheros de salida (antes solo llevaba la fecha).
    base = datetime.now().strftime("%Y-%m-%dT%H-%M-%S")
    paths: dict[str, Path] = {}

    # Se indexa por path.name (con extensión): .json y .xml comparten el
    # mismo "stem" (p. ej. "2026-11-24"), así que .stem colisionaría.
    renderer = PdfRenderer()
    for path in renderer.render(result, summary, output_dir, base):
        paths[path.name] = path

    for exporter in (JsonExporter(), XmlLegacyExporter()):
        path = exporter.export(result, summary, output_dir, base)
        paths[path.name] = path

    return paths
