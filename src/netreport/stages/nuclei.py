"""Stage Nuclei: busca vulnerabilidades de forma activa sobre los puertos
abiertos que detectó Nmap. Cada hallazgo trae su propio CWE/CVE/CVSS desde
la plantilla que lo confirmó - nunca se inventan aquí ni en el summarizer."""

from __future__ import annotations

import json
import logging
import shutil
from pathlib import Path

from netreport.domain.models import Finding, ScanResult, Severity
from netreport.ports import RunContext
from netreport.progress import FindingsUpdated, StageFinished, StageStarted, SubprocessLine
from netreport.subprocess_stream import run_streaming

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


class NucleiNotFoundError(RuntimeError):
    pass


class NucleiStage:
    name = "nuclei"

    def run(self, ctx: RunContext, result: ScanResult) -> ScanResult:
        cfg = ctx.config.app.nuclei
        if not cfg.enabled:
            return result

        if shutil.which("nuclei") is None:
            raise NucleiNotFoundError("No se encuentra 'nuclei' en el PATH.")

        targets = self._build_targets(result)
        if not targets:
            result.errors.append("nuclei: no hay puertos abiertos sobre los que escanear.")
            return result

        def on_line(stream: str, line: str) -> None:
            ctx.reporter.emit(SubprocessLine(stage=self.name, stream=stream, line=line))

        if cfg.update_templates:
            ctx.reporter.emit(StageStarted(stage=self.name, label="Actualizando plantillas"))
            run_streaming(["nuclei", "-ut"], timeout=300, on_line=on_line)
            ctx.reporter.emit(
                StageFinished(stage=self.name, label="Actualizando plantillas", ok=True)
            )

        targets_file = ctx.output_dir / "_tmp_nuclei_targets.txt"
        out_file = ctx.output_dir / "_tmp_nuclei_out.jsonl"
        targets_file.write_text("\n".join(targets) + "\n", encoding="utf-8")

        cmd = [
            "nuclei",
            "-l",
            str(targets_file),
            "-severity",
            ",".join(cfg.severity),
            "-rl",
            str(cfg.rate_limit),
            cfg.jsonl_flag,
            "-o",
            str(out_file),
            "-silent",
        ]
        logger.info("nuclei: %s", " ".join(cmd))

        label = f"Buscando vulnerabilidades en {len(targets)} puerto(s) abierto(s)"
        ctx.reporter.emit(StageStarted(stage=self.name, label=label))

        proc = run_streaming(cmd, timeout=cfg.timeout_seconds, on_line=on_line)

        if proc.timed_out:
            result.errors.append("nuclei: tiempo agotado durante el escaneo.")
            ctx.reporter.emit(
                StageFinished(stage=self.name, label=label, ok=False, detail="timeout")
            )
        else:
            result.commands.append(" ".join(cmd))
            ctx.reporter.emit(StageFinished(stage=self.name, label=label, ok=True))
        targets_file.unlink(missing_ok=True)

        if out_file.exists():
            result.findings.extend(self._parse_jsonl(out_file))
            out_file.unlink(missing_ok=True)

        ctx.reporter.emit(
            FindingsUpdated(severity_counts=result.severity_counts(), total=len(result.findings))
        )

        return result

    @staticmethod
    def _build_targets(result: ScanResult) -> list[str]:
        targets = []
        for host in result.hosts:
            for port in host.open_ports:
                scheme = "https" if port.service in ("https", "ssl") else None
                if scheme:
                    targets.append(f"{scheme}://{host.address}:{port.number}")
                else:
                    targets.append(f"{host.address}:{port.number}")
        return targets

    @staticmethod
    def _parse_jsonl(path: Path) -> list[Finding]:
        findings = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue

            info = record.get("info", {})
            classification = info.get("classification") or {}
            severity = _SEVERITY_MAP.get(info.get("severity", "info"), Severity.INFO)

            findings.append(
                Finding(
                    source="nuclei",
                    id=record.get("template-id", info.get("name", "unknown")),
                    title=info.get("name", record.get("template-id", "Hallazgo sin título")),
                    severity=severity,
                    target=record.get("matched-at", record.get("host", "")),
                    evidence=record.get("extracted-results") and str(record["extracted-results"]),
                    references=info.get("reference") or [],
                    cwe_ids=classification.get("cwe-id") or [],
                    cve_ids=classification.get("cve-id") or [],
                    cvss_score=classification.get("cvss-score"),
                    cvss_vector=classification.get("cvss-metrics"),
                )
            )
        return findings
