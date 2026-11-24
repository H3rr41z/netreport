"""Último recurso: sin red, sin LLM. Garantiza que siempre se genera un PDF,
aunque Groq y Gemini fallen a la vez (cuota, red caída, etc.)."""

from __future__ import annotations

from netreport.domain.models import (
    ExecutiveSummary,
    ReportBundle,
    ScanResult,
    Severity,
    TechnicalFindingNarrative,
    TechnicalReport,
)

_NOTE = "Resumen automático no disponible (sin IA); generado por reglas simples."


class OfflineSummarizer:
    name = "offline"

    def summarize(self, result: ScanResult) -> ReportBundle:
        counts = result.severity_counts()
        overall = self._overall_risk(counts)

        top = [
            f"{f.title} ({f.severity.value}) en {f.target}"
            for f in result.findings_by_severity()[:5]
        ]

        executive = ExecutiveSummary(
            overall_risk=overall,
            business_impact=(
                f"{sum(counts.values())} hallazgos totales: "
                f"{counts['critical']} críticos, {counts['high']} altos, "
                f"{counts['medium']} medios, {counts['low']} bajos. {_NOTE}"
            ),
            top_priorities=top or ["No se detectaron hallazgos de Nuclei."],
            next_steps=[
                "Revisar manualmente los hallazgos de severidad alta/crítica.",
                "Repetir el escaneo tras aplicar mitigaciones.",
            ],
        )

        technical = TechnicalReport(
            methodology_notes=_NOTE,
            findings=[
                TechnicalFindingNarrative(
                    finding_id=f.id,
                    explanation=f.title,
                    remediation="Ver referencias del hallazgo; sin análisis automático disponible.",
                )
                for f in result.findings
            ],
            risk_rationale=_NOTE,
        )

        return ReportBundle(executive=executive, technical=technical, generated_by="offline")

    @staticmethod
    def _overall_risk(counts: dict[str, int]) -> Severity:
        if counts["critical"]:
            return Severity.CRITICAL
        if counts["high"]:
            return Severity.HIGH
        if counts["medium"]:
            return Severity.MEDIUM
        if counts["low"]:
            return Severity.LOW
        return Severity.INFO
