from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from weasyprint import HTML

from netreport.domain.models import ReportBundle, ScanResult

_TEMPLATES_DIR = Path(__file__).parent / "templates"


class PdfRenderer:
    """Genera dos PDF separados: ejecutivo y técnico. Cualquier dato tabular
    (puertos, severidad, CWE, CVE, CVSS) viene siempre del modelo de dominio,
    nunca del texto del LLM - solo la prosa (explicación, remediación) viene
    del summarizer."""

    def __init__(self) -> None:
        self._env = Environment(
            loader=FileSystemLoader(_TEMPLATES_DIR),
            autoescape=select_autoescape(["html", "j2"]),
        )
        self._css = (_TEMPLATES_DIR / "base.css").read_text(encoding="utf-8")

    def render(
        self, result: ScanResult, summary: ReportBundle, out_dir: Path, base: str
    ) -> list[Path]:
        exec_path = out_dir / f"{base}-ejecutivo.pdf"
        tech_path = out_dir / f"{base}-tecnico.pdf"

        exec_html = self._env.get_template("executive.html.j2").render(
            result=result, summary=summary, css=self._css
        )
        HTML(string=exec_html, base_url=str(_TEMPLATES_DIR)).write_pdf(str(exec_path))

        narratives_by_id = {n.finding_id: n for n in summary.technical.findings}
        tech_html = self._env.get_template("technical.html.j2").render(
            result=result,
            summary=summary,
            css=self._css,
            findings=result.findings_by_severity(),
            narratives_by_id=narratives_by_id,
            severity_counts=result.severity_counts(),
        )
        HTML(string=tech_html, base_url=str(_TEMPLATES_DIR)).write_pdf(str(tech_path))

        return [exec_path, tech_path]
