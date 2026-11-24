from datetime import UTC, datetime
from pathlib import Path

from netreport.domain.models import Finding, Host, Port, ScanResult, Severity
from netreport.exporters.json_exporter import JsonExporter
from netreport.exporters.xml_legacy import XmlLegacyExporter
from netreport.summarizers.offline import OfflineSummarizer


def _sample_result() -> ScanResult:
    return ScanResult(
        target="192.168.7.5",
        started_at=datetime.now(UTC),
        hosts=[Host(address="192.168.7.5", ports=[Port(number=80, protocol="tcp", state="open")])],
        findings=[
            Finding(
                source="nuclei",
                id="f1",
                title="Path traversal",
                severity=Severity.CRITICAL,
                target="192.168.7.5:80",
                cwe_ids=["CWE-22"],
                cve_ids=["CVE-2021-41773"],
                cvss_score=9.8,
                evidence="root:x:0:0 encontrado en la respuesta",
                references=["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
            )
        ],
        commands=["nmap -p 80 -T4 -oX scan.xml 192.168.7.5"],
    )


def test_json_exporter_writes_valid_file(tmp_path: Path):
    result = _sample_result()
    summary = OfflineSummarizer().summarize(result)
    path = JsonExporter().export(result, summary, tmp_path, "2026-11-24")
    assert path.exists()
    assert path.read_text(encoding="utf-8").strip().startswith("{")


def test_xml_legacy_exporter_includes_cwe_and_cve(tmp_path: Path):
    result = _sample_result()
    summary = OfflineSummarizer().summarize(result)
    path = XmlLegacyExporter().export(result, summary, tmp_path, "2026-11-24")
    content = path.read_text(encoding="utf-8")
    assert "CWE-22" in content
    assert "CVE-2021-41773" in content


def test_xml_legacy_exporter_is_a_complete_export_not_a_partial_summary(tmp_path: Path):
    """El XML heredado debe llevar lo mismo que el PDF: CVSS, evidencia,
    referencias, comandos reales y la narrativa completa del resumen."""
    result = _sample_result()
    summary = OfflineSummarizer().summarize(result)
    path = XmlLegacyExporter().export(result, summary, tmp_path, "2026-11-24")
    content = path.read_text(encoding="utf-8")

    assert "9.8" in content
    assert "root:x:0:0" in content
    assert "nvd.nist.gov" in content
    assert "nmap -p 80" in content
    for narrative in summary.technical.findings:
        assert narrative.explanation in content
        assert narrative.remediation in content
    for priority in summary.executive.top_priorities:
        assert priority in content
