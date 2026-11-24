from pathlib import Path

from netreport.stages.nuclei import NucleiStage

FIXTURE = Path(__file__).parent / "fixtures" / "nuclei_sample.jsonl"


def test_parse_jsonl_extracts_cwe_cve_cvss_from_classification():
    findings = NucleiStage._parse_jsonl(FIXTURE)
    assert len(findings) == 2

    critical = next(f for f in findings if f.severity.value == "critical")
    assert critical.cwe_ids == ["CWE-22"]
    assert critical.cve_ids == ["CVE-2021-41773"]
    assert critical.cvss_score == 9.8


def test_parse_jsonl_handles_findings_without_classification():
    findings = NucleiStage._parse_jsonl(FIXTURE)
    low = next(f for f in findings if f.severity.value == "low")
    assert low.cwe_ids == []
    assert low.cve_ids == []
    assert low.cvss_score is None
