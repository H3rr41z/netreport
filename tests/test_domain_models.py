from datetime import UTC, datetime

from netreport.domain.models import Finding, ScanResult, Severity


def _finding(severity: Severity) -> Finding:
    return Finding(source="nuclei", id=severity.value, title="x", severity=severity, target="h:1")


def test_findings_by_severity_orders_critical_first():
    result = ScanResult(
        target="192.168.7.5",
        started_at=datetime.now(UTC),
        findings=[_finding(Severity.LOW), _finding(Severity.CRITICAL), _finding(Severity.MEDIUM)],
    )
    ordered = result.findings_by_severity()
    assert [f.severity for f in ordered] == [Severity.CRITICAL, Severity.MEDIUM, Severity.LOW]


def test_severity_counts_includes_all_levels_even_at_zero():
    result = ScanResult(
        target="192.168.7.5",
        started_at=datetime.now(UTC),
        findings=[_finding(Severity.HIGH)],
    )
    counts = result.severity_counts()
    assert counts == {"info": 0, "low": 0, "medium": 0, "high": 1, "critical": 0}
