from datetime import UTC, datetime

from netreport.domain.models import Finding, ScanResult, Severity
from netreport.summarizers.offline import OfflineSummarizer


def test_offline_summarizer_never_invents_cwe_or_cve():
    result = ScanResult(
        target="192.168.7.5",
        started_at=datetime.now(UTC),
        findings=[
            Finding(
                source="nuclei",
                id="f1",
                title="Path traversal",
                severity=Severity.CRITICAL,
                target="192.168.7.5:80",
                cwe_ids=["CWE-22"],
                cve_ids=["CVE-2021-41773"],
            )
        ],
    )

    bundle = OfflineSummarizer().summarize(result)

    assert bundle.generated_by == "offline"
    assert bundle.executive.overall_risk == Severity.CRITICAL
    assert len(bundle.technical.findings) == 1
    assert bundle.technical.findings[0].finding_id == "f1"
    # El summarizer offline nunca produce campos cwe/cve - esos solo existen en Finding.
    assert not hasattr(bundle.technical.findings[0], "cwe_ids")


def test_offline_summarizer_handles_no_findings():
    result = ScanResult(target="192.168.7.5", started_at=datetime.now(UTC))
    bundle = OfflineSummarizer().summarize(result)
    assert bundle.executive.overall_risk == Severity.INFO
    assert bundle.technical.findings == []
