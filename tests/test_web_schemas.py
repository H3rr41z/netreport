import json

import pytest

from netreport.progress import (
    FindingsUpdated,
    StageFinished,
    StageStarted,
    SubprocessLine,
    SummaryFinished,
    SummaryStarted,
)
from netreport.web.schemas import serialize_event


@pytest.mark.parametrize(
    "event, expected_type",
    [
        (StageStarted(stage="nmap", label="Escaneo 1/5", step=1, total_steps=5), "stage_started"),
        (StageFinished(stage="nmap", label="Escaneo 1/5", ok=True), "stage_finished"),
        (SubprocessLine(stage="nmap", stream="stdout", line="Starting Nmap"), "subprocess_line"),
        (FindingsUpdated(severity_counts={"critical": 1}, total=1), "findings_updated"),
        (SummaryStarted(provider_hint="groq"), "summary_started"),
        (SummaryFinished(provider="groq", ok=True), "summary_finished"),
    ],
)
def test_serialize_event_sets_discriminator_type(event, expected_type):
    payload = serialize_event(event)
    assert payload["type"] == expected_type
    assert "ts" in payload
    json.dumps(payload)  # no debe lanzar


def test_serialize_event_preserves_dataclass_fields():
    event = StageStarted(stage="nmap", label="Escaneo 1/5", step=1, total_steps=5)
    payload = serialize_event(event)
    assert payload["stage"] == "nmap"
    assert payload["label"] == "Escaneo 1/5"
    assert payload["step"] == 1
    assert payload["total_steps"] == 5
