from netreport.progress import (
    FindingsUpdated,
    NullProgressReporter,
    StageFinished,
    StageStarted,
    SubprocessLine,
    SummaryFinished,
    SummaryStarted,
)


def test_null_reporter_accepts_every_event_type_without_raising():
    reporter = NullProgressReporter()
    events = [
        StageStarted(stage="nmap", label="Escaneo 1/5", step=1, total_steps=5),
        StageFinished(stage="nmap", label="Escaneo 1/5", ok=True),
        SubprocessLine(stage="nmap", stream="stdout", line="Starting Nmap"),
        FindingsUpdated(severity_counts={"critical": 1}, total=1),
        SummaryStarted(provider_hint="groq"),
        SummaryFinished(provider="groq", ok=True),
    ]
    for event in events:
        reporter.emit(event)


def test_events_are_frozen_and_structurally_comparable():
    a = StageStarted(stage="nmap", label="x", step=1, total_steps=5)
    b = StageStarted(stage="nmap", label="x", step=1, total_steps=5)
    assert a == b

    try:
        a.step = 2  # type: ignore[misc]
    except AttributeError:
        pass
    else:
        raise AssertionError("StageStarted debería ser inmutable (frozen=True)")
