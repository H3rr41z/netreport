"""Serialización de ProgressEvent a dict JSON-able para el WebSocket.
Mapeo explícito tipo-de-clase -> string "type": si progress.py añade un
evento nuevo y alguien olvida registrarlo aquí, falla con un error claro
en vez de inventar un nombre automático que podría no coincidir con lo
que espera el frontend."""

from __future__ import annotations

from dataclasses import asdict
from datetime import UTC, datetime

from netreport.progress import (
    FindingsUpdated,
    ProgressEvent,
    StageFinished,
    StageStarted,
    SubprocessLine,
    SummaryFinished,
    SummaryStarted,
)

_TYPE_NAMES: dict[type, str] = {
    StageStarted: "stage_started",
    StageFinished: "stage_finished",
    SubprocessLine: "subprocess_line",
    FindingsUpdated: "findings_updated",
    SummaryStarted: "summary_started",
    SummaryFinished: "summary_finished",
}


def serialize_event(event: ProgressEvent) -> dict:
    type_name = _TYPE_NAMES.get(type(event))
    if type_name is None:
        raise ValueError(f"Tipo de evento no registrado en schemas.py: {type(event)!r}")

    payload = asdict(event)
    payload["type"] = type_name
    payload["ts"] = datetime.now(UTC).isoformat()
    return payload
