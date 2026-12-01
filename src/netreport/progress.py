"""Eventos de progreso del pipeline, desacoplados de cualquier interfaz
concreta (TUI, GUI web, CLI). pipeline.run() y los stages solo conocen
ProgressReporter.emit(event) - quien escuche esos eventos (Textual, FastAPI,
nadie) es decisión de quien invoca el pipeline, no del pipeline en sí."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class StageStarted:
    stage: str  # "nmap" | "nuclei" | "summarizer" | "render" | "export"
    label: str  # texto legible, p.ej. "Escaneo 2/5: Detección de servicios"
    step: int | None = None
    total_steps: int | None = None


@dataclass(frozen=True)
class StageFinished:
    stage: str
    label: str
    ok: bool
    detail: str | None = None  # mensaje de error si ok=False


@dataclass(frozen=True)
class SubprocessLine:
    stage: str
    stream: str  # "stdout" | "stderr"
    line: str


@dataclass(frozen=True)
class FindingsUpdated:
    severity_counts: dict[str, int]
    total: int


@dataclass(frozen=True)
class SummaryStarted:
    provider_hint: str | None = None


@dataclass(frozen=True)
class SummaryFinished:
    provider: str
    ok: bool


ProgressEvent = (
    StageStarted
    | StageFinished
    | SubprocessLine
    | FindingsUpdated
    | SummaryStarted
    | SummaryFinished
)


@runtime_checkable
class ProgressReporter(Protocol):
    def emit(self, event: ProgressEvent) -> None: ...


class NullProgressReporter:
    """No-op: lo que usa pipeline.run() cuando nadie pasa un reporter
    (CLI actual, tests). Así el resto del pipeline nunca tiene que
    comprobar "si hay reporter" antes de emitir."""

    def emit(self, event: ProgressEvent) -> None:
        pass
