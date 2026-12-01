"""Adaptador ProgressReporter -> Textual. pipeline.run() corre en un worker
thread=True, así que emit() se llama desde un hilo que no es el del event
loop de Textual - call_from_thread() es el cruce seguro que ofrece Textual
para ese caso, en vez de tocar widgets directamente desde aquí."""

from __future__ import annotations

from typing import TYPE_CHECKING

from netreport.progress import ProgressEvent

if TYPE_CHECKING:
    from netreport.tui.app import NetReportApp


class TextualProgressReporter:
    def __init__(self, app: NetReportApp) -> None:
        self._app = app

    def emit(self, event: ProgressEvent) -> None:
        self._app.call_from_thread(self._app.handle_progress_event, event)
