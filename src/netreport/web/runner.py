"""Orquesta una ejecución del pipeline en segundo plano sin bloquear el
event loop de uvicorn. pipeline.run() es síncrono y bloqueante (subprocess,
httpx síncrono, WeasyPrint síncrono) - nunca debe llamarse directamente
desde una ruta async de FastAPI."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

from netreport import pipeline
from netreport.config import Settings
from netreport.progress import ProgressReporter


class WebRunManager:
    """Un único escaneo a la vez en todo el servidor. Varias pestañas/
    clientes WebSocket pueden observar el mismo escaneo en curso (broadcast),
    pero un segundo POST /api/scan mientras hay uno activo se rechaza."""

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._lock = asyncio.Lock()
        self.current_target: str | None = None

    async def start(
        self,
        target: str,
        config: Settings,
        output_dir: Path,
        reporter: ProgressReporter,
    ) -> asyncio.Task | None:
        """Devuelve la Task lanzada, o None si ya había un escaneo en curso."""
        async with self._lock:
            if self._task is not None and not self._task.done():
                return None
            self.current_target = target
            loop = asyncio.get_running_loop()
            self._task = loop.create_task(
                asyncio.to_thread(pipeline.run, target, config, output_dir, reporter)
            )
            return self._task

    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def add_done_callback(self, callback: Callable[[asyncio.Task], None]) -> None:
        if self._task is not None:
            self._task.add_done_callback(callback)
