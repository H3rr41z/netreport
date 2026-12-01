"""Adaptador ProgressReporter -> WebSocket. emit() se llama desde el hilo
del pipeline (dentro de asyncio.to_thread), nunca desde el hilo del event
loop de asyncio/uvicorn - por eso cruza con run_coroutine_threadsafe en vez
de await/create_task directos, que solo son válidos desde dentro del loop."""

from __future__ import annotations

import asyncio

from fastapi import WebSocket

from netreport.progress import ProgressEvent
from netreport.web.schemas import serialize_event


class WebSocketProgressReporter:
    def __init__(self, loop: asyncio.AbstractEventLoop, connections: set[WebSocket]) -> None:
        self._loop = loop
        self._connections = connections

    def emit(self, event: ProgressEvent) -> None:
        payload = serialize_event(event)
        coro = self._broadcast(payload)
        try:
            asyncio.run_coroutine_threadsafe(coro, self._loop)
        except RuntimeError:
            # El event loop ya se cerró (p.ej. Ctrl+C mientras el pipeline
            # seguía corriendo en su propio hilo en segundo plano) - no hay
            # nadie a quien notificar, y el pipeline no debe fallar por eso.
            # Hay que cerrar la corrutina ya creada o Python avisa de que
            # nunca se esperó (ResourceWarning).
            coro.close()

    async def _broadcast(self, payload: dict) -> None:
        dead = []
        for ws in list(self._connections):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)
