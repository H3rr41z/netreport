import asyncio

from netreport.progress import StageStarted
from netreport.web.ws_reporter import WebSocketProgressReporter


def test_emit_does_not_raise_when_event_loop_is_already_closed():
    """Reproduce el bug real: el servidor web se para (Ctrl+C) mientras el
    pipeline sigue corriendo en su propio hilo en background, y emite un
    evento de progreso después de que el loop ya se cerró."""
    loop = asyncio.new_event_loop()
    loop.close()

    reporter = WebSocketProgressReporter(loop, connections=set())

    # No debe lanzar RuntimeError("Event loop is closed").
    reporter.emit(StageStarted(stage="nmap", label="test", step=1, total_steps=5))
