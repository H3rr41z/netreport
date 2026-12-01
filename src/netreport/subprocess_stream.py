"""Ejecuta un comando externo leyendo su stdout/stderr línea a línea
mientras corre, en vez de esperar a que termine para capturarlo todo de
golpe (que es lo que hacía subprocess.run(capture_output=True)).

Threads + Popen, no asyncio: tanto el CLI (síncrono) como un worker en
background de una TUI/GUI pueden llamar a run_streaming() igual, sin que
el pipeline tenga que volverse async para beneficiarse del streaming."""

from __future__ import annotations

import subprocess
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

OnLine = Callable[[str, str], None]  # (stream_name, line) -> None

_TAIL_MAXLEN = 50


@dataclass
class CompletedStreamProcess:
    returncode: int | None
    timed_out: bool
    stderr_tail: list[str] = field(default_factory=list)


def run_streaming(
    cmd: list[str],
    *,
    timeout: float,
    on_line: OnLine,
    cwd: Path | None = None,
) -> CompletedStreamProcess:
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        stdin=subprocess.DEVNULL,
        cwd=str(cwd) if cwd else None,
    )

    stderr_tail: deque[str] = deque(maxlen=_TAIL_MAXLEN)

    def _pump(stream_name: str, pipe) -> None:
        try:
            for raw_line in iter(pipe.readline, ""):
                line = raw_line.rstrip("\n")
                if stream_name == "stderr":
                    stderr_tail.append(line)
                on_line(stream_name, line)
        finally:
            pipe.close()

    threads = [
        threading.Thread(target=_pump, args=("stdout", proc.stdout), daemon=True),
        threading.Thread(target=_pump, args=("stderr", proc.stderr), daemon=True),
    ]
    for t in threads:
        t.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        proc.wait()

    for t in threads:
        t.join(timeout=5)

    return CompletedStreamProcess(
        returncode=proc.returncode,
        timed_out=timed_out,
        stderr_tail=list(stderr_tail),
    )
