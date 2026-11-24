"""Migra gestionar_cron() de execute.py, separado en funciones testeables:
la generación de la línea de crontab no depende de tocar el crontab real."""

from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
from pathlib import Path

CRON_MARKER = "# netreport"


class CronError(RuntimeError):
    pass


def build_cron_line(
    hour: int, minute: int, target: str, config_path: Path, python_exe: str = sys.executable
) -> str:
    if not (0 <= hour < 24 and 0 <= minute < 60):
        raise ValueError("Hora fuera de rango. Usa HH:MM, p. ej. 19:00.")

    cmd = (
        f"{shlex.quote(python_exe)} -m netreport.cli run "
        f"--target {shlex.quote(target)} --config {shlex.quote(str(config_path))}"
    )
    return f"{minute} {hour} * * * {cmd} >/dev/null 2>&1 {CRON_MARKER}"


def parse_hhmm(value: str) -> tuple[int, int]:
    hour_str, _, minute_str = value.partition(":")
    return int(hour_str), int(minute_str)


def current_crontab() -> str:
    if shutil.which("crontab") is None:
        raise CronError("No se encuentra 'crontab'. Esta función solo funciona en Linux.")
    result = subprocess.run(["crontab", "-l"], capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else ""


def install(hour: int, minute: int, target: str, config_path: Path) -> None:
    lines = [line for line in current_crontab().splitlines() if CRON_MARKER not in line]
    lines.append(build_cron_line(hour, minute, target, config_path))
    _write_crontab(lines)


def remove() -> None:
    lines = [line for line in current_crontab().splitlines() if CRON_MARKER not in line]
    _write_crontab(lines)


def _write_crontab(lines: list[str]) -> None:
    subprocess.run(["crontab", "-"], input="\n".join(lines) + "\n", text=True, check=True)
