"""Widgets compuestos de la TUI. SeverityCounters reutiliza los mismos
colores hex que la paleta de los PDF (renderers/templates/base.css), para
que la TUI se sienta de la misma familia visual que los informes."""

from __future__ import annotations

from textual.containers import Horizontal
from textual.widgets import Static

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


class _SeverityCounter(Static):
    DEFAULT_CSS = """
    _SeverityCounter {
        width: 1fr;
        height: 5;
        content-align: center middle;
        text-align: center;
        background: $panel;
        margin-right: 1;
    }
    _SeverityCounter.critical { border-top: heavy #7f1d1d; }
    _SeverityCounter.high { border-top: heavy #b91c1c; }
    _SeverityCounter.medium { border-top: heavy #b45309; }
    _SeverityCounter.low { border-top: heavy #2563eb; }
    _SeverityCounter.info { border-top: heavy #6b7280; }
    """

    def __init__(self, severity: str) -> None:
        self._severity = severity
        self._count = 0
        super().__init__(self._content(), id=f"counter-{severity}", classes=severity)

    def set_count(self, count: int) -> None:
        self._count = count
        self.update(self._content())

    def _content(self) -> str:
        return f"[b]{self._count}[/b]\n{self._severity.upper()}"


class SeverityCounters(Horizontal):
    """Fila de 5 tarjetas (critical/high/medium/low/info), igual en
    espíritu a .severity-counts del informe técnico en PDF."""

    DEFAULT_CSS = """
    SeverityCounters {
        height: 5;
        margin: 1 0;
    }
    """

    def __init__(self) -> None:
        super().__init__()
        self._counters: dict[str, _SeverityCounter] = {
            severity: _SeverityCounter(severity) for severity in _SEVERITY_ORDER
        }

    def compose(self):
        for severity in _SEVERITY_ORDER:
            yield self._counters[severity]

    def update_counts(self, counts: dict[str, int]) -> None:
        for severity in _SEVERITY_ORDER:
            self._counters[severity].set_count(counts.get(severity, 0))
