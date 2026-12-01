"""TUI interactiva: formulario de target -> progreso en vivo (Nmap/Nuclei/
resumen IA) -> rutas de los archivos generados. Reutiliza el pipeline tal
cual (pipeline.run), solo le pasa un TextualProgressReporter.

Paleta y tono comparten familia visual con los PDF e informes web
(renderers/templates/base.css, web/static/app.css): navy + acento azul +
colores de severidad fijos."""

from __future__ import annotations

from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Container, Horizontal, Vertical
from textual.widgets import (
    Button,
    Checkbox,
    Footer,
    Input,
    Label,
    ProgressBar,
    RichLog,
    Static,
)

from netreport import pipeline
from netreport.config import Settings
from netreport.progress import (
    FindingsUpdated,
    ProgressEvent,
    StageFinished,
    StageStarted,
    SubprocessLine,
    SummaryFinished,
    SummaryStarted,
)
from netreport.tui.reporter import TextualProgressReporter
from netreport.tui.widgets import SeverityCounters


class NetReportApp(App):
    TITLE = "netreport"
    CSS = """
    Screen {
        background: #0a1d33;
        color: #e8edf5;
    }

    #brand-band {
        height: 3;
        background: $panel;
        padding: 0 2;
        content-align: left middle;
        border-bottom: heavy #2563eb;
    }

    #brand-eyebrow {
        color: #9fb3d6;
        text-style: bold;
    }

    #form {
        padding: 2 4;
        border: round #1c3a5e;
        background: #0f2a4a;
        width: 76;
        height: auto;
        margin: 2 0;
    }

    #form Label {
        margin-top: 1;
        color: #c7d4e8;
    }

    #form Input {
        background: #0a1d33;
        border: tall #2563eb;
    }

    #form Input:focus {
        border: tall #3b82f6;
    }

    #form Button {
        margin-top: 2;
        background: #2563eb;
        color: white;
        text-style: bold;
    }

    #form Button:hover {
        background: #3b82f6;
    }

    #error {
        color: #f5b8b8;
        margin-top: 1;
    }

    #progress-view {
        padding: 1 2;
        width: 100;
    }

    #progress-head {
        height: auto;
        margin-bottom: 1;
    }

    #live-dot {
        width: 3;
        color: #22c55e;
        text-style: bold;
    }

    #current-label {
        text-style: bold;
        color: #e8edf5;
    }

    #progress-bar {
        margin-top: 1;
    }

    #log {
        border: round #1c3a5e;
        background: #071526;
        height: 1fr;
        margin-top: 1;
    }

    #result-view {
        padding: 2 4;
        border: round #1c3a5e;
        background: #0f2a4a;
        width: 86;
        height: auto;
        margin: 2 0;
    }

    #result-title {
        text-style: bold;
        margin-bottom: 1;
    }

    #result-title.ok { color: #22c55e; }
    #result-title.error { color: #f5b8b8; }

    .file-row {
        color: #c7d4e8;
        margin-bottom: 0;
    }

    #result-view Button {
        margin-top: 2;
    }
    """

    def __init__(self, settings: Settings, output_dir: Path) -> None:
        super().__init__()
        self._settings = settings
        self._output_dir = output_dir

    def compose(self) -> ComposeResult:
        yield Static(
            "[#9fb3d6 b]NETREPORT[/] · [i]Centro de operaciones (TUI)[/]",
            id="brand-band",
        )
        with Container():
            with Vertical(id="form"):
                yield Label("Objetivo a escanear (IP o rango CIDR, ej. 192.168.7.5)")
                yield Input(placeholder="192.168.7.5", id="target-input")
                yield Checkbox(
                    "Buscar vulnerabilidades con Nuclei",
                    value=self._settings.app.nuclei.enabled,
                    id="nuclei-checkbox",
                )
                yield Button("Iniciar escaneo", id="start-button", variant="primary")
                yield Static("", id="error")
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "start-button":
            self._start_scan()
        elif event.button.id == "quit-button":
            self.exit()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "target-input":
            self._start_scan()

    def _start_scan(self) -> None:
        target_input = self.query_one("#target-input", Input)
        target = target_input.value.strip()
        error_label = self.query_one("#error", Static)

        if not target:
            error_label.update("Introduce un objetivo.")
            return

        if not self._settings.app.is_target_allowed(target):
            error_label.update(
                f"'{target}' no está en allowed_targets de config.yaml. "
                "Añádelo explícitamente antes de escanear."
            )
            return

        error_label.update("")
        nuclei_enabled = self.query_one("#nuclei-checkbox", Checkbox).value
        self._show_progress_view(target)
        self.run_worker(
            lambda: self._run_pipeline(target, nuclei_enabled),
            thread=True,
            exclusive=True,
        )

    def _show_progress_view(self, target: str) -> None:
        container = self.query_one(Container)
        container.remove_children()
        container.mount(
            Vertical(
                Horizontal(
                    Static("●", id="live-dot"),
                    Label(f"Escaneando {target}…", id="current-label"),
                    id="progress-head",
                ),
                ProgressBar(total=100, id="progress-bar"),
                SeverityCounters(),
                RichLog(id="log", auto_scroll=True, wrap=False, markup=True),
                id="progress-view",
            )
        )

    def _run_pipeline(self, target: str, nuclei_enabled: bool) -> None:
        settings = self._settings
        if nuclei_enabled != settings.app.nuclei.enabled:
            settings = settings.model_copy(deep=True)
            settings.app.nuclei.enabled = nuclei_enabled

        reporter = TextualProgressReporter(self)
        try:
            paths = pipeline.run(target, settings, self._output_dir, reporter=reporter)
        except Exception as e:  # noqa: BLE001 - se muestra tal cual en pantalla
            self.call_from_thread(self._on_pipeline_done, None, e)
            return
        self.call_from_thread(self._on_pipeline_done, paths, None)

    def handle_progress_event(self, event: ProgressEvent) -> None:
        """Único punto de despacho de eventos de progreso a los widgets.
        Siempre se invoca ya en el hilo del event loop (vía call_from_thread
        desde TextualProgressReporter), nunca directamente desde el hilo
        del pipeline."""
        try:
            log = self.query_one("#log", RichLog)
            label_widget = self.query_one("#current-label", Label)
            progress_bar = self.query_one("#progress-bar", ProgressBar)
            counters = self.query_one(SeverityCounters)
        except Exception:  # noqa: BLE001 - la vista de progreso aún no existe
            return

        match event:
            case StageStarted(stage=stage, label=label, step=step, total_steps=total_steps):
                label_widget.update(f"[{stage}] {label}")
                if step is not None and total_steps:
                    progress_bar.update(total=100, progress=(step - 1) / total_steps * 100)
                else:
                    progress_bar.update(total=None)  # indeterminado (nuclei, resumen)
                log.write(f"[b #3b82f6]=== {stage}: {label} ===[/]")
            case StageFinished(stage=stage, label=label, ok=ok, detail=detail):
                status = "[#22c55e]OK[/]" if ok else f"[#f5b8b8]FALLO ({detail})[/]"
                log.write(f"[{stage}] {label}: {status}")
            case SubprocessLine(stage=stage, stream=stream, line=line):
                style = "dim" if stream == "stdout" else "#f5b8b8"
                log.write(f"[{style}][{stage}:{stream}][/{style}] {line}")
            case FindingsUpdated(severity_counts=counts, total=total):
                counters.update_counts(counts)
                log.write(f"[dim]Hallazgos detectados hasta ahora: {total}[/]")
            case SummaryStarted(provider_hint=provider):
                label_widget.update(f"Generando resumen con IA ({provider or '...'})")
                progress_bar.update(total=None)
                log.write(f"[b #3b82f6]=== Generando resumen con '{provider}' ===[/]")
            case SummaryFinished(provider=provider, ok=ok):
                status = (
                    "[#22c55e]OK[/]" if ok else "[#f5b8b8]falló, probando siguiente proveedor[/]"
                )
                log.write(f"Resumen con '{provider}': {status}")

    def _on_pipeline_done(self, paths: dict[str, Path] | None, error: Exception | None) -> None:
        container = self.query_one(Container)
        container.remove_children()

        if error is not None:
            container.mount(
                Vertical(
                    Static("El escaneo falló", id="result-title", classes="error"),
                    Static(str(error), id="error"),
                    Button("Salir", id="quit-button", variant="error"),
                    id="result-view",
                )
            )
            return

        rows = [Static("Escaneo completado", id="result-title", classes="ok")]
        for path in (paths or {}).values():
            rows.append(Label(f"  📄 {path}", classes="file-row"))
        rows.append(Button("Salir", id="quit-button", variant="primary"))
        container.mount(Vertical(*rows, id="result-view"))
