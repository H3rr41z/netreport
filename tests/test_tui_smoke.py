"""Prueba de humo de la TUI: NO se testea el render pixel a pixel, solo que
el flujo básico (formulario -> validación -> vista de progreso -> eventos de
progreso -> pantalla final) no lance excepciones."""


import pytest

from netreport.config import AppConfig, Secrets, Settings
from netreport.progress import FindingsUpdated, StageFinished, StageStarted, SubprocessLine
from netreport.tui.app import NetReportApp
from netreport.tui.widgets import SeverityCounters


@pytest.fixture
def app(tmp_path):
    settings = Settings(app=AppConfig(allowed_targets=["127.0.0.1"]), secrets=Secrets())
    return NetReportApp(settings=settings, output_dir=tmp_path)


async def test_initial_form_is_composed(app):
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app.query_one("#target-input") is not None
        assert app.query_one("#nuclei-checkbox") is not None
        assert app.query_one("#start-button") is not None


async def test_disallowed_target_shows_error_and_stays_on_form(app):
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one("#target-input").value = "10.0.0.99"
        await pilot.pause()
        app.query_one("#start-button").action_press()
        await pilot.pause(delay=0.2)
        # Sigue en el formulario: no se montó la vista de progreso.
        assert app.query_one("#target-input") is not None


async def test_allowed_target_switches_to_progress_view(app):
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one("#target-input").value = "127.0.0.1"
        await pilot.pause()
        app.query_one("#start-button").action_press()
        await pilot.pause(delay=0.2)
        assert app.query_one("#log") is not None
        assert app.query_one(SeverityCounters) is not None


async def test_handle_progress_event_updates_widgets_without_raising(app):
    async with app.run_test() as pilot:
        await pilot.pause()
        app.query_one("#target-input").value = "127.0.0.1"
        await pilot.pause()
        app.query_one("#start-button").action_press()
        await pilot.pause(delay=0.2)

        app.handle_progress_event(
            StageStarted(stage="nmap", label="Escaneo 1/5", step=1, total_steps=5)
        )
        app.handle_progress_event(
            SubprocessLine(stage="nmap", stream="stdout", line="Starting Nmap 7.95")
        )
        app.handle_progress_event(StageFinished(stage="nmap", label="Escaneo 1/5", ok=True))
        app.handle_progress_event(
            FindingsUpdated(severity_counts={"critical": 2, "high": 1}, total=3)
        )


async def test_on_pipeline_done_shows_result_screen(app, tmp_path):
    async with app.run_test() as pilot:
        await pilot.pause()
        app._on_pipeline_done({"out.pdf": tmp_path / "out.pdf"}, None)
        await pilot.pause()
        assert app.query_one("#quit-button") is not None
