from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path

import typer

from netreport import pipeline
from netreport.config import Settings
from netreport.scheduling import cron

app = typer.Typer(help="Escaneo Nmap + Nuclei con informes ejecutivo y técnico en PDF.")

DEFAULT_CONFIG = Path("config/config.yaml")


def _load_settings(config_path: Path) -> Settings:
    return Settings.load(config_path)


def _configure_logging(settings: Settings, *, tui_mode: bool = False) -> None:
    log_dir = Path(settings.app.logging.dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    handlers: list[logging.Handler] = [
        logging.FileHandler(log_dir / "netreport.log", encoding="utf-8")
    ]
    if not tui_mode:
        # StreamHandler() escribe a stderr: dentro de la TUI (Textual toma
        # control total de la pantalla) eso rompería el renderizado. El
        # log de archivo sigue intacto; la TUI ya muestra su propio panel
        # de progreso en vivo.
        handlers.append(logging.StreamHandler())
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=handlers,
    )


@app.command()
def run(
    target: str = typer.Option(
        ..., "--target", help="IP/host o rango CIDR a escanear (en allowed_targets)."
    ),
    config: Path = typer.Option(DEFAULT_CONFIG, "--config", help="Ruta a config.yaml."),
):
    """Ejecuta una pasada completa: Nmap -> Nuclei -> resumen IA -> PDF x2 + JSON + XML."""
    settings = _load_settings(config)
    _configure_logging(settings)
    out_dir = Path(settings.app.renderer.output_dir)

    paths = pipeline.run(target, settings, out_dir)

    typer.echo("Generado:")
    for path in paths.values():
        typer.echo(f"  {path}")


schedule_app = typer.Typer(help="Programar la ejecución diaria con cron.")
app.add_typer(schedule_app, name="schedule")


@schedule_app.command("install")
def schedule_install(
    at: str = typer.Option("19:00", "--at", help="Hora HH:MM."),
    target: str = typer.Option(..., "--target"),
    config: Path = typer.Option(DEFAULT_CONFIG, "--config"),
):
    hour, minute = cron.parse_hhmm(at)
    cron.install(hour, minute, target, config.resolve())
    typer.echo(f"Tarea diaria instalada a las {hour:02d}:{minute:02d}. Comprueba con: crontab -l")


@schedule_app.command("remove")
def schedule_remove():
    cron.remove()
    typer.echo("Tarea diaria eliminada.")


@app.command()
def doctor(config: Path = typer.Option(DEFAULT_CONFIG, "--config")):
    """Comprueba dependencias, permisos y configuración antes de programar nada."""
    problems: list[str] = []

    for tool in ("nmap", "nuclei", "crontab"):
        if shutil.which(tool) is None:
            problems.append(f"No se encuentra '{tool}' en el PATH.")

    try:
        settings = _load_settings(config)
        if not settings.app.allowed_targets:
            problems.append("allowed_targets vacío en config.yaml: no se podrá escanear nada.")
        if not settings.secrets.groq_api_key and not settings.secrets.gemini_api_key:
            problems.append(
                "No hay GROQ_API_KEY ni GEMINI_API_KEY en .env: se usará el resumen offline."
            )
    except FileNotFoundError as e:
        problems.append(str(e))

    if os.geteuid() != 0:
        problems.append(
            "No se ejecuta como root: -sU/-O de Nmap necesitan privilegios de administrador."
        )

    if problems:
        typer.echo("Problemas encontrados:")
        for p in problems:
            typer.echo(f"  - {p}")
        raise typer.Exit(code=1)

    typer.echo("Todo correcto.")


@app.command()
def tui(
    config: Path = typer.Option(DEFAULT_CONFIG, "--config", help="Ruta a config.yaml."),
):
    """Lanza la interfaz interactiva (Textual) para configurar y ejecutar un escaneo."""
    settings = _load_settings(config)
    _configure_logging(settings, tui_mode=True)
    out_dir = Path(settings.app.renderer.output_dir)

    from netreport.tui.app import NetReportApp

    NetReportApp(settings=settings, output_dir=out_dir).run()


@app.command()
def web(
    host: str = typer.Option("127.0.0.1", "--host", help="Interfaz de escucha."),
    port: int = typer.Option(8765, "--port"),
    config: Path = typer.Option(DEFAULT_CONFIG, "--config"),
    open_browser: bool = typer.Option(True, "--open-browser/--no-open-browser"),
):
    """Lanza la GUI web local (FastAPI + WebSocket) sobre el mismo pipeline."""
    settings = _load_settings(config)
    _configure_logging(settings)

    import uvicorn

    from netreport.web.app import create_app

    app_instance = create_app(settings, config)
    url = f"http://{host}:{port}"
    typer.echo(f"netreport web escuchando en {url}")
    if open_browser:
        import webbrowser

        webbrowser.open(url)
    uvicorn.run(app_instance, host=host, port=port, log_level="info")


if __name__ == "__main__":
    app()
