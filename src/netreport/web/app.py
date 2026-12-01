"""GUI web local: FastAPI + WebSocket sobre el mismo pipeline.run() que usa
el CLI. Corre con los mismos privilegios con los que se lanzó (sudo si hace
falta por -sU/-O de Nmap) - no intenta elevar privilegios desde dentro."""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from netreport.config import Settings
from netreport.web.config_update import ConfigUpdateRequest, apply_config_update, persist_app_config
from netreport.web.history import (
    build_history_entry,
    extract_executive_summary,
    extract_findings_summary,
    list_history,
    make_history_id,
    read_history_entry,
    write_history_entry,
)
from netreport.web.runner import WebRunManager
from netreport.web.ws_reporter import WebSocketProgressReporter

logger = logging.getLogger(__name__)

_STATIC_DIR = Path(__file__).parent / "static"
_DEFAULT_CONFIG_PATH = Path("config/config.yaml")


class ScanRequest(BaseModel):
    target: str
    nuclei_enabled: bool = True


def _effective_settings(settings: Settings, nuclei_enabled: bool) -> Settings:
    """Copia settings con nuclei.enabled forzado según el checkbox de la UI,
    sin mutar el objeto Settings compartido por el resto de la app."""
    if nuclei_enabled == settings.app.nuclei.enabled:
        return settings
    effective = settings.model_copy(deep=True)
    effective.app.nuclei.enabled = nuclei_enabled
    return effective


def create_app(settings: Settings, config_path: Path = _DEFAULT_CONFIG_PATH) -> FastAPI:
    app = FastAPI(title="netreport")

    app.state.settings = settings
    app.state.config_path = config_path
    app.state.output_dir = Path(settings.app.renderer.output_dir)
    app.state.run_manager = WebRunManager()
    app.state.ws_connections = set()
    app.state.last_findings = []

    app.mount("/static", StaticFiles(directory=_STATIC_DIR), name="static")

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(_STATIC_DIR / "index.html")

    @app.get("/api/status")
    async def status() -> dict:
        run_manager: WebRunManager = app.state.run_manager
        return {"running": run_manager.is_running(), "target": run_manager.current_target}

    @app.post("/api/scan", status_code=202)
    async def start_scan(req: ScanRequest) -> dict:
        settings: Settings = app.state.settings
        if not settings.app.is_target_allowed(req.target):
            raise HTTPException(
                status_code=400,
                detail=f"'{req.target}' no está en allowed_targets de config.yaml.",
            )

        run_manager: WebRunManager = app.state.run_manager
        output_dir: Path = app.state.output_dir
        loop = asyncio.get_running_loop()
        reporter = WebSocketProgressReporter(loop, app.state.ws_connections)
        effective_settings = _effective_settings(settings, req.nuclei_enabled)
        started_at = datetime.now(UTC)

        task = await run_manager.start(req.target, effective_settings, output_dir, reporter)
        if task is None:
            raise HTTPException(status_code=409, detail="Ya hay un escaneo en curso.")

        def _on_done(finished_task: asyncio.Task, *, loop=loop) -> None:
            asyncio.run_coroutine_threadsafe(_broadcast_completion(finished_task), loop)

        async def _broadcast_completion(finished_task: asyncio.Task) -> None:
            try:
                paths = finished_task.result()
            except Exception as e:
                logger.exception("El pipeline falló durante un escaneo web")
                payload = {"type": "run_failed", "error": str(e)}
            else:
                files = {name: f"/api/download/{name}" for name in paths}
                payload = {"type": "run_complete", "ok": True, "files": files}

                json_path = next((p for name, p in paths.items() if name.endswith(".json")), None)
                if json_path is not None:
                    try:
                        exported = json.loads(json_path.read_text(encoding="utf-8"))
                        scan_result_json = exported.get("scan_result", {})
                        report_json = exported.get("report", {})

                        findings = extract_findings_summary(scan_result_json)
                        app.state.last_findings = findings
                        payload["findings"] = findings
                        payload["summary"] = extract_executive_summary(report_json)

                        entry = build_history_entry(
                            entry_id=make_history_id(started_at),
                            target=req.target,
                            started_at=started_at.isoformat(),
                            finished_at=datetime.now(UTC).isoformat(),
                            scan_result_json=scan_result_json,
                            report_json=report_json,
                            files=files,
                        )
                        write_history_entry(output_dir, entry)
                    except (OSError, json.JSONDecodeError):
                        logger.exception(
                            "No se pudo leer el .json exportado para historial/findings"
                        )
            dead = []
            for ws in list(app.state.ws_connections):
                try:
                    await ws.send_json(payload)
                except Exception:
                    dead.append(ws)
            for ws in dead:
                app.state.ws_connections.discard(ws)

        task.add_done_callback(_on_done)

        return {"status": "started"}

    @app.websocket("/ws")
    async def ws_endpoint(websocket: WebSocket) -> None:
        await websocket.accept()
        app.state.ws_connections.add(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            app.state.ws_connections.discard(websocket)

    @app.get("/api/download/{filename}")
    async def download(filename: str) -> FileResponse:
        if "/" in filename or "\\" in filename or filename in ("..", "."):
            raise HTTPException(status_code=404)
        output_dir: Path = app.state.output_dir
        candidate = (output_dir / filename).resolve()
        if output_dir.resolve() not in candidate.parents or not candidate.is_file():
            raise HTTPException(status_code=404)
        return FileResponse(candidate)

    @app.get("/api/history")
    async def history_list() -> list[dict]:
        return list_history(app.state.output_dir)

    @app.get("/api/history/{entry_id}")
    async def history_detail(entry_id: str) -> dict:
        entry = read_history_entry(app.state.output_dir, entry_id)
        if entry is None:
            raise HTTPException(status_code=404)
        return entry

    @app.get("/api/findings")
    async def findings() -> list[dict]:
        return app.state.last_findings

    @app.get("/api/config")
    async def get_config() -> dict:
        settings: Settings = app.state.settings
        return settings.app.model_dump(mode="json")

    @app.put("/api/config")
    async def put_config(update: ConfigUpdateRequest) -> dict:
        # Ver docstring de config_update.py: allowed_targets editable desde
        # aquí deja de ser una barrera fuera del alcance de la propia app.
        settings: Settings = app.state.settings
        new_app_config = apply_config_update(settings, update)
        settings.app = new_app_config
        persist_app_config(new_app_config, app.state.config_path)
        return new_app_config.model_dump(mode="json")

    return app


__all__ = ["create_app", "ScanRequest"]
