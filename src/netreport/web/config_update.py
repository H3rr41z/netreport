"""Edición de config.yaml desde la GUI web.

ADVERTENCIA DE SEGURIDAD: allowed_targets es editable desde esta misma web
por decisión explícita del usuario - esto significa que la allowlist ya NO
es una barrera fuera del alcance de la propia aplicación: cualquiera con
acceso a esta página puede autorizarse a sí mismo cualquier IP. Aceptable
para uso personal en 127.0.0.1; NO exponer este servidor con --host
0.0.0.0 sin añadir autenticación.

Reescribe config.yaml por completo al guardar (pydantic model_dump +
yaml.safe_dump): no preserva comentarios ni el formato original del
archivo. Aceptado conscientemente - un parser YAML que preserve
comentarios sería sobre-ingeniería para una config tan simple."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict

from netreport.config import AppConfig, Settings


class ConfigUpdateRequest(BaseModel):
    """Único subconjunto de AppConfig editable desde la web. Deliberadamente
    NO incluye nmap.scans (comandos ejecutados) ni ningún otro campo: ese
    tipo de cambio queda fuera de la v2, requeriría más revisión.
    extra="forbid": un intento de colar un campo fuera de este subset (p.ej.
    nmap_scans) debe fallar con 422, no ser ignorado en silencio."""

    model_config = ConfigDict(extra="forbid")

    allowed_targets: list[str] | None = None
    nuclei_severity: list[str] | None = None
    nuclei_rate_limit: int | None = None
    summarizer_provider_order: list[str] | None = None


def apply_config_update(settings: Settings, update: ConfigUpdateRequest) -> AppConfig:
    """Aplica los campos presentes en `update` sobre una copia de
    settings.app, sin mutar el objeto compartido salvo que el llamador
    reasigne el resultado (ver app.py)."""
    app_config = settings.app.model_copy(deep=True)

    if update.allowed_targets is not None:
        app_config.allowed_targets = update.allowed_targets
    if update.nuclei_severity is not None:
        app_config.nuclei.severity = update.nuclei_severity
    if update.nuclei_rate_limit is not None:
        app_config.nuclei.rate_limit = update.nuclei_rate_limit
    if update.summarizer_provider_order is not None:
        app_config.summarizer.provider_order = update.summarizer_provider_order

    return app_config


def persist_app_config(app_config: AppConfig, config_path: Path) -> None:
    """Reescribe config.yaml con el AppConfig completo (nunca Settings
    completo: los secretos nunca pasan por aquí, viven solo en .env)."""
    config_path.parent.mkdir(parents=True, exist_ok=True)
    data = app_config.model_dump(mode="json")
    config_path.write_text(
        yaml.safe_dump(data, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )
