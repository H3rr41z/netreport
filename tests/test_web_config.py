import yaml
from fastapi.testclient import TestClient

from netreport.config import AppConfig, Secrets, Settings
from netreport.web.app import create_app
from netreport.web.config_update import ConfigUpdateRequest, apply_config_update, persist_app_config


def _settings(tmp_path):
    return Settings(
        app=AppConfig(
            allowed_targets=["192.168.7.5"],
            renderer={"output_dir": str(tmp_path)},
        ),
        secrets=Secrets(groq_api_key="should-never-leak"),
    )


def test_apply_config_update_only_touches_present_fields(tmp_path):
    settings = _settings(tmp_path)
    update = ConfigUpdateRequest(allowed_targets=["10.0.0.0/24"])

    new_config = apply_config_update(settings, update)

    assert new_config.allowed_targets == ["10.0.0.0/24"]
    # Resto de campos intactos (no se tocan si no vienen en la request).
    assert new_config.nuclei.severity == settings.app.nuclei.severity
    # El original no se muta.
    assert settings.app.allowed_targets == ["192.168.7.5"]


def test_apply_config_update_rejects_unknown_fields():
    import pydantic

    try:
        ConfigUpdateRequest(nmap_scans=[{"title": "x", "args": []}])
    except pydantic.ValidationError:
        pass
    else:
        raise AssertionError("ConfigUpdateRequest no debería aceptar campos fuera del subset editable")


def test_persist_app_config_writes_yaml_roundtrip(tmp_path):
    settings = _settings(tmp_path)
    update = ConfigUpdateRequest(allowed_targets=["10.0.0.0/24"], nuclei_rate_limit=10)
    new_config = apply_config_update(settings, update)

    config_path = tmp_path / "config.yaml"
    persist_app_config(new_config, config_path)

    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert data["allowed_targets"] == ["10.0.0.0/24"]
    assert data["nuclei"]["rate_limit"] == 10


def test_get_config_endpoint_never_leaks_secrets(tmp_path):
    settings = _settings(tmp_path)
    app = create_app(settings, tmp_path / "config.yaml")
    client = TestClient(app)

    res = client.get("/api/config")
    assert res.status_code == 200
    body_text = res.text
    assert "should-never-leak" not in body_text
    assert "secrets" not in res.json()


def test_put_config_endpoint_updates_and_persists(tmp_path):
    settings = _settings(tmp_path)
    config_path = tmp_path / "config.yaml"
    app = create_app(settings, config_path)
    client = TestClient(app)

    res = client.put("/api/config", json={"allowed_targets": ["10.0.0.0/24"]})
    assert res.status_code == 200
    assert res.json()["allowed_targets"] == ["10.0.0.0/24"]

    # Persistido a disco.
    data = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    assert data["allowed_targets"] == ["10.0.0.0/24"]

    # Aplicado en memoria: is_target_allowed ya refleja el nuevo valor sin
    # reiniciar el servidor.
    assert app.state.settings.app.is_target_allowed("10.0.0.5")
