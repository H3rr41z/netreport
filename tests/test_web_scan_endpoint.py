import pytest
from fastapi.testclient import TestClient

from netreport.config import AppConfig, Secrets, Settings
from netreport.web.app import create_app
from netreport.web.runner import WebRunManager


@pytest.fixture
def client(tmp_path):
    settings = Settings(
        app=AppConfig(allowed_targets=["192.168.7.5"], renderer={"output_dir": str(tmp_path)}),
        secrets=Secrets(),
    )
    app = create_app(settings)
    return TestClient(app), app


def test_scan_rejects_target_outside_allowed_targets(client, monkeypatch):
    test_client, app = client
    started = {"called": False}

    async def fake_start(*args, **kwargs):
        started["called"] = True
        return object()

    monkeypatch.setattr(WebRunManager, "start", fake_start)

    res = test_client.post("/api/scan", json={"target": "10.0.0.9", "nuclei_enabled": True})

    assert res.status_code == 400
    assert not started["called"]


def test_scan_rejects_second_concurrent_run(client, monkeypatch):
    test_client, app = client

    async def fake_start_busy(*args, **kwargs):
        return None  # ya hay un escaneo en curso

    monkeypatch.setattr(WebRunManager, "start", fake_start_busy)

    res = test_client.post("/api/scan", json={"target": "192.168.7.5", "nuclei_enabled": True})

    assert res.status_code == 409


def test_status_endpoint_reports_idle_by_default(client):
    test_client, app = client
    res = test_client.get("/api/status")
    assert res.status_code == 200
    assert res.json() == {"running": False, "target": None}
