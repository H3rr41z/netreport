import pytest
from fastapi.testclient import TestClient

from netreport.config import AppConfig, Secrets, Settings
from netreport.web.app import create_app


@pytest.fixture
def client(tmp_path):
    settings = Settings(
        app=AppConfig(allowed_targets=["192.168.7.5"], renderer={"output_dir": str(tmp_path)}),
        secrets=Secrets(),
    )
    app = create_app(settings)
    return TestClient(app)


def test_download_existing_file_returns_200(client, tmp_path):
    (tmp_path / "2026-12-01-ejecutivo.pdf").write_bytes(b"%PDF-fake-content")
    res = client.get("/api/download/2026-12-01-ejecutivo.pdf")
    assert res.status_code == 200
    assert res.content == b"%PDF-fake-content"


def test_download_missing_file_returns_404(client):
    res = client.get("/api/download/no-existe.pdf")
    assert res.status_code == 404


@pytest.mark.parametrize(
    "filename",
    [
        "../../etc/passwd",
        "..%2F..%2Fetc%2Fpasswd",
        "..",
        ".",
        "sub/archivo.pdf",
        "sub\\archivo.pdf",
    ],
)
def test_download_rejects_path_traversal_attempts(client, filename):
    res = client.get(f"/api/download/{filename}")
    assert res.status_code == 404
