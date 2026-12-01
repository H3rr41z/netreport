import pytest
from fastapi.testclient import TestClient

from netreport.config import AppConfig, Secrets, Settings
from netreport.web.app import create_app
from netreport.web.history import (
    build_history_entry,
    list_history,
    read_history_entry,
    write_history_entry,
)


def _sample_entry(entry_id="2026-12-01T18-30-00", target="192.168.7.5"):
    return build_history_entry(
        entry_id=entry_id,
        target=target,
        started_at="2026-12-01T18:30:00+00:00",
        finished_at="2026-12-01T18:34:12+00:00",
        scan_result_json={
            "findings": [
                {"severity": "critical"},
                {"severity": "high"},
                {"severity": "high"},
            ]
        },
        report_json={"executive": {"overall_risk": "high"}, "generated_by": "groq"},
        files={"2026-12-01-ejecutivo.pdf": "/api/download/2026-12-01-ejecutivo.pdf"},
    )


def test_build_history_entry_counts_severities_from_findings():
    entry = _sample_entry()
    assert entry["severity_counts"] == {
        "critical": 1,
        "high": 2,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    assert entry["overall_risk"] == "high"
    assert entry["generated_by"] == "groq"


def test_write_and_list_history_roundtrip(tmp_path):
    entry = _sample_entry()
    write_history_entry(tmp_path, entry)

    entries = list_history(tmp_path)
    assert len(entries) == 1
    assert entries[0]["id"] == entry["id"]


def test_list_history_empty_when_no_history_dir(tmp_path):
    assert list_history(tmp_path) == []


def test_list_history_orders_most_recent_first(tmp_path):
    older = _sample_entry(entry_id="2026-12-01T10-00-00")
    older["started_at"] = "2026-12-01T10:00:00+00:00"
    newer = _sample_entry(entry_id="2026-12-01T20-00-00")
    newer["started_at"] = "2026-12-01T20:00:00+00:00"
    write_history_entry(tmp_path, older)
    write_history_entry(tmp_path, newer)

    entries = list_history(tmp_path)
    assert [e["id"] for e in entries] == [newer["id"], older["id"]]


def test_read_history_entry_returns_none_for_missing(tmp_path):
    assert read_history_entry(tmp_path, "no-existe") is None


@pytest.mark.parametrize(
    "entry_id",
    ["../../etc/passwd", "..", ".", "sub/archivo", "sub\\archivo"],
)
def test_read_history_entry_rejects_path_traversal(tmp_path, entry_id):
    assert read_history_entry(tmp_path, entry_id) is None


@pytest.fixture
def client(tmp_path):
    settings = Settings(
        app=AppConfig(allowed_targets=["192.168.7.5"], renderer={"output_dir": str(tmp_path)}),
        secrets=Secrets(),
    )
    app = create_app(settings, tmp_path / "config.yaml")
    return TestClient(app)


def test_history_endpoint_lists_entries(client, tmp_path):
    entry = _sample_entry()
    write_history_entry(tmp_path, entry)

    res = client.get("/api/history")
    assert res.status_code == 200
    assert len(res.json()) == 1
    assert res.json()[0]["id"] == entry["id"]


def test_history_detail_endpoint_returns_entry(client, tmp_path):
    entry = _sample_entry()
    write_history_entry(tmp_path, entry)

    res = client.get(f"/api/history/{entry['id']}")
    assert res.status_code == 200
    assert res.json()["target"] == "192.168.7.5"


def test_history_detail_endpoint_404_for_missing(client):
    res = client.get("/api/history/no-existe")
    assert res.status_code == 404


@pytest.mark.parametrize("entry_id", ["..%2F..%2Fetc%2Fpasswd", "sub/archivo"])
def test_history_detail_endpoint_rejects_traversal(client, entry_id):
    res = client.get(f"/api/history/{entry_id}")
    assert res.status_code == 404
