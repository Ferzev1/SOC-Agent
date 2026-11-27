"""Automated tests for SOC-Agent import, multi-agent triage, and API endpoints."""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.api.main import app
from backend.models.database import init_db


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    db_file = tmp_path / "test_soc.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    init_db()
    yield


def test_import_and_multiagent_triage():
    client = TestClient(app)

    sample = [
        {
            "id": "T-1",
            "title": "Phishing Email with Malicious Link",
            "description": "User clicked https://evil-login.xyz/auth from 185.220.101.45",
            "source": "email-gateway",
            "severity": "high",
            "hostname": "WS-01",
            "username": "jdoe",
        },
        {
            "id": "T-2",
            "title": "Routine DNS Lookup",
            "description": "Normal internal query",
            "source": "dns",
            "severity": "info",
            "hostname": "WS-02",
        },
    ]

    resp = client.post(
        "/api/alerts/import",
        files={"file": ("alerts.json", json.dumps(sample).encode("utf-8"), "application/json")},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["imported_count"] == 2
    first_id = data["alert_ids"][0]

    # Individual analysis
    res_one = client.post(f"/api/alerts/{first_id}/analyze")
    assert res_one.status_code == 200
    body = res_one.json()
    assert 0 <= body["risk_score"] <= 100
    assert body["priority"] in ("P1", "P2", "P3", "P4")

    # Detail check: IoCs, evidences, recommendations, and 4 agent traces
    detail = client.get(f"/api/alerts/{first_id}").json()
    assert len(detail["iocs"]) >= 1
    assert len(detail["evidences"]) >= 1
    assert len(detail["recommendations"]) >= 1
    assert len(detail["agent_traces"]) == 4

    # Bulk analysis for remaining unanalyzed alerts
    bulk = client.post("/api/alerts/analyze-bulk", json={"only_unanalyzed": True}).json()
    assert bulk["analyzed_count"] == 1

    # Dashboard metrics
    metrics = client.get("/api/dashboard/metrics").json()
    assert metrics["summary"]["total_alerts"] == 2
    assert metrics["summary"]["analyzed_alerts"] == 2
    assert len(metrics["agent_performance"]) == 4

    # Status update
    patch = client.patch(f"/api/alerts/{first_id}/status", json={"status": "resolved"})
    assert patch.status_code == 200
    assert patch.json()["status"] == "resolved"
