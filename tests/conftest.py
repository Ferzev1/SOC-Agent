"""Configuración común de pruebas: base de datos temporal, sin red y sin claves reales."""
import json

import pytest
from fastapi.testclient import TestClient

from backend.agents import collector as collector_module
from backend.api.main import app
from backend.models.database import init_db
from backend.scripts.create_admin import create_admin_user
from backend.services import http_utils, vuln_intel

ADMIN_USER, ADMIN_PASS = "soc_admin", "AdminPass#2026"

SECRET_ENV_VARS = [
    "VIRUSTOTAL_API_KEY",
    "ABUSEIPDB_API_KEY",
    "ALIENVAULT_OTX_API_KEY",
    "NVD_API_KEY",
    "LLM_API_KEY",
    "LLM_BASE_URL",
    "LLM_MODEL",
    "FP_ALLOWLIST_HOSTS",
    "FP_ALLOWLIST_DOMAINS",
    "CORS_ORIGINS",
    "LOGIN_MAX_ATTEMPTS",
    "MAX_IMPORT_FILE_BYTES",
    "MAX_IMPORT_FILE_SIZE_MB",
    "MAX_IMPORT_RECORDS",
    "CVE_INTEL_ENABLED",
]


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    db_file = tmp_path / "test_soc.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-jwt-secret-for-automated-suite")
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("TI_OFFLINE_MODE", "1")
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_MAX_RETRIES", "1")
    # Las claves de un .env local nunca deben usarse en las pruebas.
    for var in SECRET_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    collector_module.clear_cache()
    vuln_intel.clear_cache()
    http_utils.set_transport(None)
    init_db()
    yield
    http_utils.set_transport(None)


def login(client: TestClient, username: str, password: str):
    return client.post("/api/auth/login", json={"username": username, "password": password})


@pytest.fixture
def admin_client() -> TestClient:
    create_admin_user(ADMIN_USER, ADMIN_PASS, "Admin Principal")
    client = TestClient(app)
    assert login(client, ADMIN_USER, ADMIN_PASS).status_code == 200
    return client


@pytest.fixture
def analyst_client(admin_client) -> TestClient:
    res = admin_client.post(
        "/api/users",
        json={"username": "analista1", "full_name": "Analista SOC", "password": "AnalystPass#2026", "role": "analyst"},
    )
    assert res.status_code == 201
    client = TestClient(app)
    assert login(client, "analista1", "AnalystPass#2026").status_code == 200
    return client


def import_json(client: TestClient, alerts, name: str = "alerts.json"):
    resp = client.post(
        "/api/alerts/import",
        files={"file": (name, json.dumps(alerts).encode("utf-8"), "application/json")},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["alert_ids"]
