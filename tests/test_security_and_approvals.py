"""Controles de seguridad y flujo de aprobación humana de recomendaciones (RF-09)."""
import json

import pytest
from fastapi.testclient import TestClient

from backend.api.main import app, create_app
from backend.models.database import get_connection
from backend.scripts.create_admin import create_admin_user

from conftest import ADMIN_PASS, ADMIN_USER, import_json, login

PHISHING_ALERT = {
    "id": "AP-1",
    "title": "Phishing Email with Malicious Link",
    "description": "User clicked https://evil-login.xyz/auth from 185.220.101.45",
    "source": "email-gateway",
    "severity": "high",
    "hostname": "WS-01",
    "username": "jdoe",
}


# ---------------------------------------------------------------- seguridad

def test_security_headers_present():
    resp = TestClient(app).get("/api/health")
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]
    assert resp.headers["cache-control"] == "no-store"


def test_login_lockout_after_repeated_failures(monkeypatch):
    monkeypatch.setenv("LOGIN_MAX_ATTEMPTS", "3")
    create_admin_user(ADMIN_USER, ADMIN_PASS)
    client = TestClient(app)
    for _ in range(3):
        assert login(client, ADMIN_USER, "incorrecta1").status_code == 401
    locked = login(client, ADMIN_USER, ADMIN_PASS)
    assert locked.status_code == 429
    assert "Demasiados intentos" in locked.json()["detail"]
    # Los usuarios inexistentes reciben la misma respuesta genérica
    assert login(client, "no_existe", "x").status_code == 401


def test_successful_login_resets_failed_attempts(monkeypatch):
    monkeypatch.setenv("LOGIN_MAX_ATTEMPTS", "3")
    create_admin_user(ADMIN_USER, ADMIN_PASS)
    client = TestClient(app)
    for _ in range(2):
        login(client, ADMIN_USER, "incorrecta1")
    assert login(client, ADMIN_USER, ADMIN_PASS).status_code == 200
    for _ in range(2):
        login(client, ADMIN_USER, "incorrecta1")
    assert login(client, ADMIN_USER, ADMIN_PASS).status_code == 200


def test_csrf_origin_check_on_cookie_requests(admin_client):
    bad = admin_client.post("/api/alerts/analyze-bulk", json={}, headers={"Origin": "https://evil.example.com"})
    assert bad.status_code == 403
    assert "CSRF" in bad.json()["detail"]
    ok = admin_client.post("/api/alerts/analyze-bulk", json={}, headers={"Origin": "http://testserver"})
    assert ok.status_code == 200


def test_production_requires_strong_jwt_secret(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("CORS_ORIGINS", "https://siem.empresa.com")
    monkeypatch.setenv("JWT_SECRET_KEY", "corta")
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        create_app()
    monkeypatch.setenv("JWT_SECRET_KEY", "x" * 40)
    prod = TestClient(create_app())
    assert prod.get("/docs").status_code in (404, 405)
    assert "strict-transport-security" in prod.get("/api/health").headers


def test_password_policy_and_session_revocation(admin_client):
    weak = admin_client.post("/api/users", json={
        "username": "debil", "full_name": "Débil", "password": "solo-letras", "role": "analyst"})
    assert weak.status_code == 422

    created = admin_client.post("/api/users", json={
        "username": "ana", "full_name": "Ana", "password": "AnaPass#2026", "role": "analyst"}).json()["user"]
    ana = TestClient(app)
    assert login(ana, "ana", "AnaPass#2026").status_code == 200
    assert admin_client.patch(f"/api/users/{created['id']}", json={"password": "NuevaPass#2027"}).status_code == 200
    assert ana.get("/api/alerts").status_code == 401  # sesión revocada al cambiar la contraseña


def test_user_with_decisions_cannot_be_deleted(admin_client, analyst_client):
    alert_id = import_json(analyst_client, [PHISHING_ALERT])[0]
    analyst_client.post(f"/api/alerts/{alert_id}/analyze")
    rec = analyst_client.get(f"/api/alerts/{alert_id}").json()["recommendations"][-1]
    assert analyst_client.post(f"/api/alerts/{alert_id}/recommendations/{rec['id']}/decision",
                               json={"decision": "approved", "comments": "OK"}).status_code == 201

    users = admin_client.get("/api/users").json()["users"]
    analyst_id = next(u["id"] for u in users if u["username"] == "analista1")
    resp = admin_client.delete(f"/api/users/{analyst_id}")
    assert resp.status_code == 409
    assert "desactívalo" in resp.json()["detail"]


def test_audit_log_records_sensitive_actions(admin_client, analyst_client):
    login(TestClient(app), ADMIN_USER, "incorrecta1")
    alert_id = import_json(analyst_client, [PHISHING_ALERT])[0]
    analyst_client.post(f"/api/alerts/{alert_id}/analyze")

    admin_history = admin_client.get("/api/history").json()
    actions = {a["action"] for a in admin_history["audit_log"]}
    assert {"login_success", "login_failed", "user_created", "alerts_imported", "alert_analyzed"} <= actions
    assert all("Pass#2026" not in json.dumps(a) for a in admin_history["audit_log"])
    # Los analistas no ven la auditoría
    assert analyst_client.get("/api/history").json()["audit_log"] == []


def test_system_status_never_exposes_keys(admin_client, monkeypatch):
    monkeypatch.delenv("TI_OFFLINE_MODE")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-super-secreta-123")
    monkeypatch.setenv("LLM_API_KEY", "sk-super-secreta-456")
    resp = admin_client.get("/api/system/status")
    assert resp.status_code == 200
    body = resp.json()
    assert body["llm"]["enabled"] is True and body["llm"]["api_key_configured"] is True
    assert next(p for p in body["threat_intel"] if p["name"] == "VirusTotal")["mode"] == "live"
    assert "super-secreta" not in resp.text


def test_llm_check_is_admin_only(admin_client, analyst_client):
    assert analyst_client.post("/api/system/llm-check").status_code == 403
    result = admin_client.post("/api/system/llm-check").json()
    assert result["ok"] is False and result["enabled"] is False


def test_import_record_limit_and_cve_field(admin_client, monkeypatch):
    monkeypatch.setenv("MAX_IMPORT_RECORDS", "2")
    too_many = admin_client.post("/api/alerts/import", files={
        "file": ("many.json", json.dumps([{"title": f"a{i}"} for i in range(3)]).encode(), "application/json")})
    assert too_many.status_code == 400
    assert "máximo" in too_many.json()["detail"]

    alert_id = import_json(admin_client, [{"title": "Vuln", "cve_id": "CVE-2024-3400", "severity": "high"}])[0]
    alert = admin_client.get(f"/api/alerts/{alert_id}").json()["alert"]
    assert alert["cve"] == "CVE-2024-3400"
    assert alert["original_severity"] == "high"


# ---------------------------------------------------------------- aprobación humana

def _analyzed_alert(client, alert=PHISHING_ALERT):
    alert_id = import_json(client, [alert])[0]
    assert client.post(f"/api/alerts/{alert_id}/analyze").status_code == 200
    return alert_id


def test_recommendations_have_rationale_and_require_approval(admin_client):
    alert_id = _analyzed_alert(admin_client)
    detail = admin_client.get(f"/api/alerts/{alert_id}").json()
    assert detail["approval_progress"]["pending"] == len(detail["recommendations"]) >= 2
    for rec in detail["recommendations"]:
        assert rec["requires_approval"] is True
        assert rec["rationale"]
        assert rec["impact"] in ("bajo", "medio", "alto")
        assert rec["automated_note"].startswith("Solo asesoramiento")


def test_approval_queue_and_decision_flow(admin_client):
    alert_id = _analyzed_alert(admin_client)
    queue = admin_client.get("/api/recommendations?status=pending").json()
    assert queue["counts"]["pending"] == len(queue["recommendations"]) >= 2
    rec = queue["recommendations"][0]
    assert rec["alert_id"] == alert_id and rec["alert_title"] == PHISHING_ALERT["title"]

    approved = admin_client.post(f"/api/alerts/{alert_id}/recommendations/{rec['id']}/decision",
                                 json={"decision": "approved", "comments": "Autorizado por el SOC"})
    assert approved.status_code == 201
    assert approved.json()["executed"] is False

    after = admin_client.get("/api/recommendations?status=pending").json()
    assert after["counts"]["pending"] == queue["counts"]["pending"] - 1
    assert admin_client.get("/api/recommendations?status=approved").json()["counts"]["approved"] == 1
    progress = admin_client.get(f"/api/alerts/{alert_id}").json()["approval_progress"]
    assert progress["approved"] == 1 and progress["decided"] == 1


def test_containment_approval_requires_comment(admin_client):
    critical = {**PHISHING_ALERT, "severity": "critical", "description": "ransomware payload malicioso"}
    alert_id = _analyzed_alert(admin_client, critical)
    recs = admin_client.get(f"/api/alerts/{alert_id}").json()["recommendations"]
    containment = next(r for r in recs if r["category"] == "Contención")
    url = f"/api/alerts/{alert_id}/recommendations/{containment['id']}/decision"
    assert admin_client.post(url, json={"decision": "approved"}).status_code == 400
    assert admin_client.post(url, json={"decision": "approved", "comments": "Aprobado por guardia"}).status_code == 201


def test_reanalysis_preserves_decisions_and_supersedes_changed_recommendations(admin_client):
    alert_id = _analyzed_alert(admin_client)
    recs = admin_client.get(f"/api/alerts/{alert_id}").json()["recommendations"]
    phishing = next(r for r in recs if r["category"] == "Seguridad de identidad")
    admin_client.post(f"/api/alerts/{alert_id}/recommendations/{phishing['id']}/decision",
                      json={"decision": "approved", "comments": "Revocar sesiones"})

    # Reanálisis idéntico: la recomendación y su decisión se conservan
    admin_client.post(f"/api/alerts/{alert_id}/analyze")
    detail = admin_client.get(f"/api/alerts/{alert_id}").json()
    kept = next(r for r in detail["recommendations"] if r["id"] == phishing["id"])
    assert kept["decision"] == "approved"
    assert detail["superseded_recommendations"] == []

    # Cambia el contexto (otro usuario): la recomendación anterior queda sustituida, no borrada
    with get_connection() as conn:
        conn.execute("UPDATE alerts SET username = 'otro.usuario' WHERE id = ?", (alert_id,))
    admin_client.post(f"/api/alerts/{alert_id}/analyze")
    detail = admin_client.get(f"/api/alerts/{alert_id}").json()
    old = next(r for r in detail["superseded_recommendations"] if r["id"] == phishing["id"])
    assert old["decision"] == "approved"
    new = next(r for r in detail["recommendations"] if r["category"] == "Seguridad de identidad")
    assert new["decision"] == "pending" and "otro.usuario" in new["description"]

    # No se puede decidir sobre una recomendación sustituida; el historial conserva la decisión
    late = admin_client.post(f"/api/alerts/{alert_id}/recommendations/{phishing['id']}/decision",
                             json={"decision": "rejected", "comments": "tarde"})
    assert late.status_code == 409
    assert len(admin_client.get("/api/history").json()["human_decisions"]) == 1


def test_summary_report_html_and_pdf(admin_client):
    _analyzed_alert(admin_client)
    html = admin_client.get("/api/reports/summary?format=html")
    assert html.status_code == 200
    assert "Reporte Resumen del Análisis Multiagente" in html.text
    assert "Agente Orquestador" in html.text
    pdf = admin_client.get("/api/reports/summary?format=pdf")
    assert pdf.content.startswith(b"%PDF-1.4") and pdf.content.rstrip().endswith(b"%%EOF")
    assert admin_client.get("/api/reports/summary?format=xml").status_code == 400
