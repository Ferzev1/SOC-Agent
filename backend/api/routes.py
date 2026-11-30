"""FastAPI REST API routes for SOC-Agent."""
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile

from backend.agents.orchestrator import Orchestrator
from backend.models.database import get_connection
from backend.models.schemas import (
    AlertStatusUpdate,
    BulkAnalyzeRequest,
    HumanDecisionRequest,
    LoginRequest,
    UserCreateRequest,
    UserUpdateRequest,
)
from backend.services.auth import (
    ACCESS_COOKIE_NAME,
    create_user_session,
    get_current_user,
    get_token_ttl_minutes,
    hash_password,
    require_roles,
    revoke_session,
    serialize_user,
    verify_password,
)
from backend.services.importer import (
    ALLOWED_EXTENSIONS,
    get_max_import_bytes,
    import_alerts,
    sanitize_filename,
)
from backend.services.report_generator import render_html_report, render_pdf_report

logger = logging.getLogger("soc_agent.api")

router = APIRouter(prefix="/api", tags=["SOC-Agent"])
orchestrator = Orchestrator()


@router.get("/health")
def health_check():
    return {"status": "ok", "service": "SOC-Agent"}


@router.post("/auth/login")
def login(body: LoginRequest, response: Response):
    with get_connection() as conn:
        user_row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (body.username.strip(),),
        ).fetchone()

    if not user_row or not verify_password(body.password, user_row["password_hash"]):
        raise HTTPException(status_code=401, detail="Credenciales inválidas.")

    if not bool(user_row["is_active"]):
        raise HTTPException(status_code=403, detail="La cuenta de usuario está deshabilitada.")

    token, _session_id, exp = create_user_session(
        user_id=user_row["id"],
        username=user_row["username"],
        role=user_row["role"],
    )

    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=get_token_ttl_minutes() * 60,
        path="/",
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": exp.isoformat(),
        "user": serialize_user(user_row),
    }


@router.post("/auth/logout")
def logout(response: Response, current_user: Dict = Depends(get_current_user)):
    revoke_session(current_user["session_id"])
    response.delete_cookie(key=ACCESS_COOKIE_NAME, path="/")
    return {"detail": "Sesión cerrada correctamente."}


@router.get("/auth/me")
def get_me(current_user: Dict = Depends(get_current_user)):
    user_data = {k: v for k, v in current_user.items() if k != "session_id"}
    return {"user": user_data}


@router.get("/users")
def list_users(_admin: Dict = Depends(require_roles("admin"))):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    return {"users": [serialize_user(r) for r in rows]}


@router.post("/users", status_code=201)
def create_user(body: UserCreateRequest, _admin: Dict = Depends(require_roles("admin"))):
    now = datetime.now(timezone.utc).isoformat()
    username = body.username.strip()
    pwd_hash = hash_password(body.password)

    with get_connection() as conn:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="El nombre de usuario ya existe.")
        cur = conn.execute(
            """
            INSERT INTO users (username, full_name, password_hash, role, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (username, body.full_name.strip(), pwd_hash, body.role, now, now),
        )
        created = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()

    return {"user": serialize_user(created)}


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    body: UserUpdateRequest,
    admin_user: Dict = Depends(require_roles("admin")),
):
    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        target = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Usuario no encontrado.")

        if user_id == admin_user["id"]:
            if body.is_active is False:
                raise HTTPException(status_code=400, detail="No puedes desactivar tu propia cuenta.")
            if body.role is not None and body.role != "admin":
                raise HTTPException(status_code=400, detail="No puedes quitarte el rol de administrador.")

        new_full_name = body.full_name.strip() if body.full_name is not None else target["full_name"]
        new_role = body.role if body.role is not None else target["role"]
        new_active = int(body.is_active) if body.is_active is not None else target["is_active"]
        new_hash = hash_password(body.password) if body.password is not None else target["password_hash"]

        conn.execute(
            """
            UPDATE users
            SET full_name = ?, role = ?, is_active = ?, password_hash = ?, updated_at = ?
            WHERE id = ?
            """,
            (new_full_name, new_role, new_active, new_hash, now, user_id),
        )
        if new_active == 0:
            conn.execute(
                "UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                (now, user_id),
            )
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    return {"user": serialize_user(updated)}


@router.delete("/users/{user_id}")
def delete_user(user_id: int, admin_user: Dict = Depends(require_roles("admin"))):
    if user_id == admin_user["id"]:
        raise HTTPException(status_code=400, detail="No puedes eliminar tu propia cuenta.")

    with get_connection() as conn:
        cur = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Usuario no encontrado.")
    return {"detail": "Usuario eliminado correctamente.", "user_id": user_id}


@router.post("/alerts/import")
async def upload_alerts(
    file: UploadFile = File(...),
    _user: Dict = Depends(require_roles("admin", "analyst")),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Falta el nombre del archivo.")

    safe_name = sanitize_filename(file.filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        logger.warning("Importación rechazada por extensión no permitida: %s", safe_name)
        raise HTTPException(
            status_code=400,
            detail="Extensión de archivo no permitida. Solo se admiten archivos .json o .csv.",
        )

    max_bytes = get_max_import_bytes()
    chunk_size = 64 * 1024
    chunks = []
    total_bytes = 0

    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            logger.warning("Importación rechazada por tamaño excedido (%s > %d bytes)", safe_name, max_bytes)
            raise HTTPException(
                status_code=413,
                detail=f"El archivo supera el tamaño máximo permitido ({max_bytes} bytes).",
            )
        chunks.append(chunk)

    content = b"".join(chunks)
    try:
        return import_alerts(safe_name, content)
    except ValueError as exc:
        logger.warning("Error de validación al importar %s: %s", safe_name, exc)
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        logger.exception("Error interno al importar el archivo %s", safe_name)
        raise HTTPException(status_code=500, detail="Error interno al procesar el archivo importado.")


@router.get("/alerts")
def list_alerts(
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    limit: int = Query(200, ge=1, le=1000),
    _user: Dict = Depends(require_roles("admin", "analyst")),
):
    clauses = []
    params = []
    if severity and severity != "all":
        clauses.append("severity = ?")
        params.append(severity.lower())
    if status and status != "all":
        clauses.append("status = ?")
        params.append(status.lower())
    if search:
        clauses.append("(title LIKE ? OR description LIKE ? OR hostname LIKE ? OR src_ip LIKE ? OR classification LIKE ?)")
        like = f"%{search}%"
        params.extend([like, like, like, like, like])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?"
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(sql, params).fetchall()
        return {"alerts": [dict(r) for r in rows]}


@router.get("/alerts/{alert_id}")
def get_alert_detail(
    alert_id: int,
    _user: Dict = Depends(require_roles("admin", "analyst")),
):
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alert not found.")
        alert = dict(row)
        try:
            alert["raw_data"] = json.loads(alert["raw_data"])
        except Exception:
            pass

        iocs = [dict(r) for r in conn.execute("SELECT * FROM iocs WHERE alert_id = ?", (alert_id,)).fetchall()]
        for i in iocs:
            try:
                i["details"] = json.loads(i["details"]) if i.get("details") else {}
            except Exception:
                i["details"] = {}

        recs = [
            dict(r)
            for r in conn.execute(
                """
                SELECT r.*,
                       COALESCE(hd.decision, 'pending') AS decision,
                       hd.analyst_username AS decided_by,
                       hd.comments AS decision_comments,
                       hd.decided_at AS decided_at
                FROM recommendations r
                LEFT JOIN human_decisions hd ON hd.recommendation_id = r.id
                WHERE r.alert_id = ?
                ORDER BY r.id ASC
                """,
                (alert_id,),
            ).fetchall()
        ]
        traces = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM agent_executions WHERE alert_id = ? ORDER BY id DESC, step_order ASC", (alert_id,)
            ).fetchall()
        ]
        for t in traces:
            try:
                t["output_json"] = json.loads(t["output_json"]) if t.get("output_json") else {}
            except Exception:
                t["output_json"] = {}

        # Extract evidences from latest AnalystAgent execution if present
        evidences = []
        for t in traces:
            if t["agent_name"] == "AnalystAgent" and isinstance(t.get("output_json"), dict):
                evidences = t["output_json"].get("evidences", [])
                break

        return {
            "alert": alert,
            "iocs": iocs,
            "recommendations": recs,
            "evidences": evidences,
            "agent_traces": traces,
        }


@router.get("/alerts/{alert_id}/report")
def download_alert_report(
    alert_id: int,
    format: str = Query("pdf"),
    _user: Dict = Depends(require_roles("admin", "analyst")),
):
    fmt = format.strip().lower()
    if fmt not in ("pdf", "html"):
        raise HTTPException(status_code=400, detail="Formato no soportado. Usa 'pdf' o 'html'.")

    detail = get_alert_detail(alert_id, _user=_user)
    if fmt == "html":
        html_body = render_html_report(detail)
        return Response(
            content=html_body,
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="reporte_alerta_{alert_id}.html"'},
        )

    pdf_bytes = render_pdf_report(detail)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="reporte_alerta_{alert_id}.pdf"'},
    )


@router.patch("/alerts/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    body: AlertStatusUpdate,
    _user: Dict = Depends(require_roles("admin", "analyst")),
):
    with get_connection() as conn:
        cur = conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (body.status, alert_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found.")
    return {"alert_id": alert_id, "status": body.status}


@router.post("/alerts/{alert_id}/analyze")
def analyze_single_alert(
    alert_id: int,
    _user: Dict = Depends(require_roles("admin", "analyst")),
):
    try:
        return orchestrator.analyze_alert(alert_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/alerts/analyze-bulk")
def analyze_bulk_alerts(
    body: BulkAnalyzeRequest,
    _user: Dict = Depends(require_roles("admin", "analyst")),
):
    return orchestrator.analyze_bulk(alert_ids=body.alert_ids, only_unanalyzed=body.only_unanalyzed)


@router.post("/alerts/{alert_id}/recommendations/{rec_id}/decision", status_code=201)
def record_human_decision(
    alert_id: int,
    rec_id: int,
    body: HumanDecisionRequest,
    current_user: Dict = Depends(require_roles("admin", "analyst")),
):
    comments = body.comments.strip() if body.comments else ""
    if body.decision == "rejected" and not comments:
        raise HTTPException(
            status_code=400,
            detail="Se requiere una justificación o comentario al rechazar una recomendación.",
        )

    now = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        rec = conn.execute(
            "SELECT id FROM recommendations WHERE id = ? AND alert_id = ?",
            (rec_id, alert_id),
        ).fetchone()
        if not rec:
            raise HTTPException(status_code=404, detail="Recomendación no encontrada para esta alerta.")

        existing = conn.execute(
            "SELECT id FROM human_decisions WHERE recommendation_id = ?",
            (rec_id,),
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=409,
                detail="Esta recomendación ya cuenta con una decisión humana registrada.",
            )

        cur = conn.execute(
            """
            INSERT INTO human_decisions (
                alert_id, recommendation_id, decision, user_id, analyst_username, comments, decided_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                rec_id,
                body.decision,
                current_user["id"],
                current_user["username"],
                comments or None,
                now,
            ),
        )
        decision_id = cur.lastrowid

    logger.info(
        "Auditoría RF-09: usuario=%s decisión=%s alerta=%d recomendacion=%d",
        current_user["username"],
        body.decision,
        alert_id,
        rec_id,
    )
    return {
        "id": decision_id,
        "alert_id": alert_id,
        "recommendation_id": rec_id,
        "decision": body.decision,
        "decided_by": current_user["username"],
        "comments": comments or None,
        "decided_at": now,
    }


@router.get("/dashboard/metrics")
def get_dashboard_metrics(_user: Dict = Depends(require_roles("admin", "analyst"))):
    with get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        analyzed = conn.execute("SELECT COUNT(*) FROM alerts WHERE analyzed_at IS NOT NULL").fetchone()[0]
        avg_risk = conn.execute("SELECT COALESCE(AVG(risk_score), 0) FROM alerts WHERE analyzed_at IS NOT NULL").fetchone()[0]
        avg_dur = conn.execute("SELECT COALESCE(AVG(analysis_duration_ms), 0) FROM alerts WHERE analyzed_at IS NOT NULL").fetchone()[0]
        avg_conf = conn.execute("SELECT COALESCE(AVG(confidence), 0) FROM alerts WHERE analyzed_at IS NOT NULL").fetchone()[0]

        sev_rows = conn.execute("SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity").fetchall()
        status_rows = conn.execute("SELECT status, COUNT(*) as cnt FROM alerts GROUP BY status").fetchall()
        class_rows = conn.execute(
            "SELECT COALESCE(classification, 'Unclassified') as label, COUNT(*) as cnt FROM alerts GROUP BY label ORDER BY cnt DESC LIMIT 6"
        ).fetchall()
        agent_perf = conn.execute(
            """
            SELECT agent_name,
                   COUNT(*) as executions,
                   ROUND(AVG(duration_ms), 1) as avg_duration_ms,
                   ROUND(AVG(quality_score) * 100, 1) as avg_quality_pct
            FROM agent_executions
            GROUP BY agent_name
            ORDER BY MIN(step_order)
            """
        ).fetchall()

        return {
            "summary": {
                "total_alerts": total,
                "analyzed_alerts": analyzed,
                "pending_alerts": total - analyzed,
                "avg_risk_score": round(avg_risk, 1),
                "avg_duration_ms": round(avg_dur, 1),
                "avg_confidence_pct": round(avg_conf * 100, 1),
            },
            "by_severity": {r["severity"]: r["cnt"] for r in sev_rows},
            "by_status": {r["status"]: r["cnt"] for r in status_rows},
            "top_classifications": [{"label": r["label"], "count": r["cnt"]} for r in class_rows],
            "agent_performance": [dict(r) for r in agent_perf],
        }


@router.get("/history")
def get_execution_history(
    limit: int = Query(100, ge=1, le=500),
    _user: Dict = Depends(require_roles("admin", "analyst")),
):
    with get_connection() as conn:
        batches = [
            dict(r) for r in conn.execute("SELECT * FROM import_batches ORDER BY created_at DESC LIMIT 50").fetchall()
        ]
        traces = [
            dict(r)
            for r in conn.execute(
                """
                SELECT e.id, e.alert_id, a.title as alert_title, e.batch_id, e.agent_name,
                       e.step_order, e.status, e.duration_ms, e.quality_score, e.summary, e.created_at
                FROM agent_executions e
                JOIN alerts a ON a.id = e.alert_id
                ORDER BY e.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        ]
        decisions = [
            dict(r)
            for r in conn.execute(
                """
                SELECT hd.id, hd.alert_id, a.title AS alert_title, hd.recommendation_id,
                       r.action_title, hd.decision, hd.analyst_username, hd.comments, hd.decided_at
                FROM human_decisions hd
                JOIN alerts a ON a.id = hd.alert_id
                JOIN recommendations r ON r.id = hd.recommendation_id
                ORDER BY hd.decided_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        ]
        return {"import_batches": batches, "agent_executions": traces, "human_decisions": decisions}
