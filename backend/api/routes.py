"""FastAPI REST API routes for SOC-Agent."""
import json
import logging
import math
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile

from backend.agents.orchestrator import Orchestrator
from backend.models.database import get_connection
from backend.models.schemas import (
    AlertStatusUpdate,
    BulkAnalyzeRequest,
    HumanDecisionRequest,
    LoginRequest,
    RegisterRequest,
    UserCreateRequest,
    UserUpdateRequest,
)
from backend.services.audit import ACTION_LABELS, record_audit
from backend.services.auth import (
    ACCESS_COOKIE_NAME,
    create_user_session,
    get_client_ip,
    get_current_user,
    get_token_ttl_minutes,
    hash_password,
    is_login_locked,
    is_production,
    record_login_attempt,
    require_roles,
    revoke_session,
    revoke_user_sessions,
    serialize_user,
    verify_password,
    verify_password_dummy,
)
from backend.services.http_utils import env_flag, is_offline_mode
from backend.services.importer import (
    ALLOWED_EXTENSIONS,
    get_max_import_bytes,
    import_alerts,
    sanitize_filename,
)
from backend.services.llm_client import check_llm_connection, public_llm_config
from backend.services.report_generator import (
    render_html_report,
    render_pdf_report,
    render_summary_html,
    render_summary_pdf,
)

logger = logging.getLogger("soc_agent.api")

router = APIRouter(prefix="/api", tags=["SOC-Agent"])
orchestrator = Orchestrator()

ANY_ROLE = ("admin", "analyst")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _loads(raw: Optional[str], default: Any) -> Any:
    try:
        return json.loads(raw) if raw else default
    except (TypeError, ValueError):
        return default


@router.get("/health")
def health_check():
    return {"status": "ok", "service": "SOC-Agent"}


# ====================================================================== autenticación

@router.post("/auth/login")
def login(body: LoginRequest, request: Request, response: Response):
    username = body.username.strip()
    ip = get_client_ip(request)

    locked_minutes = is_login_locked(username)
    if locked_minutes:
        record_audit(username, "login_locked", username, {"minutes": locked_minutes}, ip)
        raise HTTPException(
            status_code=429,
            detail=f"Demasiados intentos fallidos. Intenta nuevamente en {locked_minutes} minuto(s).",
        )

    with get_connection() as conn:
        user_row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if not user_row:
        verify_password_dummy(body.password)
        valid = False
    else:
        valid = verify_password(body.password, user_row["password_hash"])

    if not valid:
        record_login_attempt(username, ip, success=False)
        record_audit(username, "login_failed", username, None, ip)
        raise HTTPException(status_code=401, detail="Credenciales inválidas.")

    if not bool(user_row["is_active"]):
        raise HTTPException(status_code=403, detail="La cuenta de usuario está deshabilitada.")

    record_login_attempt(username, ip, success=True)
    token, _session_id, exp = create_user_session(
        user_id=user_row["id"], username=user_row["username"], role=user_row["role"]
    )
    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=is_production(),
        samesite="strict" if is_production() else "lax",
        max_age=get_token_ttl_minutes() * 60,
        path="/",
    )
    record_audit(user_row["username"], "login_success", user_row["username"], None, ip)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": exp.isoformat(),
        "user": serialize_user(user_row),
    }


@router.post("/auth/logout")
def logout(request: Request, response: Response, current_user: Dict = Depends(get_current_user)):
    revoke_session(current_user["session_id"])
    response.delete_cookie(key=ACCESS_COOKIE_NAME, path="/")
    record_audit(current_user["username"], "logout", None, None, get_client_ip(request))
    return {"detail": "Sesión cerrada correctamente."}


@router.get("/auth/me")
def get_me(current_user: Dict = Depends(get_current_user)):
    return {"user": {k: v for k, v in current_user.items() if k != "session_id"}}


@router.post("/auth/register", status_code=201)
def register_analyst(body: RegisterRequest, request: Request):
    """Registro público desde la pantalla de acceso: crea siempre una cuenta con rol 'analyst'."""
    now = _now()
    username = body.username.strip()
    pwd_hash = hash_password(body.password)

    with get_connection() as conn:
        if conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
            raise HTTPException(status_code=409, detail="El nombre de usuario ya existe.")
        cur = conn.execute(
            """
            INSERT INTO users (username, full_name, password_hash, role, is_active, created_at, updated_at)
            VALUES (?, ?, ?, 'analyst', 1, ?, ?)
            """,
            (username, body.full_name.strip(), pwd_hash, now, now),
        )
        created = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()

    record_audit(username, "user_registered", username, {"role": "analyst"}, get_client_ip(request))
    return {
        "user": serialize_user(created),
        "detail": "Cuenta de analista creada correctamente. Ya puedes iniciar sesión.",
    }


# ====================================================================== usuarios

@router.get("/users")
def list_users(_admin: Dict = Depends(require_roles("admin"))):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    return {"users": [serialize_user(r) for r in rows]}


@router.post("/users", status_code=201)
def create_user(body: UserCreateRequest, request: Request, admin: Dict = Depends(require_roles("admin"))):
    now = _now()
    username = body.username.strip()
    pwd_hash = hash_password(body.password)

    with get_connection() as conn:
        if conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
            raise HTTPException(status_code=409, detail="El nombre de usuario ya existe.")
        cur = conn.execute(
            """
            INSERT INTO users (username, full_name, password_hash, role, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
            """,
            (username, body.full_name.strip(), pwd_hash, body.role, now, now),
        )
        created = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()

    record_audit(admin["username"], "user_created", username, {"role": body.role}, get_client_ip(request))
    return {"user": serialize_user(created)}


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    body: UserUpdateRequest,
    request: Request,
    admin_user: Dict = Depends(require_roles("admin")),
):
    now = _now()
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
            UPDATE users SET full_name = ?, role = ?, is_active = ?, password_hash = ?, updated_at = ?
            WHERE id = ?
            """,
            (new_full_name, new_role, new_active, new_hash, now, user_id),
        )
        updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    # Desactivar, cambiar rol o cambiar contraseña invalida las sesiones abiertas del usuario.
    if new_active == 0 or body.password is not None or new_role != target["role"]:
        keep = admin_user["session_id"] if user_id == admin_user["id"] else None
        revoke_user_sessions(user_id, except_session=keep)

    changes = {k: v for k, v in {
        "role": body.role, "is_active": body.is_active, "full_name": body.full_name,
        "password_changed": True if body.password is not None else None,
    }.items() if v is not None}
    record_audit(admin_user["username"], "user_updated", target["username"], changes, get_client_ip(request))
    return {"user": serialize_user(updated)}


@router.delete("/users/{user_id}")
def delete_user(user_id: int, request: Request, admin_user: Dict = Depends(require_roles("admin"))):
    if user_id == admin_user["id"]:
        raise HTTPException(status_code=400, detail="No puedes eliminar tu propia cuenta.")

    with get_connection() as conn:
        target = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
        if not target:
            raise HTTPException(status_code=404, detail="Usuario no encontrado.")
        decisions = conn.execute("SELECT COUNT(*) FROM human_decisions WHERE user_id = ?", (user_id,)).fetchone()[0]
        if decisions:
            # Borrar al usuario eliminaría en cascada sus decisiones y rompería la auditoría.
            raise HTTPException(
                status_code=409,
                detail=f"El usuario tiene {decisions} decisión(es) registradas; desactívalo en lugar de eliminarlo.",
            )
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))

    record_audit(admin_user["username"], "user_deleted", target["username"], None, get_client_ip(request))
    return {"detail": "Usuario eliminado correctamente.", "user_id": user_id}


# ====================================================================== alertas

@router.post("/alerts/import")
async def upload_alerts(
    request: Request,
    file: UploadFile = File(...),
    user: Dict = Depends(require_roles(*ANY_ROLE)),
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
    chunks, total_bytes = [], 0
    while True:
        chunk = await file.read(64 * 1024)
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

    try:
        result = import_alerts(safe_name, b"".join(chunks))
    except ValueError as exc:
        logger.warning("Error de validación al importar %s: %s", safe_name, exc)
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        logger.exception("Error interno al importar el archivo %s", safe_name)
        raise HTTPException(status_code=500, detail="Error interno al procesar el archivo importado.")

    record_audit(user["username"], "alerts_imported", result["batch_id"],
                 {"filename": result["filename"], "count": result["imported_count"]}, get_client_ip(request))
    return result


@router.get("/alerts")
def list_alerts(
    severity: Optional[str] = Query(None, max_length=20),
    status: Optional[str] = Query(None, max_length=20),
    verdict: Optional[str] = Query(None, max_length=60),
    search: Optional[str] = Query(None, max_length=120),
    limit: int = Query(200, ge=1, le=1000),
    _user: Dict = Depends(require_roles(*ANY_ROLE)),
):
    clauses, params = [], []
    if severity and severity != "all":
        clauses.append("severity = ?")
        params.append(severity.lower())
    if status and status != "all":
        clauses.append("status = ?")
        params.append(status.lower())
    if verdict and verdict != "all":
        clauses.append("verdict = ?")
        params.append(verdict)
    if search:
        escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped}%"
        clauses.append(
            "(title LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' OR hostname LIKE ? ESCAPE '\\' "
            "OR src_ip LIKE ? ESCAPE '\\' OR classification LIKE ? ESCAPE '\\' OR cve LIKE ? ESCAPE '\\')"
        )
        params.extend([like] * 6)

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with get_connection() as conn:
        rows = conn.execute(f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?", params).fetchall()
        return {"alerts": [dict(r) for r in rows]}


def build_alert_detail(conn: sqlite3.Connection, alert_id: int) -> Dict[str, Any]:
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Alerta no encontrada.")
    alert = dict(row)
    alert["raw_data"] = _loads(alert["raw_data"], alert["raw_data"])

    iocs = [dict(r) for r in conn.execute("SELECT * FROM iocs WHERE alert_id = ?", (alert_id,)).fetchall()]
    for i in iocs:
        i["details"] = _loads(i.get("details"), {})

    cves = [dict(r) for r in conn.execute("SELECT * FROM cve_intel WHERE alert_id = ? ORDER BY id", (alert_id,)).fetchall()]
    for c in cves:
        c["details"] = _loads(c.get("details"), {})
        c["kev"] = bool(c.get("kev"))

    rec_sql = """
        SELECT r.*,
               COALESCE(hd.decision, 'pending') AS decision,
               hd.analyst_username AS decided_by,
               hd.comments AS decision_comments,
               hd.decided_at AS decided_at
        FROM recommendations r
        LEFT JOIN human_decisions hd ON hd.recommendation_id = r.id
        WHERE r.alert_id = ? AND r.superseded_at IS {} NULL
        ORDER BY r.id ASC
    """
    recs = [dict(r) for r in conn.execute(rec_sql.format(""), (alert_id,)).fetchall()]
    superseded = [dict(r) for r in conn.execute(rec_sql.format("NOT"), (alert_id,)).fetchall()]
    for r in recs + superseded:
        r["requires_approval"] = bool(r.get("requires_approval", 1))

    run_id = alert.get("last_run_id")
    if not run_id:
        latest = conn.execute(
            "SELECT run_id FROM agent_executions WHERE alert_id = ? ORDER BY id DESC LIMIT 1", (alert_id,)
        ).fetchone()
        run_id = latest["run_id"] if latest else None

    if run_id:
        trace_rows = conn.execute(
            "SELECT * FROM agent_executions WHERE alert_id = ? AND run_id = ? ORDER BY step_order ASC",
            (alert_id, run_id),
        ).fetchall()
    else:
        # Trazas antiguas sin run_id: se toma el último bloque de ejecuciones.
        trace_rows = conn.execute(
            "SELECT * FROM agent_executions WHERE alert_id = ? ORDER BY id DESC LIMIT 4", (alert_id,)
        ).fetchall()[::-1]
    traces = [dict(t) for t in trace_rows]
    for t in traces:
        t["output_json"] = _loads(t.get("output_json"), {})

    runs = [dict(r) for r in conn.execute(
        """
        SELECT run_id, MIN(created_at) AS created_at, COUNT(*) AS agents,
               SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
               MAX(CASE WHEN agent_name = 'OrchestratorAgent' THEN duration_ms END) AS total_duration_ms
        FROM agent_executions WHERE alert_id = ? AND run_id IS NOT NULL
        GROUP BY run_id ORDER BY MIN(id) DESC LIMIT 10
        """,
        (alert_id,),
    ).fetchall()]

    analyst = next((t["output_json"] for t in traces if t["agent_name"] == "AnalystAgent"), {}) or {}
    prioritizer = next((t["output_json"] for t in traces if t["agent_name"] == "PrioritizerAgent"), {}) or {}
    decided = sum(1 for r in recs if r["decision"] != "pending")

    return {
        "alert": alert,
        "iocs": iocs,
        "cves": cves,
        "recommendations": recs,
        "superseded_recommendations": superseded,
        "approval_progress": {
            "total": len(recs),
            "decided": decided,
            "pending": len(recs) - decided,
            "approved": sum(1 for r in recs if r["decision"] == "approved"),
            "rejected": sum(1 for r in recs if r["decision"] == "rejected"),
        },
        "evidences": analyst.get("evidences", []),
        "analysis": {
            "verdict": analyst.get("verdict"),
            "rationale": analyst.get("rationale"),
            "summary": analyst.get("summary"),
            "missing_data": analyst.get("missing_data", []),
            "analysis_method": analyst.get("analysis_method"),
            "llm_provider": analyst.get("llm_provider"),
            "llm_model": analyst.get("llm_model"),
            "fallback_reason": analyst.get("fallback_reason"),
            "guardrail_notes": analyst.get("guardrail_notes", []),
            "confidence_justification": analyst.get("confidence_justification"),
            "false_positive": analyst.get("false_positive"),
            "score_breakdown": prioritizer.get("score_breakdown", []),
        },
        "agent_traces": traces,
        "analysis_runs": runs,
    }


@router.get("/alerts/{alert_id}")
def get_alert_detail(alert_id: int, _user: Dict = Depends(require_roles(*ANY_ROLE))):
    with get_connection() as conn:
        return build_alert_detail(conn, alert_id)


@router.get("/alerts/{alert_id}/report")
def download_alert_report(
    alert_id: int,
    request: Request,
    format: str = Query("pdf", max_length=10),
    user: Dict = Depends(require_roles(*ANY_ROLE)),
):
    fmt = format.strip().lower()
    if fmt not in ("pdf", "html"):
        raise HTTPException(status_code=400, detail="Formato no soportado. Usa 'pdf' o 'html'.")

    with get_connection() as conn:
        detail = build_alert_detail(conn, alert_id)
    record_audit(user["username"], "report_downloaded", f"alerta #{alert_id}", {"format": fmt}, get_client_ip(request))

    if fmt == "html":
        return Response(
            content=render_html_report(detail, generated_by=user["username"]),
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="reporte_alerta_{alert_id}.html"'},
        )
    return Response(
        content=render_pdf_report(detail, generated_by=user["username"]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="reporte_alerta_{alert_id}.pdf"'},
    )


@router.patch("/alerts/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    body: AlertStatusUpdate,
    request: Request,
    user: Dict = Depends(require_roles(*ANY_ROLE)),
):
    with get_connection() as conn:
        row = conn.execute("SELECT status FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Alerta no encontrada.")
        conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (body.status, alert_id))

    record_audit(user["username"], "alert_status_changed", f"alerta #{alert_id}",
                 {"from": row["status"], "to": body.status, "comments": (body.comments or "").strip() or None},
                 get_client_ip(request))
    return {"alert_id": alert_id, "status": body.status}


@router.post("/alerts/{alert_id}/analyze")
def analyze_single_alert(alert_id: int, request: Request, user: Dict = Depends(require_roles(*ANY_ROLE))):
    try:
        result = orchestrator.analyze_alert(alert_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit(user["username"], "alert_analyzed", f"alerta #{alert_id}",
                 {"run_id": result["run_id"], "method": result.get("analysis_method")}, get_client_ip(request))
    return result


@router.post("/alerts/analyze-bulk")
def analyze_bulk_alerts(body: BulkAnalyzeRequest, request: Request, user: Dict = Depends(require_roles(*ANY_ROLE))):
    result = orchestrator.analyze_bulk(alert_ids=body.alert_ids, only_unanalyzed=body.only_unanalyzed)
    record_audit(user["username"], "bulk_analysis", result["batch_id"],
                 {"count": result["analyzed_count"], "duration_ms": result["total_duration_ms"]}, get_client_ip(request))
    return result


# ====================================================================== aprobación humana (RF-09)

@router.get("/recommendations")
def list_recommendations(
    status: str = Query("pending", pattern="^(pending|approved|rejected|all)$"),
    limit: int = Query(200, ge=1, le=1000),
    _user: Dict = Depends(require_roles(*ANY_ROLE)),
):
    """Cola de aprobación: recomendaciones vigentes con su alerta y su decisión."""
    clause = {
        "pending": "AND hd.id IS NULL",
        "approved": "AND hd.decision = 'approved'",
        "rejected": "AND hd.decision = 'rejected'",
        "all": "",
    }[status]
    with get_connection() as conn:
        rows = conn.execute(
            f"""
            SELECT r.id, r.alert_id, r.action_title, r.category, r.urgency, r.description,
                   r.automated_note, r.rationale, r.impact, r.created_at,
                   a.title AS alert_title, a.priority, a.risk_score, a.severity, a.verdict, a.hostname,
                   COALESCE(hd.decision, 'pending') AS decision, hd.analyst_username AS decided_by,
                   hd.comments AS decision_comments, hd.decided_at
            FROM recommendations r
            JOIN alerts a ON a.id = r.alert_id
            LEFT JOIN human_decisions hd ON hd.recommendation_id = r.id
            WHERE r.superseded_at IS NULL {clause}
            ORDER BY CASE a.priority WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 ELSE 4 END,
                     CASE r.urgency WHEN 'Inmediata' THEN 1 WHEN 'Alta' THEN 2 WHEN 'Media' THEN 3 ELSE 4 END,
                     r.id ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        counts = conn.execute(
            """
            SELECT SUM(CASE WHEN hd.id IS NULL THEN 1 ELSE 0 END) AS pending,
                   SUM(CASE WHEN hd.decision = 'approved' THEN 1 ELSE 0 END) AS approved,
                   SUM(CASE WHEN hd.decision = 'rejected' THEN 1 ELSE 0 END) AS rejected
            FROM recommendations r LEFT JOIN human_decisions hd ON hd.recommendation_id = r.id
            WHERE r.superseded_at IS NULL
            """
        ).fetchone()
    return {
        "recommendations": [dict(r) for r in rows],
        "counts": {k: int(counts[k] or 0) for k in ("pending", "approved", "rejected")},
    }


@router.post("/alerts/{alert_id}/recommendations/{rec_id}/decision", status_code=201)
def record_human_decision(
    alert_id: int,
    rec_id: int,
    body: HumanDecisionRequest,
    request: Request,
    current_user: Dict = Depends(require_roles(*ANY_ROLE)),
):
    comments = body.comments.strip() if body.comments else ""
    if body.decision == "rejected" and not comments:
        raise HTTPException(
            status_code=400,
            detail="Se requiere una justificación o comentario al rechazar una recomendación.",
        )

    now = _now()
    with get_connection() as conn:
        rec = conn.execute(
            "SELECT id, action_title, category, superseded_at FROM recommendations WHERE id = ? AND alert_id = ?",
            (rec_id, alert_id),
        ).fetchone()
        if not rec:
            raise HTTPException(status_code=404, detail="Recomendación no encontrada para esta alerta.")
        if rec["superseded_at"]:
            raise HTTPException(
                status_code=409,
                detail="La recomendación fue sustituida por un análisis más reciente; revisa las recomendaciones vigentes.",
            )
        if body.decision == "approved" and rec["category"] == "Contención" and not comments:
            raise HTTPException(
                status_code=400,
                detail="Las acciones de contención requieren un comentario que justifique la aprobación.",
            )
        try:
            cur = conn.execute(
                """
                INSERT INTO human_decisions (
                    alert_id, recommendation_id, decision, user_id, analyst_username, comments, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (alert_id, rec_id, body.decision, current_user["id"], current_user["username"], comments or None, now),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(
                status_code=409,
                detail="Esta recomendación ya cuenta con una decisión humana registrada.",
            )
        decision_id = cur.lastrowid

    record_audit(
        current_user["username"],
        "recommendation_approved" if body.decision == "approved" else "recommendation_rejected",
        f"alerta #{alert_id} · recomendación #{rec_id}",
        {"action_title": rec["action_title"], "comments": comments or None},
        get_client_ip(request),
    )
    return {
        "id": decision_id,
        "alert_id": alert_id,
        "recommendation_id": rec_id,
        "decision": body.decision,
        "decided_by": current_user["username"],
        "comments": comments or None,
        "decided_at": now,
        "executed": False,
    }


# ====================================================================== métricas y trazabilidad

def _percentile(values: List[int], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, math.ceil(pct * len(ordered)) - 1))
    return float(ordered[k])


def compute_metrics(conn: sqlite3.Connection) -> Dict[str, Any]:
    total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    analyzed = conn.execute("SELECT COUNT(*) FROM alerts WHERE analyzed_at IS NOT NULL").fetchone()[0]
    agg = conn.execute(
        """
        SELECT COALESCE(AVG(risk_score), 0) AS risk, COALESCE(AVG(analysis_duration_ms), 0) AS dur,
               COALESCE(AVG(confidence), 0) AS conf, COALESCE(AVG(fp_likelihood), 0) AS fp
        FROM alerts WHERE analyzed_at IS NOT NULL
        """
    ).fetchone()
    durations = [r[0] for r in conn.execute(
        "SELECT analysis_duration_ms FROM alerts WHERE analyzed_at IS NOT NULL ORDER BY id DESC LIMIT 2000"
    ).fetchall()]

    sev_rows = conn.execute("SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity").fetchall()
    status_rows = conn.execute("SELECT status, COUNT(*) AS cnt FROM alerts GROUP BY status").fetchall()
    verdict_rows = conn.execute(
        "SELECT verdict, COUNT(*) AS cnt FROM alerts WHERE verdict IS NOT NULL GROUP BY verdict"
    ).fetchall()
    method_rows = conn.execute(
        "SELECT analysis_method, COUNT(*) AS cnt FROM alerts WHERE analysis_method IS NOT NULL GROUP BY analysis_method"
    ).fetchall()
    class_rows = conn.execute(
        """
        SELECT COALESCE(classification, 'Sin clasificar') AS label, COUNT(*) AS cnt
        FROM alerts GROUP BY label ORDER BY cnt DESC LIMIT 6
        """
    ).fetchall()

    agent_rows = conn.execute(
        """
        SELECT agent_name, MIN(step_order) AS step, COUNT(*) AS executions,
               ROUND(AVG(duration_ms), 1) AS avg_duration_ms,
               ROUND(AVG(quality_score) * 100, 1) AS avg_quality_pct,
               ROUND(100.0 * SUM(CASE WHEN status LIKE 'completed%' THEN 1 ELSE 0 END) / COUNT(*), 1) AS success_rate_pct
        FROM agent_executions GROUP BY agent_name ORDER BY MIN(step_order)
        """
    ).fetchall()
    agent_perf = []
    for r in agent_rows:
        durs = [d[0] for d in conn.execute(
            "SELECT duration_ms FROM agent_executions WHERE agent_name = ? ORDER BY id DESC LIMIT 2000",
            (r["agent_name"],),
        ).fetchall()]
        agent_perf.append({**dict(r), "p95_duration_ms": _percentile(durs, 0.95)})

    decisions = conn.execute(
        """
        SELECT SUM(CASE WHEN hd.id IS NULL THEN 1 ELSE 0 END) AS pending,
               SUM(CASE WHEN hd.decision = 'approved' THEN 1 ELSE 0 END) AS approved,
               SUM(CASE WHEN hd.decision = 'rejected' THEN 1 ELSE 0 END) AS rejected
        FROM recommendations r LEFT JOIN human_decisions hd ON hd.recommendation_id = r.id
        WHERE r.superseded_at IS NULL
        """
    ).fetchone()
    by_verdict = {r["verdict"]: r["cnt"] for r in verdict_rows}

    return {
        "summary": {
            "total_alerts": total,
            "analyzed_alerts": analyzed,
            "pending_alerts": total - analyzed,
            "avg_risk_score": round(agg["risk"], 1),
            "avg_duration_ms": round(agg["dur"], 1),
            "p95_duration_ms": _percentile(durations, 0.95),
            "avg_confidence_pct": round(agg["conf"] * 100, 1),
            "avg_fp_likelihood_pct": round(agg["fp"] * 100, 1),
            "likely_false_positives": by_verdict.get("Probablemente benigno o falso positivo", 0),
            "confirmed_false_positives": next((r["cnt"] for r in status_rows if r["status"] == "false_positive"), 0),
            "recommendations_pending": int(decisions["pending"] or 0),
            "recommendations_approved": int(decisions["approved"] or 0),
            "recommendations_rejected": int(decisions["rejected"] or 0),
        },
        "by_severity": {r["severity"]: r["cnt"] for r in sev_rows},
        "by_status": {r["status"]: r["cnt"] for r in status_rows},
        "by_verdict": by_verdict,
        "by_analysis_method": {r["analysis_method"]: r["cnt"] for r in method_rows},
        "top_classifications": [{"label": r["label"], "count": r["cnt"]} for r in class_rows],
        "agent_performance": agent_perf,
    }


@router.get("/dashboard/metrics")
def get_dashboard_metrics(_user: Dict = Depends(require_roles(*ANY_ROLE))):
    with get_connection() as conn:
        return compute_metrics(conn)


@router.get("/history")
def get_execution_history(
    limit: int = Query(100, ge=1, le=500),
    agent: Optional[str] = Query(None, max_length=40),
    current_user: Dict = Depends(require_roles(*ANY_ROLE)),
):
    with get_connection() as conn:
        batches = [dict(r) for r in conn.execute(
            "SELECT * FROM import_batches ORDER BY created_at DESC LIMIT 50"
        ).fetchall()]
        agent_clause = "WHERE e.agent_name = ?" if agent and agent != "all" else ""
        params: List[Any] = [agent] if agent_clause else []
        traces = [dict(r) for r in conn.execute(
            f"""
            SELECT e.id, e.alert_id, a.title AS alert_title, e.batch_id, e.run_id, e.agent_name,
                   e.step_order, e.status, e.duration_ms, e.quality_score, e.summary, e.error, e.created_at
            FROM agent_executions e
            JOIN alerts a ON a.id = e.alert_id
            {agent_clause}
            ORDER BY e.id DESC
            LIMIT ?
            """,
            (*params, limit),
        ).fetchall()]
        decisions = [dict(r) for r in conn.execute(
            """
            SELECT hd.id, hd.alert_id, a.title AS alert_title, hd.recommendation_id,
                   r.action_title, r.category, hd.decision, hd.analyst_username, hd.comments, hd.decided_at
            FROM human_decisions hd
            JOIN alerts a ON a.id = hd.alert_id
            JOIN recommendations r ON r.id = hd.recommendation_id
            ORDER BY hd.decided_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()]
        audit = []
        if current_user["role"] == "admin":
            audit = [dict(r) for r in conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()]
            for a in audit:
                a["details"] = _loads(a.get("details"), {})
                a["action_label"] = ACTION_LABELS.get(a["action"], a["action"])
    return {"import_batches": batches, "agent_executions": traces, "human_decisions": decisions, "audit_log": audit}


# ====================================================================== sistema

@router.get("/system/status")
def system_status(_user: Dict = Depends(require_roles(*ANY_ROLE))):
    """Estado de las integraciones (sin exponer claves) para verificar qué datos son reales."""
    offline = is_offline_mode()
    collector = orchestrator.collector

    def provider(name: str, key: str, note: str) -> Dict[str, Any]:
        return {"name": name, "mode": "live" if key else "simulated", "note": note}

    return {
        "llm": public_llm_config(),
        "offline_mode": offline,
        "threat_intel": [
            provider("VirusTotal", collector.vt_key, "IP, dominio, URL y hash"),
            provider("AbuseIPDB", collector.abuse_key, "Solo direcciones IP"),
            provider("AlienVault OTX", collector.otx_key, "IP, dominio, URL y hash (pulsos de amenaza)"),
        ],
        "vulnerability_intel": {
            "enabled": env_flag("CVE_INTEL_ENABLED", True),
            "mode": "simulated" if offline else "live",
            "sources": ["FIRST EPSS", "NVD (CVSS)", "CISA KEV (vía NVD)"],
        },
        "environment": "production" if is_production() else "development",
    }


@router.post("/system/llm-check")
def llm_check(request: Request, admin: Dict = Depends(require_roles("admin"))):
    result = check_llm_connection()
    record_audit(admin["username"], "llm_check", result.get("provider"),
                 {"ok": result["ok"], "latency_ms": result["latency_ms"]}, get_client_ip(request))
    return result


@router.get("/reports/summary")
def download_summary_report(
    request: Request,
    format: str = Query("html", max_length=10),
    user: Dict = Depends(require_roles(*ANY_ROLE)),
):
    fmt = format.strip().lower()
    if fmt not in ("pdf", "html"):
        raise HTTPException(status_code=400, detail="Formato no soportado. Usa 'pdf' o 'html'.")
    with get_connection() as conn:
        metrics = compute_metrics(conn)
        top_alerts = [dict(r) for r in conn.execute(
            """
            SELECT id, title, priority, risk_score, verdict, status, classification, analysis_method
            FROM alerts WHERE analyzed_at IS NOT NULL ORDER BY risk_score DESC, id DESC LIMIT 15
            """
        ).fetchall()]
    record_audit(user["username"], "report_downloaded", "reporte resumen", {"format": fmt}, get_client_ip(request))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
    if fmt == "html":
        return Response(
            content=render_summary_html(metrics, top_alerts, generated_by=user["username"]),
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="reporte_resumen_{stamp}.html"'},
        )
    return Response(
        content=render_summary_pdf(metrics, top_alerts, generated_by=user["username"]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="reporte_resumen_{stamp}.pdf"'},
    )
