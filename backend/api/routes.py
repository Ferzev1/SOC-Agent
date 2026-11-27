"""FastAPI REST API routes for SOC-Agent."""
import json
from typing import Optional

from fastapi import APIRouter, File, HTTPException, Query, UploadFile

from backend.agents.orchestrator import Orchestrator
from backend.models.database import get_connection
from backend.models.schemas import AlertStatusUpdate, BulkAnalyzeRequest
from backend.services.importer import import_alerts

router = APIRouter(prefix="/api", tags=["SOC-Agent"])
orchestrator = Orchestrator()


@router.get("/health")
def health_check():
    return {"status": "ok", "service": "SOC-Agent"}


@router.post("/alerts/import")
async def upload_alerts(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Missing filename.")
    content = await file.read()
    try:
        result = import_alerts(file.filename, content)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Import failed: {exc}")


@router.get("/alerts")
def list_alerts(
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    limit: int = Query(200, ge=1, le=1000),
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
def get_alert_detail(alert_id: int):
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

        recs = [dict(r) for r in conn.execute("SELECT * FROM recommendations WHERE alert_id = ?", (alert_id,)).fetchall()]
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


@router.patch("/alerts/{alert_id}/status")
def update_alert_status(alert_id: int, body: AlertStatusUpdate):
    with get_connection() as conn:
        cur = conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (body.status, alert_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Alert not found.")
    return {"alert_id": alert_id, "status": body.status}


@router.post("/alerts/{alert_id}/analyze")
def analyze_single_alert(alert_id: int):
    try:
        return orchestrator.analyze_alert(alert_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.post("/alerts/analyze-bulk")
def analyze_bulk_alerts(body: BulkAnalyzeRequest):
    return orchestrator.analyze_bulk(alert_ids=body.alert_ids, only_unanalyzed=body.only_unanalyzed)


@router.get("/dashboard/metrics")
def get_dashboard_metrics():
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
def get_execution_history(limit: int = Query(100, ge=1, le=500)):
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
        return {"import_batches": batches, "agent_executions": traces}
