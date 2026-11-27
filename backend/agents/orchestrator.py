"""Orchestrator Agent: Coordinates Collector, Analyst, Prioritizer, and MitigationAdvisor with full traceability."""
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.agents.analyst import AnalystAgent
from backend.agents.collector import CollectorAgent
from backend.agents.mitigation_advisor import MitigationAdvisorAgent
from backend.agents.prioritizer import PrioritizerAgent
from backend.models.database import get_connection


class Orchestrator:
    """Coordinates the 4-agent SOC triage pipeline and persists results & traces to SQLite."""

    def __init__(self) -> None:
        self.collector = CollectorAgent()
        self.analyst = AnalystAgent()
        self.prioritizer = PrioritizerAgent()
        self.advisor = MitigationAdvisorAgent()

    def analyze_alert(self, alert_id: int, batch_id: Optional[str] = None) -> Dict[str, Any]:
        t_start = time.perf_counter()
        now = datetime.now(timezone.utc).isoformat()

        with get_connection() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                raise ValueError(f"Alert {alert_id} not found.")
            alert = dict(row)

        # Step 1: Collector
        c_res = self.collector.run(alert)
        # Step 2: Analyst
        a_res = self.analyst.run(alert, c_res)
        # Step 3: Prioritizer
        p_res = self.prioritizer.run(alert, c_res, a_res)
        # Step 4: Mitigation Advisor
        m_res = self.advisor.run(alert, c_res, a_res, p_res)

        total_duration_ms = max(1, int((time.perf_counter() - t_start) * 1000))

        with get_connection() as conn:
            # Update alert record
            conn.execute(
                """
                UPDATE alerts
                SET severity = ?,
                    classification = ?,
                    risk_score = ?,
                    confidence = ?,
                    priority = ?,
                    mitre_tactic = ?,
                    mitre_technique = ?,
                    status = CASE WHEN status = 'open' THEN 'under_review' ELSE status END,
                    analyzed_at = ?,
                    analysis_duration_ms = ?
                WHERE id = ?
                """,
                (
                    p_res["severity"],
                    a_res["classification"],
                    p_res["risk_score"],
                    p_res["confidence"],
                    p_res["priority"],
                    a_res["mitre_tactic"],
                    a_res["mitre_technique"],
                    now,
                    total_duration_ms,
                    alert_id,
                ),
            )

            # Replace IoCs, recommendations, and append agent_executions
            conn.execute("DELETE FROM iocs WHERE alert_id = ?", (alert_id,))
            for ioc in c_res["iocs"]:
                conn.execute(
                    """
                    INSERT INTO iocs (alert_id, ioc_type, ioc_value, reputation, malicious_score, source_intel, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert_id,
                        ioc["ioc_type"],
                        ioc["ioc_value"],
                        ioc["reputation"],
                        ioc["malicious_score"],
                        ioc["source_intel"],
                        json.dumps(ioc.get("details", {})),
                    ),
                )

            conn.execute("DELETE FROM recommendations WHERE alert_id = ?", (alert_id,))
            for rec in m_res["recommendations"]:
                conn.execute(
                    """
                    INSERT INTO recommendations (alert_id, action_title, category, urgency, description, automated_note)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert_id,
                        rec["action_title"],
                        rec["category"],
                        rec["urgency"],
                        rec["description"],
                        rec["automated_note"],
                    ),
                )

            steps = [
                (1, c_res),
                (2, a_res),
                (3, p_res),
                (4, m_res),
            ]
            for step_order, res in steps:
                conn.execute(
                    """
                    INSERT INTO agent_executions (
                        alert_id, batch_id, agent_name, step_order, status,
                        duration_ms, quality_score, summary, output_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert_id,
                        batch_id,
                        res["agent_name"],
                        step_order,
                        res["status"],
                        res["duration_ms"],
                        res["quality_score"],
                        res["summary"],
                        json.dumps(res, ensure_ascii=False),
                        now,
                    ),
                )

        return {
            "alert_id": alert_id,
            "batch_id": batch_id,
            "total_duration_ms": total_duration_ms,
            "severity": p_res["severity"],
            "priority": p_res["priority"],
            "risk_score": p_res["risk_score"],
            "confidence": p_res["confidence"],
            "classification": a_res["classification"],
        }

    def analyze_bulk(self, alert_ids: Optional[List[int]] = None, only_unanalyzed: bool = True) -> Dict[str, Any]:
        batch_id = f"triage_{uuid.uuid4().hex[:10]}"
        t0 = time.perf_counter()

        with get_connection() as conn:
            if alert_ids:
                placeholders = ",".join("?" for _ in alert_ids)
                rows = conn.execute(f"SELECT id FROM alerts WHERE id IN ({placeholders})", alert_ids).fetchall()
            elif only_unanalyzed:
                rows = conn.execute("SELECT id FROM alerts WHERE analyzed_at IS NULL").fetchall()
            else:
                rows = conn.execute("SELECT id FROM alerts").fetchall()
            target_ids = [r["id"] for r in rows]

        results = [self.analyze_alert(aid, batch_id=batch_id) for aid in target_ids]
        total_ms = max(1, int((time.perf_counter() - t0) * 1000))
        return {
            "batch_id": batch_id,
            "analyzed_count": len(results),
            "total_duration_ms": total_ms,
            "results": results,
        }
