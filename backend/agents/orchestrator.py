"""Agente Orquestador: coordina Collector, Analyst, Prioritizer y MitigationAdvisor con trazabilidad completa.

Cada análisis genera un `run_id` y cinco trazas en `agent_executions`:
  1 CollectorAgent · 2 AnalystAgent · 3 PrioritizerAgent · 4 MitigationAdvisorAgent · 5 OrchestratorAgent

Si un agente falla, su traza queda con estado "failed", se usa una salida segura por defecto
y el resto del flujo continúa (la alerta nunca queda a medio analizar).
"""

import json
import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from backend.agents.analyst import AnalystAgent
from backend.agents.collector import CollectorAgent
from backend.agents.mitigation_advisor import MitigationAdvisorAgent
from backend.agents.prioritizer import PrioritizerAgent
from backend.models.database import get_connection

logger = logging.getLogger("soc_agent.orchestrator")

ORCHESTRATOR_NAME = "OrchestratorAgent"
AGENT_INPUTS = {
    "CollectorAgent": "Alerta normalizada (campos de red, host, hash, texto y raw_data)",
    "AnalystAgent": "Alerta + IoC/CVE enriquecidos + historial de decisiones similares",
    "PrioritizerAgent": "Alerta + resultado de Collector + veredicto y evaluación de FP del Analyst",
    "MitigationAdvisorAgent": "Alerta + resultados de Collector, Analyst y Prioritizer",
}


def _default_collector() -> Dict[str, Any]:
    return {"mode": "unavailable", "iocs": [], "internal_ips": [], "cves": [], "query_logs": [], "failed_queries": 0}


def _default_analyst(alert: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "analysis_mode": "rules_fallback",
        "analysis_method": "fallback",
        "classification": "Evento de seguridad sospechoso",
        "verdict": "Sospechoso o no concluyente",
        "rationale": "El AnalystAgent no pudo completar el análisis; se requiere revisión manual.",
        "mitre_tactic": alert.get("mitre_tactic") or "TA0007 - Descubrimiento",
        "mitre_technique": alert.get("mitre_technique") or "T1082 - Descubrimiento de información del sistema",
        "evidences": ["Análisis automático incompleto: revisar la alerta manualmente."],
        "missing_data": ["Resultado del AnalystAgent"],
        "confidence": 0.30,
        "confidence_justification": "Fallo del agente de análisis.",
        "false_positive": {"likelihood": 0.5, "likelihood_pct": 50, "verdict": "Sospechoso o no concluyente",
                           "factors_fp": [], "factors_tp": [], "justification": "No evaluado por fallo del agente."},
        "guardrail_notes": [],
    }


def _default_prioritizer(alert: Dict[str, Any]) -> Dict[str, Any]:
    sev = alert.get("original_severity") or alert.get("severity") or "medium"
    return {"risk_score": 50, "confidence": 0.30, "severity": sev, "original_severity": sev,
            "priority": "P3", "score_breakdown": []}


def _default_advisor() -> Dict[str, Any]:
    return {"recommendations": [{
        "action_title": "Revisión manual de la alerta",
        "category": "Investigación",
        "urgency": "Media",
        "description": "El asesor de mitigación no pudo generar recomendaciones; un analista debe revisar el caso.",
        "automated_note": "Solo asesoramiento: no se ejecutó ninguna acción automática.",
        "rationale": "Fallo del MitigationAdvisorAgent.",
        "impact": "bajo",
        "requires_approval": True,
    }]}


class Orchestrator:
    """Coordina el flujo de análisis SOC y almacena resultados y trazas en SQLite."""

    name = ORCHESTRATOR_NAME

    def __init__(self) -> None:
        self.collector = CollectorAgent()
        self.analyst = AnalystAgent()
        self.prioritizer = PrioritizerAgent()
        self.advisor = MitigationAdvisorAgent()

    # ------------------------------------------------------------------ utilidades

    @staticmethod
    def _safe_run(name: str, fn: Callable[[], Dict[str, Any]], default: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        try:
            res = fn()
            res.setdefault("status", "completed")
            return res
        except Exception as exc:  # noqa: BLE001 - un agente no debe detener el pipeline
            logger.exception("El agente %s falló", name)
            out = dict(default)
            out.update({
                "agent_name": name,
                "status": "failed",
                "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                "duration_ms": max(1, int((time.perf_counter() - t0) * 1000)),
                "quality_score": 0.0,
                "summary": f"El agente falló ({type(exc).__name__}); se aplicó una salida segura por defecto.",
            })
            return out

    @staticmethod
    def _history_context(conn, alert: Dict[str, Any]) -> Dict[str, Any]:
        """Alertas similares (mismo título o misma regla) ya cerradas por analistas."""
        clauses, params = ["title = ?"], [alert.get("title")]
        if alert.get("rule_id"):
            clauses.append("rule_id = ?")
            params.append(alert["rule_id"])
        where = f"({' OR '.join(clauses)}) AND id != ?"
        params.append(alert["id"])
        fp = conn.execute(f"SELECT COUNT(*) FROM alerts WHERE {where} AND status = 'false_positive'", params).fetchone()[0]
        tp = conn.execute(
            f"SELECT COUNT(*) FROM alerts WHERE {where} AND status = 'resolved' "
            "AND verdict = 'Verdadero positivo probable'",
            params,
        ).fetchone()[0]
        return {"confirmed_fp_similar": fp, "confirmed_tp_similar": tp}

    @staticmethod
    def _store_recommendations(conn, alert_id: int, run_id: str, recs: List[Dict[str, Any]], now: str) -> Dict[str, int]:
        """Conserva las recomendaciones idénticas ya existentes (y sus decisiones humanas);
        las que ya no aplican se marcan como sustituidas en lugar de borrarse."""
        active = [dict(r) for r in conn.execute(
            "SELECT id, action_title, description FROM recommendations WHERE alert_id = ? AND superseded_at IS NULL",
            (alert_id,),
        ).fetchall()]
        keep_ids = set()
        inserted = 0
        for rec in recs:
            match = next((a for a in active if a["action_title"] == rec["action_title"]
                          and a["description"] == rec["description"] and a["id"] not in keep_ids), None)
            if match:
                keep_ids.add(match["id"])
                continue
            conn.execute(
                """
                INSERT INTO recommendations (
                    alert_id, action_title, category, urgency, description, automated_note,
                    rationale, impact, requires_approval, run_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (alert_id, rec["action_title"], rec["category"], rec["urgency"], rec["description"],
                 rec["automated_note"], rec.get("rationale"), rec.get("impact"),
                 1 if rec.get("requires_approval", True) else 0, run_id, now),
            )
            inserted += 1
        superseded = 0
        for a in active:
            if a["id"] not in keep_ids:
                conn.execute("UPDATE recommendations SET superseded_at = ? WHERE id = ?", (now, a["id"]))
                superseded += 1
        return {"inserted": inserted, "kept": len(keep_ids), "superseded": superseded}

    # ------------------------------------------------------------------ análisis

    def analyze_alert(self, alert_id: int, batch_id: Optional[str] = None) -> Dict[str, Any]:
        t_start = time.perf_counter()
        now = datetime.now(timezone.utc).isoformat()
        run_id = f"run_{uuid.uuid4().hex[:12]}"

        with get_connection() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                raise ValueError(f"No se encontró la alerta con ID {alert_id}.")
            alert = dict(row)
            if not alert.get("original_severity"):
                alert["original_severity"] = alert.get("severity")
            history = self._history_context(conn, alert)

        # Paso 1: extracción y enriquecimiento de IoC y CVE
        c_res = self._safe_run("CollectorAgent", lambda: self.collector.run(alert), _default_collector())
        # Paso 2: análisis, clasificación y evaluación de falsos positivos
        a_res = self._safe_run("AnalystAgent", lambda: self.analyst.run(alert, c_res, history), _default_analyst(alert))
        # Paso 3: cálculo del riesgo y asignación de prioridad
        p_res = self._safe_run("PrioritizerAgent", lambda: self.prioritizer.run(alert, c_res, a_res),
                               _default_prioritizer(alert))
        # Paso 4: recomendaciones de mitigación (pendientes de aprobación humana)
        m_res = self._safe_run("MitigationAdvisorAgent", lambda: self.advisor.run(alert, c_res, a_res, p_res),
                               _default_advisor())

        agents = [c_res, a_res, p_res, m_res]
        failed = [r["agent_name"] for r in agents if r.get("status") != "completed"]
        cves = c_res.get("cves", []) or []
        fp = a_res.get("false_positive") or {}

        with get_connection() as conn:
            conn.execute(
                """
                UPDATE alerts
                SET severity = ?, original_severity = COALESCE(original_severity, ?),
                    classification = ?, risk_score = ?, confidence = ?, priority = ?,
                    mitre_tactic = ?, mitre_technique = ?,
                    verdict = ?, fp_likelihood = ?, analysis_method = ?,
                    cve = ?, max_epss = ?, max_cvss = ?, kev = ?,
                    status = CASE WHEN status = 'open' THEN 'under_review' ELSE status END,
                    analyzed_at = ?, last_run_id = ?
                WHERE id = ?
                """,
                (
                    p_res["severity"], alert["original_severity"],
                    a_res["classification"], p_res["risk_score"], p_res["confidence"], p_res["priority"],
                    a_res["mitre_tactic"], a_res["mitre_technique"],
                    a_res.get("verdict"), fp.get("likelihood"), a_res.get("analysis_method"),
                    ", ".join(c["cve_id"] for c in cves) or alert.get("cve"),
                    max((c["epss"] for c in cves if c.get("epss") is not None), default=None),
                    max((c["cvss_score"] for c in cves if c.get("cvss_score") is not None), default=None),
                    1 if any(c.get("kev") for c in cves) else 0,
                    now, run_id, alert_id,
                ),
            )

            conn.execute("DELETE FROM iocs WHERE alert_id = ?", (alert_id,))
            for ioc in c_res.get("iocs", []):
                conn.execute(
                    """
                    INSERT INTO iocs (alert_id, ioc_type, ioc_value, reputation, malicious_score, source_intel, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (alert_id, ioc["ioc_type"], ioc["ioc_value"], ioc["reputation"], ioc["malicious_score"],
                     ioc["source_intel"], json.dumps(ioc.get("details", {}), ensure_ascii=False)),
                )

            conn.execute("DELETE FROM cve_intel WHERE alert_id = ?", (alert_id,))
            for cve in cves:
                conn.execute(
                    """
                    INSERT INTO cve_intel (alert_id, cve_id, epss, epss_percentile, cvss_score, cvss_severity,
                                           kev, risk_level, mode, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (alert_id, cve["cve_id"], cve.get("epss"), cve.get("epss_percentile"), cve.get("cvss_score"),
                     cve.get("cvss_severity"), 1 if cve.get("kev") else 0, cve.get("risk_level"), cve.get("mode"),
                     json.dumps(cve, ensure_ascii=False)),
                )

            rec_stats = self._store_recommendations(conn, alert_id, run_id, m_res.get("recommendations", []), now)

            total_duration_ms = max(1, int((time.perf_counter() - t_start) * 1000))
            agent_time = sum(int(r.get("duration_ms") or 0) for r in agents)
            quality = round(sum(float(r.get("quality_score") or 0) for r in agents) / len(agents), 2)
            o_res = {
                "agent_name": ORCHESTRATOR_NAME,
                "status": "completed" if not failed else "completed_with_errors",
                "duration_ms": total_duration_ms,
                "quality_score": quality,
                "summary": (
                    f"Flujo de 4 agentes completado en {total_duration_ms} ms "
                    f"({agent_time} ms en agentes, {max(0, total_duration_ms - agent_time)} ms de coordinación y "
                    f"persistencia). Calidad media {int(quality * 100)}%."
                    + (f" Agentes con error: {', '.join(failed)}." if failed else "")
                ),
                "run_id": run_id,
                "pipeline": [
                    {"step": i + 1, "agent_name": r["agent_name"], "status": r.get("status"),
                     "duration_ms": r.get("duration_ms"), "quality_score": r.get("quality_score")}
                    for i, r in enumerate(agents)
                ],
                "failed_agents": failed,
                "recommendations": rec_stats,
                "history_context": history,
                "final": {"risk_score": p_res["risk_score"], "priority": p_res["priority"],
                          "verdict": a_res.get("verdict"), "analysis_method": a_res.get("analysis_method")},
            }

            conn.execute("UPDATE alerts SET analysis_duration_ms = ? WHERE id = ?", (total_duration_ms, alert_id))

            for step_order, res in enumerate([*agents, o_res], start=1):
                res.setdefault("inputs", AGENT_INPUTS.get(res["agent_name"], "Resultados de los cuatro agentes"))
                conn.execute(
                    """
                    INSERT INTO agent_executions (
                        alert_id, batch_id, run_id, agent_name, step_order, status,
                        duration_ms, quality_score, summary, output_json, error, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (alert_id, batch_id, run_id, res["agent_name"], step_order, res.get("status", "completed"),
                     int(res.get("duration_ms") or 0), float(res.get("quality_score") or 0), res.get("summary"),
                     json.dumps(res, ensure_ascii=False, default=str), res.get("error"), now),
                )

        return {
            "alert_id": alert_id,
            "batch_id": batch_id,
            "run_id": run_id,
            "total_duration_ms": total_duration_ms,
            "severity": p_res["severity"],
            "priority": p_res["priority"],
            "risk_score": p_res["risk_score"],
            "confidence": p_res["confidence"],
            "classification": a_res["classification"],
            "verdict": a_res.get("verdict"),
            "fp_likelihood": fp.get("likelihood"),
            "analysis_method": a_res.get("analysis_method"),
            "failed_agents": failed,
            "quality_score": quality,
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
            "avg_duration_ms": round(total_ms / len(results), 1) if results else 0,
            "results": results,
        }
