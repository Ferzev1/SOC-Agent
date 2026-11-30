
"""Agente Orquestador: Coordina los agentes Collector, Analyst, Prioritizer y MitigationAdvisor con trazabilidad completa."""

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
    """Coordina el flujo de análisis SOC de cuatro agentes y almacena los resultados y registros de ejecución en SQLite."""

    def __init__(self) -> None:
        self.collector = CollectorAgent()
        self.analyst = AnalystAgent()
        self.prioritizer = PrioritizerAgent()
        self.advisor = MitigationAdvisorAgent()

    def analyze_alert(self, alert_id: int, batch_id: Optional[str] = None) -> Dict[str, Any]:
        t_start = time.perf_counter()
        now = datetime.now(timezone.utc).isoformat()

        with get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE id = ?",
                (alert_id,)
            ).fetchone()

            if not row:
                raise ValueError(f"No se encontró la alerta con ID {alert_id}.")

            alert = dict(row)

        # Paso 1: Extracción y enriquecimiento de indicadores de compromiso
        c_res = self.collector.run(alert)

        # Paso 2: Análisis y clasificación de la alerta
        a_res = self.analyst.run(alert, c_res)

        # Paso 3: Cálculo del riesgo y asignación de prioridad
        p_res = self.prioritizer.run(alert, c_res, a_res)

        # Paso 4: Generación de recomendaciones de mitigación
        m_res = self.advisor.run(alert, c_res, a_res, p_res)

        total_duration_ms = max(
            1,
            int((time.perf_counter() - t_start) * 1000)
        )

        with get_connection() as conn:

            # Actualizar el registro de la alerta con los resultados del análisis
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

            # Reemplazar los IoC anteriores y guardar los nuevos resultados
            conn.execute(
                "DELETE FROM iocs WHERE alert_id = ?",
                (alert_id,)
            )

            for ioc in c_res["iocs"]:
                conn.execute(
                    """
                    INSERT INTO iocs (
                        alert_id, ioc_type, ioc_value, reputation,
                        malicious_score, source_intel, details
                    )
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

            # Reemplazar las recomendaciones anteriores por las nuevas
            conn.execute(
                "DELETE FROM recommendations WHERE alert_id = ?",
                (alert_id,)
            )

            for rec in m_res["recommendations"]:
                conn.execute(
                    """
                    INSERT INTO recommendations (
                        alert_id, action_title, category, urgency,
                        description, automated_note
                    )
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

            # Registrar la ejecución individual de cada agente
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

        # Devolver el resultado consolidado del análisis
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

    def analyze_bulk(
        self,
        alert_ids: Optional[List[int]] = None,
        only_unanalyzed: bool = True
    ) -> Dict[str, Any]:

        # Crear un identificador único para el lote de análisis
        batch_id = f"triage_{uuid.uuid4().hex[:10]}"
        t0 = time.perf_counter()

        with get_connection() as conn:

            # Obtener las alertas que serán analizadas
            if alert_ids:
                placeholders = ",".join("?" for _ in alert_ids)
                rows = conn.execute(
                    f"SELECT id FROM alerts WHERE id IN ({placeholders})",
                    alert_ids
                ).fetchall()

            elif only_unanalyzed:
                rows = conn.execute(
                    "SELECT id FROM alerts WHERE analyzed_at IS NULL"
                ).fetchall()

            else:
                rows = conn.execute(
                    "SELECT id FROM alerts"
                ).fetchall()

            target_ids = [r["id"] for r in rows]

        # Ejecutar el análisis de cada alerta del lote
        results = [
            self.analyze_alert(aid, batch_id=batch_id)
            for aid in target_ids
        ]

        total_ms = max(
            1,
            int((time.perf_counter() - t0) * 1000)
        )

        # Devolver el resumen del análisis masivo
        return {
            "batch_id": batch_id,
            "analyzed_count": len(results),
            "total_duration_ms": total_ms,
            "results": results,
        }
