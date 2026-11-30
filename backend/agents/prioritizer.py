
"""Agente Prioritizer: Calcula el nivel de riesgo (0-100), la confianza, la severidad y la prioridad (P1-P4)."""
import time
from typing import Any, Dict, List


SEVERITY_BASE = {
    "critical": 75,
    "high": 58,
    "medium": 38,
    "low": 20,
    "info": 10,
}


class PrioritizerAgent:
    """Calcula el riesgo cuantitativo (0-100), la confianza (0.0-1.0), la severidad y la prioridad de las alertas del SOC."""

    name = "PrioritizerAgent"

    def run(
        self,
        alert: Dict[str, Any],
        collector_result: Dict[str, Any],
        analyst_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()

        # Obtención de la severidad inicial de la alerta
        base = SEVERITY_BASE.get(str(alert.get("severity", "info")).lower(), 15)
        iocs: List[Dict[str, Any]] = collector_result.get("iocs", [])
        max_ioc_score = max((i.get("malicious_score", 0) for i in iocs), default=0)
        mal_count = sum(1 for i in iocs if i.get("reputation") == "malicious")

        # Cálculo ponderado del riesgo (0-100)
        risk_score = int(min(100, max(5, base * 0.55 + max_ioc_score * 0.40 + mal_count * 5)))

        # Asignación de severidad y prioridad según el nivel de riesgo
        if risk_score >= 80:
            severity = "critical"
            priority = "P1"
        elif risk_score >= 60:
            severity = "high"
            priority = "P2"
        elif risk_score >= 35:
            severity = "medium"
            priority = "P3"
        else:
            severity = "low" if risk_score >= 15 else "info"
            priority = "P4"

        # Cálculo de confianza según la cantidad de evidencias y la cobertura de IoC
        evidence_count = len(analyst_result.get("evidences", []))
        confidence = round(
            min(
                0.99,
                0.55
                + (0.12 if iocs else 0.0)
                + min(0.25, evidence_count * 0.06)
                + (0.07 if mal_count else 0.0),
            ),
            2,
        )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))

        return {
            "agent_name": self.name,
            "status": "completed",
            "duration_ms": duration_ms,
            "quality_score": 0.94,
            "summary": (
                f"Se asignó un riesgo de {risk_score}/100, "
                f"severidad '{severity.upper()}', prioridad {priority} "
                f"y confianza del {int(confidence * 100)}%."
            ),
            "risk_score": risk_score,
            "confidence": confidence,
            "severity": severity,
            "priority": priority,
        }
