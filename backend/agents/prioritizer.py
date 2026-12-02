"""Agente Prioritizer: calcula el riesgo (0-100), la confianza, la severidad y la prioridad (P1-P4).

El cálculo es transparente: `score_breakdown` detalla cuántos puntos aporta cada componente.
Siempre parte de la severidad ORIGINAL de la alerta, para que reanalizar no altere el resultado.
"""
import time
from typing import Any, Dict, List

SEVERITY_BASE = {
    "critical": 75,
    "high": 58,
    "medium": 38,
    "low": 20,
    "info": 10,
}

SEVERITY_LABELS = {
    "critical": "CRÍTICA",
    "high": "ALTA",
    "medium": "MEDIA",
    "low": "BAJA",
    "info": "INFORMATIVA",
}


class PrioritizerAgent:
    """Calcula riesgo cuantitativo, confianza, severidad y prioridad de las alertas del SOC."""

    name = "PrioritizerAgent"

    def run(
        self,
        alert: Dict[str, Any],
        collector_result: Dict[str, Any],
        analyst_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        breakdown: List[Dict[str, Any]] = []

        def add(component: str, points: float, detail: str) -> None:
            breakdown.append({"component": component, "points": round(points, 1), "detail": detail})

        original = str(alert.get("original_severity") or alert.get("severity") or "info").lower()
        base = SEVERITY_BASE.get(original, 15)
        add("Severidad original", base * 0.65, f"{SEVERITY_LABELS.get(original, original.upper())} × 0,65")

        iocs: List[Dict[str, Any]] = collector_result.get("iocs", []) or []
        max_ioc = max((int(i.get("malicious_score") or 0) for i in iocs), default=0)
        mal_count = sum(1 for i in iocs if i.get("reputation") == "malicious")
        if max_ioc:
            add("Reputación de IoC", max_ioc * 0.40, f"Peor IoC {max_ioc}/100 × 0,40")
        if mal_count:
            add("IoC maliciosos", min(15, mal_count * 5), f"{mal_count} IoC malicioso(s) × 5 (máx. 15)")

        cves: List[Dict[str, Any]] = collector_result.get("cves", []) or []
        if cves:
            kev = any(c.get("kev") for c in cves)
            max_epss = max((c.get("epss") or 0.0 for c in cves), default=0.0)
            max_cvss = max((c.get("cvss_score") or 0.0 for c in cves), default=0.0)
            if kev:
                add("CISA KEV", 15, "CVE con explotación activa confirmada (catálogo KEV)")
            if any(c.get("epss") is not None for c in cves):
                add("EPSS", min(20, max_epss * 40), f"Probabilidad de explotación {round(max_epss * 100, 1)}% × 40 (máx. 20)")
            if max_cvss >= 9:
                add("CVSS", 8, f"CVSS {max_cvss} (crítico)")
            elif max_cvss >= 7:
                add("CVSS", 5, f"CVSS {max_cvss} (alto)")

        verdict = analyst_result.get("verdict")
        fp = analyst_result.get("false_positive") or {}
        likelihood = float(fp.get("likelihood", 0.5))
        if verdict == "Verdadero positivo probable":
            add("Veredicto del analista", 15, "Verdadero positivo probable")
        elif verdict == "Sospechoso o no concluyente":
            add("Veredicto del analista", 8, "Sospechoso o no concluyente")
        if likelihood > 0.5:
            add("Probabilidad de falso positivo", -min(25, (likelihood - 0.5) * 60),
                f"{round(likelihood * 100)}% de probabilidad de falso positivo")

        raw_score = sum(b["points"] for b in breakdown)
        risk_score = int(min(100, max(5, round(raw_score))))

        if risk_score >= 80:
            severity, priority = "critical", "P1"
        elif risk_score >= 60:
            severity, priority = "high", "P2"
        elif risk_score >= 35:
            severity, priority = "medium", "P3"
        else:
            severity, priority = ("low" if risk_score >= 15 else "info"), "P4"

        # Confianza: combina la del AnalystAgent con la cobertura de datos disponible.
        evidence_count = len(analyst_result.get("evidences", []))
        coverage = (
            0.50
            + (0.12 if iocs or cves else 0.0)
            + min(0.20, evidence_count * 0.05)
            + (0.07 if mal_count else 0.0)
            - (0.08 if collector_result.get("mode") == "simulated" else 0.0)
        )
        analyst_conf = float(analyst_result.get("confidence") or coverage)
        confidence = round(min(0.99, max(0.10, 0.5 * analyst_conf + 0.5 * coverage)), 2)

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        quality = round(0.80 + (0.10 if analyst_result.get("status") == "completed" else 0.0)
                        + (0.05 if iocs or cves else 0.0), 2)

        return {
            "agent_name": self.name,
            "status": "completed",
            "duration_ms": duration_ms,
            "quality_score": quality,
            "summary": (
                f"Riesgo {risk_score}/100, severidad {SEVERITY_LABELS[severity]}, prioridad {priority} "
                f"y confianza del {int(confidence * 100)}% (severidad original {SEVERITY_LABELS.get(original, original)})."
            ),
            "risk_score": risk_score,
            "confidence": confidence,
            "severity": severity,
            "original_severity": original,
            "priority": priority,
            "score_breakdown": breakdown,
        }
