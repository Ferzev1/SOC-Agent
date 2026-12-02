"""Evaluación determinista de falsos positivos con factores explicables.

Cada factor suma puntos a favor de "falso positivo" (fp) o de "verdadero positivo" (tp).
La probabilidad de falso positivo es fp / (fp + tp), con un punto de partida neutro.
El resultado incluye la lista de factores para que el analista vea POR QUÉ se llegó al veredicto.
"""
import os
import re
from typing import Any, Dict, List, Optional

VERDICT_TP = "Verdadero positivo probable"
VERDICT_INCONCLUSIVE = "Sospechoso o no concluyente"
VERDICT_FP = "Probablemente benigno o falso positivo"

BENIGN_KEYWORDS = {
    "routine": "actividad rutinaria",
    "rutina": "actividad rutinaria",
    "scheduled": "tarea programada",
    "programad": "tarea programada",
    "backup": "copia de seguridad",
    "respaldo": "copia de seguridad",
    "windows update": "actualización del sistema",
    "actualización": "actualización del sistema",
    "patch management": "gestión de parches",
    "health check": "comprobación de salud del servicio",
    "monitoring": "monitorización",
    "monitorización": "monitorización",
    "authorized": "actividad autorizada",
    "autorizad": "actividad autorizada",
    "pentest": "prueba de penetración autorizada",
    "simulacro": "simulacro",
    "test": "prueba",
    "prueba": "prueba",
    "nessus": "escáner de vulnerabilidades corporativo",
    "qualys": "escáner de vulnerabilidades corporativo",
    "openvas": "escáner de vulnerabilidades corporativo",
    "normal": "comportamiento normal",
    "legítim": "actividad legítima",
    "legitimate": "actividad legítima",
}

MALICIOUS_KEYWORDS = {
    "ransomware": "ransomware",
    "mimikatz": "herramienta de volcado de credenciales",
    "encodedcommand": "PowerShell con comando codificado",
    " -enc": "PowerShell con comando codificado",
    "cobalt strike": "framework de post-explotación",
    "beacon": "beaconing de C2",
    "c2": "comunicación de comando y control",
    "exfil": "exfiltración de datos",
    "lateral": "movimiento lateral",
    "credential dump": "volcado de credenciales",
    "lsass": "acceso a memoria de LSASS",
    "payload": "descarga de payload",
    "reverse shell": "shell inversa",
    "webshell": "webshell",
    "malicious": "indicador descrito como malicioso",
    "malicios": "indicador descrito como malicioso",
}

SEVERITY_TP_POINTS = {"critical": 18, "high": 12}
SEVERITY_FP_POINTS = {"low": 12, "info": 20}


def _allowlisted_hosts() -> List[str]:
    raw = os.getenv("FP_ALLOWLIST_HOSTS", "")
    return [h.strip().lower() for h in raw.split(",") if h.strip()]


def _matches(text: str, catalog: Dict[str, str]) -> List[str]:
    """Coincidencia al inicio de palabra, ignorando negaciones ("no autorizado", "anormal")."""
    labels: List[str] = []
    for keyword, label in catalog.items():
        kw = keyword.strip()
        prefix = r"\b" if kw[0].isalnum() else ""
        if re.search(rf"(?<!no ){prefix}{re.escape(kw)}", text) and label not in labels:
            labels.append(label)
    return labels


def assess_false_positive(
    alert: Dict[str, Any],
    collector_result: Dict[str, Any],
    history: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    history = history or {}
    fp: List[Dict[str, Any]] = []
    tp: List[Dict[str, Any]] = []

    def add(bucket: List[Dict[str, Any]], factor: str, points: int) -> None:
        bucket.append({"factor": factor, "points": int(points)})

    text = " ".join(
        str(alert.get(k) or "") for k in ("title", "description", "event_type", "source")
    ).lower()
    severity = str(alert.get("original_severity") or alert.get("severity") or "info").lower()
    iocs: List[Dict[str, Any]] = collector_result.get("iocs", []) or []
    cves: List[Dict[str, Any]] = collector_result.get("cves", []) or []

    malicious = [i for i in iocs if i.get("reputation") == "malicious"]
    suspicious = [i for i in iocs if i.get("reputation") == "suspicious"]
    clean = [i for i in iocs if i.get("reputation") in ("clean", "allowlisted")]
    allowlisted = [i for i in iocs if i.get("reputation") == "allowlisted"]

    # ---------------- Factores en contra de falso positivo
    if malicious:
        values = ", ".join(i["ioc_value"] for i in malicious[:3])
        add(tp, f"{len(malicious)} IoC con reputación maliciosa en inteligencia de amenazas ({values}).",
            min(45, 25 * len(malicious)))
    if suspicious:
        add(tp, f"{len(suspicious)} IoC con reputación sospechosa pendiente de verificar.", min(20, 10 * len(suspicious)))
    if severity in SEVERITY_TP_POINTS:
        add(tp, f"La herramienta de origen reportó severidad {severity.upper()}.", SEVERITY_TP_POINTS[severity])
    mal_kw = _matches(text, MALICIOUS_KEYWORDS)
    if mal_kw:
        add(tp, "Patrones de comportamiento ofensivo en la alerta: " + ", ".join(mal_kw[:4]) + ".",
            min(30, 15 * len(mal_kw)))
    risky_cves = [c for c in cves if c.get("kev") or (c.get("epss") or 0) >= 0.1]
    if risky_cves:
        ids = ", ".join(c["cve_id"] for c in risky_cves[:3])
        add(tp, f"Vulnerabilidad con explotación conocida o probable (EPSS/KEV): {ids}.", 15)
    if history.get("confirmed_tp_similar"):
        n = history["confirmed_tp_similar"]
        add(tp, f"{n} alerta(s) similar(es) fueron confirmadas como incidentes reales.", min(20, 10 * n))

    # ---------------- Factores a favor de falso positivo
    if iocs and not malicious and not suspicious:
        add(fp, f"Los {len(iocs)} IoC analizados no presentan reputación maliciosa.", 20)
    if not iocs and not cves:
        internal = collector_result.get("internal_ips") or []
        detail = f" (solo IPs internas: {', '.join(internal[:3])})" if internal else ""
        add(fp, f"No hay indicadores externos asociados a la alerta{detail}.", 12)
    if allowlisted:
        add(fp, "Dominios incluidos en la lista de permitidos: "
            + ", ".join(i["ioc_value"] for i in allowlisted[:3]) + ".", 15)
    if severity in SEVERITY_FP_POINTS:
        add(fp, f"Severidad original baja ({severity.upper()}).", SEVERITY_FP_POINTS[severity])
    benign_kw = _matches(text, BENIGN_KEYWORDS)
    if benign_kw:
        add(fp, "Contexto típico de actividad legítima: " + ", ".join(benign_kw[:4]) + ".",
            min(28, 14 * len(benign_kw)))
    hosts = _allowlisted_hosts()
    host = str(alert.get("hostname") or "").lower()
    src = str(alert.get("src_ip") or "").lower()
    if hosts and (host in hosts or src in hosts):
        add(fp, "El origen está registrado como activo autorizado (FP_ALLOWLIST_HOSTS).", 25)
    if history.get("confirmed_fp_similar"):
        n = history["confirmed_fp_similar"]
        add(fp, f"{n} alerta(s) similar(es) fueron marcadas como falso positivo por analistas.", min(35, 12 * n))

    fp_points = 10 + sum(f["points"] for f in fp)
    tp_points = 10 + sum(f["points"] for f in tp)
    likelihood = fp_points / (fp_points + tp_points)

    guardrail = None
    if malicious and likelihood > 0.45:
        # Un IoC malicioso confirmado nunca permite descartar la alerta automáticamente.
        likelihood = 0.45
        guardrail = "Probabilidad de falso positivo limitada al 45% por existir IoC maliciosos."

    if likelihood >= 0.65:
        verdict = VERDICT_FP
    elif likelihood <= 0.35:
        verdict = VERDICT_TP
    else:
        verdict = VERDICT_INCONCLUSIVE

    top_fp = sorted(fp, key=lambda f: -f["points"])[:2]
    top_tp = sorted(tp, key=lambda f: -f["points"])[:2]
    if verdict == VERDICT_FP:
        reason = " ".join(f["factor"] for f in top_fp) or "No se hallaron señales de actividad maliciosa."
        justification = f"Posible falso positivo ({round(likelihood * 100)}%): {reason}"
        if tp:
            justification += f" Aun así, revisar: {top_tp[0]['factor']}"
    elif verdict == VERDICT_TP:
        reason = " ".join(f["factor"] for f in top_tp)
        justification = f"Baja probabilidad de falso positivo ({round(likelihood * 100)}%): {reason}"
    else:
        justification = (
            f"Evidencia mixta ({round(likelihood * 100)}% de probabilidad de falso positivo). "
            f"A favor de amenaza: {top_tp[0]['factor'] if top_tp else 'sin señales fuertes'} "
            f"A favor de benigno: {top_fp[0]['factor'] if top_fp else 'sin señales fuertes'}"
        )
    if guardrail:
        justification += f" {guardrail}"

    return {
        "likelihood": round(likelihood, 2),
        "likelihood_pct": round(likelihood * 100),
        "verdict": verdict,
        "factors_fp": fp,
        "factors_tp": tp,
        "fp_points": fp_points,
        "tp_points": tp_points,
        "justification": justification.strip(),
        "guardrail": guardrail,
    }
