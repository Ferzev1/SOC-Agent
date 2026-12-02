"""Inteligencia de vulnerabilidades: extracción de CVE y enriquecimiento con EPSS, CVSS y CISA KEV.

Fuentes:
- FIRST EPSS  (https://api.first.org/data/v1/epss)          -> probabilidad de explotación a 30 días.
- NVD CVE 2.0 (https://services.nvd.nist.gov/rest/json/cves/2.0) -> CVSS y marca CISA KEV
  (campo `cisaExploitAdd`, presente cuando el CVE figura en el catálogo de vulnerabilidades explotadas).

Ninguna de las dos requiere clave; NVD_API_KEY es opcional y amplía el límite de NVD.
Con TI_OFFLINE_MODE=1 se usa una simulación determinista claramente etiquetada.
"""
import hashlib
import logging
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from backend.services.http_utils import TTLCache, env_flag, get_http_client, is_offline_mode

logger = logging.getLogger("soc_agent.vuln_intel")

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_CVES_PER_ALERT = 5

_cache = TTLCache(ttl_seconds=12 * 3600)


def extract_cves(alert: Dict[str, Any]) -> List[str]:
    blob = " ".join(
        str(alert.get(k) or "") for k in ("cve", "title", "description", "raw_data")
    )
    found: List[str] = []
    for year, num in CVE_RE.findall(blob):
        cve = f"CVE-{year}-{num}"
        if cve not in found:
            found.append(cve)
    return found[:MAX_CVES_PER_ALERT]


def classify_cve_risk(epss: Optional[float], cvss: Optional[float], kev: bool) -> str:
    if epss is None and cvss is None and not kev:
        return "desconocido"
    e = epss or 0.0
    c = cvss or 0.0
    if kev or e >= 0.5 or c >= 9.0:
        return "crítico"
    if e >= 0.1 or c >= 7.0:
        return "alto"
    if e >= 0.01 or c >= 4.0:
        return "medio"
    return "bajo"


def _log(provider: str, cve: str, mode: str, status: str, http_status=None, detail: str = "") -> Dict[str, Any]:
    return {
        "provider": provider,
        "ioc_type": "cve",
        "ioc_value": cve,
        "mode": mode,
        "status": status,
        "http_status": http_status,
        "detail": detail,
    }


def _simulated(cve: str) -> Dict[str, Any]:
    digest = hashlib.sha256(f"epss:{cve}".encode("utf-8")).hexdigest()
    epss = round((int(digest[:4], 16) % 1000) / 1000 * 0.6, 4)
    cvss = round(4.0 + (int(digest[4:6], 16) % 60) / 10, 1)
    return {
        "epss": epss,
        "epss_percentile": round(min(0.999, 0.4 + epss), 3),
        "cvss_score": cvss,
        "cvss_severity": "CRITICAL" if cvss >= 9 else "HIGH" if cvss >= 7 else "MEDIUM",
        "kev": False,
        "description": "Datos simulados (modo sin conexión): no usar para decisiones reales.",
    }


def _fetch_epss(cves: List[str]) -> Tuple[Dict[str, Dict[str, float]], Dict[str, Any]]:
    try:
        with get_http_client(timeout=5.0) as client:
            resp = client.get(EPSS_URL, params={"cve": ",".join(cves)})
        if resp.status_code != 200:
            return {}, {"status": "error", "http_status": resp.status_code, "detail": f"Error HTTP {resp.status_code}"}
        result: Dict[str, Dict[str, float]] = {}
        for row in resp.json().get("data", []) or []:
            try:
                result[str(row["cve"]).upper()] = {
                    "epss": float(row.get("epss")),
                    "epss_percentile": float(row.get("percentile")),
                }
            except (KeyError, TypeError, ValueError):
                continue
        return result, {"status": "ok", "http_status": 200, "detail": f"{len(result)} CVE con puntuación EPSS"}
    except Exception as exc:
        logger.warning("Error al consultar EPSS: %s", type(exc).__name__)
        return {}, {"status": "error", "http_status": None, "detail": f"Fallo de conexión ({type(exc).__name__})"}


def _fetch_nvd(cve: str) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    headers = {}
    nvd_key = os.getenv("NVD_API_KEY", "").strip()
    if nvd_key:
        headers["apiKey"] = nvd_key
    try:
        with get_http_client(timeout=6.0) as client:
            resp = client.get(NVD_URL, params={"cveId": cve}, headers=headers)
        if resp.status_code == 404:
            return None, {"status": "no_data", "http_status": 404, "detail": "CVE no encontrado en NVD."}
        if resp.status_code in (403, 429):
            return None, {"status": "rate_limited", "http_status": resp.status_code, "detail": "Límite de consultas de NVD alcanzado."}
        if resp.status_code != 200:
            return None, {"status": "error", "http_status": resp.status_code, "detail": f"Error HTTP {resp.status_code}"}

        vulns = resp.json().get("vulnerabilities") or []
        if not vulns:
            return None, {"status": "no_data", "http_status": 200, "detail": "NVD no devolvió datos para el CVE."}
        data = vulns[0].get("cve", {})
        metrics = data.get("metrics", {})
        score = severity = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                cvss_data = metrics[key][0].get("cvssData", {})
                score = cvss_data.get("baseScore")
                severity = cvss_data.get("baseSeverity") or metrics[key][0].get("baseSeverity")
                break
        desc = next(
            (d.get("value", "") for d in data.get("descriptions", []) if d.get("lang") == "es"),
            None,
        ) or next((d.get("value", "") for d in data.get("descriptions", []) if d.get("lang") == "en"), "")
        return (
            {
                "cvss_score": float(score) if score is not None else None,
                "cvss_severity": severity,
                "kev": bool(data.get("cisaExploitAdd")),
                "kev_added": data.get("cisaExploitAdd"),
                "description": desc[:400],
            },
            {"status": "ok", "http_status": 200, "detail": f"CVSS {score if score is not None else 'N/D'}"},
        )
    except Exception as exc:
        logger.warning("Error al consultar NVD para %s: %s", cve, type(exc).__name__)
        return None, {"status": "error", "http_status": None, "detail": f"Fallo de conexión ({type(exc).__name__})"}


def lookup_cves(cves: List[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Devuelve (lista de CVE enriquecidos, registros de consulta)."""
    if not cves:
        return [], []

    logs: List[Dict[str, Any]] = []
    if not env_flag("CVE_INTEL_ENABLED", True):
        items = []
        for cve in cves:
            logs.append(_log("FIRST EPSS / NVD", cve, "disabled", "skipped", detail="Enriquecimiento CVE deshabilitado (CVE_INTEL_ENABLED=false)."))
            items.append({"cve_id": cve, "epss": None, "epss_percentile": None, "cvss_score": None,
                          "cvss_severity": None, "kev": False, "description": "", "mode": "disabled",
                          "source": "Sin enriquecimiento", "risk_level": "desconocido"})
        return items, logs

    if is_offline_mode():
        items = []
        for cve in cves:
            sim = _simulated(cve)
            logs.append(_log("FIRST EPSS / NVD", cve, "simulated", "ok", detail="Modo sin conexión: datos simulados."))
            items.append({"cve_id": cve, **sim, "mode": "simulated", "source": "EPSS/NVD (Simulado)",
                          "risk_level": classify_cve_risk(sim["epss"], sim["cvss_score"], sim["kev"])})
        return items, logs

    pending = [c for c in cves if _cache.get(("epss", c)) is None]
    if pending:
        epss_map, epss_log = _fetch_epss(pending)
        for cve in pending:
            logs.append(_log("FIRST EPSS", cve, "live", epss_log["status"], epss_log["http_status"], epss_log["detail"]))
            if epss_log["status"] == "ok":
                _cache.set(("epss", cve), epss_map.get(cve, {"epss": None, "epss_percentile": None}))

    items = []
    for cve in cves:
        epss = _cache.get(("epss", cve)) or {"epss": None, "epss_percentile": None}
        nvd = _cache.get(("nvd", cve))
        if nvd is None:
            nvd, nvd_log = _fetch_nvd(cve)
            logs.append(_log("NVD", cve, "live", nvd_log["status"], nvd_log["http_status"], nvd_log["detail"]))
            if nvd is not None:
                _cache.set(("nvd", cve), nvd)
        nvd = nvd or {}
        sources = [s for s, ok in (("FIRST EPSS", epss.get("epss") is not None), ("NVD", bool(nvd))) if ok]
        kev = bool(nvd.get("kev"))
        items.append(
            {
                "cve_id": cve,
                "epss": epss.get("epss"),
                "epss_percentile": epss.get("epss_percentile"),
                "cvss_score": nvd.get("cvss_score"),
                "cvss_severity": nvd.get("cvss_severity"),
                "kev": kev,
                "kev_added": nvd.get("kev_added"),
                "description": nvd.get("description", ""),
                "mode": "live",
                "source": ", ".join(sources) + (" + CISA KEV" if kev else "") if sources else "No se obtuvieron datos",
                "risk_level": classify_cve_risk(epss.get("epss"), nvd.get("cvss_score"), kev),
            }
        )
    return items, logs


def clear_cache() -> None:
    _cache.clear()
