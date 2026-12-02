"""Agente Collector: extrae IoC y CVE de las alertas y los enriquece con inteligencia de amenazas.

Fuentes de IoC: VirusTotal, AbuseIPDB y AlienVault OTX.
Fuentes de vulnerabilidades: FIRST EPSS y NVD (CVSS + CISA KEV), ver backend/services/vuln_intel.py.

Cada proveedor funciona en modo:
- live       -> se configuró la clave API y se consulta la API real.
- simulated  -> sin clave (o TI_OFFLINE_MODE=1): puntuación determinista claramente etiquetada.
"""
import base64
import hashlib
import ipaddress
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

from backend.services.http_utils import TTLCache, get_http_client, is_offline_mode
from backend.services.vuln_intel import extract_cves, lookup_cves

logger = logging.getLogger("soc_agent.collector")

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|uk|de|fr|pe|es|mx|ar|br|online|site|club|app|dev|cc|tk|me)\b",
    re.I,
)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)

MAX_IOCS = 10
DEFAULT_ALLOWLIST = (
    "microsoft.com,windowsupdate.com,office.com,office365.com,live.com,google.com,"
    "googleapis.com,gstatic.com,apple.com,ubuntu.com,debian.org"
)

_cache = TTLCache(ttl_seconds=6 * 3600)


def _is_private_ip(ip: str) -> bool:
    """True para direcciones no enrutables públicamente (RFC1918, loopback, link-local, reservadas...)."""
    try:
        return not ipaddress.ip_address(ip.strip()).is_global
    except ValueError:
        return True


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _deterministic_score(value: str, salt: str) -> int:
    digest = hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()
    return int(digest[:4], 16) % 101


def get_allowlisted_domains() -> List[str]:
    raw = os.getenv("FP_ALLOWLIST_DOMAINS", DEFAULT_ALLOWLIST)
    return [d.strip().lower().lstrip(".") for d in raw.split(",") if d.strip()]


def is_allowlisted_domain(domain: str, allowlist: Optional[List[str]] = None) -> bool:
    d = (domain or "").strip().lower().rstrip(".")
    for allowed in allowlist if allowlist is not None else get_allowlisted_domains():
        if d == allowed or d.endswith("." + allowed):
            return True
    return False


def _host_of(ioc_type: str, value: str) -> Optional[str]:
    if ioc_type == "domain":
        return value
    if ioc_type == "url":
        try:
            return urlparse(value).hostname
        except ValueError:
            return None
    return None


def _log(provider, ioc_type, value, mode, status, http_status=None, detail="") -> Dict[str, Any]:
    return {
        "provider": provider,
        "ioc_type": ioc_type,
        "ioc_value": value,
        "mode": mode,
        "status": status,
        "http_status": http_status,
        "detail": detail,
    }


def _rep_from_score(score: int) -> str:
    return "malicious" if score >= 65 else ("suspicious" if score >= 25 else "clean")


class CollectorAgent:
    """Enriquece IoC y CVE, identificando siempre qué datos son reales y cuáles simulados."""

    name = "CollectorAgent"

    # Las claves se leen en cada ejecución: así los cambios en .env/entorno se respetan
    # y las pruebas pueden desactivarlas sin depender del orden de importación.
    @property
    def vt_key(self) -> str:
        return "" if is_offline_mode() else os.getenv("VIRUSTOTAL_API_KEY", "").strip()

    @property
    def abuse_key(self) -> str:
        return "" if is_offline_mode() else os.getenv("ABUSEIPDB_API_KEY", "").strip()

    @property
    def otx_key(self) -> str:
        return "" if is_offline_mode() else os.getenv("ALIENVAULT_OTX_API_KEY", "").strip()

    # ------------------------------------------------------------------ extracción

    def extract_iocs(self, alert: Dict[str, Any]) -> Tuple[List[Dict[str, str]], List[str]]:
        """Devuelve (IoC externos, IPs internas observadas)."""
        found: Dict[tuple, Dict[str, str]] = {}
        internal_ips: List[str] = []

        def add(ioc_type: str, val: Any) -> None:
            v = str(val).strip().strip(".,;)")
            if not v or v.lower() in ("none", "null", "n/a", "-"):
                return
            if ioc_type == "ip":
                if not _valid_ip(v):
                    return
                if _is_private_ip(v):
                    if v not in internal_ips:
                        internal_ips.append(v)
                    return
            if ioc_type == "hash":
                v = v.lower()
            found.setdefault((ioc_type, v), {"ioc_type": ioc_type, "ioc_value": v})

        for field, itype in [
            ("src_ip", "ip"),
            ("dst_ip", "ip"),
            ("domain", "domain"),
            ("url", "url"),
            ("file_hash", "hash"),
        ]:
            if alert.get(field):
                add(itype, alert[field])

        blob = f"{alert.get('title', '')} {alert.get('description', '')} {alert.get('raw_data', '')}"
        for ip in IPV4_RE.findall(blob):
            add("ip", ip)
        for url in URL_RE.findall(blob):
            add("url", url)
        for regex in (SHA256_RE, SHA1_RE, MD5_RE):
            for h in regex.findall(blob):
                add("hash", h)
        for dom in DOMAIN_RE.findall(blob):
            add("domain", dom.lower())

        return list(found.values())[:MAX_IOCS], internal_ips

    # ------------------------------------------------------------------ VirusTotal

    def _query_virustotal(self, ioc_type: str, value: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if not self.vt_key:
            score = _deterministic_score(value, "vt")
            malicious = max(0, (score - 35) // 2) if score > 45 else 0
            rep = "malicious" if malicious >= 5 else ("suspicious" if malicious >= 1 else "clean")
            return (
                {
                    "provider": "VirusTotal (Simulado)",
                    "mode": "simulated",
                    "malicious_detections": malicious,
                    "total_engines": 72,
                    "score": min(100, malicious * 3),
                    "reputation": rep,
                },
                _log("VirusTotal", ioc_type, value, "simulated", "ok",
                     detail="Sin clave API configurada; modo simulado activo."),
            )

        if ioc_type == "url":
            url_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
            endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        else:
            endpoint = {
                "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{quote(value, safe='')}",
                "domain": f"https://www.virustotal.com/api/v3/domains/{quote(value, safe='')}",
                "hash": f"https://www.virustotal.com/api/v3/files/{quote(value, safe='')}",
            }.get(ioc_type)

        if not endpoint:
            return (
                {"provider": "VirusTotal", "mode": "live", "applicable": False, "score": None, "reputation": "unknown"},
                _log("VirusTotal", ioc_type, value, "live", "skipped", detail="Tipo de IoC no compatible."),
            )

        try:
            with get_http_client(timeout=6.0) as client:
                resp = client.get(endpoint, headers={"x-apikey": self.vt_key})
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                mal = int(stats.get("malicious", 0))
                susp = int(stats.get("suspicious", 0))
                total = max(1, sum(int(v) for v in stats.values()))
                score = min(100, int(((mal * 2 + susp) / total) * 100) + (40 if mal >= 3 else 0))
                rep = "malicious" if mal >= 3 else ("suspicious" if (mal + susp) >= 1 else "clean")
                return (
                    {"provider": "VirusTotal", "mode": "live", "malicious_detections": mal,
                     "total_engines": total, "score": score, "reputation": rep},
                    _log("VirusTotal", ioc_type, value, "live", "ok", 200, f"{mal}/{total} detecciones"),
                )
            if resp.status_code == 404:
                return (
                    {"provider": "VirusTotal", "mode": "live", "score": None, "reputation": "no_data"},
                    _log("VirusTotal", ioc_type, value, "live", "no_data", 404, "El indicador no se encontró en VirusTotal."),
                )
            if resp.status_code == 429:
                return (
                    {"provider": "VirusTotal", "mode": "live", "score": None, "reputation": "rate_limited"},
                    _log("VirusTotal", ioc_type, value, "live", "rate_limited", 429,
                         "Se alcanzó el límite de consultas de la API de VirusTotal."),
                )
            return (
                {"provider": "VirusTotal", "mode": "live", "score": None, "reputation": "error"},
                _log("VirusTotal", ioc_type, value, "live", "error", resp.status_code, f"Error HTTP {resp.status_code}"),
            )
        except Exception as exc:
            logger.warning("Error al consultar VirusTotal: %s", type(exc).__name__)
            return (
                {"provider": "VirusTotal", "mode": "live", "score": None, "reputation": "error"},
                _log("VirusTotal", ioc_type, value, "live", "error", None, f"Fallo de conexión ({type(exc).__name__})"),
            )

    # ------------------------------------------------------------------ AbuseIPDB

    def _query_abuseipdb(self, ioc_type: str, value: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        mode = "live" if self.abuse_key else "simulated"
        if ioc_type != "ip":
            return (
                {"provider": "AbuseIPDB", "mode": mode, "applicable": False, "score": None},
                _log("AbuseIPDB", ioc_type, value, mode, "skipped", detail="AbuseIPDB solo admite direcciones IP."),
            )

        if not self.abuse_key:
            score = _deterministic_score(value, "abuseipdb")
            return (
                {"provider": "AbuseIPDB (Simulado)", "mode": "simulated", "abuse_confidence_score": score,
                 "total_reports": score // 4, "score": score, "reputation": _rep_from_score(score)},
                _log("AbuseIPDB", ioc_type, value, "simulated", "ok",
                     detail="Sin clave API configurada; modo simulado activo."),
            )

        try:
            with get_http_client(timeout=6.0) as client:
                resp = client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": value, "maxAgeInDays": "90"},
                    headers={"Key": self.abuse_key, "Accept": "application/json"},
                )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                score = int(data.get("abuseConfidenceScore", 0))
                reports = int(data.get("totalReports", 0))
                return (
                    {"provider": "AbuseIPDB", "mode": "live", "abuse_confidence_score": score,
                     "total_reports": reports, "country": data.get("countryCode"),
                     "isp": data.get("isp"), "score": score, "reputation": _rep_from_score(score)},
                    _log("AbuseIPDB", ioc_type, value, "live", "ok", 200, f"Confianza del {score}%, {reports} reportes"),
                )
            if resp.status_code == 429:
                return (
                    {"provider": "AbuseIPDB", "mode": "live", "score": None, "reputation": "rate_limited"},
                    _log("AbuseIPDB", ioc_type, value, "live", "rate_limited", 429,
                         "Se alcanzó el límite de consultas de la API de AbuseIPDB."),
                )
            return (
                {"provider": "AbuseIPDB", "mode": "live", "score": None, "reputation": "error"},
                _log("AbuseIPDB", ioc_type, value, "live", "error", resp.status_code, f"Error HTTP {resp.status_code}"),
            )
        except Exception as exc:
            logger.warning("Error al consultar AbuseIPDB: %s", type(exc).__name__)
            return (
                {"provider": "AbuseIPDB", "mode": "live", "score": None, "reputation": "error"},
                _log("AbuseIPDB", ioc_type, value, "live", "error", None, f"Fallo de conexión ({type(exc).__name__})"),
            )

    # ------------------------------------------------------------------ AlienVault OTX

    @staticmethod
    def _otx_score(pulse_count: int) -> int:
        if pulse_count <= 0:
            return 0
        if pulse_count <= 2:
            return 40
        if pulse_count <= 9:
            return 70
        return 90

    def _query_otx(self, ioc_type: str, value: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if not self.otx_key:
            score = _deterministic_score(value, "otx")
            pulses = max(0, (score - 40) // 6)
            otx_score = self._otx_score(pulses)
            return (
                {"provider": "AlienVault OTX (Simulado)", "mode": "simulated", "pulse_count": pulses,
                 "pulses": [], "score": otx_score, "reputation": _rep_from_score(otx_score)},
                _log("AlienVault OTX", ioc_type, value, "simulated", "ok",
                     detail="Sin clave API configurada; modo simulado activo."),
            )

        section = {
            "ip": "IPv6" if ":" in value else "IPv4",
            "domain": "domain",
            "url": "url",
            "hash": "file",
        }.get(ioc_type)
        if not section:
            return (
                {"provider": "AlienVault OTX", "mode": "live", "applicable": False, "score": None},
                _log("AlienVault OTX", ioc_type, value, "live", "skipped", detail="Tipo de IoC no compatible."),
            )

        endpoint = f"https://otx.alienvault.com/api/v1/indicators/{section}/{quote(value, safe='')}/general"
        try:
            with get_http_client(timeout=6.0) as client:
                resp = client.get(endpoint, headers={"X-OTX-API-KEY": self.otx_key})
            if resp.status_code == 200:
                info = resp.json().get("pulse_info", {}) or {}
                count = int(info.get("count", 0) or 0)
                names = [str(p.get("name", ""))[:80] for p in (info.get("pulses") or [])[:3]]
                score = self._otx_score(count)
                return (
                    {"provider": "AlienVault OTX", "mode": "live", "pulse_count": count, "pulses": names,
                     "score": score, "reputation": _rep_from_score(score)},
                    _log("AlienVault OTX", ioc_type, value, "live", "ok", 200, f"{count} pulsos de amenaza"),
                )
            if resp.status_code == 404:
                return (
                    {"provider": "AlienVault OTX", "mode": "live", "score": None, "reputation": "no_data"},
                    _log("AlienVault OTX", ioc_type, value, "live", "no_data", 404, "Indicador sin datos en OTX."),
                )
            if resp.status_code == 429:
                return (
                    {"provider": "AlienVault OTX", "mode": "live", "score": None, "reputation": "rate_limited"},
                    _log("AlienVault OTX", ioc_type, value, "live", "rate_limited", 429,
                         "Se alcanzó el límite de consultas de OTX."),
                )
            return (
                {"provider": "AlienVault OTX", "mode": "live", "score": None, "reputation": "error"},
                _log("AlienVault OTX", ioc_type, value, "live", "error", resp.status_code, f"Error HTTP {resp.status_code}"),
            )
        except Exception as exc:
            logger.warning("Error al consultar OTX: %s", type(exc).__name__)
            return (
                {"provider": "AlienVault OTX", "mode": "live", "score": None, "reputation": "error"},
                _log("AlienVault OTX", ioc_type, value, "live", "error", None, f"Fallo de conexión ({type(exc).__name__})"),
            )

    # ------------------------------------------------------------------ agregación

    def _cached(self, provider: str, fn, ioc_type: str, value: str, mode: str):
        key = (provider, mode, ioc_type, value)
        hit = _cache.get(key)
        if hit is not None:
            res, log = hit
            return res, {**log, "detail": f"{log['detail']} (caché)", "cached": True}
        res, log = fn(ioc_type, value)
        # No se guardan en caché errores ni límites de consulta: deben reintentarse.
        if log["status"] in ("ok", "no_data", "skipped"):
            _cache.set(key, (res, log))
        return res, log

    @staticmethod
    def aggregate(provider_results: List[Dict[str, Any]]) -> Tuple[int, str]:
        scores = [p["score"] for p in provider_results if isinstance(p.get("score"), int)]
        if not scores:
            return 0, "unknown"
        # Combina el peor resultado con la media para no diluir una señal fuerte.
        agg = int(round(0.6 * max(scores) + 0.4 * (sum(scores) / len(scores))))
        return agg, _rep_from_score(agg)

    def run(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        raw_iocs, internal_ips = self.extract_iocs(alert)
        enriched_iocs: List[Dict[str, Any]] = []
        query_logs: List[Dict[str, Any]] = []
        allowlist = get_allowlisted_domains()

        modes = {
            "VirusTotal": "live" if self.vt_key else "simulated",
            "AbuseIPDB": "live" if self.abuse_key else "simulated",
            "AlienVault OTX": "live" if self.otx_key else "simulated",
        }
        live_count = sum(1 for m in modes.values() if m == "live")
        intel_mode = "live" if live_count == 3 else ("mixed" if live_count else "simulated")

        for item in raw_iocs:
            itype, val = item["ioc_type"], item["ioc_value"]
            host = _host_of(itype, val)
            if host and is_allowlisted_domain(host, allowlist):
                query_logs.append(_log("Lista de permitidos", itype, val, "local", "skipped",
                                       detail="Dominio en la lista de permitidos; no se consultaron fuentes externas."))
                enriched_iocs.append({
                    "ioc_type": itype, "ioc_value": val, "reputation": "allowlisted", "malicious_score": 0,
                    "source_intel": "Lista de permitidos local", "details": {"allowlisted": True},
                })
                continue

            vt, vt_log = self._cached("vt", self._query_virustotal, itype, val, modes["VirusTotal"])
            abuse, abuse_log = self._cached("abuse", self._query_abuseipdb, itype, val, modes["AbuseIPDB"])
            otx, otx_log = self._cached("otx", self._query_otx, itype, val, modes["AlienVault OTX"])
            query_logs.extend([vt_log, abuse_log, otx_log])

            agg_score, rep = self.aggregate([vt, abuse, otx])
            sources_used = [
                p["provider"]
                for p in (vt, abuse, otx)
                if p.get("applicable", True) and isinstance(p.get("score"), int)
            ]
            enriched_iocs.append({
                "ioc_type": itype,
                "ioc_value": val,
                "reputation": rep,
                "malicious_score": agg_score,
                "source_intel": ", ".join(sources_used) if sources_used else "No se obtuvieron datos de fuentes",
                "details": {"virustotal": vt, "abuseipdb": abuse, "alienvault_otx": otx},
            })

        cves, cve_logs = lookup_cves(extract_cves(alert))
        query_logs.extend(cve_logs)

        failed_queries = sum(1 for log in query_logs if log["status"] in ("error", "rate_limited"))
        total_queries = sum(1 for log in query_logs if log["status"] != "skipped")
        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))

        # Calidad = cobertura de datos útiles (consultas correctas) penalizada si todo es simulado.
        success_ratio = 1.0 if not total_queries else (total_queries - failed_queries) / total_queries
        quality_score = round(
            min(0.99, 0.55 + 0.30 * success_ratio + (0.10 if enriched_iocs or cves else 0.0)
                - (0.05 if intel_mode == "simulated" else 0.0)),
            2,
        )

        mode_label = {"live": "REAL", "mixed": "MIXTO", "simulated": "SIMULADO"}[intel_mode]
        if enriched_iocs or cves:
            summary = (
                f"[{mode_label}] Se extrajeron y enriquecieron {len(enriched_iocs)} IoC y {len(cves)} CVE "
                f"con VirusTotal, AbuseIPDB, AlienVault OTX y EPSS/NVD ({len(query_logs)} consultas, "
                f"{failed_queries} con error)."
            )
        else:
            summary = (
                f"[{mode_label}] No se encontraron IoC externos ni CVE en la alerta; "
                "se utilizaron los metadatos del evento."
            )

        return {
            "agent_name": self.name,
            "status": "completed",
            "mode": intel_mode,
            "provider_modes": modes,
            "duration_ms": duration_ms,
            "quality_score": quality_score,
            "summary": summary,
            "iocs": enriched_iocs,
            "internal_ips": internal_ips,
            "cves": cves,
            "query_logs": query_logs,
            "failed_queries": failed_queries,
        }


def clear_cache() -> None:
    _cache.clear()
