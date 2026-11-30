
"""Agente Collector: Extrae IoC de alertas y los enriquece mediante VirusTotal y AbuseIPDB."""
import base64
import hashlib
import logging
import os
import re
import time
from typing import Any, Dict, List, Tuple

import httpx

logger = logging.getLogger("soc_agent.collector")

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|uk|de|fr)\b", re.I)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)


def _is_private_ip(ip: str) -> bool:
    return (
        ip.startswith("10.")
        or ip.startswith("192.168.")
        or ip.startswith("127.")
        or ip.startswith("172.16.")
        or ip.startswith("172.17.")
        or ip.startswith("172.18.")
        or ip.startswith("172.19.")
        or ip.startswith("172.2")
        or ip.startswith("172.30.")
        or ip.startswith("172.31.")
    )


def _deterministic_score(value: str, salt: str) -> int:
    digest = hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()
    return int(digest[:4], 16) % 101


class CollectorAgent:
    """Enriquece los IoC de las alertas mediante VirusTotal y AbuseIPDB, identificando claramente los resultados simulados."""

    name = "CollectorAgent"

    def __init__(self) -> None:
        self.vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
        self.abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self.otx_key = os.getenv("ALIENVAULT_OTX_API_KEY", "").strip()

    def extract_iocs(self, alert: Dict[str, Any]) -> List[Dict[str, str]]:
        found: Dict[tuple, Dict[str, str]] = {}

        def add(ioc_type: str, val: str) -> None:
            v = str(val).strip()
            if not v or v.lower() in ("none", "null", "n/a", "-"):
                return
            if ioc_type == "ip" and _is_private_ip(v):
                return
            found[(ioc_type, v)] = {"ioc_type": ioc_type, "ioc_value": v}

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
        for h in SHA256_RE.findall(blob):
            add("hash", h)
        for h in MD5_RE.findall(blob):
            add("hash", h)
        for dom in DOMAIN_RE.findall(blob):
            add("domain", dom)

        return list(found.values())[:10]

    def _query_virustotal(self, ioc_type: str, value: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if not self.vt_key:
            score = _deterministic_score(value, "vt")
            malicious = max(0, (score - 35) // 2) if score > 45 else 0
            rep = "malicious" if malicious >= 5 else ("suspicious" if malicious >= 1 else "clean")
            res = {
                "provider": "VirusTotal (Simulated)",
                "mode": "simulated",
                "malicious_detections": malicious,
                "total_engines": 72,
                "score": min(100, malicious * 3),
                "reputation": rep,
            }
            log = {
                "provider": "VirusTotal",
                "ioc_type": ioc_type,
                "ioc_value": value,
                "mode": "simulated",
                "status": "ok",
                "http_status": None,
                "detail": "No se ha configurado una clave API; el modo simulado está activo.",
            }
            return res, log

        if ioc_type == "url":
            url_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
            endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        else:
            endpoint = {
                "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{value}",
                "domain": f"https://www.virustotal.com/api/v3/domains/{value}",
                "hash": f"https://www.virustotal.com/api/v3/files/{value}",
            }.get(ioc_type)

        if not endpoint:
            return {"provider": "VirusTotal", "mode": "live", "score": None, "reputation": "unknown"}, {
                "provider": "VirusTotal",
                "ioc_type": ioc_type,
                "ioc_value": value,
                "mode": "live",
                "status": "skipped",
                "http_status": None,
                "detail": "Tipo de IoC no compatible.",
            }

        try:
            with httpx.Client(timeout=6.0) as client:
                resp = client.get(endpoint, headers={"x-apikey": self.vt_key})
                if resp.status_code == 200:
                    stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    mal = int(stats.get("malicious", 0))
                    susp = int(stats.get("suspicious", 0))
                    total = max(1, sum(int(v) for v in stats.values()))
                    score = min(100, int(((mal * 2 + susp) / total) * 100))
                    rep = "malicious" if mal >= 3 else ("suspicious" if (mal + susp) >= 1 else "clean")
                    return (
                        {
                            "provider": "VirusTotal",
                            "mode": "live",
                            "malicious_detections": mal,
                            "total_engines": total,
                            "score": score,
                            "reputation": rep,
                        },
                        {
                            "provider": "VirusTotal",
                            "ioc_type": ioc_type,
                            "ioc_value": value,
                            "mode": "live",
                            "status": "ok",
                            "http_status": 200,
                            "detail": f"{mal}/{total} detecciones",
                        },
                    )
                if resp.status_code == 404:
                    return (
                        {"provider": "VirusTotal", "mode": "live", "score": None, "reputation": "no_data"},
                        {
                            "provider": "VirusTotal",
                            "ioc_type": ioc_type,
                            "ioc_value": value,
                            "mode": "live",
                            "status": "no_data",
                            "http_status": 404,
                            "detail": "El indicador no se encontró en VirusTotal.",
                        },
                    )
                if resp.status_code == 429:
                    return (
                        {"provider": "VirusTotal", "mode": "live", "score": None, "reputation": "rate_limited"},
                        {
                            "provider": "VirusTotal",
                            "ioc_type": ioc_type,
                            "ioc_value": value,
                            "mode": "live",
                            "status": "rate_limited",
                            "http_status": 429,
                            "detail": "Se ha alcanzado el límite de consultas de la API de VirusTotal.",
                        },
                    )
                return (
                    {"provider": "VirusTotal", "mode": "live", "score": None, "reputation": "error"},
                    {
                        "provider": "VirusTotal",
                        "ioc_type": ioc_type,
                        "ioc_value": value,
                        "mode": "live",
                        "status": "error",
                        "http_status": resp.status_code,
                        "detail": f"Error HTTP {resp.status_code}",
                    },
                )
        except Exception as exc:
            logger.warning("Error al consultar VirusTotal para %s: %s", value, exc)
            return (
                {"provider": "VirusTotal", "mode": "live", "score": None, "reputation": "error"},
                {
                    "provider": "VirusTotal",
                    "ioc_type": ioc_type,
                    "ioc_value": value,
                    "mode": "live",
                    "status": "error",
                    "http_status": None,
                    "detail": str(exc),
                },
            )

    def _query_abuseipdb(self, ioc_type: str, value: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if ioc_type != "ip":
            return {"provider": "AbuseIPDB", "applicable": False, "score": None}, {
                "provider": "AbuseIPDB",
                "ioc_type": ioc_type,
                "ioc_value": value,
                "mode": "live" if self.abuse_key else "simulated",
                "status": "skipped",
                "http_status": None,
                "detail": "AbuseIPDB solo admite direcciones IPv4 e IPv6.",
            }

        if not self.abuse_key:
            score = _deterministic_score(value, "abuseipdb")
            rep = "malicious" if score >= 70 else ("suspicious" if score >= 30 else "clean")
            return (
                {
                    "provider": "AbuseIPDB (Simulated)",
                    "mode": "simulated",
                    "abuse_confidence_score": score,
                    "total_reports": score // 4,
                    "score": score,
                    "reputation": rep,
                },
                {
                    "provider": "AbuseIPDB",
                    "ioc_type": ioc_type,
                    "ioc_value": value,
                    "mode": "simulated",
                    "status": "ok",
                    "http_status": None,
                    "detail": "No se ha configurado una clave API; el modo simulado está activo.",
                },
            )

        try:
            with httpx.Client(timeout=6.0) as client:
                resp = client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": value, "maxAgeInDays": "90"},
                    headers={"Key": self.abuse_key, "Accept": "application/json"},
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    score = int(data.get("abuseConfidenceScore", 0))
                    reports = int(data.get("totalReports", 0))
                    rep = "malicious" if score >= 70 else ("suspicious" if score >= 30 else "clean")
                    return (
                        {
                            "provider": "AbuseIPDB",
                            "mode": "live",
                            "abuse_confidence_score": score,
                            "total_reports": reports,
                            "score": score,
                            "reputation": rep,
                        },
                        {
                            "provider": "AbuseIPDB",
                            "ioc_type": ioc_type,
                            "ioc_value": value,
                            "mode": "live",
                            "status": "ok",
                            "http_status": 200,
                            "detail": f"Confianza del {score}%, {reports} reportes",
                        },
                    )
                if resp.status_code == 429:
                    return (
                        {"provider": "AbuseIPDB", "mode": "live", "score": None, "reputation": "rate_limited"},
                        {
                            "provider": "AbuseIPDB",
                            "ioc_type": ioc_type,
                            "ioc_value": value,
                            "mode": "live",
                            "status": "rate_limited",
                            "http_status": 429,
                            "detail": "Se ha alcanzado el límite de consultas de la API de AbuseIPDB.",
                        },
                    )
                return (
                    {"provider": "AbuseIPDB", "mode": "live", "score": None, "reputation": "error"},
                    {
                        "provider": "AbuseIPDB",
                        "ioc_type": ioc_type,
                        "ioc_value": value,
                        "mode": "live",
                        "status": "error",
                        "http_status": resp.status_code,
                        "detail": f"Error HTTP {resp.status_code}",
                    },
                )
        except Exception as exc:
            logger.warning("Error al consultar AbuseIPDB para %s: %s", value, exc)
            return (
                {"provider": "AbuseIPDB", "mode": "live", "score": None, "reputation": "error"},
                {
                    "provider": "AbuseIPDB",
                    "ioc_type": ioc_type,
                    "ioc_value": value,
                    "mode": "live",
                    "status": "error",
                    "http_status": None,
                    "detail": str(exc),
                },
            )

    def _query_otx(self, ioc_type: str, value: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Integración preparada para AlienVault OTX, todavía no habilitada."""
        return (
            {
                "provider": "AlienVault OTX (Prepared)",
                "mode": "disabled",
                "applicable": False,
                "score": None,
                "reputation": "not_enabled",
            },
            {
                "provider": "AlienVault OTX",
                "ioc_type": ioc_type,
                "ioc_value": value,
                "mode": "disabled",
                "status": "skipped",
                "http_status": None,
                "detail": "Integración preparada para una futura habilitación.",
            },
        )

    def run(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        t0 = time.perf_counter()
        raw_iocs = self.extract_iocs(alert)
        enriched_iocs: List[Dict[str, Any]] = []
        query_logs: List[Dict[str, Any]] = []

        live_count = sum(1 for k in (self.vt_key, self.abuse_key) if k)
        intel_mode = "live" if live_count == 2 else ("mixed" if live_count > 0 else "simulated")

        for item in raw_iocs:
            itype, val = item["ioc_type"], item["ioc_value"]
            vt, vt_log = self._query_virustotal(itype, val)
            abuse, abuse_log = self._query_abuseipdb(itype, val)
            otx, otx_log = self._query_otx(itype, val)
            query_logs.extend([vt_log, abuse_log, otx_log])

            valid_scores = [s for s in (vt.get("score"), abuse.get("score"), otx.get("score")) if isinstance(s, int)]
            agg_score = int(sum(valid_scores) / len(valid_scores)) if valid_scores else 0
            if not valid_scores:
                rep = "unknown"
            elif agg_score >= 65:
                rep = "malicious"
            elif agg_score >= 25:
                rep = "suspicious"
            else:
                rep = "clean"

            sources_used = [
                p["provider"]
                for p in (vt, abuse, otx)
                if p.get("applicable", True) and p.get("reputation") not in ("error", "rate_limited")
            ]

            enriched_iocs.append(
                {
                    "ioc_type": itype,
                    "ioc_value": val,
                    "reputation": rep,
                    "malicious_score": agg_score,
                    "source_intel": ", ".join(sources_used) if sources_used else "No se obtuvieron datos de fuentes",
                    "details": {"virustotal": vt, "abuseipdb": abuse, "alienvault_otx": otx},
                }
            )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        quality_score = 0.95 if enriched_iocs else 0.72
        summary = (
            f"[{intel_mode.upper()}] Se extrajeron y enriquecieron {len(enriched_iocs)} indicador(es) de compromiso (IoC) mediante VirusTotal y AbuseIPDB. Se registraron {len(query_logs)} consultas."
            if enriched_iocs
            else f"[{intel_mode.upper()}] No se encontraron indicadores de compromiso (IoC) externos en los datos de la alerta; se utilizó la metadata del evento."
        )

        return {
            "agent_name": self.name,
            "status": "completed",
            "mode": intel_mode,
            "duration_ms": duration_ms,
            "quality_score": quality_score,
            "summary": summary,
            "iocs": enriched_iocs,
            "query_logs": query_logs,
        }
