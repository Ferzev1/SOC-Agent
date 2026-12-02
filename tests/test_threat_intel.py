"""Fuentes de inteligencia de amenazas (VirusTotal, AbuseIPDB, OTX) y análisis CVE/EPSS."""
import httpx

from backend.agents.collector import CollectorAgent, _is_private_ip
from backend.services import http_utils
from backend.services.vuln_intel import classify_cve_risk, extract_cves, lookup_cves

from conftest import import_json


def _live_env(monkeypatch):
    monkeypatch.delenv("TI_OFFLINE_MODE", raising=False)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-test-key")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "abuse-test-key")
    monkeypatch.setenv("ALIENVAULT_OTX_API_KEY", "otx-test-key")


def test_private_ip_detection_is_correct():
    assert _is_private_ip("10.1.2.3")
    assert _is_private_ip("172.16.0.1")
    assert _is_private_ip("172.31.255.255")
    assert _is_private_ip("192.168.1.10")
    assert _is_private_ip("127.0.0.1")
    assert _is_private_ip("169.254.10.1")
    # El prefijo "172.2" ya no clasifica por error IPs públicas como privadas
    assert not _is_private_ip("172.2.10.10")
    assert not _is_private_ip("172.217.0.46")
    assert not _is_private_ip("185.220.101.45")


def test_extraction_iocs_internal_ips_and_hashes():
    alert = {
        "title": "Conexión sospechosa",
        "description": (
            "Host 10.0.0.5 contactó 185.220.101.45 y https://evil-login.xyz/auth; "
            "hash da39a3ee5e6b4b0d3255bfef95601890afd80709"
        ),
        "src_ip": "10.0.0.5",
        "dst_ip": "no-es-una-ip",
    }
    iocs, internal = CollectorAgent().extract_iocs(alert)
    pairs = {(i["ioc_type"], i["ioc_value"]) for i in iocs}
    assert ("ip", "185.220.101.45") in pairs
    assert ("url", "https://evil-login.xyz/auth") in pairs
    assert ("domain", "evil-login.xyz") in pairs
    assert ("hash", "da39a3ee5e6b4b0d3255bfef95601890afd80709") in pairs  # SHA1
    assert internal == ["10.0.0.5"]
    assert not any(i["ioc_value"] == "no-es-una-ip" for i in iocs)


def test_collector_live_providers_with_mocked_apis(monkeypatch):
    _live_env(monkeypatch)
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        seen.setdefault(host, []).append(request)
        if host == "www.virustotal.com":
            return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": {
                "malicious": 10, "suspicious": 2, "harmless": 50, "undetected": 10}}}})
        if host == "api.abuseipdb.com":
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 92, "totalReports": 340, "countryCode": "DE"}})
        if host == "otx.alienvault.com":
            return httpx.Response(200, json={"pulse_info": {"count": 14, "pulses": [{"name": "Tor exit nodes"}]}})
        return httpx.Response(404)

    http_utils.set_transport(httpx.MockTransport(handler))
    result = CollectorAgent().run({"title": "C2", "description": "beacon", "dst_ip": "185.220.101.45"})

    assert result["mode"] == "live"
    ioc = result["iocs"][0]
    assert ioc["reputation"] == "malicious"
    assert ioc["details"]["virustotal"]["mode"] == "live"
    assert ioc["details"]["abuseipdb"]["abuse_confidence_score"] == 92
    assert ioc["details"]["alienvault_otx"]["pulse_count"] == 14
    assert ioc["details"]["alienvault_otx"]["pulses"] == ["Tor exit nodes"]
    assert "AlienVault OTX" in ioc["source_intel"]
    assert all(log["status"] == "ok" for log in result["query_logs"])

    # Las claves viajan en cabeceras, nunca en la URL
    assert seen["www.virustotal.com"][0].headers["x-apikey"] == "vt-test-key"
    assert seen["otx.alienvault.com"][0].headers["x-otx-api-key"] == "otx-test-key"
    assert "/indicators/IPv4/185.220.101.45/general" in str(seen["otx.alienvault.com"][0].url)
    for reqs in seen.values():
        assert "test-key" not in str(reqs[0].url)

    # Segunda ejecución: se responde desde caché sin nuevas llamadas
    calls_before = sum(len(v) for v in seen.values())
    second = CollectorAgent().run({"title": "C2", "dst_ip": "185.220.101.45"})
    assert sum(len(v) for v in seen.values()) == calls_before
    assert any(log.get("cached") for log in second["query_logs"])


def test_collector_handles_rate_limit_and_errors(monkeypatch):
    _live_env(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "www.virustotal.com":
            return httpx.Response(429)
        if request.url.host == "otx.alienvault.com":
            raise httpx.ConnectError("sin red")
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 10, "totalReports": 1}})

    http_utils.set_transport(httpx.MockTransport(handler))
    result = CollectorAgent().run({"title": "x", "dst_ip": "45.155.205.99"})
    statuses = {log["provider"]: log["status"] for log in result["query_logs"]}
    assert statuses["VirusTotal"] == "rate_limited"
    assert statuses["AlienVault OTX"] == "error"
    assert statuses["AbuseIPDB"] == "ok"
    assert result["failed_queries"] == 2
    assert result["iocs"][0]["reputation"] == "clean"  # solo AbuseIPDB respondió (10/100)
    assert result["quality_score"] < 0.9


def test_allowlisted_domains_are_not_queried(monkeypatch):
    _live_env(monkeypatch)
    calls = []
    http_utils.set_transport(httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(500)))
    result = CollectorAgent().run({"title": "Update", "domain": "download.windowsupdate.com"})
    assert calls == []
    assert result["iocs"][0]["reputation"] == "allowlisted"


def test_cve_extraction_and_risk_levels():
    alert = {"title": "Explotación CVE-2021-44228", "description": "también cve-2023-4966", "cve": "CVE-2021-44228"}
    assert extract_cves(alert) == ["CVE-2021-44228", "CVE-2023-4966"]
    assert classify_cve_risk(0.97, 10.0, True) == "crítico"
    assert classify_cve_risk(0.2, 5.0, False) == "alto"
    assert classify_cve_risk(0.02, 3.0, False) == "medio"
    assert classify_cve_risk(0.001, 2.0, False) == "bajo"
    assert classify_cve_risk(None, None, False) == "desconocido"


def test_cve_live_lookup_epss_nvd_kev(monkeypatch):
    monkeypatch.delenv("TI_OFFLINE_MODE", raising=False)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.first.org":
            assert request.url.params["cve"] == "CVE-2021-44228"
            return httpx.Response(200, json={"data": [{"cve": "CVE-2021-44228", "epss": "0.97565", "percentile": "0.99990"}]})
        if request.url.host == "services.nvd.nist.gov":
            return httpx.Response(200, json={"vulnerabilities": [{"cve": {
                "cisaExploitAdd": "2021-12-10",
                "descriptions": [{"lang": "en", "value": "Apache Log4j2 JNDI RCE"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
            }}]})
        return httpx.Response(404)

    http_utils.set_transport(httpx.MockTransport(handler))
    items, logs = lookup_cves(["CVE-2021-44228"])
    item = items[0]
    assert item["mode"] == "live"
    assert item["epss"] == 0.97565
    assert item["cvss_score"] == 10.0
    assert item["kev"] is True
    assert item["risk_level"] == "crítico"
    assert "CISA KEV" in item["source"]
    assert {log["provider"] for log in logs} == {"FIRST EPSS", "NVD"}


def test_cve_offline_and_disabled_modes(monkeypatch):
    items, logs = lookup_cves(["CVE-2024-3400"])
    assert items[0]["mode"] == "simulated"
    assert "Simulado" in items[0]["source"]
    assert 0 <= items[0]["epss"] <= 1

    monkeypatch.setenv("CVE_INTEL_ENABLED", "false")
    items, logs = lookup_cves(["CVE-2024-3400"])
    assert items[0]["mode"] == "disabled"
    assert items[0]["epss"] is None
    assert logs[0]["status"] == "skipped"


def test_cve_flow_end_to_end_in_alert_detail_and_report(admin_client):
    alert_id = import_json(admin_client, [{
        "id": "CVE-1",
        "title": "Intento de explotación de Log4Shell",
        "description": "Cadena JNDI detectada en User-Agent",
        "severity": "critical",
        "cve": "CVE-2021-44228",
        "hostname": "web-prod-01",
    }])[0]
    assert admin_client.post(f"/api/alerts/{alert_id}/analyze").status_code == 200
    detail = admin_client.get(f"/api/alerts/{alert_id}").json()
    assert detail["alert"]["cve"] == "CVE-2021-44228"
    assert detail["alert"]["max_epss"] is not None
    assert detail["cves"][0]["cve_id"] == "CVE-2021-44228"
    assert any("CVE-2021-44228" in e for e in detail["evidences"])
    assert any(b["component"] == "EPSS" for b in detail["analysis"]["score_breakdown"])

    html = admin_client.get(f"/api/alerts/{alert_id}/report?format=html").text
    assert "CVE-2021-44228" in html
    assert "EPSS" in html
