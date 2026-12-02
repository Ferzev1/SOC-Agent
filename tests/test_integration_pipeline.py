"""Pruebas integrales: los cinco agentes trabajan juntos y se evalúa el tiempo y la calidad del análisis."""
from backend.api.routes import orchestrator
from backend.services.evaluation import EXPECTED_AGENTS, render_markdown, run_evaluation

from conftest import import_json

# Umbrales mínimos aceptables en modo reproducible (reglas + inteligencia simulada)
MIN_VERDICT_ACCURACY = 0.85
MIN_TACTIC_ACCURACY = 0.85
MIN_FP_PRECISION = 0.8
MIN_FP_RECALL = 0.8
MAX_AVG_MS_PER_ALERT = 1500

AGENT_CONTRACTS = {
    "CollectorAgent": {"iocs", "cves", "query_logs", "mode", "provider_modes"},
    "AnalystAgent": {"classification", "verdict", "evidences", "mitre_tactic", "mitre_technique",
                     "false_positive", "analysis_method", "confidence"},
    "PrioritizerAgent": {"risk_score", "priority", "severity", "confidence", "score_breakdown"},
    "MitigationAdvisorAgent": {"recommendations"},
    "OrchestratorAgent": {"run_id", "pipeline", "failed_agents", "final"},
}


def test_five_agents_quality_and_timing_on_labeled_dataset():
    report = run_evaluation()
    print("\n" + render_markdown(report))  # visible con pytest -s

    assert report["alerts"] == 14
    assert report["robustness"]["runs_with_five_agents"] == report["alerts"]
    assert report["robustness"]["runs_with_failures"] == 0

    q = report["quality"]
    assert q["missed_threats"] == [], f"Amenazas reales descartadas como FP: {q['missed_threats']}"
    assert q["verdict_accuracy"] >= MIN_VERDICT_ACCURACY, report["results"]
    assert q["tactic_accuracy"] >= MIN_TACTIC_ACCURACY, report["results"]
    assert q["fp_precision"] >= MIN_FP_PRECISION
    assert q["fp_recall"] >= MIN_FP_RECALL
    assert q["priority_accuracy"] >= 0.8

    assert report["timing"]["avg_ms_per_alert"] <= MAX_AVG_MS_PER_ALERT
    names = [a["agent_name"] for a in report["agents"]]
    assert names == EXPECTED_AGENTS
    for agent in report["agents"]:
        assert agent["success_rate_pct"] == 100.0
        assert agent["avg_quality_pct"] >= 60.0


def test_each_agent_output_contract_and_trace_order(admin_client):
    ids = import_json(admin_client, [
        {"title": "Beaconing hacia C2", "description": "beacon cada 60 s a 185.220.101.45 (cobalt strike)",
         "severity": "critical", "hostname": "FIN-WS-10", "cve": "CVE-2021-44228"},
    ])
    result = admin_client.post(f"/api/alerts/{ids[0]}/analyze").json()
    detail = admin_client.get(f"/api/alerts/{ids[0]}").json()

    traces = detail["agent_traces"]
    assert [t["step_order"] for t in traces] == [1, 2, 3, 4, 5]
    assert [t["agent_name"] for t in traces] == EXPECTED_AGENTS
    for t in traces:
        assert t["status"] == "completed"
        assert t["run_id"] == result["run_id"]
        assert t["duration_ms"] >= 1
        assert 0 < t["quality_score"] <= 1
        assert t["output_json"]["inputs"]
        missing = AGENT_CONTRACTS[t["agent_name"]] - set(t["output_json"])
        assert not missing, f"{t['agent_name']} no devolvió {missing}"

    orch = traces[-1]["output_json"]
    assert [p["agent_name"] for p in orch["pipeline"]] == EXPECTED_AGENTS[:4]
    assert orch["final"]["priority"] == detail["alert"]["priority"]
    assert detail["alert"]["analysis_duration_ms"] == traces[-1]["duration_ms"]


def test_pipeline_survives_agent_failure(admin_client, monkeypatch):
    ids = import_json(admin_client, [{"title": "Malware", "description": "trojan", "severity": "high", "hostname": "X"}])

    def broken(*_args, **_kwargs):
        raise RuntimeError("fallo simulado del priorizador")

    monkeypatch.setattr(orchestrator.prioritizer, "run", broken)
    resp = admin_client.post(f"/api/alerts/{ids[0]}/analyze")
    assert resp.status_code == 200
    assert resp.json()["failed_agents"] == ["PrioritizerAgent"]

    detail = admin_client.get(f"/api/alerts/{ids[0]}").json()
    statuses = {t["agent_name"]: t["status"] for t in detail["agent_traces"]}
    assert statuses["PrioritizerAgent"] == "failed"
    assert statuses["MitigationAdvisorAgent"] == "completed"
    assert statuses["OrchestratorAgent"] == "completed_with_errors"
    failed = next(t for t in detail["agent_traces"] if t["agent_name"] == "PrioritizerAgent")
    assert "RuntimeError" in failed["error"]
    assert detail["alert"]["priority"] == "P3"  # valor seguro por defecto
    assert detail["recommendations"]

    metrics = admin_client.get("/api/dashboard/metrics").json()
    prio = next(a for a in metrics["agent_performance"] if a["agent_name"] == "PrioritizerAgent")
    assert prio["success_rate_pct"] == 0.0


def test_dashboard_metrics_reflect_time_and_quality(admin_client):
    ids = import_json(admin_client, [
        {"title": "Ransomware", "description": "cifrado masivo y payload", "severity": "critical", "hostname": "FS-1"},
        {"title": "Tarea programada de respaldo", "description": "backup rutinario", "severity": "info"},
    ])
    admin_client.post("/api/alerts/analyze-bulk", json={"alert_ids": ids})
    m = admin_client.get("/api/dashboard/metrics").json()
    s = m["summary"]
    assert s["analyzed_alerts"] == 2
    assert s["avg_duration_ms"] > 0 and s["p95_duration_ms"] > 0
    assert s["likely_false_positives"] == 1
    assert s["recommendations_pending"] >= 2
    assert m["by_analysis_method"] == {"rules": 2}
    assert {a["agent_name"] for a in m["agent_performance"]} == set(EXPECTED_AGENTS)
    for a in m["agent_performance"]:
        assert a["p95_duration_ms"] >= 1 and a["success_rate_pct"] == 100.0
