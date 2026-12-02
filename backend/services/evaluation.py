"""Evaluación integral del pipeline de cinco agentes contra un conjunto de alertas etiquetadas.

Mide:
- Calidad: exactitud del veredicto, precisión/exhaustividad en la detección de falsos positivos,
  amenazas descartadas por error, exactitud de la táctica MITRE y de la prioridad.
- Tiempo: duración total, media y percentil 95 por alerta y por agente.
- Robustez: que cada análisis genere las cinco trazas y que ningún agente falle.

Lo usan `backend/scripts/evaluate_pipeline.py` y la prueba integral de tests/.
"""
import json
import math
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.agents.orchestrator import Orchestrator
from backend.models.database import get_connection
from backend.services.importer import import_alerts
from backend.services.mitre import extract_id

VERDICT_CLASS = {
    "Verdadero positivo probable": "tp",
    "Sospechoso o no concluyente": "inconclusive",
    "Probablemente benigno o falso positivo": "fp",
}
EXPECTED_AGENTS = ["CollectorAgent", "AnalystAgent", "PrioritizerAgent", "MitigationAdvisorAgent", "OrchestratorAgent"]
DEFAULT_DATASET = Path(__file__).resolve().parent.parent.parent / "tests" / "data" / "evaluation_alerts.json"


def _p95(values: List[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return float(ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)])


def _ratio(num: int, den: int) -> Optional[float]:
    return round(num / den, 3) if den else None


def run_evaluation(dataset_path: Optional[Path] = None, orchestrator: Optional[Orchestrator] = None) -> Dict[str, Any]:
    """Importa el conjunto etiquetado en la base de datos activa y lo analiza con los cinco agentes."""
    path = Path(dataset_path or DEFAULT_DATASET)
    records: List[Dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
    expected = {r["id"]: r.get("expected", {}) for r in records}
    clean = [{k: v for k, v in r.items() if k != "expected"} for r in records]

    imported = import_alerts(path.name, json.dumps(clean, ensure_ascii=False).encode("utf-8"), save_file=False)
    orch = orchestrator or Orchestrator()

    t0 = time.perf_counter()
    results = []
    for alert_id in imported["alert_ids"]:
        results.append(orch.analyze_alert(alert_id, batch_id=f"eval_{imported['batch_id']}"))
    total_ms = max(1, int((time.perf_counter() - t0) * 1000))

    rows: List[Dict[str, Any]] = []
    agent_stats: Dict[str, Dict[str, List[float]]] = {a: {"durations": [], "quality": [], "ok": []} for a in EXPECTED_AGENTS}
    with get_connection() as conn:
        for res in results:
            alert = dict(conn.execute("SELECT * FROM alerts WHERE id = ?", (res["alert_id"],)).fetchone())
            traces = [dict(t) for t in conn.execute(
                "SELECT agent_name, status, duration_ms, quality_score FROM agent_executions "
                "WHERE run_id = ? ORDER BY step_order", (res["run_id"],)
            ).fetchall()]
            for t in traces:
                stats = agent_stats.setdefault(t["agent_name"], {"durations": [], "quality": [], "ok": []})
                stats["durations"].append(t["duration_ms"])
                stats["quality"].append(t["quality_score"])
                stats["ok"].append(1.0 if str(t["status"]).startswith("completed") else 0.0)

            exp = expected.get(alert["external_id"], {})
            got_class = VERDICT_CLASS.get(res.get("verdict"), "unknown")
            got_tactic = extract_id(alert.get("mitre_tactic"))
            rows.append({
                "external_id": alert["external_id"],
                "title": alert["title"],
                "expected_verdict": exp.get("verdict"),
                "verdict": got_class,
                "verdict_ok": exp.get("verdict") == got_class if exp.get("verdict") else None,
                "expected_tactic": exp.get("tactic"),
                "tactic": got_tactic,
                "tactic_ok": exp.get("tactic") == got_tactic if exp.get("tactic") else None,
                "expected_priority": exp.get("priority_in"),
                "priority": res["priority"],
                "priority_ok": res["priority"] in exp["priority_in"] if exp.get("priority_in") else None,
                "risk_score": res["risk_score"],
                "fp_likelihood": res.get("fp_likelihood"),
                "analysis_method": res.get("analysis_method"),
                "duration_ms": res["total_duration_ms"],
                "agents_traced": [t["agent_name"] for t in traces],
                "five_agents_ok": [t["agent_name"] for t in traces] == EXPECTED_AGENTS
                and all(str(t["status"]).startswith("completed") for t in traces),
                "failed_agents": res.get("failed_agents", []),
            })

    def score(key: str) -> Optional[float]:
        vals = [r[key] for r in rows if r[key] is not None]
        return _ratio(sum(1 for v in vals if v), len(vals))

    tp_fp = sum(1 for r in rows if r["verdict"] == "fp" and r["expected_verdict"] == "fp")
    pred_fp = sum(1 for r in rows if r["verdict"] == "fp")
    real_fp = sum(1 for r in rows if r["expected_verdict"] == "fp")
    precision = _ratio(tp_fp, pred_fp)
    recall = _ratio(tp_fp, real_fp)
    f1 = round(2 * precision * recall / (precision + recall), 3) if precision and recall else None
    missed = [r["external_id"] for r in rows if r["expected_verdict"] == "tp" and r["verdict"] == "fp"]

    durations = [r["duration_ms"] for r in rows]
    agents = []
    for name, st in agent_stats.items():
        if not st["durations"]:
            continue
        agents.append({
            "agent_name": name,
            "executions": len(st["durations"]),
            "avg_duration_ms": round(sum(st["durations"]) / len(st["durations"]), 1),
            "p95_duration_ms": _p95(st["durations"]),
            "max_duration_ms": max(st["durations"]),
            "avg_quality_pct": round(100 * sum(st["quality"]) / len(st["quality"]), 1),
            "success_rate_pct": round(100 * sum(st["ok"]) / len(st["ok"]), 1),
        })

    return {
        "dataset": str(path),
        "alerts": len(rows),
        "quality": {
            "verdict_accuracy": score("verdict_ok"),
            "tactic_accuracy": score("tactic_ok"),
            "priority_accuracy": score("priority_ok"),
            "fp_precision": precision,
            "fp_recall": recall,
            "fp_f1": f1,
            "missed_threats": missed,
            "analysis_methods": {m: sum(1 for r in rows if r["analysis_method"] == m)
                                 for m in sorted({r["analysis_method"] for r in rows})},
        },
        "timing": {
            "total_ms": total_ms,
            "avg_ms_per_alert": round(sum(durations) / len(durations), 1) if durations else 0,
            "p95_ms_per_alert": _p95(durations),
            "max_ms_per_alert": max(durations) if durations else 0,
            "throughput_alerts_per_s": round(len(rows) / (total_ms / 1000), 2),
        },
        "robustness": {
            "runs_with_five_agents": sum(1 for r in rows if r["five_agents_ok"]),
            "runs_with_failures": sum(1 for r in rows if r["failed_agents"]),
        },
        "agents": agents,
        "results": rows,
    }


def _fmt(v: Optional[float], pct: bool = True) -> str:
    if v is None:
        return "N/D"
    return f"{round(v * 100, 1)}%" if pct else str(v)


def render_markdown(report: Dict[str, Any]) -> str:
    q, t, r = report["quality"], report["timing"], report["robustness"]
    lines = [
        "# Evaluación del pipeline multiagente SOC-Agent",
        "",
        f"Conjunto: `{report['dataset']}` · {report['alerts']} alertas etiquetadas",
        "",
        "## Calidad",
        "",
        "| Métrica | Valor |",
        "|---|---|",
        f"| Exactitud del veredicto | {_fmt(q['verdict_accuracy'])} |",
        f"| Precisión detección de FP | {_fmt(q['fp_precision'])} |",
        f"| Exhaustividad detección de FP | {_fmt(q['fp_recall'])} |",
        f"| F1 detección de FP | {_fmt(q['fp_f1'])} |",
        f"| Amenazas descartadas como FP | {len(q['missed_threats'])} {q['missed_threats'] or ''} |",
        f"| Exactitud táctica MITRE | {_fmt(q['tactic_accuracy'])} |",
        f"| Exactitud de prioridad | {_fmt(q['priority_accuracy'])} |",
        f"| Métodos de análisis | {q['analysis_methods']} |",
        "",
        "## Tiempo",
        "",
        "| Métrica | Valor |",
        "|---|---|",
        f"| Tiempo total | {t['total_ms']} ms |",
        f"| Media por alerta | {t['avg_ms_per_alert']} ms |",
        f"| P95 por alerta | {t['p95_ms_per_alert']} ms |",
        f"| Máximo por alerta | {t['max_ms_per_alert']} ms |",
        f"| Rendimiento | {t['throughput_alerts_per_s']} alertas/s |",
        "",
        "## Agentes",
        "",
        "| Agente | Ejecuciones | Media (ms) | P95 (ms) | Máx (ms) | Calidad | Éxito |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in report["agents"]:
        lines.append(
            f"| {a['agent_name']} | {a['executions']} | {a['avg_duration_ms']} | {a['p95_duration_ms']} | "
            f"{a['max_duration_ms']} | {a['avg_quality_pct']}% | {a['success_rate_pct']}% |"
        )
    lines += [
        "",
        f"Análisis con las 5 trazas completas: {r['runs_with_five_agents']}/{report['alerts']} · "
        f"con agentes fallidos: {r['runs_with_failures']}",
        "",
        "## Detalle por alerta",
        "",
        "| Alerta | Esperado | Obtenido | Táctica (esp./obt.) | Prioridad | Riesgo | P(FP) | ms |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in report["results"]:
        mark = "✅" if row["verdict_ok"] else "❌"
        lines.append(
            f"| {row['external_id']} | {row['expected_verdict']} | {mark} {row['verdict']} | "
            f"{row['expected_tactic'] or '-'} / {row['tactic']} | {row['priority']} | {row['risk_score']} | "
            f"{_fmt(row['fp_likelihood'])} | {row['duration_ms']} |"
        )
    return "\n".join(lines) + "\n"
