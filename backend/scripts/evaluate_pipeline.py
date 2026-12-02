"""Evaluación integral de los cinco agentes: tiempo y calidad del análisis.

Uso:
    python -m backend.scripts.evaluate_pipeline                    # reglas + TI simulada (reproducible)
    python -m backend.scripts.evaluate_pipeline --mode llm         # usa el LLM configurado en .env
    python -m backend.scripts.evaluate_pipeline --live-intel       # consulta VT/AbuseIPDB/OTX/EPSS reales
    python -m backend.scripts.evaluate_pipeline --output reports/evaluacion.md --json reports/evaluacion.json

Siempre trabaja sobre una base de datos temporal: no modifica database/soc_agent.db.
"""
import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent.parent


def main() -> int:
    load_dotenv(BASE_DIR / ".env")
    parser = argparse.ArgumentParser(description="Evalúa el tiempo y la calidad del pipeline multiagente.")
    parser.add_argument("--dataset", type=Path, default=None, help="JSON de alertas etiquetadas (campo 'expected').")
    parser.add_argument("--mode", choices=("rules", "llm", "auto"), default="rules",
                        help="rules: fuerza reglas; llm: exige LLM configurado; auto: usa lo que diga .env.")
    parser.add_argument("--live-intel", action="store_true", help="Usa las APIs reales de inteligencia de amenazas.")
    parser.add_argument("--output", type=Path, default=None, help="Guarda el informe en Markdown.")
    parser.add_argument("--json", type=Path, default=None, help="Guarda el resultado completo en JSON.")
    args = parser.parse_args()

    if not args.live_intel:
        os.environ["TI_OFFLINE_MODE"] = "1"
    if args.mode == "rules":
        os.environ["LLM_API_KEY"] = ""
    elif args.mode == "llm" and not os.getenv("LLM_API_KEY", "").strip():
        print("Error: --mode llm requiere LLM_API_KEY en el entorno o en .env.", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        os.environ["DATABASE_PATH"] = str(Path(tmp) / "evaluation.db")
        from backend.models.database import init_db
        from backend.services.evaluation import render_markdown, run_evaluation

        init_db()
        report = run_evaluation(args.dataset)

    markdown = render_markdown(report)
    sys.stdout.buffer.write(markdown.encode("utf-8"))
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(markdown, encoding="utf-8")
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    q = report["quality"]
    ok = not q["missed_threats"] and report["robustness"]["runs_with_failures"] == 0
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
