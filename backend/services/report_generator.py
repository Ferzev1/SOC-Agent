"""Generador de reportes (HTML y PDF en Python puro) para SOC-Agent.

- Reporte por alerta: identificación, análisis (LLM/reglas), falso positivo, CVE/EPSS, IoC,
  recomendaciones con decisiones humanas y trazabilidad de los cinco agentes.
- Reporte resumen: métricas globales de tiempo y calidad del análisis multiagente.
"""
import html
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

SEVERITY_ES = {"critical": "CRÍTICA", "high": "ALTA", "medium": "MEDIA", "low": "BAJA", "info": "INFORMATIVA"}
STATUS_ES = {
    "open": "Abierta", "under_review": "En revisión", "resolved": "Resuelta",
    "false_positive": "Falso positivo", "archived": "Archivada",
}
REPUTATION_ES = {
    "malicious": "Malicioso", "suspicious": "Sospechoso", "clean": "Sin indicios maliciosos",
    "allowlisted": "En lista de permitidos", "unknown": "Desconocido", "no_data": "Sin datos",
    "rate_limited": "Límite de consultas", "error": "Error", "not_enabled": "No habilitado",
}
MODE_ES = {"live": "real", "simulated": "simulado", "mixed": "mixto", "disabled": "deshabilitado",
           "local": "local", "unavailable": "no disponible"}
AGENT_ES = {
    "CollectorAgent": "Agente Recolector (CollectorAgent)",
    "AnalystAgent": "Agente Analista (AnalystAgent)",
    "PrioritizerAgent": "Agente Priorizador (PrioritizerAgent)",
    "MitigationAdvisorAgent": "Agente Asesor de Mitigación (MitigationAdvisorAgent)",
    "OrchestratorAgent": "Agente Orquestador (OrchestratorAgent)",
}
METHOD_ES = {
    "llm": "Modelo de lenguaje (LLM)",
    "rules": "Reglas deterministas",
    "fallback": "Reglas (respaldo por fallo del LLM)",
}
TRACE_STATUS_ES = {"completed": "Completado", "failed": "Fallido", "completed_with_errors": "Completado con errores"}
DECISION_ES = {"approved": "APROBADA", "rejected": "RECHAZADA", "pending": "PENDIENTE"}
DISCLAIMER = "Modo asesoría: SOC-Agent no ejecuta acciones reales sobre firewalls, cuentas ni infraestructura."


def _safe(val: Any, default: str = "N/D") -> str:
    if val is None or val == "":
        return default
    return str(val)


def _e(val: Any, default: str = "N/D") -> str:
    return html.escape(_safe(val, default))


def _pct(val: Any) -> str:
    try:
        return f"{round(float(val) * 100)}%"
    except (TypeError, ValueError):
        return "N/D"


def _epss(val: Any) -> str:
    try:
        return f"{round(float(val) * 100, 2)}%"
    except (TypeError, ValueError):
        return "N/D"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _fmt_date(val: Optional[str]) -> str:
    if not val:
        return "N/D"
    try:
        return datetime.fromisoformat(str(val).replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return str(val)


def _analysis(detail: Dict[str, Any]) -> Dict[str, Any]:
    if detail.get("analysis"):
        return detail["analysis"]
    for t in detail.get("agent_traces", []):
        if t.get("agent_name") == "AnalystAgent" and isinstance(t.get("output_json"), dict):
            return t["output_json"]
    return {}


# ====================================================================== HTML por alerta

HTML_STYLE = """
    body { font-family: Arial, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }
    h1 { border-bottom: 2px solid #2563eb; padding-bottom: 8px; font-size: 22px; }
    h2 { margin-top: 26px; color: #1e293b; font-size: 16px; border-left: 4px solid #2563eb; padding-left: 8px; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }
    th, td { border: 1px solid #cbd5e1; padding: 7px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; }
    .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; background: #f8fafc;
                 padding: 12px; border: 1px solid #e2e8f0; }
    .note { font-size: 12px; color: #475569; }
    .warn { background: #fffbeb; border-left: 3px solid #d97706; padding: 8px; font-size: 13px; }
    .pos { color: #b91c1c; } .neg { color: #15803d; }
    footer { margin-top: 32px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; }
"""


def render_html_report(detail: Dict[str, Any], generated_by: Optional[str] = None) -> str:
    alert = detail["alert"]
    iocs = detail.get("iocs", [])
    cves = detail.get("cves", [])
    recs = detail.get("recommendations", [])
    evidences = detail.get("evidences", [])
    traces = detail.get("agent_traces", [])
    analysis = _analysis(detail)
    fp = analysis.get("false_positive") or {}
    progress = detail.get("approval_progress") or {}

    method = METHOD_ES.get(analysis.get("analysis_method"), "Pendiente de análisis")
    if analysis.get("analysis_method") == "llm":
        method += f" · {_safe(analysis.get('llm_provider'))} / {_safe(analysis.get('llm_model'))}"

    ioc_rows = ""
    for i in iocs:
        det = i.get("details") or {}
        cells = []
        for key in ("virustotal", "abuseipdb", "alienvault_otx"):
            p = det.get(key) or {}
            if det.get("allowlisted"):
                cells.append("No consultado (permitido)")
            elif p.get("applicable") is False:
                cells.append("No aplicable")
            else:
                cells.append(f"{REPUTATION_ES.get(p.get('reputation'), _safe(p.get('reputation')))} "
                             f"(puntuación {_safe(p.get('score'))}, modo {MODE_ES.get(p.get('mode'), _safe(p.get('mode')))})")
        ioc_rows += (
            f"<tr><td>{_e(_safe(i.get('ioc_type')).upper())}</td><td><code>{_e(i.get('ioc_value'))}</code></td>"
            f"<td>{_e(REPUTATION_ES.get(i.get('reputation'), i.get('reputation')))} ({_e(i.get('malicious_score'))}/100)</td>"
            + "".join(f"<td>{html.escape(c)}</td>" for c in cells) + "</tr>"
        )
    ioc_rows = ioc_rows or '<tr><td colspan="6">No se identificaron IoC externos.</td></tr>'

    cve_rows = "".join(
        f"<tr><td><code>{_e(c.get('cve_id'))}</code></td><td>{_epss(c.get('epss'))}"
        f"{' (percentil ' + _pct(c.get('epss_percentile')) + ')' if c.get('epss_percentile') is not None else ''}</td>"
        f"<td>{_e(c.get('cvss_score'))} {_e(c.get('cvss_severity'), '')}</td>"
        f"<td>{'Sí' if c.get('kev') else 'No'}</td><td>{_e(c.get('risk_level'))}</td>"
        f"<td>{_e(MODE_ES.get(c.get('mode'), c.get('mode')))}</td></tr>"
        for c in cves
    ) or '<tr><td colspan="6">La alerta no referencia CVE; no aplica análisis EPSS/CVSS.</td></tr>'

    rec_rows = ""
    for r in recs:
        dec = _safe(r.get("decision"), "pending")
        rec_rows += (
            f"<tr><td><strong>{_e(r.get('action_title'))}</strong><br/><small>{_e(r.get('description'))}</small>"
            f"<br/><small class='note'>Motivo: {_e(r.get('rationale'), 'N/D')}</small></td>"
            f"<td>{_e(r.get('category'))}</td><td>{_e(r.get('urgency'))}</td><td>{_e(r.get('impact'))}</td>"
            f"<td>{_e(DECISION_ES.get(dec, dec))}</td>"
            f"<td>{_e(r.get('decided_by'), '-')}<br/><small>{_e(r.get('decision_comments'), '')}</small>"
            f"<br/><small>{_e(_fmt_date(r.get('decided_at')) if r.get('decided_at') else '')}</small></td></tr>"
        )
    rec_rows = rec_rows or '<tr><td colspan="6">Sin recomendaciones registradas.</td></tr>'

    trace_rows = "".join(
        f"<tr><td>{_e(t.get('step_order'))}</td><td>{_e(AGENT_ES.get(t.get('agent_name'), t.get('agent_name')))}</td>"
        f"<td>{_e(TRACE_STATUS_ES.get(t.get('status'), t.get('status')))}</td><td>{_e(t.get('duration_ms'))} ms</td>"
        f"<td>{_pct(t.get('quality_score'))}</td><td>{_e(t.get('summary'))}"
        f"{'<br/><small class=pos>Error: ' + _e(t.get('error')) + '</small>' if t.get('error') else ''}</td></tr>"
        for t in traces
    ) or '<tr><td colspan="6">Sin trazas de ejecución registradas.</td></tr>'

    breakdown_rows = "".join(
        f"<tr><td>{_e(b.get('component'))}</td><td class='{'neg' if (b.get('points') or 0) < 0 else 'pos'}'>"
        f"{_e(b.get('points'))}</td><td>{_e(b.get('detail'))}</td></tr>"
        for b in analysis.get("score_breakdown", [])
    ) or '<tr><td colspan="3">Sin desglose disponible.</td></tr>'

    def factor_list(items: List[Dict[str, Any]]) -> str:
        return "".join(f"<li>{_e(f.get('factor'))} <small>(+{_e(f.get('points'))})</small></li>" for f in items) \
            or "<li>Ninguno</li>"

    ev_items = "".join(f"<li>{html.escape(str(e))}</li>" for e in evidences) or "<li>Sin evidencias registradas.</li>"
    missing = "".join(f"<li>{html.escape(str(m))}</li>" for m in analysis.get("missing_data", []) or [])
    guardrails = analysis.get("guardrail_notes") or []
    guard_html = (
        "<div class='warn'><strong>Controles aplicados a la salida del modelo:</strong><ul>"
        + "".join(f"<li>{html.escape(str(g))}</li>" for g in guardrails) + "</ul></div>"
    ) if guardrails else ""
    fallback_html = (
        f"<div class='warn'>El LLM no estuvo disponible y se usaron reglas: {_e(analysis.get('fallback_reason'))}</div>"
        if analysis.get("fallback_reason") else ""
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <title>Informe de Alerta #{_e(alert.get('id'))} - SOC-Agent</title>
  <style>{HTML_STYLE}</style>
</head>
<body>
  <h1>Informe Consolidado de Alerta SOC #{_e(alert.get('id'))}</h1>
  <p class="note">Generado: {_now()}{' por ' + _e(generated_by) if generated_by else ''} · {DISCLAIMER}</p>

  <h2>1. Identificación y origen</h2>
  <div class="meta-grid">
    <div><strong>ID interno / externo:</strong> #{_e(alert.get('id'))} / {_e(alert.get('external_id'))}</div>
    <div><strong>Título:</strong> {_e(alert.get('title'))}</div>
    <div><strong>Fuente de origen:</strong> {_e(alert.get('source'))} ({_e(alert.get('event_type'))})</div>
    <div><strong>Fecha del evento / recepción:</strong> {_e(_fmt_date(alert.get('timestamp')))} / {_e(_fmt_date(alert.get('created_at')))}</div>
    <div><strong>Equipo / usuario:</strong> {_e(alert.get('hostname'))} / {_e(alert.get('username'))}</div>
    <div><strong>Estado:</strong> {_e(STATUS_ES.get(alert.get('status'), alert.get('status')))}</div>
    <div><strong>Severidad original / calculada:</strong> {_e(SEVERITY_ES.get(alert.get('original_severity'), alert.get('original_severity')))} / {_e(SEVERITY_ES.get(alert.get('severity'), alert.get('severity')))}</div>
    <div><strong>Último análisis:</strong> {_e(_fmt_date(alert.get('analyzed_at')))} ({_e(alert.get('analysis_duration_ms'), '0')} ms)</div>
  </div>
  <p><strong>Descripción:</strong> {_e(alert.get('description'))}</p>

  <h2>2. Resultado del análisis</h2>
  <div class="meta-grid">
    <div><strong>Método de análisis:</strong> {html.escape(method)}</div>
    <div><strong>Clasificación:</strong> {_e(alert.get('classification'), 'Sin clasificar')}</div>
    <div><strong>Veredicto:</strong> {_e(analysis.get('verdict') or alert.get('verdict'), 'Pendiente de análisis')}</div>
    <div><strong>MITRE ATT&amp;CK:</strong> {_e(alert.get('mitre_tactic'))} / {_e(alert.get('mitre_technique'))}</div>
    <div><strong>Riesgo / prioridad:</strong> {_e(alert.get('risk_score'), '0')}/100 · {_e(alert.get('priority'), 'P4')}</div>
    <div><strong>Confianza:</strong> {_pct(alert.get('confidence'))}</div>
  </div>
  {fallback_html}
  <p><strong>Resumen:</strong> {_e(analysis.get('summary'), 'Sin resumen de análisis disponible.')}</p>
  <p><strong>Razonamiento:</strong> {_e(analysis.get('rationale'), 'N/D')}</p>
  <p class="note"><strong>Justificación de la confianza:</strong> {_e(analysis.get('confidence_justification'), 'N/D')}</p>
  {guard_html}
  <p><strong>Evidencias clave:</strong></p>
  <ul>{ev_items}</ul>
  {('<p><strong>Datos faltantes:</strong></p><ul>' + missing + '</ul>') if missing else ''}

  <h2>3. Evaluación de falso positivo</h2>
  <p><strong>Probabilidad de falso positivo:</strong> {_e(fp.get('likelihood_pct'), 'N/D')}% · <strong>Justificación:</strong> {_e(fp.get('justification'), 'No evaluado')}</p>
  {('<p class="note"><strong>Opinión del LLM:</strong> ' + _e(fp.get('llm_justification')) + '</p>') if fp.get('llm_justification') else ''}
  <table><thead><tr><th>Factores a favor de falso positivo</th><th>Factores en contra (indican amenaza)</th></tr></thead>
  <tbody><tr><td><ul>{factor_list(fp.get('factors_fp', []))}</ul></td><td><ul>{factor_list(fp.get('factors_tp', []))}</ul></td></tr></tbody></table>

  <h2>4. Cálculo del riesgo</h2>
  <table><thead><tr><th>Componente</th><th>Puntos</th><th>Detalle</th></tr></thead><tbody>{breakdown_rows}</tbody></table>

  <h2>5. Vulnerabilidades (CVE / EPSS / CVSS / KEV)</h2>
  <table><thead><tr><th>CVE</th><th>EPSS</th><th>CVSS</th><th>CISA KEV</th><th>Riesgo</th><th>Modo</th></tr></thead>
  <tbody>{cve_rows}</tbody></table>

  <h2>6. IoC identificados e inteligencia de amenazas</h2>
  <table><thead><tr><th>Tipo</th><th>Valor</th><th>Reputación</th><th>VirusTotal</th><th>AbuseIPDB</th><th>AlienVault OTX</th></tr></thead>
  <tbody>{ioc_rows}</tbody></table>

  <h2>7. Recomendaciones y aprobación humana</h2>
  <p class="note">Revisadas {_e(progress.get('decided'), '0')} de {_e(progress.get('total'), '0')}
     (aprobadas {_e(progress.get('approved'), '0')}, rechazadas {_e(progress.get('rejected'), '0')}).
     Aprobar una recomendación no ejecuta ninguna acción.</p>
  <table><thead><tr><th>Acción</th><th>Categoría</th><th>Urgencia</th><th>Impacto</th><th>Estado</th><th>Responsable / comentarios</th></tr></thead>
  <tbody>{rec_rows}</tbody></table>

  <h2>8. Trazabilidad de la ejecución multiagente</h2>
  <p class="note">Ejecución: {_e(traces[0].get('run_id') if traces else None)} · Análisis realizados sobre esta alerta: {len(detail.get('analysis_runs', []) or [])}</p>
  <table><thead><tr><th>Paso</th><th>Agente</th><th>Estado</th><th>Duración</th><th>Calidad</th><th>Resumen</th></tr></thead>
  <tbody>{trace_rows}</tbody></table>

  <footer>{DISCLAIMER}</footer>
</body>
</html>"""


# ====================================================================== PDF

Line = Tuple[str, str]  # (estilo, texto) con estilo en {"title", "h", "b", "t"}


def _wrap_text(text: str, width: int = 92) -> List[str]:
    words = str(text).split()
    if not words:
        return [""]
    lines: List[str] = []
    current = words[0]
    for w in words[1:]:
        if len(current) + 1 + len(w) <= width:
            current += " " + w
        else:
            lines.append(current)
            current = w
    lines.append(current)
    return lines


def _pdf_escape(text: str) -> str:
    # Helvetica con WinAnsiEncoding admite acentos y eñes (latin-1).
    cleaned = text.encode("latin-1", errors="replace").decode("latin-1")
    return cleaned.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf(lines: List[Line]) -> bytes:
    styles = {"title": ("F2", 14, 20), "h": ("F2", 11, 18), "b": ("F2", 9.5, 13), "t": ("F1", 9.5, 13)}
    top, bottom = 760, 50
    pages: List[List[Tuple[str, str]]] = [[]]
    y = top
    for style, text in lines:
        _, _, lead = styles[style]
        if y - lead < bottom:
            pages.append([])
            y = top
        pages[-1].append((style, text))
        y -= lead

    objects: List[bytes] = [b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"]
    content_objs, page_objs, page_ids = [], [], []
    next_obj = 5
    total = len(pages)
    for page_no, page in enumerate(pages, start=1):
        content_id, page_id = next_obj, next_obj + 1
        next_obj += 2
        page_ids.append(page_id)
        cmds = []
        y = top
        for style, text in page:
            font, size, lead = styles[style]
            cmds.append(f"BT /{font} {size} Tf 45 {y} Td ({_pdf_escape(text)}) Tj ET")
            y -= lead
        cmds.append(f"BT /F1 8 Tf 45 30 Td ({_pdf_escape(f'SOC-Agent · Página {page_no} de {total} · Solo asesoría')}) Tj ET")
        stream = "\n".join(cmds).encode("latin-1", errors="replace")
        content_objs.append(
            f"{content_id} 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream\nendobj\n"
        )
        page_objs.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n")
    for c_obj, p_obj in zip(content_objs, page_objs):
        objects.append(c_obj)
        objects.append(p_obj)

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii"))
    return bytes(pdf)


class _Lines:
    def __init__(self) -> None:
        self.items: List[Line] = []

    def title(self, text: str) -> None:
        self.items.append(("title", text))

    def h(self, text: str) -> None:
        self.items.append(("t", ""))
        self.items.append(("h", text))

    def t(self, text: str, bold: bool = False, indent: str = "") -> None:
        for i, line in enumerate(_wrap_text(text, 92 - len(indent))):
            self.items.append(("b" if bold else "t", (indent if i == 0 else " " * len(indent)) + line))


def render_pdf_report(detail: Dict[str, Any], generated_by: Optional[str] = None) -> bytes:
    alert = detail["alert"]
    analysis = _analysis(detail)
    fp = analysis.get("false_positive") or {}
    progress = detail.get("approval_progress") or {}
    L = _Lines()

    L.title(f"Informe Consolidado de Alerta SOC #{_safe(alert.get('id'))}")
    L.t(f"Generado: {_now()}{' por ' + generated_by if generated_by else ''}")
    L.t(DISCLAIMER)

    L.h("1. Identificación y origen")
    L.t(f"Título: {_safe(alert.get('title'))}")
    L.t(f"ID externo: {_safe(alert.get('external_id'))} | Fuente: {_safe(alert.get('source'))} ({_safe(alert.get('event_type'))})")
    L.t(f"Fecha del evento: {_fmt_date(alert.get('timestamp'))} | Recepción: {_fmt_date(alert.get('created_at'))}")
    L.t(f"Equipo: {_safe(alert.get('hostname'))} | Usuario: {_safe(alert.get('username'))} | "
        f"Estado: {STATUS_ES.get(alert.get('status'), _safe(alert.get('status')))}")
    L.t(f"Descripción: {_safe(alert.get('description'))}")

    L.h("2. Resultado del análisis")
    method = METHOD_ES.get(analysis.get("analysis_method"), "Pendiente de análisis")
    if analysis.get("analysis_method") == "llm":
        method += f" ({_safe(analysis.get('llm_provider'))} / {_safe(analysis.get('llm_model'))})"
    L.t(f"Método: {method}")
    if analysis.get("fallback_reason"):
        L.t(f"Motivo del respaldo: {analysis['fallback_reason']}")
    L.t(f"Clasificación: {_safe(alert.get('classification'), 'Sin clasificar')}")
    L.t(f"Veredicto: {_safe(analysis.get('verdict') or alert.get('verdict'), 'Pendiente')}")
    L.t(f"MITRE ATT&CK: {_safe(alert.get('mitre_tactic'))} / {_safe(alert.get('mitre_technique'))}")
    L.t(f"Severidad original/calculada: {SEVERITY_ES.get(alert.get('original_severity'), _safe(alert.get('original_severity')))}"
        f" / {SEVERITY_ES.get(alert.get('severity'), _safe(alert.get('severity')))} | Riesgo: {_safe(alert.get('risk_score'), '0')}/100"
        f" | Prioridad: {_safe(alert.get('priority'), 'P4')} | Confianza: {_pct(alert.get('confidence'))}")
    L.t(f"Resumen: {_safe(analysis.get('summary'), 'Sin resumen disponible.')}")
    L.t("Evidencias clave:", bold=True)
    for ev in detail.get("evidences") or ["Sin evidencias registradas."]:
        L.t(f"- {ev}", indent="  ")
    for g in analysis.get("guardrail_notes") or []:
        L.t(f"! Control aplicado: {g}", indent="  ")

    L.h("3. Evaluación de falso positivo")
    L.t(f"Probabilidad: {_safe(fp.get('likelihood_pct'))}% | {_safe(fp.get('justification'), 'No evaluado')}")
    L.t("A favor de falso positivo:", bold=True)
    for f in fp.get("factors_fp") or [{"factor": "Ninguno", "points": 0}]:
        L.t(f"- {f['factor']} (+{f['points']})", indent="  ")
    L.t("En contra (indican amenaza):", bold=True)
    for f in fp.get("factors_tp") or [{"factor": "Ninguno", "points": 0}]:
        L.t(f"- {f['factor']} (+{f['points']})", indent="  ")

    L.h("4. Cálculo del riesgo")
    for b in analysis.get("score_breakdown") or []:
        L.t(f"- {b['component']}: {b['points']} puntos ({b['detail']})", indent="  ")

    L.h("5. Vulnerabilidades (CVE / EPSS / CVSS / KEV)")
    cves = detail.get("cves", [])
    if not cves:
        L.t("La alerta no referencia CVE; no aplica análisis EPSS/CVSS.")
    for c in cves:
        L.t(f"- {c.get('cve_id')}: EPSS {_epss(c.get('epss'))} | CVSS {_safe(c.get('cvss_score'))} | "
            f"KEV {'Sí' if c.get('kev') else 'No'} | Riesgo {_safe(c.get('risk_level'))} | "
            f"Modo {MODE_ES.get(c.get('mode'), _safe(c.get('mode')))}", indent="  ")

    L.h("6. IoC e inteligencia de amenazas")
    iocs = detail.get("iocs", [])
    if not iocs:
        L.t("No se identificaron IoC externos.")
    for i in iocs:
        det = i.get("details") or {}
        modes = " | ".join(
            f"{name}: {MODE_ES.get((det.get(key) or {}).get('mode'), 'N/D')}"
            for key, name in (("virustotal", "VT"), ("abuseipdb", "AbuseIPDB"), ("alienvault_otx", "OTX"))
        )
        L.t(f"- [{_safe(i.get('ioc_type')).upper()}] {_safe(i.get('ioc_value'))} | "
            f"{REPUTATION_ES.get(i.get('reputation'), _safe(i.get('reputation')))} ({_safe(i.get('malicious_score'))}/100) | {modes}",
            indent="  ")

    L.h("7. Recomendaciones y aprobación humana")
    L.t(f"Revisadas {progress.get('decided', 0)} de {progress.get('total', 0)} "
        f"(aprobadas {progress.get('approved', 0)}, rechazadas {progress.get('rejected', 0)}).")
    for r in detail.get("recommendations") or []:
        dec = DECISION_ES.get(_safe(r.get("decision"), "pending"), "PENDIENTE")
        L.t(f"- {_safe(r.get('action_title'))} [{dec}] Urgencia {_safe(r.get('urgency'))}, impacto {_safe(r.get('impact'))}",
            bold=True, indent="  ")
        L.t(f"Motivo: {_safe(r.get('rationale'))}", indent="    ")
        if r.get("decided_by"):
            L.t(f"Responsable: {r['decided_by']} ({_fmt_date(r.get('decided_at'))}) | "
                f"Comentario: {_safe(r.get('decision_comments'), '-')}", indent="    ")

    L.h("8. Trazabilidad multiagente")
    for t in detail.get("agent_traces") or []:
        L.t(f"- Paso {_safe(t.get('step_order'))}: {AGENT_ES.get(t.get('agent_name'), _safe(t.get('agent_name')))} | "
            f"{TRACE_STATUS_ES.get(t.get('status'), _safe(t.get('status')))} | {_safe(t.get('duration_ms'))} ms | "
            f"calidad {_pct(t.get('quality_score'))}", indent="  ")
        L.t(_safe(t.get("summary")), indent="    ")

    return _build_pdf(L.items)


# ====================================================================== reporte resumen

def render_summary_html(metrics: Dict[str, Any], top_alerts: List[Dict[str, Any]], generated_by: Optional[str] = None) -> str:
    s = metrics["summary"]
    agent_rows = "".join(
        f"<tr><td>{_e(AGENT_ES.get(a['agent_name'], a['agent_name']))}</td><td>{_e(a['executions'])}</td>"
        f"<td>{_e(a['avg_duration_ms'])} ms</td><td>{_e(a.get('p95_duration_ms'))} ms</td>"
        f"<td>{_e(a['avg_quality_pct'])}%</td><td>{_e(a.get('success_rate_pct'))}%</td></tr>"
        for a in metrics.get("agent_performance", [])
    ) or '<tr><td colspan="6">Sin ejecuciones registradas.</td></tr>'
    verdict_rows = "".join(
        f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>" for k, v in metrics.get("by_verdict", {}).items()
    ) or '<tr><td colspan="2">Sin datos.</td></tr>'
    method_rows = "".join(
        f"<tr><td>{_e(METHOD_ES.get(k, k))}</td><td>{_e(v)}</td></tr>" for k, v in metrics.get("by_analysis_method", {}).items()
    ) or '<tr><td colspan="2">Sin datos.</td></tr>'
    alert_rows = "".join(
        f"<tr><td>#{_e(a['id'])}</td><td>{_e(a['title'])}</td><td>{_e(a['priority'])}</td><td>{_e(a['risk_score'])}</td>"
        f"<td>{_e(a.get('verdict'))}</td><td>{_e(STATUS_ES.get(a.get('status'), a.get('status')))}</td></tr>"
        for a in top_alerts
    ) or '<tr><td colspan="6">Sin alertas analizadas.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="es">
<head><meta charset="UTF-8" /><title>Reporte resumen - SOC-Agent</title><style>{HTML_STYLE}</style></head>
<body>
  <h1>Reporte Resumen del Análisis Multiagente</h1>
  <p class="note">Generado: {_now()}{' por ' + _e(generated_by) if generated_by else ''} · {DISCLAIMER}</p>

  <h2>1. Volumen y resultados</h2>
  <div class="meta-grid">
    <div><strong>Alertas totales / analizadas:</strong> {s['total_alerts']} / {s['analyzed_alerts']}</div>
    <div><strong>Riesgo promedio:</strong> {s['avg_risk_score']}/100</div>
    <div><strong>Confianza promedio:</strong> {s['avg_confidence_pct']}%</div>
    <div><strong>Probabilidad media de falso positivo:</strong> {s['avg_fp_likelihood_pct']}%</div>
    <div><strong>Posibles falsos positivos / confirmados:</strong> {s['likely_false_positives']} / {s['confirmed_false_positives']}</div>
    <div><strong>Recomendaciones pendientes / aprobadas / rechazadas:</strong> {s['recommendations_pending']} / {s['recommendations_approved']} / {s['recommendations_rejected']}</div>
  </div>

  <h2>2. Tiempo del análisis</h2>
  <div class="meta-grid">
    <div><strong>Tiempo medio por alerta:</strong> {s['avg_duration_ms']} ms</div>
    <div><strong>Percentil 95 por alerta:</strong> {s['p95_duration_ms']} ms</div>
  </div>

  <h2>3. Rendimiento y calidad por agente</h2>
  <table><thead><tr><th>Agente</th><th>Ejecuciones</th><th>Tiempo medio</th><th>P95</th><th>Calidad media</th><th>Éxito</th></tr></thead>
  <tbody>{agent_rows}</tbody></table>

  <h2>4. Veredictos y método de análisis</h2>
  <table><thead><tr><th>Veredicto</th><th>Alertas</th></tr></thead><tbody>{verdict_rows}</tbody></table>
  <table><thead><tr><th>Método</th><th>Alertas</th></tr></thead><tbody>{method_rows}</tbody></table>

  <h2>5. Alertas de mayor riesgo</h2>
  <table><thead><tr><th>ID</th><th>Título</th><th>Prioridad</th><th>Riesgo</th><th>Veredicto</th><th>Estado</th></tr></thead>
  <tbody>{alert_rows}</tbody></table>
  <footer>{DISCLAIMER}</footer>
</body>
</html>"""


def render_summary_pdf(metrics: Dict[str, Any], top_alerts: List[Dict[str, Any]], generated_by: Optional[str] = None) -> bytes:
    s = metrics["summary"]
    L = _Lines()
    L.title("Reporte Resumen del Análisis Multiagente")
    L.t(f"Generado: {_now()}{' por ' + generated_by if generated_by else ''}")
    L.t(DISCLAIMER)
    L.h("1. Volumen y resultados")
    L.t(f"Alertas totales: {s['total_alerts']} | Analizadas: {s['analyzed_alerts']} | Pendientes: {s['pending_alerts']}")
    L.t(f"Riesgo promedio: {s['avg_risk_score']}/100 | Confianza promedio: {s['avg_confidence_pct']}%")
    L.t(f"Probabilidad media de falso positivo: {s['avg_fp_likelihood_pct']}% | Posibles FP: {s['likely_false_positives']}"
        f" | Confirmados: {s['confirmed_false_positives']}")
    L.t(f"Recomendaciones: {s['recommendations_pending']} pendientes, {s['recommendations_approved']} aprobadas, "
        f"{s['recommendations_rejected']} rechazadas")
    L.h("2. Tiempo del análisis")
    L.t(f"Tiempo medio por alerta: {s['avg_duration_ms']} ms | Percentil 95: {s['p95_duration_ms']} ms")
    L.h("3. Rendimiento y calidad por agente")
    for a in metrics.get("agent_performance", []):
        L.t(f"- {AGENT_ES.get(a['agent_name'], a['agent_name'])}: {a['executions']} ejecuciones, media {a['avg_duration_ms']} ms, "
            f"P95 {a.get('p95_duration_ms')} ms, calidad {a['avg_quality_pct']}%, éxito {a.get('success_rate_pct')}%", indent="  ")
    L.h("4. Veredictos y método")
    for k, v in metrics.get("by_verdict", {}).items():
        L.t(f"- {k}: {v}", indent="  ")
    for k, v in metrics.get("by_analysis_method", {}).items():
        L.t(f"- {METHOD_ES.get(k, k)}: {v}", indent="  ")
    L.h("5. Alertas de mayor riesgo")
    for a in top_alerts:
        L.t(f"- #{a['id']} {a['title']} | {a['priority']} | riesgo {a['risk_score']} | {_safe(a.get('verdict'))}", indent="  ")
    return _build_pdf(L.items)
