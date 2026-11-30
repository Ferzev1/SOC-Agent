"""Consolidated alert report generator (HTML and pure-Python PDF) for SOC-Agent."""
import html
import json
from datetime import datetime, timezone
from typing import Any, Dict, List


def _safe(val: Any, default: str = "N/A") -> str:
    if val is None or val == "":
        return default
    return str(val)


def _pdf_escape(text: str) -> str:
    # Convert to Latin-1 compatible string for standard PDF Helvetica font
    cleaned = text.encode("latin-1", errors="replace").decode("latin-1")
    return cleaned.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap_text(text: str, width: int = 88) -> List[str]:
    words = text.split()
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


def _extract_analyst_fields(traces: List[Dict[str, Any]]) -> Dict[str, Any]:
    for t in traces:
        if t.get("agent_name") == "AnalystAgent" and isinstance(t.get("output_json"), dict):
            return t["output_json"]
    return {}


def render_html_report(detail: Dict[str, Any]) -> str:
    """Render a complete Spanish HTML report for a single alert."""
    alert = detail["alert"]
    iocs = detail.get("iocs", [])
    recs = detail.get("recommendations", [])
    evidences = detail.get("evidences", [])
    traces = detail.get("agent_traces", [])
    analyst_out = _extract_analyst_fields(traces)

    verdict = _safe(analyst_out.get("verdict"), "Pendiente de análisis")
    summary_text = _safe(analyst_out.get("summary"), "Sin resumen de análisis disponible.")
    generated_at = datetime.now(timezone.utc).isoformat()

    ioc_rows = ""
    for i in iocs:
        det = i.get("details") or {}
        vt = det.get("virustotal") or {}
        ab = det.get("abuseipdb") or {}
        otx = det.get("alienvault_otx") or {}
        vt_txt = f"{_safe(vt.get('reputation'))} (score: {_safe(vt.get('score'))}, modo: {_safe(vt.get('mode'))})"
        ab_txt = (
            f"{_safe(ab.get('reputation'))} (score: {_safe(ab.get('score'))}, modo: {_safe(ab.get('mode'))})"
            if ab.get("applicable", True)
            else "No aplicable"
        )
        otx_txt = f"{_safe(otx.get('reputation'))} (modo: {_safe(otx.get('mode'))})"
        ioc_rows += f"""
        <tr>
          <td>{html.escape(_safe(i.get('ioc_type')).upper())}</td>
          <td><code>{html.escape(_safe(i.get('ioc_value')))}</code></td>
          <td>{html.escape(_safe(i.get('reputation')))} ({html.escape(_safe(i.get('malicious_score')))}/100)</td>
          <td>{html.escape(vt_txt)}</td>
          <td>{html.escape(ab_txt)}</td>
          <td>{html.escape(otx_txt)}</td>
        </tr>"""
    if not ioc_rows:
        ioc_rows = '<tr><td colspan="6">No se identificaron IoCs externos.</td></tr>'

    rec_rows = ""
    for r in recs:
        dec = _safe(r.get("decision"), "pending")
        dec_es = {"approved": "APROBADA", "rejected": "RECHAZADA"}.get(dec, "PENDIENTE")
        rec_rows += f"""
        <tr>
          <td><strong>{html.escape(_safe(r.get('action_title')))}</strong><br/><small>{html.escape(_safe(r.get('description')))}</small></td>
          <td>{html.escape(_safe(r.get('category')))}</td>
          <td>{html.escape(_safe(r.get('urgency')))}</td>
          <td>{html.escape(dec_es)}</td>
          <td>{html.escape(_safe(r.get('decided_by'), '-'))}<br/><small>{html.escape(_safe(r.get('decision_comments'), ''))}</small></td>
        </tr>"""
    if not rec_rows:
        rec_rows = '<tr><td colspan="5">Sin recomendaciones registradas.</td></tr>'

    trace_rows = ""
    for t in traces:
        trace_rows += f"""
        <tr>
          <td>{html.escape(_safe(t.get('step_order')))}</td>
          <td>{html.escape(_safe(t.get('agent_name')))}</td>
          <td>{html.escape(_safe(t.get('status')))}</td>
          <td>{html.escape(_safe(t.get('duration_ms')))} ms</td>
          <td>{round(float(t.get('quality_score') or 0) * 100)}%</td>
          <td>{html.escape(_safe(t.get('summary')))}</td>
        </tr>"""
    if not trace_rows:
        trace_rows = '<tr><td colspan="6">Sin trazas de ejecución registradas.</td></tr>'

    ev_items = "".join(f"<li>{html.escape(str(e))}</li>" for e in evidences) or "<li>Sin evidencias registradas.</li>"

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <title>Informe de Alerta #{html.escape(_safe(alert.get('id')))} - SOC-Agent</title>
  <style>
    body {{ font-family: Arial, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }}
    h1 {{ border-bottom: 2px solid #2563eb; padding-bottom: 8px; }}
    h2 {{ margin-top: 24px; color: #1e293b; font-size: 16px; border-left: 4px solid #2563eb; padding-left: 8px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; }}
    .meta-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; background: #f8fafc; padding: 12px; border: 1px solid #e2e8f0; }}
  </style>
</head>
<body>
  <h1>Informe Consolidado de Alerta SOC #{html.escape(_safe(alert.get('id')))}</h1>
  <p><small>Generado: {html.escape(generated_at)} · Modo Asesoría (Sin Acciones Reales)</small></p>

  <h2>1. Identificación y Origen</h2>
  <div class="meta-grid">
    <div><strong>ID Interno / Externo:</strong> #{html.escape(_safe(alert.get('id')))} / {html.escape(_safe(alert.get('external_id')))}</div>
    <div><strong>Título:</strong> {html.escape(_safe(alert.get('title')))}</div>
    <div><strong>Fuente de origen:</strong> {html.escape(_safe(alert.get('source')))} ({html.escape(_safe(alert.get('event_type')))})</div>
    <div><strong>Fecha de recepción:</strong> {html.escape(_safe(alert.get('created_at')))}</div>
    <div><strong>Host / Usuario:</strong> {html.escape(_safe(alert.get('hostname')))} / {html.escape(_safe(alert.get('username')))}</div>
    <div><strong>Severidad actual:</strong> {html.escape(_safe(alert.get('severity')).upper())}</div>
  </div>
  <p><strong>Descripción:</strong> {html.escape(_safe(alert.get('description')))}</p>

  <h2>2. Resumen del Análisis y Evaluación de Riesgo</h2>
  <div class="meta-grid">
    <div><strong>Clasificación (AnalystAgent):</strong> {html.escape(_safe(alert.get('classification'), 'Sin clasificar'))}</div>
    <div><strong>Estimación de falso positivo:</strong> {html.escape(verdict)}</div>
    <div><strong>Mapeo MITRE ATT&amp;CK:</strong> {html.escape(_safe(alert.get('mitre_tactic')))} / {html.escape(_safe(alert.get('mitre_technique')))}</div>
    <div><strong>Puntuación de riesgo / Confianza:</strong> {html.escape(_safe(alert.get('risk_score'), '0'))}/100 · {round(float(alert.get('confidence') or 0) * 100)}%</div>
    <div><strong>Prioridad asignada:</strong> {html.escape(_safe(alert.get('priority'), 'P4'))}</div>
    <div><strong>Información CVE / EPSS:</strong> No disponible / No enriquecido en esta alerta</div>
  </div>
  <p><strong>Resumen:</strong> {html.escape(summary_text)}</p>
  <p><strong>Evidencias clave:</strong></p>
  <ul>{ev_items}</ul>

  <h2>3. IoCs Identificados e Inteligencia de Amenazas</h2>
  <table>
    <thead><tr><th>Tipo</th><th>Valor</th><th>Reputación</th><th>VirusTotal</th><th>AbuseIPDB</th><th>AlienVault OTX</th></tr></thead>
    <tbody>{ioc_rows}</tbody>
  </table>

  <h2>4. Recomendaciones de Mitigación y Decisiones Humanas</h2>
  <table>
    <thead><tr><th>Acción</th><th>Categoría</th><th>Urgencia</th><th>Estado</th><th>Responsable / Comentarios</th></tr></thead>
    <tbody>{rec_rows}</tbody>
  </table>

  <h2>5. Trazabilidad de Ejecución Multiagente</h2>
  <table>
    <thead><tr><th>Paso</th><th>Agente</th><th>Estado</th><th>Duración</th><th>Calidad</th><th>Resumen</th></tr></thead>
    <tbody>{trace_rows}</tbody>
  </table>
</body>
</html>"""


def render_pdf_report(detail: Dict[str, Any]) -> bytes:
    """Render a valid multi-page PDF 1.4 report in pure Python without external dependencies."""
    alert = detail["alert"]
    iocs = detail.get("iocs", [])
    recs = detail.get("recommendations", [])
    evidences = detail.get("evidences", [])
    traces = detail.get("agent_traces", [])
    analyst_out = _extract_analyst_fields(traces)

    lines: List[str] = [
        f"INFORME CONSOLIDADO DE ALERTA SOC #{_safe(alert.get('id'))}",
        f"Generado: {datetime.now(timezone.utc).isoformat()} | Modo Asesoria",
        "=" * 82,
        f"Titulo: {_safe(alert.get('title'))}",
        f"ID Externo: {_safe(alert.get('external_id'))} | Fuente: {_safe(alert.get('source'))}",
        f"Fecha de recepcion: {_safe(alert.get('created_at'))}",
        f"Host: {_safe(alert.get('hostname'))} | Usuario: {_safe(alert.get('username'))}",
        f"Severidad: {_safe(alert.get('severity')).upper()} | Prioridad: {_safe(alert.get('priority'), 'P4')}",
        f"Riesgo: {_safe(alert.get('risk_score'), '0')}/100 | Confianza: {round(float(alert.get('confidence') or 0) * 100)}%",
        f"Clasificacion: {_safe(alert.get('classification'), 'Sin clasificar')}",
        f"Estimacion falso positivo: {_safe(analyst_out.get('verdict'), 'Pendiente')}",
        f"MITRE ATT&CK: {_safe(alert.get('mitre_tactic'))} / {_safe(alert.get('mitre_technique'))}",
        "CVE / EPSS: No disponible / No enriquecido",
        "",
        "DESCRIPCION:",
    ]
    lines.extend(_wrap_text(_safe(alert.get("description"))))
    lines.extend(["", "RESUMEN DEL ANALISIS:"])
    lines.extend(_wrap_text(_safe(analyst_out.get("summary"), "Sin resumen disponible.")))

    lines.extend(["", "EVIDENCIAS CLAVE:"])
    for ev in evidences or ["Sin evidencias registradas."]:
        lines.extend(_wrap_text(f"- {ev}"))

    lines.extend(["", "IOCS E INTELIGENCIA DE AMENAZAS:"])
    if not iocs:
        lines.append("- No se identificaron IoCs externos.")
    for i in iocs:
        det = i.get("details") or {}
        vt = det.get("virustotal") or {}
        ab = det.get("abuseipdb") or {}
        otx = det.get("alienvault_otx") or {}
        lines.extend(
            _wrap_text(
                f"- [{_safe(i.get('ioc_type')).upper()}] {_safe(i.get('ioc_value'))} | "
                f"Rep: {_safe(i.get('reputation'))} ({_safe(i.get('malicious_score'))}/100) | "
                f"VT: {_safe(vt.get('mode'))} | AbuseIPDB: {_safe(ab.get('mode'), 'n/a')} | OTX: {_safe(otx.get('mode'))}"
            )
        )

    lines.extend(["", "RECOMENDACIONES Y DECISIONES HUMANAS:"])
    if not recs:
        lines.append("- Sin recomendaciones registradas.")
    for r in recs:
        dec = _safe(r.get("decision"), "pending")
        dec_es = {"approved": "APROBADA", "rejected": "RECHAZADA"}.get(dec, "PENDIENTE")
        lines.extend(_wrap_text(f"- {_safe(r.get('action_title'))} [{dec_es}] (Urgencia: {_safe(r.get('urgency'))})"))
        if r.get("decided_by"):
            lines.extend(_wrap_text(f"  Responsable: @{r['decided_by']} | Comentario: {_safe(r.get('decision_comments'), '-')}"))

    lines.extend(["", "TRAZABILIDAD DE AGENTES:"])
    for t in traces or []:
        lines.extend(
            _wrap_text(
                f"- Paso {_safe(t.get('step_order'))}: {_safe(t.get('agent_name'))} "
                f"({_safe(t.get('duration_ms'))} ms) - {_safe(t.get('summary'))}"
            )
        )

    # Paginate into 46 lines per page
    page_size = 46
    pages = [lines[i : i + page_size] for i in range(0, len(lines), page_size)] or [[""]]

    objects: List[bytes] = []
    # 1: Catalog, 2: Pages, 3: Font
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

    page_obj_nums = []
    next_obj = 4
    content_objs: List[bytes] = []
    page_objs: List[bytes] = []

    for page_lines in pages:
        content_id = next_obj
        page_id = next_obj + 1
        next_obj += 2
        page_obj_nums.append(page_id)

        stream_cmds = ["BT", "/F1 10 Tf", "45 760 Td", "14 TL"]
        for idx, line in enumerate(page_lines):
            escaped = _pdf_escape(line)
            if idx == 0:
                stream_cmds.append(f"({escaped}) Tj")
            else:
                stream_cmds.append(f"T* ({escaped}) Tj")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1", errors="replace")

        content_objs.append(
            f"{content_id} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )
        page_objs.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n".encode("ascii")
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_obj_nums)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_nums)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")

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
    pdf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)
