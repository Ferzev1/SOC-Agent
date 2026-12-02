import {
  decisionBadge,
  methodBadge,
  priorityBadge,
  reputationBadge,
  severityBadge,
  statusBadge,
  traceStatusBadge,
  urgencyBadge,
  verdictBadge,
} from "./badges.js";
import {
  agentRole,
  escapeHtml as e,
  formatDate,
  translateAgent,
  translateEventType,
  translateImpact,
  translateIocType,
  translateMode,
  translateQueryStatus,
  translateSummary,
  translateTactic,
  translateTechnique,
} from "./i18n.js";

export function closeDetailPanel() {
  const panel = document.getElementById("detail-panel");
  panel.classList.add("hidden");
  panel.innerHTML = "";
}

const pct = (v) => `${Math.round((Number(v) || 0) * 100)}%`;
const muted = (text) => `<div style="color:var(--text-muted);font-size:12px;">${e(text)}</div>`;

function fpColor(likelihood) {
  if (likelihood >= 0.65) return "var(--success)";
  if (likelihood <= 0.35) return "var(--sev-critical)";
  return "var(--sev-medium)";
}

function renderFalsePositive(fp) {
  if (!fp) return "";
  const factors = (list) =>
    list && list.length
      ? `<ul class="factor-list">${list.map((f) => `<li>${e(f.factor)} <strong>+${Number(f.points)}</strong></li>`).join("")}</ul>`
      : muted("Ninguno");
  return `
    <div class="section-box">
      <div class="kpi-label-row">
        <span class="kpi-label">Evaluación de falso positivo</span>
        <strong style="font-size:13px;">${Number(fp.likelihood_pct) || 0}%</strong>
      </div>
      <div class="meter"><span style="width:${Number(fp.likelihood_pct) || 0}%;background:${fpColor(fp.likelihood)};"></span></div>
      <div style="font-size:12px;color:var(--text-secondary);margin-bottom:8px;">${e(fp.justification)}</div>
      ${fp.llm_justification ? `<div style="font-size:12px;color:var(--text-muted);margin-bottom:8px;"><strong>Opinión del LLM:</strong> ${e(fp.llm_justification)}</div>` : ""}
      <div class="factor-grid">
        <div><div class="kpi-label" style="margin-bottom:4px;">A favor de falso positivo</div>${factors(fp.factors_fp)}</div>
        <div><div class="kpi-label" style="margin-bottom:4px;">Indican amenaza</div>${factors(fp.factors_tp)}</div>
      </div>
    </div>`;
}

function renderBreakdown(items) {
  if (!items || !items.length) return "";
  return `
    <div class="section-box">
      <div class="kpi-label" style="margin-bottom:4px;">Cálculo del riesgo (Agente Priorizador)</div>
      <table class="mini-table">
        <thead><tr><th>Componente</th><th>Puntos</th><th>Detalle</th></tr></thead>
        <tbody>
          ${items.map((b) => `
            <tr>
              <td>${e(b.component)}</td>
              <td style="color:${b.points < 0 ? "var(--success)" : "var(--sev-critical)"};font-weight:600;">${b.points > 0 ? "+" : ""}${Number(b.points)}</td>
              <td>${e(b.detail)}</td>
            </tr>`).join("")}
        </tbody>
      </table>
    </div>`;
}

function renderRecommendation(r, { readOnly = false } = {}) {
  const pending = !r.decision || r.decision === "pending";
  const needsComment = r.category === "Contención";
  return `
    <div class="rec-item" data-rec-id="${Number(r.id)}" style="${readOnly ? "opacity:0.75;" : ""}">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
        <strong>${e(r.action_title)}</strong>
        <div style="display:flex;gap:4px;align-items:center;">
          ${decisionBadge(r.decision)}
          ${urgencyBadge(r.urgency)}
        </div>
      </div>
      <div style="font-size:11px;color:var(--text-muted);margin-top:2px;">
        ${e(r.category)}${r.impact ? ` · ${e(translateImpact(r.impact))}` : ""}
      </div>
      <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">${e(r.description)}</div>
      ${r.rationale ? `<div style="font-size:11.5px;color:var(--text-secondary);margin-top:4px;"><strong>Motivo:</strong> ${e(r.rationale)}</div>` : ""}
      <div style="font-size:11px;color:var(--text-muted);margin-top:4px;">ℹ ${e(r.automated_note)}</div>
      ${pending && !readOnly
        ? `
        <div style="margin-top:8px;display:flex;flex-direction:column;gap:6px;">
          <input class="input rec-comment-input" data-rec-id="${Number(r.id)}" data-needs-comment="${needsComment}" type="text" maxlength="500"
            placeholder="${needsComment ? "Justificación (obligatoria para aprobar o rechazar una contención)" : "Comentario (obligatorio al rechazar)"}"
            style="font-size:11.5px;padding:5px 8px;" />
          <div style="display:flex;gap:6px;">
            <button class="btn btn-sm btn-approve-rec" data-rec-id="${Number(r.id)}" style="background:var(--success);color:#fff;border-color:var(--success);">✓ Aprobar</button>
            <button class="btn btn-sm btn-reject-rec" data-rec-id="${Number(r.id)}" style="background:var(--sev-critical);color:#fff;border-color:var(--sev-critical);">✕ Rechazar</button>
          </div>
        </div>`
        : !pending
          ? `
        <div style="font-size:11px;color:var(--text-secondary);margin-top:6px;padding-top:6px;border-top:1px solid var(--border);">
          Revisado por <strong>@${e(r.decided_by)}</strong> · ${formatDate(r.decided_at)}
          ${r.decision_comments ? `<div style="margin-top:2px;color:var(--text-muted);">Comentario: ${e(r.decision_comments)}</div>` : ""}
        </div>`
          : ""}
    </div>`;
}

function renderInvestigationTab(detail) {
  const { alert, evidences, recommendations, analysis = {}, approval_progress: progress = {} } = detail;
  const superseded = detail.superseded_recommendations || [];
  const methodExtra =
    analysis.analysis_method === "llm" && analysis.llm_model
      ? `<span style="font-size:11px;color:var(--text-muted);">${e(analysis.llm_provider)} / ${e(analysis.llm_model)}</span>`
      : "";

  return `
    <div class="section-box" style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;text-align:center;">
      <div>
        <div class="kpi-label">Nivel de riesgo</div>
        <div style="font-size:20px;font-weight:700;color:${alert.risk_score >= 70 ? "var(--sev-critical)" : "var(--text-primary)"};">${Number(alert.risk_score) || 0}/100</div>
      </div>
      <div>
        <div class="kpi-label">Confianza del análisis</div>
        <div style="font-size:20px;font-weight:700;">${pct(alert.confidence)}</div>
      </div>
      <div>
        <div class="kpi-label">Tiempo de análisis</div>
        <div style="font-size:20px;font-weight:700;">${Number(alert.analysis_duration_ms) || 0} ms</div>
      </div>
    </div>

    <div class="section-box">
      <div class="kpi-label-row">
        <span class="kpi-label">Clasificación de la alerta</span>
        <span style="display:flex;gap:4px;align-items:center;">
          ${alert.analyzed_at ? verdictBadge(analysis.verdict || alert.verdict) : ""}
          ${alert.analyzed_at ? methodBadge(analysis.analysis_method || alert.analysis_method) : ""}
        </span>
      </div>
      <div style="font-weight:600;">${e(alert.classification || "Pendiente de análisis multiagente")}</div>
      ${methodExtra}
      ${alert.mitre_tactic ? `<div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">MITRE ATT&amp;CK: ${e(translateTactic(alert.mitre_tactic))} / ${e(translateTechnique(alert.mitre_technique))}</div>` : ""}
      ${analysis.rationale ? `<div style="font-size:12px;color:var(--text-secondary);margin-top:6px;">${e(analysis.rationale)}</div>` : ""}
      <div style="font-size:12px;color:var(--text-muted);margin-top:6px;">${e(alert.description || "")}</div>
    </div>

    ${analysis.fallback_reason ? `<div class="note-warn"><strong>El LLM no respondió correctamente; se usaron reglas.</strong> ${e(analysis.fallback_reason)}</div>` : ""}
    ${(analysis.guardrail_notes || []).length
      ? `<div class="note-warn"><strong>Controles aplicados a la salida del modelo:</strong><ul style="margin:4px 0 0 16px;">${analysis.guardrail_notes.map((g) => `<li>${e(g)}</li>`).join("")}</ul></div>`
      : ""}

    ${renderFalsePositive(analysis.false_positive)}
    ${renderBreakdown(analysis.score_breakdown)}

    <div style="display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap;">
      <button id="btn-analyze-one" class="btn btn-primary btn-sm">⚡ ${alert.analyzed_at ? "Reanalizar" : "Analizar"} alerta</button>
      <select id="select-status" class="select" style="padding:4px 8px;font-size:12px;" aria-label="Estado de la alerta">
        ${[["open", "Abierta"], ["under_review", "En revisión"], ["resolved", "Resuelta"], ["false_positive", "Falso positivo"], ["archived", "Archivada"]]
          .map(([v, l]) => `<option value="${v}" ${alert.status === v ? "selected" : ""}>${l}</option>`).join("")}
      </select>
      <button id="btn-report-pdf" class="btn btn-sm" type="button">📄 Descargar PDF</button>
      <button id="btn-report-html" class="btn btn-sm" type="button">🌐 Descargar HTML</button>
    </div>

    <div class="kpi-label" style="margin-bottom:6px;">Evidencias clave</div>
    ${evidences.length
      ? evidences.map((ev) => `<div class="evidence-item">! ${e(ev)}</div>`).join("")
      : `<div style="color:var(--text-muted);margin-bottom:12px;">Ejecuta el análisis multiagente para generar evidencias.</div>`}

    ${(analysis.missing_data || []).length
      ? `<div class="kpi-label" style="margin:12px 0 6px;">Datos faltantes</div>
         <ul class="factor-list" style="margin-bottom:12px;">${analysis.missing_data.map((m) => `<li>${e(m)}</li>`).join("")}</ul>`
      : ""}

    <div class="kpi-label-row" style="margin-top:12px;">
      <span class="kpi-label">Recomendaciones (requieren aprobación humana)</span>
      ${progress.total ? `<span style="font-size:11.5px;color:var(--text-muted);">Revisadas ${Number(progress.decided)} de ${Number(progress.total)}</span>` : ""}
    </div>
    ${progress.total ? `<div class="meter"><span style="width:${Math.round((progress.decided / progress.total) * 100)}%;background:var(--success);"></span></div>` : ""}
    ${recommendations.length
      ? recommendations.map((r) => renderRecommendation(r)).join("")
      : `<div style="color:var(--text-muted);">Todavía no hay recomendaciones disponibles.</div>`}
    ${superseded.length
      ? `<details style="margin-top:8px;font-size:12px;">
           <summary style="cursor:pointer;color:var(--text-muted);">Recomendaciones sustituidas por análisis posteriores (${superseded.length})</summary>
           <div style="margin-top:8px;">${superseded.map((r) => renderRecommendation(r, { readOnly: true })).join("")}</div>
         </details>`
      : ""}
  `;
}

function renderIntelTab(detail) {
  const { iocs, cves = [] } = detail;
  const providerRow = (name, p, allowlisted) => {
    if (allowlisted) return `<tr><td>${name}</td><td colspan="3">No consultado (dominio permitido)</td></tr>`;
    if (!p) return "";
    if (p.applicable === false) return `<tr><td>${name}</td><td colspan="3">No aplica a este tipo de IoC</td></tr>`;
    const extra =
      p.malicious_detections !== undefined ? `${Number(p.malicious_detections)}/${Number(p.total_engines)} motores` :
        p.abuse_confidence_score !== undefined ? `${Number(p.abuse_confidence_score)}% confianza · ${Number(p.total_reports)} reportes` :
          p.pulse_count !== undefined ? `${Number(p.pulse_count)} pulsos${p.pulses && p.pulses.length ? ": " + e(p.pulses.join(", ")) : ""}` : "";
    return `<tr><td>${name}</td><td>${e(translateMode(p.mode))}</td><td>${reputationBadge(p.reputation)}</td><td>${extra}</td></tr>`;
  };

  const cveHtml = cves.length
    ? cves.map((c) => `
        <div class="section-box">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <strong>${e(c.cve_id)}</strong>
            <span class="badge ${c.risk_level === "crítico" ? "sev-critical" : c.risk_level === "alto" ? "sev-high" : c.risk_level === "medio" ? "sev-medium" : "sev-info"}">Riesgo ${e(c.risk_level)}</span>
          </div>
          <table class="mini-table">
            <tr><th>EPSS (prob. de explotación a 30 días)</th><td>${c.epss !== null && c.epss !== undefined ? `${(c.epss * 100).toFixed(2)}%` : "N/D"}${c.epss_percentile !== null && c.epss_percentile !== undefined ? ` · percentil ${Math.round(c.epss_percentile * 100)}` : ""}</td></tr>
            <tr><th>CVSS</th><td>${c.cvss_score ?? "N/D"} ${e(c.cvss_severity || "")}</td></tr>
            <tr><th>CISA KEV (explotación activa)</th><td>${c.kev ? "<strong style='color:var(--sev-critical);'>Sí</strong>" : "No"}</td></tr>
            <tr><th>Fuente / modo</th><td>${e((c.details && c.details.source) || "-")} · ${e(translateMode(c.mode))}</td></tr>
          </table>
          ${c.details && c.details.description ? `<div style="font-size:11.5px;color:var(--text-muted);margin-top:6px;">${e(c.details.description)}</div>` : ""}
        </div>`).join("")
    : muted("La alerta no referencia CVE; no aplica el análisis EPSS/CVSS.");

  const iocHtml = iocs.length
    ? iocs.map((i) => {
      const d = i.details || {};
      return `
        <div class="section-box">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <strong style="word-break:break-all;">[${e(translateIocType(i.ioc_type))}] ${e(i.ioc_value)}</strong>
            ${reputationBadge(i.reputation, i.malicious_score)}
          </div>
          <table class="mini-table">
            <thead><tr><th>Fuente</th><th>Modo</th><th>Resultado</th><th>Detalle</th></tr></thead>
            <tbody>
              ${providerRow("VirusTotal", d.virustotal, d.allowlisted)}
              ${providerRow("AbuseIPDB", d.abuseipdb, d.allowlisted)}
              ${providerRow("AlienVault OTX", d.alienvault_otx, d.allowlisted)}
            </tbody>
          </table>
        </div>`;
    }).join("")
    : muted("No se detectaron indicadores de compromiso (IoC) externos.");

  return `
    <div class="kpi-label" style="margin-bottom:6px;">Vulnerabilidades (CVE / EPSS / CVSS / KEV)</div>
    ${cveHtml}
    <div class="kpi-label" style="margin:14px 0 6px;">Indicadores de compromiso</div>
    ${iocHtml}`;
}

function renderAgentDetails(t) {
  const o = t.output_json || {};
  let body = "";
  if (t.agent_name === "CollectorAgent") {
    const logs = o.query_logs || [];
    body = logs.length
      ? `<table class="mini-table"><thead><tr><th>Fuente</th><th>Indicador</th><th>Modo</th><th>Consulta</th></tr></thead><tbody>
          ${logs.map((l) => `<tr><td>${e(l.provider)}</td><td style="word-break:break-all;">${e(l.ioc_value)}</td><td>${e(translateMode(l.mode))}</td><td>${e(translateQueryStatus(l.status))}${l.detail ? `<div style="color:var(--text-muted);">${e(l.detail)}</div>` : ""}</td></tr>`).join("")}
        </tbody></table>`
      : muted("Sin consultas a fuentes externas.");
  } else if (t.agent_name === "AnalystAgent") {
    body = `
      <table class="mini-table">
        <tr><th>Método</th><td>${methodBadge(o.analysis_method)} ${o.llm_model ? e(`${o.llm_provider} / ${o.llm_model}`) : ""}</td></tr>
        <tr><th>LLM configurado</th><td>${o.llm_configured ? "Sí" : "No"}</td></tr>
        ${o.llm_latency_ms ? `<tr><th>Latencia del LLM</th><td>${Number(o.llm_latency_ms)} ms</td></tr>` : ""}
        ${o.fallback_reason ? `<tr><th>Motivo del respaldo</th><td>${e(o.fallback_reason)}</td></tr>` : ""}
        <tr><th>Confianza</th><td>${pct(o.confidence)} · ${e(o.confidence_justification || "")}</td></tr>
        <tr><th>Controles aplicados</th><td>${(o.guardrail_notes || []).length ? o.guardrail_notes.map((g) => e(g)).join("<br/>") : "Ninguno"}</td></tr>
      </table>`;
  } else if (t.agent_name === "PrioritizerAgent") {
    body = (o.score_breakdown || []).length
      ? `<table class="mini-table"><tbody>${o.score_breakdown.map((b) => `<tr><td>${e(b.component)}</td><td>${Number(b.points)}</td></tr>`).join("")}</tbody></table>`
      : muted("Sin desglose.");
  } else if (t.agent_name === "MitigationAdvisorAgent") {
    body = `<ul class="factor-list">${(o.recommendations || []).map((r) => `<li>${e(r.action_title)} · ${e(r.urgency)}</li>`).join("")}</ul>`;
  } else if (t.agent_name === "OrchestratorAgent") {
    const recs = o.recommendations || {};
    const hist = o.history_context || {};
    body = `
      <table class="mini-table">
        <tr><th>Ejecución</th><td><code>${e(o.run_id)}</code></td></tr>
        <tr><th>Recomendaciones</th><td>${Number(recs.inserted) || 0} nuevas · ${Number(recs.kept) || 0} conservadas · ${Number(recs.superseded) || 0} sustituidas</td></tr>
        <tr><th>Historial similar</th><td>${Number(hist.confirmed_fp_similar) || 0} falsos positivos · ${Number(hist.confirmed_tp_similar) || 0} incidentes confirmados</td></tr>
        <tr><th>Agentes con error</th><td>${(o.failed_agents || []).length ? e(o.failed_agents.map(translateAgent).join(", ")) : "Ninguno"}</td></tr>
      </table>`;
  }
  return `
    <details>
      <summary>Ver detalle del trabajo</summary>
      ${o.inputs ? `<div style="color:var(--text-muted);margin:6px 0;"><strong>Entrada:</strong> ${e(o.inputs)}</div>` : ""}
      ${body}
    </details>`;
}

function renderTracesTab(detail) {
  const traces = detail.agent_traces || [];
  if (!traces.length) return muted("Todavía no hay registros de ejecución de los agentes.");
  const total = Math.max(1, ...traces.map((t) => Number(t.duration_ms) || 0));
  const runs = detail.analysis_runs || [];
  return `
    <div style="font-size:12px;color:var(--text-muted);margin-bottom:10px;">
      Ejecución <code>${e(traces[0].run_id || "-")}</code> · ${formatDate(traces[0].created_at)}
      ${runs.length > 1 ? ` · ${runs.length} análisis realizados sobre esta alerta` : ""}
    </div>
    ${traces.map((t) => {
      const isOrch = t.agent_name === "OrchestratorAgent";
      const width = Math.round(((Number(t.duration_ms) || 0) / total) * 100);
      return `
        <div class="trace-step ${t.status === "failed" ? "failed" : ""} ${isOrch ? "orchestrator" : ""}">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <strong>${Number(t.step_order)}. ${e(translateAgent(t.agent_name))}</strong>
            ${traceStatusBadge(t.status)}
          </div>
          <div style="font-size:11px;color:var(--text-muted);">${e(agentRole(t.agent_name))}</div>
          <div style="font-size:11.5px;color:var(--text-muted);margin-top:4px;">
            ${Number(t.duration_ms)} ms · Calidad ${pct(t.quality_score)}
          </div>
          ${!isOrch ? `<div class="trace-bar" style="width:${width}%;"></div>` : ""}
          <div style="font-size:12px;color:var(--text-secondary);margin-top:6px;">${e(translateSummary(t.summary))}</div>
          ${t.error ? `<div style="font-size:11.5px;color:var(--sev-critical);margin-top:4px;">Error: ${e(t.error)}</div>` : ""}
          ${renderAgentDetails(t)}
        </div>`;
    }).join("")}`;
}

export function renderDetailPanel(detail, { onAnalyze, onStatusChange, onDecision, showToast }) {
  const panel = document.getElementById("detail-panel");
  const { alert, iocs, agent_traces } = detail;
  const cves = detail.cves || [];
  panel.classList.remove("hidden");

  let activeTab = "investigation";

  const draw = () => {
    const tabs = [
      ["investigation", "Investigación"],
      ["intel", `Inteligencia (${iocs.length + cves.length})`],
      ["traces", `Trazabilidad (${agent_traces.length})`],
      ["json", "Datos JSON"],
    ];
    const body =
      activeTab === "investigation" ? renderInvestigationTab(detail) :
        activeTab === "intel" ? renderIntelTab(detail) :
          activeTab === "traces" ? renderTracesTab(detail) :
            `<pre style="font-size:11.5px;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow:auto;">${e(JSON.stringify(alert.raw_data, null, 2))}</pre>`;

    panel.innerHTML = `
      <div class="detail-header">
        <div>
          <div style="display:flex;gap:6px;align-items:center;margin-bottom:6px;flex-wrap:wrap;">
            ${severityBadge(alert.severity)}
            ${priorityBadge(alert.priority)}
            ${statusBadge(alert.status)}
            <span style="font-size:11px;color:var(--text-muted);">#${Number(alert.id)}</span>
          </div>
          <div style="font-size:15px;font-weight:700;color:var(--text-primary);">${e(alert.title)}</div>
          <div style="font-size:11.5px;color:var(--text-muted);margin-top:4px;">
            ${e(alert.source || "SIEM")} · ${e(translateEventType(alert.event_type))} · ${e(alert.hostname || "Equipo desconocido")}
            ${alert.cve ? ` · ${e(alert.cve)}` : ""}
          </div>
        </div>
        <button id="close-detail" class="btn btn-sm" aria-label="Cerrar detalle">✕</button>
      </div>
      <div class="detail-tabs">
        ${tabs.map(([id, label]) => `<button class="detail-tab ${activeTab === id ? "active" : ""}" data-tab="${id}">${e(label)}</button>`).join("")}
      </div>
      <div class="detail-body">${body}</div>
    `;

    panel.querySelector("#close-detail").addEventListener("click", closeDetailPanel);
    panel.querySelectorAll(".detail-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeTab = btn.dataset.tab;
        draw();
      });
    });

    const analyzeBtn = panel.querySelector("#btn-analyze-one");
    if (analyzeBtn) {
      analyzeBtn.addEventListener("click", () => {
        analyzeBtn.disabled = true;
        analyzeBtn.textContent = "Analizando con 5 agentes…";
        onAnalyze(alert.id);
      });
    }

    const statusSel = panel.querySelector("#select-status");
    if (statusSel) statusSel.addEventListener("change", (ev) => onStatusChange(alert.id, ev.target.value));

    const downloadReport = async (fmt) => {
      const res = await fetch(`/api/alerts/${alert.id}/report?format=${fmt}`, { credentials: "same-origin" });
      if (!res.ok) {
        if (showToast) showToast("No se pudo generar el reporte.");
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `reporte_alerta_${alert.id}.${fmt}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    };
    const pdfBtn = panel.querySelector("#btn-report-pdf");
    if (pdfBtn) pdfBtn.addEventListener("click", () => downloadReport("pdf"));
    const htmlBtn = panel.querySelector("#btn-report-html");
    if (htmlBtn) htmlBtn.addEventListener("click", () => downloadReport("html"));

    if (onDecision) bindDecisionButtons(panel, (recId, decision, comments) => onDecision(alert.id, recId, decision, comments));
  };

  draw();
}

// Compartido con la página de aprobaciones: valida el comentario antes de enviar la decisión.
export function bindDecisionButtons(root, submit) {
  const handle = (btn, decision) => {
    const recId = Number(btn.dataset.recId);
    const input = root.querySelector(`.rec-comment-input[data-rec-id="${recId}"]`);
    const comments = input ? input.value.trim() : "";
    const required = decision === "rejected" || (input && input.dataset.needsComment === "true");
    if (required && !comments) {
      if (input) {
        input.focus();
        input.style.borderColor = "var(--sev-critical)";
      }
      return;
    }
    root.querySelectorAll(`button[data-rec-id="${recId}"]`).forEach((b) => (b.disabled = true));
    submit(recId, decision, comments);
  };
  root.querySelectorAll(".btn-approve-rec").forEach((btn) => btn.addEventListener("click", () => handle(btn, "approved")));
  root.querySelectorAll(".btn-reject-rec").forEach((btn) => btn.addEventListener("click", () => handle(btn, "rejected")));
}

export { renderRecommendation };
