import { severityBadge, statusBadge, priorityBadge } from "./badges.js";

export function closeDetailPanel() {
  const panel = document.getElementById("detail-panel");
  panel.classList.add("hidden");
  panel.innerHTML = "";
}

export function renderDetailPanel(detail, { onAnalyze, onStatusChange }) {
  const panel = document.getElementById("detail-panel");
  const { alert, iocs, recommendations, evidences, agent_traces } = detail;
  panel.classList.remove("hidden");

  let activeTab = "investigation";

  const draw = () => {
    panel.innerHTML = `
      <div class="detail-header">
        <div>
          <div style="display:flex;gap:6px;align-items:center;margin-bottom:6px;flex-wrap:wrap;">
            ${severityBadge(alert.severity)}
            ${priorityBadge(alert.priority)}
            ${statusBadge(alert.status)}
            <span style="font-size:11px;color:var(--text-muted);">#${alert.id}</span>
          </div>
          <div style="font-size:15px;font-weight:700;color:var(--text-primary);">${alert.title}</div>
          <div style="font-size:11.5px;color:var(--text-muted);margin-top:4px;">
            ${alert.source || "siem"} · ${alert.hostname || "host-unknown"} · ${alert.mitre_tactic || ""} ${alert.mitre_technique || ""}
          </div>
        </div>
        <button id="close-detail" class="btn btn-sm">✕</button>
      </div>

      <div class="detail-tabs">
        <button class="detail-tab ${activeTab === "investigation" ? "active" : ""}" data-tab="investigation">Investigación</button>
        <button class="detail-tab ${activeTab === "iocs" ? "active" : ""}" data-tab="iocs">IoCs (${iocs.length})</button>
        <button class="detail-tab ${activeTab === "traces" ? "active" : ""}" data-tab="traces">Trazabilidad (${agent_traces.length})</button>
        <button class="detail-tab ${activeTab === "json" ? "active" : ""}" data-tab="json">JSON</button>
      </div>

      <div class="detail-body">
        ${
          activeTab === "investigation"
            ? `
          <div class="section-box" style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;text-align:center;">
            <div>
              <div class="kpi-label">Riesgo</div>
              <div style="font-size:20px;font-weight:700;color:${alert.risk_score >= 70 ? "var(--sev-critical)" : "var(--text-primary)"};">${alert.risk_score ?? 0}/100</div>
            </div>
            <div>
              <div class="kpi-label">Confianza</div>
              <div style="font-size:20px;font-weight:700;">${Math.round((alert.confidence || 0) * 100)}%</div>
            </div>
            <div>
              <div class="kpi-label">Tiempo</div>
              <div style="font-size:20px;font-weight:700;">${alert.analysis_duration_ms || 0}ms</div>
            </div>
          </div>

          <div class="section-box">
            <div class="kpi-label" style="margin-bottom:4px;">Clasificación</div>
            <div style="font-weight:600;">${alert.classification || "Pendiente de análisis multiagente"}</div>
            <div style="font-size:12px;color:var(--text-secondary);margin-top:6px;">${alert.description || ""}</div>
          </div>

          <div style="display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap;">
            <button id="btn-analyze-one" class="btn btn-primary btn-sm">⚡ Analizar Alerta</button>
            <select id="select-status" class="select" style="padding:4px 8px;font-size:12px;">
              <option value="open" ${alert.status === "open" ? "selected" : ""}>Open</option>
              <option value="under_review" ${alert.status === "under_review" ? "selected" : ""}>Under Review</option>
              <option value="resolved" ${alert.status === "resolved" ? "selected" : ""}>Resolved</option>
              <option value="archived" ${alert.status === "archived" ? "selected" : ""}>Archived</option>
            </select>
          </div>

          <div class="kpi-label" style="margin-bottom:6px;">Evidencias Clave</div>
          ${
            evidences.length
              ? evidences.map((ev) => `<div class="evidence-item">! ${ev}</div>`).join("")
              : `<div style="color:var(--text-muted);margin-bottom:12px;">Ejecute el análisis multiagente para generar evidencias.</div>`
          }

          <div class="kpi-label" style="margin:12px 0 6px;">Recomendaciones de Mitigación (Solo Asesoría)</div>
          ${
            recommendations.length
              ? recommendations
                  .map(
                    (r) => `
                <div class="rec-item">
                  <div style="display:flex;justify-content:space-between;align-items:center;">
                    <strong>${r.action_title}</strong>
                    <span class="badge sev-${r.urgency === "Immediate" ? "critical" : r.urgency === "High" ? "high" : "info"}">${r.urgency}</span>
                  </div>
                  <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">${r.description}</div>
                  <div style="font-size:11px;color:var(--text-muted);margin-top:4px;">ℹ ${r.automated_note}</div>
                </div>`
                  )
                  .join("")
              : `<div style="color:var(--text-muted);">Sin recomendaciones aún.</div>`
          }
        `
            : activeTab === "iocs"
            ? `
          ${
            iocs.length
              ? iocs
                  .map(
                    (i) => `
                <div class="section-box">
                  <div style="display:flex;justify-content:space-between;align-items:center;">
                    <strong>[${i.ioc_type.toUpperCase()}] ${i.ioc_value}</strong>
                    <span class="badge sev-${i.reputation === "malicious" ? "critical" : i.reputation === "suspicious" ? "medium" : "info"}">${i.reputation} (${i.malicious_score}/100)</span>
                  </div>
                  <div style="font-size:11.5px;color:var(--text-muted);margin-top:4px;">Fuentes: ${i.source_intel}</div>
                </div>`
                  )
                  .join("")
              : `<div style="color:var(--text-muted);">No se detectaron IoCs externos.</div>`
          }
        `
            : activeTab === "traces"
            ? `
          ${
            agent_traces.length
              ? agent_traces
                  .map(
                    (t) => `
                <div class="section-box">
                  <div style="display:flex;justify-content:space-between;align-items:center;">
                    <strong>${t.step_order}. ${t.agent_name}</strong>
                    <span style="font-size:11px;color:var(--text-muted);">${t.duration_ms}ms · Calidad ${Math.round((t.quality_score || 0) * 100)}%</span>
                  </div>
                  <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">${t.summary}</div>
                </div>`
                  )
                  .join("")
              : `<div style="color:var(--text-muted);">Sin trazas de ejecución aún.</div>`
          }
        `
            : `<pre style="font-size:11.5px;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow:auto;">${JSON.stringify(alert.raw_data, null, 2)}</pre>`
        }
      </div>
    `;

    panel.querySelector("#close-detail").addEventListener("click", closeDetailPanel);
    panel.querySelectorAll(".detail-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeTab = btn.dataset.tab;
        draw();
      });
    });

    const analyzeBtn = panel.querySelector("#btn-analyze-one");
    if (analyzeBtn) analyzeBtn.addEventListener("click", () => onAnalyze(alert.id));

    const statusSel = panel.querySelector("#select-status");
    if (statusSel) statusSel.addEventListener("change", (e) => onStatusChange(alert.id, e.target.value));
  };

  draw();
}
