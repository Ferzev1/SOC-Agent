
import {
  severityBadge,
  statusBadge,
  priorityBadge,
  translateReputation,
  translateUrgency
} from "./badges.js";

export function closeDetailPanel() {
  const panel = document.getElementById("detail-panel");
  panel.classList.add("hidden");
  panel.innerHTML = "";
}

export function renderDetailPanel(detail, { onAnalyze, onStatusChange, onDecision }) {
  const panel = document.getElementById("detail-panel");
  const { alert, iocs, recommendations, evidences, agent_traces } = detail;
  panel.classList.remove("hidden");

  const decisionBadge = (dec) => {
    if (dec === "approved") return `<span class="badge status-resolved">APROBADA</span>`;
    if (dec === "rejected") return `<span class="badge sev-critical">RECHAZADA</span>`;
    return `<span class="badge status-under_review">PENDIENTE</span>`;
  };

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

          <div style="font-size:15px;font-weight:700;color:var(--text-primary);">
            ${alert.title}
          </div>

          <div style="font-size:11.5px;color:var(--text-muted);margin-top:4px;">
            ${alert.source || "SIEM"} ·
            ${alert.hostname || "Equipo desconocido"} ·
            ${alert.mitre_tactic || ""} ${alert.mitre_technique || ""}
          </div>
        </div>

        <button id="close-detail" class="btn btn-sm">✕</button>
      </div>

      <div class="detail-tabs">
        <button class="detail-tab ${activeTab === "investigation" ? "active" : ""}" data-tab="investigation">
          Investigación
        </button>

        <button class="detail-tab ${activeTab === "iocs" ? "active" : ""}" data-tab="iocs">
          IoC (${iocs.length})
        </button>

        <button class="detail-tab ${activeTab === "traces" ? "active" : ""}" data-tab="traces">
          Trazabilidad (${agent_traces.length})
        </button>

        <button class="detail-tab ${activeTab === "json" ? "active" : ""}" data-tab="json">
          Datos JSON
        </button>
      </div>

      <div class="detail-body">
        ${activeTab === "investigation"
        ? `
          <div class="section-box" style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;text-align:center;">
            <div>
              <div class="kpi-label">Nivel de riesgo</div>
              <div style="font-size:20px;font-weight:700;color:${alert.risk_score >= 70 ? "var(--sev-critical)" : "var(--text-primary)"};">
                ${alert.risk_score ?? 0}/100
              </div>
            </div>

            <div>
              <div class="kpi-label">Confianza del análisis</div>
              <div style="font-size:20px;font-weight:700;">
                ${Math.round((alert.confidence || 0) * 100)}%
              </div>
            </div>

            <div>
              <div class="kpi-label">Tiempo de análisis</div>
              <div style="font-size:20px;font-weight:700;">
                ${alert.analysis_duration_ms || 0} ms
              </div>
            </div>
          </div>

          <div class="section-box">
            <div class="kpi-label" style="margin-bottom:4px;">
              Clasificación de la alerta
            </div>

            <div style="font-weight:600;">
              ${alert.classification || "Pendiente de análisis multiagente"}
            </div>

            <div style="font-size:12px;color:var(--text-secondary);margin-top:6px;">
              ${alert.description || ""}
            </div>
          </div>

          <div style="display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap;">
            <button id="btn-analyze-one" class="btn btn-primary btn-sm">
              ⚡ Analizar alerta
            </button>

            <select id="select-status" class="select" style="padding:4px 8px;font-size:12px;">
              <option value="open" ${alert.status === "open" ? "selected" : ""}>Abierta</option>
              <option value="under_review" ${alert.status === "under_review" ? "selected" : ""}>En revisión</option>
              <option value="resolved" ${alert.status === "resolved" ? "selected" : ""}>Resuelta</option>
              <option value="archived" ${alert.status === "archived" ? "selected" : ""}>Archivada</option>
            </select>

            <button id="btn-report-pdf" class="btn btn-sm" type="button">📄 Descargar PDF</button>
            <button id="btn-report-html" class="btn btn-sm" type="button">🌐 Descargar HTML</button>
          </div>

          <div class="kpi-label" style="margin-bottom:6px;">
            Evidencias clave
          </div>

          ${evidences.length
          ? evidences
            .map((ev) => `<div class="evidence-item">! ${ev}</div>`)
            .join("")
          : `
                <div style="color:var(--text-muted);margin-bottom:12px;">
                  Ejecuta el análisis multiagente para generar evidencias.
                </div>
              `
        }

          <div class="kpi-label" style="margin:12px 0 6px;">
            Recomendaciones de mitigación (solo asesoría)
          </div>

          ${recommendations.length
          ? recommendations
            .map(
              (r) => `
                <div class="rec-item" data-rec-id="${r.id}">
                  <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
                    <strong>${r.action_title}</strong>
                    <div style="display:flex;gap:4px;align-items:center;">
                      ${decisionBadge(r.decision)}
                      <span class="badge sev-${r.urgency === "Immediate" || r.urgency === "Inmediata" ? "critical" : r.urgency === "High" || r.urgency === "Alta" ? "high" : "info"}">
                        ${translateUrgency(r.urgency)}
                      </span>
                    </div>
                  </div>

                  <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">
                    ${r.description}
                  </div>

                  <div style="font-size:11px;color:var(--text-muted);margin-top:4px;">
                    ℹ ${r.automated_note}
                  </div>
                  ${
                    !r.decision || r.decision === "pending"
                      ? `
                    <div style="margin-top:8px;display:flex;flex-direction:column;gap:6px;">
                      <input class="input rec-comment-input" data-rec-id="${r.id}" type="text" placeholder="Comentario o justificación (obligatorio al rechazar)..." style="font-size:11.5px;padding:5px 8px;" />
                      <div style="display:flex;gap:6px;">
                        <button class="btn btn-sm btn-approve-rec" data-rec-id="${r.id}" style="background:var(--success);color:#fff;border-color:var(--success);">✓ Aprobar</button>
                        <button class="btn btn-sm btn-reject-rec" data-rec-id="${r.id}" style="background:var(--sev-critical);color:#fff;border-color:var(--sev-critical);">✕ Rechazar</button>
                      </div>
                    </div>
                  `
                      : `
                    <div style="font-size:11px;color:var(--text-secondary);margin-top:6px;padding-top:6px;border-top:1px solid var(--border);">
                      Revisado por <strong>@${r.decided_by}</strong> · ${new Date(r.decided_at).toLocaleString()}
                      ${r.decision_comments ? `<div style="margin-top:2px;color:var(--text-muted);">Comentario: ${r.decision_comments}</div>` : ""}
                    </div>
                  `
                  }
                </div>`
            )
            .join("")
          : `
                <div style="color:var(--text-muted);">
                  Todavía no hay recomendaciones disponibles.
                </div>
              `
        }
        `
        : activeTab === "iocs"
          ? `
          ${iocs.length
            ? iocs
              .map(
                (i) => `
                <div class="section-box">
                  <div style="display:flex;justify-content:space-between;align-items:center;">
                    <strong>[${i.ioc_type.toUpperCase()}] ${i.ioc_value}</strong>

                    <span class="badge sev-${i.reputation === "malicious" ? "critical" : i.reputation === "suspicious" ? "medium" : "info"}">
                      ${translateReputation(i.reputation)} (${i.malicious_score}/100)
                    </span>
                  </div>

                  <div style="font-size:11.5px;color:var(--text-muted);margin-top:4px;">
                    Fuentes de inteligencia: ${i.source_intel}
                  </div>
                </div>`
              )
              .join("")
            : `
                <div style="color:var(--text-muted);">
                  No se detectaron indicadores de compromiso (IoC).
                </div>
              `
          }
        `
          : activeTab === "traces"
            ? `
          ${agent_traces.length
              ? agent_traces
                .map(
                  (t) => `
                <div class="section-box">
                  <div style="display:flex;justify-content:space-between;align-items:center;">
                    <strong>${t.step_order}. ${t.agent_name}</strong>

                    <span style="font-size:11px;color:var(--text-muted);">
                      ${t.duration_ms} ms · Calidad: ${Math.round((t.quality_score || 0) * 100)}%
                    </span>
                  </div>

                  <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">
                    ${t.summary}
                  </div>
                </div>`
                )
                .join("")
              : `
                <div style="color:var(--text-muted);">
                  Todavía no hay registros de ejecución de los agentes.
                </div>
              `
            }
        `
            : `
              <pre style="font-size:11.5px;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow:auto;">${JSON.stringify(alert.raw_data, null, 2)}</pre>
            `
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

    if (analyzeBtn) {
      analyzeBtn.addEventListener("click", () => onAnalyze(alert.id));
    }

    const statusSel = panel.querySelector("#select-status");

    if (statusSel) {
      statusSel.addEventListener("change", (e) => {
        onStatusChange(alert.id, e.target.value);
      });
    }

    const downloadReport = async (fmt) => {
      const res = await fetch(`/api/alerts/${alert.id}/report?format=${fmt}`, { credentials: "same-origin" });
      if (!res.ok) return;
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

    if (onDecision) {
      panel.querySelectorAll(".btn-approve-rec").forEach((btn) => {
        btn.addEventListener("click", () => {
          const recId = Number(btn.dataset.recId);
          const input = panel.querySelector(`.rec-comment-input[data-rec-id="${recId}"]`);
          onDecision(alert.id, recId, "approved", input ? input.value.trim() : "");
        });
      });

      panel.querySelectorAll(".btn-reject-rec").forEach((btn) => {
        btn.addEventListener("click", () => {
          const recId = Number(btn.dataset.recId);
          const input = panel.querySelector(`.rec-comment-input[data-rec-id="${recId}"]`);
          const comments = input ? input.value.trim() : "";
          if (!comments) {
            if (input) {
              input.focus();
              input.style.borderColor = "var(--sev-critical)";
            }
            return;
          }
          onDecision(alert.id, recId, "rejected", comments);
        });
      });
    }
  };

  draw();
}
