import { decisionBadge, traceStatusBadge } from "../components/badges.js";
import { escapeHtml as e, formatDate, translateAgent, translateSummary } from "../components/i18n.js";

const AGENT_FILTERS = [
  ["all", "Todos los agentes"],
  ["CollectorAgent", "Agente Recolector"],
  ["AnalystAgent", "Agente Analista"],
  ["PrioritizerAgent", "Agente Priorizador"],
  ["MitigationAdvisorAgent", "Agente Asesor de Mitigación"],
  ["OrchestratorAgent", "Agente Orquestador"],
];

const emptyRow = (cols, text) =>
  `<tr><td colspan="${cols}" style="text-align:center;color:var(--text-muted);">${e(text)}</td></tr>`;

export async function renderHistoryPage(container, { apiFetch, currentUser }) {
  let agent = "all";

  const draw = async () => {
    const params = new URLSearchParams({ limit: "150" });
    if (agent !== "all") params.set("agent", agent);
    const res = await apiFetch(`/api/history?${params.toString()}`);
    if (!res || !res.ok) {
      container.innerHTML = `<div class="card" style="color:var(--sev-critical);">No se pudo cargar el historial.</div>`;
      return;
    }
    const data = await res.json();
    const isAdmin = currentUser?.role === "admin";

    container.innerHTML = `
      <div class="card" style="margin-bottom:18px;">
        <div class="card-title">Historial de importaciones</div>
        <div class="table-wrap" style="border:none;box-shadow:none;">
          <table>
            <thead><tr><th>ID del lote</th><th>Archivo</th><th>Formato</th><th>Alertas importadas</th><th>Fecha de importación</th></tr></thead>
            <tbody>
              ${data.import_batches.length
                ? data.import_batches.map((b) => `
                  <tr>
                    <td><code>${e(b.id)}</code></td>
                    <td>${e(b.filename)}</td>
                    <td>${e(String(b.file_type).toUpperCase())}</td>
                    <td>${Number(b.total_alerts)}</td>
                    <td>${formatDate(b.created_at)}</td>
                  </tr>`).join("")
                : emptyRow(5, "Todavía no hay importaciones registradas.")}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card" style="margin-bottom:18px;">
        <div class="card-title">Historial de decisiones humanas (RF-09)</div>
        <div class="table-wrap" style="border:none;box-shadow:none;">
          <table>
            <thead><tr><th>Alerta</th><th>Recomendación</th><th>Decisión</th><th>Responsable</th><th>Comentarios</th><th>Fecha</th></tr></thead>
            <tbody>
              ${(data.human_decisions || []).length
                ? data.human_decisions.map((d) => `
                  <tr>
                    <td><div class="history-alert-ellipsis" title="#${Number(d.alert_id)} · ${e(d.alert_title)}">#${Number(d.alert_id)} · ${e(d.alert_title)}</div></td>
                    <td>${e(d.action_title)}<div style="font-size:11px;color:var(--text-muted);">${e(d.category)}</div></td>
                    <td>${decisionBadge(d.decision)}</td>
                    <td>@${e(d.analyst_username)}</td>
                    <td style="font-size:12px;color:var(--text-secondary);">${e(d.comments || "-")}</td>
                    <td>${formatDate(d.decided_at)}</td>
                  </tr>`).join("")
                : emptyRow(6, "Sin decisiones humanas registradas aún.")}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card" style="margin-bottom:18px;">
        <div class="card-title">
          <span>Trazabilidad de la ejecución multiagente</span>
          <select id="filter-agent" class="select" style="padding:4px 8px;font-size:12px;" aria-label="Filtrar por agente">
            ${AGENT_FILTERS.map(([v, l]) => `<option value="${v}" ${agent === v ? "selected" : ""}>${l}</option>`).join("")}
          </select>
        </div>
        <div class="table-wrap" style="border:none;box-shadow:none;">
          <table>
            <thead><tr><th>Alerta</th><th>Agente</th><th>Paso</th><th>Estado</th><th>Duración</th><th>Calidad</th><th>Resumen</th><th>Fecha</th></tr></thead>
            <tbody>
              ${data.agent_executions.length
                ? data.agent_executions.map((x) => `
                  <tr>
                    <td>
                      <div class="history-alert-ellipsis" title="#${Number(x.alert_id)} · ${e(x.alert_title)}">#${Number(x.alert_id)} · ${e(x.alert_title)}</div>
                      ${x.run_id ? `<div style="font-size:10.5px;color:var(--text-muted);"><code>${e(x.run_id)}</code></div>` : ""}
                    </td>
                    <td><span class="badge agent-badge agent-${e(x.agent_name)}">${e(translateAgent(x.agent_name))}</span></td>
                    <td>${Number(x.step_order)}/5</td>
                    <td>${traceStatusBadge(x.status)}</td>
                    <td>${Number(x.duration_ms)} ms</td>
                    <td>${Math.round((Number(x.quality_score) || 0) * 100)}%</td>
                    <td style="font-size:12px;color:var(--text-secondary);">${e(translateSummary(x.summary))}
                      ${x.error ? `<div style="color:var(--sev-critical);">Error: ${e(x.error)}</div>` : ""}</td>
                    <td style="font-size:12px;">${formatDate(x.created_at)}</td>
                  </tr>`).join("")
                : emptyRow(8, "Todavía no hay registros de ejecución de los agentes.")}
            </tbody>
          </table>
        </div>
      </div>

      ${isAdmin ? `
      <div class="card">
        <div class="card-title">Registro de auditoría (solo administradores)</div>
        <div class="table-wrap" style="border:none;box-shadow:none;">
          <table>
            <thead><tr><th>Fecha</th><th>Usuario</th><th>Acción</th><th>Objetivo</th><th>Detalle</th><th>IP</th></tr></thead>
            <tbody>
              ${(data.audit_log || []).length
                ? data.audit_log.map((a) => `
                  <tr>
                    <td style="font-size:12px;">${formatDate(a.created_at)}</td>
                    <td>@${e(a.actor)}</td>
                    <td><span class="badge ${a.action.includes("failed") || a.action.includes("locked") ? "sev-critical" : "sev-info"}">${e(a.action_label)}</span></td>
                    <td>${e(a.target || "-")}</td>
                    <td style="font-size:11.5px;color:var(--text-secondary);">${e(Object.entries(a.details || {}).map(([k, v]) => `${k}: ${v}`).join(" · ") || "-")}</td>
                    <td style="font-size:12px;">${e(a.ip_address || "-")}</td>
                  </tr>`).join("")
                : emptyRow(6, "Sin eventos de auditoría.")}
            </tbody>
          </table>
        </div>
      </div>` : ""}
    `;

    container.querySelector("#filter-agent").addEventListener("change", (ev) => {
      agent = ev.target.value;
      draw();
    });
  };

  await draw();
}
