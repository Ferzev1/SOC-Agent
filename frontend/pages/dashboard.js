import { renderBarChart, renderDonutChart } from "../components/charts.js";
import { methodBadge, priorityBadge, severityBadge, statusBadge } from "../components/badges.js";
import { agentRole, escapeHtml as e, translateAgent, translateMode } from "../components/i18n.js";

function modeBadge(mode) {
  const cls = mode === "live" ? "status-resolved" : mode === "simulated" ? "sev-medium" : "sev-info";
  return `<span class="badge ${cls}">${e(translateMode(mode))}</span>`;
}

function renderSystemStatus(status, isAdmin) {
  if (!status) return "";
  const llm = status.llm || {};
  return `
    <div class="card" style="margin-bottom:18px;">
      <div class="card-title">Estado de las integraciones</div>
      <div class="status-grid">
        <div class="section-box" style="margin-bottom:0;">
          <div class="kpi-label-row">
            <span class="kpi-label">Análisis con IA (AnalystAgent)</span>
            ${llm.enabled ? methodBadge("llm") : methodBadge("rules")}
          </div>
          <div style="font-size:12px;color:var(--text-secondary);">
            ${llm.enabled
              ? `Proveedor <strong>${e(llm.provider)}</strong> · modelo <strong>${e(llm.model)}</strong>. Si falla, se usan reglas automáticamente.`
              : "Sin LLM configurado: el análisis se realiza con reglas deterministas."}
          </div>
          ${isAdmin ? `<button id="btn-llm-check" class="btn btn-sm" style="margin-top:8px;" type="button">Probar conexión LLM</button>
          <div id="llm-check-result" style="font-size:12px;margin-top:6px;" role="status"></div>` : ""}
        </div>
        <div class="section-box" style="margin-bottom:0;">
          <div class="kpi-label" style="margin-bottom:6px;">Inteligencia de amenazas (CollectorAgent)</div>
          ${(status.threat_intel || []).map((p) => `
            <div style="display:flex;justify-content:space-between;align-items:center;font-size:12px;margin-bottom:4px;">
              <span>${e(p.name)} <span style="color:var(--text-muted);">· ${e(p.note)}</span></span>
              ${modeBadge(p.mode)}
            </div>`).join("")}
          ${status.offline_mode ? `<div style="font-size:11.5px;color:var(--text-muted);">Modo sin conexión activo (TI_OFFLINE_MODE).</div>` : ""}
        </div>
        <div class="section-box" style="margin-bottom:0;">
          <div class="kpi-label-row">
            <span class="kpi-label">Vulnerabilidades (CVE / EPSS)</span>
            ${modeBadge(status.vulnerability_intel?.enabled ? status.vulnerability_intel.mode : "disabled")}
          </div>
          <div style="font-size:12px;color:var(--text-secondary);">${e((status.vulnerability_intel?.sources || []).join(" · "))}</div>
        </div>
      </div>
    </div>`;
}

export async function renderDashboard(container, { apiFetch, currentUser, showToast, onSelectAlert }) {
  const [metricsRes, statusRes, alertsRes] = await Promise.all([
    apiFetch("/api/dashboard/metrics"),
    apiFetch("/api/system/status"),
    apiFetch("/api/alerts?limit=50"),
  ]);
  if (!metricsRes || !metricsRes.ok) {
    container.innerHTML = `<div class="card" style="color:var(--sev-critical);">No se pudieron cargar las métricas.</div>`;
    return;
  }
  const data = await metricsRes.json();
  const systemStatus = statusRes && statusRes.ok ? await statusRes.json() : null;
  const alertsPayload = alertsRes && alertsRes.ok ? await alertsRes.json() : { alerts: [] };
  const recentAlerts = alertsPayload.alerts || [];
  const s = data.summary;
  const sev = data.by_severity || {};
  const isAdmin = currentUser?.role === "admin";

  container.innerHTML = `
    <div class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Total de alertas</div>
        <div class="kpi-value">${Number(s.total_alerts)}</div>
        <div class="kpi-sub">${Number(s.analyzed_alerts)} analizadas · ${Number(s.pending_alerts)} pendientes</div>
      </div>
      <div class="card">
        <div class="kpi-label">Riesgo promedio</div>
        <div class="kpi-value" style="color:${s.avg_risk_score >= 65 ? "var(--sev-critical)" : "var(--text-primary)"}">${Number(s.avg_risk_score)}/100</div>
        <div class="kpi-sub">Escala cuantitativa de priorización</div>
      </div>
      <div class="card">
        <div class="kpi-label">Confianza promedio</div>
        <div class="kpi-value">${Number(s.avg_confidence_pct)}%</div>
        <div class="kpi-sub">Calidad de la evidencia multiagente</div>
      </div>
      <div class="card">
        <div class="kpi-label">Tiempo promedio</div>
        <div class="kpi-value">${Number(s.avg_duration_ms)} ms</div>
        <div class="kpi-sub">Por alerta · P95 ${Number(s.p95_duration_ms)} ms</div>
      </div>
      <div class="card">
        <div class="kpi-label">Posibles falsos positivos</div>
        <div class="kpi-value">${Number(s.likely_false_positives)}</div>
        <div class="kpi-sub">${Number(s.confirmed_false_positives)} confirmados por analistas</div>
      </div>
      <div class="card">
        <div class="kpi-label">Aprobaciones pendientes</div>
        <div class="kpi-value" style="color:${s.recommendations_pending ? "var(--sev-medium)" : "var(--text-primary)"}">${Number(s.recommendations_pending)}</div>
        <div class="kpi-sub">${Number(s.recommendations_approved)} aprobadas · ${Number(s.recommendations_rejected)} rechazadas</div>
      </div>
    </div>

    <div class="siem-sev-strip">
      <div class="siem-sev-pill critical">
        <span class="siem-sev-label">Críticas</span>
        <strong class="siem-sev-count">${Number(sev.critical || 0)}</strong>
      </div>
      <div class="siem-sev-pill high">
        <span class="siem-sev-label">Altas</span>
        <strong class="siem-sev-count">${Number(sev.high || 0)}</strong>
      </div>
      <div class="siem-sev-pill medium">
        <span class="siem-sev-label">Medias</span>
        <strong class="siem-sev-count">${Number(sev.medium || 0)}</strong>
      </div>
      <div class="siem-sev-pill low">
        <span class="siem-sev-label">Bajas</span>
        <strong class="siem-sev-count">${Number(sev.low || 0)}</strong>
      </div>
      <div class="siem-sev-pill neutral">
        <span class="siem-sev-label">Pendientes</span>
        <strong class="siem-sev-count">${Number(s.pending_alerts || 0)}</strong>
      </div>
      <div class="siem-sev-pill success">
        <span class="siem-sev-label">Analizadas</span>
        <strong class="siem-sev-count">${Number(s.analyzed_alerts || 0)}</strong>
      </div>
    </div>

    ${renderSystemStatus(systemStatus, isAdmin)}

    <div class="charts-grid">
      <div class="card">
        <div class="card-title">Distribución por severidad</div>
        <div class="chart-box"><canvas id="chart-severity"></canvas></div>
      </div>
      <div class="card">
        <div class="card-title">Estado de las alertas</div>
        <div class="chart-box"><canvas id="chart-status"></canvas></div>
      </div>
      <div class="card">
        <div class="card-title">Principales clasificaciones</div>
        <div class="chart-box"><canvas id="chart-class"></canvas></div>
      </div>
    </div>

    <div class="card" style="margin-bottom:18px;">
      <div class="card-title siem-table-header">
        <span>Alertas recientes (clic para ver IoCs, MITRE ATT&amp;CK y recomendaciones)</span>
        <div class="siem-filter-bar">
          <select id="dash-filter-severity" class="select select-sm" aria-label="Filtrar por severidad">
            <option value="">Todas las severidades</option>
            <option value="critical">Crítica</option>
            <option value="high">Alta</option>
            <option value="medium">Media</option>
            <option value="low">Baja</option>
            <option value="info">Informativa</option>
          </select>
          <select id="dash-filter-status" class="select select-sm" aria-label="Filtrar por estado">
            <option value="">Todos los estados</option>
            <option value="open">Abierta</option>
            <option value="under_review">En revisión</option>
            <option value="resolved">Resuelta</option>
            <option value="false_positive">Falso positivo</option>
            <option value="archived">Archivada</option>
          </select>
        </div>
      </div>
      <div class="table-wrap" style="border:none;box-shadow:none;">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Alerta</th>
              <th>Severidad</th>
              <th>Estado</th>
              <th>Prioridad</th>
              <th>Riesgo</th>
              <th>Confianza</th>
              <th>MITRE ATT&amp;CK</th>
            </tr>
          </thead>
          <tbody id="dash-alerts-tbody"></tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <div class="card-title" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <span>Evaluación de la colaboración multiagente (tiempo y calidad)</span>
        <span style="display:flex;gap:6px;">
          <button id="btn-summary-pdf" class="btn btn-sm" type="button">📄 Reporte resumen PDF</button>
          <button id="btn-summary-html" class="btn btn-sm" type="button">🌐 Reporte resumen HTML</button>
        </span>
      </div>
      <div class="table-wrap" style="border:none;box-shadow:none;">
        <table>
          <thead>
            <tr>
              <th>Agente</th>
              <th>Ejecuciones</th>
              <th>Tiempo promedio</th>
              <th>P95</th>
              <th>Calidad promedio</th>
              <th>Éxito</th>
            </tr>
          </thead>
          <tbody>
            ${data.agent_performance.length
              ? data.agent_performance.map((a) => `
                <tr>
                  <td><strong>${e(translateAgent(a.agent_name))}</strong><div style="font-size:11px;color:var(--text-muted);">${e(agentRole(a.agent_name))}</div></td>
                  <td>${Number(a.executions)}</td>
                  <td>${Number(a.avg_duration_ms)} ms</td>
                  <td>${Number(a.p95_duration_ms)} ms</td>
                  <td><span class="badge ${a.avg_quality_pct >= 80 ? "status-resolved" : "sev-medium"}">${Number(a.avg_quality_pct)}%</span></td>
                  <td><span class="badge ${a.success_rate_pct >= 99 ? "status-resolved" : "sev-critical"}">${Number(a.success_rate_pct)}%</span></td>
                </tr>`).join("")
              : `<tr><td colspan="6" style="color:var(--text-muted);text-align:center;">
                  Todavía no hay ejecuciones registradas. Importa alertas y ejecuta el análisis para visualizar los resultados.
                </td></tr>`}
          </tbody>
        </table>
      </div>
      ${Object.keys(data.by_analysis_method || {}).length
        ? `<div style="font-size:12px;color:var(--text-muted);margin-top:8px;">Método de análisis: ${Object.entries(data.by_analysis_method)
            .map(([m, c]) => `${methodBadge(m)} ${Number(c)}`).join(" · ")}</div>`
        : ""}
    </div>
  `;

  const sevOrder = ["critical", "high", "medium", "low", "info"];
  renderDonutChart(
    "chart-severity",
    ["Crítica", "Alta", "Media", "Baja", "Informativa"],
    sevOrder.map((k) => data.by_severity[k] || 0),
    ["#dc2626", "#ea580c", "#d97706", "#2563eb", "#64748b"]
  );
  const stKeys = ["open", "under_review", "resolved", "false_positive", "archived"];
  renderDonutChart(
    "chart-status",
    ["Abierta", "En revisión", "Resuelta", "Falso positivo", "Archivada"],
    stKeys.map((k) => data.by_status[k] || 0),
    ["#2563eb", "#d97706", "#16a34a", "#6d28d9", "#64748b"]
  );
  renderBarChart(
    "chart-class",
    data.top_classifications.map((c) => c.label.slice(0, 22)),
    data.top_classifications.map((c) => c.count)
  );

  const download = async (fmt) => {
    const res = await apiFetch(`/api/reports/summary?format=${fmt}`);
    if (!res || !res.ok) {
      showToast("No se pudo generar el reporte resumen.");
      return;
    }
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = `reporte_resumen.${fmt}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };
  container.querySelector("#btn-summary-pdf").addEventListener("click", () => download("pdf"));
  container.querySelector("#btn-summary-html").addEventListener("click", () => download("html"));

  const llmBtn = container.querySelector("#btn-llm-check");
  if (llmBtn) {
    llmBtn.addEventListener("click", async () => {
      const box = container.querySelector("#llm-check-result");
      llmBtn.disabled = true;
      box.style.color = "var(--text-muted)";
      box.textContent = "Consultando al proveedor…";
      const res = await apiFetch("/api/system/llm-check", { method: "POST" });
      llmBtn.disabled = false;
      if (!res) return;
      const out = await res.json();
      box.style.color = out.ok ? "var(--success)" : "var(--sev-critical)";
      box.textContent = out.ok
        ? `Conexión correcta: ${out.provider} / ${out.model} respondió en ${out.latency_ms} ms.`
        : `Sin conexión: ${out.error || out.detail || "error desconocido"}`;
    });
  }

  const sevFilter = container.querySelector("#dash-filter-severity");
  const stFilter = container.querySelector("#dash-filter-status");
  const alertsTbody = container.querySelector("#dash-alerts-tbody");

  const renderRecentAlerts = () => {
    const sv = sevFilter.value;
    const st = stFilter.value;
    const filtered = recentAlerts
      .filter((a) => (!sv || a.severity === sv) && (!st || a.status === st))
      .slice(0, 12);

    if (!filtered.length) {
      alertsTbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);">No hay alertas que coincidan con los filtros seleccionados.</td></tr>`;
      return;
    }

    alertsTbody.innerHTML = filtered
      .map(
        (a) => `
      <tr class="dash-alert-row" data-id="${Number(a.id)}" style="cursor:pointer;">
        <td><strong>#${Number(a.id)}</strong></td>
        <td>
          <div style="font-weight:600;color:var(--text-primary);">${e(a.title)}</div>
          <div style="font-size:11px;color:var(--text-muted);">${e(a.source || "SIEM")} · ${e(a.classification || "Pendiente de análisis")}</div>
        </td>
        <td>${severityBadge(a.severity)}</td>
        <td>${statusBadge(a.status)}</td>
        <td>${priorityBadge(a.priority || "P4")}</td>
        <td><strong>${Number(a.risk_score || 0)}</strong>/100</td>
        <td>${Math.round((Number(a.confidence || 0)) * 100)}%</td>
        <td style="font-size:11.5px;color:var(--text-secondary);">${e(a.mitre_technique || a.mitre_tactic || "—")}</td>
      </tr>`
      )
      .join("");

    alertsTbody.querySelectorAll(".dash-alert-row").forEach((row) => {
      row.addEventListener("click", () => {
        if (onSelectAlert) onSelectAlert(Number(row.dataset.id));
      });
    });
  };

  sevFilter.addEventListener("change", renderRecentAlerts);
  stFilter.addEventListener("change", renderRecentAlerts);
  renderRecentAlerts();
}
