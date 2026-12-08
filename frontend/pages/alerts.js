import { priorityBadge, severityBadge, statusBadge, verdictBadge } from "../components/badges.js";
import { escapeHtml as e } from "../components/i18n.js";

export async function renderAlertsPage(container, { onSelectAlert, onAnalyzeOne, selectedId, apiFetch }) {
  let severity = "all";
  let status = "all";
  let verdict = "all";
  let search = "";
  let searchTimer = null;

  const loadAndDraw = async () => {
    const params = new URLSearchParams();
    if (severity !== "all") params.set("severity", severity);
    if (status !== "all") params.set("status", status);
    if (verdict !== "all") params.set("verdict", verdict);
    if (search.trim()) params.set("search", search.trim());

    const tbody = container.querySelector("#alerts-tbody");
    const res = await apiFetch(`/api/alerts?${params.toString()}`);
    if (!res) return;
    if (!res.ok) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--sev-critical);padding:24px;">No se pudieron cargar las alertas.</td></tr>`;
      return;
    }
    const alerts = (await res.json()).alerts || [];

    tbody.innerHTML = alerts.length
      ? alerts
        .map(
          (a) => {
            const risk = Number(a.risk_score) || 0;
            const riskColor =
              risk >= 75 ? "var(--sev-critical)" :
              risk >= 50 ? "var(--sev-high)" :
              risk >= 25 ? "var(--sev-medium)" : "var(--sev-low)";
            const metaText = `${a.source || "SIEM"} · ${a.hostname || "-"}${a.src_ip ? " · " + a.src_ip : ""}${a.cve ? " · " + a.cve : ""}`;
            return `
          <tr class="alert-row ${selectedId === a.id ? "selected" : ""}" data-id="${Number(a.id)}">
            <td>${severityBadge(a.severity)}</td>
            <td>${priorityBadge(a.priority)}</td>
            <td class="alert-title-cell">
              <div class="alert-title-ellipsis" title="${e(a.title)}">${e(a.title)}</div>
              <div class="alert-meta-ellipsis" title="${e(metaText)}">${e(metaText)}</div>
            </td>
            <td>
              <div class="alert-class-ellipsis" title="${e(a.classification || "Sin clasificar")}">
                ${a.classification ? e(a.classification) : "<span style='color:var(--text-muted)'>Sin clasificar</span>"}
              </div>
              ${a.verdict ? `<div class="verdict-wrap">${verdictBadge(a.verdict)}</div>` : ""}
            </td>
            <td>
              <div class="risk-cell">
                <span><strong>${risk}</strong>/100</span>
                <div class="risk-bar" aria-hidden="true">
                  <div class="risk-bar-fill" style="width:${Math.min(100, Math.max(0, risk))}%;background:${riskColor};"></div>
                </div>
              </div>
            </td>
            <td>${Math.round((Number(a.confidence) || 0) * 100)}%</td>
            <td>${statusBadge(a.status)}</td>
            <td>
              <button class="btn btn-sm btn-analyze-row" data-id="${Number(a.id)}" title="Analizar alerta con los 5 agentes" aria-label="Analizar alerta">⚡</button>
            </td>
          </tr>`;
          }
        )
        .join("")
      : `
        <tr>
          <td colspan="8" style="text-align:center;color:var(--text-muted);padding:24px;">
            No se encontraron alertas con los filtros seleccionados.
          </td>
        </tr>`;

    tbody.querySelectorAll(".alert-row").forEach((row) => {
      row.addEventListener("click", (ev) => {
        if (ev.target.closest(".btn-analyze-row")) return;
        onSelectAlert(Number(row.dataset.id));
      });
    });
    tbody.querySelectorAll(".btn-analyze-row").forEach((btn) => {
      btn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        btn.disabled = true;
        onAnalyzeOne(Number(btn.dataset.id));
      });
    });
  };

  container.innerHTML = `
    <div class="filter-bar">
      <input id="filter-search" class="input" type="text" maxlength="120"
        placeholder="Buscar por título, dirección IP, equipo, CVE o clasificación..." />

      <select id="filter-severity" class="select" aria-label="Filtrar por severidad">
        <option value="all">Severidad: Todas</option>
        <option value="critical">Crítica</option>
        <option value="high">Alta</option>
        <option value="medium">Media</option>
        <option value="low">Baja</option>
        <option value="info">Informativa</option>
      </select>

      <select id="filter-status" class="select" aria-label="Filtrar por estado">
        <option value="all">Estado: Todos</option>
        <option value="open">Abierta</option>
        <option value="under_review">En revisión</option>
        <option value="resolved">Resuelta</option>
        <option value="false_positive">Falso positivo</option>
        <option value="archived">Archivada</option>
      </select>

      <select id="filter-verdict" class="select" aria-label="Filtrar por veredicto">
        <option value="all">Veredicto: Todos</option>
        <option value="Verdadero positivo probable">Verdadero positivo</option>
        <option value="Sospechoso o no concluyente">No concluyente</option>
        <option value="Probablemente benigno o falso positivo">Posible falso positivo</option>
      </select>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Severidad</th>
            <th>Prioridad</th>
            <th>Alerta / Origen</th>
            <th>Clasificación / Veredicto</th>
            <th>Riesgo</th>
            <th>Confianza</th>
            <th>Estado</th>
            <th>Acción</th>
          </tr>
        </thead>
        <tbody id="alerts-tbody"></tbody>
      </table>
    </div>
  `;

  container.querySelector("#filter-severity").addEventListener("change", (ev) => {
    severity = ev.target.value;
    loadAndDraw();
  });
  container.querySelector("#filter-status").addEventListener("change", (ev) => {
    status = ev.target.value;
    loadAndDraw();
  });
  container.querySelector("#filter-verdict").addEventListener("change", (ev) => {
    verdict = ev.target.value;
    loadAndDraw();
  });
  container.querySelector("#filter-search").addEventListener("input", (ev) => {
    search = ev.target.value;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadAndDraw, 250);
  });

  await loadAndDraw();
}
