import { severityBadge, statusBadge, priorityBadge } from "../components/badges.js";

export async function renderAlertsPage(container, { onSelectAlert, onAnalyzeOne, selectedId }) {
  let severity = "all";
  let status = "all";
  let search = "";

  const loadAndDraw = async () => {
    const params = new URLSearchParams();
    if (severity !== "all") params.set("severity", severity);
    if (status !== "all") params.set("status", status);
    if (search.trim()) params.set("search", search.trim());

    const res = await fetch(`/api/alerts?${params.toString()}`);
    const data = await res.json();
    const alerts = data.alerts || [];

    const tbody = container.querySelector("#alerts-tbody");
    tbody.innerHTML = alerts.length
      ? alerts
          .map(
            (a) => `
          <tr class="alert-row ${selectedId === a.id ? "selected" : ""}" data-id="${a.id}">
            <td>${severityBadge(a.severity)}</td>
            <td>${priorityBadge(a.priority)}</td>
            <td>
              <div style="font-weight:600;color:var(--text-primary);">${a.title}</div>
              <div style="font-size:11.5px;color:var(--text-muted);">${a.source || "siem"} · ${a.hostname || "-"} ${a.src_ip ? "· " + a.src_ip : ""}</div>
            </td>
            <td>${a.classification || "<span style='color:var(--text-muted)'>Sin clasificar</span>"}</td>
            <td><strong>${a.risk_score ?? 0}</strong>/100</td>
            <td>${Math.round((a.confidence || 0) * 100)}%</td>
            <td>${statusBadge(a.status)}</td>
            <td>
              <button class="btn btn-sm btn-analyze-row" data-id="${a.id}" title="Analizar con Multi-Agente">⚡</button>
            </td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:24px;">No hay alertas que coincidan con los filtros.</td></tr>`;

    tbody.querySelectorAll(".alert-row").forEach((row) => {
      row.addEventListener("click", (e) => {
        if (e.target.closest(".btn-analyze-row")) return;
        onSelectAlert(Number(row.dataset.id));
      });
    });

    tbody.querySelectorAll(".btn-analyze-row").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        onAnalyzeOne(Number(btn.dataset.id));
      });
    });
  };

  container.innerHTML = `
    <div class="filter-bar">
      <input id="filter-search" class="input" type="text" placeholder="Buscar por título, IP, host o clasificación..." />
      <select id="filter-severity" class="select">
        <option value="all">Severidad: Todas</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
      <select id="filter-status" class="select">
        <option value="all">Estado: Todos</option>
        <option value="open">Open</option>
        <option value="under_review">Under Review</option>
        <option value="resolved">Resolved</option>
        <option value="archived">Archived</option>
      </select>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Severidad</th>
            <th>Prio</th>
            <th>Alerta / Origen</th>
            <th>Clasificación</th>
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

  container.querySelector("#filter-severity").addEventListener("change", (e) => {
    severity = e.target.value;
    loadAndDraw();
  });
  container.querySelector("#filter-status").addEventListener("change", (e) => {
    status = e.target.value;
    loadAndDraw();
  });
  container.querySelector("#filter-search").addEventListener("input", (e) => {
    search = e.target.value;
    loadAndDraw();
  });

  await loadAndDraw();
}
