import { bindDecisionButtons, renderRecommendation } from "../components/alertDetailPanel.js";
import { priorityBadge, verdictBadge } from "../components/badges.js";
import { escapeHtml as e } from "../components/i18n.js";

const FILTERS = [
  ["pending", "Pendientes"],
  ["approved", "Aprobadas"],
  ["rejected", "Rechazadas"],
  ["all", "Todas"],
];

export async function renderApprovalsPage(container, { apiFetch, onDecision, onOpenAlert }) {
  let filter = "pending";

  const draw = async () => {
    const res = await apiFetch(`/api/recommendations?status=${filter}`);
    if (!res || !res.ok) {
      container.innerHTML = `<div class="card" style="color:var(--sev-critical);">No se pudo cargar la cola de aprobación.</div>`;
      return;
    }
    const data = await res.json();
    const counts = data.counts || {};
    const recs = data.recommendations || [];

    container.innerHTML = `
      <div class="kpi-grid">
        <div class="card"><div class="kpi-label">Pendientes</div><div class="kpi-value" style="color:${counts.pending ? "var(--sev-medium)" : "var(--text-primary)"}">${Number(counts.pending)}</div><div class="kpi-sub">Esperan revisión de un analista</div></div>
        <div class="card"><div class="kpi-label">Aprobadas</div><div class="kpi-value">${Number(counts.approved)}</div><div class="kpi-sub">Autorizadas (no se ejecutan automáticamente)</div></div>
        <div class="card"><div class="kpi-label">Rechazadas</div><div class="kpi-value">${Number(counts.rejected)}</div><div class="kpi-sub">Con justificación registrada</div></div>
      </div>

      <div class="card">
        <div class="card-title">
          <span>Recomendaciones de mitigación</span>
          <select id="filter-decision" class="select" style="padding:4px 8px;font-size:12px;" aria-label="Filtrar por decisión">
            ${FILTERS.map(([v, l]) => `<option value="${v}" ${filter === v ? "selected" : ""}>${l}</option>`).join("")}
          </select>
        </div>
        <p style="font-size:12px;color:var(--text-muted);margin-bottom:12px;">
          Ordenadas por prioridad de la alerta y urgencia. Aprobar una recomendación solo registra la autorización:
          SOC-Agent nunca ejecuta acciones sobre firewalls, cuentas ni equipos.
        </p>
        ${recs.length
          ? (() => {
              let lastPrio = null;
              return recs.map((r) => {
                const p = ["P1", "P2", "P3", "P4"].includes((r.priority || "").toUpperCase())
                  ? r.priority.toUpperCase()
                  : "P4";
                const prioHeader =
                  p !== lastPrio
                    ? `<div class="approval-prio-band prio-${p}"><span>Prioridad ${p}</span></div>`
                    : "";
                lastPrio = p;
                return `
                  ${prioHeader}
                  <div class="approval-item prio-${p}">
                    <div class="approval-item-meta">
                      ${priorityBadge(r.priority)}
                      ${verdictBadge(r.verdict)}
                      <button class="btn btn-sm btn-open-alert" data-alert-id="${Number(r.alert_id)}" type="button">
                        Alerta #${Number(r.alert_id)} · ${e(String(r.alert_title).slice(0, 60))}
                      </button>
                      <span style="color:var(--text-muted);">Riesgo ${Number(r.risk_score) || 0}/100${r.hostname ? ` · ${e(r.hostname)}` : ""}</span>
                    </div>
                    <div class="approval-rec" data-alert-id="${Number(r.alert_id)}">${renderRecommendation(r)}</div>
                  </div>`;
              }).join("");
            })()
          : `<div style="color:var(--text-muted);text-align:center;padding:18px;">
              ${filter === "pending" ? "No hay recomendaciones pendientes de aprobación." : "No hay recomendaciones con este filtro."}
            </div>`}
      </div>
    `;

    container.querySelector("#filter-decision").addEventListener("change", (ev) => {
      filter = ev.target.value;
      draw();
    });
    container.querySelectorAll(".btn-open-alert").forEach((btn) => {
      btn.addEventListener("click", () => onOpenAlert(Number(btn.dataset.alertId)));
    });
    container.querySelectorAll(".approval-rec").forEach((box) => {
      const alertId = Number(box.dataset.alertId);
      bindDecisionButtons(box, async (recId, decision, comments) => {
        await onDecision(alertId, recId, decision, comments, { refreshDetail: false });
        await draw();
      });
    });
  };

  await draw();
}
