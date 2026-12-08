
import { escapeHtml } from "../components/i18n.js";

export function renderTopbar(title, onBulkAnalyze, onRefresh) {
  const el = document.getElementById("topbar");

  el.innerHTML = `
    <div class="topbar-title">
      <span>${escapeHtml(title)}</span>
      <span class="advisory-pill" title="Modo Asesoría (Sin Acciones Reales)">
        <span class="advisory-dot" aria-hidden="true"></span>
        <span>Modo Asesoría</span>
      </span>
    </div>

    <div class="topbar-actions">
      <button id="btn-refresh" class="btn">
        ↻ Actualizar
      </button>

      <button id="btn-bulk-analyze" class="btn btn-primary">
        ⚡ Analizar alertas pendientes
      </button>
    </div>
  `;

  document.getElementById("btn-refresh")
    .addEventListener("click", onRefresh);

  document.getElementById("btn-bulk-analyze")
    .addEventListener("click", onBulkAnalyze);
}
