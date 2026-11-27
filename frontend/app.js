import { renderSidebar } from "./layouts/sidebar.js";
import { renderTopbar } from "./layouts/topbar.js";
import { renderDashboard } from "./pages/dashboard.js";
import { renderAlertsPage } from "./pages/alerts.js";
import { renderImportPage } from "./pages/import.js";
import { renderHistoryPage } from "./pages/history.js";
import { renderDetailPanel } from "./components/alertDetailPanel.js";

let currentPage = "dashboard";
let selectedAlertId = null;

function showToast(msg) {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

async function openAlertDetail(alertId) {
  selectedAlertId = alertId;
  const res = await fetch(`/api/alerts/${alertId}`);
  if (!res.ok) return;
  const detail = await res.json();
  renderDetailPanel(detail, {
    onAnalyze: analyzeSingle,
    onStatusChange: updateStatus,
  });
}

async function analyzeSingle(alertId) {
  showToast(`Analizando alerta #${alertId} con 4 agentes...`);
  const res = await fetch(`/api/alerts/${alertId}/analyze`, { method: "POST" });
  if (res.ok) {
    const data = await res.json();
    showToast(`Alerta #${alertId}: ${data.classification} (Riesgo ${data.risk_score}/100)`);
    await renderCurrentPage();
    if (selectedAlertId === alertId) await openAlertDetail(alertId);
  }
}

async function updateStatus(alertId, status) {
  const res = await fetch(`/api/alerts/${alertId}/status`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  if (res.ok) {
    showToast(`Estado actualizado a ${status}`);
    await renderCurrentPage();
    if (selectedAlertId === alertId) await openAlertDetail(alertId);
  }
}

async function analyzeBulk() {
  showToast("Ejecutando análisis masivo multiagente...");
  const res = await fetch("/api/alerts/analyze-bulk", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ only_unanalyzed: true }),
  });
  if (res.ok) {
    const data = await res.json();
    showToast(`Análisis masivo completado: ${data.analyzed_count} alertas en ${data.total_duration_ms}ms`);
    await renderCurrentPage();
    if (selectedAlertId) await openAlertDetail(selectedAlertId);
  }
}

async function renderCurrentPage() {
  const titles = {
    dashboard: "Resumen Ejecutivo SOC",
    alerts: "Explorador de Alertas SIEM",
    import: "Importación de Evidencias (JSON / CSV)",
    history: "Historial y Trazabilidad Multiagente",
  };

  renderSidebar(currentPage, (page) => {
    currentPage = page;
    renderCurrentPage();
  });
  renderTopbar(titles[currentPage], analyzeBulk, renderCurrentPage);

  const container = document.getElementById("page-content");
  if (currentPage === "dashboard") {
    await renderDashboard(container);
  } else if (currentPage === "alerts") {
    await renderAlertsPage(container, {
      selectedId: selectedAlertId,
      onSelectAlert: openAlertDetail,
      onAnalyzeOne: analyzeSingle,
    });
  } else if (currentPage === "import") {
    renderImportPage(container, {
      onImported: () => {},
      showToast,
    });
  } else if (currentPage === "history") {
    await renderHistoryPage(container);
  }
}

renderCurrentPage();
