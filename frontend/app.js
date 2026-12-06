import { renderSidebar } from "./layouts/sidebar.js";
import { renderTopbar } from "./layouts/topbar.js";
import { renderDashboard } from "./pages/dashboard.js";
import { renderAlertsPage } from "./pages/alerts.js";
import { renderApprovalsPage } from "./pages/approvals.js";
import { renderImportPage } from "./pages/import.js";
import { renderHistoryPage } from "./pages/history.js";
import { renderUsersPage } from "./pages/users.js";
import { renderLoginPage } from "./pages/login.js";
import { renderDetailPanel, closeDetailPanel } from "./components/alertDetailPanel.js";
import { translateStatus, translateVerdictShort } from "./components/i18n.js";

let currentPage = "dashboard";
let selectedAlertId = null;
let currentUser = null;
let busy = false;

function showToast(msg) {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = "toast";
  el.setAttribute("role", "status");
  el.textContent = msg; // textContent: nunca interpreta HTML
  container.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

function showLoginScreen(message = "") {
  currentUser = null;
  selectedAlertId = null;
  closeDetailPanel();
  document.getElementById("sidebar").innerHTML = "";
  document.getElementById("sidebar").classList.add("hidden");
  document.getElementById("topbar").innerHTML = "";
  document.getElementById("topbar").classList.add("hidden");

  renderLoginPage(document.getElementById("page-content"), {
    initialMessage: message,
    onLoginSuccess: async (user) => {
      currentUser = user;
      currentPage = "dashboard";
      document.getElementById("sidebar").classList.remove("hidden");
      document.getElementById("topbar").classList.remove("hidden");
      await renderCurrentPage();
    },
  });
}

async function apiFetch(url, options = {}) {
  let res;
  try {
    res = await fetch(url, { credentials: "same-origin", ...options });
  } catch {
    showToast("No se pudo conectar con el servidor.");
    return null;
  }
  if (res.status === 401) {
    showLoginScreen("Tu sesión ha expirado o no es válida. Inicia sesión nuevamente.");
    return null;
  }
  return res;
}

async function handleLogout() {
  await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" });
  showLoginScreen("Sesión cerrada correctamente.");
}

async function handleDecision(alertId, recId, decision, comments, { refreshDetail = true } = {}) {
  const res = await apiFetch(`/api/alerts/${alertId}/recommendations/${recId}/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision, comments: comments || null }),
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) {
    showToast(data.detail || "No se pudo registrar la decisión.");
  } else {
    showToast(decision === "approved"
      ? "Recomendación aprobada (no se ejecutó ninguna acción)."
      : "Recomendación rechazada y justificación registrada.");
  }
  if (refreshDetail && selectedAlertId === alertId) await openAlertDetail(alertId);
}

async function openAlertDetail(alertId) {
  selectedAlertId = alertId;
  const res = await apiFetch(`/api/alerts/${alertId}`);
  if (!res) return;
  if (!res.ok) {
    showToast("No se pudo cargar el detalle de la alerta.");
    return;
  }
  renderDetailPanel(await res.json(), {
    onAnalyze: analyzeSingle,
    onStatusChange: updateStatus,
    onDecision: handleDecision,
    showToast,
  });
}

async function analyzeSingle(alertId) {
  showToast(`Analizando alerta #${alertId} con los 5 agentes...`);
  const res = await apiFetch(`/api/alerts/${alertId}/analyze`, { method: "POST" });
  if (res && res.ok) {
    const data = await res.json();
    const failed = data.failed_agents && data.failed_agents.length ? ` · ${data.failed_agents.length} agente(s) con error` : "";
    showToast(`Alerta #${alertId}: ${translateVerdictShort(data.verdict)} · riesgo ${data.risk_score}/100 · ${data.total_duration_ms} ms${failed}`);
  } else if (res) {
    showToast("No se pudo analizar la alerta.");
  }
  await renderCurrentPage();
  if (selectedAlertId === alertId) await openAlertDetail(alertId);
}

async function updateStatus(alertId, status) {
  const res = await apiFetch(`/api/alerts/${alertId}/status`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  if (res && res.ok) {
    showToast(status === "false_positive"
      ? "Alerta marcada como falso positivo: se tendrá en cuenta en alertas similares."
      : `Estado actualizado a ${translateStatus(status)}`);
    await renderCurrentPage();
    if (selectedAlertId === alertId) await openAlertDetail(alertId);
  }
}

async function analyzeBulk() {
  if (busy) return;
  busy = true;
  const btn = document.getElementById("btn-bulk-analyze");
  if (btn) btn.disabled = true;
  showToast("Ejecutando análisis masivo multiagente...");
  try {
    const res = await apiFetch("/api/alerts/analyze-bulk", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ only_unanalyzed: true }),
    });
    if (res && res.ok) {
      const data = await res.json();
      showToast(`Análisis masivo completado: ${data.analyzed_count} alertas en ${data.total_duration_ms} ms (media ${data.avg_duration_ms} ms)`);
      await renderCurrentPage();
      if (selectedAlertId) await openAlertDetail(selectedAlertId);
    }
  } finally {
    busy = false;
    const again = document.getElementById("btn-bulk-analyze");
    if (again) again.disabled = false;
  }
}

async function renderCurrentPage() {
  if (!currentUser) {
    showLoginScreen();
    return;
  }
  if (currentPage === "users" && currentUser.role !== "admin") currentPage = "dashboard";

  const titles = {
    dashboard: "Resumen Ejecutivo SOC",
    alerts: "Explorador de Alertas SIEM",
    approvals: "Aprobación Humana de Recomendaciones",
    import: "Importación de Evidencias (JSON / CSV)",
    history: "Historial y Trazabilidad Multiagente",
    users: "Gestión de Usuarios y Roles",
  };

  renderSidebar(currentPage, (page) => {
    currentPage = page;
    renderCurrentPage();
  }, currentUser, handleLogout);
  renderTopbar(titles[currentPage], analyzeBulk, renderCurrentPage);

  const container = document.getElementById("page-content");
  if (currentPage === "dashboard") {
    await renderDashboard(container, { apiFetch, currentUser, showToast, onSelectAlert: openAlertDetail });
  } else if (currentPage === "alerts") {
    await renderAlertsPage(container, {
      selectedId: selectedAlertId,
      onSelectAlert: openAlertDetail,
      onAnalyzeOne: analyzeSingle,
      apiFetch,
    });
  } else if (currentPage === "approvals") {
    await renderApprovalsPage(container, { apiFetch, onDecision: handleDecision, onOpenAlert: openAlertDetail });
  } else if (currentPage === "import") {
    renderImportPage(container, { onImported: () => {}, showToast, apiFetch });
  } else if (currentPage === "history") {
    await renderHistoryPage(container, { apiFetch, currentUser });
  } else if (currentPage === "users") {
    await renderUsersPage(container, { apiFetch, currentUser, showToast });
  }
}

async function bootstrap() {
  try {
    const res = await fetch("/api/auth/me", { credentials: "same-origin" });
    if (!res.ok) {
      showLoginScreen();
      return;
    }
    currentUser = (await res.json()).user;
    document.getElementById("sidebar").classList.remove("hidden");
    document.getElementById("topbar").classList.remove("hidden");
    await renderCurrentPage();
  } catch {
    showLoginScreen("No se pudo verificar la sesión con el servidor.");
  }
}

bootstrap();
