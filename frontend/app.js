import { renderSidebar } from "./layouts/sidebar.js";
import { renderTopbar } from "./layouts/topbar.js";
import { renderDashboard } from "./pages/dashboard.js";
import { renderAlertsPage } from "./pages/alerts.js";
import { renderImportPage } from "./pages/import.js";
import { renderHistoryPage } from "./pages/history.js";
import { renderUsersPage } from "./pages/users.js";
import { renderLoginPage } from "./pages/login.js";
import { renderDetailPanel, closeDetailPanel } from "./components/alertDetailPanel.js";
import { translateStatus } from "./components/badges.js";

let currentPage = "dashboard";
let selectedAlertId = null;
let currentUser = null;

function showToast(msg) {
  const container = document.getElementById("toast-container");
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = msg;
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

  const pageContent = document.getElementById("page-content");
  renderLoginPage(pageContent, {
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
  const res = await fetch(url, {
    credentials: "same-origin",
    ...options,
  });
  if (res.status === 401) {
    showLoginScreen("Tu sesión ha expirado o no es válida. Inicia sesión nuevamente.");
    return null;
  }
  return res;
}

async function handleLogout() {
  await fetch("/api/auth/logout", {
    method: "POST",
    credentials: "same-origin",
  });
  showLoginScreen("Sesión cerrada correctamente.");
}

async function handleDecision(alertId, recId, decision, comments) {
  const res = await apiFetch(`/api/alerts/${alertId}/recommendations/${recId}/decision`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision, comments: comments || null }),
  });
  if (!res) return;
  const data = await res.json();
  if (!res.ok) {
    showToast(data.detail || "No se pudo registrar la decisión.");
    return;
  }
  showToast(decision === "approved" ? "Recomendación aprobada (solo asesoría)." : "Recomendación rechazada.");
  if (selectedAlertId === alertId) await openAlertDetail(alertId);
}

async function openAlertDetail(alertId) {
  selectedAlertId = alertId;
  const res = await apiFetch(`/api/alerts/${alertId}`);
  if (!res || !res.ok) return;
  const detail = await res.json();
  renderDetailPanel(detail, {
    onAnalyze: analyzeSingle,
    onStatusChange: updateStatus,
    onDecision: handleDecision,
  });
}

async function analyzeSingle(alertId) {
  showToast(`Analizando alerta #${alertId} con 4 agentes...`);
  const res = await apiFetch(`/api/alerts/${alertId}/analyze`, { method: "POST" });
  if (res && res.ok) {
    const data = await res.json();
    showToast(`Alerta #${alertId}: ${data.classification} (Riesgo ${data.risk_score}/100)`);
    await renderCurrentPage();
    if (selectedAlertId === alertId) await openAlertDetail(alertId);
  }
}

async function updateStatus(alertId, status) {
  const res = await apiFetch(`/api/alerts/${alertId}/status`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  if (res && res.ok) {
    showToast(`Estado actualizado a ${translateStatus(status)}`);
    await renderCurrentPage();
    if (selectedAlertId === alertId) await openAlertDetail(alertId);
  }
}

async function analyzeBulk() {
  showToast("Ejecutando análisis masivo multiagente...");
  const res = await apiFetch("/api/alerts/analyze-bulk", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ only_unanalyzed: true }),
  });
  if (res && res.ok) {
    const data = await res.json();
    showToast(`Análisis masivo completado: ${data.analyzed_count} alertas en ${data.total_duration_ms}ms`);
    await renderCurrentPage();
    if (selectedAlertId) await openAlertDetail(selectedAlertId);
  }
}

async function renderCurrentPage() {
  if (!currentUser) {
    showLoginScreen();
    return;
  }

  if (currentPage === "users" && currentUser.role !== "admin") {
    currentPage = "dashboard";
  }

  const titles = {
    dashboard: "Resumen Ejecutivo SOC",
    alerts: "Explorador de Alertas SIEM",
    import: "Importación de Evidencias (JSON / CSV)",
    history: "Historial y Trazabilidad Multiagente",
    users: "Gestión de Usuarios y Roles",
  };

  renderSidebar(
    currentPage,
    (page) => {
      currentPage = page;
      renderCurrentPage();
    },
    currentUser,
    handleLogout
  );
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
    const data = await res.json();
    currentUser = data.user;
    document.getElementById("sidebar").classList.remove("hidden");
    document.getElementById("topbar").classList.remove("hidden");
    await renderCurrentPage();
  } catch {
    showLoginScreen("No se pudo verificar la sesión con el servidor.");
  }
}

bootstrap();
