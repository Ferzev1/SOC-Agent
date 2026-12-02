import { escapeHtml as e } from "../components/i18n.js";

export function renderSidebar(activePage, onNavigate, currentUser = null, onLogout = null) {
  const el = document.getElementById("sidebar");
  const items = [
    { id: "dashboard", label: "Panel Principal", icon: "📊" },
    { id: "alerts", label: "Alertas SIEM", icon: "🛡️" },
    { id: "approvals", label: "Aprobaciones", icon: "✅" },
    { id: "import", label: "Importar JSON/CSV", icon: "📥" },
    { id: "history", label: "Historial y Trazas", icon: "📜" },
  ];

  if (currentUser && currentUser.role === "admin") {
    items.push({ id: "users", label: "Gestión de Usuarios", icon: "👥" });
  }

  const roleText = currentUser?.role === "admin" ? "Administrador" : "Analista SOC";

  el.innerHTML = `
    <button id="brand-home" class="sidebar-brand" type="button" title="Ir al Panel Principal">
      <div class="brand-badge">SA</div>
      <span>SOC-Agent SIEM</span>
    </button>
    <nav class="sidebar-nav">
      ${items
        .map(
          (i) => `
        <button class="nav-item ${activePage === i.id ? "active" : ""}" data-page="${i.id}" type="button">
          <span>${i.icon}</span>
          <span>${i.label}</span>
        </button>
      `
        )
        .join("")}
    </nav>
    <div class="sidebar-footer">
      ${
        currentUser
          ? `
        <div class="sidebar-user">
          <div style="font-weight:600;color:#fff;">${e(currentUser.full_name)}</div>
          <div style="font-size:11px;color:#94a3b8;">@${e(currentUser.username)} · ${roleText}</div>
          <button id="btn-logout" class="btn btn-sm logout-btn" type="button">Cerrar sesión</button>
        </div>
      `
          : ""
      }
      <div>Triage Multiagente v1.1 · 5 agentes</div>
      <div>Modo Asesoría (Sin Acciones Reales)</div>
    </div>
  `;

  el.querySelector("#brand-home").addEventListener("click", () => onNavigate("dashboard"));
  el.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => onNavigate(btn.dataset.page));
  });
  const logoutBtn = el.querySelector("#btn-logout");
  if (logoutBtn && onLogout) {
    logoutBtn.addEventListener("click", onLogout);
  }
}
