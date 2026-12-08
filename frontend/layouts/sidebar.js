import { escapeHtml as e } from "../components/i18n.js";

export function renderSidebar(activePage, onNavigate, currentUser = null, onLogout = null) {
  const el = document.getElementById("sidebar");
  const items = [
    {
      id: "dashboard",
      label: "Panel Principal",
      icon: `<svg class="nav-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>`,
    },
    {
      id: "alerts",
      label: "Alertas SIEM",
      icon: `<svg class="nav-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
    },
    {
      id: "approvals",
      label: "Aprobaciones",
      icon: `<svg class="nav-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>`,
    },
    {
      id: "import",
      label: "Importar JSON/CSV",
      icon: `<svg class="nav-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>`,
    },
    {
      id: "history",
      label: "Historial y Trazas",
      icon: `<svg class="nav-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`,
    },
  ];

  if (currentUser && currentUser.role === "admin") {
    items.push({
      id: "users",
      label: "Gestión de Usuarios",
      icon: `<svg class="nav-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
    });
  }

  const roleText = currentUser?.role === "admin" ? "Administrador" : "Analista SOC";

  el.innerHTML = `
    <button id="brand-home" class="sidebar-brand" type="button" title="Ir al Panel Principal">
      <svg class="brand-logo" width="38" height="38" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        <defs>
          <linearGradient id="socShieldGrad" x1="4" y1="3" x2="36" y2="38" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#3B82F6"/>
            <stop offset="100%" stop-color="#1D4ED8"/>
          </linearGradient>
        </defs>
        <path d="M20 3L6 9v10c0 9.2 6 17.5 14 20 8-2.5 14-10.8 14-20V9L20 3z" fill="url(#socShieldGrad)"/>
        <path d="M20 5.4L8.2 10.5v8.5c0 8 5.1 15.2 11.8 17.5 6.7-2.3 11.8-9.5 11.8-17.5v-8.5L20 5.4z" stroke="#93C5FD" stroke-opacity="0.45" stroke-width="1"/>
        <circle cx="20" cy="19" r="6.2" stroke="#FFFFFF" stroke-width="1.8"/>
        <circle cx="20" cy="19" r="2.3" fill="#FFFFFF"/>
        <path d="M20 10.5v2.3M20 25.2v2.3M11.5 19h2.3M26.2 19h2.3" stroke="#DBEAFE" stroke-width="1.5" stroke-linecap="round"/>
      </svg>
      <span class="brand-text">SOC-Agent SIEM</span>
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
      ${currentUser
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
