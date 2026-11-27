export function renderSidebar(activePage, onNavigate) {
  const el = document.getElementById("sidebar");
  const items = [
    { id: "dashboard", label: "Dashboard", icon: "📊" },
    { id: "alerts", label: "Alertas SIEM", icon: "🛡️" },
    { id: "import", label: "Importar JSON/CSV", icon: "📥" },
    { id: "history", label: "Historial y Trazas", icon: "📜" },
  ];

  el.innerHTML = `
    <div class="sidebar-brand">
      <div class="brand-badge">SA</div>
      <span>SOC-Agent SIEM</span>
    </div>
    <nav class="sidebar-nav">
      ${items
        .map(
          (i) => `
        <button class="nav-item ${activePage === i.id ? "active" : ""}" data-page="${i.id}">
          <span>${i.icon}</span>
          <span>${i.label}</span>
        </button>
      `
        )
        .join("")}
    </nav>
    <div class="sidebar-footer">
      <div>Multi-Agent Triage v1.0</div>
      <div>Advisory Mode (No Real Actions)</div>
    </div>
  `;

  el.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => onNavigate(btn.dataset.page));
  });
}
