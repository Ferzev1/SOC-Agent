import { escapeHtml as e, formatDate } from "../components/i18n.js";

export async function renderUsersPage(container, { apiFetch, currentUser, showToast }) {
  const roleLabel = (role) => (role === "admin" ? "Administrador" : "Analista SOC");

  const loadUsers = async () => {
    const res = await apiFetch("/api/users");
    if (!res || !res.ok) return;
    const data = await res.json();
    const users = data.users || [];

    const tbody = container.querySelector("#users-tbody");
    tbody.innerHTML = users.length
      ? users
          .map(
            (u) => `
          <tr>
            <td><strong>${e(u.username)}</strong></td>
            <td>${e(u.full_name)}</td>
            <td><span class="badge badge-with-dot ${u.role === "admin" ? "sev-high" : "sev-low"}"><span class="badge-dot" aria-hidden="true"></span>${roleLabel(u.role)}</span></td>
            <td><span class="badge badge-with-dot ${u.is_active ? "status-resolved" : "status-archived"}"><span class="badge-dot" aria-hidden="true"></span>${u.is_active ? "ACTIVO" : "INACTIVO"}</span></td>
            <td>${u.last_login_at ? formatDate(u.last_login_at) : "Nunca"}</td>
            <td>
              ${
                u.id !== currentUser.id
                  ? `<div class="user-actions-cell">
                <button class="btn btn-sm btn-secondary btn-toggle-active" data-id="${Number(u.id)}" data-active="${u.is_active ? "true" : "false"}">
                  ${u.is_active ? "Desactivar" : "Activar"}
                </button>
                <button class="btn btn-sm btn-secondary btn-toggle-role" data-id="${Number(u.id)}" data-role="${u.role === "admin" ? "admin" : "analyst"}">
                  Cambiar a ${u.role === "admin" ? "Analista" : "Admin"}
                </button>
              </div>`
                  : `<span style="font-size:11.5px;color:var(--text-muted);">Sesión actual</span>`
              }
            </td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);">Sin usuarios registrados.</td></tr>`;

    tbody.querySelectorAll(".btn-toggle-active").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const uid = Number(btn.dataset.id);
        const nextActive = btn.dataset.active !== "true";
        const r = await apiFetch(`/api/users/${uid}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ is_active: nextActive }),
        });
        if (r && r.ok) {
          showToast(nextActive ? "Usuario activado." : "Usuario desactivado.");
          await loadUsers();
        }
      });
    });

    tbody.querySelectorAll(".btn-toggle-role").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const uid = Number(btn.dataset.id);
        const nextRole = btn.dataset.role === "admin" ? "analyst" : "admin";
        const r = await apiFetch(`/api/users/${uid}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ role: nextRole }),
        });
        if (r && r.ok) {
          showToast(`Rol actualizado a ${roleLabel(nextRole)}.`);
          await loadUsers();
        }
      });
    });
  };

  container.innerHTML = `
    <div class="card users-create-card" style="margin-bottom:24px;">
      <div class="card-title">Crear Nuevo Usuario</div>
      <form id="create-user-form" class="form-grid users-form-grid" autocomplete="off">
        <div class="users-field">
          <label for="new-username">Usuario</label>
          <input id="new-username" class="input" type="text" required minlength="3" pattern="^[a-zA-Z0-9._-]+$" placeholder="Usuario (ej. j.perez)" />
        </div>
        <div class="users-field">
          <label for="new-fullname">Nombre completo</label>
          <input id="new-fullname" class="input" type="text" required minlength="2" placeholder="Nombre completo" />
        </div>
        <div class="users-field">
          <label for="new-password">Contraseña</label>
          <input id="new-password" class="input" type="password" required minlength="8" placeholder="Contraseña (mín. 8, con letras y números)" />
        </div>
        <div class="users-field">
          <label for="new-role">Rol</label>
          <select id="new-role" class="select">
            <option value="analyst">Analista SOC</option>
            <option value="admin">Administrador</option>
          </select>
        </div>
        <div class="users-form-submit">
          <button type="submit" class="btn btn-primary">Crear usuario</button>
        </div>
      </form>
      <div id="user-form-msg" style="margin-top:10px;font-size:12px;"></div>
    </div>

    <div class="card">
      <div class="card-title">Usuarios Registrados</div>
      <div class="table-wrap" style="border:none;box-shadow:none;">
        <table>
          <thead>
            <tr>
              <th>Usuario</th>
              <th>Nombre</th>
              <th>Rol</th>
              <th>Estado</th>
              <th>Último acceso</th>
              <th>Acciones</th>
            </tr>
          </thead>
          <tbody id="users-tbody"></tbody>
        </table>
      </div>
    </div>
  `;

  const form = container.querySelector("#create-user-form");
  const msgBox = container.querySelector("#user-form-msg");
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    msgBox.textContent = "";
    const payload = {
      username: container.querySelector("#new-username").value.trim(),
      full_name: container.querySelector("#new-fullname").value.trim(),
      password: container.querySelector("#new-password").value,
      role: container.querySelector("#new-role").value,
    };
    container.querySelector("#new-password").value = "";

    const res = await apiFetch("/api/users", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res) return;
    const data = await res.json();
    if (!res.ok) {
      msgBox.style.color = "var(--sev-critical)";
      msgBox.textContent = Array.isArray(data.detail)
        ? data.detail.map((d) => String(d.msg || "").replace(/^Value error, /, "")).join(" ")
        : data.detail || "No se pudo crear el usuario.";
      return;
    }
    form.reset();
    showToast(`Usuario '${data.user.username}' creado correctamente.`);
    await loadUsers();
  });

  await loadUsers();
}
