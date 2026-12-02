import { escapeHtml } from "../components/i18n.js";

export function renderLoginPage(rootEl, { onLoginSuccess, initialMessage = "" }) {
  rootEl.innerHTML = `
    <div class="login-shell">
      <div class="card login-card">
        <div class="login-header">
          <div class="brand-badge">SA</div>
          <div>
            <h1 style="font-size:18px;font-weight:700;color:var(--text-primary);">SOC-Agent SIEM</h1>
            <p style="font-size:12px;color:var(--text-muted);">Acceso Multiagente de Seguridad</p>
          </div>
        </div>

        <form id="login-form" class="login-form" autocomplete="off">
          <div class="form-field">
            <label for="login-username">Usuario</label>
            <input id="login-username" class="input" type="text" required minlength="3" autocomplete="username" placeholder="Ej. admin" />
          </div>
          <div class="form-field">
            <label for="login-password">Contraseña</label>
            <input id="login-password" class="input" type="password" required autocomplete="current-password" placeholder="••••••••" />
          </div>
          <div id="login-error" class="login-error ${initialMessage ? "" : "hidden"}">${escapeHtml(initialMessage)}</div>
          <button id="login-submit" type="submit" class="btn btn-primary" style="width:100%;justify-content:center;padding:9px 14px;">
            Iniciar sesión
          </button>
        </form>
      </div>
    </div>
  `;

  const form = rootEl.querySelector("#login-form");
  const errBox = rootEl.querySelector("#login-error");
  const userInput = rootEl.querySelector("#login-username");
  const passInput = rootEl.querySelector("#login-password");
  const submitBtn = rootEl.querySelector("#login-submit");

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    errBox.classList.add("hidden");
    errBox.textContent = "";
    submitBtn.disabled = true;

    const username = userInput.value.trim();
    const password = passInput.value;
    passInput.value = "";

    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        errBox.textContent = data.detail || "No se pudo iniciar sesión.";
        errBox.classList.remove("hidden");
        return;
      }
      onLoginSuccess(data.user);
    } catch {
      errBox.textContent = "Error de conexión con el servidor.";
      errBox.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
    }
  });
}
