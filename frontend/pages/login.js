import { escapeHtml } from "../components/i18n.js";

export function renderLoginPage(rootEl, { onLoginSuccess, initialMessage = "" }) {
  rootEl.innerHTML = `
    <div class="login-shell">
      <aside class="login-brand-panel" aria-hidden="true">
        <div class="login-brand-grid"></div>
        <div class="login-brand-glow"></div>
        <div class="login-brand-content">
          <svg class="login-brand-logo" width="76" height="76" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg">
            <defs>
              <linearGradient id="loginShieldGrad" x1="4" y1="3" x2="36" y2="38" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stop-color="#3B82F6"/>
                <stop offset="100%" stop-color="#1D4ED8"/>
              </linearGradient>
            </defs>
            <path d="M20 3L6 9v10c0 9.2 6 17.5 14 20 8-2.5 14-10.8 14-20V9L20 3z" fill="url(#loginShieldGrad)"/>
            <path d="M20 5.4L8.2 10.5v8.5c0 8 5.1 15.2 11.8 17.5 6.7-2.3 11.8-9.5 11.8-17.5v-8.5L20 5.4z" stroke="#93C5FD" stroke-opacity="0.45" stroke-width="1"/>
            <circle cx="20" cy="19" r="6.2" stroke="#FFFFFF" stroke-width="1.8"/>
            <circle cx="20" cy="19" r="2.3" fill="#FFFFFF"/>
            <path d="M20 10.5v2.3M20 25.2v2.3M11.5 19h2.3M26.2 19h2.3" stroke="#DBEAFE" stroke-width="1.5" stroke-linecap="round"/>
          </svg>
          <div class="login-brand-title">SOC-Agent SIEM</div>
          <p class="login-brand-subtitle">Acceso Multiagente de Seguridad</p>
        </div>
      </aside>

      <main class="login-form-panel">
        <div class="card login-card">
          <div class="login-header">
            <svg class="login-mobile-logo" width="40" height="40" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
              <defs>
                <linearGradient id="loginMobileShieldGrad" x1="4" y1="3" x2="36" y2="38" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stop-color="#3B82F6"/>
                  <stop offset="100%" stop-color="#1D4ED8"/>
                </linearGradient>
              </defs>
              <path d="M20 3L6 9v10c0 9.2 6 17.5 14 20 8-2.5 14-10.8 14-20V9L20 3z" fill="url(#loginMobileShieldGrad)"/>
              <circle cx="20" cy="19" r="6.2" stroke="#FFFFFF" stroke-width="1.8"/>
              <circle cx="20" cy="19" r="2.3" fill="#FFFFFF"/>
            </svg>
            <div>
              <h1 class="login-title">SOC-Agent SIEM</h1>
              <p class="login-subtitle">Acceso Multiagente de Seguridad</p>
            </div>
          </div>

          <div class="login-tabs">
            <button id="tab-login" type="button" class="btn btn-sm btn-primary login-tab-btn">Iniciar sesión</button>
            <button id="tab-register" type="button" class="btn btn-sm login-tab-btn">Crear cuenta</button>
          </div>

          <form id="login-form" class="login-form" autocomplete="off">
            <div class="form-field">
              <label for="login-username">Usuario</label>
              <div class="input-icon-wrap">
                <svg class="input-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
                <input id="login-username" class="input login-input" type="text" required minlength="3" autocomplete="username" placeholder="Ej. admin" />
              </div>
            </div>
            <div class="form-field">
              <label for="login-password">Contraseña</label>
              <div class="input-icon-wrap">
                <svg class="input-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                <input id="login-password" class="input login-input" type="password" required autocomplete="current-password" placeholder="••••••••" />
              </div>
            </div>
            <div id="login-error" class="login-error ${initialMessage ? "" : "hidden"}">${escapeHtml(initialMessage)}</div>
            <div id="login-success" class="login-success hidden"></div>
            <button id="login-submit" type="submit" class="btn btn-primary login-submit-btn">
              Iniciar sesión
            </button>
          </form>

          <form id="register-form" class="login-form hidden" autocomplete="off">
            <div class="form-field">
              <label for="reg-username">Usuario</label>
              <div class="input-icon-wrap">
                <svg class="input-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
                <input id="reg-username" class="input login-input" type="text" required minlength="3" pattern="^[a-zA-Z0-9._-]+$" placeholder="Ej. analista.soc" />
              </div>
            </div>
            <div class="form-field">
              <label for="reg-fullname">Nombre completo</label>
              <div class="input-icon-wrap">
                <svg class="input-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
                <input id="reg-fullname" class="input login-input" type="text" required minlength="2" placeholder="Ej. Ana García" />
              </div>
            </div>
            <div class="form-field">
              <label for="reg-password">Contraseña</label>
              <div class="input-icon-wrap">
                <svg class="input-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                <input id="reg-password" class="input login-input" type="password" required minlength="8" placeholder="Mín. 8 caracteres, letras y números" />
              </div>
            </div>
            <div id="reg-error" class="login-error hidden"></div>
            <button id="reg-submit" type="submit" class="btn btn-primary login-submit-btn">
              Crear cuenta de analista
            </button>
          </form>
        </div>
      </main>
    </div>
  `;

  const tabLogin = rootEl.querySelector("#tab-login");
  const tabRegister = rootEl.querySelector("#tab-register");
  const form = rootEl.querySelector("#login-form");
  const regForm = rootEl.querySelector("#register-form");
  const errBox = rootEl.querySelector("#login-error");
  const okBox = rootEl.querySelector("#login-success");
  const regErrBox = rootEl.querySelector("#reg-error");
  const userInput = rootEl.querySelector("#login-username");
  const passInput = rootEl.querySelector("#login-password");
  const submitBtn = rootEl.querySelector("#login-submit");
  const regUserInput = rootEl.querySelector("#reg-username");
  const regNameInput = rootEl.querySelector("#reg-fullname");
  const regPassInput = rootEl.querySelector("#reg-password");
  const regSubmitBtn = rootEl.querySelector("#reg-submit");

  const switchMode = (mode) => {
    const isLogin = mode === "login";
    form.classList.toggle("hidden", !isLogin);
    regForm.classList.toggle("hidden", isLogin);
    tabLogin.classList.toggle("btn-primary", isLogin);
    tabRegister.classList.toggle("btn-primary", !isLogin);
    errBox.classList.add("hidden");
    regErrBox.classList.add("hidden");
  };

  tabLogin.addEventListener("click", () => switchMode("login"));
  tabRegister.addEventListener("click", () => {
    okBox.classList.add("hidden");
    switchMode("register");
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (submitBtn.disabled) return;
    errBox.classList.add("hidden");
    errBox.textContent = "";
    const defaultBtnText = submitBtn.textContent;
    submitBtn.disabled = true;
    submitBtn.textContent = "Iniciando sesión...";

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
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        errBox.textContent = data.detail || "Credenciales inválidas o error de autenticación.";
        errBox.classList.remove("hidden");
        return;
      }
      onLoginSuccess(data.user);
    } catch {
      errBox.textContent = "Error de conexión con el servidor.";
      errBox.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = defaultBtnText;
    }
  });

  regForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (regSubmitBtn.disabled) return;
    regErrBox.classList.add("hidden");
    regErrBox.textContent = "";
    const defaultBtnText = regSubmitBtn.textContent;
    regSubmitBtn.disabled = true;
    regSubmitBtn.textContent = "Creando cuenta...";

    const username = regUserInput.value.trim();
    const full_name = regNameInput.value.trim();
    const password = regPassInput.value;
    regPassInput.value = "";

    try {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, full_name, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const detail = Array.isArray(data.detail)
          ? data.detail.map((d) => d.msg || "Dato inválido").join(" · ")
          : data.detail;
        regErrBox.textContent = detail || "No se pudo crear la cuenta.";
        regErrBox.classList.remove("hidden");
        return;
      }
      regForm.reset();
      switchMode("login");
      userInput.value = username;
      okBox.textContent = data.detail || "Cuenta creada. Ya puedes iniciar sesión.";
      okBox.classList.remove("hidden");
    } catch {
      regErrBox.textContent = "Error de conexión con el servidor.";
      regErrBox.classList.remove("hidden");
    } finally {
      regSubmitBtn.disabled = false;
      regSubmitBtn.textContent = defaultBtnText;
    }
  });
}
