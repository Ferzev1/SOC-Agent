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

        <div style="display:flex;gap:8px;margin-bottom:14px;border-bottom:1px solid var(--border);padding-bottom:10px;">
          <button id="tab-login" type="button" class="btn btn-sm btn-primary" style="flex:1;justify-content:center;">Iniciar sesión</button>
          <button id="tab-register" type="button" class="btn btn-sm" style="flex:1;justify-content:center;">Crear cuenta</button>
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
          <div id="login-success" class="hidden" style="color:var(--success);font-size:12px;background:var(--success-bg);padding:8px 10px;border-radius:6px;"></div>
          <button id="login-submit" type="submit" class="btn btn-primary" style="width:100%;justify-content:center;padding:9px 14px;">
            Iniciar sesión
          </button>
        </form>

        <form id="register-form" class="login-form hidden" autocomplete="off">
          <div class="form-field">
            <label for="reg-username">Usuario</label>
            <input id="reg-username" class="input" type="text" required minlength="3" pattern="^[a-zA-Z0-9._-]+$" placeholder="Ej. analista.soc" />
          </div>
          <div class="form-field">
            <label for="reg-fullname">Nombre completo</label>
            <input id="reg-fullname" class="input" type="text" required minlength="2" placeholder="Ej. Ana García" />
          </div>
          <div class="form-field">
            <label for="reg-password">Contraseña</label>
            <input id="reg-password" class="input" type="password" required minlength="8" placeholder="Mín. 8 caracteres, letras y números" />
          </div>
          <div id="reg-error" class="login-error hidden"></div>
          <button id="reg-submit" type="submit" class="btn btn-primary" style="width:100%;justify-content:center;padding:9px 14px;">
            Crear cuenta de analista
          </button>
        </form>
      </div>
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
