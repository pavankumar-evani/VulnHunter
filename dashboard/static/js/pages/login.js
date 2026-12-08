// Sign in: a split layout (the branded hero on one side, the form on the other). Nothing about authentication changes here: the form posts to the same login
// route, the single sign-on button appears only when the server reports a configured provider and fails closed (hidden) if that call fails, and the session is the
// same signed cookie. What is new is the presentation and accessibility: labelled fields, an error that is announced and tied to the fields, a show-password
// control, a caps-lock hint, a busy state while the request runs, and a redirect that is only followed when it is a path inside this app.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { setCurrentUser } from "../auth.js";
import { authHeroBackgroundHtml, authHeroHtml } from "../authHero.js";

export const title = "Sign in";

// Only a path inside this app is followed after sign-in; anything else (another site, a protocol-relative URL, a script URL) goes Home.
export function safeRedirect(value) {
  const v = String(value || "");
  return v.startsWith("/") && !v.startsWith("//") && !v.startsWith("/\\") && !/[\u0000-\u001f]/.test(v) ? v : "/";
}

function goHome() {
  const redirect = safeRedirect(new URLSearchParams(window.location.search).get("redirect"));
  window.history.pushState({}, "", redirect);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

export async function render(container) {
  let oidc = { enabled: false, provider_name: null };
  try {
    oidc = await api.authOidcConfig();
  } catch {
    // If this call fails for any reason, fail closed - just hide the SSO button.
  }

  container.innerHTML = `
    <div class="auth-shell">
      <div class="auth-hero-background" aria-hidden="true">${authHeroBackgroundHtml()}</div>
      <div class="auth-hero">${authHeroHtml()}</div>
      <div class="auth-form-panel">
        <div class="login-card" role="region" aria-labelledby="login-h">
          <div class="login-brand">
            <svg viewBox="0 0 64 64" width="40" height="40" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
              <path d="M32 4 L56.5 18 L56.5 46 L32 60 L7.5 46 L7.5 18 Z" fill="#2f6fed"/>
              <circle cx="32" cy="32" r="11" fill="none" stroke="#ffffff" stroke-width="3.6"/>
              <path d="M32 20V16M32 44V48M20 32H16M44 32H48" fill="none" stroke="#ffffff" stroke-width="4" stroke-linecap="round"/>
            </svg>
            <span id="login-h">Quanta</span>
          </div>
          <p class="subtitle lg-sub">Sign in to your account</p>

          ${oidc.enabled ? `
            <a class="secondary-button sso-button lg-sso" href="/api/auth/oidc/login">
              Continue with ${escapeHtml(oidc.provider_name)}
            </a>
            <div class="auth-divider"><span>or sign in with email</span></div>
          ` : ``}

          <form class="run-form lg-form" id="login-form" novalidate>
            <p class="lg-error" id="lg-error" role="alert" hidden></p>
            <label class="lg-field" for="lg-email">Email
              <input id="lg-email" type="email" name="email" required autocomplete="username" inputmode="email" autofocus aria-describedby="lg-error">
            </label>
            <label class="lg-field" for="lg-pw">Password
              <span class="lg-pw"><input id="lg-pw" type="password" name="password" required autocomplete="current-password" aria-describedby="lg-error lg-caps">
                <button type="button" class="lg-show" id="lg-show" aria-pressed="false" aria-controls="lg-pw">Show</button></span>
            </label>
            <p class="lg-caps" id="lg-caps" hidden>Caps Lock is on.</p>
            <button type="submit" id="lg-submit">Sign in</button>
          </form>

          <div class="callout lg-note">
            Access is limited to authorised users and activity is logged. Data comes from your connected scanners and
            sources; a fresh install shows simulated sample data until you connect them. First-time setup and the
            demo accounts are in <code>dashboard/README.md</code> — replace them before any real deployment.
          </div>
        </div>
      </div>
    </div>`;

  const form = container.querySelector("#login-form");
  const errBox = container.querySelector("#lg-error");
  const submit = container.querySelector("#lg-submit");
  const pw = container.querySelector("#lg-pw");
  const showError = (msg) => {
    errBox.textContent = msg; errBox.hidden = false;
    form.email.setAttribute("aria-invalid", "true"); pw.setAttribute("aria-invalid", "true");
  };
  const clearError = () => { errBox.hidden = true; form.email.removeAttribute("aria-invalid"); pw.removeAttribute("aria-invalid"); };

  container.querySelector("#lg-show").addEventListener("click", (e) => {
    const show = pw.type === "password";
    pw.type = show ? "text" : "password";
    e.currentTarget.setAttribute("aria-pressed", String(show)); e.currentTarget.textContent = show ? "Hide" : "Show";
  });
  pw.addEventListener("keydown", (e) => { container.querySelector("#lg-caps").hidden = !(e.getModifierState && e.getModifierState("CapsLock")); });
  pw.addEventListener("keyup", (e) => { container.querySelector("#lg-caps").hidden = !(e.getModifierState && e.getModifierState("CapsLock")); });
  form.addEventListener("input", clearError);

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    clearError();
    if (!form.email.value.trim() || !pw.value) { showError("Enter your email and password."); (form.email.value.trim() ? pw : form.email).focus(); return; }
    submit.disabled = true; submit.textContent = "Signing in...";
    try {
      const result = await api.authLogin(form.email.value.trim(), form.password.value);
      setCurrentUser(result.user);
      window.dispatchEvent(new CustomEvent("quanta-auth-changed"));
      goHome();
    } catch (err) {
      showError(err.message || "Login failed");
      submit.disabled = false; submit.textContent = "Sign in";
      pw.focus(); pw.select();
    }
  });
}
