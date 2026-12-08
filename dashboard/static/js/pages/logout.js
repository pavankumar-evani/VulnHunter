// The "you have been signed out" screen. The real logout API call already happened by the time this page renders (see auth.js's account menu, profile.js and
// idleTimeout.js); this page only says so and offers a way back in, it never calls api.authLogout() itself. The reason ("idle" after an inactivity timeout) is
// read from the address and only ever selects one of two fixed messages.
import { authHeroBackgroundHtml, authHeroHtml } from "../authHero.js";

export const title = "Signed out";

export async function render(container) {
  const reason = new URLSearchParams(window.location.search).get("reason");
  const isIdle = reason === "idle";

  container.innerHTML = `
    <div class="auth-shell">
      <div class="auth-hero-background" aria-hidden="true">${authHeroBackgroundHtml()}</div>
      <div class="auth-hero">${authHeroHtml()}</div>
      <div class="auth-form-panel">
        <div class="login-card" role="region" aria-labelledby="lo-h">
          <div class="logout-icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="44" height="44" xmlns="http://www.w3.org/2000/svg">
              <circle cx="12" cy="12" r="11" fill="none" stroke="#2f6fed" stroke-width="1.6"/>
              <path d="M7.5 12.5 L10.3 15.3 L16.5 9" fill="none" stroke="#2f6fed" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
          <div class="login-brand lo-brand"><span id="lo-h" tabindex="-1">You've been signed out</span></div>
          <p class="subtitle lo-sub" role="status">
            ${isIdle
              ? "You were signed out automatically after a period of inactivity, for your security."
              : "Your session has ended. Any unsaved changes on the page you left were not submitted."}
          </p>
          <a class="secondary-button lo-again" id="lo-again" href="/login" data-link>Sign in again</a>
        </div>
      </div>
    </div>`;
  const again = container.querySelector("#lo-again");
  if (again) again.focus();
}
