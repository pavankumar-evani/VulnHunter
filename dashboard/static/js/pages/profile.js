// Profile: who you are in Quanta, what your role and team allow, how the app looks for you, and your password. Sign-out and password change use the same
// API calls as before (authChangePassword, authLogout); nothing about sessions or roles is decided here. The server is the boundary.
import { api } from "../api.js";
import { escapeHtml, flash } from "../dom.js";
import { getCurrentUser, setCurrentUser } from "../auth.js";
import { onCleanup, showShortcuts } from "../ui.js";
import { avatar } from "../sxKit.js";
import { pageHead, pageActions } from "../mxKit.js";
import { getTheme, setTheme, getDensity, setDensity } from "../prefs.js";
import { effectiveAccess, passwordStrength } from "../adminLogic.js";
import { checklistDismissKey } from "../shellLogic.js";

export const title = "Profile";

const seg = (name, options, current) => `<div class="am-seg am-seg-lg" role="group" aria-label="${name}">${options.map(([v, l]) => `<button type="button" data-${name.toLowerCase()}="${v}" aria-pressed="${v === current}">${l}</button>`).join("")}</div>`;

export async function render(container) {
  const user = await getCurrentUser(true);
  if (!user) {
    window.history.pushState({}, "", "/login?redirect=/profile");
    window.dispatchEvent(new PopStateEvent("popstate"));
    return;
  }
  const acc = effectiveAccess(user);
  container.innerHTML = `
    ${pageHead({ title: "Profile", sub: "Your account, what your role allows, how Quanta looks for you, and your password." })}
    <div class="ad-profile">
      <section class="ad-card ad-id" aria-label="Identity">
        <div class="ad-person ad-person-lg">${avatar(user.email, { size: 56 })}<span><strong>${escapeHtml(user.name || user.email)}</strong><small>${escapeHtml(user.email)}</small></span></div>
        <dl class="ad-dl"><dt>Role</dt><dd><span class="ad-pill ad-pill-${user.role === "admin" ? "admin" : "user"}">${escapeHtml(user.role)}</span></dd>
          <dt>Team</dt><dd>${user.team ? escapeHtml(user.team) : '<span class="ui-muted">Not assigned</span>'}</dd><dt>Scope</dt><dd>${escapeHtml(acc.scope)}</dd></dl>
        <p class="ui-muted">${escapeHtml(acc.summary)}${user.role !== "admin" && !user.team ? " Ask an administrator to assign you a team on People." : ""}</p>
      </section>

      <section class="ad-card" aria-label="What your role allows"><h3>What your role allows</h3>
        <div class="ad-access-cols"><div><h4>You can</h4><ul>${acc.can.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul></div>
          ${acc.cannot.length ? `<div><h4>Needs an administrator</h4><ul class="ad-no">${acc.cannot.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul></div>` : ""}</div>
        <p class="ui-muted">The server enforces this on every request. Read-only pages stay open unless your deployment requires sign-in for reads; see the <a href="/faq" data-link>FAQ</a>.</p></section>

      <section class="ad-card" aria-label="Appearance"><h3>Appearance</h3>
        <div class="am-row"><span>Theme</span>${seg("Theme", [["auto", "Follow system"], ["dark", "Dark"], ["light", "Light"]], getTheme())}</div>
        <div class="am-row"><span>Density</span>${seg("Density", [["comfortable", "Comfortable"], ["compact", "Compact"]], getDensity())}</div>
        <p class="ui-muted">Saved in this browser only. Press <kbd>t</kbd> for theme and <kbd>d</kbd> for density anywhere.</p>
        <div class="ad-actions"><button type="button" class="ui-btn ui-btn-ghost" id="pf-keys">Keyboard shortcuts</button><a class="ui-btn ui-btn-ghost" href="/inbox" data-link>Open the inbox</a>${user.role === "admin" ? '<a class="ui-btn ui-btn-ghost" href="/notification-settings" data-link>Notification settings</a>' : ""}<button type="button" class="ui-btn ui-btn-ghost" id="pf-onb">Show the setup checklist on Home</button></div></section>

      <section class="ad-card" aria-label="Change password"><h3>Change password</h3>
        <form id="password-form" class="ad-form" autocomplete="off">
          <label class="ad-field">New password (at least 8 characters)<span class="ad-pw"><input type="password" name="new_password" minlength="8" required autocomplete="new-password" aria-describedby="pf-strength"><button type="button" class="ui-btn ui-btn-ghost" id="pf-show" aria-pressed="false">Show</button></span></label>
          <label class="ad-field">Repeat the new password<input type="password" name="repeat" required autocomplete="new-password"></label>
          <p class="ad-strength" id="pf-strength" aria-live="polite"></p>
          <p class="ad-field-error" id="pf-err" role="alert" hidden></p>
          <div class="ad-actions"><button type="submit" class="ui-btn">Change password</button></div>
        </form></section>

      <section class="ad-card" aria-label="Sign out"><h3>Sign out</h3><p class="ui-muted">Ends this session. Anything you had not submitted on another page is not saved.</p><button type="button" class="ui-btn ui-btn-ghost ad-danger" id="logout-button">Log out</button></section>
    </div>`;

  const form = container.querySelector("#password-form");
  const err = container.querySelector("#pf-err");
  form.new_password.addEventListener("input", () => { const s = passwordStrength(form.new_password.value); container.querySelector("#pf-strength").textContent = form.new_password.value ? `Strength: ${s.label}` : ""; });
  container.querySelector("#pf-show").addEventListener("click", (e) => { const show = form.new_password.type === "password"; form.new_password.type = show ? "text" : "password"; form.repeat.type = form.new_password.type; e.currentTarget.setAttribute("aria-pressed", String(show)); e.currentTarget.textContent = show ? "Hide" : "Show"; });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    err.hidden = true;
    if (form.new_password.value !== form.repeat.value) { err.textContent = "The two passwords do not match."; err.hidden = false; form.repeat.focus(); return; }
    try {
      await api.authChangePassword(form.new_password.value);
      flash("Password changed.", "success");
      form.reset(); container.querySelector("#pf-strength").textContent = "";
    } catch (e) {
      err.textContent = e.message || "Could not change password"; err.hidden = false;
      flash(e.message || "Could not change password", "error");
    }
  });
  container.addEventListener("click", (e) => {
    const th = e.target.closest("button[data-theme]"); const de = e.target.closest("button[data-density]");
    if (th) { setTheme(th.dataset.theme); th.parentElement.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === th))); }
    if (de) { setDensity(de.dataset.density); de.parentElement.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === de))); }
  });
  container.querySelector("#pf-keys").addEventListener("click", () => showShortcuts());
  container.querySelector("#pf-onb").addEventListener("click", () => {
    try { window.localStorage.removeItem(checklistDismissKey(user.email)); } catch { /* nothing stored */ }
    flash("The setup checklist will show on Home.", "success");
  });
  container.querySelector("#logout-button").addEventListener("click", async () => {
    await api.authLogout();
    setCurrentUser(null);
    window.dispatchEvent(new CustomEvent("quanta-auth-changed"));
    window.history.pushState({}, "", "/logout");
    window.dispatchEvent(new PopStateEvent("popstate"));
  });
  pageActions([{ label: "Profile: change password", icon: "users", run: () => form.new_password.focus() }]);
  onCleanup(() => {});
}
