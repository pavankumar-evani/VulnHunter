// Client-side auth state helper - a thin wrapper over /api/auth/* (see
// dashboard/auth/ for the real PBKDF2 + signed-cookie-session + OIDC backend). The
// actual security boundary is server-side (see app.py's Depends(rbac.require_*) on
// sensitive routes); this module exists so the SPA can show/hide UI based on who's
// logged in, and gate client-side navigation to /login when nobody is.
import { api } from "./api.js";
import { escapeHtml } from "./dom.js";
import { getTheme, setTheme, getDensity, setDensity } from "./prefs.js";
import { showShortcuts } from "./ui.js";

let cachedUser; // undefined = not yet fetched, null = fetched and logged out

export async function getCurrentUser(force = false) {
  if (!force && cachedUser !== undefined) return cachedUser;
  try {
    const data = await api.authMe();
    cachedUser = data.user;
  } catch {
    cachedUser = null;
  }
  return cachedUser;
}

export function setCurrentUser(user) {
  cachedUser = user;
}

// Clicking the account avatar opens a small popover (name/email/role, a link to the
// full /profile page, and log out) instead of navigating away - /profile itself still
// works as a direct, bookmarkable full-page route for the change-password form. The
// popover reuses the exact open/close/outside-click pattern notifications.js already
// established for the bell dropdown (see its initNotificationBell()), styled via the
// same .search-dropdown panel class plus .account-dropdown's own rules.
export function initAccountChip() {
  const root = document.getElementById("topbar-account");
  if (!root) return;

  async function render() {
    const user = await getCurrentUser();
    if (!user) {
      root.innerHTML = "";
      return;
    }
    const initials = (user.name || user.email).split(/\s+/).map((p) => p[0]).slice(0, 2).join("").toUpperCase();
    const seg = (name, options, current) => `<div class="am-seg" role="group" aria-label="${name}">${options.map(([v, l]) => `<button type="button" data-${name.toLowerCase()}="${v}" aria-pressed="${v === current}">${l}</button>`).join("")}</div>`;
    root.innerHTML = `
      <div class="account-chip-wrap">
        <button type="button" class="account-chip" id="account-chip-button" aria-haspopup="true" aria-expanded="false" aria-label="Account menu for ${escapeHtml(user.email)}"
          data-tooltip="${escapeHtml(user.email)} (${escapeHtml(user.role)})">
          <span class="account-avatar">${escapeHtml(initials)}</span>
        </button>
        <div class="search-dropdown account-dropdown" id="account-dropdown" role="menu" hidden>
          <div class="account-dropdown-header">
            <div class="account-dropdown-name">${escapeHtml(user.name || user.email)}</div>
            <div class="account-dropdown-email">${escapeHtml(user.email)}</div>
            <div class="account-dropdown-role">${escapeHtml(user.role)}${user.team ? ` &middot; ${escapeHtml(user.team)}` : ""}</div>
          </div>
          <a class="account-dropdown-item" role="menuitem" href="/profile" data-link id="account-dropdown-profile">Profile &amp; change password</a>
          <a class="account-dropdown-item" role="menuitem" href="/inbox" data-link>Inbox</a>
          ${user.role === "admin" ? `<a class="account-dropdown-item" role="menuitem" href="/notification-settings" data-link>Notification settings</a>` : ""}
          <div class="am-prefs">
            <div class="am-row"><span>Theme</span>${seg("Theme", [["auto", "Auto"], ["dark", "Dark"], ["light", "Light"]], getTheme())}</div>
            <div class="am-row"><span>Density</span>${seg("Density", [["comfortable", "Comfort"], ["compact", "Compact"]], getDensity())}</div>
          </div>
          <button type="button" class="account-dropdown-item" role="menuitem" id="account-dropdown-keys">Keyboard shortcuts <kbd>?</kbd></button>
          <button type="button" class="account-dropdown-item danger" role="menuitem" id="account-dropdown-logout">Log out</button>
        </div>
      </div>`;

    const button = root.querySelector("#account-chip-button");
    const dropdown = root.querySelector("#account-dropdown");
    const setOpen = (open) => { dropdown.hidden = !open; button.setAttribute("aria-expanded", String(open)); };

    button.addEventListener("click", (e) => {
      e.stopPropagation();
      setOpen(dropdown.hidden);
    });
    root.addEventListener("keydown", (e) => { if (e.key === "Escape" && !dropdown.hidden) { setOpen(false); button.focus(); } });
    document.addEventListener("click", (e) => {
      if (!dropdown.hidden && !root.contains(e.target)) setOpen(false);
    });
    dropdown.addEventListener("click", (e) => {
      const th = e.target.closest("button[data-theme]");
      const de = e.target.closest("button[data-density]");
      if (th) { setTheme(th.dataset.theme); th.parentElement.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === th))); }
      if (de) { setDensity(de.dataset.density); de.parentElement.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === de))); }
    });
    root.querySelector("#account-dropdown-keys").addEventListener("click", () => { setOpen(false); showShortcuts(); });
    dropdown.querySelectorAll("a[data-link]").forEach((a) => a.addEventListener("click", () => setOpen(false)));
    root.querySelector("#account-dropdown-logout").addEventListener("click", async () => {
      setOpen(false);
      await api.authLogout();
      setCurrentUser(null);
      window.dispatchEvent(new CustomEvent("quanta-auth-changed"));
      window.history.pushState({}, "", "/logout");
      window.dispatchEvent(new PopStateEvent("popstate"));
    });
  }

  render();
  window.addEventListener("quanta-auth-changed", render);
}
