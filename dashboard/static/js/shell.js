// Application shell behaviour layered on top of nav.js / app.js without changing how they build things:
//   - sidebar polish after every render: module accent stripe, pinned favourites, rail tooltips that carry the label, accent dots in the module switcher
//   - breadcrumbs above the page title
//   - phone widths: a slide-over drawer for the sidebar and a bottom bar (the icon rail is not used there)
//   - a first-run setup checklist for Home that shows real state from GET /api/onboarding
//   - shell keyboard shortcuts and a few command-palette actions
// Styles: shell.css. Pure rules: shellLogic.js (tested under Node).
import { api } from "./api.js";
import { NAV, renderSidebar, visibleItems, isLicensed } from "./nav.js";
import { escapeHtml } from "./dom.js";
import { icon } from "./icons.js";
import { toast, registerShortcutHelp, showShortcuts, dataAgeBadge, mountDataAge, onCleanup, skeleton } from "./ui.js";
import { openPalette, registerPaletteActions } from "./commandPalette.js";
import { getCurrentUser } from "./auth.js";
import { getDensity, setDensity, getTheme, setTheme, initPrefs } from "./prefs.js";
import {
  accentFor, buildCrumbs, parseFavourites, toggleFavourite, resolveFavourites, checklistSummary, checklistDismissKey, SHELL_SHORTCUTS, G_CHORDS,
} from "./shellLogic.js";

const FAV_KEY = "quanta.favs";
const PHONE = "(max-width: 720px)";
const store = {
  get(k) { try { return window.localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { window.localStorage.setItem(k, v); } catch { /* not remembered */ } },
};
const isPhone = () => !!(window.matchMedia && window.matchMedia(PHONE).matches);
const shellEl = () => document.querySelector(".app-shell");
const getFavs = () => parseFavourites(store.get(FAV_KEY));
const go = (path) => { window.history.pushState({}, "", path); window.dispatchEvent(new PopStateEvent("popstate")); };
const here = () => window.location.pathname + window.location.search;

// ---------------------------------------------------------------- sidebar enhancement
function pinLink(item, active) {
  return `<div class="sh-navrow"><a href="${escapeHtml(item.path)}" data-link data-tooltip="${escapeHtml(`${item.label}: ${item.tip || ""}`)}" class="${active ? "active" : ""}" style="--acc:${accentFor(item.moduleId)}">` +
    `<span class="nav-icon">${icon(item.icon, 17)}</span><span class="nav-label">${escapeHtml(item.label)}</span></a>` +
    `<button type="button" class="sh-pin" data-pin="${escapeHtml(item.path)}" aria-pressed="true" aria-label="Unpin ${escapeHtml(item.label)}" data-tooltip="Unpin">&#9733;</button></div>`;
}

export function enhanceSidebar() {
  const sb = document.getElementById("sidebar");
  if (!sb || !sb.querySelector(".side-nav")) return;
  const focusGroup = sb.querySelector("[data-nav-group]");
  const modId = focusGroup ? focusGroup.dataset.navGroup : "";
  if (modId) { sb.dataset.module = modId; sb.style.setProperty("--mod-accent", accentFor(modId)); } else { delete sb.dataset.module; sb.style.removeProperty("--mod-accent"); }

  // Tooltips on the collapsed rail must say what the icon is: "Label: tip".
  sb.querySelectorAll(".side-nav a[href]").forEach((a) => {
    const label = a.querySelector(".nav-label");
    const tip = a.getAttribute("data-tooltip") || "";
    if (/^admin/i.test(tip)) a.dataset.adminOnly = "1"; // same convention the command palette uses; the server still enforces access
    if (label && !tip.startsWith(label.textContent.trim())) a.setAttribute("data-tooltip", `${label.textContent.trim().replace(/\s+/g, " ")}${tip ? `: ${tip}` : ""}`);
  });
  // Accent dots in the picker and the module switcher.
  sb.querySelectorAll('.side-nav a[href^="/capabilities?area="]').forEach((a) => {
    const id = new URL(a.href, window.location.origin).searchParams.get("area");
    a.classList.add("sh-modlink"); a.style.setProperty("--acc", accentFor(id));
  });
  sb.querySelectorAll(".nav-locked").forEach((el) => el.classList.add("sh-modlink"));

  // Pin buttons beside every real page link (not module links, not "All modules").
  const favs = getFavs();
  sb.querySelectorAll(".side-nav .nav-items a[href]").forEach((a) => {
    const path = a.getAttribute("href");
    if (path === "/capabilities" || path.startsWith("/capabilities?area=") || a.closest(".sh-pins") || a.parentElement.classList.contains("sh-navrow")) return;
    const label = (a.querySelector(".nav-label") || a).textContent.trim().replace(/\s+/g, " ");
    const row = document.createElement("div");
    row.className = "sh-navrow";
    a.parentNode.insertBefore(row, a);
    row.appendChild(a);
    const on = favs.includes(path);
    row.insertAdjacentHTML("beforeend", `<button type="button" class="sh-pin" data-pin="${escapeHtml(path)}" aria-pressed="${on}" aria-label="${on ? "Unpin" : "Pin"} ${escapeHtml(label)}" data-tooltip="${on ? "Unpin" : "Pin to the top"}">${on ? "&#9733;" : "&#9734;"}</button>`);
  });

  // The pinned group: only pages that still exist for this user (licence, feature flags).
  const resolved = resolveFavourites(favs, NAV, (it, g) => (g.id === "home" || g.id === "help" || isLicensed(g.id)) && visibleItems([it]).length === 1);
  if (resolved.length) {
    const cur = here();
    const html = `<div class="nav-group sh-pins"><div class="nav-group-label">Pinned</div><div class="nav-items">${resolved.map((it) => pinLink(it, it.path === cur || (!it.path.includes("?") && it.path === window.location.pathname && it.exact !== false && it.path !== "/"))).join("")}</div></div>`;
    sb.querySelector(".side-nav").insertAdjacentHTML("afterbegin", html);
  }
  applyRoleVisibility();
  const foot = sb.querySelector(".sidebar-footer");
  if (foot && !foot.querySelector("[data-shortcuts]")) foot.insertAdjacentHTML("afterbegin", `<button type="button" class="sh-foot-btn" data-shortcuts aria-label="Keyboard shortcuts">${icon("faq", 14)}<span class="nav-label">Shortcuts <kbd>?</kbd></span></button>`);
}

// Pages whose tip says "Admin-only" are not listed for other people (they would only meet a refusal). A convenience, never the security boundary.
let role = null;
function applyRoleVisibility() {
  const sb = document.getElementById("sidebar"); if (!sb) return;
  const hide = role !== null && role !== "admin";
  sb.querySelectorAll("a[data-admin-only]").forEach((a) => { const row = a.closest(".sh-navrow") || a; row.hidden = hide; });
}

function onSidebarClick(e) {
  const pin = e.target.closest("[data-pin]");
  if (pin) {
    e.preventDefault();
    const next = toggleFavourite(getFavs(), pin.dataset.pin);
    store.set(FAV_KEY, JSON.stringify(next));
    const sb = document.getElementById("sidebar");
    const keep = sb.querySelector(".side-nav").scrollTop;
    renderSidebar(window.location.pathname, window.location.search); enhanceSidebar();
    sb.querySelector(".side-nav").scrollTop = keep;
    toast(next.includes(pin.dataset.pin) ? "Pinned to the top of the sidebar" : "Unpinned", { ms: 1800 });
    return;
  }
  if (e.target.closest("[data-shortcuts]")) { showShortcuts(); return; }
  if (isPhone() && e.target.closest("a[data-link]")) closeDrawer();
}

// ---------------------------------------------------------------- breadcrumbs
let crumbsEl = null;
function mountCrumbs() {
  const title = document.getElementById("page-title");
  if (!title || crumbsEl) return;
  const box = document.createElement("div");
  box.className = "sh-titlebox";
  title.parentNode.insertBefore(box, title);
  crumbsEl = document.createElement("nav");
  crumbsEl.className = "sh-crumbs"; crumbsEl.setAttribute("aria-label", "Breadcrumb");
  box.appendChild(crumbsEl); box.appendChild(title);
}
export function updateCrumbs(pathname, search, heading) {
  mountCrumbs();
  if (!crumbsEl) return;
  const crumbs = buildCrumbs(NAV, pathname, search, heading);
  if (!crumbs.length) { crumbsEl.hidden = true; crumbsEl.innerHTML = ""; return; }
  crumbsEl.hidden = false;
  crumbsEl.innerHTML = `<ol>${crumbs.map((c, i) => {
    const last = i === crumbs.length - 1;
    const dot = c.accent ? `<i class="sh-crumb-dot" style="background:${c.accent}" aria-hidden="true"></i>` : "";
    return `<li>${c.href && !last ? `<a href="${escapeHtml(c.href)}" data-link>${dot}${c.number ? `<span class="sh-crumb-no">${escapeHtml(c.number)}</span>` : ""}${escapeHtml(c.label)}</a>` : `<span${last ? ' aria-current="page"' : ""}>${escapeHtml(c.label)}</span>`}</li>`;
  }).join("")}</ol>`;
}

// ---------------------------------------------------------------- phone: slide-over drawer and bottom bar
let scrim = null; let lastFocus = null;
function openDrawer() {
  const sh = shellEl(); if (!sh) return;
  lastFocus = document.activeElement;
  sh.classList.add("sh-drawer-open");
  scrim.hidden = false;
  document.getElementById("sidebar").setAttribute("aria-hidden", "false");
  const first = document.querySelector("#sidebar .side-nav a, #sidebar .brand");
  if (first) first.focus();
  const b = document.getElementById("sh-menu-btn"); if (b) b.setAttribute("aria-expanded", "true");
}
function closeDrawer() {
  const sh = shellEl(); if (!sh || !sh.classList.contains("sh-drawer-open")) return;
  sh.classList.remove("sh-drawer-open");
  if (scrim) scrim.hidden = true;
  const b = document.getElementById("sh-menu-btn"); if (b) b.setAttribute("aria-expanded", "false");
  if (lastFocus && lastFocus.isConnected) { try { lastFocus.focus(); } catch { /* gone */ } }
}
function mountPhoneChrome() {
  const sh = shellEl();
  if (!sh || document.getElementById("sh-bottombar")) return;
  scrim = document.createElement("div"); scrim.className = "sh-scrim"; scrim.hidden = true;
  scrim.addEventListener("click", closeDrawer);
  sh.appendChild(scrim);
  const bar = document.createElement("nav");
  bar.id = "sh-bottombar"; bar.className = "sh-bottombar"; bar.setAttribute("aria-label", "Quick navigation");
  bar.innerHTML = `
    <a href="/" data-link data-bb="/">${icon("dashboard", 20)}<span>Home</span></a>
    <button type="button" id="sh-menu-btn" aria-expanded="false" aria-controls="sidebar">${icon("rules", 20)}<span>Menu</span></button>
    <button type="button" data-bb-search>${icon("search", 20)}<span>Search</span></button>
    <a href="/inbox" data-link data-bb="/inbox">${icon("bell", 20)}<span>Inbox</span><b class="sh-bb-dot" id="sh-bb-dot" hidden></b></a>
    <a href="/profile" data-link data-bb="/profile">${icon("users", 20)}<span>You</span></a>`;
  sh.appendChild(bar);
  bar.addEventListener("click", (e) => {
    if (e.target.closest("#sh-menu-btn")) { if (shellEl().classList.contains("sh-drawer-open")) closeDrawer(); else openDrawer(); } else if (e.target.closest("[data-bb-search]")) { closeDrawer(); openPalette(); }
  });
  // On a phone the topbar toggle opens the drawer instead of collapsing a rail that is not shown.
  document.addEventListener("click", (e) => {
    const t = e.target.closest("#sidebar-toggle");
    if (t && isPhone()) { e.stopPropagation(); e.preventDefault(); if (sh.classList.contains("sh-drawer-open")) closeDrawer(); else openDrawer(); }
  }, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && sh.classList.contains("sh-drawer-open")) { e.stopPropagation(); closeDrawer(); } }, true);
  const mq = window.matchMedia && window.matchMedia(PHONE);
  if (mq && mq.addEventListener) mq.addEventListener("change", () => { if (!mq.matches) closeDrawer(); });
}
function markBottomBar() {
  const p = window.location.pathname;
  document.querySelectorAll("#sh-bottombar [data-bb]").forEach((a) => { const on = a.dataset.bb === p; if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
}
export function setInboxDot(unread) { const d = document.getElementById("sh-bb-dot"); if (d) { d.hidden = !unread; d.textContent = unread > 9 ? "9+" : String(unread || ""); } }

// ---------------------------------------------------------------- shortcuts and palette actions
function cycleDensity() { const next = getDensity() === "compact" ? "comfortable" : "compact"; setDensity(next); toast(`Density: ${next}`, { ms: 1800 }); }
function cycleTheme() { const next = { auto: "dark", dark: "light", light: "auto" }[getTheme()]; setTheme(next); toast(`Theme: ${next === "auto" ? "follow system" : next}`, { ms: 1800 }); }
const typing = (t) => t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
function wireShortcuts() {
  SHELL_SHORTCUTS.forEach((s) => registerShortcutHelp(s.keys, s.text));
  let g = 0;
  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || typing(e.target) || document.querySelector(".sx-modal-root,.ui-drawer-root,.pal-backdrop")) return;
    if (e.key === "[") { e.preventDefault(); const b = document.getElementById("sidebar-toggle"); if (b) b.click(); return; }
    if (e.key === "d") { cycleDensity(); return; }
    if (e.key === "t") { cycleTheme(); return; }
    if (e.key === "g") { g = Date.now(); return; }
    if (g && Date.now() - g < 1200 && G_CHORDS[e.key]) { g = 0; e.preventDefault(); go(G_CHORDS[e.key]); }
  });
  registerPaletteActions([
    { label: "Toggle compact density", sub: "Display", icon: "dashboard", run: cycleDensity },
    { label: "Open the inbox", sub: "Account", icon: "bell", run: () => go("/inbox") },
    { label: "Open my profile", sub: "Account", icon: "users", run: () => go("/profile") },
    { label: "Show setup checklist again", sub: "Account", icon: "rules", run: () => { try { window.localStorage.removeItem(checklistDismissKey(window.__quantaEmail)); } catch { /* ignore */ } go("/"); } },
    { label: "Open notification centre", sub: "Account", icon: "bell", run: () => { const b = document.getElementById("notif-bell-button"); if (b) b.click(); } },
  ]);
}

// ---------------------------------------------------------------- first-run checklist (Home)
export async function mountOnboarding(host) {
  if (!host) return;
  const user = await getCurrentUser();
  if (!user) return;
  window.__quantaEmail = user.email;
  const key = checklistDismissKey(user.email);
  let data;
  host.innerHTML = skeleton("card", 1);
  try { data = await api.onboarding(); } catch { host.innerHTML = ""; return; }
  const sum = checklistSummary(data);
  const dismissed = store.get(key) === "1";
  const paint = () => {
    const hidden = store.get(key) === "1";
    if (sum.complete && hidden) { host.innerHTML = ""; return; }
    if (hidden) { host.innerHTML = `<p class="sh-onb-hidden ui-muted">Setup checklist hidden (${sum.done} of ${sum.total} done). <button type="button" class="ui-btn ui-btn-ghost" data-onb="show">Show</button></p>`; return; }
    host.innerHTML = `<section class="sh-onb" aria-labelledby="sh-onb-h">
      <header><div><h2 id="sh-onb-h">${sum.complete ? "Setup complete" : "Finish setting up Quanta"}</h2>
        <p class="ui-muted">${sum.complete ? "Everything on the checklist is in place." : sum.next ? `Next: ${escapeHtml(sum.next.title)}.` : ""} Each line is read from this deployment, not remembered.</p></div>
        <div class="sh-onb-side"><span class="sh-onb-pct" role="img" aria-label="${sum.done} of ${sum.total} steps done">${sum.done}/${sum.total}</span>${dataAgeBadge(Date.now())}
        <button type="button" class="ui-icon-btn" data-onb="hide" aria-label="Hide the setup checklist" data-tooltip="Hide">&times;</button></div></header>
      <div class="sh-onb-bar" role="progressbar" aria-valuemin="0" aria-valuemax="${sum.total}" aria-valuenow="${sum.done}" aria-label="Setup progress"><i style="width:${sum.pct}%"></i></div>
      <ol class="sh-onb-steps">${data.steps.map((s) => `<li class="${s.done ? "done" : ""}">
        <span class="sh-onb-mark" aria-hidden="true">${s.done ? "&#10003;" : ""}</span>
        <div><a href="${escapeHtml(s.href)}" data-link><strong>${escapeHtml(s.title)}</strong></a>${s.optional ? ' <span class="ui-muted">optional</span>' : ""}
          <div class="ui-muted">${escapeHtml(s.detail)}${s.done ? "" : ` - ${escapeHtml(s.how)}`}</div></div>
        <span class="sh-onb-state">${s.done ? '<span class="ui-sr">Done</span>' : `<a class="ui-btn ui-btn-ghost" href="${escapeHtml(s.href)}" data-link>Open</a>`}</span></li>`).join("")}</ol></section>`;
    mountDataAge(host);
  };
  const click = (e) => {
    const b = e.target.closest("[data-onb]"); if (!b) return;
    store.set(key, b.dataset.onb === "hide" ? "1" : "0");
    paint();
  };
  host.addEventListener("click", click);
  onCleanup(() => host.removeEventListener("click", click));
  if (dismissed && !sum.complete) { paint(); return; }
  paint();
}

// ---------------------------------------------------------------- wiring
let started = false;
export function initShell() {
  if (started) return;
  started = true;
  initPrefs();
  mountCrumbs();
  mountPhoneChrome();
  document.getElementById("sidebar").addEventListener("click", onSidebarClick);
  getCurrentUser().then((u) => { role = u ? u.role : null; applyRoleVisibility(); }).catch(() => {});
  window.addEventListener("quanta-auth-changed", () => getCurrentUser(true).then((u) => { role = u ? u.role : null; applyRoleVisibility(); }).catch(() => {}));
  wireShortcuts();
  window.addEventListener("quanta-unread", (e) => setInboxDot((e.detail && e.detail.count) || 0));
}
// Called by the router after nav.js has rebuilt the sidebar.
export function shellAfterSidebar() { enhanceSidebar(); closeDrawer(); markBottomBar(); }
// Called by the router once the page title is known.
export function shellAfterPage(pathname, search, heading) { updateCrumbs(pathname, search, heading); markBottomBar(); }
