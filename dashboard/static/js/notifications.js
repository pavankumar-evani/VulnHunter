// System-notification feed: real, system-generated events computed from live data
// (SLA breaches, KEV-listed findings, expiring exceptions, pending generic-ingested
// findings - see dashboard_data.build_notifications()). This is deliberately NOT
// person-to-person messaging between users - the auth/user system this app has doesn't
// extend to messaging anyone (see KNOWLEDGE_TRANSFER.md). "Read" state is tracked client-side in
// localStorage only, since there's no per-user server state to track it against; it's
// per-browser, not per-account.
import { api } from "./api.js";
import { escapeHtml } from "./dom.js";
import { icon } from "./icons.js";
import { live } from "./live.js";
import { toast } from "./ui.js";
import { filterNotifications, groupNotifications, notificationCounts, badgeText } from "./shellLogic.js";

const READ_KEY = "quanta_read_notifications";
const CACHE_TTL_MS = 20000;
const READ_CHANGED_EVENT = "notifications-read-changed";

let cache = null; // { at, notifications }

function getReadIds() {
  try {
    return new Set(JSON.parse(localStorage.getItem(READ_KEY) || "[]"));
  } catch {
    return new Set();
  }
}

function saveReadIds(ids) {
  localStorage.setItem(READ_KEY, JSON.stringify([...ids]));
  window.dispatchEvent(new CustomEvent(READ_CHANGED_EVENT));
}

export function markRead(id) {
  const ids = getReadIds();
  ids.add(id);
  saveReadIds(ids);
}

export function markUnread(id) {
  const ids = getReadIds();
  ids.delete(id);
  saveReadIds(ids);
}

export const isRead = (id) => getReadIds().has(id);

export function markAllRead(notifications) {
  const ids = getReadIds();
  notifications.forEach((n) => ids.add(n.id));
  saveReadIds(ids);
}

export async function loadNotifications(force = false) {
  if (!force && cache && Date.now() - cache.at < CACHE_TTL_MS) return cache.notifications;
  const data = await api.notifications();
  cache = { at: Date.now(), notifications: data.notifications };
  return cache.notifications;
}

export function unreadCount(notifications) {
  const readIds = getReadIds();
  return notifications.filter((n) => !readIds.has(n.id)).length;
}

export function notificationItemHtml(n, { compact = false } = {}) {
  const readIds = getReadIds();
  const isRead = readIds.has(n.id);
  const sevWord = { danger: "Critical", warning: "Warning", warn: "Warning" }[n.severity] || "Info";
  const body = `
      <span class="notif-category"><span class="notif-sev">${sevWord}</span> ${escapeHtml(n.category)}</span>
      <span class="notif-message">${escapeHtml(n.message)}</span>
      ${n.date ? `<span class="notif-date">${escapeHtml(n.date)}</span>` : ""}`;
  const classes = `notif-item notif-${n.severity}${isRead ? " notif-read" : ""}${compact ? " notif-compact" : ""}`;
  if (n.link) {
    return `<a class="${classes}" href="${n.link}" data-link data-notif-id="${escapeHtml(n.id)}">${body}</a>`;
  }
  return `<div class="${classes}" data-notif-id="${escapeHtml(n.id)}">${body}</div>`;
}

export function initNotificationBell() {
  const root = document.getElementById("topbar-notifications");
  if (!root || root.dataset.initialized) return;
  root.dataset.initialized = "true";

  root.innerHTML = `
    <div class="notif-bell-wrap">
      <button type="button" class="notif-bell" id="notif-bell-button" aria-label="Notifications" aria-haspopup="true" aria-expanded="false">
        ${icon("bell", 18)}
        <span class="notif-badge" id="notif-badge" hidden>0</span>
      </button>
      <div class="search-dropdown notif-dropdown" id="notif-dropdown" role="dialog" aria-label="Notification centre" hidden></div>
    </div>`;

  const button = root.querySelector("#notif-bell-button");
  const badge = root.querySelector("#notif-badge");
  const dropdown = root.querySelector("#notif-dropdown");

  let seen = null; // ids already known; the first load is a silent baseline so opening the app never toasts the whole backlog
  async function refreshBadge() {
    const notifications = await loadNotifications();
    if (seen) {
      const fresh = notifications.filter((n) => !seen.has(n.id) && n.severity === "danger");
      fresh.slice(0, 2).forEach((n) => toast(n.message, { tone: "bad", href: n.link || "/inbox", action: "Open" }));
      if (fresh.length > 2) toast(`${fresh.length - 2} more critical notifications`, { tone: "bad", href: "/inbox", action: "Inbox" });
    }
    seen = new Set(notifications.map((n) => n.id));
    const count = unreadCount(notifications);
    badge.hidden = count === 0;
    badge.textContent = badgeText(count);
    button.setAttribute("aria-label", count ? `Notifications, ${count} unread` : "Notifications");
    window.dispatchEvent(new CustomEvent("quanta-unread", { detail: { count } }));
  }

  // Notification centre: filter (all / unread / critical), grouped by category with the unread count per group, a per-item read toggle, mark all read.
  let filter = "all";
  const collapsed = new Set();
  async function renderDropdown() {
    const notifications = await loadNotifications();
    const readIds = getReadIds();
    const isReadFn = (id) => readIds.has(id);
    const counts = notificationCounts(notifications, isReadFn);
    const visible = filterNotifications(notifications, { filter }, isReadFn);
    const groups = groupNotifications(visible, isReadFn);
    const tabs = [["all", "All", counts.all], ["unread", "Unread", counts.unread], ["critical", "Critical", counts.critical]];
    const mode = live.state.mode === "sse" ? "Live" : "Checking regularly";
    const list = groups.length ? groups.map((g) => {
      const open = !collapsed.has(g.category);
      return `<section class="nc-group"><button type="button" class="nc-group-head" data-group="${escapeHtml(g.category)}" aria-expanded="${open}"><span>${escapeHtml(g.category)}</span><span class="nc-count">${g.unread ? `${g.unread} unread` : `${g.items.length}`}</span></button>` +
        (open ? g.items.slice(0, 8).map((n) => `<div class="nc-row">${notificationItemHtml(n, { compact: true })}<button type="button" class="nc-toggle" data-toggle-read="${escapeHtml(n.id)}" aria-label="${readIds.has(n.id) ? "Mark unread" : "Mark read"}" data-tooltip="${readIds.has(n.id) ? "Mark unread" : "Mark read"}">${readIds.has(n.id) ? "&#9675;" : "&#9679;"}</button></div>`).join("") + (g.items.length > 8 ? `<a class="nc-more" href="/inbox" data-link>${g.items.length - 8} more in the Inbox</a>` : "") : "") + `</section>`;
    }).join("") : `<div class="search-empty">${notifications.length ? "Nothing matches this filter." : "No notifications - everything is on track."}</div>`;
    dropdown.innerHTML = `<div class="nc-head"><strong>Notifications</strong><span class="notif-live" data-mode="${live.state.mode}">${mode}</span></div>
      <div class="nc-tabs" role="group" aria-label="Filter notifications">${tabs.map(([k, l, n]) => `<button type="button" data-nc-filter="${k}" aria-pressed="${k === filter}">${l}<span>${n}</span></button>`).join("")}</div>
      <div class="notif-tools"><span class="notif-live">${counts.unread} unread</span><button type="button" id="notif-mark-all"${counts.unread ? "" : " disabled"}>Mark all read</button></div>
      <div class="nc-list">${list}</div><a class="notif-view-all" href="/inbox" data-link>Open the Inbox</a>`;
    const markAll = dropdown.querySelector("#notif-mark-all");
    if (markAll) markAll.addEventListener("click", (ev) => { ev.stopPropagation(); markAllRead(notifications); renderDropdown(); });
  }
  dropdown.addEventListener("click", (e) => {
    const f = e.target.closest("[data-nc-filter]");
    if (f) { e.stopPropagation(); filter = f.dataset.ncFilter; renderDropdown(); return; }
    const g = e.target.closest("[data-group]");
    if (g) { e.stopPropagation(); if (collapsed.has(g.dataset.group)) collapsed.delete(g.dataset.group); else collapsed.add(g.dataset.group); renderDropdown(); return; }
    const t = e.target.closest("[data-toggle-read]");
    if (t) { e.stopPropagation(); if (isRead(t.dataset.toggleRead)) markUnread(t.dataset.toggleRead); else markRead(t.dataset.toggleRead); renderDropdown(); }
  });
  root.addEventListener("keydown", (e) => { if (e.key === "Escape" && !dropdown.hidden) { dropdown.hidden = true; button.setAttribute("aria-expanded", "false"); button.focus(); } });

  button.addEventListener("click", async (e) => {
    e.stopPropagation();
    const opening = dropdown.hidden;
    dropdown.hidden = !opening;
    button.setAttribute("aria-expanded", String(opening));
    if (opening) await renderDropdown();
  });
  document.addEventListener("click", (e) => {
    if (!dropdown.hidden && !root.contains(e.target)) dropdown.hidden = true;
  });
  dropdown.addEventListener("click", (e) => {
    const item = e.target.closest("[data-notif-id]");
    if (item) {
      markRead(item.dataset.notifId);
      if (e.target.closest("[data-link]")) dropdown.hidden = true;
    }
  });
  window.addEventListener(READ_CHANGED_EVENT, refreshBadge);

  refreshBadge();
  // Live: any recorded activity or notification event re-checks straight away; otherwise a slow, backing-off poll (live.js pauses it in a hidden tab).
  // Coalesced: a stream that reconnects replays up to 50 events at once, and each used to cost a request (and a server-side recompute).
  let recheckTimer = null;
  const recheck = () => { cache = null; clearTimeout(recheckTimer); recheckTimer = setTimeout(() => { refreshBadge().catch(() => {}); }, 800); };
  live.subscribe("activity", recheck);
  live.subscribe("notifications", recheck);
  live.poll("notifications.poll", async () => { const n = await loadNotifications(true); return n.map((x) => x.id); }, { every: 30000 });
  live.subscribe("notifications.poll", () => refreshBadge().catch(() => {}));
}
