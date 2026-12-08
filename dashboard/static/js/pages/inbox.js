// Inbox: real, system-generated events (SLA breaches, actively exploited findings, expiring exceptions, pending ingested findings). Not person-to-person messages.
// "Read" is tracked in this browser only (there is no per-user server state to track it against). Filter by unread, critical or category, search, mark one or many
// read or unread, and follow each item to the page that explains it. It refreshes when the live stream says something changed.
import { escapeHtml } from "../dom.js";
import { loadNotifications, markAllRead, markRead, markUnread, notificationItemHtml, isRead } from "../notifications.js";
import { onCleanup, dataAgeBadge, mountDataAge, touchDataAge, emptyState, debounce } from "../ui.js";
import { pageHead, autoRefresh, replaceSearch, pageActions } from "../mxKit.js";
import { icon } from "../icons.js";
import { filterNotifications, groupNotifications, notificationCounts } from "../shellLogic.js";

export const title = "Inbox";

export async function render(container) {
  const sp = new URLSearchParams(window.location.search);
  const st = { filter: ["all", "unread", "critical"].includes(sp.get("show")) ? sp.get("show") : "all", category: sp.get("category") || "", q: sp.get("q") || "", list: [], selected: new Set() };
  let alive = true; let loadedAt = Date.now();
  onCleanup(() => { alive = false; });

  container.innerHTML = `${pageHead({ title: "Inbox", sub: "System events computed from your live data: SLA breaches, known-exploited findings, expiring exceptions and pending findings. Read state is kept in this browser only.", rightHtml: `<span id="ib-age">${dataAgeBadge(loadedAt)}</span>` })}
    <div class="ad-bar"><div class="sx-seg" id="ib-seg" role="group" aria-label="Show"></div>
      <label class="ad-search ad-grow"><span class="ui-sr">Search notifications</span>${icon("search", 15)}<input type="search" id="ib-q" placeholder="Search notifications" value="${escapeHtml(st.q)}" autocomplete="off"></label>
      <select id="ib-cat" aria-label="Category"><option value="">All categories</option></select></div>
    <div class="ad-bulk" id="ib-bulk" hidden></div>
    <div id="ib-list" class="ad-inboxlist" aria-live="polite"></div>`;
  const listEl = container.querySelector("#ib-list");

  async function load(force = false) {
    st.list = await loadNotifications(force); loadedAt = Date.now();
    const cats = [...new Set(st.list.map((n) => n.category))].sort();
    const sel = container.querySelector("#ib-cat");
    sel.innerHTML = `<option value="">All categories</option>${cats.map((c) => `<option${c === st.category ? " selected" : ""}>${escapeHtml(c)}</option>`).join("")}`;
    draw();
    touchDataAge(container.querySelector("#ib-age [data-age-ts]"), loadedAt);
  }
  function draw() {
    if (!alive) return;
    const counts = notificationCounts(st.list, isRead);
    container.querySelector("#ib-seg").innerHTML = [["all", "All", counts.all], ["unread", "Unread", counts.unread], ["critical", "Critical", counts.critical]]
      .map(([k, l, n]) => `<button type="button" data-show="${k}" aria-pressed="${k === st.filter}">${l}<span class="sx-seg-n">${n}</span></button>`).join("");
    const rows = filterNotifications(st.list, { filter: st.filter, category: st.category, q: st.q }, isRead);
    const groups = groupNotifications(rows, isRead);
    listEl.innerHTML = groups.length ? groups.map((g) => `<section class="ad-card ad-ib-group" aria-label="${escapeHtml(g.category)}"><h3>${escapeHtml(g.category)} <span class="ui-muted">${g.unread ? `${g.unread} unread of ` : ""}${g.items.length}</span></h3>
      ${g.items.map((n) => `<div class="ad-ib-row"><input type="checkbox" class="ad-ib-sel" data-id="${escapeHtml(n.id)}" aria-label="Select this notification"${st.selected.has(n.id) ? " checked" : ""}>${notificationItemHtml(n)}
        <button type="button" class="ui-btn ui-btn-ghost" data-toggle="${escapeHtml(n.id)}">${isRead(n.id) ? "Mark unread" : "Mark read"}</button></div>`).join("")}</section>`).join("")
      : emptyState({ title: st.list.length ? "Nothing matches" : "No notifications", body: st.list.length ? "Clear the filter or search." : "Everything is on track.", iconName: "bell" });
    const bulk = container.querySelector("#ib-bulk");
    bulk.hidden = !st.selected.size;
    bulk.innerHTML = st.selected.size ? `<strong>${st.selected.size} selected</strong><button type="button" class="ui-btn ui-btn-ghost" data-bulk="read">Mark read</button><button type="button" class="ui-btn ui-btn-ghost" data-bulk="unread">Mark unread</button><button type="button" class="ui-btn ui-btn-ghost" data-bulk="clear">Clear selection</button>` : "";
    container.querySelector("#ib-markall")?.remove();
    if (counts.unread) container.querySelector("#ib-seg").insertAdjacentHTML("afterend", `<button type="button" class="ui-btn ui-btn-ghost" id="ib-markall">Mark all read</button>`);
  }
  const sync = () => { const p = new URLSearchParams(); if (st.filter !== "all") p.set("show", st.filter); if (st.category) p.set("category", st.category); if (st.q) p.set("q", st.q); replaceSearch(p.toString() ? `?${p}` : ""); };

  container.addEventListener("click", (e) => {
    const s = e.target.closest("[data-show]"); if (s) { st.filter = s.dataset.show; sync(); draw(); return; }
    if (e.target.closest("#ib-markall")) { markAllRead(st.list); draw(); return; }
    const t = e.target.closest("[data-toggle]"); if (t) { if (isRead(t.dataset.toggle)) markUnread(t.dataset.toggle); else markRead(t.dataset.toggle); draw(); return; }
    const b = e.target.closest("[data-bulk]");
    if (b) { for (const id of st.selected) { if (b.dataset.bulk === "read") markRead(id); else if (b.dataset.bulk === "unread") markUnread(id); } st.selected = new Set(); draw(); return; }
    const item = e.target.closest("[data-notif-id]"); if (item && !e.target.closest("button,input")) markRead(item.dataset.notifId);
  });
  container.addEventListener("change", (e) => {
    const cb = e.target.closest(".ad-ib-sel"); if (cb) { if (cb.checked) st.selected.add(cb.dataset.id); else st.selected.delete(cb.dataset.id); draw(); return; }
    if (e.target.id === "ib-cat") { st.category = e.target.value; sync(); draw(); }
  });
  container.querySelector("#ib-q").addEventListener("input", debounce((e) => { st.q = e.target.value; sync(); draw(); }, 150));
  autoRefresh(() => load(true).catch(() => {}), { every: 30000 });
  pageActions([{ label: "Inbox: mark all read", icon: "bell", run: () => { markAllRead(st.list); draw(); } }]);
  try { await load(true); } catch (err) { listEl.innerHTML = `<div class="ad-note ad-note-warn" role="alert">Could not load notifications: ${escapeHtml(err.message)}</div>`; }
  mountDataAge(container);
}
