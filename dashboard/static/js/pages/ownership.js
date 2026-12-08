// Ownership Analytics, rebuilt: who, and which team, carries how much of the backlog, how much of it is breaching its SLA, and how much belongs to nobody. Every number is a direct count over real
// findings and real assignment records (remediation/assignments/analytics.py); nothing is sampled or estimated. Non-admins see the same page scoped to their team. Tabs keep the page short;
// a team or a person opens a drawer; the most urgent unowned findings can be assigned in place and leave the list the moment the assignment is saved.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { getCurrentUser } from "../auth.js";
import { chip, severityChip, emptyState, toast, onCleanup, openDrawer } from "../ui.js";
import { selectableTable, kpiStrip, tabBar, wireTabBar, pageActions, replaceSearch, stackedBar, meter } from "../mxKit.js";
import { openAssignModal } from "../assignModal.js";
import { head, ageAndLive, stampAge, loading, barList, historyTiles, refreshing, openFindingDrawer, callout, legendDot, listen } from "../infraKit.js";
import { ownerShare, loadShare, removeUrgent, restoreUrgent, sortBy, num, pct } from "../infraLogic.js";

export const title = "Ownership Analytics";

const TABS = [["overview", "Overview"], ["teams", "By team"], ["people", "By person"], ["urgent", "Unowned and urgent"]];
const PARTS = (b) => [{ value: b.assigned, label: "Assigned to a person", color: "var(--sx-ok, #2e7d32)" }, { value: b.team_only, label: "Team only", color: "var(--sx-info)" }, { value: b.unowned, label: "Unowned", color: "var(--sx-crit)" }];
const legend = () => `<div class="if-legend">${PARTS({}).map((p) => `<span>${legendDot(p.color)}${escapeHtml(p.label)}</span>`).join("")}</div>`;
const go = (url) => { window.history.pushState({}, "", url); window.dispatchEvent(new PopStateEvent("popstate")); };

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const me = await getCurrentUser(true);
  if (!me) { go("/login?redirect=/ownership"); return; }
  const $ = (s) => container.querySelector(s);
  const qs = new URLSearchParams(window.location.search);
  const S = { tab: TABS.some(([k]) => k === qs.get("tab")) ? qs.get("tab") : "overview", d: null, loadedAt: 0, loading: false, urgent: [] };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Ownership analytics", sub: "Where the backlog actually sits. A finding is assigned when a person owns it, team-only when a team owns it (by assignment, or because the team owns its asset) but nobody has picked it up, and unowned when neither is true. Resolved items leave the live workload until the next scan confirms the fix.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="ow-scope"></div><div id="ow-tabs"></div><div id="ow-body">${loading(6)}</div></div>`;
  if (me.role !== "admin" && me.team) $("#ow-scope").innerHTML = callout(`Scoped to your team, <strong>${escapeHtml(me.team)}</strong>. An administrator sees the whole organisation.`);
  const urlNow = () => replaceSearch(S.tab === "overview" ? "" : `?tab=${S.tab}`);

  async function load() { const d = await api.ownershipAnalytics(); if (!alive) return false; S.d = d; S.urgent = d.unowned_urgent.slice(); S.loadedAt = Date.now(); return true; }

  function kpis() {
    const t = S.d.totals;
    const h = historyTiles("quanta.ownership.history", { open: t.open, unowned: t.unowned, team_only: t.team_only, breached: t.breached, urgent: S.d.unowned_urgent_total });
    kpiStrip($("#ow-kpis"), [
      h("open", "Open findings", t.open, { goodWhen: "down" }), { key: "assigned", label: "Assigned to a person", value: t.assigned, hint: `${t.assigned_pct}% of open findings`, tone: "good" },
      h("team_only", "Team only", t.team_only, { tone: t.team_only ? "warn" : "good" }), h("unowned", "Unowned", t.unowned, { tone: t.unowned ? "danger" : "good" }),
      h("urgent", "Critical or high, no owner", S.d.unowned_urgent_total, { tone: S.d.unowned_urgent_total ? "danger" : "good" }), h("breached", "Open and breaching SLA", t.breached, { tone: t.breached ? "danger" : "good" }),
    ], (k) => go({ open: "/assignments?view=all", assigned: "/assignments?view=mine", team_only: "/assignments?view=needs_owner", unowned: "/assignments?view=unowned", urgent: "/assignments?view=unowned&priority=Critical", breached: "/assignments?view=all" }[k]));
  }

  function overview() {
    const d = S.d; const t = d.totals; const teams = d.by_team.filter((x) => x.open).slice(0, 8); const users = d.by_user.filter((u) => u.open).slice(0, 8);
    const st = d.status_counts;
    $("#ow-body").innerHTML = `<div id="ow-kpis" class="sx-kpis mx-kpis"></div>
      <section class="mx-card"><h3 class="mx-h3" style="margin:0">Ownership coverage</h3>${stackedBar(PARTS(t), { label: "Ownership coverage", height: 14 })}${legend()}
        <p class="ui-muted">${t.owned_pct}% of open findings have at least a team owner; ${t.assigned_pct}% have a named person. ${t.unowned ? `<strong>${num(t.unowned).toLocaleString()}</strong> belong to no one. Run <em>Auto-route</em> on the <a href="/assignments?view=unowned" data-link>Assignments</a> page to send them to their asset owners' teams.` : "Every open finding has an owner."}</p></section>
      <div class="mx-split"><section class="mx-card"><h3 class="mx-h3" style="margin:0">Open findings by team</h3>${barList(teams.map((x) => ({ value: x.name, label: x.name, count: x.open, sub: `${num(x.breached)} breaching SLA, ${num(x.unowned + x.team_only)} without a person` })), { facet: "team", label: "Open findings by team", empty: "No open work." })}<p class="ui-muted mx-sub">Click a team to open its breakdown.</p></section>
        <section class="mx-card"><h3 class="mx-h3" style="margin:0">Open findings by person</h3>${barList(users.map((u) => ({ value: u.email, label: u.name || u.email, count: u.open, sub: `${num(u.critical)} critical, ${num(u.breached)} breaching SLA`, color: "var(--sx-info)" })), { facet: "person", label: "Open findings by person", empty: "Nothing is assigned to a person yet." })}</section></div>
      <div class="mx-split"><section class="mx-card"><h3 class="mx-h3" style="margin:0">Work status</h3>${stackedBar([{ value: st.open, label: "Open", color: "var(--sx-info)" }, { value: st.in_progress, label: "In progress", color: "var(--sx-ok, #2e7d32)" }, { value: st.blocked, label: "Blocked", color: "var(--sx-warn)" }, { value: st.resolved, label: "Resolved", color: "var(--text-muted)" }], { label: "Work status", height: 14 })}
          <div class="if-legend"><span>${legendDot("var(--sx-info)")}Open ${num(st.open).toLocaleString()}</span><span>${legendDot("var(--sx-ok, #2e7d32)")}In progress ${num(st.in_progress)}</span><span>${legendDot("var(--sx-warn)")}Blocked ${num(st.blocked)}</span><span>${legendDot("var(--text-muted)")}Resolved ${num(st.resolved)}</span></div></section>
        <section class="mx-card"><h3 class="mx-h3" style="margin:0">Ageing by ownership</h3><p class="ui-muted mx-sub">Days since first seen, open work.</p>${d.ageing.map((b) => `<div class="if-ageing"><span>${escapeHtml(b.bucket)}</span>${stackedBar(PARTS(b), { label: `${b.bucket}: ownership`, height: 10 })}<strong>${(b.assigned + b.team_only + b.unowned).toLocaleString()}</strong></div>`).join("")}${legend()}</section></div>`;
    kpis();
  }

  function teamsTab() {
    $("#ow-body").innerHTML = '<div id="ow-table"></div>';
    selectableTable($("#ow-table"), { rows: S.d.by_team, rowKey: (t) => t.name, caption: "Backlog by team", csvName: "quanta-ownership-teams", storageKey: "own-teams", rowHeight: 56, maxHeight: 560, onOpen: openTeam, sort: { key: "open", dir: "desc" },
      onSort: () => {}, columns: [
        { key: "n", label: "Team", width: 200, csv: (t) => t.name, render: (t) => `<strong>${escapeHtml(t.name)}</strong>${t.explicit === false && t.name !== "(no team)" ? ` <span class="mx-sub" title="Exists only as a name on users or assets">implied</span>` : ""}<div class="mx-sub">${t.manager_email ? escapeHtml(t.manager_email) : "no manager"}</div>` },
        { key: "m", label: "Members", width: 90, align: "right", csv: (t) => t.members, render: (t) => num(t.members) }, { key: "o", label: "Open", width: 80, align: "right", csv: (t) => t.open, render: (t) => `<strong>${num(t.open).toLocaleString()}</strong>` },
        { key: "c", label: "Critical", width: 80, align: "right", csv: (t) => t.critical, render: (t) => num(t.critical) }, { key: "h", label: "High", width: 70, align: "right", csv: (t) => t.high, render: (t) => num(t.high) },
        { key: "b", label: "Breached", width: 90, align: "right", csv: (t) => t.breached, render: (t) => (t.breached ? chip(String(t.breached), { tone: "critical" }) : "0") },
        { key: "r", label: "At risk", width: 80, align: "right", csv: (t) => t.at_risk, render: (t) => (t.at_risk ? chip(String(t.at_risk), { tone: "warn" }) : "0") },
        { key: "p", label: "In progress", width: 100, align: "right", hidden: true, csv: (t) => t.in_progress, render: (t) => num(t.in_progress) }, { key: "bl", label: "Blocked", width: 80, align: "right", hidden: true, csv: (t) => t.blocked, render: (t) => num(t.blocked) },
        { key: "w", label: "Ownership", width: 220, csv: (t) => `${ownerShare(t).assigned}% assigned`, render: (t) => `${stackedBar(PARTS(t), { label: `${t.name} ownership`, height: 8 })}<span class="mx-sub">${ownerShare(t).assigned}% person-assigned</span>` },
      ] });
  }
  function peopleTab() {
    const users = loadShare(S.d.by_user);
    const idle = users.filter((u) => u.open === 0 && u.role !== "admin"); const busiest = users.find((u) => u.open > 0);
    $("#ow-body").innerHTML = `${busiest ? `<p class="ui-muted">${escapeHtml(busiest.name || busiest.email)} carries the most open work (${num(busiest.open).toLocaleString()})${idle.length ? `; ${idle.length} ${idle.length === 1 ? "person has" : "people have"} none, a candidate pool for rebalancing.` : "."}</p>` : ""}<div id="ow-table"></div>`;
    selectableTable($("#ow-table"), { rows: users, rowKey: (u) => u.email, caption: "Backlog by person", csvName: "quanta-ownership-people", storageKey: "own-people", rowHeight: 58, maxHeight: 560, onOpen: openPerson, columns: [
      { key: "n", label: "Person", width: 230, csv: (u) => u.email, render: (u) => `<strong>${escapeHtml(u.name || u.email)}</strong><div class="mx-sub">${escapeHtml(u.email)}</div>` }, { key: "t", label: "Team", width: 130, csv: (u) => u.team || "", render: (u) => (u.team ? escapeHtml(u.team) : '<span class="ui-muted">-</span>') },
      { key: "o", label: "Open", width: 150, csv: (u) => u.open, render: (u) => `<strong>${num(u.open).toLocaleString()}</strong> ${meter(u.share / 100, { label: `${u.share}% of the busiest person` })}` },
      { key: "c", label: "Critical", width: 80, align: "right", csv: (u) => u.critical, render: (u) => num(u.critical) }, { key: "h", label: "High", width: 70, align: "right", csv: (u) => u.high, render: (u) => num(u.high) },
      { key: "b", label: "Breached", width: 90, align: "right", csv: (u) => u.breached, render: (u) => (u.breached ? chip(String(u.breached), { tone: "critical" }) : "0") }, { key: "r", label: "At risk", width: 80, align: "right", csv: (u) => u.at_risk, render: (u) => (u.at_risk ? chip(String(u.at_risk), { tone: "warn" }) : "0") },
      { key: "p", label: "In progress", width: 100, align: "right", hidden: true, csv: (u) => u.in_progress, render: (u) => num(u.in_progress) }, { key: "bl", label: "Blocked", width: 80, align: "right", hidden: true, csv: (u) => u.blocked, render: (u) => num(u.blocked) },
      { key: "d", label: "Resolved", width: 90, align: "right", hidden: true, csv: (u) => u.resolved, render: (u) => num(u.resolved) }, { key: "a", label: "Oldest open", width: 110, align: "right", csv: (u) => u.oldest_open_days ?? "", render: (u) => (u.oldest_open_days == null ? '<span class="ui-muted">-</span>' : `${num(u.oldest_open_days)}d`) },
    ], emptyHtml: emptyState({ title: "No users", body: "Users appear once accounts exist.", iconName: "assets" }) });
  }
  function urgentTab() {
    const total = S.d.unowned_urgent_total;
    $("#ow-body").innerHTML = `<p class="ui-muted"><strong id="ow-utotal">${num(S.urgent.length)}</strong> shown of ${num(total).toLocaleString()} critical or high findings with no owner. Assign one here and it leaves the list straight away.</p><div id="ow-table"></div>`;
    S.utable = selectableTable($("#ow-table"), { rows: S.urgent, rowKey: (f) => f.id, caption: "Most urgent findings with no owner", csvName: "quanta-unowned-urgent", rowHeight: 60, maxHeight: 560, onOpen: (f) => openFindingDrawer(f), columns: [
      { key: "p", label: "Priority", width: 100, csv: (f) => f.priority, render: (f) => severityChip(f.priority) },
      { key: "f", label: "Finding", width: 360, csv: (f) => `${f.id} ${f.title}`, render: (f) => `<strong class="mx-title" title="${escapeHtml(f.title)}">${escapeHtml(f.title)}</strong><div class="mx-sub">${escapeHtml(f.id)}</div>` },
      { key: "a", label: "Asset", width: 200, csv: (f) => f.asset, render: (f) => `<span class="mx-clip">${escapeHtml(f.asset || "")}</span>` },
      { key: "s", label: "SLA", width: 110, csv: (f) => (f.breached ? "breached" : f.due_date || ""), render: (f) => (f.breached ? chip("Breached", { tone: "critical" }) : `<span class="ui-muted">${escapeHtml(f.due_date || "no date")}</span>`) },
      { key: "x", label: "", width: 100, render: (f) => `<button type="button" class="ui-btn sx-btn-sm" data-assign="${escapeHtml(f.id)}">Assign</button>` },
    ], emptyHtml: emptyState({ title: "Nothing urgent is unowned", body: "No critical or high finding is without an owner.", iconName: "approved" }) });
  }

  // ---- drawers
  function openTeam(t) {
    const sh = ownerShare(t);
    const dr = openDrawer({ title: t.name, width: 520, html: `<div class="mx-drawer-meta">${chip(`${num(t.members)} members`, { tone: "neutral" })}${t.manager_email ? chip(`manager ${t.manager_email}`, { tone: "neutral" }) : ""}</div>
      <dl class="mx-facts mx-facts-tight"><div class="mx-fact"><dt>Open</dt><dd>${num(t.open).toLocaleString()}</dd></div><div class="mx-fact"><dt>Critical</dt><dd>${num(t.critical)}</dd></div><div class="mx-fact"><dt>High</dt><dd>${num(t.high)}</dd></div><div class="mx-fact"><dt>Breached</dt><dd>${num(t.breached)}</dd></div><div class="mx-fact"><dt>At risk</dt><dd>${num(t.at_risk)}</dd></div><div class="mx-fact"><dt>In progress</dt><dd>${num(t.in_progress)}</dd></div><div class="mx-fact"><dt>Blocked</dt><dd>${num(t.blocked)}</dd></div></dl>
      <h3 class="mx-h3">Who owns the open work</h3>${stackedBar(PARTS(t), { label: "Ownership", height: 12 })}${legend()}<p class="ui-muted">${sh.assigned}% have a person, ${sh.team_only}% only the team, ${sh.unowned}% nobody.</p>
      <p><a class="ui-btn sx-btn-sm" href="${t.name === "(no team)" ? "/assignments?view=unowned" : `/assignments?view=all&team=${encodeURIComponent(t.name)}`}" data-link>Open in Assignments</a></p>` });
    return dr;
  }
  function openPerson(u) {
    openDrawer({ title: u.name || u.email, width: 480, html: `<div class="mx-drawer-meta">${chip(u.email, { tone: "neutral" })}${u.team ? chip(u.team, { tone: "neutral" }) : ""}${chip(u.role || "user", { tone: "neutral" })}</div>
      <dl class="mx-facts mx-facts-tight"><div class="mx-fact"><dt>Open</dt><dd>${num(u.open).toLocaleString()}</dd></div><div class="mx-fact"><dt>Critical</dt><dd>${num(u.critical)}</dd></div><div class="mx-fact"><dt>High</dt><dd>${num(u.high)}</dd></div><div class="mx-fact"><dt>Breached</dt><dd>${num(u.breached)}</dd></div><div class="mx-fact"><dt>At risk</dt><dd>${num(u.at_risk)}</dd></div><div class="mx-fact"><dt>In progress</dt><dd>${num(u.in_progress)}</dd></div><div class="mx-fact"><dt>Blocked</dt><dd>${num(u.blocked)}</dd></div><div class="mx-fact"><dt>Resolved</dt><dd>${num(u.resolved)}</dd></div><div class="mx-fact"><dt>Oldest open</dt><dd>${u.oldest_open_days == null ? "none" : `${num(u.oldest_open_days)} days`}</dd></div></dl>
      <p><a class="ui-btn sx-btn-sm" href="/assignments?view=all" data-link>Open Assignments</a></p>` });
  }

  const paintTabs = () => { $("#ow-tabs").innerHTML = tabBar("Ownership sections", TABS.map(([id, label]) => ({ id, label, count: id === "urgent" && S.d ? S.d.unowned_urgent_total : undefined })), S.tab); };
  function show() {
    const d = S.d; const t = d.totals;
    paintTabs();
    if (!t.open && !t.resolved) { $("#ow-body").innerHTML = emptyState({ title: "No findings in scope yet", body: "Ownership analytics appear once findings are ingested and assigned. Connect a scanner, then assign or auto-route.", actionLabel: "Connect a scanner", actionHref: "/connections", iconName: "assets" }); return; }
    ({ overview, teams: teamsTab, people: peopleTab, urgent: urgentTab }[S.tab])();
    stampAge(container, S.loadedAt);
  }
  wireTabBar($("#ow-tabs"), (id) => { S.tab = id; urlNow(); show(); });
  listen(container, "click", (e) => {
    const set = e.target.closest("[data-set]");
    if (set) { const [k, ...r] = set.dataset.set.split(":"); const v = r.join(":"); if (k === "team") { const t = S.d.by_team.find((x) => x.name === v); if (t) openTeam(t); } else if (k === "person") { const u = S.d.by_user.find((x) => x.email === v); if (u) openPerson(u); } return; }
    const as = e.target.closest("[data-assign]");
    if (as) {
      e.stopPropagation(); const id = as.dataset.assign; const f = S.urgent.find((x) => x.id === id);
      openAssignModal({ findingId: id, title: f && f.title, onSaved: () => {
        const { next, prev } = removeUrgent(S.urgent, id); S.urgent = next; if (S.utable) S.utable.setRows(S.urgent); const u = $("#ow-utotal"); if (u) u.textContent = String(S.urgent.length);
        toast(`Assigned ${id}. It left the list.`, { tone: "good", ms: 3500 });
        S.loadedAt = 0; load().then((ok) => { if (ok && alive) { paintTabs(); kpisIfOverview(); } }).catch(() => { S.urgent = restoreUrgent(S.urgent, prev); if (S.utable) S.utable.setRows(S.urgent); });
      } });
    }
  }, true);
  const kpisIfOverview = () => { if (S.tab === "overview") show(); };
  pageActions([{ label: "Ownership: show unowned and urgent findings", icon: "assets", run: () => { S.tab = "urgent"; if (S.d) { urlNow(); show(); } } }, { label: "Ownership: show the backlog by team", icon: "assets", run: () => { S.tab = "teams"; if (S.d) { urlNow(); show(); } } }]);

  try { await load(); if (alive) show(); } catch (e) { if (alive) $("#ow-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  refreshing(container, S, async () => { if (!(await load())) return false; if (S.tab === "urgent" && S.utable) S.utable.setRows(S.urgent); else show(); return true; });
}
