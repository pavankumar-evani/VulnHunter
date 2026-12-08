// Support: a service-desk inbox, not a link to an external tracker. Tickets are routed to the right team, prioritised by impact and urgency, and tracked against an
// SLA, all inside your own deployment; nothing is sent to a public tracker. Staff (an agent on the routed team, or an administrator) get a queue sorted by SLA
// urgency with a detail pane beside it; everyone gets their own tickets, a new-ticket form that shows the priority it will get, and the policy that governs it.
// Same API calls as before (supportTickets, supportTicket, createSupportTicket, commentSupportTicket, updateSupportTicket, escalateSupportTicket, rateSupportTicket,
// runSlaEscalations, supportAnalytics) plus the read-only policy.
import { api } from "../api.js";
import { escapeHtml, flash } from "../dom.js";
import { barChartSvg } from "../charts.js";
import { onCleanup, kpiTile, mountCounters, emptyState, dataAgeBadge, mountDataAge, skeleton, debounce, touchDataAge } from "../ui.js";
import { modal, avatar, relTime } from "../sxKit.js";
import { pageHead, tabBar, wireTabBar, meter, autoRefresh, pageActions, replaceSearch } from "../mxKit.js";
import { icon } from "../icons.js";
import {
  slaState, minutesLabel, sortInbox, filterTickets, queueCounts, routingExplanation, priorityFor, priorityMatrix, isActive, DEFAULT_SLA_POLICY, IMPACTS, URGENCIES,
} from "../adminLogic.js";

export const title = "Support";

const KINDS = [["bug", "Something isn't working"], ["question", "A question"], ["feature", "A feature request"], ["access", "Access or account"], ["other", "Something else"]];
const URGENCY = [["low", "Low"], ["normal", "Normal"], ["high", "High"], ["urgent", "Urgent"]];
const IMPACT = [["individual", "Just me"], ["team", "My team"], ["organization", "The whole organization"]];
const STATUS = { open: "Open", in_progress: "In progress", waiting_on_requester: "Waiting on requester", resolved: "Resolved", closed: "Closed" };
const opts = (pairs, sel) => pairs.map(([v, l]) => `<option value="${escapeHtml(v)}"${v === sel ? " selected" : ""}>${escapeHtml(l)}</option>`).join("");
const prio = (p) => (p ? `<span class="ad-prio ad-prio-${escapeHtml(p)}">${escapeHtml(p)}</span>` : '<span class="ui-muted">-</span>');
const stat = (s) => `<span class="ad-pill">${escapeHtml(STATUS[s] || s)}</span>`;
const num = (v, suffix = "") => (v === null || v === undefined ? "-" : `${v}${suffix}`);
const STATE_WORD = { ok: "On track", at_risk: "At risk", breached: "Breached", met: "Met", missed: "Missed", paused: "Paused", "n/a": "n/a", none: "No SLA" };

function clockHtml(c, label) {
  if (!c || c.state === "n/a") return `<div class="ad-clock"><span>${label}</span><span class="ui-muted">not set</span></div>`;
  const pct = c.percent_elapsed ?? 0;
  const tone = { breached: "bad", missed: "bad", at_risk: "warn", ok: "good", met: "good", paused: "" }[c.state] || "";
  return `<div class="ad-clock ad-clock-${tone || "none"}"><span>${label}</span>${meter(Math.min(1, pct / 100), { tone, label: `${label}: ${STATE_WORD[c.state]}` })}<span><strong>${STATE_WORD[c.state]}</strong>${c.minutes_remaining !== null && c.minutes_remaining !== undefined ? ` &middot; ${minutesLabel(c.minutes_remaining)}` : ""}</span></div>`;
}
function slaBadge(t) {
  const s = slaState(t);
  if (s.state === "none") return '<span class="ui-muted">-</span>';
  const tone = { breached: "bad", missed: "bad", at_risk: "warn", ok: "good", met: "good" }[s.state] || "";
  return `<span class="ad-pill ad-pill-${tone}">${STATE_WORD[s.state]}${s.minutes !== null ? ` &middot; ${minutesLabel(s.minutes)}` : ""}</span>`;
}

export async function render(container) {
  let me = null;
  try { me = (await api.authMe()).user; } catch { me = null; }
  const prefillFinding = new URLSearchParams(window.location.search).get("finding_id") || "";
  if (!me) {
    container.innerHTML = `${pageHead({ title: "Support", sub: "Open a ticket and it is routed to the right team, prioritised and tracked against an SLA." })}<div class="ad-note" role="note"><a href="/login" data-link>Sign in</a> to open a ticket or see your tickets.</div>${helpCards()}`;
    return;
  }
  let alive = true;
  onCleanup(() => { alive = false; });
  container.innerHTML = skeleton("card", 2);

  const sp = new URLSearchParams(window.location.search);
  const st = { tab: ["queue", "analytics", "policy"].includes(sp.get("tab")) ? sp.get("tab") : "queue", data: null, policy: null, sel: sp.get("ticket") || "", detail: null,
    f: { q: "", status: "open_all", priority: "", mine: "", breached: false, team: "" } };
  let loadedAt = Date.now();

  async function load() {
    const [data, policy] = await Promise.all([api.supportTickets({}), st.policy ? Promise.resolve(st.policy) : api.supportPolicy().catch(() => null)]);
    if (!alive) return;
    st.data = data; st.policy = policy; loadedAt = Date.now();
    if (st.sel) { try { st.detail = await api.supportTicket(st.sel); } catch { st.detail = null; st.sel = ""; } }
  }
  try { await load(); } catch (err) { container.innerHTML = `<div class="ad-note ad-note-warn" role="alert">Could not load support: ${escapeHtml(err.message)}</div>`; return; }
  const staff = () => st.data.is_admin || st.data.is_agent;
  const slaPolicy = () => (st.policy && st.policy.sla) || DEFAULT_SLA_POLICY;

  // ------------------------------------------------------------ frame
  function paint() {
    if (!alive) return;
    const d = st.data; const c = queueCounts(d.tickets, me.email); const scope = d.is_admin ? "Support queue" : d.is_agent ? `${d.team} queue` : "My tickets";
    const tabs = [{ id: "queue", label: staff() ? "Inbox" : "My tickets", count: c.open }, ...(staff() ? [{ id: "analytics", label: "Analytics" }] : []), { id: "policy", label: "Policy" }];
    if (!tabs.find((t) => t.id === st.tab)) st.tab = "queue";
    container.innerHTML = `${pageHead({ title: "Support", sub: `${scope}. Routed by rule, prioritised by impact and urgency, tracked against an SLA, inside your deployment. Nothing goes to a public tracker.`, rightHtml: `<span id="sp-age">${dataAgeBadge(loadedAt)}</span><button type="button" class="ui-btn" id="sp-new">${icon("support", 15)} New ticket</button>` })}
      ${staff() && d.summary ? `<div class="ad-kpis ad-kpis-6">${kpiTile({ label: "Open", value: c.open })}${kpiTile({ label: "SLA breached", value: c.breached, tone: c.breached ? "bad" : "good" })}${kpiTile({ label: "At risk", value: c.atRisk, tone: c.atRisk ? "warn" : "" })}
        ${kpiTile({ label: "Unassigned", value: c.unassigned, tone: c.unassigned ? "warn" : "" })}${kpiTile({ label: "Assigned to me", value: c.mine })}${kpiTile({ label: "Unrouted", value: d.summary.unrouted_open, hint: "No routing rule matched and no default team is set." })}</div>` : ""}
      ${tabBar("Support sections", tabs, st.tab)}<div id="sp-body"></div>`;
    mountCounters(container); mountDataAge(container);
    wireTabBar(container.querySelector(".mx-tabs"), (id) => { st.tab = id; replaceSearch(id === "queue" ? "" : `?tab=${id}`); paint(); });
    container.querySelector("#sp-new").addEventListener("click", newTicket);
    const body = container.querySelector("#sp-body");
    if (st.tab === "analytics") paintAnalytics(body); else if (st.tab === "policy") paintPolicy(body); else paintQueue(body);
  }

  // ------------------------------------------------------------ queue + detail
  function paintQueue(body) {
    const d = st.data; const f = st.f;
    body.innerHTML = `${helpCardsTop()}
      <div class="ad-inbox${st.sel ? " has-detail" : ""}">
        <section class="ad-inbox-list" aria-label="Tickets">
          <div class="ad-filters"><label class="ad-search ad-grow"><span class="ui-sr">Search tickets</span>${icon("search", 15)}<input type="search" id="sp-q" placeholder="Search ref, subject, requester" value="${escapeHtml(f.q)}" autocomplete="off"></label>
            <select id="sp-status" aria-label="Status"><option value="">Any status</option><option value="open_all"${f.status === "open_all" ? " selected" : ""}>Open work</option>${opts(Object.entries(STATUS), f.status)}</select>
            <select id="sp-prio" aria-label="Priority"><option value="">Any priority</option>${["P1", "P2", "P3", "P4"].map((p) => `<option${p === f.priority ? " selected" : ""}>${p}</option>`).join("")}</select>
            ${staff() ? `<select id="sp-mine" aria-label="Assignment"><option value="">Anyone</option><option value="assigned"${f.mine === "assigned" ? " selected" : ""}>Assigned to me</option><option value="unassigned"${f.mine === "unassigned" ? " selected" : ""}>Unassigned</option></select>` : ""}
            ${d.is_admin ? `<select id="sp-team" aria-label="Team"><option value="">Any team</option>${(d.teams || []).map((t) => `<option${t === f.team ? " selected" : ""}>${escapeHtml(t)}</option>`).join("")}</select>` : ""}
            <label class="ad-check"><input type="checkbox" id="sp-br"${f.breached ? " checked" : ""}> Breached only</label>
            ${d.is_admin ? '<button type="button" class="ui-btn ui-btn-ghost" id="sp-esc">Run SLA escalations</button>' : ""}</div>
          <ul class="ad-ticketlist" id="sp-list" role="listbox" aria-label="Ticket list"></ul></section>
        <section class="ad-inbox-detail" id="sp-detail" aria-label="Ticket detail" aria-live="polite"></section></div>`;
    const bind = (id, ev, fn) => { const el = body.querySelector(id); if (el) el.addEventListener(ev, fn); };
    bind("#sp-q", "input", debounce((e) => { f.q = e.target.value; drawList(); }, 150));
    bind("#sp-status", "change", (e) => { f.status = e.target.value; drawList(); });
    bind("#sp-prio", "change", (e) => { f.priority = e.target.value; drawList(); });
    bind("#sp-mine", "change", (e) => { f.mine = e.target.value; drawList(); });
    bind("#sp-team", "change", (e) => { f.team = e.target.value; drawList(); });
    bind("#sp-br", "change", (e) => { f.breached = e.target.checked; drawList(); });
    bind("#sp-esc", "click", runEscalations);
    body.querySelector("#sp-list").addEventListener("click", (e) => { const li = e.target.closest("[data-ref]"); if (li) openTicket(li.dataset.ref); });
    body.querySelector("#sp-list").addEventListener("keydown", (e) => {
      const li = e.target.closest("[data-ref]"); if (!li) return;
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openTicket(li.dataset.ref); }
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); const all = [...body.querySelectorAll("[data-ref]")]; const n = all[all.indexOf(li) + (e.key === "ArrowDown" ? 1 : -1)]; if (n) n.focus(); }
    });
    drawList(); drawDetail();
  }
  function listNow() {
    const f = st.data.is_admin || st.data.is_agent ? st.f : { ...st.f, mine: "" };
    return sortInbox(filterTickets(st.data.tickets, f, me.email).filter((t) => !st.f.team || t.team === st.f.team));
  }
  function drawList() {
    const ul = container.querySelector("#sp-list"); if (!ul) return;
    const rows = listNow();
    ul.innerHTML = rows.length ? rows.map((t) => `<li class="ad-ticket${t.ref === st.sel ? " is-sel" : ""}${slaState(t).state === "breached" ? " is-late" : ""}" role="option" aria-selected="${t.ref === st.sel}" tabindex="0" data-ref="${escapeHtml(t.ref)}">
      <div class="ad-ticket-top">${prio(t.priority)}<strong>${escapeHtml(t.ref)}</strong>${stat(t.status)}${slaBadge(t)}</div>
      <div class="ad-ticket-subj">${escapeHtml(t.subject)}${t.finding_id ? ` <span class="ui-muted">(${escapeHtml(t.finding_id)})</span>` : ""}</div>
      <small class="ui-muted">${escapeHtml(t.team || "unrouted")} &middot; ${staff() ? `${escapeHtml(t.requester_email)} &middot; ${t.assignee_email ? `to ${escapeHtml(t.assignee_email)}` : "unassigned"}` : escapeHtml(t.kind)}</small></li>`).join("")
      : `<li class="ad-ticket-empty">${emptyState({ title: st.data.tickets.length ? "No tickets match" : "No tickets yet", body: st.data.tickets.length ? "Clear a filter to see more." : "Open a ticket and it appears here." })}</li>`;
  }
  async function openTicket(ref) {
    st.sel = ref; replaceSearch(`?ticket=${encodeURIComponent(ref)}`);
    container.querySelector(".ad-inbox").classList.add("has-detail");
    container.querySelector("#sp-detail").innerHTML = skeleton("card", 1);
    try { st.detail = await api.supportTicket(ref); } catch (err) { flash(err.message, "error"); st.sel = ""; st.detail = null; }
    drawList(); drawDetail();
  }
  function drawDetail() {
    const host = container.querySelector("#sp-detail"); if (!host) return;
    const t = st.detail;
    if (!t) { host.innerHTML = `<div class="ad-detail-empty">${emptyState({ title: "Select a ticket", body: "The conversation, SLA clocks and triage controls appear here.", iconName: "support" })}</div>`; return; }
    const isStaff = t.role === "admin" || t.role === "agent"; const isAdmin = st.data.is_admin;
    const done = t.status === "resolved" || t.status === "closed";
    const mineReq = t.requester_email && me.email === t.requester_email;
    host.innerHTML = `<article class="ad-detail"><button type="button" class="ui-btn ui-btn-ghost ad-back" id="sp-back">&larr; All tickets</button>
      <header><h3>${escapeHtml(t.ref)}: ${escapeHtml(t.subject)}</h3><div class="ad-chips">${prio(t.priority)} ${stat(t.status)} <span class="ad-pill">${escapeHtml(t.kind)}</span></div></header>
      <dl class="ad-dl"><dt>From</dt><dd><span class="ad-person">${avatar(t.requester_email, { size: 22 })}${escapeHtml(t.requester_email)}</span></dd><dt>Team</dt><dd>${escapeHtml(t.team || "unrouted")}</dd><dt>Assignee</dt><dd>${escapeHtml(t.assignee_email || "unassigned")}</dd>
        <dt>Impact / urgency</dt><dd>${escapeHtml(t.impact || "individual")} / ${escapeHtml(t.severity)}</dd>${t.finding_id ? `<dt>Finding</dt><dd><a href="/queue?highlight=${encodeURIComponent(t.finding_id)}" data-link>${escapeHtml(t.finding_id)}</a></dd>` : ""}</dl>
      <div class="ad-clocks">${t.sla && t.sla.priority ? `${done ? "" : clockHtml(t.sla.response, "Respond")}${clockHtml(t.sla.resolution, "Resolve")}` : '<p class="ui-muted">No SLA on this ticket.</p>'}${t.reopen_count ? `<small class="ui-muted">Reopened ${t.reopen_count} time(s)</small>` : ""}</div>
      <details class="ad-details"><summary>Why it was routed here</summary><p>${escapeHtml(routingExplanation(t))}</p><p class="ui-muted">Rules are checked top to bottom on the <a href="/support?tab=policy" data-link>Policy</a> tab; the first match wins.</p></details>
      <p class="ad-desc">${escapeHtml(t.description).replaceAll("\n", "<br>")}</p>
      ${t.resolution ? `<div class="ad-note ad-note-good"><strong>Resolution:</strong> ${escapeHtml(t.resolution)}</div>` : ""}
      ${t.escalation ? `<div class="ad-note ad-note-warn" role="note"><strong>SLA ${t.escalation.level === "breached" ? "breached" : "at risk"}.</strong> ${t.escalation.notify.length ? `Alerts go to ${t.escalation.notify.map(escapeHtml).join(", ")}.` : "No assignee or team manager is set, so nobody is being alerted."}</div>` : ""}
      ${t.csat_score ? `<div class="ad-note"><strong>Satisfaction:</strong> ${"&#9733;".repeat(t.csat_score)}${"&#9734;".repeat(5 - t.csat_score)} (${t.csat_score}/5)${t.csat_comment ? ` - ${escapeHtml(t.csat_comment)}` : ""}</div>`
        : mineReq && done ? `<div class="ad-note"><strong>How did we do?</strong> <span role="group" aria-label="Rate this resolution" class="ad-rate">${[1, 2, 3, 4, 5].map((n) => `<button type="button" class="ui-btn ui-btn-ghost" data-score="${n}" aria-label="${n} out of 5">${"&#9733;".repeat(n)}</button>`).join("")}</span><input id="csat-comment" maxlength="1000" placeholder="Optional comment" aria-label="Optional comment"></div>` : ""}
      <h4>Conversation</h4><div class="ad-thread">${t.comments.map((c) => `<div class="ad-comment${c.internal ? " is-internal" : ""}"><div class="ui-muted">${escapeHtml(c.author_email)} &middot; ${escapeHtml(relTime(c.created_at) || c.created_at)}${c.internal ? " &middot; <strong>internal note</strong>" : ""}</div><div>${escapeHtml(c.body).replaceAll("\n", "<br>")}</div></div>`).join("") || '<p class="ui-muted">No replies yet.</p>'}</div>
      <form id="comment-form"><label class="ad-field">Reply<textarea name="body" rows="3" maxlength="8000" required placeholder="Write a reply"></textarea></label>
        ${isStaff ? '<label class="ad-check"><input type="checkbox" name="internal"> Internal note (not shown to the requester)</label>' : ""}<div class="ad-actions"><button type="submit" class="ui-btn">Reply</button></div></form>
      ${isStaff ? `<h4>Triage</h4><form id="triage-form" class="ad-form">
        <label class="ad-field">Status<select name="status">${opts(Object.entries(STATUS), t.status)}</select></label>
        <label class="ad-field">Assignee (email)<input name="assignee_email" value="${escapeHtml(t.assignee_email || "")}" placeholder="unassigned"></label>
        ${isAdmin ? `<label class="ad-field">Team<select name="team"><option value="">Unrouted</option>${(st.data.teams || []).map((x) => `<option${x === t.team ? " selected" : ""}>${escapeHtml(x)}</option>`).join("")}</select></label>
        <label class="ad-field">Who is affected<select name="impact">${opts(IMPACT, t.impact || "individual")}</select></label><label class="ad-field">Urgency<select name="severity">${opts(URGENCY, t.severity)}</select></label>` : ""}
        <label class="ad-field">Resolution<textarea name="resolution" rows="2">${escapeHtml(t.resolution || "")}</textarea></label>
        <div class="ad-actions"><button type="submit" class="ui-btn">Save</button><button type="button" class="ui-btn ui-btn-ghost" id="take">Assign to me</button>
          ${isAdmin && st.data.escalation_configured ? '<button type="button" class="ui-btn ui-btn-ghost" id="escalate">Escalate to vendor by email</button>' : ""}</div></form>` : ""}</article>`;
    const refresh = async () => { await load(); paint(); };
    host.querySelector("#sp-back").addEventListener("click", () => { st.sel = ""; st.detail = null; replaceSearch(""); container.querySelector(".ad-inbox").classList.remove("has-detail"); drawList(); drawDetail(); });
    host.querySelectorAll("[data-score]").forEach((b) => b.addEventListener("click", async () => {
      try { st.detail = await api.rateSupportTicket(t.ref, { score: Number(b.dataset.score), comment: (host.querySelector("#csat-comment") || {}).value || null }); flash("Thanks for the feedback.", "success"); await refresh(); } catch (err) { flash(err.message, "error"); }
    }));
    host.querySelector("#comment-form").addEventListener("submit", async (e) => {
      e.preventDefault(); const f = new FormData(e.target);
      try { st.detail = await api.commentSupportTicket(t.ref, { body: f.get("body"), internal: f.get("internal") === "on" }); await refresh(); } catch (err) { flash(err.message, "error"); }
    });
    const triage = host.querySelector("#triage-form");
    if (triage) {
      const save = async (override) => {
        const f = new FormData(triage); const assignee = override !== undefined ? override : (f.get("assignee_email") || "").trim();
        const payload = { status: f.get("status"), resolution: f.get("resolution"), assignee_email: assignee || null, clear_assignee: !assignee };
        if (isAdmin) Object.assign(payload, { team: f.get("team") || "", impact: f.get("impact"), severity: f.get("severity") });
        try { st.detail = await api.updateSupportTicket(t.ref, payload); flash("Ticket updated.", "success"); await refresh(); } catch (err) { flash(err.message, "error"); }
      };
      triage.addEventListener("submit", (e) => { e.preventDefault(); save(); });
      host.querySelector("#take").addEventListener("click", () => save(me.email));
      const esc = host.querySelector("#escalate");
      if (esc) esc.addEventListener("click", async () => {
        try {
          const p = await api.escalateSupportTicket(t.ref, false);
          const ok = await modal({ title: "Send this ticket by email?", confirmLabel: "Send", body: `<p>To <strong>${escapeHtml(p.to)}</strong></p><p>Subject: ${escapeHtml(p.subject)}</p><p class="ui-muted">Only public content leaves your deployment.</p>` });
          if (!ok) return;
          await api.escalateSupportTicket(t.ref, true); flash("Escalated by email.", "success"); await refresh();
        } catch (err) { flash(err.message, "error"); }
      });
    }
  }

  async function runEscalations() {
    try {
      const p = await api.runSlaEscalations(false);
      if (!p.alerts.length) { flash("No new SLA alerts to raise.", "info"); return; }
      const ok = await modal({ title: `Raise ${p.alerts.length} SLA alert(s)?`, confirmLabel: "Raise alerts",
        description: p.smtp_configured ? "" : "SMTP is not configured: the alerts are recorded in-app only.",
        body: `<ul class="ad-plan">${p.alerts.map((x) => `<li><strong>${escapeHtml(x.ref)}</strong> (${escapeHtml(x.level)}) to ${escapeHtml(x.recipients.join(", ") || "nobody")}</li>`).join("")}</ul>` });
      if (!ok) return;
      await api.runSlaEscalations(true); flash(`${p.alerts.length} SLA alert(s) raised.`, "success"); await load(); paint();
    } catch (err) { flash(err.message, "error"); }
  }

  // ------------------------------------------------------------ new ticket
  async function newTicket() {
    const v = await modal({ title: "Open a ticket", wide: true, confirmLabel: "Submit ticket",
      description: "It is routed to a team, given a priority from impact and urgency, and tracked against an SLA.",
      body: `<div class="ad-form"><label class="ad-field">Type<select name="kind">${opts(KINDS, prefillFinding ? "bug" : "question")}</select></label>
        <label class="ad-field">Who is affected<select name="impact">${opts(IMPACT, "individual")}</select></label>
        <label class="ad-field">Urgency<select name="severity">${opts(URGENCY, "normal")}</select></label>
        <p class="ad-prio-preview" id="np-prio" aria-live="polite"></p>
        <label class="ad-field">Related finding (optional)<input name="finding_id" value="${escapeHtml(prefillFinding)}" placeholder="e.g. FIND-12"></label>
        <label class="ad-field">Subject<input name="subject" maxlength="200" required></label>
        <label class="ad-field">What happened, and what did you expect?<textarea name="description" rows="5" maxlength="8000" required placeholder="Include the page or command, the exact error, and what you expected."></textarea></label></div>`,
      validate: (d) => (!d.querySelector("[name=subject]").value.trim() ? "Enter a subject." : !d.querySelector("[name=description]").value.trim() ? "Describe what happened." : ""),
      collect: (d) => { const g = (n) => d.querySelector(`[name=${n}]`).value; const o = { kind: g("kind"), impact: g("impact"), severity: g("severity"), subject: g("subject").trim(), description: g("description").trim() }; if (g("finding_id").trim()) o.finding_id = g("finding_id").trim(); return o; } });
    if (!v) return;
    try { const t = await api.createSupportTicket(v); flash(`Ticket ${t.ref} opened${t.team ? ` and routed to ${t.team}` : ""} as ${t.priority}.`, "success"); window.history.replaceState(null, "", "/support"); st.sel = t.ref; await load(); st.tab = "queue"; paint(); } catch (err) { flash(err.message, "error"); }
  }
  const onNewTicketChange = (e) => {
    const root = e.target.closest && e.target.closest(".sx-modal"); const out = root && root.querySelector("#np-prio"); if (!out) return;
    const p = priorityFor(root.querySelector("[name=impact]").value, root.querySelector("[name=severity]").value, slaPolicy());
    const t = (slaPolicy().targets || {})[p];
    out.innerHTML = `This will be treated as <span class="ad-prio ad-prio-${p}">${p}</span>${t ? ` (first response within ${minutesLabel(t.response_minutes).replace(" left", "")}, resolution within ${minutesLabel(t.resolution_minutes).replace(" left", "")})` : ""}.`;
  };
  document.addEventListener("change", onNewTicketChange);
  const mo = new MutationObserver(() => { const el = document.querySelector("#np-prio"); if (el && !el.textContent) onNewTicketChange({ target: el }); });
  mo.observe(document.body, { childList: true, subtree: true });
  onCleanup(() => { document.removeEventListener("change", onNewTicketChange); mo.disconnect(); });

  // ------------------------------------------------------------ analytics
  async function paintAnalytics(body) {
    body.innerHTML = skeleton("card", 2);
    let a; try { a = await api.supportAnalytics(); } catch (err) { body.innerHTML = `<div class="ad-note ad-note-warn" role="alert">${escapeHtml(err.message)}</div>`; return; }
    if (!alive) return;
    const t = a.totals;
    const teamBars = a.by_team.filter((x) => x.open).slice(0, 8).map((x) => ({ label: x.name, value: x.open, detail: `${x.breached} breached, ${x.at_risk} at risk` }));
    body.innerHTML = `<p class="ui-muted">Scope: ${escapeHtml(a.scope)}</p>
      <div class="ad-kpis">${kpiTile({ label: "SLA compliance", value: a.sla_compliance_pct === null ? "-" : a.sla_compliance_pct, suffix: a.sla_compliance_pct === null ? "" : "%" })}${kpiTile({ label: "Avg first response", value: a.first_response_avg_minutes === null ? "-" : a.first_response_avg_minutes, suffix: a.first_response_avg_minutes === null ? "" : " min" })}
        ${kpiTile({ label: "Mean time to resolve", value: a.mttr_hours === null ? "-" : a.mttr_hours, suffix: a.mttr_hours === null ? "" : " h" })}${kpiTile({ label: "Reopen rate", value: a.reopen_rate_pct === null ? "-" : a.reopen_rate_pct, suffix: a.reopen_rate_pct === null ? "" : "%" })}
        ${kpiTile({ label: "Open", value: t.open })}${kpiTile({ label: "Breached now", value: t.breached_open, tone: t.breached_open ? "bad" : "" })}${kpiTile({ label: "Satisfaction", value: a.csat.average === null ? "-" : `${a.csat.average} / 5`, hint: `${a.csat.responses} rating(s)` })}${kpiTile({ label: "Linked to findings", value: t.linked_to_findings })}</div>
      <div class="ad-charts"><div class="ad-card"><h4>Open tickets by team</h4>${teamBars.length ? barChartSvg(teamBars, { width: 420, height: 210 }) : '<p class="ui-muted">No open tickets.</p>'}</div>
        <div class="ad-card"><h4>Open backlog by age</h4>${barChartSvg(a.ageing.map((x) => ({ label: x.bucket, value: x.count })), { width: 420, height: 210, barColor: "#6d97f7" })}</div>
        <div class="ad-card"><h4>Opened per day (14 days)</h4>${barChartSvg(a.trend.map((d) => ({ label: d.date.slice(5), value: d.created, detail: `${d.created} opened, ${d.resolved} resolved` })), { width: 420, height: 210, barColor: "#3fd0b6" })}</div></div>
      <div class="ad-tablewrap"><table class="ad-table"><caption>By priority</caption><thead><tr><th>Priority</th><th class="num">Tickets</th><th class="num">Open</th><th class="num">Avg first response</th><th class="num">Mean time to resolve</th></tr></thead><tbody>
        ${Object.entries(a.by_priority).map(([p, r]) => `<tr><td>${prio(p)}</td><td class="num">${r.total}</td><td class="num">${r.open}</td><td class="num">${num(r.first_response_minutes, " min")}</td><td class="num">${num(r.mttr_hours, " h")}</td></tr>`).join("")}</tbody></table></div>
      <div class="ad-tablewrap"><table class="ad-table"><caption>By team</caption><thead><tr><th>Team</th><th class="num">Tickets</th><th class="num">Open</th><th class="num">Breached</th><th class="num">At risk</th><th class="num">Avg resolve</th><th class="num">SLA met</th></tr></thead><tbody>
        ${a.by_team.map((r) => `<tr><td>${escapeHtml(r.name)}</td><td class="num">${r.total}</td><td class="num">${r.open}</td><td class="num">${r.breached}</td><td class="num">${r.at_risk}</td><td class="num">${num(r.avg_resolution_hours, " h")}</td><td class="num">${num(r.sla_compliance_pct, "%")}</td></tr>`).join("")}</tbody></table></div>
      <div class="ad-tablewrap"><table class="ad-table"><caption>Open work by assignee</caption><thead><tr><th>Assignee</th><th class="num">Open</th><th class="num">Breached</th><th class="num">At risk</th></tr></thead><tbody>
        ${a.by_assignee.map((r) => `<tr><td>${escapeHtml(r.name)}</td><td class="num">${r.open}</td><td class="num">${r.breached}</td><td class="num">${r.at_risk}</td></tr>`).join("") || '<tr><td colspan="4" class="ui-muted">No open tickets.</td></tr>'}</tbody></table></div>`;
  }

  // ------------------------------------------------------------ policy
  function paintPolicy(body) {
    const pol = slaPolicy(); const matrix = priorityMatrix(pol); const rules = (st.policy && st.policy.routing && (st.policy.routing.rules || st.policy.routing)) || [];
    const targets = pol.targets || {};
    body.innerHTML = `<div class="ad-split ad-split-wide"><section class="ad-card"><h3>How priority is set</h3>
        <p class="ui-muted">Priority is the impact multiplied by the urgency, compared with fixed thresholds. The clock starts when the ticket is opened; the resolution clock pauses while the ticket waits on the requester.</p>
        <div class="ad-tablewrap"><table class="ad-table ad-pmatrix"><caption class="ui-sr">Priority by impact and urgency</caption><thead><tr><th scope="col">Impact \\ Urgency</th>${URGENCIES.map((u) => `<th scope="col">${u}</th>`).join("")}</tr></thead><tbody>
          ${matrix.map((r) => `<tr><th scope="row">${escapeHtml(r.impact)}</th>${r.cells.map((c) => `<td>${prio(c.priority)}</td>`).join("")}</tr>`).join("")}</tbody></table></div></section>
      <section class="ad-card"><h3>SLA targets</h3><div class="ad-tablewrap"><table class="ad-table"><caption class="ui-sr">SLA targets</caption><thead><tr><th>Priority</th><th class="num">First response</th><th class="num">Resolution</th></tr></thead><tbody>
        ${Object.entries(targets).map(([p, t]) => `<tr><td>${prio(p)}</td><td class="num">${minutesLabel(t.response_minutes).replace(" left", "")}</td><td class="num">${minutesLabel(t.resolution_minutes).replace(" left", "")}</td></tr>`).join("") || '<tr><td colspan="3" class="ui-muted">Targets are not available.</td></tr>'}</tbody></table></div>
        <p class="ui-muted">Clocks run on calendar time; business-hours calendars are not built.</p></section></div>
      <section class="ad-card"><h3>Routing rules</h3><p class="ui-muted">Checked top to bottom; the first match wins. A rule only routes to a team that exists on <a href="/admin/people" data-link>People</a>; otherwise the next rule is tried, then the default team.</p>
        ${Array.isArray(rules) && rules.length ? `<ol class="ad-rules">${rules.map((r) => `<li><strong>${escapeHtml(r.name || "Rule")}</strong> &rarr; <span class="ad-pill">${escapeHtml(r.team || "no team")}</span><div class="ui-muted">${[r.kinds && r.kinds.length ? `types: ${r.kinds.join(", ")}` : "", r.keywords && r.keywords.length ? `keywords: ${r.keywords.join(", ")}` : "", r.min_priority ? `at least ${r.min_priority}` : ""].filter(Boolean).map(escapeHtml).join(" &middot; ") || "matches everything"}</div></li>`).join("")}</ol>` : '<p class="ui-muted">No routing rules are configured: every ticket waits for an administrator to triage it.</p>'}</section>
      ${helpCards()}`;
  }

  // The live data: events refresh the list and keep the open ticket in step.
  autoRefresh(async () => { try { await load(); if (alive && st.tab === "queue") { drawList(); const age = container.querySelector("#sp-age [data-age-ts]"); touchDataAge(age, loadedAt); } } catch { /* the next refresh will try again */ } }, { every: 30000 });
  pageActions([{ label: "Support: new ticket", icon: "support", run: newTicket }, { label: "Support: show analytics", icon: "support", run: () => { st.tab = "analytics"; paint(); } }]);
  paint();
  void IMPACTS; void isActive;
}

function helpCardsTop() { return ""; }
function helpCards() {
  return `<section class="ad-card ad-help"><h3>Before you open a ticket</h3><ul>
    <li><a href="/ask" data-link>Ask Quanta</a>: searches this app's How-To content live, free. It is not a chatbot and never guesses.</li>
    <li><a href="/faq" data-link>FAQ</a>: direct answers about what this does and does not do.</li>
    <li><span class="doc-ref">User &amp; Operations Guide</span>: how-to answers for every real workflow.</li>
    <li><strong>A security issue in Quanta itself:</strong> do not file a ticket. See <code>SECURITY.md</code> for the private disclosure contact.</li></ul>
    <h4>Known limitations</h4><ul><li>Reads stay open by default even though real login exists. Set <code>QUANTA_REQUIRE_LOGIN_FOR_READS=true</code> and do not expose Quanta beyond a trusted network without it.</li>
    <li>Record stores live in a single local database; SLA clocks run on calendar time.</li><li>The tenant switcher is a UI-only demo, not real tenant isolation.</li>
    <li>Vendor connectors are built to public API docs and tested against simulated responses, not yet against a live vendor tenant.</li></ul></section>`;
}
