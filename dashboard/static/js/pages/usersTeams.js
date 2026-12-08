// People (Users & Teams): the administrator's directory of accounts, roles and teams. A searchable directory with role and team facets, bulk actions with a
// plan shown before anything is sent, an invite flow with an effective-access preview, per-person detail in a drawer, the team records, and the auto-routing rule.
// Same API calls as before (listUsers, createUser, setUserRole, setUserTeam, teams, createTeam, updateTeam, deleteTeam, autoAssign); nothing here changes how
// sign-in, sessions or roles are enforced. The server is the boundary; "effective access" is explanatory text, not a second set of rules.
//
// A user's team is the field the server enforces to scope Queue, Assets, Exceptions, Remediation Approvals and Assignments to that team's findings
// (dashboard/app.py _scope_to_team) - leave it blank for organisation-wide access.
import { api } from "../api.js";
import { escapeHtml, flash } from "../dom.js";
import { getCurrentUser } from "../auth.js";
import { onCleanup, openDrawer, emptyState, mountCounters, kpiTile, debounce } from "../ui.js";
import { modal, avatar, copyText } from "../sxKit.js";
import { selectableTable, tabBar, wireTabBar, pageHead, pageActions, replaceSearch, skeletonPage } from "../mxKit.js";
import { icon } from "../icons.js";
import {
  ROLES, NO_TEAM, peopleFacets, filterPeople, effectiveAccess, planBulk, validateInvite, passwordStrength, generatePassword,
} from "../adminLogic.js";

export const title = "Users & Teams";

const rand = (n) => { const a = new Uint32Array(1); window.crypto.getRandomValues(a); return a[0] % n; };
const teamOptions = (teams, selected, blank = "(no team - organisation-wide)") =>
  `<option value="">${escapeHtml(blank)}</option>` + teams.map((t) => `<option value="${escapeHtml(t.name)}"${t.name === selected ? " selected" : ""}>${escapeHtml(t.name)}</option>`).join("");
const userOptions = (users, selected, blank = "(no manager)") =>
  `<option value="">${escapeHtml(blank)}</option>` + users.map((u) => `<option value="${escapeHtml(u.email)}"${u.email === selected ? " selected" : ""}>${escapeHtml(u.name)} (${escapeHtml(u.email)})</option>`).join("");

function accessHtml(user) {
  const a = effectiveAccess(user);
  return `<div class="ad-access" aria-live="polite"><p><strong>${escapeHtml(a.scope)}.</strong> ${escapeHtml(a.summary)}</p>
    <div class="ad-access-cols"><div><h4>Can</h4><ul>${a.can.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul></div>
    ${a.cannot.length ? `<div><h4>Cannot</h4><ul class="ad-no">${a.cannot.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul></div>` : ""}</div></div>`;
}

export async function render(container) {
  const me = await getCurrentUser(true);
  if (!me) {
    window.history.pushState({}, "", "/login?redirect=/admin/people");
    window.dispatchEvent(new PopStateEvent("popstate"));
    return;
  }
  if (me.role !== "admin") {
    container.innerHTML = `<div class="ad-note ad-note-warn" role="note"><strong>Administrators only.</strong> This page manages accounts, roles and team ownership for everyone.
      You are signed in as <strong>${escapeHtml(me.email)}</strong> (role: ${escapeHtml(me.role)}). You can still see your own work under <a href="/assignments" data-link>Assignments</a>
      and review what your role allows on <a href="/profile" data-link>your profile</a>.</div>`;
    return;
  }

  container.innerHTML = skeletonPage(4);
  const q0 = new URLSearchParams(window.location.search);
  const state = { users: [], teams: [], workload: new Map(), teamLoad: new Map(), tab: ["directory", "teams", "routing"].includes(q0.get("tab")) ? q0.get("tab") : "directory",
    q: q0.get("q") || "", role: q0.get("role") || "", team: q0.get("team") || "", sort: { key: "name", dir: "asc" }, selected: new Set() };
  let table = null;
  let alive = true;
  onCleanup(() => { alive = false; });

  async function load() {
    const [{ users }, { teams }, analytics] = await Promise.all([api.listUsers(), api.teams(), api.ownershipAnalytics().catch(() => null)]);
    if (!alive) return;
    state.users = users; state.teams = teams;
    state.workload = new Map(((analytics && analytics.by_user) || []).map((u) => [u.email, u]));
    state.teamLoad = new Map(((analytics && analytics.by_team) || []).map((t) => [t.name, t]));
    state.selected = new Set([...state.selected].filter((e) => users.some((u) => u.email === e)));
  }
  try { await load(); } catch (err) {
    container.innerHTML = `<div class="ad-note ad-note-warn" role="alert">Could not load people: ${escapeHtml(err.message)}</div>`;
    return;
  }

  const act = async (fn, okMsg) => {
    try { await fn(); if (okMsg) flash(okMsg, "success"); await load(); paint(); return true; } catch (err) { flash(err.message, "error"); return false; }
  };

  // ------------------------------------------------------------ shell and tabs
  function paint() {
    if (!alive) return;
    if (table) { table.destroy(); table = null; }
    const admins = state.users.filter((u) => u.role === "admin").length;
    const noTeam = state.users.filter((u) => !u.team && u.role !== "admin").length;
    const noMgr = state.teams.filter((t) => !t.manager_email).length;
    container.innerHTML = `
      ${pageHead({ title: "People", sub: "Who can sign in, what they can do, and which team each person belongs to. The admin side of Assignments and Ownership Analytics.", rightHtml: `<button type="button" class="ui-btn" id="ad-invite">${icon("users", 15)} Invite person</button>` })}
      <div class="ad-kpis">
        ${kpiTile({ label: "Accounts", value: state.users.length, hint: `${admins} administrator(s)` })}
        ${kpiTile({ label: "Administrators", value: admins, tone: admins === 1 ? "warn" : "", hint: admins === 1 ? "Only one administrator: if that account is lost nobody can administer Quanta." : "Accounts with the admin role." })}
        ${kpiTile({ label: "People with no team", value: noTeam, tone: noTeam ? "warn" : "", hint: "Non-admin accounts with no team see everything. Assign a team to narrow what they see." })}
        ${kpiTile({ label: "Teams without a manager", value: noMgr, tone: noMgr ? "warn" : "", hint: "A team manager may update the status of work assigned to the team." })}
      </div>
      ${tabBar("People sections", [{ id: "directory", label: "Directory", count: state.users.length }, { id: "teams", label: "Teams", count: state.teams.length }, { id: "routing", label: "Auto-routing" }], state.tab)}
      <div id="ad-tab"></div>`;
    mountCounters(container);
    wireTabBar(container.querySelector(".mx-tabs"), (id) => { state.tab = id; replaceSearch(id === "directory" ? "" : `?tab=${id}`); paint(); });
    container.querySelector("#ad-invite").addEventListener("click", invite);
    const host = container.querySelector("#ad-tab");
    if (state.tab === "teams") paintTeams(host); else if (state.tab === "routing") paintRouting(host); else paintDirectory(host);
  }

  // ------------------------------------------------------------ directory
  const rowsNow = () => {
    const base = filterPeople(state.users, { q: state.q, role: state.role, team: state.team }).map((u) => ({ ...u, w: state.workload.get(u.email) || {} }));
    const k = state.sort.key; const dir = state.sort.dir === "asc" ? 1 : -1;
    const val = (r) => (k === "name" ? (r.name || r.email).toLowerCase() : k === "role" ? r.role : k === "team" ? (r.team || "~").toLowerCase() : Number(r.w[k] || 0));
    return base.sort((a, b) => (val(a) < val(b) ? -1 : val(a) > val(b) ? 1 : 0) * dir);
  };
  function paintDirectory(host) {
    const f = peopleFacets(state.users);
    const chip = (kind, value, label, n) => `<button type="button" class="ad-facet" data-facet="${kind}" data-value="${escapeHtml(value)}" aria-pressed="${state[kind] === value}"><span>${escapeHtml(label)}</span><b>${n}</b></button>`;
    host.innerHTML = `<div class="ad-split">
      <aside class="ad-facets" aria-label="Filters">
        <div class="ad-facet-group"><h3>Role</h3>${chip("role", "", "Everyone", state.users.length)}${ROLES.map((r) => chip("role", r, r === "admin" ? "Administrators" : "Users", f.roles[r] || 0)).join("")}</div>
        <div class="ad-facet-group"><h3>Team</h3>${chip("team", "", "Any team", state.users.length)}${Object.entries(f.teams).sort((a, b) => b[1] - a[1]).map(([t, n]) => chip("team", t, t, n)).join("")}</div>
      </aside>
      <div class="ad-main">
        <div class="ad-bar"><label class="ad-search"><span class="ui-sr">Search people</span>${icon("search", 15)}<input type="search" id="ad-q" placeholder="Search name, email or team" value="${escapeHtml(state.q)}" autocomplete="off"></label>
          <span class="ui-muted" id="ad-count" role="status"></span></div>
        <div class="ad-bulk" id="ad-bulk" hidden></div>
        <div id="ad-table"></div>
      </div></div>`;
    host.querySelector("#ad-q").addEventListener("input", debounce((e) => { state.q = e.target.value; syncUrl(); refreshTable(); }, 150));
    host.querySelector(".ad-facets").addEventListener("click", (e) => {
      const b = e.target.closest("[data-facet]"); if (!b) return;
      const kind = b.dataset.facet; state[kind] = state[kind] === b.dataset.value ? "" : b.dataset.value;
      syncUrl(); paintDirectory(host);
    });
    table = selectableTable(host.querySelector("#ad-table"), {
      rows: rowsNow(), rowKey: (r) => r.email, selectable: true, selected: state.selected, rowHeight: 56, maxHeight: 640, caption: "People", csvName: "quanta-people", storageKey: "people",
      sort: state.sort, onSort: (k) => { state.sort = { key: k, dir: state.sort.key === k && state.sort.dir === "asc" ? "desc" : "asc" }; refreshTable(); table.setSort(state.sort); },
      onSelection: (set) => { state.selected = set; drawBulk(); },
      onOpen: (r) => openPerson(r.email),
      emptyHtml: emptyState({ title: "No one matches", body: state.users.length ? "Clear a filter or search for a different name." : "There are no accounts yet. Invite the first person.", actionLabel: "", actionHref: "" }),
      columns: [
        { key: "person", label: "Person", sortKey: "name", render: (r) => `<span class="ad-person">${avatar(r.email, { size: 30 })}<span><strong>${escapeHtml(r.name || r.email)}</strong><small>${escapeHtml(r.email)}</small></span></span>`, csv: (r) => `${r.name} <${r.email}>` },
        { key: "role", label: "Role", sortKey: "role", width: 110, render: (r) => `<span class="ad-pill ad-pill-${r.role === "admin" ? "admin" : "user"}">${escapeHtml(r.role)}</span>`, csv: (r) => r.role },
        { key: "team", label: "Team", sortKey: "team", width: 200, render: (r) => (r.team ? escapeHtml(r.team) : '<span class="ui-muted">none (organisation-wide)</span>'), csv: (r) => r.team || "" },
        { key: "open", label: "Open", sortKey: "open", width: 84, align: "right", render: (r) => (r.w.open || 0).toLocaleString(), csv: (r) => r.w.open || 0 },
        { key: "critical", label: "Critical", sortKey: "critical", width: 100, align: "right", render: (r) => (r.w.critical ? `<span class="ad-pill ad-pill-bad">${r.w.critical.toLocaleString()}</span>` : "0"), csv: (r) => r.w.critical || 0 },
        { key: "breached", label: "Breached", sortKey: "breached", width: 110, align: "right", render: (r) => (r.w.breached ? `<span class="ad-pill ad-pill-bad">${r.w.breached.toLocaleString()}</span>` : "0"), csv: (r) => r.w.breached || 0 },
        { key: "in_progress", label: "In progress", sortKey: "in_progress", width: 120, align: "right", hidden: true, render: (r) => (r.w.in_progress || 0).toLocaleString(), csv: (r) => r.w.in_progress || 0 },
      ],
    });
    refreshTable(); drawBulk();
  }
  function syncUrl() {
    const p = new URLSearchParams();
    if (state.q) p.set("q", state.q); if (state.role) p.set("role", state.role); if (state.team) p.set("team", state.team);
    replaceSearch(p.toString() ? `?${p}` : "");
  }
  function refreshTable() {
    const rows = rowsNow();
    if (table) table.setRows(rows);
    const c = container.querySelector("#ad-count"); if (c) c.textContent = `${rows.length} of ${state.users.length} people`;
  }
  function drawBulk() {
    const bar = container.querySelector("#ad-bulk"); if (!bar) return;
    const n = state.selected.size;
    bar.hidden = !n;
    if (!n) { bar.innerHTML = ""; return; }
    bar.innerHTML = `<strong>${n} selected</strong>
      <button type="button" class="ui-btn ui-btn-ghost" data-bulk="team">Set team</button>
      <button type="button" class="ui-btn ui-btn-ghost" data-bulk="role">Change role</button>
      <button type="button" class="ui-btn ui-btn-ghost" data-bulk="clear-team">Clear team</button>
      <button type="button" class="ui-btn ui-btn-ghost" data-bulk="none">Clear selection</button>`;
    bar.onclick = (e) => { const b = e.target.closest("[data-bulk]"); if (b) bulk(b.dataset.bulk); };
  }

  async function bulk(kind) {
    if (kind === "none") { table.clearSelection(); return; }
    const emails = [...state.selected];
    let action = "team"; let value = "";
    if (kind === "role") {
      const r = await modal({ title: `Change role for ${emails.length} people`, confirmLabel: "Preview", body: `<label class="ad-field">New role<select name="role">${ROLES.map((x) => `<option>${x}</option>`).join("")}</select></label>`, collect: (d) => d.querySelector("[name=role]").value });
      if (!r) return; action = "role"; value = r;
    } else if (kind === "team") {
      const r = await modal({ title: `Set team for ${emails.length} people`, confirmLabel: "Preview", body: `<label class="ad-field">Team<select name="team">${teamOptions(state.teams, "", "(choose a team)")}</select></label>`, validate: (d) => (d.querySelector("[name=team]").value ? "" : "Choose a team."), collect: (d) => d.querySelector("[name=team]").value });
      if (!r) return; value = r;
    } else if (kind === "clear-team") { value = ""; }
    const plan = planBulk(state.users, emails, action, value, me.email);
    const list = (items, fn) => (items.length ? `<ul class="ad-plan">${items.map(fn).join("")}</ul>` : "");
    const ok = await modal({
      title: "Review the change", danger: action === "role" && value === "user", confirmLabel: plan.apply.length ? `Apply to ${plan.apply.length}` : "Nothing to apply", hideConfirm: !plan.apply.length,
      description: "Nothing has been sent yet. Each change is a separate request; the server may still refuse one.",
      body: `${plan.apply.length ? `<h4>Will change (${plan.apply.length})</h4>${list(plan.apply, (a) => `<li><strong>${escapeHtml(a.email)}</strong>: ${escapeHtml(String(a.from ?? "none"))} &rarr; ${escapeHtml(String(a.to ?? "none"))}</li>`)}` : ""}
        ${plan.skip.length ? `<h4>Skipped (${plan.skip.length})</h4>${list(plan.skip, (s) => `<li>${escapeHtml(s.email)}: ${escapeHtml(s.reason)}</li>`)}` : ""}`,
    });
    if (!ok) return;
    let done = 0; const failed = [];
    for (const a of plan.apply) {
      try { if (action === "role") await api.setUserRole(a.email, a.to); else await api.setUserTeam(a.email, a.to || ""); done += 1; } catch (err) { failed.push(`${a.email}: ${err.message}`); }
    }
    flash(`${done} updated${failed.length ? `, ${failed.length} failed (${failed[0]})` : ""}.`, failed.length ? "error" : "success");
    state.selected = new Set();
    await load(); paint();
  }

  // ------------------------------------------------------------ one person
  function openPerson(email) {
    const u = state.users.find((x) => x.email === email); if (!u) return;
    const w = state.workload.get(email) || {};
    const d = openDrawer({ title: u.name || u.email, width: 520, html: `
      <div class="ad-person ad-person-lg">${avatar(u.email, { size: 44 })}<span><strong>${escapeHtml(u.name || u.email)}</strong><small>${escapeHtml(u.email)}</small></span></div>
      <dl class="ad-dl"><dt>Open findings</dt><dd>${(w.open || 0).toLocaleString()}</dd><dt>Critical</dt><dd>${(w.critical || 0).toLocaleString()}</dd><dt>Breaching SLA</dt><dd>${(w.breached || 0).toLocaleString()}</dd><dt>In progress</dt><dd>${(w.in_progress || 0).toLocaleString()}</dd></dl>
      <form class="ad-form" id="ad-person-form">
        <label class="ad-field">Role<select name="role">${ROLES.map((r) => `<option${r === u.role ? " selected" : ""}>${r}</option>`).join("")}</select></label>
        <label class="ad-field">Team<select name="team">${teamOptions(state.teams, u.team)}</select></label>
        <div class="ad-actions"><button type="submit" class="ui-btn">Review and save</button></div>
      </form>
      <h3>Effective access</h3><div id="ad-eff">${accessHtml(u)}</div>
      <p class="ad-note" role="note">Quanta has no account-disable switch: a session is a signed cookie and sign-in is checked against the account's password. To limit someone, remove their admin role and give them a team. To remove an account entirely, use your database tooling.</p>
      <p><a href="/assignments" data-link>Open their assignments</a></p>` });
    const form = d.body.querySelector("#ad-person-form");
    form.addEventListener("change", () => { d.body.querySelector("#ad-eff").innerHTML = accessHtml({ ...u, role: form.role.value, team: form.team.value || null }); });
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const role = form.role.value; const team = form.team.value || null;
      const changes = [];
      if (role !== u.role) changes.push(`Role: ${u.role} to ${role}`);
      if ((team || null) !== (u.team || null)) changes.push(`Team: ${u.team || "none"} to ${team || "none"}`);
      if (!changes.length) { flash("Nothing changed.", "info"); return; }
      const plan = role !== u.role ? planBulk(state.users, [email], "role", role, me.email) : { apply: [1], skip: [] };
      if (!plan.apply.length) { flash(plan.skip[0].reason, "error"); return; }
      const ok = await modal({ title: `Save changes for ${u.email}?`, confirmLabel: "Save", danger: role === "user" && u.role === "admin", body: `<ul class="ad-plan">${changes.map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ul>${accessHtml({ ...u, role, team })}` });
      if (!ok) return;
      d.close();
      await act(async () => {
        if (role !== u.role) await api.setUserRole(email, role);
        if ((team || null) !== (u.team || null)) await api.setUserTeam(email, team || "");
      }, `${u.email} updated.`);
    });
  }

  // ------------------------------------------------------------ invite
  async function invite() {
    const result = await modal({
      title: "Invite a person", wide: true, confirmLabel: "Create account",
      description: "This creates a local account. Share the password through a channel you trust; ask them to change it on their profile page. For a real deployment prefer single sign-on.",
      body: `<div class="ad-invite"><div class="ad-form">
        <label class="ad-field">Email<input type="email" name="email" autocomplete="off" required></label>
        <label class="ad-field">Name<input type="text" name="name" autocomplete="off" required></label>
        <label class="ad-field">Role<select name="role">${ROLES.map((r) => `<option>${r}</option>`).join("")}</select></label>
        <label class="ad-field">Team<select name="team">${teamOptions(state.teams, "")}</select></label>
        <label class="ad-field">Password (at least 8 characters)<span class="ad-pw"><input type="password" name="password" autocomplete="new-password" minlength="8" required><button type="button" class="ui-btn ui-btn-ghost" data-pw="show" aria-pressed="false">Show</button><button type="button" class="ui-btn ui-btn-ghost" data-pw="gen">Generate</button></span>
          <span class="ad-strength" id="ad-strength" aria-live="polite"></span></label></div>
        <div><h4>Effective access</h4><div id="ad-inv-eff"></div></div></div>`,
      validate: (d) => { const errs = validateInvite(read(d), state.users); return Object.values(errs)[0] || ""; },
      collect: (d) => read(d),
    });
    if (!result) return;
    try {
      await api.createUser({ email: result.email.trim(), password: result.password, name: result.name.trim(), role: result.role, team: result.team || null });
      await load(); paint();
      await modal({ title: "Account created", hideConfirm: true, cancelLabel: "Done", description: "Shown once. Quanta stores only a hash, so this cannot be shown again.",
        body: `<p><strong>${escapeHtml(result.email)}</strong> can now sign in.</p><p class="ad-secret"><code id="ad-secret">${escapeHtml(result.password)}</code> <button type="button" class="ui-btn ui-btn-ghost" id="ad-copy-secret">Copy password</button></p>`, });
    } catch (err) { flash(err.message, "error"); }
    function read(d) { const g = (n) => d.querySelector(`[name=${n}]`).value; return { email: g("email"), name: g("name"), role: g("role"), team: g("team"), password: g("password") }; }
  }
  // The invite modal is built by sxKit.modal; its inner behaviour (generate, show, strength, access preview) is wired by delegation on the document while it is open.
  const onInviteInput = (e) => {
    const d = e.target.closest && e.target.closest(".ad-invite"); if (!d) return;
    const root = d.closest(".sx-modal");
    const g = (n) => root.querySelector(`[name=${n}]`);
    root.querySelector("#ad-inv-eff").innerHTML = accessHtml({ role: g("role").value, team: g("team").value || null });
    const s = passwordStrength(g("password").value);
    root.querySelector("#ad-strength").textContent = g("password").value ? `Strength: ${s.label}` : "";
  };
  const onInviteClick = (e) => {
    const b = e.target.closest && e.target.closest("[data-pw]"); if (b) {
      const root = b.closest(".sx-modal"); const pw = root.querySelector("[name=password]");
      if (b.dataset.pw === "gen") { pw.value = generatePassword(rand); pw.type = "text"; root.querySelector("[data-pw=show]").setAttribute("aria-pressed", "true"); root.querySelector("[data-pw=show]").textContent = "Hide"; onInviteInput({ target: pw }); }
      else { const show = pw.type === "password"; pw.type = show ? "text" : "password"; b.setAttribute("aria-pressed", String(show)); b.textContent = show ? "Hide" : "Show"; }
    }
    if (e.target.closest && e.target.closest("#ad-copy-secret")) copyText(document.getElementById("ad-secret").textContent, "Password copied");
  };
  document.addEventListener("input", onInviteInput); document.addEventListener("change", onInviteInput); document.addEventListener("click", onInviteClick);
  onCleanup(() => { document.removeEventListener("input", onInviteInput); document.removeEventListener("change", onInviteInput); document.removeEventListener("click", onInviteClick); });
  // Initial access preview when the invite dialog opens.
  const mo = new MutationObserver(() => { const el = document.querySelector(".ad-invite #ad-inv-eff"); if (el && !el.innerHTML) onInviteInput({ target: el }); });
  mo.observe(document.body, { childList: true, subtree: true });
  onCleanup(() => mo.disconnect());

  // ------------------------------------------------------------ teams
  function paintTeams(host) {
    const rows = state.teams.map((t) => {
      const load = state.teamLoad.get(t.name);
      return `<tr data-team="${escapeHtml(t.name)}">
        <td><strong>${escapeHtml(t.name)}</strong>${t.explicit ? "" : ' <span class="ad-pill">implied</span>'}</td>
        <td>${t.explicit ? `<input type="text" aria-label="Description for ${escapeHtml(t.name)}" data-desc value="${escapeHtml(t.description || "")}" maxlength="200" placeholder="What this team owns">` : '<span class="ui-muted">Exists only as a name on users or assets</span>'}</td>
        <td>${t.explicit ? `<select aria-label="Manager for ${escapeHtml(t.name)}" data-mgr>${userOptions(state.users, t.manager_email)}</select>` : '<span class="ui-muted">-</span>'}</td>
        <td class="num">${t.members}</td>
        <td class="num">${load ? load.open.toLocaleString() : "-"}${load && load.breached ? ` <span class="ad-pill ad-pill-bad" title="Open findings breaching SLA">${load.breached.toLocaleString()}</span>` : ""}</td>
        <td class="num">${t.open_assignments}</td>
        <td class="ad-row-actions">${t.explicit ? `<button type="button" class="ui-btn ui-btn-ghost" data-save>Save</button><button type="button" class="ui-btn ui-btn-ghost ad-danger" data-del>Delete</button>` : `<button type="button" class="ui-btn ui-btn-ghost" data-formalize>Formalize</button>`}</td></tr>`;
    }).join("");
    host.innerHTML = `<div class="ad-bar"><p class="ui-muted ad-grow">A team is an assignment group: findings can be routed to it and its manager may update the status of its work. <em>Implied</em> teams exist only as a name on a user or asset; Formalize gives one a description and a manager. A team with members or open assignments cannot be deleted.</p>
        <button type="button" class="ui-btn" id="ad-add-team">Add team</button></div>
      ${state.teams.length ? `<div class="ad-tablewrap" role="region" aria-label="Teams" tabindex="0"><table class="ad-table"><caption class="ui-sr">Teams</caption><thead><tr><th>Team</th><th>Description</th><th>Manager</th><th class="num">Members</th><th class="num">Open findings</th><th class="num">Open assignments</th><th><span class="ui-sr">Actions</span></th></tr></thead><tbody>${rows}</tbody></table></div>`
        : emptyState({ title: "No teams yet", body: "Add a team, or give people a team name and formalize it here." })}`;
    host.querySelector("#ad-add-team").addEventListener("click", addTeam);
    host.addEventListener("click", async (e) => {
      const tr = e.target.closest("tr[data-team]"); if (!tr) return;
      const name = tr.dataset.team;
      if (e.target.closest("[data-save]")) return act(() => api.updateTeam(name, { description: tr.querySelector("[data-desc]").value.trim() || null, manager_email: tr.querySelector("[data-mgr]").value || null }), `Team ${name} saved.`);
      if (e.target.closest("[data-formalize]")) return act(() => api.createTeam({ name }), `Team ${name} formalized. Add a manager and description.`);
      if (e.target.closest("[data-del]")) {
        const ok = await modal({ title: `Delete team ${name}?`, danger: true, confirmLabel: "Delete team", body: "<p>This only removes the team record. People and assets that carry the name keep it (it becomes an implied team).</p>" });
        if (ok) act(() => api.deleteTeam(name), `Team ${name} deleted.`);
      }
    });
  }
  async function addTeam() {
    const v = await modal({ title: "Add a team", confirmLabel: "Add team",
      body: `<div class="ad-form"><label class="ad-field">Team name<input name="name" maxlength="60" required placeholder="e.g. Platform Engineering"></label>
        <label class="ad-field">Description<input name="description" maxlength="200" placeholder="What this team owns"></label>
        <label class="ad-field">Manager<select name="manager_email">${userOptions(state.users, "")}</select></label></div>`,
      validate: (d) => (d.querySelector("[name=name]").value.trim() ? "" : "Enter a team name."),
      collect: (d) => ({ name: d.querySelector("[name=name]").value.trim(), description: d.querySelector("[name=description]").value.trim() || null, manager_email: d.querySelector("[name=manager_email]").value || null }) });
    if (v) act(() => api.createTeam(v), `Team ${v.name} created.`);
  }

  // ------------------------------------------------------------ auto-routing
  function paintRouting(host) {
    host.innerHTML = `<section class="ad-card"><h3>Auto-routing rule</h3>
      <p class="ui-muted">Every finding is scanned against an asset, and every asset can have an owning team (Asset Inventory or Asset Policy). This rule sends each <strong>still-unassigned</strong> finding to the team that owns its asset, the way an ITSM assignment rule routes a new ticket to a group. It only fills gaps: it never overwrites an assignment, and findings whose asset has no team are left for you to triage.</p>
      <div id="route-result" class="ad-note" hidden role="status"></div>
      <div class="ad-actions"><button type="button" class="ui-btn ui-btn-ghost" id="route-preview">Preview what would be routed</button><button type="button" class="ui-btn" id="route-apply" hidden>Apply routing</button></div></section>`;
    host.querySelector("#route-preview").addEventListener("click", async () => {
      try {
        const p = await api.autoAssign(false);
        const out = host.querySelector("#route-result"); out.hidden = false;
        out.innerHTML = p.would_assign
          ? `<strong>${p.would_assign.toLocaleString()}</strong> finding(s) would be routed to their asset owner's team. ${p.already_assigned.toLocaleString()} already assigned stay untouched; ${p.skipped_no_team.toLocaleString()} have no asset team and are skipped.`
          : `Nothing to route: ${p.already_assigned.toLocaleString()} already assigned, ${p.skipped_no_team.toLocaleString()} have no asset team.`;
        host.querySelector("#route-apply").hidden = !p.would_assign;
      } catch (err) { flash(err.message, "error"); }
    });
    host.querySelector("#route-apply").addEventListener("click", async () => {
      const ok = await modal({ title: "Route unassigned findings?", confirmLabel: "Apply routing", body: "<p>Every unassigned finding goes to its asset owner's team. Existing assignments are never changed.</p>" });
      if (!ok) return;
      try { const r = await api.autoAssign(true); flash(`${r.assigned.toLocaleString()} finding(s) routed to their teams.`, "success"); await load(); paint(); } catch (err) { flash(err.message, "error"); }
    });
  }

  pageActions([
    { label: "People: invite a person", icon: "users", run: invite },
    { label: "People: show teams", icon: "users", run: () => { state.tab = "teams"; paint(); } },
    { label: "People: show directory", icon: "users", run: () => { state.tab = "directory"; paint(); } },
  ]);
  paint();
  void NO_TEAM;
}
