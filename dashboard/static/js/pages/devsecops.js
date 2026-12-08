// DevSecOps: the controls a secure delivery pipeline is expected to have, what to do for each, and where each repository stands, as a matrix (controls down,
// repositories across) with an evidence chip in each cell. Evidenced and failing come from scans and pipeline checks uploaded to Quanta (a clean scan counts);
// controls Quanta cannot see wait for a person to record their state. Filter by stage, framework or status, open a control for the how-to and CI snippets, add your own
// controls, map a policy document onto the library, and work the remediation factory as a board. Same API calls as before; every prompt is now a dialog.
import { api } from "../api.js";
import { kpiTile, toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, touchDataAge, mountCounters, openDrawer, debounce } from "../ui.js";
import { modal, copyText, liveBadge } from "../sxKit.js";
import { selectableTable, tabBar, wireTabBar, autoRefresh, pageActions, skeletonPage, replaceSearch, wireCopy, popover, meter } from "../mxKit.js";
import { esc, badge, sevBadge, panel, pills, wirePills, codeBlock, options } from "../asKit.js";
import {
  CONTROL_STATUS, STATUS_ORDER, controlFrameworks, filterControls, statusCounts, pickRepos, matrixRows, CONTROL_STATES, FACTORY_LANES, FACTORY_LABEL, factoryGroups, SETTABLE_STATES,
  validPrUrl, evidenceText, customControlBody, customControlProblems, FRAMEWORK_FAMILIES, pct,
} from "../appsecLogic.js";

export const title = "DevSecOps";

const TABS = [["library", "Control library"], ["custom", "Our own controls"], ["policy", "Policy check"], ["queue", "Code fix queue"]];
const NOTE = "The controls a secure delivery pipeline is expected to have, what to do for each, and where each repository stands. Evidenced and failing come from scans and pipeline checks uploaded to Quanta (a clean scan counts); controls Quanta cannot see wait for someone to record their state.";
const SNIPPET_NOTE = "Snippets are starting points: pin every action to a commit SHA you have reviewed and check each tool's current documentation.";
const STATE_TONE = { queued: "neutral", "in-progress": "warn", "pr-opened": "high", merged: "warn", "wont-fix": "neutral", "merged-still-reported": "critical", "resolved-in-latest-scan": "good" };

export async function render(container) {
  let admin = false;
  try { admin = ((await api.authMe()).user || {}).role === "admin"; } catch { admin = false; }
  const qs = new URLSearchParams(window.location.search);
  const S = {
    tab: TABS.some(([k]) => k === qs.get("tab")) ? qs.get("tab") : "library", ov: null, repos: [], details: {}, loadedAt: Date.now(), busy: false, mode: "idle",
    f: { stage: qs.get("stage") || "all", family: qs.get("framework") || "all", status: qs.get("status") || "all", q: qs.get("q") || "" }, factory: null, picked: new Set(),
  };
  const wanted = (qs.get("repos") || "").split(",").map((x) => x.trim()).filter(Boolean);
  let alive = true; onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const fail = (e) => toast(e && e.message ? e.message : String(e), { tone: "bad", ms: 8000 });
  const guard = async (fn) => { if (S.busy) return; S.busy = true; try { await fn(); } catch (e) { fail(e); } finally { S.busy = false; } };

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>DevSecOps</h2><p>${esc(NOTE)}</p></div><div class="sx-row"><span id="ds-live"></span><span id="ds-age">${dataAgeBadge(S.loadedAt)}</span></div></div>
    <div id="ds-kpis" class="sx-kpis mx-kpis"></div><div id="ds-tabs"></div><div id="ds-body">${skeletonPage(3)}</div></div>`;
  mountDataAge(container);
  const setLive = (m) => { S.mode = m; const el = $("#ds-live"); if (el) el.innerHTML = liveBadge(m === "live" ? "live" : m === "poll" ? "poll" : "idle"); };

  async function loadOverview() { S.ov = await api.devsecopsOverview(); S.loadedAt = Date.now(); touchDataAge($("#ds-age .ui-age"), S.loadedAt); S.repos = pickRepos(S.ov.repos, 6, S.repos.length ? S.repos : wanted); }
  async function loadDetails(names) { await Promise.all(names.filter((n) => !S.details[n]).map(async (n) => { try { S.details[n] = await api.devsecopsRepo(n); } catch { S.details[n] = { controls: [], counts: {} }; } })); }
  const fleetTotals = () => (S.ov.per_control || []).reduce((a, c) => ({ evidenced: a.evidenced + c.evidenced, failing: a.failing + c.failing, none: a.none + c.no_evidence }), { evidenced: 0, failing: 0, none: 0 });

  function paintKpis() {
    const t = fleetTotals(); const withData = S.ov.repos.filter((r) => (r.counts.evidenced || 0) + (r.counts.failing || 0) > 0).length;
    const q = S.factory ? S.factory.summary : null;
    const tile = (label, value, extra = {}) => `<div class="sx-kpi-cell">${kpiTile({ label, value, ...extra })}</div>`;
    $("#ds-kpis").innerHTML = [tile("Repositories", S.ov.repos.length, { hint: `${withData} with scan evidence` }), tile("Controls in the library", S.ov.library.length, { hint: `${S.ov.library.filter((c) => c.custom).length} of your own` }),
      tile("Failing checks", t.failing, { tone: t.failing ? "danger" : "good", hint: "Control and repository pairs a pipeline check found failing." }), tile("Evidenced", t.evidenced, { tone: "good", hint: "Pairs a scan or check has evidenced." }),
      ...(q ? [tile("In the fix queue", q.queued_total), tile("Merged, still reported", q.by_state["merged-still-reported"] || 0, { tone: (q.by_state["merged-still-reported"] || 0) ? "danger" : "good" })] : [])].join("");
    mountCounters($("#ds-kpis"));
  }
  function paintTabs() { $("#ds-tabs").innerHTML = tabBar("DevSecOps views", TABS.map(([id, label]) => ({ id, label })), S.tab); wireTabBar($("#ds-tabs .mx-tabs"), (id) => go(id)); }
  function go(id) { S.tab = id; const u = new URL(window.location.href); if (id === "library") u.searchParams.delete("tab"); else u.searchParams.set("tab", id); window.history.replaceState({}, "", u); paintTabs(); show(); }
  const bodyHtml = (h) => { $("#ds-body").innerHTML = h; };
  async function show() { try { await views[S.tab](); } catch (e) { bodyHtml(`<div class="as-panel">${emptyState({ title: "This view could not be loaded", body: e.message || "Try again in a moment.", iconName: "risk" })}</div>`); } }

  // ---------------------------------------------------------------- library: the matrix
  const matrixUrl = () => { const u = new URLSearchParams(); const f = S.f; if (f.stage !== "all") u.set("stage", f.stage); if (f.family !== "all") u.set("framework", f.family); if (f.status !== "all") u.set("status", f.status); if (f.q) u.set("q", f.q); if (S.repos.length) u.set("repos", S.repos.join(",")); const s = u.toString(); return s ? `?${s}` : ""; };
  async function library() {
    await loadDetails(S.repos);
    paintMatrixPage();
  }
  function paintMatrixPage() {
    const ov = S.ov; const f = S.f;
    const rows = matrixRows(ov.library, ov.per_control, Object.fromEntries(S.repos.map((r) => [r, S.details[r]])));
    const anyStatus = (row) => (f.status === "all" ? true : Object.values(row.cells).some((c) => c.status === f.status) || (!S.repos.length && f.status === "not-observable"));
    const visible = rows.filter((r) => filterControls([r.control], { stage: f.stage, family: f.family, q: f.q }).length && anyStatus(r));
    const counts = statusCounts(rows.flatMap((r) => Object.values(r.cells)), (c) => c.status);
    const byStage = ov.stages.map((st) => ({ stage: st, items: visible.filter((r) => r.control.stage === st) })).filter((g) => g.items.length);
    const repoHead = (r) => `<th scope="col" title="${esc(r)}"><a href="/queue?q=${encodeURIComponent(r)}" data-link>${esc(r)}</a></th>`;
    bodyHtml(`<div class="as-panel"><div class="as-tools" role="search"><input type="search" class="sx-field" id="d-q" placeholder="Search controls" value="${esc(f.q)}" aria-label="Search controls" style="flex:1 1 160px">
        <select class="sx-field" id="d-stage" aria-label="Stage">${options([{ value: "all", label: "All stages" }, ...ov.stages.map((s) => ({ value: s, label: s }))], f.stage)}</select>
        <select class="sx-field" id="d-family" aria-label="Framework">${options([{ value: "all", label: "All frameworks" }, ...FRAMEWORK_FAMILIES.map((s) => ({ value: s, label: s })), { value: "custom", label: "Our own controls" }], f.family)}</select>
        <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="d-repos" aria-haspopup="true" aria-expanded="false">Repositories (${S.repos.length})</button></div>
        <div style="margin-top:8px">${pills("Status", [{ id: "all", label: "Any status" }, ...STATUS_ORDER.map((s) => ({ id: s, label: CONTROL_STATUS[s].label, count: counts[s] }))], f.status)}</div>
        <div class="as-legend" style="margin-top:8px">${STATUS_ORDER.map((s) => `<span><span class="as-cell ${s}" aria-hidden="true">${CONTROL_STATUS[s].glyph}</span> ${CONTROL_STATUS[s].label}</span>`).join("")}<span class="ui-muted">Select a cell for the detail${admin ? " and to record a state" : ""}.</span></div></div>
      ${S.repos.length ? "" : `<div class="as-panel">${emptyState({ title: "No repository has sent a scan yet", body: "Upload a SARIF file with asset=<repository> (POST /api/ingest/sarif) and it appears here, even if the scan found nothing. The library below is what to aim for.", iconName: "scan" })}</div>`}
      <div class="as-panel as-scroll" style="padding:0"><table class="as-matrix" aria-label="Controls by repository"><thead><tr><th scope="col" class="as-ctl">Control</th><th scope="col">All repositories</th>${S.repos.map(repoHead).join("")}</tr></thead><tbody>
      ${byStage.map((g) => `<tr class="as-stage"><th colspan="${2 + S.repos.length}" scope="colgroup">${esc(g.stage)} <span class="ui-muted">(${g.items.length})</span></th></tr>${g.items.map((r) => {
        const fl = r.fleet; const tot = fl.evidenced + fl.failing + fl.noEvidence || 1;
        return `<tr><th scope="row" class="as-ctl"><button type="button" class="as-link" data-control="${esc(r.control.id)}"><strong>${esc(r.control.title)}</strong></button>${r.control.custom ? ` ${badge("neutral", "ours")}` : ""}<span class="mx-sub" style="white-space:normal">${esc(r.control.why)}</span></th>
          <td><span class="as-fleet" role="img" aria-label="Across all repositories: ${fl.evidenced} evidenced, ${fl.failing} failing, ${fl.noEvidence} no evidence yet"><i class="e" style="width:${(fl.evidenced / tot) * 100}%"></i><i class="f" style="width:${(fl.failing / tot) * 100}%"></i><i class="n" style="width:${(fl.noEvidence / tot) * 100}%"></i></span><span class="mx-sub">${fl.evidenced} ok, ${fl.failing} failing</span></td>
          ${S.repos.map((repo) => { const c = r.cells[repo] || { status: "not-observable" }; const st = CONTROL_STATUS[c.status] || CONTROL_STATUS["not-observable"]; return `<td><button type="button" class="as-cell ${esc(c.status)}" data-cell="${esc(r.control.id)}" data-repo="${esc(repo)}" aria-label="${esc(r.control.title)} in ${esc(repo)}: ${esc(st.label)}${c.recorded ? `, recorded ${esc(c.recorded.state)}` : ""}" title="${esc(st.label)}">${c.recorded && c.status === "not-observable" ? "•" : st.glyph}</button></td>`; }).join("")}</tr>`;
      }).join("")}`).join("")}</tbody></table>${byStage.length ? "" : `<div style="padding:12px">${emptyState({ title: "No control matches", body: "Clear a filter to see more.", iconName: "search" })}</div>`}</div>
      <p class="as-note">${esc(ov.note)} ${esc(SNIPPET_NOTE)}</p>`);
    wirePills($("#ds-body"), (id) => { S.f.status = id; replaceSearch(matrixUrl()); paintMatrixPage(); });
    $("#d-q").addEventListener("input", debounce((e) => { S.f.q = e.target.value; replaceSearch(matrixUrl()); paintMatrixPage(); const i = $("#d-q"); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 250));
    $("#d-stage").addEventListener("change", (e) => { S.f.stage = e.target.value; replaceSearch(matrixUrl()); paintMatrixPage(); });
    $("#d-family").addEventListener("change", (e) => { S.f.family = e.target.value; replaceSearch(matrixUrl()); paintMatrixPage(); });
    $("#d-repos").addEventListener("click", (e) => repoPicker(e.currentTarget));
    container.querySelectorAll("[data-control]").forEach((b) => b.addEventListener("click", () => controlDrawer(b.dataset.control, S.repos[0] || null)));
    container.querySelectorAll("[data-cell]").forEach((b) => b.addEventListener("click", () => controlDrawer(b.dataset.cell, b.dataset.repo)));
  }
  function repoPicker(anchor) {
    const all = S.ov.repos.map((r) => r.asset);
    const pop = popover(anchor, `<h4>Repositories shown (up to 12)</h4><input type="search" class="sx-field" id="rp-q" placeholder="Filter ${all.length} repositories" aria-label="Filter repositories" style="width:100%"><div id="rp-list" style="max-height:260px;overflow:auto;margin-top:6px"></div><div class="as-row" style="margin-top:8px"><button type="button" class="ui-btn sx-btn-sm" id="rp-apply">Show these</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="rp-top">Most active</button></div>`, { label: "Choose repositories", align: "left" });
    const picked = new Set(S.repos);
    const paint = () => { const q = pop.el.querySelector("#rp-q").value.trim().toLowerCase(); const list = all.filter((n) => !q || n.toLowerCase().includes(q)).slice(0, 150); pop.el.querySelector("#rp-list").innerHTML = list.map((n) => `<label class="ui-menu-item" style="display:flex;gap:6px"><input type="checkbox" data-r="${esc(n)}" ${picked.has(n) ? "checked" : ""}> ${esc(n)}</label>`).join("") || '<p class="as-note">No repository matches.</p>'; };
    paint();
    pop.el.querySelector("#rp-q").addEventListener("input", paint);
    pop.el.addEventListener("change", (e) => { const c = e.target.closest("[data-r]"); if (!c) return; if (c.checked) { if (picked.size >= 12) { c.checked = false; toast("Up to 12 repositories fit the matrix.", { tone: "warn" }); return; } picked.add(c.dataset.r); } else picked.delete(c.dataset.r); });
    pop.el.querySelector("#rp-top").addEventListener("click", () => { picked.clear(); pickRepos(S.ov.repos, 6).forEach((n) => picked.add(n)); paint(); });
    pop.el.querySelector("#rp-apply").addEventListener("click", async () => { S.repos = [...picked]; pop.close(); replaceSearch(matrixUrl()); await library(); });
  }
  async function controlDrawer(id, repo) {
    const c = S.ov.library.find((x) => x.id === id);
    if (!c) return;
    const states = S.repos.map((r) => { const m = (S.details[r] && S.details[r].controls || []).find((x) => x.id === id); return m ? { repo: r, ...m } : null; }).filter(Boolean);
    const fw = controlFrameworks(c);
    const dr = openDrawer({ title: c.title, width: 680, html: `<p class="ui-muted">${esc(c.stage)} stage${c.custom ? " &middot; your own control" : ""}</p><p>${esc(c.why)}</p>
      <h3 class="mx-h3">How to put it in place</h3><p>${esc(c.how)}</p>
      ${fw.length ? `<p class="as-badge-row">${fw.map((x) => badge("neutral", `${x.family} ${x.id}`)).join("")}</p>` : ""}
      ${c.evidence ? `<p class="as-note">Evidence rule: ${esc(evidenceText(c.evidence))}.</p>` : `<p class="as-note">Quanta cannot observe this control; it is recorded by a person.</p>`}
      ${Object.keys(c.snippets || {}).length ? `<h3 class="mx-h3">CI snippets</h3>${Object.entries(c.snippets).map(([k, v]) => `<p style="margin:8px 0 0"><strong>${esc(k)}</strong></p>${codeBlock(v, { label: "Copy snippet" })}`).join("")}<p class="as-note">${esc(SNIPPET_NOTE)}</p>` : ""}
      <h3 class="mx-h3">Where each repository stands</h3>${states.length ? `<ul class="mx-list">${states.map((s) => `<li${s.repo === repo ? ' style="font-weight:600"' : ""}>${esc(s.repo)}: ${badge(CONTROL_STATUS[s.status].tone, CONTROL_STATUS[s.status].label)} <span class="ui-muted">${esc(s.detail || "")}</span>${s.recorded ? `<br><span class="as-note">Recorded ${esc(s.recorded.state)}${s.recorded.note ? `: ${esc(s.recorded.note)}` : ""} (${esc(s.recorded.set_by || "")})</span>` : ""}</li>`).join("")}</ul>` : '<p class="as-note">No repository is shown.</p>'}
      ${admin && repo ? `<h3 class="mx-h3">Record a state for ${esc(repo)}</h3><form id="rec-form" class="as-form"><div class="as-form-grid"><label>State<select name="state">${options(CONTROL_STATES, "implemented")}</select></label><label>What is this based on?<input type="text" name="note" maxlength="300" placeholder="A note for whoever reads this later"></label></div><div><button type="submit" class="ui-btn sx-btn-sm">Record</button></div><p class="as-note">A recorded state never overrides what a scan or check observed.</p></form>` : ""}` });
    wireCopy(dr.body, copyText);
    const form = dr.body.querySelector("#rec-form");
    if (form) form.addEventListener("submit", (e) => { e.preventDefault(); guard(async () => { await api.devsecopsSetState({ asset: repo, control_id: id, state: form.state.value, note: form.note.value }); toast("Recorded.", { tone: "good" }); dr.close(); delete S.details[repo]; await library(); }); });
  }

  // ---------------------------------------------------------------- policy check
  async function policy() {
    bodyHtml(`<div class="as-grid2"><div style="display:grid;gap:12px">${panel("Map a policy onto the controls", `<p class="as-note" style="margin:0 0 8px">Paste a secure development policy or standard. Quanta reads it sentence by sentence and shows which controls each requirement points to, and which sentences it could not place. A match is a keyword hit, not an understanding of the sentence.</p>
      <form id="pf" class="as-form"><label>Policy text<textarea name="text" rows="12" required placeholder="All code changes require peer review. Dependencies are scanned for known vulnerabilities before release."></textarea></label><div><button type="submit" class="ui-btn sx-btn-sm">Map it to controls</button></div></form>`)}</div><div id="pout">${panel("Result", `<p class="as-note">The mapping appears here.</p>`)}</div></div>`);
    $("#pf").addEventListener("submit", (e) => { e.preventDefault(); guard(async () => {
      const r = await api.devsecopsPolicy(e.target.text.value);
      $("#pout").innerHTML = panel(`${r.matched.length} requirement(s) matched, ${r.unmatched.length} not placed`, `${r.matched.length ? `<div class="as-scroll"><table class="data-table"><thead><tr><th>Requirement</th><th>Controls</th></tr></thead><tbody>${r.matched.map((m) => `<tr><td class="wrap-cell">${esc(m.requirement)}</td><td class="wrap-cell"><span class="as-badge-row">${m.controls.map((c) => badge("neutral", c.title)).join("")}</span></td></tr>`).join("")}</tbody></table></div>` : ""}
        ${r.unmatched.length ? `<h3 class="mx-h3">Not placed</h3><ul class="mx-list">${r.unmatched.map((s) => `<li>${esc(s)}</li>`).join("")}</ul>` : ""}<h3 class="mx-h3">Controls the policy never mentions</h3><p class="as-note">${r.controls_not_mentioned.length ? r.controls_not_mentioned.map(esc).join(", ") : "None."}</p><p class="as-note">${esc(r.note)}</p>`);
    }); });
  }

  // ---------------------------------------------------------------- custom controls
  async function custom() {
    const mine = S.ov.library.filter((c) => c.custom);
    bodyHtml(`<div class="as-grid2"><div style="display:grid;gap:12px;align-content:start">
      <div class="as-panel"><p class="as-note" style="margin:0">Add the controls your organisation requires that the built-in library does not name: a change ticket on every release, a security champion sign-off, an internal scanning standard. They use the same model as the built-in ones: one with an evidence rule shows evidenced or failing from uploaded scans and pipeline checks, and one without is recorded by a person. They appear in the library, in each repository's status and in the policy check.</p></div>
      ${mine.length ? mine.map((c) => `<article class="as-panel"><div class="as-panel-head"><h3>${esc(c.title)}</h3>${admin ? `<button type="button" class="as-link as-link-danger" data-del="${esc(c.id)}">Remove</button>` : ""}</div><code class="as-mono">${esc(c.id)}</code> ${badge("neutral", c.stage)}<p class="as-note">${esc(c.why)}</p><p class="as-note"><strong>How:</strong> ${esc(c.how)}</p><p class="as-note"><strong>Evidence:</strong> ${esc(evidenceText(c.evidence))}</p></article>`).join("") : `<div class="as-panel">${emptyState({ title: "No controls of your own yet", body: admin ? "Use the form to add the first one." : "An administrator adds your own controls.", iconName: "document" })}</div>`}</div>
      ${admin ? panel("Add a control", `<form id="cf" class="as-form" novalidate><div class="as-form-grid"><label>Id (starts with org-)<input type="text" name="id" placeholder="org-change-ticket" required></label><label>Stage<select name="stage">${options(S.ov.stages, S.ov.stages[0])}</select></label></div><label>Title<input type="text" name="title" required></label>
        <label>Why it matters<textarea name="why" rows="2" required></textarea></label><label>How to put it in place<textarea name="how" rows="3" required></textarea></label><label>Keywords that point a policy sentence at it (comma separated)<input type="text" name="keywords" placeholder="change ticket, change approval"></label>
        <div class="as-form-grid"><label>Evidence<select name="evk"><option value="">None: a person records it</option><option value="scan_type">A scan of this type was uploaded</option><option value="clean_of">A pipeline check found none of these rules</option></select></label><label>Scan type, or rule ids (comma separated)<input type="text" name="evv" placeholder="dast  or  GHA001, GL001"></label></div>
        <div id="cf-err" class="as-inline-err" role="alert" hidden></div><div><button type="submit" class="ui-btn sx-btn-sm">Save the control</button></div></form>`) : ""}</div>`);
    container.querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", () => guard(async () => {
      const ok = await modal({ title: "Remove this control?", danger: true, confirmLabel: "Remove", description: "This also removes the states recorded against it.", body: `<p class="as-mono">${esc(b.dataset.del)}</p>` });
      if (!ok) return; await api.customControlDelete(b.dataset.del); toast("Control removed.", { tone: "good" }); await loadOverview(); S.details = {}; paintKpis(); await custom();
    })));
    const f = $("#cf");
    if (f) f.addEventListener("submit", (e) => { e.preventDefault(); guard(async () => {
      const v = Object.fromEntries(new FormData(f)); const problems = customControlProblems(v, S.ov.library.map((c) => c.id)); const box = $("#cf-err");
      if (problems.length) { box.textContent = problems[0]; box.hidden = false; return; }
      box.hidden = true; await api.customControlSave(v.id.trim(), customControlBody(v)); toast("Control saved.", { tone: "good" }); await loadOverview(); S.details = {}; paintKpis(); await custom();
    }); });
  }

  // ---------------------------------------------------------------- code fix queue (the remediation factory)
  async function queue() {
    S.factory = await api.devsecopsFactory(); paintKpis();
    const q = S.factory; const groups = factoryGroups(q.items); const lanes = FACTORY_LANES.filter((l) => groups[l] && groups[l].length || ["queued", "in-progress", "pr-opened", "resolved-in-latest-scan"].includes(l));
    bodyHtml(`<div class="as-panel"><p class="as-note" style="margin:0">Code-level findings (static analysis, dependencies, secrets, infrastructure as code, containers) tracked until a later scan stops reporting them. Quanta writes a fix brief for each; it does not edit repositories. "Resolved in latest scan" is set by the scan, never by hand.</p></div>
      ${q.items.length ? `<div class="as-board" role="list" aria-label="Remediation factory">${lanes.map((l) => `<section class="as-lane-col" role="listitem" aria-label="${esc(FACTORY_LABEL[l] || l)}, ${(groups[l] || []).length}"><h4><span>${esc(FACTORY_LABEL[l] || l)}</span><span class="ui-muted">${(groups[l] || []).length}</span></h4>${(groups[l] || []).map((i) => `<article class="as-ticket" data-sev="${esc(i.severity || "")}"><div class="as-row">${sevBadge(i.severity || "")}<strong>${esc(i.finding_id)}</strong></div><div class="t">${esc(i.title || "(no longer reported)")}</div><div class="mx-sub">${esc(i.repository || "-")} ${esc(i.scan_type || "")} ${esc(typeof i.location === "string" ? i.location : "")}</div>${i.pr_url ? `<a href="${esc(i.pr_url)}" target="_blank" rel="noopener noreferrer" class="as-mono">${esc(i.pr_url)}</a>` : ""}<div class="as-row"><a href="/api/devsecops/factory/${encodeURIComponent(i.finding_id)}/brief" target="_blank" rel="noopener">Fix brief</a>${admin && SETTABLE_STATES.includes(i.shown_state) ? `<button type="button" class="as-link" data-upd="${esc(i.finding_id)}">Update</button>` : ""}</div></article>`).join("") || '<p class="as-note">Nothing here.</p>'}</section>`).join("")}</div>` : `<div class="as-panel">${emptyState({ title: "Nothing queued yet", body: "Pick findings from the list below and queue them. Each gets a fix brief, and moves along as scans stop reporting it.", iconName: "document" })}</div>`}
      ${panel(`Worth queueing, worst first (${q.summary.candidates.toLocaleString()} waiting)`, q.candidates.length ? `<div id="cand-table"></div>${admin ? '<div class="as-row" style="margin-top:8px"><button type="button" class="ui-btn sx-btn-sm" id="queuebtn" disabled>Queue the selected</button><span class="as-note" id="q-count">None selected.</span></div>' : ""}` : '<p class="as-note">No code-level findings are waiting.</p>')}`);
    if (q.candidates.length) {
      selectableTable($("#cand-table"), { columns: [
        { key: "sev", label: "Severity", width: 110, render: (c) => `${sevBadge(c.severity)}${c.kev ? ` ${badge("critical", "KEV")}` : ""}`, csv: (c) => c.severity }, { key: "id", label: "Finding", width: 340, render: (c) => `<strong>${esc(c.id)}</strong> ${esc(c.title)}`, csv: (c) => `${c.id} ${c.title}` },
        { key: "repo", label: "Repository", width: 160, render: (c) => esc(c.repository || ""), csv: (c) => c.repository || "" }, { key: "type", label: "Type", width: 110, render: (c) => esc(c.scan_type || ""), csv: (c) => c.scan_type || "" },
      ], rows: q.candidates.slice(0, 200), rowKey: (c) => c.id, selectable: admin, caption: "Findings worth queueing", csvName: "quanta-fix-candidates", rowHeight: 46, maxHeight: 420, onSelection: (set) => { S.picked = set; const b = $("#queuebtn"); if (b) { b.disabled = !set.size; b.textContent = set.size ? `Queue the ${set.size} selected` : "Queue the selected"; } const c = $("#q-count"); if (c) c.textContent = set.size ? `${set.size} selected.` : "None selected."; } });
      const qb = $("#queuebtn"); if (qb) qb.addEventListener("click", () => guard(async () => { const ids = [...S.picked]; if (!ids.length) { toast("Tick at least one finding.", { tone: "warn" }); return; } const r = await api.devsecopsQueue({ finding_ids: ids }); toast(`${r.queued.length} queued.`, { tone: "good" }); S.picked = new Set(); await queue(); }));
    }
    container.querySelectorAll("[data-upd]").forEach((b) => b.addEventListener("click", () => updateItem(b.dataset.upd)));
  }
  async function updateItem(findingId) {
    const item = S.factory.items.find((i) => i.finding_id === findingId);
    const body = await modal({
      title: `Update ${findingId}`, confirmLabel: "Update", description: "Set where this fix stands. Resolved by a scan is never set by hand: a later scan that stops reporting the finding does that.",
      body: `<div class="as-form"><label>State<select id="u-state">${options(SETTABLE_STATES, item ? item.shown_state : "in-progress")}</select></label><label id="u-pr-wrap" hidden>Pull request link<input type="text" id="u-pr" placeholder="https://..."></label></div>`,
      validate: (d) => { const s = d.querySelector("#u-state").value; if (s === "pr-opened" && !validPrUrl(d.querySelector("#u-pr").value)) return "Enter the pull request link, starting with https://"; return ""; },
      collect: (d) => { const s = d.querySelector("#u-state").value; return { state: s, ...(s === "pr-opened" ? { pr_url: d.querySelector("#u-pr").value.trim() } : {}) }; },
    });
    if (!body) return;
    await guard(async () => { await api.devsecopsUpdateItem(findingId, body); toast("Updated.", { tone: "good" }); await queue(); });
  }
  const onDocChange = (e) => { if (e.target && e.target.id === "u-state") { const w = document.querySelector("#u-pr-wrap"); if (w) w.hidden = e.target.value !== "pr-opened"; } };
  document.addEventListener("change", onDocChange); onCleanup(() => document.removeEventListener("change", onDocChange));

  const views = { library, custom, policy, queue };
  try { await loadOverview(); } catch (e) { $("#ds-body").innerHTML = `<div class="as-panel">${emptyState({ title: "DevSecOps could not be loaded", body: e.message || "Try again in a moment.", iconName: "risk" })}</div>`; return; }
  api.devsecopsFactory().then((q) => { if (alive) { S.factory = q; paintKpis(); } }).catch(() => {});
  paintKpis(); paintTabs(); await show();
  autoRefresh(async () => { if (S.busy || document.querySelector(".sx-modal-root,.ui-drawer-root,.mx-popover")) return; try { S.details = {}; await loadOverview(); paintKpis(); if (S.tab === "library" || S.tab === "queue") await show(); } catch { /* the next tick retries */ } }, { every: 180000, onMode: setLive });
  pageActions([{ label: "DevSecOps: control library", icon: "scan", run: () => go("library") }, { label: "DevSecOps: code fix queue", icon: "scan", run: () => go("queue") }, { label: "DevSecOps: map a policy to controls", icon: "scan", run: () => go("policy") }]);
  void pct; void meter;
}
