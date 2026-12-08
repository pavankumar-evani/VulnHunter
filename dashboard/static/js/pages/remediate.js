// Remediation plan: the snapshot the last /remediate run wrote (REMEDIATION_PLAN.md). Per finding: the action, which automation can carry it (or "none yet"), the risk tier that decides
// who must approve it, and the generated playbook when there is one. It is a point-in-time plan, deliberately separate from the live queue, which re-scores every time it loads.
// Filters and sort are kept in the address bar. Nothing here runs a playbook: generated playbooks are artifacts for a change process.
import { api } from "../api.js";
import { toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, touchDataAge, registerShortcutHelp, debounce, openDrawer } from "../ui.js";
import { liveBadge, copyText } from "../sxKit.js";
import { selectableTable, kpiStrip, autoRefresh, pageActions, skeletonPage, replaceSearch, stackedBar } from "../mxKit.js";
import { esc, badge, sevBadge, panel, barRows, pills, wirePills, nf, options, TONE_CLASS } from "../asKit.js";
import { openFindingDrawer } from "../findingDrawer.js";
import { sortRows } from "../tableMath.js";
import { planFilter, planKpis, TIER_TONE, SEVERITIES, plural } from "../appsecLogic.js";

export const title = "/remediate — Remediation Plan (snapshot)";

const TIERS = ["auto-approvable", "needs-change-approval", "manual-only"];
const TIER_LABEL = { "auto-approvable": "Can be approved automatically", "needs-change-approval": "Needs a change approval", "manual-only": "Manual only" };
const TIER_COLOR = { "auto-approvable": "var(--sx-good)", "needs-change-approval": "var(--sx-warn)", "manual-only": "var(--sx-crit)" };
const NOTE = "The plan from the last /remediate run: for each finding, the action, the automation that could carry it, the risk tier that decides who approves it, and the generated playbook. It is a snapshot. The live queue re-scores every time it loads; this page does not.";
const epssNum = (s) => { const n = parseFloat(String(s || "").replace("%", "")); return Number.isNaN(n) ? null : n; };
const idNum = (id) => { const m = /(\d+)$/.exec(String(id)); return m ? Number(m[1]) : 0; };
const SORTERS = {
  id: [(r) => idNum(r.ID), "number"], asset: [(r) => r.Asset, "text"], title: [(r) => r.Title, "text"], cve: [(r) => r.CVE, "text"], severity: [(r) => r.Severity, "severity"], action: [(r) => r["Action Type"], "text"],
  target: [(r) => r["Automation Target"], "text"], tier: [(r) => TIERS.indexOf(r["Risk Tier"]), "number"], kev: [(r) => (r.KEV === "Yes" ? 1 : 0), "number"], epss: [(r) => epssNum(r.EPSS), "number"],
};

function readState(search) {
  const p = new URLSearchParams(search);
  return { tier: TIERS.includes(p.get("tier")) ? p.get("tier") : "all", target: p.get("target") || "all", sev: SEVERITIES.includes(p.get("severity")) ? p.get("severity") : "all", kev: p.get("kev") === "true", pb: p.get("playbook") === "true", q: p.get("q") || "",
    sort: SORTERS[p.get("sort")] ? p.get("sort") : "kev", dir: p.get("dir") === "asc" ? "asc" : "desc" };
}
function writeState(s) {
  const p = new URLSearchParams();
  if (s.tier !== "all") p.set("tier", s.tier);
  if (s.target !== "all") p.set("target", s.target);
  if (s.sev !== "all") p.set("severity", s.sev);
  if (s.kev) p.set("kev", "true");
  if (s.pb) p.set("playbook", "true");
  if (s.q) p.set("q", s.q);
  if (s.sort !== "kev" || s.dir !== "desc") { p.set("sort", s.sort); p.set("dir", s.dir); }
  const t = p.toString();
  return t ? `?${t}` : "";
}

export async function render(container) {
  const S = { st: readState(window.location.search), plan: null, findings: new Map(), playbooks: {}, loadedAt: 0, mode: "idle" };
  let alive = true; onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const nav = (path) => { window.history.pushState({}, "", path); window.dispatchEvent(new PopStateEvent("popstate")); };

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>Remediation plan</h2><p>${esc(NOTE)} For the live view see the <a href="/queue" data-link>remediation queue</a>.</p></div>
      <div class="sx-row"><span id="rp-live"></span><span id="rp-age"></span><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="rp-refresh">Refresh</button></div></div>
    <div id="rp-skel">${skeletonPage(6)}</div><div id="rp-kpis" class="sx-kpis mx-kpis" hidden></div><div id="rp-body"></div></div>`;
  const setLive = (m) => { S.mode = m; const el = $("#rp-live"); if (el) el.innerHTML = liveBadge(m); };
  setLive("idle");

  async function load() {
    const data = await api.remediate();
    if (!alive) return;
    S.plan = data.plan; S.playbooks = data.playbooks_by_finding || {}; S.findings = new Map((data.findings || []).map((f) => [f.id, f])); S.loadedAt = Date.now();
  }
  const rows = () => (S.plan && S.plan.available ? S.plan.queue : []);
  const withPlaybook = (r) => !!S.playbooks[r.ID];
  function view() {
    const f = S.st;
    let out = planFilter(rows(), { tier: f.tier, target: f.target, kev: f.kev, q: f.q });
    if (f.sev !== "all") out = out.filter((r) => r.Severity === f.sev);
    if (f.pb) out = out.filter(withPlaybook);
    const s = SORTERS[f.sort] || SORTERS.kev;
    return sortRows(out, s[0], s[1], f.dir);
  }
  const pushUrl = () => replaceSearch(writeState(S.st));

  function paintKpis() {
    const k = planKpis(rows()); const st = S.st; const pbs = rows().filter(withPlaybook).length;
    kpiStrip($("#rp-kpis"), [
      { key: "all", label: "Findings in the plan", value: k.total, pressed: st.tier === "all" && !st.kev && !st.pb && st.sev === "all" && st.target === "all" && !st.q },
      { key: "kev", label: "On the CISA KEV list", value: k.kev, tone: k.kev ? "danger" : "good", pressed: st.kev, hint: "Confirmed exploited in the wild when the plan was written." },
      { key: "auto-approvable", label: "Auto-approvable", value: k.auto, tone: "good", pressed: st.tier === "auto-approvable", hint: "Low-risk change types a policy allows without a change ticket. They still need a person to run the playbook." },
      { key: "needs-change-approval", label: "Need a change approval", value: k.change, tone: k.change ? "warn" : "", pressed: st.tier === "needs-change-approval" },
      { key: "manual-only", label: "Manual only", value: k.manual, pressed: st.tier === "manual-only", hint: "Quanta generates nothing for these: a person plans the change." },
      { key: "playbook", label: "With a generated playbook", value: pbs, pressed: st.pb, hint: "Playbooks are written to remediation/output and never executed by Quanta." },
    ], (key) => {
      if (key === "all") Object.assign(S.st, { tier: "all", kev: false, pb: false, sev: "all", target: "all", q: "" });
      else if (key === "kev") S.st.kev = !S.st.kev;
      else if (key === "playbook") S.st.pb = !S.st.pb;
      else S.st.tier = S.st.tier === key ? "all" : key;
      pushUrl(); paintKpis(); paintBody();
    });
  }

  function paintBody() {
    if (!S.plan || !S.plan.available) {
      $("#rp-body").innerHTML = `<div class="as-panel">${emptyState({ title: "No remediation plan yet", body: "REMEDIATION_PLAN.md is written by the /remediate pipeline: it normalises scanner exports, adds CISA KEV and EPSS data and plans each finding. Run it from the Run page (a dry run first) or from Claude Code with /remediate, or ingest scanner results and use the live queue instead.", actionLabel: "Open the Run page", actionHref: "/run", iconName: "scan" })}</div>`;
      $("#rp-kpis").hidden = true;
      return;
    }
    const f = S.st; const list = view(); const all = rows();
    const targets = [...new Set(all.map((r) => r["Automation Target"]).filter(Boolean))].sort();
    const tierCounts = Object.fromEntries(TIERS.map((t) => [t, all.filter((r) => r["Risk Tier"] === t).length]));
    const byTarget = Object.entries(all.reduce((m, r) => { const t = r["Automation Target"] || "none"; m[t] = (m[t] || 0) + 1; return m; }, {})).sort((a, b) => b[1] - a[1]).slice(0, 6);
    $("#rp-body").innerHTML = `<div class="as-grid2">
        ${panel("Who has to approve", `${stackedBar(TIERS.map((t) => ({ label: TIER_LABEL[t], value: tierCounts[t], color: TIER_COLOR[t] })), { label: "Findings by risk tier", height: 12 })}
          <ul class="mx-list" style="margin-top:8px">${TIERS.map((t) => `<li>${badge(TIER_TONE[t], TIER_LABEL[t])} ${nf(tierCounts[t])}</li>`).join("")}</ul>
          <p class="as-note">The planner chooses the more conservative tier when it is unsure. A tier is a recommendation for the change process, not an approval.</p>`)}
        ${panel("What could carry the work", barRows(byTarget.map(([label, value]) => ({ label, value, tone: /^(none|manual)/i.test(label) ? "warn" : "" })), { empty: "Nothing planned." }) + `<p class="as-note">"manual-only" and "none" mean no automated fixer exists for that kind of asset yet: it is still enriched, scored and planned, but a person writes the change.</p>`)}
      </div>
      <div class="as-panel"><div class="as-tools" role="search"><input type="search" class="sx-field" id="p-q" placeholder="Search id, asset, title or CVE" value="${esc(f.q)}" aria-label="Search the plan" style="flex:1 1 200px">
        <select class="sx-field" id="p-sev" aria-label="Severity">${options([{ value: "all", label: "Any severity" }, ...SEVERITIES.map((s) => ({ value: s, label: s }))], f.sev)}</select>
        <select class="sx-field" id="p-target" aria-label="Automation target">${options([{ value: "all", label: "Any automation target" }, ...targets.map((t) => ({ value: t, label: t }))], f.target)}</select>
        <label class="as-toggle"><input type="checkbox" id="p-kev" ${f.kev ? "checked" : ""}> KEV only</label><label class="as-toggle"><input type="checkbox" id="p-pb" ${f.pb ? "checked" : ""}> Has a playbook</label>
        <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="p-copy">Copy link</button></div>
        <div style="margin-top:8px">${pills("Risk tier", [{ id: "all", label: "Any tier" }, ...TIERS.map((t) => ({ id: t, label: TIER_LABEL[t], count: tierCounts[t] }))], f.tier)}</div></div>
      <div class="as-panel" style="padding:0"><div id="rp-table"></div></div>
      <p class="as-note">${esc(S.plan.title || "")}. Showing ${nf(list.length)} of ${nf(all.length)}. Press <kbd>Enter</kbd> on a row for the detail and the generated playbook.</p>`;
    const q = $("#p-q");
    q.addEventListener("input", debounce(() => { S.st.q = q.value; pushUrl(); paintKpis(); paintBody(); const i = $("#p-q"); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 280));
    $("#p-sev").addEventListener("change", (e) => { S.st.sev = e.target.value; pushUrl(); paintKpis(); paintBody(); });
    $("#p-target").addEventListener("change", (e) => { S.st.target = e.target.value; pushUrl(); paintKpis(); paintBody(); });
    $("#p-kev").addEventListener("change", (e) => { S.st.kev = e.target.checked; pushUrl(); paintKpis(); paintBody(); });
    $("#p-pb").addEventListener("change", (e) => { S.st.pb = e.target.checked; pushUrl(); paintKpis(); paintBody(); });
    $("#p-copy").addEventListener("click", () => copyText(`${window.location.origin}${window.location.pathname}${writeState(S.st)}`, "Link copied"));
    wirePills($("#rp-body"), (id) => { S.st.tier = id; pushUrl(); paintKpis(); paintBody(); });
    selectableTable($("#rp-table"), {
      columns: [
        { key: "id", label: "ID", width: 90, sortKey: "id", render: (r) => `<button type="button" class="as-link" data-open="${esc(r.ID)}"><strong>${esc(r.ID)}</strong></button>`, csv: (r) => r.ID },
        { key: "sev", label: "Severity", width: 100, sortKey: "severity", render: (r) => sevBadge(r.Severity), csv: (r) => r.Severity },
        { key: "title", label: "Title", width: 320, sortKey: "title", render: (r) => esc(r.Title), csv: (r) => r.Title },
        { key: "asset", label: "Asset", width: 150, sortKey: "asset", render: (r) => `<span class="as-mono">${esc(r.Asset)}</span>`, csv: (r) => r.Asset },
        { key: "cve", label: "CVE", width: 130, sortKey: "cve", render: (r) => (r.CVE ? `<span class="as-mono">${esc(r.CVE)}</span>` : `<span class="ui-muted">none</span>`), csv: (r) => r.CVE },
        { key: "action", label: "Action", width: 140, sortKey: "action", render: (r) => esc(r["Action Type"]), csv: (r) => r["Action Type"] },
        { key: "target", label: "Automation target", width: 150, sortKey: "target", render: (r) => esc(r["Automation Target"]), csv: (r) => r["Automation Target"] },
        { key: "tier", label: "Risk tier", width: 190, sortKey: "tier", render: (r) => badge(TIER_TONE[r["Risk Tier"]] || "neutral", TIER_LABEL[r["Risk Tier"]] || r["Risk Tier"] || "unknown"), csv: (r) => r["Risk Tier"] },
        { key: "kev", label: "KEV", width: 70, sortKey: "kev", render: (r) => (r.KEV === "Yes" ? badge("critical", "KEV") : `<span class="ui-muted">${esc(r.KEV || "no")}</span>`), csv: (r) => r.KEV },
        { key: "epss", label: "EPSS", width: 80, sortKey: "epss", align: "right", render: (r) => esc(r.EPSS), csv: (r) => r.EPSS },
        { key: "pb", label: "Playbook", width: 110, render: (r) => (S.playbooks[r.ID] ? `<a href="/playbooks/${encodeURIComponent(S.playbooks[r.ID])}" data-link>View</a>` : `<span class="ui-muted">none</span>`), csv: (r) => S.playbooks[r.ID] || "" },
      ], rows: list, rowKey: (r) => r.ID, caption: "Remediation plan", csvName: "quanta-remediation-plan", storageKey: "remediation-plan", rowHeight: 46, maxHeight: 620,
      sort: { key: f.sort, dir: f.dir },
      onSort: (k) => { S.st.dir = S.st.sort === k && S.st.dir === "desc" ? "asc" : "desc"; S.st.sort = k; pushUrl(); paintBody(); },
      onOpen: openRow,
      emptyHtml: emptyState({ title: "No finding matches", body: "Clear a filter to see more.", iconName: "search" }),
    });
    $("#rp-table").addEventListener("click", (e) => { const b = e.target.closest("[data-open]"); if (b) { const r = rows().find((x) => x.ID === b.dataset.open); if (r) openRow(r); } });
  }

  function openRow(r) {
    const finding = S.findings.get(r.ID); const pb = S.playbooks[r.ID];
    const dr = openDrawer({ title: `${r.ID}: ${r.Title}`, width: 600, html: `<p class="as-badge-row">${sevBadge(r.Severity)} ${badge(TIER_TONE[r["Risk Tier"]] || "neutral", TIER_LABEL[r["Risk Tier"]] || r["Risk Tier"] || "unknown")} ${r.KEV === "Yes" ? badge("critical", "KEV") : ""}</p>
      <dl class="mx-facts">${[["Asset", r.Asset], ["CVE", r.CVE || "none"], ["EPSS", r.EPSS], ["Action", r["Action Type"]], ["Automation target", r["Automation Target"]]].map(([k, v]) => `<div class="mx-fact"><dt>${esc(k)}</dt><dd>${esc(v || "")}</dd></div>`).join("")}</dl>
      ${finding && finding.recommended_fix ? `<div class="mx-callout"><strong>Recommended fix</strong><p>${esc(finding.recommended_fix)}</p></div>` : ""}
      <h3 class="mx-h3">Playbook</h3>${pb ? `<p>A playbook was generated: <a href="/playbooks/${encodeURIComponent(pb)}" data-link><code>${esc(pb)}</code></a>. Quanta never runs it: it goes through the approval and change process.</p>` : `<p class="ui-muted">No playbook was generated for this finding${/^(none|manual)/i.test(r["Automation Target"] || "") ? ": no automated fixer exists for its asset type, so a person plans the change" : ". Run /remediate with generation enabled on the Run page (a dry run first) to produce one"}.</p>`}
      <p class="as-row" style="margin-top:12px"><a class="ui-btn ui-btn-ghost sx-btn-sm" href="/queue?highlight=${encodeURIComponent(r.ID)}" data-link>Find it in the live queue</a>${finding ? `<button type="button" class="ui-btn sx-btn-sm" id="rp-detail">Full finding detail</button>` : ""}<a class="ui-btn ui-btn-ghost sx-btn-sm" href="/remediation-approvals" data-link>Approvals</a></p>` });
    const b = dr.body.querySelector("#rp-detail");
    if (b) b.addEventListener("click", () => { dr.close(); setTimeout(() => openFindingDrawer(finding, { onChanged: () => {} }), 260); });
  }

  const signature = () => `${rows().length}|${rows().filter((r) => r.KEV === "Yes").length}|${Object.keys(S.playbooks).length}|${rows().filter((r) => r["Risk Tier"] === "manual-only").length}`;
  async function refreshNow(manual = false) {
    try {
      const before = signature(); await load(); touchDataAge($("#rp-age .ui-age"), S.loadedAt);
      if (manual || before !== signature()) { paintKpis(); if (!document.querySelector(".ui-drawer-root,.sx-modal-root")) paintBody(); }   // an unchanged refresh leaves the table and scroll position alone
      if (manual) toast("Refreshed.", { tone: "good", ms: 1800 });
    }
    catch (e) { if (manual) toast(`Could not refresh: ${e.message}`, { tone: "bad" }); }
  }

  try { await load(); } catch (e) { if (!alive) return; $("#rp-skel").hidden = true; $("#rp-body").innerHTML = `<div class="as-panel">${emptyState({ title: "The plan could not be loaded", body: e.message || "Try again in a moment.", iconName: "risk" })}</div>`; return; }
  if (!alive) return;
  $("#rp-skel").hidden = true; $("#rp-age").innerHTML = dataAgeBadge(S.loadedAt, { label: "Loaded" }); mountDataAge(container);
  paintKpis(); paintBody();
  $("#rp-refresh").addEventListener("click", () => refreshNow(true));
  autoRefresh(() => refreshNow(false), { every: 60000, onMode: setLive });

  const onKey = (e) => { if (e.key === "r" && !e.ctrlKey && !e.metaKey && !e.altKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) && !document.querySelector(".sx-modal-root,.ui-drawer-root,.pal-backdrop")) { e.preventDefault(); refreshNow(true); } };
  document.addEventListener("keydown", onKey); onCleanup(() => document.removeEventListener("keydown", onKey));
  registerShortcutHelp(["r"], "Remediation plan: reload the snapshot");
  pageActions([
    { label: "Remediation plan: KEV findings only", icon: "scan", run: () => { S.st.kev = true; pushUrl(); paintKpis(); paintBody(); } },
    { label: "Remediation plan: findings that need a change approval", icon: "scan", run: () => { S.st.tier = "needs-change-approval"; pushUrl(); paintKpis(); paintBody(); } },
    { label: "Remediation plan: findings with a generated playbook", icon: "scan", run: () => { S.st.pb = true; pushUrl(); paintKpis(); paintBody(); } },
    { label: "Remediation plan: run /remediate (Run page)", icon: "scan", run: () => nav("/run?pipeline=remediate") },
  ]);
  void TONE_CLASS; void plural;
}
