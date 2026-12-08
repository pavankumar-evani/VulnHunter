// Code scan results: what the last /quanta-scan run found in source code and build files, whether a fix has been checked, and how to fix each finding.
// The fixer opens a branch and stops; "Verified" is the separate check (a re-read of the fix branch), and "Not yet verified" is the honest default, never implied by a branch existing.
// Filters, sort and the highlighted finding are kept in the address bar. This page only reads: a scan, a fix or a verification is started from the Run page or Claude Code.
import { api } from "../api.js";
import { toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, touchDataAge, registerShortcutHelp, debounce, openDrawer } from "../ui.js";
import { liveBadge, copyText } from "../sxKit.js";
import { selectableTable, kpiStrip, autoRefresh, pageActions, skeletonPage, replaceSearch, wireCopy, copyButton } from "../mxKit.js";
import { esc, badge, sevBadge, panel, barRows, sevStack, pills, wirePills, nf, options } from "../asKit.js";
import { guidanceHtml } from "../guidanceView.js";
import { sortRows } from "../tableMath.js";
import { SEVERITIES, categoryFor, scanKpis, scanFilter, VERIFY_LABEL, sevCounts, plural } from "../appsecLogic.js";

export const title = "/quanta-scan — Code Scan Results";
// Other pages (and the old module) imported this from here.
export { categoryFor };

const NOTE = "What the last code scan found in source code and build files. A finding is only marked verified after a separate check of the fix branch re-reads it; until then it says so.";
const idNum = (id) => { const m = /(\d+)$/.exec(String(id)); return m ? Number(m[1]) : 0; };
const verifiedKey = (f) => (f.verification ? f.verification.status : "none");
const SORTERS = {
  id: [(f) => idNum(f.ID), "number"], title: [(f) => f.Title, "text"], severity: [(f) => f.Severity, "severity"], category: [(f) => f._category, "text"], cwe: [(f) => f.CWE, "text"], file: [(f) => f.File, "text"],
  fixable: [(f) => (f["Auto-fixable?"] === "Yes" ? 1 : 0), "number"], verified: [(f) => ({ resolved: 3, inconclusive: 2, "still-present": 1, none: 0 })[verifiedKey(f)], "number"],
};
function readState(search) {
  const p = new URLSearchParams(search);
  const v = p.get("verified");
  return { severity: SEVERITIES.includes(p.get("severity")) ? p.get("severity") : "all", category: p.get("category") || "all", fixable: ["yes", "no"].includes(p.get("fixable")) ? p.get("fixable") : "all",
    verified: ["resolved", "still-present", "inconclusive", "none"].includes(v) ? v : "all", q: p.get("q") || "", sort: SORTERS[p.get("sort")] ? p.get("sort") : "severity", dir: p.get("dir") === "asc" ? "asc" : "desc", highlight: p.get("highlight") || "" };
}
function writeState(s) {
  const p = new URLSearchParams();
  for (const k of ["severity", "category", "fixable", "verified"]) if (s[k] !== "all") p.set(k, s[k]);
  if (s.q) p.set("q", s.q);
  if (s.sort !== "severity" || s.dir !== "desc") { p.set("sort", s.sort); p.set("dir", s.dir); }
  if (s.highlight) p.set("highlight", s.highlight);
  const t = p.toString();
  return t ? `?${t}` : "";
}

export async function render(container) {
  const S = { st: readState(window.location.search), data: null, findings: [], loadedAt: 0, mode: "idle", flashed: false };
  let alive = true; onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  let table = null;

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>Code scan results</h2><p>${esc(NOTE)}</p></div>
      <div class="sx-row"><span id="cs-live"></span><span id="cs-age"></span><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="cs-refresh">Refresh</button><a class="ui-btn sx-btn-sm" href="/run" data-link>Run a scan</a></div></div>
    <div id="cs-skel">${skeletonPage(6)}</div><div id="cs-kpis" class="sx-kpis mx-kpis" hidden></div><div id="cs-body"></div></div>`;
  const setLive = (m) => { S.mode = m; const el = $("#cs-live"); if (el) el.innerHTML = liveBadge(m); };
  setLive("idle");

  async function load() {
    const vh = await api.quanta_scan();
    if (!alive) return;
    S.data = vh; S.findings = vh.available ? vh.findings.map((f) => ({ ...f, _category: categoryFor(f.CWE, f.File) })) : []; S.loadedAt = Date.now();
  }
  const pushUrl = () => replaceSearch(writeState(S.st));
  const view = () => {
    const s = SORTERS[S.st.sort] || SORTERS.severity;
    return sortRows(scanFilter(S.findings, { severity: S.st.severity, category: S.st.category, fixable: S.st.fixable, verified: S.st.verified, q: S.st.q }), s[0], s[1], S.st.dir);
  };

  function paintKpis() {
    const k = scanKpis(S.findings); const st = S.st;
    kpiStrip($("#cs-kpis"), [
      { key: "all", label: "Findings", value: k.total, pressed: ["severity", "fixable", "verified"].every((x) => st[x] === "all") && !st.q && st.category === "all" },
      { key: "Critical", label: "Critical", value: k.Critical, tone: k.Critical ? "danger" : "good", pressed: st.severity === "Critical" },
      { key: "High", label: "High", value: k.High, tone: k.High ? "warn" : "good", pressed: st.severity === "High" },
      { key: "fixable", label: "Safe to auto-fix", value: k.autoFixable, hint: "A fix the fixer can apply mechanically on a new branch. A person still reviews and merges it.", pressed: st.fixable === "yes" },
      { key: "resolved", label: "Verified resolved", value: k.verified, tone: k.verified ? "good" : "", pressed: st.verified === "resolved", hint: "A separate check re-read the fix branch and the problem was gone." },
      { key: "still-present", label: "Still present after a fix", value: k.stillPresent, tone: k.stillPresent ? "danger" : "good", pressed: st.verified === "still-present" },
      { key: "none", label: "Not yet verified", value: k.unverified, pressed: st.verified === "none" },
    ], (key) => {
      const s = S.st;
      if (key === "all") Object.assign(s, { severity: "all", fixable: "all", verified: "all", category: "all", q: "" });
      else if (SEVERITIES.includes(key)) s.severity = s.severity === key ? "all" : key;
      else if (key === "fixable") s.fixable = s.fixable === "yes" ? "all" : "yes";
      else s.verified = s.verified === key ? "all" : key;
      pushUrl(); paintKpis(); paintBody();
    });
  }

  function verifyCell(v) {
    if (!v) return `<span class="ui-muted" data-tooltip="No /quanta-scan --verify run has checked this finding yet">Not yet verified</span>`;
    const [tone, label] = VERIFY_LABEL[v.status] || ["warn", v.status];
    return `<span data-tooltip="${esc(v.detail || "")}">${badge(tone, label)}</span>`;
  }

  function paintBody() {
    const d = S.data;
    if (!d || !d.available) {
      $("#cs-kpis").hidden = true;
      $("#cs-body").innerHTML = `<div class="as-panel">${emptyState({ title: "No code scan results yet", body: "SECURITY_REPORT.md is written by /quanta-scan. Run it from the Run page (a dry run first, then confirm) or in Claude Code with /quanta-scan <path>. Scanner findings from other tools (SARIF, SCA, DAST) appear in the remediation queue instead.", actionLabel: "Open the Run page", actionHref: "/run", iconName: "scan" })}</div>`;
      return;
    }
    const st = S.st; const list = view(); const cats = [...new Set(S.findings.map((f) => f._category))].sort();
    const catRows = cats.map((c) => ({ label: c, value: S.findings.filter((f) => f._category === c).length })).sort((a, b) => b.value - a.value);
    const sev = sevCounts(S.findings, (f) => f.Severity);
    $("#cs-body").innerHTML = `<div class="as-grid2">${panel("By severity", `${sevStack(sev, "Code scan findings by severity")}<p class="as-note">${esc(d.title || "")}</p><p class="as-note">Branch with the fixes: <span class="as-mono">${esc(d.branch || "none")}</span> ${d.branch ? copyButton(d.branch, "Copy branch") : ""}</p>`)}
        ${panel("By category", barRows(catRows.map((r) => ({ ...r, href: `?category=${encodeURIComponent(r.label)}` })), { empty: "No findings." }) + `<p class="as-note">Categories are a plain CWE-based grouping (injection, secrets, authentication and crypto, insecure configuration, container, API); anything unmapped is "Other", not guessed.</p>`)}</div>
      <div id="cs-note"></div>
      <div class="as-panel"><div class="as-tools" role="search"><input type="search" class="sx-field" id="s-q" placeholder="Search id, title, file or CWE" value="${esc(st.q)}" aria-label="Search findings" style="flex:1 1 200px">
        <select class="sx-field" id="s-sev" aria-label="Severity">${options([{ value: "all", label: "Any severity" }, ...SEVERITIES.map((s) => ({ value: s, label: s }))], st.severity)}</select>
        <select class="sx-field" id="s-cat" aria-label="Category">${options([{ value: "all", label: "Any category" }, ...cats.map((c) => ({ value: c, label: c }))], st.category)}</select>
        <select class="sx-field" id="s-fix" aria-label="Auto-fixable">${options([{ value: "all", label: "Auto-fixable or not" }, { value: "yes", label: "Auto-fixable" }, { value: "no", label: "Needs a person" }], st.fixable)}</select>
        <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="s-copy">Copy link</button></div>
        <div style="margin-top:8px">${pills("Verification", [{ id: "all", label: "Any" }, { id: "resolved", label: "Resolved" }, { id: "still-present", label: "Still present" }, { id: "inconclusive", label: "Inconclusive" }, { id: "none", label: "Not yet verified" }], st.verified)}</div></div>
      <div class="as-panel" style="padding:0"><div id="cs-table"></div></div>
      <p class="as-note">Showing ${nf(list.length)} of ${nf(S.findings.length)}. Press <kbd>Enter</kbd> on a row for the fix guidance. To check a fix, run <code>/quanta-scan &lt;path&gt; --verify FINDING-ID BRANCH</code> in Claude Code; the result appears in the Verified column.</p>`;
    const q = $("#s-q");
    q.addEventListener("input", debounce(() => { S.st.q = q.value; pushUrl(); paintKpis(); paintBody(); const i = $("#s-q"); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 280));
    $("#s-sev").addEventListener("change", (e) => { S.st.severity = e.target.value; pushUrl(); paintKpis(); paintBody(); });
    $("#s-cat").addEventListener("change", (e) => { S.st.category = e.target.value; pushUrl(); paintKpis(); paintBody(); });
    $("#s-fix").addEventListener("change", (e) => { S.st.fixable = e.target.value; pushUrl(); paintKpis(); paintBody(); });
    $("#s-copy").addEventListener("click", () => copyText(`${window.location.origin}${window.location.pathname}${writeState(S.st)}`, "Link copied"));
    wirePills($("#cs-body"), (id) => { S.st.verified = id; pushUrl(); paintKpis(); paintBody(); });
    wireCopy($("#cs-body"), copyText);
    $("#cs-body").querySelectorAll("a[href^='?category=']").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); S.st.category = new URLSearchParams(a.getAttribute("href")).get("category"); pushUrl(); paintKpis(); paintBody(); }));
    table = selectableTable($("#cs-table"), {
      columns: [
        { key: "id", label: "ID", width: 90, sortKey: "id", render: (f) => `<button type="button" class="as-link" data-open="${esc(f.ID)}"><strong>${esc(f.ID)}</strong></button>`, csv: (f) => f.ID },
        { key: "title", label: "Title", width: 300, sortKey: "title", render: (f) => esc(f.Title), csv: (f) => f.Title },
        { key: "sev", label: "Severity", width: 100, sortKey: "severity", render: (f) => sevBadge(f.Severity), csv: (f) => f.Severity },
        { key: "cat", label: "Category", width: 130, sortKey: "category", render: (f) => esc(f._category), csv: (f) => f._category },
        { key: "cwe", label: "CWE", width: 100, sortKey: "cwe", render: (f) => esc(f.CWE), csv: (f) => f.CWE },
        { key: "file", label: "File", width: 200, sortKey: "file", render: (f) => `<span class="as-mono">${esc(f.File)}</span>`, csv: (f) => f.File },
        { key: "fix", label: "Auto-fixable", width: 120, sortKey: "fixable", render: (f) => (f["Auto-fixable?"] === "Yes" ? badge("good", "Yes") : badge("neutral", "Needs a person")), csv: (f) => f["Auto-fixable?"] },
        { key: "ver", label: "Verified", width: 150, sortKey: "verified", render: (f) => verifyCell(f.verification), csv: (f) => (f.verification ? f.verification.status : "not-yet-verified") },
      ], rows: list, rowKey: (f) => f.ID, caption: "Code scan findings", csvName: "quanta-code-scan", storageKey: "code-scan", rowHeight: 46, maxHeight: 620,
      sort: { key: st.sort, dir: st.dir },
      onSort: (k) => { S.st.dir = S.st.sort === k && S.st.dir === "desc" ? "asc" : "desc"; S.st.sort = k; pushUrl(); paintBody(); },
      onOpen: (f) => openFinding(f),
      emptyHtml: emptyState({ title: "No finding matches", body: "Clear a filter to see more.", iconName: "search" }),
    });
    $("#cs-table").addEventListener("click", (e) => { const b = e.target.closest("[data-open]"); if (b) { const f = S.findings.find((x) => x.ID === b.dataset.open); if (f) openFinding(f); } });
    applyHighlight(list);
  }

  // A global-search result links here with ?highlight=<id>: scroll to it once, and say so when a filter hides it.
  function applyHighlight(list) {
    const id = S.st.highlight; const note = $("#cs-note");
    if (!id || !note) return;
    const hit = table && table.scrollToKey(id) >= 0;
    if (hit) { note.innerHTML = ""; return; }
    note.innerHTML = `<div class="as-panel"><p class="as-inline-warn" role="status">${S.findings.some((f) => f.ID === id) ? `Finding ${esc(id)} exists but a filter above hides it.` : `Finding ${esc(id)} was not found in the current scan.`}</p></div>`;
    void list;
  }

  async function openFinding(f) {
    const v = f.verification;
    const dr = openDrawer({ title: `${f.ID}: ${f.Title}`, width: 640, html: `<p class="as-badge-row">${sevBadge(f.Severity)} ${badge("neutral", f._category)} ${f["Auto-fixable?"] === "Yes" ? badge("good", "Auto-fixable") : badge("neutral", "Needs a person")} ${verifyCell(v)}</p>
      <dl class="mx-facts"><div class="mx-fact"><dt>File</dt><dd><span class="as-mono">${esc(f.File)}</span></dd></div><div class="mx-fact"><dt>CWE</dt><dd>${esc(f.CWE || "none")}</dd></div>${v ? `<div class="mx-fact"><dt>Verification</dt><dd>${esc(v.detail || v.status)}</dd></div>` : ""}</dl>
      ${v ? "" : `<p class="as-note">To check a fix, run <code>/quanta-scan &lt;path&gt; --verify ${esc(f.ID)} &lt;branch&gt;</code> in Claude Code ${copyButton(`/quanta-scan <path> --verify ${f.ID} <branch>`, "Copy command")}</p>`}
      <h3 class="mx-h3">How to fix</h3><div id="cs-guide"><p class="ui-muted">Loading guidance…</p></div>` });
    wireCopy(dr.body, copyText);
    try {
      const g = await api.guidanceLookup({ cwe: f.CWE || "", title: f.Title || "", file: f.File || "", severity: f.Severity || "", scan_type: "sast", auto_fixable: f["Auto-fixable?"] || "" });
      const box = dr.body.querySelector("#cs-guide"); if (box) box.innerHTML = guidanceHtml(g);
    } catch (err) { const box = dr.body.querySelector("#cs-guide"); if (box) box.innerHTML = `<p class="as-inline-err">Guidance could not be loaded (${esc(err.message || String(err))}).</p>`; }
  }

  const signature = () => S.findings.map((f) => `${f.ID}:${verifiedKey(f)}`).join(",");
  async function refreshNow(manual = false) {
    try {
      const before = signature(); await load(); touchDataAge($("#cs-age .ui-age"), S.loadedAt);
      if (manual || before !== signature()) { paintKpis(); if (!document.querySelector(".ui-drawer-root,.sx-modal-root")) paintBody(); }   // an unchanged refresh leaves the table and scroll position alone
      if (manual) toast("Refreshed.", { tone: "good", ms: 1800 });
    }
    catch (e) { if (manual) toast(`Could not refresh: ${e.message}`, { tone: "bad" }); }
  }

  try { await load(); } catch (e) { if (!alive) return; $("#cs-skel").hidden = true; $("#cs-body").innerHTML = `<div class="as-panel">${emptyState({ title: "The scan results could not be loaded", body: e.message || "Try again in a moment.", iconName: "risk" })}</div>`; return; }
  if (!alive) return;
  $("#cs-skel").hidden = true; $("#cs-age").innerHTML = dataAgeBadge(S.loadedAt, { label: "Loaded" }); mountDataAge(container);
  paintKpis(); paintBody();
  $("#cs-refresh").addEventListener("click", () => refreshNow(true));
  autoRefresh(() => refreshNow(false), { every: 30000, onMode: setLive });

  const onKey = (e) => { if (e.key === "r" && !e.ctrlKey && !e.metaKey && !e.altKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) && !document.querySelector(".sx-modal-root,.ui-drawer-root,.pal-backdrop")) { e.preventDefault(); refreshNow(true); } };
  document.addEventListener("keydown", onKey); onCleanup(() => document.removeEventListener("keydown", onKey));
  registerShortcutHelp(["r"], "Code scan: reload the results");
  pageActions([
    { label: "Code scan: Critical findings", icon: "scan", run: () => { S.st.severity = "Critical"; pushUrl(); paintKpis(); paintBody(); } },
    { label: "Code scan: auto-fixable findings", icon: "scan", run: () => { S.st.fixable = "yes"; pushUrl(); paintKpis(); paintBody(); } },
    { label: "Code scan: findings still present after a fix", icon: "scan", run: () => { S.st.verified = "still-present"; pushUrl(); paintKpis(); paintBody(); } },
  ]);
  void plural;
}
