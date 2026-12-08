// Application security: where the application layer stands, in one place. Registered applications ranked by risk, what is known to be exploited (CISA KEV, EPSS),
// how old the open findings are, which teams carry them, whether supply-chain evidence (an SBOM) exists, and how fast fix pull requests move. Every tile and bar
// opens the same findings pre-filtered, either here or on the remediation queue. This is a roll-up of data Quanta already holds (the code scan, the queue, the
// application register, the fix-PR history); nothing here is a separate data source. Filters, sort and tab are kept in the address bar.
import { api } from "../api.js";
import { toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, touchDataAge, registerShortcutHelp, debounce, tipAttr } from "../ui.js";
import { liveBadge, copyText } from "../sxKit.js";
import { selectableTable, kpiStrip, tabBar, wireTabBar, autoRefresh, pageActions, skeletonPage, replaceSearch, meter } from "../mxKit.js";
import { esc, badge, sevBadge, panel, barRows, sevStack, pills, wirePills, nf, options } from "../asKit.js";
import { openFindingDrawer } from "../findingDrawer.js";
import { filterByTenant, tenantBannerHtml } from "../tenant.js";
import { buildOwnerTeamMaps } from "../assetLookup.js";
import { aiTrendAnalysisFabHtml, wireAiTrendAnalysis } from "../aiTrendAnalysis.js";
import { setInsightsContent, insightSectionHtml, insightAlertHtml } from "../insightsPanel.js";
import { sortRows } from "../tableMath.js";
import {
  SEVERITIES, appFindings, isKev, epssOf, categoryRows, distinctTotal, exposure, ageBuckets, teamBreakdown, rankApplications, riskTone, supplyChain, velocityView, fmtHours,
  categoryFor, queueHref, sevCounts, pct, plural,
} from "../appsecLogic.js";

export const title = "Application Vulnerabilities";
// Kept for any module that imported it from here before the page was rebuilt.
export { categoryFor };

const TABS = [["overview", "Overview"], ["applications", "Applications"], ["findings", "Findings"], ["delivery", "Supply chain and fixes"]];
const TYPES = [["all", "All types"], ["sast", "Code scan"], ["sca", "Dependencies"], ["dast", "Running app"], ["secrets", "Secret scanning"], ["container", "Container images"]];
const NOTE = "Registered applications ranked by risk, what is known to be exploited, how old the open findings are, who carries them, and whether fix pull requests are moving. A roll-up of data Quanta already holds, not a separate source: every figure opens the same findings pre-filtered.";

// A finding from either source, in one shape the table can sort. SAST (the code scan) has no asset, CVE or SLA of its own; the cells say so instead of guessing.
function toRow(f, teamByAsset, now) {
  const first = Date.parse(f.first_seen);
  return {
    id: f.id, kind: "queue", raw: f, title: f.title, severity: f.severity, type: f.scan_type, asset: (f.asset || {}).name || "", cve: f.cve || "", kev: isKev(f), epss: epssOf(f),
    due: f.sla ? f.sla.days_remaining : null, breached: !!(f.sla && f.sla.breached), age: Number.isNaN(first) ? null : Math.floor((now - first) / 86400000), team: f.team || teamByAsset.get((f.asset || {}).name) || "",
  };
}
const sastRow = (f) => ({ id: f.ID, kind: "sast", raw: f, title: f.Title, severity: f.Severity, type: "sast", asset: f.File || "", cve: "", kev: false, epss: null, due: null, breached: false, age: null, team: "", cwe: f.CWE || "" });

function readState(search) {
  const p = new URLSearchParams(search);
  const tab = TABS.some(([k]) => k === p.get("tab")) ? p.get("tab") : "overview";
  return {
    tab, type: TYPES.some(([k]) => k === p.get("type")) ? p.get("type") : "all", sev: SEVERITIES.includes(p.get("sev")) ? p.get("sev") : "all", kev: p.get("kev") === "true", epss: p.get("epss") === "true",
    team: p.get("team") || "all", q: p.get("q") || "", sort: SORTERS[p.get("sort")] ? p.get("sort") : "risk", dir: p.get("dir") === "asc" ? "asc" : "desc",
  };
}
function writeState(s) {
  const p = new URLSearchParams();
  if (s.tab !== "overview") p.set("tab", s.tab);
  if (s.tab !== "findings") return p.toString() ? `?${p}` : "";   // the filters belong to the Findings view only
  if (s.type !== "all") p.set("type", s.type);
  if (s.sev !== "all") p.set("sev", s.sev);
  if (s.kev) p.set("kev", "true");
  if (s.epss) p.set("epss", "true");
  if (s.team !== "all") p.set("team", s.team);
  if (s.q) p.set("q", s.q);
  if (s.sort !== "risk" || s.dir !== "desc") { p.set("sort", s.sort); p.set("dir", s.dir); }
  const t = p.toString();
  return t ? `?${t}` : "";
}
const sevIdx = (s) => { const i = SEVERITIES.indexOf(s); return i < 0 ? 3 : i; };
const SORTERS = {
  risk: [(r) => (r.kev ? 1000 : 0) + (r.epss ?? 0) * 100 + (4 - sevIdx(r.severity)) * 10, "number"],
  severity: [(r) => r.severity, "severity"], id: [(r) => r.id, "text"], title: [(r) => r.title, "text"], asset: [(r) => r.asset, "text"], type: [(r) => r.type, "text"], epss: [(r) => r.epss, "number"],
  due: [(r) => r.due, "number"], age: [(r) => r.age, "number"], team: [(r) => r.team, "text"], kev: [(r) => (r.kev ? 1 : 0), "number"],
};

export async function render(container) {
  const S = { st: readState(window.location.search), queue: [], sast: [], apps: [], unregistered: [], vel: null, teamByAsset: new Map(), loadedAt: 0, now: Date.now(), mode: "idle", sastAvailable: false };
  let alive = true; onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>Application security</h2><p>${esc(NOTE)}</p></div>
      <div class="sx-row"><span id="as-live"></span><span id="as-age"></span><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="as-refresh">Refresh</button></div></div>
    <div id="as-tenant">${tenantBannerHtml()}</div><div id="as-skel">${skeletonPage(6)}</div><div id="as-kpis" class="sx-kpis mx-kpis" hidden></div><div id="as-tabs"></div><div id="as-body"></div></div>`;

  const setLive = (m) => { S.mode = m; const el = $("#as-live"); if (el) el.innerHTML = liveBadge(m); };
  setLive("idle");

  async function load() {
    const [scan, queue, assets, apps, vel] = await Promise.all([api.quanta_scan(), api.queue(), api.assetsList().catch(() => ({ assets: [] })), api.applications().catch(() => ({ applications: [], unregistered: [] })), api.gitopsVelocity().catch(() => null)]);
    if (!alive) return;
    S.sastAvailable = !!scan.available; S.sast = scan.available ? scan.findings : [];
    S.queue = appFindings(filterByTenant(queue.findings));
    S.teamByAsset = buildOwnerTeamMaps(assets.assets || []).teamByAssetName;
    S.apps = apps.applications || []; S.unregistered = apps.unregistered || []; S.vel = vel; S.loadedAt = Date.now(); S.now = S.loadedAt;
  }
  const rowsAll = () => [...S.queue.map((f) => toRow(f, S.teamByAsset, S.now)), ...S.sast.map(sastRow)];
  const teams = () => [...new Set(rowsAll().map((r) => r.team).filter(Boolean))].sort();
  function filtered() {
    const f = S.st; const q = f.q.trim().toLowerCase();
    return rowsAll().filter((r) => (f.type === "all" || r.type === f.type) && (f.sev === "all" || r.severity === f.sev) && (!f.kev || r.kev) && (!f.epss || (r.epss ?? 0) >= 0.5)
      && (f.team === "all" || r.team === f.team) && (!q || `${r.id} ${r.title} ${r.asset} ${r.cve}`.toLowerCase().includes(q)));
  }
  const pushUrl = () => replaceSearch(writeState(S.st));
  const queueCount = (pred) => S.queue.filter(pred).length;
  const nav = (path) => { window.history.pushState({}, "", path); window.dispatchEvent(new PopStateEvent("popstate")); };

  // ------------------------------------------------------------------ KPI strip: each tile is a filter or a jump
  function paintKpis() {
    const rows = categoryRows({ sast: S.sast, queue: S.queue }); const total = distinctTotal(rows);
    const ex = exposure(S.queue); const sup = supplyChain(S.apps, S.unregistered); const vv = velocityView(S.vel); const st = S.st;
    const crit = rowsAll().filter((r) => r.severity === "Critical").length;
    kpiStrip($("#as-kpis"), [
      { key: "all", label: "Open application findings", value: total, hint: "Code scan, dependencies, running app, secret scanning and container images, counted once. The code scan's sub-groups are not added twice.", pressed: st.tab === "findings" && st.type === "all" && st.sev === "all" && !st.kev && !st.epss },
      { key: "critical", label: "Critical", value: crit, tone: crit ? "danger" : "good", pressed: st.sev === "Critical" },
      { key: "kev", label: "On the CISA KEV list", value: ex.kev, tone: ex.kev ? "danger" : "good", hint: "Confirmed exploited in the wild. Dependency, running-app, secret and container findings with a CVE.", pressed: st.kev },
      { key: "epss", label: "EPSS 50% or more", value: ex.highEpss, tone: ex.highEpss ? "warn" : "good", hint: "FIRST.org's estimate that this CVE is exploited in the next 30 days.", pressed: st.epss },
      { key: "apps", label: "Applications registered", value: S.apps.length, hint: S.unregistered.length ? `${S.unregistered.length} asset(s) with findings are not registered as applications.` : "Every asset with findings is registered.", pressed: st.tab === "applications" },
      { key: "sbom", label: "With an SBOM", value: S.apps.length ? sup.coverage : "n/a", suffix: S.apps.length ? "%" : "", hint: "A Software Bill of Materials is what lets Quanta tell you which application a vulnerable library is in.", pressed: st.tab === "delivery" },
      { key: "prs", label: "Open fix pull requests", value: vv ? vv.open : "n/a", tone: vv && vv.failing ? "warn" : "", hint: vv ? `${vv.waiting} waiting for review, ${vv.failing} failing checks. Opens the fix pull request board.` : "Fix pull request history was not available." },
    ], (key) => {
      const s = S.st;
      if (key === "apps") { go("applications"); return; }
      if (key === "sbom") { go("delivery"); return; }
      if (key === "prs") { nav("/fix-prs"); return; }
      if (key === "all") Object.assign(s, { type: "all", sev: "all", kev: false, epss: false, team: "all", q: "" });
      else if (key === "critical") s.sev = s.sev === "Critical" ? "all" : "Critical";
      else if (key === "kev") s.kev = !s.kev;
      else if (key === "epss") s.epss = !s.epss;
      go("findings");
    });
  }

  function paintTabs() { $("#as-tabs").innerHTML = tabBar("Application security views", TABS.map(([id, label]) => ({ id, label })), S.st.tab); wireTabBar($("#as-tabs .mx-tabs"), (id) => go(id)); }
  function go(tab) { S.st.tab = tab; pushUrl(); paintKpis(); paintTabs(); show(); }
  const body = (h) => { $("#as-body").innerHTML = h; };
  function show() { ({ overview, applications, findings, delivery })[S.st.tab](); }

  // ------------------------------------------------------------------ overview
  function overview() {
    const rows = categoryRows({ sast: S.sast, queue: S.queue }); const all = [...S.queue, ...S.sast.map((f) => ({ severity: f.Severity }))];
    const sev = sevCounts(all); const ex = exposure(S.queue); const age = ageBuckets(S.queue, S.now); const tb = teamBreakdown(S.queue, S.teamByAsset).slice(0, 6);
    const expo = [["On the KEV list", ex.kev, queueHref({ kevOnly: true }), "bad"], ["EPSS 50% or more", ex.highEpss, queueHref({ highEpssOnly: true }), "warn"], ["KEV and EPSS 50% or more", ex.both, queueHref({ kevOnly: true, highEpssOnly: true }), "bad"], ["Linked to ransomware campaigns", ex.ransomware, queueHref({ kevOnly: true }), "bad"], ["A public proof of concept exists", ex.poc, queueHref({}), "warn"]];
    body(`${all.length ? "" : `<div class="as-panel">${emptyState({ title: "No application findings yet", body: "This page fills from three feeds: the code scan (/quanta-scan, or the Run page), dependency, running-app, secret and container findings ingested from scanners (POST /api/ingest/sarif or a connector), and the application register. Nothing has arrived from any of them.", actionLabel: "Open the Run page", actionHref: "/run", iconName: "scan" })}</div>`}
      <div class="as-grid3" role="list" aria-label="Finding categories">${rows.map((r) => `<a class="as-cat${r.subset ? " subset" : ""}" role="listitem" href="${esc(r.href)}" data-link><span class="as-big as-num">${nf(r.count)}</span><h4>${esc(r.label)}</h4>${sevStack(r.sev, `${r.label} by severity`)}<p>${esc(r.note)}</p></a>`).join("")}</div>
      <p class="as-note">Dashed tiles are parts of the code scan, so they are already inside "Static analysis" and are not added to the total of ${nf(distinctTotal(rows))}.</p>
      <div class="as-grid2">
        ${panel("Known to be exploited", `<div class="as-bars">${expo.map(([l, v, h, t]) => `<div><span class="mx-clip"><a href="${esc(h)}" data-link>${esc(l)}</a></span><span class="as-bar ${t}" role="img" aria-label="${esc(l)}: ${v}"><i style="width:${Math.max(v ? 3 : 0, pct(v, ex.total || 1))}%"></i></span><b>${nf(v)}</b></div>`).join("")}</div>
          <p class="as-note">Out of ${plural(ex.total, "dependency, running-app, secret or container finding")}. Code-scan findings have no CVE, so they carry neither signal; that is a fact about the data, not a clean result.</p>`)}
        ${panel("By severity", `${sevStack(sev, "All application findings by severity")}<div style="margin-top:10px">${barRows(SEVERITIES.map((s) => ({ label: s, value: sev[s], href: `?tab=findings&sev=${s}`, tone: s === "Critical" ? "bad" : s === "High" ? "warn" : "" })), { empty: "No findings." })}</div>`)}
        ${panel("How long they have been open", `${S.queue.length ? barRows(Object.entries(age.buckets).map(([k, v]) => ({ label: k, value: v, tone: k === "Over 90 days" ? "bad" : k === "61-90 days" ? "warn" : "" }))) : `<p class="as-note">No queue findings to age.</p>`}<p class="as-note">Dependency, running-app, secret and container findings only. The code scan records no first-seen date${age.unknown ? `, and ${plural(age.unknown, "finding")} here has none either` : ""}.</p>`)}
        ${panel("Who carries them", tb.length ? `<div class="as-scroll"><table class="data-table"><thead><tr><th scope="col">Team</th><th scope="col" class="num">Open</th><th scope="col" class="num">Critical</th><th scope="col" class="num">KEV</th></tr></thead><tbody>${tb.map((t) => `<tr><td>${t.team === "Unassigned" ? `<a href="/ownership" data-link>Unassigned</a>` : `<a href="?tab=findings&team=${encodeURIComponent(t.team)}">${esc(t.team)}</a>`}</td><td class="num">${nf(t.total)}</td><td class="num">${nf(t.critical)}</td><td class="num">${nf(t.kev)}</td></tr>`).join("")}</tbody></table></div>` : `<p class="as-note">No findings to attribute.</p>`)}
      </div>
      <p class="as-note">Teams come from asset ownership (<a href="/ownership" data-link>Ownership</a>). Code-scan findings have no asset, so they are not attributed to a team.</p>${aiTrendAnalysisFabHtml("appsec-hub")}`);
    wireStateLinks();
    wireAiTrendAnalysis(container, "appsec-hub", "application", async () => ({
      "Code scan findings": S.sast.length, "Dependency (SCA) findings": queueCount((f) => f.scan_type === "sca"), "Running-app (DAST) findings": queueCount((f) => f.scan_type === "dast"),
      "Repository secret scanning findings": queueCount((f) => f.scan_type === "secrets"), "Container image findings": queueCount((f) => f.scan_type === "container"),
      "KEV-listed": ex.kev, "EPSS 50% or more": ex.highEpss, "Severity mix": SEVERITIES.map((s) => `${s}=${sev[s]}`).join(", "), "Teams, top 5": tb.slice(0, 5).map((t) => `${t.team}=${t.total}`).join(", "),
    }), "Application Security (code scan, dependencies, running app, secrets, containers)");
  }
  // Links that only change this page's filter state: handled here so the 30 MB queue is not fetched again.
  function wireStateLinks() {
    container.querySelectorAll("a[href^='?tab=']").forEach((a) => a.addEventListener("click", (e) => {
      e.preventDefault(); e.stopPropagation();
      S.st = readState(a.getAttribute("href")); pushUrl(); paintKpis(); paintTabs(); show();
    }));
  }

  // ------------------------------------------------------------------ applications ranked by risk
  function applications() {
    const ranked = rankApplications(S.apps); const max = Math.max(1, ...ranked.map((a) => a.risk));
    if (!ranked.length) {
      body(`<div class="as-panel">${emptyState({ title: "No applications are registered yet", body: `Register an application (name, owner, Git repository, business criticality, internet exposure) and Quanta ranks it here by what is open against it. ${S.unregistered.length ? `${plural(S.unregistered.length, "asset")} with findings could be registered.` : ""}`, actionLabel: "Register an application", actionHref: "/applications", iconName: "scan" })}</div>`);
      return;
    }
    body(`<div class="as-panel"><p class="as-note" style="margin:0 0 8px">Risk is a plain sum you can read: 10 per Critical, 8 per KEV, half a point per open finding (capped), plus 6 if internet-facing and up to 8 for business criticality. It orders the list; it is not a probability.</p><div id="as-apps"></div></div>
      ${S.unregistered.length ? `<p class="as-note">${plural(S.unregistered.length, "asset")} with findings ${S.unregistered.length === 1 ? "is" : "are"} not registered as applications (${esc(S.unregistered.slice(0, 5).join(", "))}${S.unregistered.length > 5 ? ", ..." : ""}). <a href="/applications" data-link>Register them</a> to rank them here.</p>` : ""}`);
    selectableTable($("#as-apps"), {
      columns: [
        { key: "name", label: "Application", width: 220, render: (a) => `<a href="/applications?app=${encodeURIComponent(a.name)}" data-link><strong>${esc(a.name)}</strong></a><span class="mx-sub">${esc(a.environment || "")}${a.team ? ` &middot; ${esc(a.team)}` : ""}</span>`, csv: (a) => a.name },
        { key: "risk", label: "Risk", width: 150, render: (a) => `<span class="as-bar ${riskTone(a.risk, max)}" role="img" aria-label="Risk ${Math.round(a.risk)} of ${Math.round(max)}"><i style="width:${Math.max(3, (a.risk / max) * 100)}%"></i></span>`, csv: (a) => Math.round(a.risk) },
        { key: "critical", label: "Critical", width: 80, align: "right", render: (a) => nf(a.critical || 0), csv: (a) => a.critical || 0 },
        { key: "kev", label: "KEV", width: 70, align: "right", render: (a) => nf(a.kev || 0), csv: (a) => a.kev || 0 },
        { key: "findings", label: "Open", width: 70, align: "right", render: (a) => nf(a.findings || 0), csv: (a) => a.findings || 0 },
        { key: "deps", label: "In libraries", width: 90, align: "right", render: (a) => nf(a.dependency_findings || 0), csv: (a) => a.dependency_findings || 0 },
        { key: "exposure", label: "Exposure", width: 120, render: (a) => (a.internet_facing ? badge("high", "Internet-facing") : badge("neutral", "Internal")), csv: (a) => (a.internet_facing ? "internet-facing" : "internal") },
        { key: "crit", label: "Business criticality", width: 130, render: (a) => esc(a.business_criticality || "unknown"), csv: (a) => a.business_criticality || "" },
        { key: "sbom", label: "SBOM", width: 100, render: (a) => (a.sbom ? badge("good", `${a.sbom.components} parts`) : badge("warn", "None")), csv: (a) => (a.sbom ? a.sbom.components : "") },
        { key: "repo", label: "Repository", width: 180, render: (a) => (a.repo ? `<span class="as-mono">${esc(a.repo)}</span>` : `<span class="ui-muted">not set</span>`), csv: (a) => a.repo || "" },
      ], rows: ranked, rowKey: (a) => a.name, caption: "Applications ranked by risk", csvName: "quanta-application-risk", storageKey: "appsec-apps", rowHeight: 50, maxHeight: 560,
      onOpen: (a) => nav(`/applications?app=${encodeURIComponent(a.name)}`),
    });
  }

  // ------------------------------------------------------------------ findings table
  function findings() {
    const f = S.st; const rows = filtered(); const sorter = SORTERS[f.sort] || SORTERS.risk;
    const sorted = sortRows(rows, sorter[0], sorter[1], f.dir);
    const counts = {}; for (const r of rowsAll()) counts[r.type] = (counts[r.type] || 0) + 1;
    body(`<div class="as-panel"><div class="as-tools" role="search"><input type="search" class="sx-field" id="f-q" placeholder="Search id, title, asset or CVE" value="${esc(f.q)}" aria-label="Search findings" style="flex:1 1 200px">
        <select class="sx-field" id="f-sev" aria-label="Severity">${options([{ value: "all", label: "Any severity" }, ...SEVERITIES.map((s) => ({ value: s, label: s }))], f.sev)}</select>
        <select class="sx-field" id="f-team" aria-label="Team">${options([{ value: "all", label: "Any team" }, ...teams().map((t) => ({ value: t, label: t }))], f.team)}</select>
        <label class="as-toggle"><input type="checkbox" id="f-kev" ${f.kev ? "checked" : ""}> KEV only</label><label class="as-toggle"><input type="checkbox" id="f-epss" ${f.epss ? "checked" : ""}> EPSS 50%+</label>
        <a class="ui-btn ui-btn-ghost sx-btn-sm" id="f-queue" href="${esc(queueHref({ category: ["sca", "dast", "secrets", "container"].includes(f.type) ? f.type : "", kevOnly: f.kev, highEpssOnly: f.epss, severity: f.sev !== "all" ? f.sev : "", q: f.q }))}" data-link>Open in the queue</a>
        <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="f-copy">Copy link</button></div>
      <div style="margin-top:8px">${pills("Finding type", TYPES.map(([id, label]) => ({ id, label, count: id === "all" ? undefined : counts[id] || 0 })), f.type)}</div></div>
      <div class="as-panel" style="padding:0"><div id="as-ftable"></div></div>
      <p class="as-note">Showing ${nf(rows.length)} of ${nf(rowsAll().length)}. Press <kbd>Enter</kbd> on a row for the full detail. Code-scan rows open the code scan page; queue rows open the finding panel with guidance, controls and ownership. ${S.sastAvailable ? "" : "No code scan results exist yet, so the Code scan type is empty."}</p>`);
    const q = $("#f-q");
    q.addEventListener("input", debounce(() => { S.st.q = q.value; pushUrl(); findings(); const i = $("#f-q"); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }, 280));
    $("#f-sev").addEventListener("change", (e) => { S.st.sev = e.target.value; pushUrl(); paintKpis(); findings(); });
    $("#f-team").addEventListener("change", (e) => { S.st.team = e.target.value; pushUrl(); findings(); });
    $("#f-kev").addEventListener("change", (e) => { S.st.kev = e.target.checked; pushUrl(); paintKpis(); findings(); });
    $("#f-epss").addEventListener("change", (e) => { S.st.epss = e.target.checked; pushUrl(); paintKpis(); findings(); });
    $("#f-copy").addEventListener("click", () => copyText(`${window.location.origin}${window.location.pathname}${writeState(S.st)}`, "Link copied"));
    wirePills($("#as-body"), (id) => { S.st.type = id; pushUrl(); findings(); });
    selectableTable($("#as-ftable"), {
      columns: [
        { key: "sev", label: "Severity", width: 100, sortKey: "severity", render: (r) => sevBadge(r.severity), csv: (r) => r.severity },
        { key: "id", label: "Finding", width: 340, sortKey: "title", render: (r) => `<button type="button" class="as-link" data-open="${esc(r.kind)}:${esc(r.id)}"><strong>${esc(r.id)}</strong></button> ${esc(r.title)}`, csv: (r) => `${r.id} ${r.title}` },
        { key: "asset", label: "Asset or file", width: 190, sortKey: "asset", render: (r) => `<span class="as-mono">${esc(r.asset)}</span>`, csv: (r) => r.asset },
        { key: "type", label: "Type", width: 110, sortKey: "type", render: (r) => esc((TYPES.find((t) => t[0] === r.type) || [0, r.type])[1]), csv: (r) => r.type },
        { key: "cve", label: "CVE", width: 130, render: (r) => (r.cve ? `<span class="as-mono">${esc(r.cve)}</span>` : `<span class="ui-muted">none</span>`), csv: (r) => r.cve },
        { key: "kev", label: "KEV", width: 70, sortKey: "kev", render: (r) => (r.kev ? badge("critical", "KEV") : `<span class="ui-muted">${r.kind === "sast" ? "n/a" : "no"}</span>`), csv: (r) => (r.kev ? "yes" : "no") },
        { key: "epss", label: "EPSS", width: 120, sortKey: "epss", align: "right", render: (r) => (r.epss === null ? `<span class="ui-muted">n/a</span>` : `${meter(r.epss, { tone: r.epss >= 0.5 ? "bad" : "", label: `EPSS ${(r.epss * 100).toFixed(0)}%` })} ${(r.epss * 100).toFixed(0)}%`), csv: (r) => (r.epss === null ? "" : r.epss) },
        { key: "due", label: "SLA", width: 110, sortKey: "due", render: (r) => (r.due === null ? `<span class="ui-muted">n/a</span>` : r.breached ? badge("critical", `${-r.due}d over`) : badge(r.due <= 7 ? "warn" : "neutral", `${r.due}d left`)), csv: (r) => (r.due === null ? "" : r.due) },
        { key: "age", label: "Age", width: 80, sortKey: "age", align: "right", render: (r) => (r.age === null ? `<span class="ui-muted">n/a</span>` : `${r.age}d`), csv: (r) => (r.age === null ? "" : r.age) },
        { key: "team", label: "Team", width: 140, sortKey: "team", render: (r) => (r.team ? esc(r.team) : `<span class="ui-muted">none</span>`), csv: (r) => r.team },
      ], rows: sorted, rowKey: (r) => `${r.kind}:${r.id}`, caption: "Application findings", csvName: "quanta-application-findings", storageKey: "appsec-findings", rowHeight: 46, maxHeight: 620,
      sort: { key: f.sort, dir: f.dir },
      onSort: (k) => { S.st.dir = S.st.sort === k && S.st.dir === "desc" ? "asc" : "desc"; S.st.sort = k; pushUrl(); findings(); },
      onOpen: openRow,
      emptyHtml: emptyState({ title: "No finding matches", body: rowsAll().length ? "Clear a filter to see more." : "No application findings have been ingested or scanned yet.", iconName: "search" }),
    });
    $("#as-ftable").addEventListener("click", (e) => { const b = e.target.closest("[data-open]"); if (b) { const r = rowsAll().find((x) => `${x.kind}:${x.id}` === b.dataset.open); if (r) openRow(r); } });
  }
  function openRow(r) {
    if (r.kind === "sast") { nav(`/quanta-scan?highlight=${encodeURIComponent(r.id)}`); return; }
    openFindingDrawer(r.raw, { onChanged: () => {} });
  }

  // ------------------------------------------------------------------ supply chain and fix velocity
  function weeksBars(weeks) {
    const max = Math.max(1, ...weeks);
    return `<div class="as-row" style="gap:3px;align-items:flex-end;height:46px" role="img" aria-label="Merged fix pull requests per week: ${weeks.join(", ")}">${weeks.map((w, i) => `<i ${tipAttr(`${w} merged, week ${i + 1} of 12`)} style="flex:1;min-width:6px;height:${Math.max(6, (w / max) * 100)}%;background:${w ? "var(--sx-good)" : "var(--border)"};border-radius:2px"></i>`).join("")}</div>`;
  }
  function delivery() {
    const sup = supplyChain(S.apps, S.unregistered); const vv = velocityView(S.vel);
    const noSbom = S.apps.filter((a) => !a.sbom); const noRepo = S.apps.filter((a) => !a.repo);
    body(`<div class="as-grid2">
      ${panel("Supply-chain evidence", S.apps.length ? `<p style="margin:0 0 6px"><strong>${sup.coverage}%</strong> of ${plural(sup.registered, "application")} have an SBOM ${meter(sup.coverage / 100, { tone: sup.coverage >= 80 ? "" : sup.coverage >= 40 ? "warn" : "bad", label: `${sup.coverage}% with an SBOM` })}</p>
        <ul class="mx-list"><li>${plural(sup.depFindings, "finding")} sit in third-party libraries across the registered applications.</li><li>${sup.withoutSbom ? `${plural(sup.withoutSbom, "application")} ${sup.withoutSbom === 1 ? "has" : "have"} no SBOM: ${noSbom.slice(0, 4).map((a) => `<a href="/applications?app=${encodeURIComponent(a.name)}" data-link>${esc(a.name)}</a>`).join(", ")}${noSbom.length > 4 ? ", ..." : ""}.` : "Every registered application has an SBOM."}</li><li>${sup.noRepo ? `${plural(sup.noRepo, "application")} ${sup.noRepo === 1 ? "has" : "have"} no Git repository set, so no pull request can be proposed (${esc(noRepo.slice(0, 3).map((a) => a.name).join(", "))}).` : "Every registered application has a Git repository, so a fix pull request can be proposed for each."}</li><li>${plural(sup.unregistered, "asset")} with findings ${sup.unregistered === 1 ? "is" : "are"} not registered.</li></ul>
        <p class="as-note">Without an SBOM Quanta cannot say which application a vulnerable library is in. Upload one on <a href="/applications" data-link>Applications</a>, from CI (<code>POST /api/ingest/sbom</code>) or generate one from a manifest file.</p>` : emptyState({ title: "No applications are registered", body: "Supply-chain coverage is measured against the register.", actionLabel: "Register one", actionHref: "/applications", iconName: "scan" }))}
      ${panel("Fix pull requests", vv && vv.proposals ? `<div class="as-tiers"><div class="as-tier"><b>${vv.open}</b>open</div><div class="as-tier"><b>${vv.waiting}</b>waiting for review</div><div class="as-tier"><b>${vv.failing}</b>failing checks</div><div class="as-tier"><b>${vv.verified}</b>verified by a scan</div></div>
        <p style="margin:10px 0 4px">Merged per week over the last 12 weeks (${vv.merged12} in total)</p>${weeksBars(vv.weeks)}
        <ul class="mx-list"><li>Median time from proposal to verified: <strong>${esc(fmtHours(vv.medianToVerified))}</strong>.</li><li>${plural(vv.stillPresent, "merged fix", "merged fixes")} still reported by a later scan.</li></ul>
        <p class="as-note">Times are the moments Quanta recorded. Verified means a later scan stopped reporting the finding: evidence, not proof. <a href="/fix-prs" data-link>Open the fix pull request board</a>.</p>` : emptyState({ title: "No fix pull requests yet", body: S.vel ? "Quanta proposes a fix from an application's finding and a person opens the pull request. None has been proposed." : "The pull request history could not be loaded.", actionLabel: "Open Applications", actionHref: "/applications", iconName: "scan" }))}
    </div>
    <div class="as-grid3"><a class="as-cat" href="/pipeline-gates" data-link><h4>Release gate</h4><p>The pass, warn or fail verdict a pipeline asks for before it ships, and its history.</p></a><a class="as-cat" href="/devsecops" data-link><h4>DevSecOps controls</h4><p>Which pipeline controls are evidenced, failing or unobservable per repository.</p></a><a class="as-cat" href="/api-security" data-link><h4>API security</h4><p>Endpoints, shadow and zombie APIs, and protection policies.</p></a></div>`);
  }

  // ------------------------------------------------------------------ insights, refresh, shortcuts, palette
  function insights() {
    const crit = rowsAll().filter((r) => r.severity === "Critical").length; const ex = exposure(S.queue); const alerts = [];
    if (crit) alerts.push(insightAlertHtml(`<strong>${crit}</strong> Critical application finding(s).`, "danger"));
    if (ex.kev) alerts.push(insightAlertHtml(`<strong>${ex.kev}</strong> application finding(s) are on the CISA KEV list: confirmed exploited.`, "warn"));
    if (!S.queue.filter((f) => f.scan_type === "secrets").length) alerts.push(insightAlertHtml("Repository secret scanning shows 0 findings: either nothing is committed or no scanner feeds Quanta. It is not proof of a clean history.", "info"));
    setInsightsContent(insightSectionHtml("On this page", alerts.join("")));
  }
  const signature = () => `${S.queue.length}|${S.sast.length}|${S.apps.length}|${exposure(S.queue).kev}|${S.queue.filter((f) => f.severity === "Critical").length}|${S.vel ? S.vel.proposals : ""}`;
  async function refreshNow(manual = false) {
    try {
      const before = signature(); await load(); touchDataAge($("#as-age .ui-age"), S.loadedAt);
      if (manual || before !== signature()) { paintKpis(); if (!document.querySelector(".ui-drawer-root,.sx-modal-root")) show(); insights(); }   // an unchanged refresh leaves the table, scroll position and any open panel alone
      if (manual) toast("Refreshed.", { tone: "good", ms: 1800 });
    }
    catch (e) { if (manual) toast(`Could not refresh: ${e.message}`, { tone: "bad" }); }
  }

  try { await load(); } catch (e) { if (!alive) return; $("#as-skel").hidden = true; $("#as-body").innerHTML = `<div class="as-panel">${emptyState({ title: "Application security could not be loaded", body: e.message || "Try again in a moment.", iconName: "risk" })}</div>`; return; }
  if (!alive) return;
  $("#as-skel").hidden = true; $("#as-age").innerHTML = dataAgeBadge(S.loadedAt); mountDataAge(container);
  paintKpis(); paintTabs(); show(); insights();
  $("#as-refresh").addEventListener("click", () => refreshNow(true));
  autoRefresh(() => refreshNow(false), { every: 60000, onMode: setLive });

  const onKey = (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) || document.querySelector(".sx-modal-root,.ui-drawer-root,.pal-backdrop")) return;
    const n = Number(e.key);
    if (n >= 1 && n <= TABS.length) { e.preventDefault(); go(TABS[n - 1][0]); }
    else if (e.key === "r") { e.preventDefault(); refreshNow(true); }
  };
  document.addEventListener("keydown", onKey); onCleanup(() => document.removeEventListener("keydown", onKey));
  registerShortcutHelp(["1", "to", "4"], "Application security: switch view"); registerShortcutHelp(["r"], "Application security: refresh");
  pageActions([
    { label: "Application security: findings", icon: "scan", run: () => go("findings") }, { label: "Application security: applications ranked by risk", icon: "scan", run: () => go("applications") },
    { label: "Application security: show only KEV findings", icon: "scan", run: () => { S.st.kev = true; go("findings"); paintKpis(); } }, { label: "Application security: supply chain and fix pull requests", icon: "scan", run: () => go("delivery") },
  ]);
}
