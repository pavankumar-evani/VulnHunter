// Shared DOM pieces for the rebuilt Infrastructure & assets pages: filter bars whose state lives in the URL, clickable bar lists, confirm and decision dialogs (no window.confirm),
// the finding table, and findingsHub(), the one engine behind the Infrastructure, OT and Certificate hubs. Sits on ui.js, sxKit.js and mxKit.js; every value passed in is escaped here.
import { api } from "./api.js";
import { escapeHtml } from "./dom.js";
import { icon } from "./icons.js";
import { chip, severityChip, emptyState, debounce, onCleanup, tipAttr, dataAgeBadge, mountDataAge, touchDataAge, skeleton } from "./ui.js";
import { modal, liveBadge } from "./sxKit.js";
import { selectableTable, kpiStrip, pageActions, replaceSearch, readJson, writeJson, autoRefresh } from "./mxKit.js";
import { openFindingDrawer } from "./findingDrawer.js";
import { buildOwnerTeamMaps } from "./assetLookup.js";
import { filterByTenant, tenantBannerHtml } from "./tenant.js";
import { groupVulnerabilitiesByType, groupFindingsByAsset } from "./rankings.js";
import { pushReading, readingSeries } from "./moduleLogic.js";
import { SEVERITY_COLORS } from "./charts.js";
import { aiTrendAnalysisFabHtml, wireAiTrendAnalysis } from "./aiTrendAnalysis.js";
import { setInsightsContent, insightSectionHtml, insightAlertHtml } from "./insightsPanel.js";
import {
  HUB_SPEC, parseFacets, facetsToSearch, activeFacets, clearFacet, hubFilter, hubKpis, severityMix, ageBuckets, sortHub, pct, num,
} from "./infraLogic.js";

export { escapeHtml, chip, severityChip, emptyState, debounce, onCleanup, tipAttr, selectableTable, kpiStrip, pageActions, replaceSearch, readJson, writeJson, autoRefresh, openFindingDrawer };

// The router reuses one container element for every page, so a listener added to it by a page would still fire after the person has moved on. listen() adds one and removes it on the route change.
export function listen(target, type, handler, opts) { target.addEventListener(type, handler, opts); onCleanup(() => target.removeEventListener(type, handler, opts)); }

// ---------------------------------------------------------------- small markup helpers
export function head({ title, sub, rightHtml = "" }) {
  return `<div class="sx-head"><div><h2>${escapeHtml(title)}</h2><p>${sub}</p></div><div class="sx-row">${rightHtml}</div></div>`;
}
export const callout = (html, warn = false) => `<div class="mx-callout${warn ? " mx-callout-warn" : ""}" role="note">${html}</div>`;
export function loading(n = 4) {
  return `${skeleton("kpi", n)}${skeleton("table", 1)}`;
}
export function ageAndLive(ts, mode = "idle") {
  return `<span class="if-age">${dataAgeBadge(ts)}</span><span class="if-live">${liveBadge(mode)}</span>`;
}
export function setLiveMode(root, mode) { const el = root.querySelector(".if-live"); if (el) el.innerHTML = liveBadge(mode); }
export function stampAge(root, ts = Date.now()) {
  const el = root.querySelector(".if-age .ui-age");
  if (el) touchDataAge(el, ts); else { const h = root.querySelector(".if-age"); if (h) { h.innerHTML = dataAgeBadge(ts); mountDataAge(h); } }
}
export function selectField(id, label, options, current) {
  return `<label class="if-field"><span>${escapeHtml(label)}</span><select class="sx-field" id="${escapeHtml(id)}" data-facet="${escapeHtml(id)}">${options.map((o) => `<option value="${escapeHtml(o.value)}"${String(o.value) === String(current) ? " selected" : ""}>${escapeHtml(o.label)}</option>`).join("")}</select></label>`;
}
export function searchField(id, value, placeholder) {
  return `<label class="if-field if-search"><span class="ui-sr">Search</span><input type="search" class="sx-field" id="${escapeHtml(id)}" data-facet="${escapeHtml(id)}" value="${escapeHtml(value)}" placeholder="${escapeHtml(placeholder)}" aria-label="${escapeHtml(placeholder)}"></label>`;
}
export function checkField(id, label, on) {
  return `<label class="if-check"><input type="checkbox" id="${escapeHtml(id)}" data-facet="${escapeHtml(id)}" ${on ? "checked" : ""}> ${escapeHtml(label)}</label>`;
}
export function chipsRow(chips, labelOf = (c) => `${c.label}: ${c.value}`) {
  if (!chips.length) return "";
  return `<div class="mx-chips" aria-label="Active filters">${chips.map((c) => `<button type="button" class="mx-fchip" data-clear="${escapeHtml(c.key)}" aria-label="Remove filter ${escapeHtml(labelOf(c))}">${escapeHtml(labelOf(c))} &times;</button>`).join("")}<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-clear-all>Clear all</button></div>`;
}
// A list of clickable bars: items [{key, value, label, count, color, sub}] where clicking sets facet `facet` to `value` (again to clear).
export function barList(items, { facet, current = "", label = "Breakdown", max = 0, empty = "Nothing to show." } = {}) {
  if (!items.length) return `<p class="ui-muted">${escapeHtml(empty)}</p>`;
  const top = max || Math.max(1, ...items.map((i) => i.count));
  return `<div class="if-bars" role="list" aria-label="${escapeHtml(label)}">${items.map((i) => `<button type="button" role="listitem" class="if-bar" data-set="${escapeHtml(facet)}:${escapeHtml(i.value)}" aria-pressed="${String(i.value) === String(current)}" aria-label="${escapeHtml(i.label)}: ${i.count}. ${String(i.value) === String(current) ? "Filter on. Activate to clear." : "Activate to filter."}">
    <span class="if-bar-label" title="${escapeHtml(i.label)}">${escapeHtml(i.label)}</span><span class="if-bar-track"><i style="width:${Math.max(i.count ? 3 : 0, Math.round((i.count / top) * 100))}%;${i.color ? `background:${i.color}` : ""}"></i></span><strong>${i.count.toLocaleString()}</strong>${i.sub ? `<span class="mx-sub if-bar-sub">${escapeHtml(i.sub)}</span>` : ""}</button>`).join("")}</div>`;
}
export function legendDot(color) { return `<i class="if-dot" style="background:${color}" aria-hidden="true"></i>`; }
export const SEV_COLOR = (s) => SEVERITY_COLORS[s] || "var(--text-muted)";

// ---------------------------------------------------------------- dialogs that replace window.confirm / window.prompt
export function confirmDialog({ title, body, confirmLabel = "Confirm", danger = false, description = "" }) {
  return modal({ title, body: `<div class="if-confirm">${body}</div>`, confirmLabel, danger, description }).then((r) => r !== null);
}
// A decision with an optional or required note. choices: [{value,label,hint}]; returns {decision, note} or null.
export function decisionDialog({ title, description = "", choices, defaultChoice, noteLabel = "Note", validate }) {
  return modal({
    title, description, confirmLabel: "Record decision",
    body: `<fieldset class="if-choices"><legend class="ui-sr">Decision</legend>${choices.map((c, i) => `<label class="if-choice"><input type="radio" name="decision" value="${escapeHtml(c.value)}" ${(defaultChoice ? c.value === defaultChoice : i === 0) ? "checked" : ""}> <span><strong>${escapeHtml(c.label)}</strong>${c.hint ? `<small>${escapeHtml(c.hint)}</small>` : ""}</span></label>`).join("")}</fieldset>
      <label class="if-field if-wide"><span>${escapeHtml(noteLabel)}</span><textarea class="sx-field" name="note" rows="3" maxlength="600"></textarea></label>`,
    collect: (root) => ({ decision: root.querySelector("input[name=decision]:checked").value, note: root.querySelector("textarea[name=note]").value.trim() }),
    validate: (root) => (validate ? validate({ decision: root.querySelector("input[name=decision]:checked").value, note: root.querySelector("textarea[name=note]").value }) : ""),
  });
}

// ---------------------------------------------------------------- the finding table shared by the hubs and the watchlist
export function slaCell(f) {
  const s = f.sla;
  if (!s || !s.due_date) return '<span class="ui-muted">no date</span>';
  if (s.breached) return `${chip(`Breached ${Math.abs(s.days_remaining)}d`, { tone: "critical" })}`;
  const d = s.days_remaining;
  return `${chip(`${d}d left`, { tone: d <= 3 ? "warn" : "neutral" })}`;
}
export function ageDays(f, now = Date.now()) { const t = Date.parse(f.first_seen); return Number.isFinite(t) ? Math.max(0, Math.floor((now - t) / 86400000)) : null; }
export function findingColumns({ ownerOf = () => "", extra = [] } = {}) {
  const asset = (f) => (f.asset && f.asset.name) || "";
  return [
    { key: "pr", label: "Priority", width: 92, sortKey: "priority", csv: (f) => f.priority, render: (f) => `<span class="mx-prio mx-prio-${escapeHtml(String(f.priority || "").toLowerCase())}"><i></i>${escapeHtml(f.priority || "")}</span>` },
    { key: "t", label: "Finding", width: 330, sortKey: "title", csv: (f) => `${f.id} ${f.title}`, render: (f) => `<strong class="mx-title" title="${escapeHtml(f.title)}">${escapeHtml(f.title)}</strong><div class="mx-sub">${escapeHtml(f.id)}${f.cve ? ` &middot; ${escapeHtml(f.cve)}` : ""}</div>` },
    { key: "a", label: "Asset", width: 200, sortKey: "asset", csv: asset, render: (f) => `<span class="mx-clip" title="${escapeHtml(asset(f))}">${escapeHtml(asset(f))}</span><div class="mx-sub">${escapeHtml((f.asset && (f.asset.os || f.asset.type)) || "")}</div>` },
    { key: "s", label: "Severity", width: 100, sortKey: "severity", csv: (f) => f.severity, render: (f) => severityChip(f.severity) },
    { key: "k", label: "KEV", width: 70, sortKey: "kev", csv: (f) => (f.kev && f.kev.listed ? "yes" : "no"), render: (f) => (f.kev && f.kev.listed ? chip("KEV", { tone: "critical", title: "On the CISA Known Exploited Vulnerabilities list" }) : '<span class="ui-muted">-</span>') },
    { key: "e", label: "EPSS", width: 96, sortKey: "epss", csv: (f) => (f.epss ? f.epss.score : ""), render: (f) => (f.epss ? `<span class="mx-epss"><i style="width:${Math.round(f.epss.score * 100)}%"></i></span><span class="mx-epss-n">${(f.epss.score * 100).toFixed(1)}%</span>` : '<span class="ui-muted">-</span>') },
    { key: "l", label: "SLA", width: 120, sortKey: "sla", csv: (f) => (f.sla ? f.sla.due_date : ""), render: slaCell },
    { key: "g", label: "Age", width: 80, sortKey: "first_seen", align: "right", csv: (f) => ageDays(f) ?? "", render: (f) => { const d = ageDays(f); return d === null ? '<span class="ui-muted">-</span>' : `${d}d`; } },
    { key: "o", label: "Owner", width: 150, csv: (f) => ownerOf(f), render: (f) => (ownerOf(f) ? escapeHtml(ownerOf(f)) : '<span class="mx-unowned">none</span>') },
    ...extra,
  ];
}

// ---------------------------------------------------------------- the findings hub engine
// cfg: { key, title, sub, csvName, subs: [{id,label,note,iconName}] | null, subName, select(findings), subOf(f), callout, extraCards(ctx), insights(ctx), ai: {scope,label,stats(ctx)}, noData: {title, body, actionLabel, actionHref} }
export async function findingsHub(container, cfg) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const HIST = `quanta.hub.${cfg.key}`;
  const S = { f: parseFacets(window.location.search, HUB_SPEC), all: [], ctx: null, table: null, loadedAt: 0, known: null, mode: "idle", loading: false };
  const labels = { q: "Search", sev: "Severity", sub: cfg.subName || "Sub-category", sla: "SLA", age: "Age", seen: "First seen within (days)", owner: "Owner", kev: "KEV only", asset: "Asset", prov: "Cloud provider", dev: "Device type" };

  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: cfg.title, sub: cfg.sub, rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}${tenantBannerHtml()}${cfg.callout || ""}<div id="if-body">${loading(5)}</div></div>`;
  const fail = (e) => { $("#if-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message || "Try again in a moment.", iconName: "risk" }); };

  async function load() {
    const [queue, assetsData] = await Promise.all([api.queue(), api.assetsList()]);
    if (!alive) return false;
    const maps = buildOwnerTeamMaps(assetsData.assets);
    const all = cfg.select(filterByTenant(queue.findings));
    const ownerOf = (f) => maps.ownerByAssetName.get(f.asset && f.asset.name) || f.owner || (f.assignment && (f.assignment.assignee || f.assignment.team)) || "";
    const withOwner = all.map((f) => ({ ...f, owner: ownerOf(f), team: maps.teamByAssetName.get(f.asset && f.asset.name) || f.team }));
    S.all = withOwner; S.ctx = { maps, ownerOf: (f) => f.owner, assets: assetsData.assets };
    S.loadedAt = Date.now();
    return true;
  }
  const subOf = (f) => (cfg.subOf ? cfg.subOf(f) : "");
  const view = (except = "") => hubFilter(S.all, except ? { ...S.f, [except]: HUB_SPEC[except].bool ? false : "" } : S.f, { subOf, ownerOf: S.ctx.ownerOf });
  const setUrl = () => replaceSearch(facetsToSearch(S.f, HUB_SPEC));

  function readings(k) { const hist = pushReading(readJson(HIST, []), k); writeJson(HIST, hist); return hist; }
  function paintKpis(k) {
    const hist = S.hist;
    const t = (key, label, value, extra = {}) => { const s = readingSeries(hist, (r) => r[key]); return { key, label, value, goodWhen: "down", previous: s.previous ?? undefined, spark: s.values.length > 1 ? s.values : undefined, ...extra }; };
    kpiStrip($("#if-kpis"), [
      t("total", "Findings", k.total, { filterable: false, hint: "In this view, before the filters below. The trend comes from earlier visits in this browser." }),
      t("critical", "Critical", k.critical, { tone: k.critical ? "danger" : "good", pressed: S.f.sev === "Critical" }),
      t("kev", "On the KEV list", k.kev, { tone: k.kev ? "danger" : "good", pressed: S.f.kev, hint: "Confirmed as exploited in the wild by CISA." }),
      t("breached", "SLA breached", k.breached, { tone: k.breached ? "danger" : "good", pressed: S.f.sla === "breached" }),
      t("unowned", "No owner", k.unowned, { tone: k.unowned ? "warn" : "good", pressed: S.f.owner === "unowned", hint: "No person, team or asset owner recorded." }),
      t("assets", "Assets affected", k.assets, { filterable: false }),
    ], (key) => {
      if (key === "critical") S.f.sev = S.f.sev === "Critical" ? "" : "Critical";
      else if (key === "kev") S.f.kev = !S.f.kev;
      else if (key === "breached") S.f.sla = S.f.sla === "breached" ? "" : "breached";
      else if (key === "unowned") S.f.owner = S.f.owner === "unowned" ? "" : "unowned";
      sync();
    });
  }

  function overviewHtml(v) {
    const mix = severityMix(S.all.length ? hubFilter(S.all, { ...S.f, sev: "" }, { subOf, ownerOf: S.ctx.ownerOf }) : []);
    const sevItems = Object.entries(mix).map(([s, n]) => ({ value: s, label: s, count: n, color: SEV_COLOR(s) }));
    const ageItems = ageBuckets(hubFilter(S.all, { ...S.f, age: "" }, { subOf, ownerOf: S.ctx.ownerOf })).map((b) => ({ value: b.bucket, label: `${b.bucket} days`, count: b.count, color: "var(--brand-accent)" }));
    let subCard = "";
    if (cfg.subs) {
      const counts = new Map(); for (const f of view("sub")) counts.set(subOf(f), (counts.get(subOf(f)) || 0) + 1);
      subCard = `<section class="mx-card"><h3 class="mx-h3">${escapeHtml(cfg.subName || "Sub-category")}</h3>${barList(cfg.subs.map((s) => ({ value: s.id, label: s.label, count: counts.get(s.id) || 0, sub: (counts.get(s.id) || 0) ? "" : "no findings" })).filter((s) => s.count || cfg.showEmptySubs).sort((a, b) => b.count - a.count), { facet: "sub", current: S.f.sub, label: cfg.subName || "Sub-category", empty: "No findings in any sub-category." })}${cfg.subs.some((s) => s.note) ? `<details class="mx-notes"><summary class="ui-muted mx-sub">What each one covers</summary><ul class="mx-list">${cfg.subs.filter((s) => s.note).map((s) => `<li><strong>${escapeHtml(s.label)}.</strong> ${escapeHtml(s.note)}</li>`).join("")}</ul></details>` : ""}</section>`;
    }
    const extra = cfg.extraCards ? cfg.extraCards({ view: v, all: S.all, f: S.f, ctx: S.ctx, barList }) : "";
    return `<div class="if-cards">${subCard}${extra}<section class="mx-card"><h3 class="mx-h3">Severity</h3>${barList(sevItems, { facet: "sev", current: S.f.sev, label: "Severity" })}</section>
      <section class="mx-card"><h3 class="mx-h3">How long open</h3>${barList(ageItems, { facet: "age", current: S.f.age, label: "Age" })}<p class="ui-muted mx-sub">Days since first seen. Click a bar to filter.</p></section></div>`;
  }
  function leadersHtml(v) {
    const vulns = groupVulnerabilitiesByType(v, S.ctx.maps.ownerByAssetName, S.ctx.maps.teamByAssetName).slice(0, 6);
    const assets = groupFindingsByAsset(v, S.ctx.maps.ownerByAssetName, S.ctx.maps.teamByAssetName).slice(0, 6);
    return `<div class="mx-split"><section class="mx-card"><h3 class="mx-h3">Most widespread vulnerabilities</h3>${barList(vulns.map((g) => ({ value: g.cve || g.title, label: g.title, count: g.assetCount, sub: g.cve || "" })), { facet: "q", current: S.f.q, label: "Vulnerabilities by affected assets", empty: "No findings in this view." })}</section>
      <section class="mx-card"><h3 class="mx-h3">Most exposed assets</h3>${barList(assets.map((g) => ({ value: g.name, label: g.name, count: g.vulnCount, sub: `${g.criticalCount} critical` })), { facet: "asset", current: S.f.asset, label: "Assets by distinct vulnerabilities", empty: "No findings in this view." })}</section></div>`;
  }
  function toolbarHtml() {
    return `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter findings">${searchField("q", S.f.q, "Search id, title, CVE, asset")}
      ${selectField("sla", "SLA", [{ value: "", label: "Any" }, { value: "breached", label: "Breached" }, { value: "at_risk", label: "At risk (3 days or less)" }], S.f.sla)}
      ${selectField("seen", "First seen", [{ value: "", label: "Any time" }, { value: "7", label: "Last 7 days" }, { value: "30", label: "Last 30 days" }, { value: "90", label: "Last 90 days" }], S.f.seen)}
      ${selectField("owner", "Owner", [{ value: "", label: "Any" }, { value: "unowned", label: "No owner" }], S.f.owner)}
      ${checkField("kev", "KEV only", S.f.kev)}</div><div id="if-chips"></div>`;
  }
  const subLabel = (v) => { const s = cfg.subs && cfg.subs.find((x) => x.id === v); return s ? s.label : v; };
  const paintChips = () => { const el = $("#if-chips"); if (el) el.innerHTML = chipsRow(activeFacets(S.f, HUB_SPEC, labels).filter((c) => !["sort", "dir"].includes(c.key)), (c) => `${c.label}: ${c.key === "sub" ? subLabel(c.value) : c.value}`); };

  function sortState() { return { key: S.f.sort, dir: S.f.dir }; }
  function paintTable(v) {
    const rows = sortHub(v, S.f.sort, S.f.dir);
    S.rows = rows;
    if (!S.table) {
      S.table = selectableTable($("#if-table"), {
        rows, rowKey: (f) => f.id, caption: `${cfg.title} findings`, csvName: cfg.csvName, storageKey: `hub-${cfg.key}`, rowHeight: 56, maxHeight: 560, virtualAt: 120, sort: sortState(),
        columns: findingColumns({ ownerOf: S.ctx.ownerOf }),
        onSort: (k) => { S.f.dir = S.f.sort === k && S.f.dir === "desc" ? "asc" : "desc"; S.f.sort = k; S.table.setSort(sortState()); sync(false); },
        onOpen: (f) => openFindingDrawer(f),
        emptyHtml: emptyState({ title: "No findings match", body: S.all.length ? "Loosen a filter, or clear them all." : (cfg.noData ? cfg.noData.body : "Nothing has been ingested for this area yet."), actionLabel: S.all.length ? "" : (cfg.noData && cfg.noData.actionLabel) || "Connect a scanner", actionHref: S.all.length ? "" : (cfg.noData && cfg.noData.actionHref) || "/connections", iconName: "infra" }),
      });
    } else { S.table.setRows(rows); S.table.setSort(sortState()); }
  }

  // One place that repaints everything that depends on the filters.
  function sync(urlToo = true) {
    if (urlToo) setUrl();
    const v = view();
    paintKpis(S.kpis);
    $("#if-overview").innerHTML = overviewHtml(v);
    $("#if-leaders").innerHTML = leadersHtml(v);
    paintChips();
    const q = $("#q"); if (q && document.activeElement !== q) q.value = S.f.q;
    for (const id of ["sla", "seen", "owner"]) { const el = $(`#${id}`); if (el) el.value = S.f[id]; }
    const k = $("#kev"); if (k) k.checked = S.f.kev;
    paintTable(v);
    $("#if-count").textContent = `${v.length.toLocaleString()} of ${S.all.length.toLocaleString()} findings`;
  }

  function build() {
    S.kpis = hubKpis(S.all, S.ctx.ownerOf);
    S.hist = readings({ total: S.kpis.total, critical: S.kpis.critical, kev: S.kpis.kev, breached: S.kpis.breached, unowned: S.kpis.unowned, assets: S.kpis.assets });
    if (!S.all.length) {
      $("#if-body").innerHTML = emptyState({ title: cfg.noData ? cfg.noData.title : "No findings in this area yet", body: cfg.noData ? cfg.noData.body : "Nothing has been ingested for it. Connect a scanner and run a sync.", actionLabel: (cfg.noData && cfg.noData.actionLabel) || "Connect a scanner", actionHref: (cfg.noData && cfg.noData.actionHref) || "/connections", iconName: "infra" });
      return;
    }
    S.table = null;
    $("#if-body").innerHTML = `<div id="if-kpis" class="sx-kpis mx-kpis"></div><div id="if-overview"></div><div id="if-leaders"></div>
      <h3 class="mx-h3">All findings <span class="ui-muted mx-sub" id="if-count" role="status" aria-live="polite"></span></h3>${toolbarHtml()}<div id="if-table"></div>${cfg.ai ? aiTrendAnalysisFabHtml(cfg.key) : ""}`;
    sync(false);
    if (cfg.ai) wireAiTrendAnalysis(container, cfg.key, cfg.ai.scope, async () => cfg.ai.stats({ all: S.all, kpis: S.kpis }), cfg.ai.label);
    if (cfg.insights) setInsightsContent(insightSectionHtml("On this page", cfg.insights({ all: S.all, kpis: S.kpis, ctx: S.ctx, insightAlertHtml }).join("")));
    stampAge(container, S.loadedAt);
    // a deep link to ?highlight= or asset= should land with the row visible
    const hl = new URLSearchParams(window.location.search).get("highlight");
    if (hl && S.table) { const i = S.table.scrollToKey(hl); const f = S.all.find((x) => x.id === hl); if (i >= 0 && f) openFindingDrawer(f); }
  }

  // delegated events
  listen(container, "click", (e) => {
    const set = e.target.closest("[data-set]");
    if (set) { const [k, ...rest] = set.dataset.set.split(":"); const v = rest.join(":"); S.f[k] = S.f[k] === v ? "" : v; if (k === "q") S.f.asset = ""; sync(); return; }
    const clr = e.target.closest("[data-clear]");
    if (clr) { S.f = clearFacet(S.f, HUB_SPEC, clr.dataset.clear); sync(); return; }
    if (e.target.closest("[data-clear-all]")) { S.f = parseFacets("", HUB_SPEC); S.f.sort = "priority"; sync(); }
  });
  const typeQ = debounce((v) => { S.f.q = v; S.f.asset = ""; sync(); }, 220);
  listen(container, "input", (e) => { if (e.target.id === "q") typeQ(e.target.value); });
  listen(container, "change", (e) => {
    const id = e.target.id;
    if (id === "kev") S.f.kev = e.target.checked; else if (["sla", "seen", "owner"].includes(id)) S.f[id] = e.target.value; else return;
    sync();
  });

  const actions = [
    { label: `${cfg.title}: show KEV-listed only`, icon: "infra", run: () => { S.f.kev = true; if (S.table) sync(); } },
    { label: `${cfg.title}: show SLA-breached`, icon: "infra", run: () => { S.f.sla = "breached"; if (S.table) sync(); } },
    { label: `${cfg.title}: show findings with no owner`, icon: "infra", run: () => { S.f.owner = "unowned"; if (S.table) sync(); } },
    { label: `${cfg.title}: clear filters`, icon: "infra", run: () => { S.f = parseFacets("", HUB_SPEC); S.f.sort = "priority"; if (S.table) sync(); } },
  ];
  pageActions(actions);

  try { if (await load()) build(); } catch (e) { if (alive) fail(e); }

  // Refresh when something changes, but never more than every 20 seconds: the queue is large.
  autoRefresh(async () => {
    if (!alive || S.loading || Date.now() - S.loadedAt < 20000) return;
    S.loading = true;
    try { if (await load()) { const had = S.table !== null; if (had) { S.kpis = hubKpis(S.all, S.ctx.ownerOf); S.hist = readings({ total: S.kpis.total, critical: S.kpis.critical, kev: S.kpis.kev, breached: S.kpis.breached, unowned: S.kpis.unowned, assets: S.kpis.assets }); sync(false); stampAge(container, S.loadedAt); } else build(); } } catch { /* retried next time */ } finally { S.loading = false; }
  }, { every: 60000, onMode: (m) => setLiveMode(container, m) });
}

// ---------------------------------------------------------------- shared wiring for the facet bars of the other pages
// Any element with data-facet="key" sets S.f[key] (a checkbox sets a boolean); data-set="key:value" toggles a value; data-clear / data-clear-all remove chips.
export function wireFacets(container, S, spec, onChange, { keep = ["sort", "dir"] } = {}) {
  const apply = () => onChange();
  const typed = debounce((key, value) => { S.f[key] = value; apply(); }, 220);
  listen(container, "click", (e) => {
    const set = e.target.closest("[data-set]");
    if (set && container.contains(set)) { const [k, ...rest] = set.dataset.set.split(":"); const v = rest.join(":"); S.f[k] = S.f[k] === v ? (spec[k] && spec[k].def) || "" : v; apply(); return; }
    const clr = e.target.closest("[data-clear]");
    if (clr) { S.f = clearFacet(S.f, spec, clr.dataset.clear); apply(); return; }
    if (e.target.closest("[data-clear-all]")) { const kept = Object.fromEntries(keep.map((k) => [k, S.f[k]])); S.f = { ...parseFacets("", spec), ...kept }; apply(); }
  });
  listen(container, "input", (e) => { const k = e.target.dataset && e.target.dataset.facet; if (k && ["search", "text"].includes(e.target.type)) typed(k, e.target.value); });
  listen(container, "change", (e) => {
    const k = e.target.dataset && e.target.dataset.facet;
    if (!k || ["search", "text"].includes(e.target.type)) return;
    S.f[k] = e.target.type === "checkbox" ? e.target.checked : e.target.value; apply();
  });
}
// Push the form controls back to match S.f after a state change that did not come from them (a chip, a KPI tile, the palette).
export function syncFacetControls(container, S) {
  container.querySelectorAll("[data-facet]").forEach((el) => {
    const k = el.dataset.facet;
    if (el.type === "checkbox") el.checked = !!S.f[k]; else if (document.activeElement !== el) el.value = S.f[k] ?? "";
  });
}
// KPI tiles with a trend from earlier visits in this browser. Returns t(key, label, value, extra) to build tiles from one reading.
export function historyTiles(histKey, reading, defaults = {}) {
  const hist = pushReading(readJson(histKey, []), reading);
  writeJson(histKey, hist);
  return (key, label, value, extra = {}) => { const s = readingSeries(hist, (r) => r[key]); return { key, label, value, goodWhen: "down", previous: s.previous ?? undefined, spark: s.values.length > 1 ? s.values : undefined, ...defaults, ...extra }; };
}
// A chip row that shows the filters currently applied, under a toolbar.
export function paintChips(el, S, spec, labels, hide = ["sort", "dir", "view", "tab"]) {
  if (el) el.innerHTML = chipsRow(activeFacets(S.f, spec, labels).filter((c) => !hide.includes(c.key)));
}
// "Updated 12s ago" plus a live badge, kept current by autoRefresh. `reload()` must return true when it repainted.
export function refreshing(container, S, reload, { every = 60000, minGap = 20000, guard = () => false } = {}) {
  autoRefresh(async () => {
    if (S.loading || guard() || Date.now() - S.loadedAt < minGap || document.querySelector(".ui-drawer-root,.sx-modal-root")) return;
    S.loading = true;
    try { if (await reload()) stampAge(container, S.loadedAt); } catch { /* next tick */ } finally { S.loading = false; }
  }, { every, onMode: (m) => setLiveMode(container, m) });
}

export { pct, num, icon };
