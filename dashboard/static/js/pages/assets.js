// Asset Inventory, rebuilt. Every asset with at least one finding, aggregated from the same findings the queue shows (not a separate CMDB). Faceted filters live in the URL, the table is
// virtualised and sortable with a column chooser, a row opens a drawer where the owner, network info, environment and schedule are edited in place (optimistic, rolled back when the
// server refuses), and ownership suggestions can be accepted one at a time or in bulk. The CMDB import is its own tab and keeps the same preview and apply calls.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, severityChip, emptyState, toast, onCleanup, debounce, tipAttr, openDrawer } from "../ui.js";
import { modal } from "../sxKit.js";
import { selectableTable, kpiStrip, tabBar, wireTabBar, pageActions, replaceSearch, readJson, writeJson, autoRefresh, popover, meter } from "../mxKit.js";
import { pushReading, readingSeries } from "../moduleLogic.js";
import { head, ageAndLive, setLiveMode, stampAge, selectField, searchField, checkField, chipsRow, loading, confirmDialog, callout } from "../infraKit.js";
import {
  ASSET_SPEC, parseAssetState, facetsToSearch, activeFacets, clearFacet, filterAssets, sortAssets, assetKpis, assetFacetCounts, applyAssetPatch, rollbackAsset, suggestionPatch,
  validateIp, validateMac, eolOf, mapLimit, bulkPlan, BULK_MAX, TIER_ORDER, num,
} from "../infraLogic.js";

export const title = "Asset Inventory";

const ENV = { prod: "Production", staging: "Staging", dev: "Dev", unknown: "Unknown" };
const CADENCE = { weekly: "Weekly", monthly: "Monthly", quarterly: "Quarterly", "half-yearly": "Half-yearly", yearly: "Yearly", "on-demand": "On-demand" };
const EOL = { eol: ["End of life", "critical"], "eol-soon": ["EOL soon", "warn"], supported: ["Supported", "good"], unknown: ["Unknown", "neutral"] };
const TIER_TONE = { Critical: "critical", High: "high", Medium: "medium", Low: "low" };
const TABS = [["inventory", "Inventory"], ["import", "Import from a CMDB export"]];
const HIST = "quanta.assets.history";

const riskCell = (a) => (typeof a.risk_score === "number"
  ? `<span class="if-risk" ${tipAttr(`Impact ${a.impact_score} x Likelihood ${a.likelihood_score}. A NIST SP 800-30 inspired score, not a certified assessment.`)}>${severityChip(a.risk_tier)}<strong>${a.risk_score}</strong></span>` : '<span class="ui-muted">-</span>');

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const qs = new URLSearchParams(window.location.search);
  const S = { f: parseAssetState(window.location.search), tab: qs.get("tab") === "import" ? "import" : "inventory", assets: [], table: null, selected: new Set(), loadedAt: 0, busy: 0, loading: false, drawer: null, csv: "", preview: null, entries: new Map() };
  const highlight = qs.get("highlight");
  const labels = { q: "Search", type: "Type", tier: "Risk tier", env: "Environment", owner: "Owner", eol: "Lifecycle", kev: "KEV exposure" };

  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Asset inventory", sub: "Every asset with at least one finding against it, aggregated from the same findings the remediation queue shows. Ownership is stored locally and is not a sync from a CMDB.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="as-tabs"></div><div id="as-body">${loading(5)}</div></div>`;
  const body = () => $("#as-body");
  const urlNow = () => replaceSearch(facetsToSearch(S.f, ASSET_SPEC, { tab: S.tab === "import" ? "import" : "" }));

  async function load() {
    const d = await api.assetsList();
    if (!alive) return false;
    S.assets = d.assets; S.loadedAt = Date.now();
    return true;
  }
  const view = () => sortAssets(filterAssets(S.assets, S.f), S.f.sort, S.f.dir);

  // ---------------------------------------------------------------- inventory tab
  function paintKpis() {
    const k = assetKpis(S.assets);
    const hist = pushReading(readJson(HIST, []), { total: k.total, critical: k.critical, kev: k.kev, unowned: k.unowned, eol: k.eol });
    writeJson(HIST, hist);
    const t = (key, label, value, extra = {}) => { const s = readingSeries(hist, (r) => r[key]); return { key, label, value, goodWhen: "down", previous: s.previous ?? undefined, spark: s.values.length > 1 ? s.values : undefined, ...extra }; };
    kpiStrip($("#as-kpis"), [
      t("total", "Assets", k.total, { filterable: false, goodWhen: "up", hint: "Assets with at least one finding. The trend is from earlier visits in this browser." }),
      t("critical", "High or critical risk", k.critical, { tone: k.critical ? "danger" : "good", pressed: S.f.tier === "Critical,High" }),
      t("kev", "With KEV findings", k.kev, { tone: k.kev ? "danger" : "good", pressed: S.f.kev }),
      t("unowned", "No owner", k.unowned, { tone: k.unowned ? "warn" : "good", pressed: S.f.owner === "unowned" }),
      t("suggested", "Owner suggested", k.suggested, { tone: "", pressed: S.f.owner === "suggested", goodWhen: "down", hint: "Unowned assets with a pattern-matched suggestion (hostname, subnet or asset type shared with an owned asset). Never applied automatically." }),
      t("eol", "End of life or soon", k.eol, { tone: k.eol ? "warn" : "good", pressed: S.f.eol === "eol" }),
    ], (key) => {
      if (key === "critical") S.f.tier = S.f.tier === "Critical,High" ? "" : "Critical,High";
      else if (key === "kev") S.f.kev = !S.f.kev;
      else if (key === "unowned") S.f.owner = S.f.owner === "unowned" ? "" : "unowned";
      else if (key === "suggested") S.f.owner = S.f.owner === "suggested" ? "" : "suggested";
      else if (key === "eol") S.f.eol = S.f.eol === "eol" ? "" : "eol";
      update();
    });
  }
  function toolbar() {
    const fc = assetFacetCounts(S.assets);
    return `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter assets">${searchField("q", S.f.q, "Name, IP, MAC, OS, owner")}
      ${selectField("type", "Type", [{ value: "", label: "All types" }, ...fc.types.map((t) => ({ value: t.value, label: `${t.value} (${t.count})` }))], S.f.type)}
      ${selectField("env", "Environment", [{ value: "", label: "Any" }, ...Object.entries(ENV).map(([v, l]) => ({ value: v, label: l }))], S.f.env)}
      ${selectField("owner", "Owner", [{ value: "", label: "Any" }, { value: "owned", label: "Has an owner" }, { value: "unowned", label: "No owner" }, { value: "suggested", label: "Owner suggested" }], S.f.owner)}
      ${selectField("eol", "Lifecycle", [{ value: "", label: "Any" }, ...Object.entries(EOL).map(([v, l]) => ({ value: v, label: l[0] }))], S.f.eol)}
      ${checkField("kev", "KEV only", S.f.kev)}</div>
      <div class="if-tiers" role="group" aria-label="Risk tier">${TIER_ORDER.map((t) => { const n = fc.tiers.find((x) => x.value === t).count; const on = S.f.tier.split(",").includes(t); return `<button type="button" class="if-tier if-tier-${t.toLowerCase()}" data-tier="${t}" aria-pressed="${on}">${t}<span class="sx-seg-n">${n}</span></button>`; }).join("")}</div><div id="as-chips"></div><div id="as-bulk" class="mx-bulk" hidden></div>`;
  }
  function columns() {
    return [
      { key: "n", label: "Asset", width: 230, sortKey: "name", csv: (a) => a.name, render: (a) => `<strong class="mx-clip" title="${escapeHtml(a.name)}">${escapeHtml(a.name)}</strong><div class="mx-sub" title="${escapeHtml(a.os || "")}">${escapeHtml(a.os || "")}</div>` },
      { key: "t", label: "Type", width: 130, sortKey: "type", csv: (a) => a.type, render: (a) => chip(a.type || "unknown", { tone: "neutral" }) },
      { key: "ip", label: "IP address", width: 140, sortKey: "ip", csv: (a) => a.ip || "", render: (a) => (a.ip ? `${escapeHtml(a.ip)}${a.ip_version ? ` <span class="mx-sub">IPv${a.ip_version}</span>` : ""}` : '<span class="ui-muted">unknown</span>') },
      { key: "mac", label: "MAC", width: 140, hidden: true, csv: (a) => a.mac || "", render: (a) => (a.mac ? `<code>${escapeHtml(a.mac)}</code>` : '<span class="ui-muted">unknown</span>') },
      { key: "f", label: "Findings", width: 90, sortKey: "findings", align: "right", csv: (a) => a.finding_count, render: (a) => `${num(a.finding_count)}<div class="mx-sub">${num(a.critical_count)} critical</div>` },
      { key: "s", label: "Highest", width: 100, sortKey: "severity", csv: (a) => a.highest_severity || "", render: (a) => (a.highest_severity ? severityChip(a.highest_severity) : '<span class="ui-muted">-</span>') },
      { key: "k", label: "KEV", width: 76, sortKey: "kev", align: "right", csv: (a) => a.kev_count, render: (a) => (a.kev_count > 0 ? chip(`${a.kev_count} KEV`, { tone: "critical" }) : '<span class="ui-muted">-</span>') },
      { key: "r", label: "Risk", width: 120, sortKey: "risk", csv: (a) => a.risk_score ?? "", render: riskCell },
      { key: "e", label: "Environment", width: 120, sortKey: "env", csv: (a) => a.environment || "unknown", render: (a) => chip(ENV[a.environment || "unknown"] || a.environment, { tone: a.environment === "prod" ? "critical" : a.environment === "staging" ? "warn" : "neutral" }) },
      { key: "sc", label: "Schedule", width: 120, hidden: true, csv: (a) => (a.remediation_schedule && a.remediation_schedule.cadence) || "", render: (a) => (a.remediation_schedule && a.remediation_schedule.cadence ? chip(CADENCE[a.remediation_schedule.cadence] || a.remediation_schedule.cadence, { tone: "warn", title: "Overrides the remediation-domain default cadence" }) : '<span class="ui-muted">domain default</span>') },
      { key: "o", label: "Owner", width: 230, sortKey: "owner", csv: (a) => a.owner || "", render: (a) => (a.owner ? escapeHtml(a.owner) : a.suggestion ? `<span class="mx-unowned">none</span><div class="mx-sub" ${tipAttr(a.suggestion.reasons.join("; "))}>Suggested ${escapeHtml(a.suggestion.owner)} (${Math.round(a.suggestion.confidence * 100)}%) <button type="button" class="if-link" data-use="${escapeHtml(a.name)}">Use</button></div>` : '<span class="mx-unowned">none</span>') },
      { key: "tm", label: "Team", width: 120, sortKey: "team", csv: (a) => a.team || "", render: (a) => (a.team ? escapeHtml(a.team) : '<span class="ui-muted">-</span>') },
      { key: "l", label: "Lifecycle", width: 110, sortKey: "eol", csv: (a) => eolOf(a), render: (a) => { const e = EOL[eolOf(a)] || EOL.unknown; return chip(e[0], { tone: e[1], title: a.eol_status && a.eol_status.eol_date ? `${a.eol_status.vendor} lifecycle, ${a.eol_status.eol_date} (${a.eol_status.source})` : "No confident match in the lifecycle table. Never a guessed date." }); } },
    ];
  }
  function paintBulk() {
    const el = $("#as-bulk");
    if (!el) return;
    const n = S.selected.size;
    el.hidden = !n;
    if (!n) { el.innerHTML = ""; return; }
    const plan = bulkPlan(S.selected, S.assets, "suggestion");
    el.innerHTML = `<div class="mx-bulk-in" role="region" aria-label="Bulk actions"><strong>${n.toLocaleString()} selected</strong>
      <button type="button" class="ui-btn sx-btn-sm" data-bulk="owner">Set owner and team</button>
      <button type="button" class="ui-btn sx-btn-sm" data-bulk="env">Set environment</button>
      <button type="button" class="ui-btn sx-btn-sm" data-bulk="suggest" ${plan.usable.length ? "" : "disabled"}>Use suggested owner (${plan.usable.length})</button>
      <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-bulk="clear">Clear selection</button>${n > BULK_MAX ? `<span class="ui-muted mx-sub">Bulk edits are limited to ${BULK_MAX} at a time.</span>` : ""}</div>`;
  }
  function update(urlToo = true) {
    if (urlToo) urlNow();
    const rows = view();
    paintKpis();
    const q = $("#q"); if (q && document.activeElement !== q) q.value = S.f.q;
    for (const id of ["type", "env", "owner", "eol"]) { const el = $(`#${id}`); if (el) el.value = S.f[id]; }
    const k = $("#kev"); if (k) k.checked = S.f.kev;
    container.querySelectorAll("[data-tier]").forEach((b) => b.setAttribute("aria-pressed", String(S.f.tier.split(",").includes(b.dataset.tier))));
    $("#as-chips").innerHTML = chipsRow(activeFacets(S.f, ASSET_SPEC, labels).filter((c) => !["sort", "dir"].includes(c.key)));
    S.rows = rows;
    S.table.setRows(rows); S.table.setSort({ key: S.f.sort, dir: S.f.dir });
    $("#as-count").textContent = `${rows.length.toLocaleString()} of ${S.assets.length.toLocaleString()} assets`;
  }
  function inventory() {
    body().innerHTML = `<div id="as-kpis" class="sx-kpis mx-kpis"></div>${toolbar()}<p class="ui-muted mx-sub" id="as-count" role="status" aria-live="polite"></p><div id="as-table"></div>
      <details class="mx-notes"><summary class="ui-muted">How these numbers are made</summary><div class="mx-notes-body"><p>Owner suggestions are a transparent pattern match (hostname convention, IP subnet, asset type shared with an owned asset), not machine learning, and are never applied without a click. Lifecycle comes from a small table of publicly documented vendor dates matched to the OS string; Unknown means no confident match. Risk is Impact x Likelihood from severity, CVSS, asset criticality, KEV, EPSS, exploit criteria and lifecycle (<code>risk_scoring_rules.yaml</code>), an illustrative score and not a certified assessment.</p></div></details>`;
    S.table = selectableTable($("#as-table"), {
      rows: [], rowKey: (a) => a.name, caption: "Asset inventory", csvName: "quanta-asset-inventory", storageKey: "assets", rowHeight: 60, maxHeight: 600, virtualAt: 120, selectable: true, sort: { key: S.f.sort, dir: S.f.dir },
      columns: columns(), onSort: (k) => { S.f.dir = S.f.sort === k && S.f.dir === "desc" ? "asc" : "desc"; S.f.sort = k; update(); },
      onOpen: (a) => openAsset(a.name), onSelection: (set) => { S.selected = set; paintBulk(); },
      emptyHtml: emptyState({ title: "No assets match", body: S.assets.length ? "Loosen a filter, or clear them all." : "Assets appear when findings are ingested. Connect a scanner or an asset-discovery source and run a sync.", actionLabel: S.assets.length ? "" : "Connect a source", actionHref: S.assets.length ? "" : "/connections", iconName: "infra" }),
    });
    update(false);
    if (highlight) { const i = S.table.scrollToKey(highlight); if (i >= 0) openAsset(highlight); }
  }

  // ---------------------------------------------------------------- editing with optimistic updates
  async function saveAsset(name, fields) {
    const before = S.assets.find((a) => a.name === name);
    if (!before) return false;
    const patch = { owner: fields.owner || null, team: fields.team || null, ip: fields.ip || null, mac: fields.mac || null, environment: fields.environment, remediation_schedule: fields.cadence ? { cadence: fields.cadence } : null };
    const { next, prev } = applyAssetPatch(S.assets, name, patch);
    S.assets = next; S.busy += 1; update(false);
    try {
      if ((before.owner || "") !== (fields.owner || "") || (before.team || "") !== (fields.team || "")) await api.assetSetOwner(name, { owner: fields.owner, team: fields.team });
      if ((before.ip || "") !== (fields.ip || "") || (before.mac || "") !== (fields.mac || "")) await api.assetSetNetworkInfo(name, { ip: fields.ip, mac: fields.mac });
      if ((before.environment || "unknown") !== fields.environment) await api.assetSetEnvironment(name, fields.environment);
      if (((before.remediation_schedule || {}).cadence || "") !== (fields.cadence || "")) await api.setAssetRemediationSchedule(name, fields.cadence || null, null);
      toast(`Saved ${name}.`, { tone: "good", ms: 2800 });
      return true;
    } catch (err) {
      S.assets = rollbackAsset(S.assets, prev); update(false);
      toast(`Not saved: ${err.message}. ${name} is back as it was.`, { tone: "bad", ms: 7000 });
      return false;
    } finally { S.busy -= 1; }
  }
  async function useSuggestion(name) {
    const a = S.assets.find((x) => x.name === name);
    if (!a || !a.suggestion) return;
    const patch = suggestionPatch(a);
    const { next, prev } = applyAssetPatch(S.assets, name, patch);
    S.assets = next; S.busy += 1; update(false);
    try { await api.assetSetOwner(name, { owner: patch.owner, team: patch.team }); toast(`${patch.owner} is now the owner of ${name}.`, { tone: "good", ms: 3500 }); }
    catch (err) { S.assets = rollbackAsset(S.assets, prev); update(false); toast(`Not applied: ${err.message}`, { tone: "bad", ms: 7000 }); }
    finally { S.busy -= 1; }
  }
  async function runBulk(kind) {
    if (kind === "clear") { S.table.clearSelection(); return; }
    const plan = bulkPlan(S.selected, S.assets, kind === "suggest" ? "suggestion" : "all");
    if (!plan.usable.length) { toast("Nothing in the selection can be changed that way.", { tone: "warn" }); return; }
    let work;
    if (kind === "owner") {
      const r = await modal({ title: `Set owner and team on ${plan.usable.length} asset(s)`, confirmLabel: "Apply", body: `<label class="if-field if-wide"><span>Owner</span><input class="sx-field" name="owner" autocomplete="off"></label><label class="if-field if-wide"><span>Team</span><input class="sx-field" name="team" autocomplete="off"></label><p class="ui-muted">Leave a field empty to leave it unchanged. ${plan.truncated ? `Only the first ${BULK_MAX} are changed.` : ""}</p>`, collect: (d) => ({ owner: d.querySelector("[name=owner]").value.trim(), team: d.querySelector("[name=team]").value.trim() }), validate: (d) => (d.querySelector("[name=owner]").value.trim() || d.querySelector("[name=team]").value.trim() ? "" : "Give an owner, a team or both.") });
      if (!r) return;
      work = { patch: (a) => ({ ...(r.owner ? { owner: r.owner } : {}), ...(r.team ? { team: r.team } : {}) }), call: (a) => api.assetSetOwner(a.name, { owner: r.owner || a.owner || "", team: r.team || a.team || "" }), label: "owner" };
    } else if (kind === "env") {
      const r = await modal({ title: `Set environment on ${plan.usable.length} asset(s)`, confirmLabel: "Apply", body: `<label class="if-field if-wide"><span>Environment</span><select class="sx-field" name="env">${Object.entries(ENV).map(([v, l]) => `<option value="${v}">${l}</option>`).join("")}</select></label><p class="ui-muted">Environment drives the remediation policy engine's treatment of non-production assets.</p>`, collect: (d) => d.querySelector("[name=env]").value });
      if (!r) return;
      work = { patch: () => ({ environment: r }), call: (a) => api.assetSetEnvironment(a.name, r), label: "environment" };
    } else {
      const ok = await confirmDialog({ title: `Use the suggested owner on ${plan.usable.length} asset(s)?`, confirmLabel: "Apply suggestions", body: `<p>Each asset gets the owner and team its own suggestion names. Suggestions are pattern matches, so spot-check a few first.</p><ul class="mx-list">${plan.usable.slice(0, 5).map((a) => `<li>${escapeHtml(a.name)}: ${escapeHtml(a.suggestion.owner)} (${Math.round(a.suggestion.confidence * 100)}%)</li>`).join("")}${plan.usable.length > 5 ? `<li>and ${plan.usable.length - 5} more</li>` : ""}</ul>` });
      if (!ok) return;
      work = { patch: (a) => suggestionPatch(a), call: (a) => api.assetSetOwner(a.name, { owner: a.suggestion.owner, team: a.suggestion.team || a.team || "" }), label: "owner" };
    }
    const before = new Map(plan.usable.map((a) => [a.name, a]));
    S.assets = S.assets.map((a) => (before.has(a.name) ? { ...a, ...work.patch(a) } : a)); S.busy += 1; update(false);
    toast(`Applying to ${plan.usable.length} asset(s)...`, { tone: "info", ms: 2500 });
    const res = await mapLimit(plan.usable, 5, (a) => work.call(a));
    const failed = res.filter((r) => !r.ok);
    if (failed.length) { const bad = new Set(failed.map((r) => r.item.name)); S.assets = S.assets.map((a) => (bad.has(a.name) ? before.get(a.name) : a)); }
    S.busy -= 1; update(false); S.table.clearSelection();
    toast(failed.length ? `${res.length - failed.length} changed, ${failed.length} failed and were put back (${failed[0].error.message}).` : `Changed ${work.label} on ${res.length} asset(s).`, { tone: failed.length ? "warn" : "good", ms: 6000 });
  }

  // ---------------------------------------------------------------- asset drawer
  function openAsset(name) {
    const a = S.assets.find((x) => x.name === name);
    if (!a) return;
    const e = EOL[eolOf(a)] || EOL.unknown;
    const cad = (a.remediation_schedule && a.remediation_schedule.cadence) || "";
    const dr = openDrawer({ title: a.name, width: 560, html: `<div class="mx-drawer-meta">${chip(a.type || "unknown", { tone: "neutral" })}${typeof a.risk_score === "number" ? severityChip(a.risk_tier) : ""}${chip(e[0], { tone: e[1] })}${a.kev_count > 0 ? chip(`${a.kev_count} KEV`, { tone: "critical" }) : ""}</div>
      <p class="ui-muted">${escapeHtml(a.os || "")}</p>
      <dl class="mx-facts"><div class="mx-fact"><dt>Findings</dt><dd>${num(a.finding_count)} (${num(a.critical_count)} critical)</dd></div>
        ${typeof a.risk_score === "number" ? `<div class="mx-fact"><dt>Risk score</dt><dd>${a.risk_score} <span class="ui-muted">= impact ${a.impact_score} x likelihood ${a.likelihood_score}</span> ${meter(a.risk_score / 100, { label: `Risk ${a.risk_score} of 100` })}</dd></div>` : ""}
        <div class="mx-fact"><dt>Facing</dt><dd>${escapeHtml(a.facing || "unknown")}</dd></div></dl>
      <p><a class="ui-btn sx-btn-sm" href="/queue?asset=${encodeURIComponent(a.name)}" data-link>Open its findings in the queue</a> <a class="ui-btn ui-btn-ghost sx-btn-sm" href="/risk/blast-radius?q=${encodeURIComponent(a.name)}" data-link>Blast radius</a></p>
      ${!a.owner && a.suggestion ? `<div class="mx-callout"><strong>Suggested owner: ${escapeHtml(a.suggestion.owner)}</strong> (${Math.round(a.suggestion.confidence * 100)}% pattern match)<p>${escapeHtml(a.suggestion.reasons.join("; "))}</p><button type="button" class="ui-btn sx-btn-sm" id="d-use">Use this owner</button></div>` : ""}
      <h3 class="mx-h3">Edit</h3>
      <form id="d-form" class="if-form" novalidate>
        <label class="if-field"><span>Owner</span><input class="sx-field" name="owner" value="${escapeHtml(a.owner || "")}" autocomplete="off"></label>
        <label class="if-field"><span>Team</span><input class="sx-field" name="team" value="${escapeHtml(a.team || "")}" autocomplete="off"></label>
        <label class="if-field"><span>IP address</span><input class="sx-field" name="ip" value="${escapeHtml(a.ip || "")}" placeholder="10.20.30.41 or 2001:db8::1" autocomplete="off"></label>
        <label class="if-field"><span>MAC address</span><input class="sx-field" name="mac" value="${escapeHtml(a.mac || "")}" placeholder="aa:bb:cc:dd:ee:ff" autocomplete="off"></label>
        <label class="if-field"><span>Environment</span><select class="sx-field" name="environment">${Object.entries(ENV).map(([v, l]) => `<option value="${v}" ${v === (a.environment || "unknown") ? "selected" : ""}>${l}</option>`).join("")}</select></label>
        <label class="if-field"><span>Remediation schedule</span><select class="sx-field" name="cadence"><option value="">Domain default</option>${Object.entries(CADENCE).map(([v, l]) => `<option value="${v}" ${v === cad ? "selected" : ""}>${l}</option>`).join("")}</select></label>
        <p class="ui-muted if-wide mx-sub">An IP or MAC set here overrides what a scan reported; clear it to fall back to the scan value. A schedule overrides the domain default (see <a href="/remediation-policy" data-link>Remediation Policy</a>); to set one on many assets use <a href="/asset-policy" data-link>Asset Policy</a>.</p>
        <p class="sx-modal-error if-wide" id="d-err" role="alert" hidden></p>
        <div class="if-wide mx-drawer-actions"><button type="submit" class="ui-btn">Save changes</button></div></form>
      <h3 class="mx-h3">Controls recorded on this asset</h3><div id="d-controls"><p class="ui-muted">Loading...</p></div>` });
    S.drawer = dr;
    const root = dr.body;
    root.querySelector("#d-use")?.addEventListener("click", async () => { dr.close(); await useSuggestion(a.name); });
    root.querySelector("#d-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const f = ev.target; const err = root.querySelector("#d-err");
      const bad = validateIp(f.ip.value) || validateMac(f.mac.value);
      if (bad) { err.textContent = bad; err.hidden = false; return; }
      err.hidden = true;
      const ok = await saveAsset(a.name, { owner: f.owner.value.trim(), team: f.team.value.trim(), ip: f.ip.value.trim(), mac: f.mac.value.trim(), environment: f.environment.value, cadence: f.cadence.value });
      if (ok) dr.close();
    });
    api.controls(a.name).then((d) => {
      if (!root.isConnected) return;
      const list = d.controls || [];
      root.querySelector("#d-controls").innerHTML = list.length ? `<ul class="mx-list">${list.map((c) => `<li>${escapeHtml(d.classes[c.control_class] || c.control_class)}: ${escapeHtml(c.name)} ${chip(c.state, { tone: c.state === "verified" ? "good" : "neutral" })}</li>`).join("")}</ul>` : `<p class="ui-muted">None recorded. Compensating-control advice for this asset says "unknown" until some are. <a href="/controls" data-link>Record controls</a></p>`;
    }).catch(() => { if (root.isConnected) root.querySelector("#d-controls").innerHTML = '<p class="ui-muted">Controls could not be loaded.</p>'; });
  }

  // ---------------------------------------------------------------- CMDB import tab
  function columnSelect(name, label, headers, selected) {
    return `<label class="if-field"><span>${label}</span><select class="sx-field" name="${name}"><option value="">(none)</option>${headers.map((h) => `<option value="${escapeHtml(h)}" ${h === selected ? "selected" : ""}>${escapeHtml(h)}</option>`).join("")}</select></label>`;
  }
  function importTab() {
    body().innerHTML = `${callout("Upload a CSV export of your asset details (Excel exports and opens CSV natively). Column names are guessed with a keyword heuristic; adjust them if they are wrong, then check the reconciliation against the real asset list before anything is written.")}
      <form id="cm-up" class="if-form"><label class="if-field if-wide"><span>CSV file</span><input class="sx-field" type="file" name="file" accept=".csv,text/csv" required></label><div class="if-wide"><button type="submit" class="ui-btn">Preview import</button></div></form><div id="cm-prev" aria-live="polite"></div>`;
    $("#cm-up").addEventListener("submit", (ev) => {
      ev.preventDefault();
      const file = ev.target.file.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = async () => { S.csv = reader.result; try { renderPreview(await api.cmdbImportPreview(S.csv)); } catch (err) { toast(err.message, { tone: "bad" }); } };
      reader.readAsText(file);
    });
  }
  function renderPreview(d) {
    S.preview = d;
    S.entries = new Map([...d.matched.map((x) => [x.asset_name, { ...x, status: "Matched" }]), ...d.unmatched.map((x) => [x.asset_name, { ...x, status: "Not yet seen" }])]);
    const rows = [...S.entries.values()];
    $("#cm-prev").innerHTML = `<form id="cm-map" class="if-form"><h3 class="mx-h3 if-wide">Column mapping</h3>${columnSelect("asset_name", "Asset name column", d.headers, d.column_mapping.asset_name)}${columnSelect("owner", "Owner column", d.headers, d.column_mapping.owner)}${columnSelect("team", "Team column", d.headers, d.column_mapping.team)}<div class="if-wide"><button type="submit" class="ui-btn ui-btn-ghost">Re-preview with this mapping</button></div></form>
      <div class="sx-kpis mx-kpis"><div class="sx-kpi-cell"><div class="ui-kpi ui-kpi-good"><div class="ui-kpi-label">Matched</div><div class="ui-kpi-value">${d.matched.length}</div></div></div><div class="sx-kpi-cell"><div class="ui-kpi"><div class="ui-kpi-label">Not yet seen</div><div class="ui-kpi-value">${d.unmatched.length}</div></div></div><div class="sx-kpi-cell"><div class="ui-kpi ui-kpi-warn"><div class="ui-kpi-label">Invalid</div><div class="ui-kpi-value">${d.invalid.length}</div></div></div></div>
      <p class="ui-muted">Matched assets already have findings, so the owner and team apply immediately. Not-yet-seen assets are stored and apply once a finding against them exists. Edit any owner or team below before applying.</p><div id="cm-table"></div><div class="mx-drawer-actions"><button type="button" class="ui-btn" id="cm-apply" ${rows.length ? "" : "disabled"}>Apply import (${rows.length} asset${rows.length === 1 ? "" : "s"})</button></div>`;
    selectableTable($("#cm-table"), { rows, rowKey: (x) => x.asset_name, caption: "Reconciled CMDB rows", csvName: "quanta-cmdb-preview", rowHeight: 52, maxHeight: 380, virtualAt: 150, columns: [
      { key: "s", label: "Status", width: 120, csv: (x) => x.status, render: (x) => chip(x.status, { tone: x.status === "Matched" ? "good" : "neutral" }) },
      { key: "a", label: "Asset", width: 260, csv: (x) => x.asset_name, render: (x) => `<span class="mx-clip">${escapeHtml(x.asset_name)}</span>` },
      { key: "o", label: "Owner", width: 220, csv: (x) => S.entries.get(x.asset_name).owner, render: (x) => `<input class="sx-field" data-entry="${escapeHtml(x.asset_name)}" data-field="owner" value="${escapeHtml(S.entries.get(x.asset_name).owner || "")}" aria-label="Owner for ${escapeHtml(x.asset_name)}">` },
      { key: "t", label: "Team", width: 200, csv: (x) => S.entries.get(x.asset_name).team, render: (x) => `<input class="sx-field" data-entry="${escapeHtml(x.asset_name)}" data-field="team" value="${escapeHtml(S.entries.get(x.asset_name).team || "")}" aria-label="Team for ${escapeHtml(x.asset_name)}">` },
    ] });
    $("#cm-prev").oninput = (ev) => { const i = ev.target.closest("[data-entry]"); if (i) S.entries.get(i.dataset.entry)[i.dataset.field] = i.value; };
    $("#cm-map").addEventListener("submit", async (ev) => { ev.preventDefault(); const f = ev.target; try { renderPreview(await api.cmdbImportPreview(S.csv, { asset_name: f.asset_name.value || null, owner: f.owner.value || null, team: f.team.value || null })); } catch (err) { toast(err.message, { tone: "bad" }); } });
    $("#cm-apply").addEventListener("click", async () => {
      const entries = [...S.entries.values()].map((x) => ({ asset_name: x.asset_name, owner: x.owner || "", team: x.team || "" }));
      if (!(await confirmDialog({ title: `Apply owner and team to ${entries.length} asset(s)?`, confirmLabel: "Apply import", body: "<p>Existing owners and teams on these assets are replaced by the values shown.</p>" }))) return;
      try { const r = await api.cmdbImportApply(entries); toast(`Applied owner and team for ${r.applied} asset(s).`, { tone: "good" }); S.tab = "inventory"; urlNow(); await show(true); } catch (err) { toast(err.message, { tone: "bad" }); }
    });
  }

  // ---------------------------------------------------------------- shell
  const paintTabs = () => { $("#as-tabs").innerHTML = tabBar("Asset inventory sections", TABS.map(([id, label]) => ({ id, label })), S.tab); };
  async function show(reload = false) {
    paintTabs();
    try {
      if (S.tab === "inventory") { if (reload || !S.assets.length) await load(); if (!alive) return; inventory(); stampAge(container, S.loadedAt); }
      else importTab();
    } catch (e) { if (alive) body().innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  }
  wireTabBar($("#as-tabs"), (id) => { S.tab = id; urlNow(); show(); });
  container.addEventListener("click", (e) => {
    const use = e.target.closest("[data-use]"); if (use) { e.stopPropagation(); useSuggestion(use.dataset.use); return; }
    const tier = e.target.closest("[data-tier]");
    if (tier) { const set = new Set(S.f.tier.split(",").filter(Boolean)); if (set.has(tier.dataset.tier)) set.delete(tier.dataset.tier); else set.add(tier.dataset.tier); S.f.tier = TIER_ORDER.filter((t) => set.has(t)).join(","); update(); return; }
    const clr = e.target.closest("[data-clear]"); if (clr) { S.f = clearFacet(S.f, ASSET_SPEC, clr.dataset.clear); update(); return; }
    if (e.target.closest("[data-clear-all]")) { S.f = parseAssetState(""); update(); return; }
    const bulk = e.target.closest("[data-bulk]"); if (bulk) runBulk(bulk.dataset.bulk);
  }, true);
  const typeQ = debounce((v) => { S.f.q = v; update(); }, 200);
  container.addEventListener("input", (e) => { if (e.target.id === "q") typeQ(e.target.value); });
  container.addEventListener("change", (e) => {
    const id = e.target.id;
    if (id === "kev") S.f.kev = e.target.checked; else if (["type", "env", "owner", "eol"].includes(id)) S.f[id] = e.target.value; else return;
    update();
  });

  pageActions([
    { label: "Assets: show assets with no owner", icon: "assets", run: () => { S.tab = "inventory"; S.f.owner = "unowned"; show().then(() => S.table && update()); } },
    { label: "Assets: show assets with a KEV finding", icon: "assets", run: () => { S.tab = "inventory"; S.f.kev = true; show().then(() => S.table && update()); } },
    { label: "Assets: use suggested owners on every suggestion", icon: "assets", run: async () => { S.tab = "inventory"; S.f.owner = "suggested"; await show(); if (S.table) { update(); S.table.setSelected(new Set(view().slice(0, BULK_MAX).map((a) => a.name))); S.selected = S.table.getSelected(); paintBulk(); } } },
    { label: "Assets: import owners from a CMDB CSV", icon: "assets", run: () => { S.tab = "import"; urlNow(); show(); } },
  ]);
  await show(true);
  autoRefresh(async () => {
    if (!alive || S.tab !== "inventory" || S.loading || S.busy || document.querySelector(".ui-drawer-root,.sx-modal-root") || Date.now() - S.loadedAt < 20000) return;
    S.loading = true;
    try { if (await load() && S.table) { update(false); stampAge(container, S.loadedAt); } } catch { /* next tick */ } finally { S.loading = false; }
  }, { every: 60000, onMode: (m) => setLiveMode(container, m) });
}
