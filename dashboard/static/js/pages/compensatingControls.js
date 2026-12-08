// Compensating Controls watchlist, rebuilt: findings that cannot be, or are not yet, remediated directly. A Critical finding on an end-of-life asset, an actively exploited (CISA KEV) finding
// that matches a configured exploit-criteria rule, or one covered by an approved exception, each shown with the compensating controls already suggested for it. Built from the same queue the
// remediation queue shows. The flags are KPI filters, the table is virtualised, and a row opens the finding drawer.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, severityChip, emptyState, onCleanup } from "../ui.js";
import { selectableTable, kpiStrip, pageActions, replaceSearch } from "../mxKit.js";
import { buildOwnerTeamMaps } from "../assetLookup.js";
import { groupLabelFor } from "../domainGrouping.js";
import { threatIntelCellHtml, threatIntelExportValue } from "../threatIntelTagging.js";
import { head, ageAndLive, stampAge, selectField, searchField, loading, barList, wireFacets, syncFacetControls, historyTiles, paintChips, refreshing, openFindingDrawer, findingColumns } from "../infraKit.js";
import { CC_SPEC, parseFacets, facetsToSearch, ccFlags, filterCc, sortBy, countBy } from "../infraLogic.js";

export const title = "Compensating Controls";
const FLAG_TONE = { eol: "critical", "zero-day": "critical", exception: "good" };
const SORT = { priority: (r) => ({ Critical: 3, High: 2, Medium: 1, Low: 0 }[r.f.priority] ?? -1), id: (r) => r.f.id, title: (r) => r.f.title, asset: (r) => r.f.asset && r.f.asset.name, severity: (r) => ({ Critical: 3, High: 2, Medium: 1, Low: 0 }[r.f.severity] ?? -1), owner: (r) => r.f.owner, controls: (r) => (r.f.compensating_controls || []).length, group: (r) => r.groupLabel };

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { f: parseFacets(window.location.search, CC_SPEC), rows: [], loadedAt: 0, loading: false, table: null };
  const labels = { q: "Search", flag: "Why flagged", group: "Group" };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Compensating controls", sub: "Findings that cannot be remediated right now, together with the controls already suggested for each. A Critical finding on an end-of-life asset, an actively exploited (KEV) finding that matches an exploit-criteria rule, or one covered by an approved exception. Built from the remediation queue.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="cc-body">${loading(4)}</div></div>`;

  async function load() {
    const [queue, ad] = await Promise.all([api.queue(), api.assetsList()]);
    if (!alive) return false;
    const maps = buildOwnerTeamMaps(ad.assets);
    S.rows = queue.findings.map((f) => ({ f: { ...f, owner: maps.ownerByAssetName.get(f.asset && f.asset.name) || f.owner || "", team: maps.teamByAssetName.get(f.asset && f.asset.name) || f.team }, flags: ccFlags(f) })).filter((r) => r.flags.length).map((r) => ({ ...r, groupLabel: groupLabelFor(r.f) }));
    S.loadedAt = Date.now();
    return true;
  }
  const rows = () => sortBy(filterCc(S.rows, S.f), SORT[S.f.sort] || SORT.priority, S.f.dir);
  const has = (code) => S.rows.filter((r) => r.flags.some((x) => x.code === code)).length;

  function paintKpis() {
    const t = historyTiles("quanta.cc.history", { total: S.rows.length, eol: has("eol"), zero: has("zero-day"), exc: has("exception") });
    kpiStrip($("#cc-kpis"), [
      t("total", "Flagged in total", S.rows.length, { filterable: false }),
      t("eol", "Critical on EOL or EOS assets", has("eol"), { tone: has("eol") ? "danger" : "good", pressed: S.f.flag === "eol" }),
      t("zero", "Exploited, matches exploit criteria", has("zero-day"), { tone: has("zero-day") ? "danger" : "good", pressed: S.f.flag === "zero-day", hint: "On the KEV list and matching at least one rule on the Exploit Criteria page." }),
      t("exc", "Covered by an exception", has("exception"), { tone: "warn", pressed: S.f.flag === "exception", goodWhen: "up" }),
    ], (k) => { const v = { eol: "eol", zero: "zero-day", exc: "exception" }[k]; if (v) { S.f.flag = S.f.flag === v ? "" : v; sync(); } });
  }
  function paintTools() {
    const groups = countBy(S.rows, (r) => r.groupLabel);
    $("#cc-tools").innerHTML = `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter the watchlist">${searchField("q", S.f.q, "Id, CVE, title, asset, control")}
      ${selectField("flag", "Why flagged", [{ value: "", label: "Any reason" }, { value: "eol", label: "Critical on EOL or EOS" }, { value: "zero-day", label: "Exploited, matches criteria" }, { value: "exception", label: "Exception approved" }], S.f.flag)}
      ${selectField("group", "Group", [{ value: "", label: "All groups" }, ...groups.map((g) => ({ value: g.value, label: `${g.value} (${g.count})` }))], S.f.group)}</div><div id="cc-chips"></div>`;
  }
  const columns = () => {
    const base = findingColumns({ ownerOf: (f) => f.owner }).filter((c) => ["pr", "t", "a", "s"].includes(c.key));
    const wrap = (c) => ({ ...c, render: (r) => c.render(r.f), csv: (r) => c.csv(r.f) });
    return [...base.map(wrap),
      { key: "w", label: "Why flagged", width: 230, csv: (r) => r.flags.map((x) => x.label).join("; "), render: (r) => r.flags.map((x) => (x.exceptionId ? `<a class="ui-chip ui-chip-good" href="/exceptions?highlight=${encodeURIComponent(x.exceptionId)}" data-link>${escapeHtml(x.label)}</a>` : chip(x.label, { tone: FLAG_TONE[x.code], title: x.detail || "" }))).join(" ") },
      { key: "c", label: "Compensating controls", width: 380, sortKey: "controls", csv: (r) => (r.f.compensating_controls || []).join("; "), render: (r) => ((r.f.compensating_controls || []).length ? `<ul class="if-clist">${r.f.compensating_controls.slice(0, 3).map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ul>${r.f.compensating_controls.length > 3 ? `<span class="mx-sub">+${r.f.compensating_controls.length - 3} more in the drawer</span>` : ""}` : '<span class="ui-muted">none suggested</span>') },
      { key: "o", label: "Owner", width: 140, sortKey: "owner", csv: (r) => r.f.owner, render: (r) => (r.f.owner ? escapeHtml(r.f.owner) : '<span class="mx-unowned">none</span>') },
      { key: "g", label: "Group", width: 160, sortKey: "group", hidden: true, csv: (r) => r.groupLabel, render: (r) => escapeHtml(r.groupLabel) },
      { key: "ti", label: "Threat intel", width: 160, hidden: true, csv: (r) => threatIntelExportValue(r.f), render: (r) => threatIntelCellHtml(r.f) },
      { key: "x", label: "Actions", width: 190, csv: () => "", render: (r) => `<a href="/queue?highlight=${encodeURIComponent(r.f.id)}" data-link>In the queue</a>${r.f.exception ? "" : `<div><a href="/exceptions?finding_id=${encodeURIComponent(r.f.id)}&reason=${encodeURIComponent(`Flagged on the Compensating Controls watchlist: ${r.flags.map((x) => x.label).join(", ")}.${r.f.compensating_controls && r.f.compensating_controls[0] ? ` Suggested compensating control: ${r.f.compensating_controls[0]}` : ""}`)}" data-link>Request exception</a></div>`}` },
    ];
  };
  function sync(urlToo = true) {
    if (urlToo) replaceSearch(facetsToSearch(S.f, CC_SPEC));
    paintKpis(); syncFacetControls(container, S); paintChips($("#cc-chips"), S, CC_SPEC, labels);
    const list = rows();
    $("#cc-count").textContent = `${list.length.toLocaleString()} of ${S.rows.length.toLocaleString()} flagged`;
    $("#cc-groups").innerHTML = `<section class="mx-card"><h3 class="mx-h3" style="margin:0">By group</h3>${barList(countBy(S.rows, (r) => r.groupLabel).slice(0, 8).map((g) => ({ value: g.value, label: g.value, count: g.count })), { facet: "group", current: S.f.group, label: "Flagged findings by group", empty: "Nothing is flagged." })}</section>`;
    if (S.table) { S.table.setRows(list); S.table.setSort({ key: S.f.sort, dir: S.f.dir }); return; }
    S.table = selectableTable($("#cc-table"), { rows: list, rowKey: (r) => r.f.id, caption: "Compensating controls watchlist", csvName: "quanta-compensating-controls", storageKey: "comp-controls", rowHeight: 92, maxHeight: 600, virtualAt: 100, sort: { key: S.f.sort, dir: S.f.dir }, columns: columns(),
      onSort: (k) => { S.f.dir = S.f.sort === k && S.f.dir === "desc" ? "asc" : "desc"; S.f.sort = k; sync(false); }, onOpen: (r) => openFindingDrawer(r.f),
      emptyHtml: emptyState({ title: S.rows.length ? "Nothing matches these filters" : "Nothing is flagged right now", body: S.rows.length ? "Loosen a filter or clear them all." : "A finding appears here when it is Critical on an end-of-life asset, exploited and matching an exploit-criteria rule, or covered by an approved exception.", actionLabel: S.rows.length ? "" : "Edit exploit criteria", actionHref: S.rows.length ? "" : "/exploit-criteria", iconName: "approved" }) });
  }
  wireFacets(container, S, CC_SPEC, () => sync());
  pageActions([{ label: "Compensating controls: show critical findings on EOL assets", icon: "approved", run: () => { S.f.flag = "eol"; if (S.table) sync(); } }, { label: "Compensating controls: show exploited findings matching criteria", icon: "approved", run: () => { S.f.flag = "zero-day"; if (S.table) sync(); } }]);
  try {
    await load();
    if (!alive) return;
    $("#cc-body").innerHTML = `<div id="cc-kpis" class="sx-kpis mx-kpis"></div><div id="cc-tools"></div><div class="mx-split"><div><p class="ui-muted mx-sub" id="cc-count" role="status" aria-live="polite"></p><div id="cc-table"></div></div><div id="cc-groups"></div></div>`;
    paintTools(); sync(false); stampAge(container, S.loadedAt);
  } catch (e) { if (alive) $("#cc-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  refreshing(container, S, async () => { if (!(await load()) || !S.table) return false; sync(false); return true; });
}
