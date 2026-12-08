// Asset to vulnerability mapping, rebuilt: which assets (and which network segments) carry the most DISTINCT vulnerabilities. Not a separate data source: built from the same queue and asset
// inventory the other pages read. Filters live in the URL, a row opens a drawer with that asset's findings (each opens the finding drawer), and the top of the ranking is drawn as clickable bars.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, severityChip, emptyState, onCleanup, tipAttr, openDrawer } from "../ui.js";
import { selectableTable, kpiStrip, tabBar, wireTabBar, pageActions, replaceSearch } from "../mxKit.js";
import { buildOwnerTeamMaps } from "../assetLookup.js";
import { groupFindingsByAsset, groupAssetsBySubnet } from "../rankings.js";
import { head, ageAndLive, stampAge, selectField, searchField, loading, barList, wireFacets, syncFacetControls, historyTiles, paintChips, refreshing, openFindingDrawer, checkField, listen } from "../infraKit.js";
import { MAP_SPEC, parseFacets, facetsToSearch, filterAssetGroups, filterSubnets, sortBy, concentration, countBy, num } from "../infraLogic.js";

export const title = "Asset Mapping";

const TABS = [["assets", "Assets"], ["subnets", "IP subnets"]];
const EOL = { eol: ["EOL", "critical"], "eol-soon": ["EOL soon", "warn"], supported: ["Supported", "good"] };
const SORT = { assets: { vulns: (g) => g.vulnCount, critical: (g) => g.criticalCount, risk: (g) => (typeof g.risk_score === "number" ? g.risk_score : null), name: (g) => g.name, type: (g) => g.type, owner: (g) => g.owner }, subnets: { vulns: (g) => g.vulnCount, critical: (g) => g.criticalCount, assets: (g) => g.assetCount, name: (g) => g.subnet } };

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { f: parseFacets(window.location.search, MAP_SPEC), loadedAt: 0, loading: false, queue: [], assets: [], groups: [], subnets: [], byId: new Map(), table: null };
  if (!["assets", "subnets"].includes(S.f.view)) S.f.view = "assets";
  const labels = { q: "Search", min: "At least (vulns)", owner: "Owner", type: "Type", sev: "Has critical" };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Asset mapping", sub: "Real assets ranked by how many distinct vulnerabilities they carry (the same CVE seen twice on one asset counts once), and the network segments that carry the most. Built from the queue and the asset inventory, not a separate data source.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="mp-tabs"></div><div id="mp-body">${loading(4)}</div></div>`;

  async function load() {
    const [queue, ad] = await Promise.all([api.queue(), api.assetsList()]);
    if (!alive) return false;
    const maps = buildOwnerTeamMaps(ad.assets);
    const risk = new Map(ad.assets.map((a) => [a.name, a]));
    const full = groupFindingsByAsset(queue.findings, maps.ownerByAssetName, maps.teamByAssetName);
    S.groups = full.map((g) => { const a = risk.get(g.name); return a ? { ...g, risk_score: a.risk_score, impact_score: a.impact_score, likelihood_score: a.likelihood_score, risk_tier: a.risk_tier, ip: a.ip } : g; });
    S.subnets = groupAssetsBySubnet(full, ad.assets);
    S.byId = new Map(queue.findings.map((f) => [f.id, f]));
    S.assets = ad.assets; S.loadedAt = Date.now();
    return true;
  }
  const rows = () => {
    const sorters = SORT[S.f.view]; const key = sorters[S.f.sort] ? S.f.sort : "vulns";
    return sortBy(S.f.view === "assets" ? filterAssetGroups(S.groups, S.f) : filterSubnets(S.subnets, S.f), sorters[key], S.f.dir);
  };

  function paintKpis() {
    const t = historyTiles("quanta.assetmap.history", { assets: S.groups.length, vulns: new Set(S.groups.flatMap((g) => [...g.vulnKeys])).size, critical: S.groups.filter((g) => g.criticalCount > 0).length, subnets: S.subnets.length });
    const conc = concentration(S.groups, (g) => g.vulnCount, 10);
    kpiStrip($("#mp-kpis"), [
      t("assets", "Assets with findings", S.groups.length, { filterable: false }), t("vulns", "Distinct vulnerabilities", new Set(S.groups.flatMap((g) => [...g.vulnKeys])).size, { filterable: false }),
      t("critical", "Assets with a critical finding", S.groups.filter((g) => g.criticalCount > 0).length, { tone: "danger", pressed: S.f.sev === "Critical" }),
      { key: "conc", label: "Top 10 assets hold", value: `${conc.share}%`, filterable: false, hint: "Share of all distinct-vulnerability counts that sit on the ten most affected assets." },
      t("subnets", "Network segments", S.subnets.length, { filterable: false, goodWhen: "up" }),
    ], (k) => { if (k === "critical") { S.f.sev = S.f.sev === "Critical" ? "" : "Critical"; if (S.f.view !== "assets") switchView("assets"); else sync(); } });
  }
  function paintTools() {
    const types = countBy(S.groups, (g) => g.type);
    $("#mp-tools").innerHTML = `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter the ranking">${searchField("q", S.f.q, S.f.view === "assets" ? "Asset, type, OS, owner" : "Subnet or asset name")}
      ${S.f.view === "assets" ? selectField("type", "Type", [{ value: "", label: "All types" }, ...types.map((x) => ({ value: x.value, label: `${x.value} (${x.count})` }))], S.f.type) : ""}
      ${selectField("min", "At least", [{ value: "", label: "Any" }, ...[2, 5, 10, 20, 50].map((n) => ({ value: String(n), label: `${n} vulns` }))], S.f.min)}
      ${S.f.view === "assets" ? checkField("owner", "No owner only", S.f.owner === "unowned") : ""}</div><div id="mp-chips"></div>`;
    // the "No owner only" box is a boolean control for the "owner" string facet
    const own = $("#owner"); if (own) own.dataset.facet = "ownerBox";
  }
  function setTabs() {
    container.querySelectorAll("#mp-tabs [data-tab]").forEach((b) => { const on = b.dataset.tab === S.f.view; b.setAttribute("aria-selected", String(on)); b.tabIndex = on ? 0 : -1; });
  }
  function switchView(id) { S.f.view = id; S.f.sort = ""; S.f.dir = "desc"; S.table = null; $("#mp-table").innerHTML = ""; paintTools(); setTabs(); sync(); }

  function chart(list) {
    const top = list.slice(0, 12);
    $("#mp-chart").innerHTML = `<section class="mx-card"><h3 class="mx-h3">${S.f.view === "assets" ? "Most affected assets" : "Most affected segments"}</h3>${barList(top.map((g) => ({ value: g.name || g.subnet, label: g.name || g.subnet, count: g.vulnCount, sub: S.f.view === "assets" ? `${g.criticalCount} critical, ${g.owner}` : `${g.assetCount} assets, ${g.criticalCount} critical`, color: g.criticalCount ? "var(--sx-crit)" : "var(--brand-accent)" })), { facet: "open", label: "Top of the ranking", empty: "Nothing matches these filters." })}<p class="ui-muted mx-sub">Click a bar to open it. Red bars carry at least one critical finding.</p></section>`;
  }

  function columns() {
    if (S.f.view === "subnets") return [
      { key: "n", label: "Subnet", width: 190, sortKey: "name", csv: (g) => g.subnet, render: (g) => `<code>${escapeHtml(g.subnet)}</code>${g.ipVersion ? ` <span class="mx-sub">IPv${g.ipVersion}</span>` : ""}` },
      { key: "a", label: "Assets", width: 90, sortKey: "assets", align: "right", csv: (g) => g.assetCount, render: (g) => g.assetCount },
      { key: "v", label: "Distinct vulnerabilities", width: 160, sortKey: "vulns", align: "right", csv: (g) => g.vulnCount, render: (g) => chip(String(g.vulnCount), { tone: "critical" }) },
      { key: "c", label: "Critical", width: 90, sortKey: "critical", align: "right", csv: (g) => g.criticalCount, render: (g) => (g.criticalCount ? chip(String(g.criticalCount), { tone: "critical" }) : "0") },
      { key: "m", label: "Assets in this subnet", width: 400, csv: (g) => g.assetNames.join("; "), render: (g) => `<span class="mx-clip">${escapeHtml(g.assetNames.slice(0, 6).join(", "))}${g.assetNames.length > 6 ? ` +${g.assetNames.length - 6} more` : ""}</span>` },
    ];
    return [
      { key: "n", label: "Asset", width: 240, sortKey: "name", csv: (g) => g.name, render: (g) => `<strong class="mx-clip" title="${escapeHtml(g.name)}">${escapeHtml(g.name)}</strong><div class="mx-sub">${escapeHtml(g.os || "")}</div>` },
      { key: "t", label: "Type", width: 130, sortKey: "type", csv: (g) => g.type, render: (g) => chip(g.type || "unknown", { tone: "neutral" }) },
      { key: "v", label: "Distinct vulns", width: 120, sortKey: "vulns", align: "right", csv: (g) => g.vulnCount, render: (g) => chip(String(g.vulnCount), { tone: "critical" }) },
      { key: "c", label: "Critical", width: 90, sortKey: "critical", align: "right", csv: (g) => g.criticalCount, render: (g) => (g.criticalCount ? chip(String(g.criticalCount), { tone: "critical" }) : "0") },
      { key: "r", label: "Risk", width: 110, sortKey: "risk", csv: (g) => g.risk_score ?? "", render: (g) => (typeof g.risk_score === "number" ? `<span ${tipAttr(`Impact ${g.impact_score} x Likelihood ${g.likelihood_score}`)}>${severityChip(g.risk_tier)} <strong>${g.risk_score}</strong></span>` : '<span class="ui-muted">-</span>') },
      { key: "o", label: "Owner", width: 160, sortKey: "owner", csv: (g) => g.owner, render: (g) => (g.owner === "Unowned" ? '<span class="mx-unowned">none</span>' : escapeHtml(g.owner)) },
      { key: "tm", label: "Team", width: 120, hidden: true, csv: (g) => g.team, render: (g) => escapeHtml(g.team) },
      { key: "e", label: "Lifecycle", width: 110, csv: (g) => (g.eolStatus && g.eolStatus.status) || "", render: (g) => { const e = EOL[g.eolStatus && g.eolStatus.status]; return e ? chip(e[0], { tone: e[1] }) : '<span class="ui-muted">Unknown</span>'; } },
    ];
  }
  function drawTable() {
    const list = rows();
    chart(list);
    $("#mp-count").textContent = `${list.length.toLocaleString()} ${S.f.view === "assets" ? "assets" : "subnets"}`;
    if (S.table && S.tableView === S.f.view) { S.table.setRows(list); S.table.setSort({ key: S.f.sort || "vulns", dir: S.f.dir }); return; }
    S.tableView = S.f.view;
    S.table = selectableTable($("#mp-table"), {
      rows: list, rowKey: (g) => g.name || g.subnet, caption: S.f.view === "assets" ? "Assets ranked by distinct vulnerabilities" : "Subnets ranked by distinct vulnerabilities", csvName: `quanta-${S.f.view === "assets" ? "asset" : "subnet"}-mapping`, storageKey: `assetmap-${S.f.view}`,
      rowHeight: 56, maxHeight: 520, virtualAt: 120, sort: { key: S.f.sort || "vulns", dir: S.f.dir }, columns: columns(),
      onSort: (k) => { S.f.dir = S.f.sort === k && S.f.dir === "desc" ? "asc" : "desc"; S.f.sort = k; sync(false); }, onOpen: (g) => (S.f.view === "assets" ? openAsset(g) : openSubnet(g)),
      emptyHtml: emptyState({ title: S.groups.length ? "Nothing matches these filters" : "No findings in the live queue", body: S.groups.length ? "Loosen a filter or clear them all." : "Mappings appear once a scanner has reported findings against assets.", actionLabel: S.groups.length ? "" : "Connect a scanner", actionHref: S.groups.length ? "" : "/connections", iconName: "infra" }),
    });
  }
  function sync(urlToo = true) {
    if (urlToo) replaceSearch(facetsToSearch(S.f, MAP_SPEC));
    paintKpis(); syncFacetControls(container, S);
    const own = $("#owner"); if (own) own.checked = S.f.owner === "unowned";
    paintChips($("#mp-chips"), S, MAP_SPEC, labels); drawTable();
  }

  function openAsset(g) {
    const fs = sortBy(g.findingIds.map((id) => S.byId.get(id)).filter(Boolean), (f) => ({ Critical: 3, High: 2, Medium: 1, Low: 0 }[f.priority] ?? -1), "desc");
    const dr = openDrawer({ title: g.name, width: 600, html: `<div class="mx-drawer-meta">${chip(g.type || "unknown", { tone: "neutral" })}${typeof g.risk_score === "number" ? severityChip(g.risk_tier) : ""}${chip(`${g.vulnCount} distinct vulnerabilities`, { tone: "critical" })}${g.criticalCount ? chip(`${g.criticalCount} critical`, { tone: "critical" }) : ""}</div>
      <p class="ui-muted">${escapeHtml(g.os || "")}${g.ip ? ` &middot; ${escapeHtml(g.ip)}` : ""} &middot; owner ${g.owner === "Unowned" ? "none" : escapeHtml(g.owner)} &middot; team ${escapeHtml(g.team)}</p>
      <p><a class="ui-btn sx-btn-sm" href="/queue?asset=${encodeURIComponent(g.name)}" data-link>Open all in the queue</a> <a class="ui-btn ui-btn-ghost sx-btn-sm" href="/assets?highlight=${encodeURIComponent(g.name)}" data-link>Edit in the inventory</a></p>
      <h3 class="mx-h3">Findings (${fs.length}${fs.length > 60 ? ", first 60" : ""})</h3><ul class="if-flist">${fs.slice(0, 60).map((f) => `<li><button type="button" class="if-flink" data-fid="${escapeHtml(f.id)}">${severityChip(f.severity)} <span>${escapeHtml(f.title)}</span><span class="mx-sub">${escapeHtml(f.id)}${f.cve ? ` &middot; ${escapeHtml(f.cve)}` : ""}</span></button></li>`).join("")}</ul>` });
    dr.body.addEventListener("click", (e) => { const b = e.target.closest("[data-fid]"); if (b) { dr.close(); setTimeout(() => openFindingDrawer(S.byId.get(b.dataset.fid)), 230); } });
  }
  function openSubnet(g) {
    const byName = new Map(S.groups.map((x) => [x.name, x]));
    const list = sortBy(g.assetNames.map((n) => byName.get(n)).filter(Boolean), (x) => x.vulnCount, "desc");
    const dr = openDrawer({ title: g.subnet, width: 520, html: `<div class="mx-drawer-meta">${chip(`${g.assetCount} assets`, { tone: "neutral" })}${chip(`${g.vulnCount} distinct vulnerabilities`, { tone: "critical" })}${g.criticalCount ? chip(`${g.criticalCount} critical`, { tone: "critical" }) : ""}</div>
      <p class="ui-muted">Assets grouped by their real or human-set IP (/24 for IPv4, /64 for IPv6). Assets with no recorded IP land in one Unknown bucket rather than being dropped. Vulnerabilities shared by several assets in the subnet count once.</p>
      <h3 class="mx-h3">Assets</h3><ul class="if-flist">${list.map((x) => `<li><button type="button" class="if-flink" data-asset="${escapeHtml(x.name)}"><strong>${escapeHtml(x.name)}</strong> ${chip(`${x.vulnCount} vulns`, { tone: "critical" })}<span class="mx-sub">${escapeHtml(x.type || "")}</span></button></li>`).join("")}</ul>` });
    dr.body.addEventListener("click", (e) => { const b = e.target.closest("[data-asset]"); if (b) { const x = byName.get(b.dataset.asset); dr.close(); setTimeout(() => openAsset(x), 230); } });
  }

  listen(container, "click", (e) => {
    const o = e.target.closest("[data-set]");
    if (o && o.dataset.set.startsWith("open:")) { e.stopPropagation(); const key = o.dataset.set.slice(5); const g = S.f.view === "assets" ? S.groups.find((x) => x.name === key) : S.subnets.find((x) => x.subnet === key); if (g) (S.f.view === "assets" ? openAsset(g) : openSubnet(g)); }
  }, true);
  // the checkbox controls the string facet owner=unowned
  listen(container, "change", (e) => { if (e.target.dataset.facet === "ownerBox") { e.stopImmediatePropagation(); S.f.owner = e.target.checked ? "unowned" : ""; sync(); } }, true);
  wireFacets(container, S, MAP_SPEC, () => sync());
  $("#mp-tabs").innerHTML = tabBar("Mapping views", TABS.map(([id, label]) => ({ id, label })), S.f.view);
  wireTabBar($("#mp-tabs"), (id) => { if (id !== S.f.view) switchView(id); });
  pageActions([{ label: "Asset mapping: show assets with no owner", icon: "assets", run: () => { if (!S.table) return; if (S.f.view !== "assets") switchView("assets"); S.f.owner = "unowned"; sync(); } }, { label: "Asset mapping: group by IP subnet", icon: "assets", run: () => { if ($("#mp-table")) switchView("subnets"); } }]);

  try {
    await load();
    if (!alive) return;
    $("#mp-body").innerHTML = `<div id="mp-kpis" class="sx-kpis mx-kpis"></div><div id="mp-tools"></div><div class="mx-split"><div><p class="ui-muted mx-sub" id="mp-count" role="status" aria-live="polite"></p><div id="mp-table"></div></div><div id="mp-chart"></div></div>`;
    paintTools(); sync(false); stampAge(container, S.loadedAt);
  } catch (e) { if (alive) $("#mp-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  refreshing(container, S, async () => { if (!(await load()) || !S.table) return false; sync(false); return true; });
}
