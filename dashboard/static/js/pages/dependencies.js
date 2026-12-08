// Dependencies, rebuilt: SBOM-aware blast radius for every open-source package with a real finding attached (remediation/enrichment/sbom.py and the `dependency` field on a finding). It stays
// honestly empty until a CycloneDX SBOM was supplied alongside the scanner exports; the empty state says what feeds it. A row opens a drawer with a graph of the package and the components that
// depend on it, the findings that reference it and the confirmed fixed version when one is known. The big finding list is only fetched when you open a finding from here.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, emptyState, onCleanup, openDrawer, toast } from "../ui.js";
import { selectableTable, kpiStrip, pageActions, replaceSearch, meter } from "../mxKit.js";
import { head, ageAndLive, stampAge, selectField, searchField, loading, barList, wireFacets, syncFacetControls, historyTiles, paintChips, refreshing, openFindingDrawer, listen } from "../infraKit.js";
import { DEP_SPEC, parseFacets, facetsToSearch, filterPackages, sortPackages, depKpis, starLayout, countBy } from "../infraLogic.js";

export const title = "Dependencies";
const assetName = (f) => (f.asset && typeof f.asset === "object" ? f.asset.name : f.asset) || "";
const clip = (t, n) => (String(t).length > n ? `${String(t).slice(0, n - 1)}…` : String(t));

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { f: parseFacets(window.location.search, DEP_SPEC), pkgs: [], loadedAt: 0, loading: false, table: null, queue: null };
  const labels = { q: "Search", eco: "Ecosystem", fix: "Fixed version", kind: "Dependency" };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Dependencies", sub: "Which findings trace back to a specific open-source package, its confirmed fixed version when known, and how many other components in the SBOM stay exposed until it is upgraded. Populated only for software-composition findings whose package was matched against a CycloneDX SBOM during ingestion.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="dp-body">${loading(4)}</div></div>`;

  async function load() { const d = await api.dependencies(); if (!alive) return false; S.pkgs = d.packages; S.loadedAt = Date.now(); return true; }
  const rows = () => sortPackages(filterPackages(S.pkgs, S.f), S.f.sort, S.f.dir);
  async function findingOf(id, fallback) {
    try { if (!S.queue) S.queue = new Map((await api.queue()).findings.map((f) => [f.id, f])); } catch { S.queue = new Map(); }
    return S.queue.get(id) || { id, title: fallback.title, asset: { name: assetName(fallback) } };
  }
  function paintKpis() {
    const k = depKpis(S.pkgs);
    const t = historyTiles("quanta.deps.history", { packages: k.packages, findings: k.findings, fixable: k.fixable, radius: k.radius });
    kpiStrip($("#dp-kpis"), [
      t("packages", "Packages with findings", k.packages, { filterable: false }), t("findings", "Findings traced to a package", k.findings, { filterable: false }),
      t("fixable", "With a known fixed version", k.fixable, { tone: "good", pressed: S.f.fix === "known", goodWhen: "up" }),
      { key: "nofix", label: "Fixed version unknown", value: k.packages - k.fixable, tone: k.packages - k.fixable ? "warn" : "good", pressed: S.f.fix === "unknown" },
      t("radius", "Dependent components exposed", k.radius, { filterable: false, tone: k.radius ? "warn" : "good" }),
    ], (key) => { if (key === "fixable") S.f.fix = S.f.fix === "known" ? "" : "known"; else if (key === "nofix") S.f.fix = S.f.fix === "unknown" ? "" : "unknown"; sync(); });
  }
  function paintTools() {
    const eco = countBy(S.pkgs, (p) => p.dependency.ecosystem || "unknown");
    $("#dp-tools").innerHTML = `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter packages">${searchField("q", S.f.q, "Package, version, finding")}
      ${selectField("eco", "Ecosystem", [{ value: "", label: "All" }, ...eco.map((x) => ({ value: x.value, label: `${x.value} (${x.count})` }))], S.f.eco)}${selectField("kind", "Dependency", [{ value: "", label: "Any" }, { value: "direct", label: "Direct" }, { value: "transitive", label: "Transitive" }], S.f.kind)}
      ${selectField("fix", "Fixed version", [{ value: "", label: "Any" }, { value: "known", label: "Known" }, { value: "unknown", label: "Unknown" }], S.f.fix)}</div><div id="dp-chips"></div>`;
  }
  const columns = (max) => [
    { key: "p", label: "Package", width: 260, sortKey: "package", csv: (p) => p.dependency.package, render: (p) => `<strong class="mx-clip">${escapeHtml(p.dependency.package)}</strong><div class="mx-sub">${escapeHtml(p.dependency.ecosystem || "ecosystem unknown")}</div>` },
    { key: "v", label: "Version", width: 110, sortKey: "version", csv: (p) => p.dependency.version || "", render: (p) => `<code>${escapeHtml(p.dependency.version || "?")}</code>` },
    { key: "k", label: "Kind", width: 110, csv: (p) => (p.dependency.direct === true ? "direct" : p.dependency.direct === false ? "transitive" : "unknown"), render: (p) => chip(p.dependency.direct === true ? "direct" : p.dependency.direct === false ? "transitive" : "unknown", { tone: "neutral" }) },
    { key: "x", label: "Fixed in", width: 130, csv: (p) => p.dependency.fixed_version || "", render: (p) => (p.dependency.fixed_version ? chip(p.dependency.fixed_version, { tone: "good" }) : chip("unknown", { tone: "warn" })) },
    { key: "f", label: "Findings", width: 90, sortKey: "findings", align: "right", csv: (p) => p.findings.length, render: (p) => p.findings.length },
    { key: "r", label: "Blast radius", width: 170, sortKey: "radius", csv: (p) => p.blast_radius.length, render: (p) => `<strong>${p.blast_radius.length}</strong> ${meter(max ? p.blast_radius.length / max : 0, { label: `${p.blast_radius.length} dependent components` })}` },
  ];
  function sync(urlToo = true) {
    if (urlToo) replaceSearch(facetsToSearch(S.f, DEP_SPEC));
    paintKpis(); syncFacetControls(container, S); paintChips($("#dp-chips"), S, DEP_SPEC, labels);
    const list = rows(); const max = Math.max(1, ...S.pkgs.map((p) => p.blast_radius.length));
    $("#dp-count").textContent = `${list.length.toLocaleString()} of ${S.pkgs.length.toLocaleString()} packages`;
    $("#dp-top").innerHTML = `<section class="mx-card"><h3 class="mx-h3" style="margin:0">Widest blast radius</h3>${barList(sortPackages(S.pkgs, "radius", "desc").slice(0, 8).map((p) => ({ value: p.dependency.package, label: p.dependency.package, count: p.blast_radius.length, sub: `${p.findings.length} finding${p.findings.length === 1 ? "" : "s"}${p.dependency.fixed_version ? `, fix ${p.dependency.fixed_version}` : ""}`, color: "var(--sx-warn)" })), { facet: "open", label: "Packages by dependent components", empty: "Nothing here yet." })}</section>`;
    if (S.table) { S.table.setRows(list); S.table.setSort({ key: S.f.sort, dir: S.f.dir }); return; }
    S.table = selectableTable($("#dp-table"), { rows: list, rowKey: (p) => `${p.dependency.ecosystem}:${p.dependency.package}:${p.dependency.version}`, caption: "Packages with findings", csvName: "quanta-dependencies", storageKey: "deps", rowHeight: 56, maxHeight: 520, virtualAt: 150, sort: { key: S.f.sort, dir: S.f.dir }, columns: columns(max),
      onSort: (k) => { S.f.dir = S.f.sort === k && S.f.dir === "desc" ? "asc" : "desc"; S.f.sort = k; sync(false); }, onOpen: openPkg,
      emptyHtml: emptyState({ title: S.pkgs.length ? "Nothing matches these filters" : "No findings carry SBOM-matched dependency data", body: S.pkgs.length ? "Loosen a filter or clear them all." : "This fills in after an ingest that supplied a CycloneDX SBOM alongside the scanner exports (for example remediation/sample-data/sbom.json), or when an application's SBOM is registered. Without one, Quanta does not guess a package.", actionLabel: S.pkgs.length ? "" : "Register an application SBOM", actionHref: S.pkgs.length ? "" : "/applications", iconName: "sca" }) });
  }
  function openPkg(p) {
    const d = p.dependency; const L = starLayout(d.package, p.blast_radius);
    const dr = openDrawer({ title: d.package, width: 600, html: `<div class="mx-drawer-meta">${chip(d.ecosystem || "ecosystem unknown", { tone: "neutral" })}${chip(`v${d.version || "?"}`, { tone: "neutral" })}${d.direct === true ? chip("direct", { tone: "neutral" }) : d.direct === false ? chip("transitive", { tone: "neutral" }) : ""}${d.fixed_version ? chip(`fix: ${d.fixed_version}`, { tone: "good" }) : chip("fixed version unknown", { tone: "warn" })}</div>
      <h3 class="mx-h3">Who depends on it</h3>${p.blast_radius.length ? `<svg class="if-svg" viewBox="0 0 ${L.size} ${L.size}" role="img" aria-label="${escapeHtml(d.package)} is used by ${p.blast_radius.length} component${p.blast_radius.length === 1 ? "" : "s"}: ${escapeHtml(p.blast_radius.slice(0, 8).join(", "))}">${L.nodes.map((n) => `<line class="if-edge" x1="${L.centre.x}" y1="${L.centre.y}" x2="${n.x}" y2="${n.y}"/>`).join("")}${L.nodes.map((n) => `<g class="if-node if-impact"><title>${escapeHtml(n.label)}</title><rect x="${n.x - 52}" y="${n.y - 11}" width="104" height="22"/><text x="${n.x}" y="${n.y + 4}" text-anchor="middle">${escapeHtml(clip(n.label, 16))}</text></g>`).join("")}<g class="if-node if-pivot"><rect x="${L.centre.x - 56}" y="${L.centre.y - 14}" width="112" height="28"/><text x="${L.centre.x}" y="${L.centre.y + 4}" text-anchor="middle">${escapeHtml(clip(d.package, 16))}</text></g></svg>${L.more ? `<p class="ui-muted mx-sub">and ${L.more} more.</p>` : ""}<ul class="mx-list">${p.blast_radius.map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ul>` : '<p class="ui-muted">No other component in the SBOM depends on this one.</p>'}
      <h3 class="mx-h3">Findings that reference it</h3><ul class="if-flist">${p.findings.map((f) => `<li><button type="button" class="if-flink" data-fid="${escapeHtml(f.id)}"><strong>${escapeHtml(f.title)}</strong><span class="mx-sub">${escapeHtml(f.id)}${assetName(f) ? ` &middot; ${escapeHtml(assetName(f))}` : ""}</span></button></li>`).join("")}</ul>
      <p class="ui-muted mx-sub">${d.fixed_version ? `Upgrading to ${escapeHtml(d.fixed_version)} or later closes these. Quanta writes the upgrade plan and the pull request, a developer reviews and merges it.` : "No fixed version is recorded, so there is nothing to upgrade to yet. Check the vendor advisory."} <a href="/fix-prs" data-link>Fix pull requests</a></p>` });
    dr.body.addEventListener("click", async (e) => {
      const b = e.target.closest("[data-fid]"); if (!b) return;
      const f = p.findings.find((x) => x.id === b.dataset.fid);
      b.disabled = true;
      try { const full = await findingOf(f.id, f); dr.close(); setTimeout(() => openFindingDrawer(full), 230); } catch { toast("The finding could not be loaded.", { tone: "bad" }); b.disabled = false; }
    });
  }
  listen(container, "click", (e) => { const o = e.target.closest("[data-set]"); if (o && o.dataset.set.startsWith("open:")) { e.stopPropagation(); const p = S.pkgs.find((x) => x.dependency.package === o.dataset.set.slice(5)); if (p) openPkg(p); } }, true);
  wireFacets(container, S, DEP_SPEC, () => sync());
  pageActions([{ label: "Dependencies: show packages with a known fixed version", icon: "sca", run: () => { S.f.fix = "known"; if (S.table) sync(); } }, { label: "Dependencies: show transitive dependencies", icon: "sca", run: () => { S.f.kind = "transitive"; if (S.table) sync(); } }]);
  try {
    await load();
    if (!alive) return;
    if (!S.pkgs.length) { $("#dp-body").innerHTML = emptyState({ title: "No findings carry SBOM-matched dependency data", body: "This fills in after an ingest that supplied a CycloneDX SBOM alongside the scanner exports (for example remediation/sample-data/sbom.json), or when an application's SBOM is registered. Quanta does not guess a package for a finding that no SBOM component matched.", actionLabel: "Register an application SBOM", actionHref: "/applications", iconName: "sca" }); stampAge(container, S.loadedAt); }
    else { $("#dp-body").innerHTML = `<div id="dp-kpis" class="sx-kpis mx-kpis"></div><div id="dp-tools"></div><div class="mx-split"><div><p class="ui-muted mx-sub" id="dp-count" role="status" aria-live="polite"></p><div id="dp-table"></div></div><div id="dp-top"></div></div>`; paintTools(); sync(false); stampAge(container, S.loadedAt); }
  } catch (e) { if (alive) $("#dp-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  refreshing(container, S, async () => { if (!(await load()) || !S.table) return false; sync(false); return true; });
}
