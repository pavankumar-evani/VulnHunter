// Blast Radius, rebuilt: if this asset is compromised, how far does the damage spread. Distinct from the per-finding Impact x Likelihood score on the Risk Dashboard. Built from a four-dimension
// profiling framework honestly mapped against what this app's data can answer (remediation/enrichment/blast_radius.py); the coverage cards say plainly which dimensions are measured,
// partly measured or not measured at all. A scatter plot puts blast radius against likelihood so the "large reach AND likely" corner is visible, and a row opens the factor breakdown.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, severityChip, emptyState, onCleanup, openDrawer } from "../ui.js";
import { selectableTable, kpiStrip, pageActions, replaceSearch, meter } from "../mxKit.js";
import { head, ageAndLive, stampAge, selectField, searchField, loading, wireFacets, syncFacetControls, historyTiles, paintChips, refreshing, checkField, barList } from "../infraKit.js";
import { BLAST_SPEC, parseFacets, facetsToSearch, filterBlast, sortBlast, blastKpis, scatterPoints, coverageSummary, COVERAGE_TONE, countBy, num } from "../infraLogic.js";

export const title = "Blast Radius";
const STATUS = { available: "Measured", partial: "Partly measured", not_available: "Not measured" };
const W = 560; const H = 280; const PAD = 34;

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { f: parseFacets(window.location.search, BLAST_SPEC), data: null, immediate: new Set(), loadedAt: 0, loading: false, table: null };
  const labels = { q: "Search", tier: "Blast tier", type: "Type", facing: "Facing", risk: "Immediate risks only" };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Blast radius", sub: "If this asset is compromised, how far does the damage spread. Not how likely a specific finding is to be exploited (the Risk Dashboard covers that). Honestly scoped to what this app's data can answer today.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="br-body">${loading(5)}</div></div>`;

  async function load() {
    const d = await api.blastRadius();
    if (!alive) return false;
    S.data = d; S.immediate = new Set(d.immediate_risks.map((a) => a.name)); S.loadedAt = Date.now();
    return true;
  }
  const rows = () => sortBlast(filterBlast(S.data.assets, S.f, S.immediate), S.f.sort, S.f.dir);

  function paintKpis() {
    const k = blastKpis(S.data.assets, S.data.immediate_risks);
    const t = historyTiles("quanta.blast.history", { total: k.total, high: k.high, immediate: k.immediate, kev: k.kevAssets });
    kpiStrip($("#br-kpis"), [
      t("total", "Assets scored", k.total, { filterable: false, goodWhen: "up" }),
      t("high", "High or critical blast radius", k.high, { tone: k.high ? "warn" : "good", pressed: S.f.tier === "High" }),
      t("immediate", "Immediate risks", k.immediate, { tone: k.immediate ? "danger" : "good", pressed: S.f.risk, hint: "High blast radius AND confirmed exploitability (a KEV-listed finding, or a high likelihood score). Thresholds: blast_radius_rules.yaml." }),
      t("kev", "Assets with a KEV finding", k.kevAssets, { tone: k.kevAssets ? "danger" : "good" }),
      { key: "internet", label: "Marked internet-facing", value: k.internet, filterable: false, hint: "Facing is set by hand on the asset; unset is reported as unknown, never guessed." },
    ], (key) => { if (key === "high") S.f.tier = S.f.tier === "High" ? "" : "High"; else if (key === "immediate") S.f.risk = !S.f.risk; sync(); });
  }
  function coverageHtml() {
    const sum = coverageSummary(S.data.profiling_coverage);
    return `<details class="mx-notes" ${sum.not_available ? "open" : ""}><summary><strong>What this measures and what it does not</strong> <span class="ui-muted">${sum.available} measured, ${sum.partial} partly, ${sum.not_available} not measured</span></summary>
      <div class="if-cards">${S.data.profiling_coverage.map((d) => `<article class="mx-card if-cov if-cov-${COVERAGE_TONE[d.status]}"><div class="mx-card-head"><h4>${escapeHtml(d.dimension)}</h4>${chip(STATUS[d.status] || d.status, { tone: COVERAGE_TONE[d.status] })}</div><p class="ui-muted mx-sub"><em>${escapeHtml(d.question)}</em></p><p class="mx-sub">${escapeHtml(d.detail)}</p></article>`).join("")}</div></details>`;
  }
  function paintTools() {
    const types = countBy(S.data.assets, (a) => a.type); const facing = countBy(S.data.assets, (a) => a.blast_radius_factors && a.blast_radius_factors.facing);
    $("#br-tools").innerHTML = `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter assets">${searchField("q", S.f.q, "Asset, type, IP, keyword")}
      ${selectField("tier", "Blast tier", [{ value: "", label: "Any" }, ...["Critical", "High", "Medium", "Low"].map((x) => ({ value: x, label: x }))], S.f.tier)}
      ${selectField("type", "Type", [{ value: "", label: "All types" }, ...types.map((x) => ({ value: x.value, label: `${x.value} (${x.count})` }))], S.f.type)}
      ${selectField("facing", "Facing", [{ value: "", label: "Any" }, ...facing.map((x) => ({ value: x.value, label: `${x.value} (${x.count})` }))], S.f.facing)}
      ${checkField("risk", "Immediate risks only", S.f.risk)}</div><div id="br-chips"></div>`;
  }
  function scatter(list) {
    const pts = scatterPoints(list, { max: 400, width: W, height: H, pad: PAD });
    const ticks = [0, 25, 50, 75, 100];
    const x = (v) => Math.round(PAD + (v / 100) * (W - PAD * 2)); const y = (v) => Math.round(H - PAD - (v / 100) * (H - PAD * 2));
    $("#br-scatter").innerHTML = `<section class="mx-card"><h3 class="mx-h3" style="margin:0">Reach against likelihood</h3><p class="ui-muted mx-sub">Each dot is an asset (${pts.length < list.length ? `the ${pts.length} with the widest reach of ${list.length.toLocaleString()}` : `${pts.length.toLocaleString()}`}). Top right means wide reach and a likely attack. Ringed dots carry a KEV finding.</p>
      <svg class="if-svg" viewBox="0 0 ${W} ${H}" role="group" aria-label="Scatter of blast radius against likelihood. Use the table below for the same data as text.">
        ${ticks.map((t) => `<line class="if-grid" x1="${x(t)}" y1="${PAD}" x2="${x(t)}" y2="${H - PAD}"/><line class="if-grid" x1="${PAD}" y1="${y(t)}" x2="${W - PAD}" y2="${y(t)}"/><text x="${x(t)}" y="${H - PAD + 14}" text-anchor="middle">${t}</text><text x="${PAD - 6}" y="${y(t) + 4}" text-anchor="end">${t}</text>`).join("")}
        <line class="if-axis" x1="${PAD}" y1="${H - PAD}" x2="${W - PAD}" y2="${H - PAD}"/><line class="if-axis" x1="${PAD}" y1="${PAD}" x2="${PAD}" y2="${H - PAD}"/>
        <text x="${W / 2}" y="${H - 4}" text-anchor="middle">Blast radius score</text><text transform="translate(10 ${H / 2}) rotate(-90)" text-anchor="middle">Likelihood score</text>
        ${pts.map((p) => `<circle class="if-pt if-pt-${escapeHtml(p.tier)}${p.kev ? " if-pt-kev" : ""}" cx="${p.x}" cy="${p.y}" r="${p.r}" tabindex="0" role="button" data-name="${escapeHtml(p.name)}" aria-label="${escapeHtml(p.name)}: blast radius ${p.blast}, likelihood ${p.likelihood}${p.kev ? ", KEV" : ""}"><title>${escapeHtml(p.name)}: reach ${p.blast}, likelihood ${p.likelihood}</title></circle>`).join("")}</svg></section>`;
  }
  const columns = () => [
    { key: "n", label: "Asset", width: 240, sortKey: "name", csv: (a) => a.name, render: (a) => `<strong class="mx-clip" title="${escapeHtml(a.name)}">${escapeHtml(a.name)}</strong><div class="mx-sub">${escapeHtml(a.os || "")}</div>` },
    { key: "t", label: "Type", width: 150, sortKey: "type", csv: (a) => a.type, render: (a) => chip(a.type || "unknown", { tone: "neutral" }) },
    { key: "b", label: "Blast radius", width: 150, sortKey: "blast", csv: (a) => a.blast_radius_score, render: (a) => `${severityChip(a.blast_radius_tier)} <strong>${num(a.blast_radius_score)}</strong> ${meter(num(a.blast_radius_score) / 100, { label: `Blast radius ${a.blast_radius_score} of 100` })}` },
    { key: "k", label: "Matched keyword", width: 140, sortKey: "keyword", csv: (a) => a.blast_radius_factors.matched_criticality_keyword || "", render: (a) => escapeHtml(a.blast_radius_factors.matched_criticality_keyword || "none") },
    { key: "f", label: "Facing", width: 110, sortKey: "facing", csv: (a) => a.blast_radius_factors.facing, render: (a) => escapeHtml(a.blast_radius_factors.facing) },
    { key: "kev", label: "KEV", width: 70, sortKey: "kev", align: "right", csv: (a) => a.kev_count, render: (a) => (a.kev_count > 0 ? chip(String(a.kev_count), { tone: "critical" }) : "0") },
    { key: "l", label: "Likelihood", width: 100, sortKey: "likelihood", align: "right", csv: (a) => (typeof a.likelihood_score === "number" ? a.likelihood_score : ""), render: (a) => (typeof a.likelihood_score === "number" ? a.likelihood_score : '<span class="ui-muted">-</span>') },
    { key: "i", label: "", width: 130, csv: (a) => (S.immediate.has(a.name) ? "immediate risk" : ""), render: (a) => (S.immediate.has(a.name) ? chip("Immediate risk", { tone: "critical" }) : "") },
  ];
  function sync(urlToo = true) {
    if (urlToo) replaceSearch(facetsToSearch(S.f, BLAST_SPEC));
    paintKpis(); syncFacetControls(container, S); paintChips($("#br-chips"), S, BLAST_SPEC, labels);
    const list = rows(); scatter(list);
    const imm = S.data.immediate_risks;
    $("#br-immediate").innerHTML = `<section class="mx-card"><h3 class="mx-h3" style="margin:0">Immediate risks</h3>${imm.length ? `<p class="ui-muted mx-sub">${imm.length} asset(s) combine a high blast radius with confirmed exploitability. Act on these first.</p>${barList(imm.slice(0, 8).map((a) => ({ value: a.name, label: a.name, count: num(a.blast_radius_score), sub: `${a.kev_count} KEV, likelihood ${typeof a.likelihood_score === "number" ? a.likelihood_score : "n/a"}`, color: "var(--sx-crit)" })), { facet: "open", label: "Immediate risks", max: 100 })}` : '<p class="ui-muted">No asset currently combines a high blast radius with confirmed exploitability. That is the honest current state, not a guarantee: see what is not measured above.</p>'}</section>`;
    $("#br-count").textContent = `${list.length.toLocaleString()} of ${S.data.assets.length.toLocaleString()} assets`;
    if (S.table) { S.table.setRows(list); S.table.setSort({ key: S.f.sort, dir: S.f.dir }); return; }
    S.table = selectableTable($("#br-table"), { rows: list, rowKey: (a) => a.name, caption: "Assets by blast radius", csvName: "quanta-blast-radius", storageKey: "blast", rowHeight: 56, maxHeight: 520, virtualAt: 120, sort: { key: S.f.sort, dir: S.f.dir }, columns: columns(),
      onSort: (k) => { S.f.dir = S.f.sort === k && S.f.dir === "desc" ? "asc" : "desc"; S.f.sort = k; sync(false); }, onOpen: (a) => openAsset(a.name),
      emptyHtml: emptyState({ title: S.data.assets.length ? "Nothing matches these filters" : "No scored assets yet", body: S.data.assets.length ? "Loosen a filter or clear them all." : "Blast radius is computed for assets that have findings. Connect a scanner and run a sync.", actionLabel: S.data.assets.length ? "" : "Connect a scanner", actionHref: S.data.assets.length ? "" : "/connections", iconName: "infra" }) });
  }
  function openAsset(name) {
    const a = S.data.assets.find((x) => x.name === name);
    if (!a) return;
    const f = a.blast_radius_factors;
    openDrawer({ title: a.name, width: 540, html: `<div class="mx-drawer-meta">${severityChip(a.blast_radius_tier)}${chip(a.type || "unknown", { tone: "neutral" })}${S.immediate.has(a.name) ? chip("Immediate risk", { tone: "critical" }) : ""}${a.kev_count > 0 ? chip(`${a.kev_count} KEV`, { tone: "critical" }) : ""}</div>
      <p class="ui-muted">${escapeHtml(a.os || "")}${a.ip ? ` &middot; ${escapeHtml(a.ip)}` : ""}</p>
      <h3 class="mx-h3">How the score is made</h3><p><strong>${num(a.blast_radius_score)}</strong> of 100 = criticality ${num(f.criticality_component)} x network reachability proxy ${num(f.network_reachability_component)}, as weighted by <code>blast_radius_rules.yaml</code>.</p>
      <dl class="mx-facts"><div class="mx-fact"><dt>Criticality keyword</dt><dd>${escapeHtml(f.matched_criticality_keyword || "none matched")}</dd></div><div class="mx-fact"><dt>Criticality component</dt><dd>${num(f.criticality_component)}</dd></div><div class="mx-fact"><dt>Reachability component</dt><dd>${num(f.network_reachability_component)}</dd></div><div class="mx-fact"><dt>Facing</dt><dd>${escapeHtml(f.facing)}</dd></div><div class="mx-fact"><dt>Likelihood score</dt><dd>${typeof a.likelihood_score === "number" ? a.likelihood_score : "n/a"}</dd></div><div class="mx-fact"><dt>Findings</dt><dd>${num(a.finding_count)} (${num(a.critical_count)} critical)</dd></div></dl>
      <p class="ui-muted mx-sub">The criticality keyword is matched from the asset's name, a heuristic. Set <em>facing</em> on the asset to sharpen the reachability proxy.</p>
      <p><a class="ui-btn sx-btn-sm" href="/queue?asset=${encodeURIComponent(a.name)}" data-link>Open its findings</a> <a class="ui-btn ui-btn-ghost sx-btn-sm" href="/assets?highlight=${encodeURIComponent(a.name)}" data-link>Edit in the inventory</a></p>` });
  }
  container.addEventListener("click", (e) => {
    const pt = e.target.closest(".if-pt"); if (pt) { openAsset(pt.dataset.name); return; }
    const o = e.target.closest("[data-set]");
    if (o && o.dataset.set.startsWith("open:")) { e.stopPropagation(); openAsset(o.dataset.set.slice(5)); }
  }, true);
  container.addEventListener("keydown", (e) => { const pt = e.target.closest && e.target.closest(".if-pt"); if (pt && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openAsset(pt.dataset.name); } });
  wireFacets(container, S, BLAST_SPEC, () => sync());
  pageActions([{ label: "Blast radius: show immediate risks", icon: "risk", run: () => { S.f.risk = true; if (S.table) sync(); } }, { label: "Blast radius: show high blast radius assets", icon: "risk", run: () => { S.f.tier = "High"; if (S.table) sync(); } }]);
  try {
    await load();
    if (!alive) return;
    $("#br-body").innerHTML = `<div id="br-kpis" class="sx-kpis mx-kpis"></div>${coverageHtml()}<div id="br-tools"></div><div class="mx-split"><div id="br-scatter"></div><div id="br-immediate"></div></div><p class="ui-muted mx-sub" id="br-count" role="status" aria-live="polite"></p><div id="br-table"></div>`;
    paintTools(); sync(false); stampAge(container, S.loadedAt);
  } catch (e) { if (alive) $("#br-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  refreshing(container, S, async () => { if (!(await load()) || !S.table) return false; sync(false); return true; });
}
