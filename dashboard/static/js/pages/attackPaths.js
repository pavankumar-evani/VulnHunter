// Attack Chains, rebuilt: findings that share an asset, chained by their already-tagged MITRE ATT&CK tactic into entry, pivot and impact (remediation/enrichment/attack_chains.py, built on
// attack_mapping.py's tagging, so it inherits that heuristic and not-runtime-validated caveat). Each chain is drawn as a small graph; a pivot is worth fixing first because fixing it breaks every
// chain it sits in even when the entry and impact findings stay open. The ranking on the right says which pivots break the most chains.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, emptyState, onCleanup } from "../ui.js";
import { kpiStrip, pageActions, replaceSearch } from "../mxKit.js";
import { head, ageAndLive, stampAge, searchField, selectField, checkField, loading, barList, wireFacets, syncFacetControls, historyTiles, paintChips, refreshing, openFindingDrawer, callout } from "../infraKit.js";
import { CHAIN_SPEC, parseFacets, facetsToSearch, filterChains, pivotLeaders, chainLayout, chainSize, num } from "../infraLogic.js";

export const title = "Attack Chains";
const PAGE = 12;
const clip = (t, n) => (String(t).length > n ? `${String(t).slice(0, n - 1)}…` : String(t));

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { f: parseFacets(window.location.search, CHAIN_SPEC), chains: [], byId: new Map(), shown: PAGE, loadedAt: 0, loading: false, ready: false };
  const labels = { q: "Search", pivot: "Has a pivot", sort: "Order" };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Attack chains", sub: "Findings that share an asset, chained by their tagged MITRE ATT&CK tactic into entry, pivot and impact. A heuristic correlation across one asset's own findings, not a runtime-validated or exploit-proven path. An asset only appears once it has both an entry-stage and an impact-stage finding tagged.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="ac-body">${loading(4)}</div></div>`;

  async function load() {
    const [{ chains }, queue] = await Promise.all([api.attackPaths(), api.queue()]);
    if (!alive) return false;
    S.chains = chains; S.byId = new Map(queue.findings.map((f) => [f.id, f])); S.loadedAt = Date.now();
    return true;
  }
  function paintKpis() {
    const leaders = pivotLeaders(S.chains);
    const t = historyTiles("quanta.chains.history", { chains: S.chains.length, pivots: leaders.length, assets: new Set(S.chains.map((c) => c.asset_name)).size });
    kpiStrip($("#ac-kpis"), [
      t("chains", "Attack chains", S.chains.length, { filterable: false }), t("pivots", "Distinct pivot findings", leaders.length, { tone: leaders.length ? "warn" : "good", pressed: S.f.pivot, hint: "Fix a pivot and every chain through it is broken." }),
      t("assets", "Assets in a chain", new Set(S.chains.map((c) => c.asset_name)).size, { filterable: false }),
      { key: "best", label: "Best single fix breaks", value: leaders.length ? `${leaders[0].chains} chain${leaders[0].chains === 1 ? "" : "s"}` : "none", filterable: false, hint: leaders.length ? `${leaders[0].id}: ${leaders[0].title}` : "No pivot findings yet." },
    ], (k) => { if (k === "pivots") { S.f.pivot = !S.f.pivot; S.shown = PAGE; sync(); } });
  }
  function nodeSvg(n) {
    return `<g class="if-node if-${n.stage}" tabindex="0" role="button" data-fid="${escapeHtml(n.id)}" aria-label="${escapeHtml(n.stage)}: ${escapeHtml(n.title)} (${escapeHtml(n.technique || "no technique")})"><title>${escapeHtml(n.title)}</title><rect x="${n.x}" y="${n.y}" width="${n.w}" height="${n.h}"/><text x="${n.x + 8}" y="${n.y + 16}">${escapeHtml(clip(n.title, 30))}</text><text class="if-tq" x="${n.x + 8}" y="${n.y + 31}">${escapeHtml(n.technique || "?")} &middot; ${escapeHtml(n.id)}</text></g>`;
  }
  function chainCard(c) {
    const L = chainLayout(c);
    const mid = (e) => { const dx = (e.x2 - e.x1) / 2; return `M${e.x1},${e.y1} C${e.x1 + dx},${e.y1} ${e.x2 - dx},${e.y2} ${e.x2},${e.y2}`; };
    return `<article class="if-chain"><div class="if-chain-head"><h3 class="mx-h3" style="margin:0"><a href="/assets?highlight=${encodeURIComponent(c.asset_name)}" data-link>${escapeHtml(c.asset_name)}</a></h3><span>${chip(`${c.entry.length} entry`, { tone: "info" })} ${chip(`${c.pivots.length} pivot`, { tone: c.pivots.length ? "warn" : "neutral" })} ${chip(`${c.impact.length} impact`, { tone: "critical" })}</span></div>
      <div class="if-chain-scroll"><svg class="if-svg" viewBox="0 0 ${L.width} ${L.height + 18}" role="group" aria-label="Attack chain on ${escapeHtml(c.asset_name)}: ${c.entry.length} entry, ${c.pivots.length} pivot, ${c.impact.length} impact findings">
        <g transform="translate(0 16)"><text class="if-stage-h" x="12" y="-4">Entry</text><text class="if-stage-h" x="${12 + 280}" y="-4">Pivot: fix to break the chain</text><text class="if-stage-h" x="${12 + 560}" y="-4">Impact</text>
        ${L.edges.map((e) => `<path class="if-edge" d="${mid(e)}"/>`).join("")}${L.nodes.map(nodeSvg).join("")}</g></svg></div></article>`;
  }
  function sync(urlToo = true) {
    if (urlToo) replaceSearch(facetsToSearch(S.f, CHAIN_SPEC));
    paintKpis(); syncFacetControls(container, S); paintChips($("#ac-chips"), S, CHAIN_SPEC, labels);
    const list = filterChains(S.chains, S.f);
    $("#ac-count").textContent = `${list.length.toLocaleString()} of ${S.chains.length.toLocaleString()} chains`;
    const leaders = pivotLeaders(list).slice(0, 8);
    $("#ac-leaders").innerHTML = `<section class="mx-card"><h3 class="mx-h3" style="margin:0">Fix these first</h3><p class="ui-muted mx-sub">Pivot findings that sit in the most chains. Click one to see only its chains.</p>${barList(leaders.map((l) => ({ value: l.id, label: l.title, count: l.chains, sub: `${l.id} &middot; ${l.technique_id || "?"} &middot; ${l.assets.length} asset${l.assets.length === 1 ? "" : "s"}`.replace(/&middot;/g, "·") })), { facet: "q", current: S.f.q, label: "Pivot findings by chains broken", empty: "No pivot findings in this view." })}</section>`;
    $("#ac-list").innerHTML = list.length ? `${list.slice(0, S.shown).map(chainCard).join("")}${list.length > S.shown ? `<div class="mx-drawer-actions"><button type="button" class="ui-btn ui-btn-ghost" id="ac-more">Show ${Math.min(PAGE, list.length - S.shown)} more (${list.length - S.shown} left)</button></div>` : ""}`
      : emptyState({ title: S.chains.length ? "No chain matches these filters" : "No attack chains yet", body: S.chains.length ? "Loosen a filter or clear them all." : "A chain needs an asset with at least one entry-stage and one impact-stage finding, each tagged with a MITRE ATT&CK tactic. Ingest findings from a scanner that reports many findings per host (Tenable, Qualys, OpenVAS) and run a sync.", actionLabel: S.chains.length ? "" : "Connect a scanner", actionHref: S.chains.length ? "" : "/connections", iconName: "risk" });
  }
  container.addEventListener("click", (e) => {
    const n = e.target.closest("[data-fid]");
    if (n && n.closest(".if-node")) { const f = S.byId.get(n.dataset.fid); if (f) openFindingDrawer(f); return; }
    if (e.target.closest("#ac-more")) { S.shown += PAGE; sync(false); }
  });
  container.addEventListener("keydown", (e) => { const n = e.target.closest && e.target.closest(".if-node"); if (n && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); const f = S.byId.get(n.dataset.fid); if (f) openFindingDrawer(f); } });
  wireFacets(container, S, CHAIN_SPEC, () => { S.shown = PAGE; sync(); });
  pageActions([{ label: "Attack chains: show only chains with a pivot", icon: "risk", run: () => { S.f.pivot = true; if (S.ready) sync(); } }, { label: "Attack chains: show the biggest chains first", icon: "risk", run: () => { S.f.sort = "size"; if (S.ready) sync(); } }]);
  try {
    await load();
    if (!alive) return;
    $("#ac-body").innerHTML = `<div id="ac-kpis" class="sx-kpis mx-kpis"></div><div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter chains">${searchField("q", S.f.q, "Asset, finding id, title or technique")}${selectField("sort", "Order by", [{ value: "pivots", label: "Most pivots" }, { value: "size", label: "Largest chain" }, { value: "asset", label: "Asset name" }], S.f.sort)}${checkField("pivot", "Has a pivot", S.f.pivot)}</div><div id="ac-chips"></div>
      <p class="ui-muted mx-sub" id="ac-count" role="status" aria-live="polite"></p><div class="mx-split"><div id="ac-list" class="if-chains"></div><div id="ac-leaders"></div></div>`;
    S.ready = true; sync(false); stampAge(container, S.loadedAt);
  } catch (e) { if (alive) $("#ac-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  refreshing(container, S, async () => { if (!(await load()) || !S.ready) return false; sync(false); return true; });
}
