// AI Vulnerabilities, rebuilt: a reference and an illustrative MITRE ATLAS cross-reference for established AI/ML security concepts (prompt injection, model poisoning, supply-chain compromise and more),
// with real counts from /api/ai-vulnerabilities (findings tagged by keyword against the taxonomy in remediation/enrichment/ai_vuln_taxonomy.py). The heat map is clickable, the category list is
// filterable and sortable, and a category opens a drawer with its summary, remediation guidance and ATLAS reference. Zero-count categories are real known categories absent from today's findings.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, emptyState, onCleanup, openDrawer } from "../ui.js";
import { selectableTable, kpiStrip, pageActions, replaceSearch } from "../mxKit.js";
import { head, ageAndLive, stampAge, selectField, searchField, checkField, loading, wireFacets, syncFacetControls, historyTiles, paintChips, refreshing, callout, listen } from "../infraKit.js";
import { AI_SPEC, parseFacets, facetsToSearch, mergeAi, filterAi, aiKpis, orderTactics, heatLevel, sortBy } from "../infraLogic.js";

export const title = "AI Vulnerabilities";
const SORT = { name: (v) => v.name, count: (v) => v.count, tactic: (v) => v.atlas_tactic, tech: (v) => v.atlas_technique_id };

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { f: { ...parseFacets(window.location.search, AI_SPEC), sort: "count", dir: "desc" }, d: null, items: [], loadedAt: 0, loading: false, table: null };
  const labels = { q: "Search", tactic: "ATLAS tactic", has: "With findings only" };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "AI vulnerabilities", sub: "Real, established AI and ML security concepts, with a summary, remediation guidance and an illustrative MITRE ATLAS cross-reference for each, and a count of the findings tagged against it.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}
    ${callout('The ATLAS tactic and technique references are an illustrative cross-reference built from this module\'s own reading of the published ATLAS documentation (<a href="https://atlas.mitre.org/" target="_blank" rel="noopener">atlas.mitre.org</a>), not a verified or authoritative mapping. Confirm an ID before citing it formally. Counts come from a keyword match against finding titles; a category with none is honestly zero, not faked to look populated. For governance of your own AI systems see <a href="/ai-security" data-link>AI Security</a>.', true)}<div id="ai-body">${loading(4)}</div></div>`;

  async function load() { const d = await api.aiVulnerabilities(); if (!alive) return false; S.d = d; S.items = mergeAi(d.vulnerabilities, d.heatmap); S.loadedAt = Date.now(); return true; }
  const rows = () => sortBy(filterAi(S.items, S.f), SORT[S.f.sort] || SORT.count, S.f.dir);
  function paintKpis() {
    const k = aiKpis(S.items);
    const t = historyTiles("quanta.aivuln.history", { cats: k.categories, with: k.withFindings, findings: k.findings });
    kpiStrip($("#ai-kpis"), [
      { key: "cats", label: "Categories in the taxonomy", value: k.categories, filterable: false }, t("with", "Categories with findings", k.withFindings, { tone: k.withFindings ? "warn" : "good", pressed: S.f.has }),
      t("findings", "Tagged findings", k.findings, { filterable: false, tone: k.findings ? "warn" : "good" }), { key: "tactics", label: "ATLAS tactics touched", value: k.tactics, filterable: false },
    ], (key) => { if (key === "with") { S.f.has = !S.f.has; sync(); } });
  }
  function heat() {
    const tactics = orderTactics(S.d.heatmap); const max = Math.max(0, ...S.d.heatmap.map((r) => r.count));
    const shown = new Set(filterAi(S.items, S.f).map((v) => v.id));
    $("#ai-heat").innerHTML = `<div class="if-heat" role="list" aria-label="MITRE ATLAS heat map by tactic">${tactics.map((t) => `<div class="if-heat-col" role="listitem"><button type="button" class="if-heat-h ui-btn ui-btn-ghost sx-btn-sm" data-tactic="${escapeHtml(t)}" aria-pressed="${S.f.tactic === t}">${escapeHtml(t)}</button>
      ${S.d.heatmap.filter((r) => r.atlas_tactic === t).map((r) => `<button type="button" class="if-heat-cell if-heat-${heatLevel(r.count, max)}" data-open="${escapeHtml(r.id)}" ${shown.has(r.id) ? "" : 'style="opacity:.35"'} aria-label="${escapeHtml(r.name)}${r.atlas_technique_id ? `, ${escapeHtml(r.atlas_technique_id)}` : ""}: ${r.count} finding${r.count === 1 ? "" : "s"}. Open details."><span class="mx-sub">${escapeHtml(r.atlas_technique_id || "no technique")}</span><b>${r.count}</b><span class="mx-sub">${escapeHtml(r.name)}</span></button>`).join("")}</div>`).join("")}</div>`;
  }
  function paintTools() {
    const tactics = orderTactics(S.d.heatmap);
    $("#ai-tools").innerHTML = `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter categories">${searchField("q", S.f.q, "Category, technique, guidance")}${selectField("tactic", "ATLAS tactic", [{ value: "", label: "All tactics" }, ...tactics.map((t) => ({ value: t, label: t }))], S.f.tactic)}${checkField("has", "With findings only", S.f.has)}</div><div id="ai-chips"></div>`;
  }
  const columns = () => [
    { key: "n", label: "Category", width: 260, sortKey: "name", csv: (v) => v.name, render: (v) => `<strong class="mx-title">${escapeHtml(v.name)}</strong>` },
    { key: "c", label: "Findings", width: 90, sortKey: "count", align: "right", csv: (v) => v.count, render: (v) => (v.count ? chip(String(v.count), { tone: "critical" }) : '<span class="ui-muted">0</span>') },
    { key: "t", label: "ATLAS technique", width: 230, sortKey: "tech", csv: (v) => `${v.atlas_technique_id || ""} ${v.atlas_technique_name}`, render: (v) => `${v.atlas_technique_id ? `<code>${escapeHtml(v.atlas_technique_id)}</code> ` : ""}<span class="mx-sub">${escapeHtml(v.atlas_technique_name)}</span>` },
    { key: "a", label: "Tactic", width: 170, sortKey: "tactic", csv: (v) => v.atlas_tactic, render: (v) => chip(v.atlas_tactic, { tone: "neutral" }) },
    { key: "s", label: "Summary", width: 420, csv: (v) => v.summary, render: (v) => `<span class="mx-title" title="${escapeHtml(v.summary)}">${escapeHtml(v.summary)}</span>` },
    { key: "r", label: "Remediation", width: 360, hidden: true, csv: (v) => v.remediation, render: (v) => `<span class="mx-title" title="${escapeHtml(v.remediation)}">${escapeHtml(v.remediation)}</span>` },
  ];
  function sync(urlToo = true) {
    if (urlToo) replaceSearch(facetsToSearch({ ...S.f, sort: "", dir: "" }, AI_SPEC));
    paintKpis(); syncFacetControls(container, S); paintChips($("#ai-chips"), S, AI_SPEC, labels); heat();
    const list = rows();
    $("#ai-count").textContent = `${list.length} of ${S.items.length} categories`;
    if (S.table) { S.table.setRows(list); S.table.setSort({ key: S.f.sort, dir: S.f.dir }); return; }
    S.table = selectableTable($("#ai-table"), { rows: list, rowKey: (v) => v.id, caption: "AI and ML vulnerability categories", csvName: "quanta-ai-vulnerabilities", storageKey: "aivuln", rowHeight: 62, maxHeight: 520, sort: { key: S.f.sort, dir: S.f.dir }, columns: columns(),
      onSort: (k) => { S.f.dir = S.f.sort === k && S.f.dir === "desc" ? "asc" : "desc"; S.f.sort = k; sync(false); }, onOpen: (v) => openCat(v.id),
      emptyHtml: emptyState({ title: "No category matches", body: "Loosen a filter or clear them all.", iconName: "search" }) });
  }
  function openCat(id) {
    const v = S.items.find((x) => x.id === id); if (!v) return;
    openDrawer({ title: v.name, width: 560, html: `<div class="mx-drawer-meta">${v.atlas_technique_id ? chip(v.atlas_technique_id, { tone: "neutral" }) : chip("no dedicated technique", { tone: "neutral" })}${chip(v.atlas_tactic, { tone: "neutral" })}${v.count ? chip(`${v.count} finding${v.count === 1 ? "" : "s"}`, { tone: "critical" }) : chip("no findings", { tone: "good" })}</div>
      <h3 class="mx-h3">Summary</h3><p>${escapeHtml(v.summary)}</p><h3 class="mx-h3">Remediation</h3><p>${escapeHtml(v.remediation)}</p>
      <h3 class="mx-h3">MITRE ATLAS cross-reference</h3><p>${v.atlas_technique_id ? `<code>${escapeHtml(v.atlas_technique_id)}</code> ` : ""}${escapeHtml(v.atlas_technique_name)} <span class="ui-muted">(tactic: ${escapeHtml(v.atlas_tactic)})</span></p>
      <p class="ui-muted mx-sub">Illustrative, not authoritative. Confirm the ID at atlas.mitre.org before citing it.</p>${v.count ? '<p><a class="ui-btn sx-btn-sm" href="/queue?category=ai-ml" data-link>Open AI and ML findings in the queue</a></p>' : ""}` });
  }
  listen(container, "click", (e) => {
    const t = e.target.closest("[data-tactic]"); if (t) { S.f.tactic = S.f.tactic === t.dataset.tactic ? "" : t.dataset.tactic; sync(); return; }
    const o = e.target.closest("[data-open]"); if (o) openCat(o.dataset.open);
  });
  wireFacets(container, S, AI_SPEC, () => sync());
  pageActions([{ label: "AI vulnerabilities: show categories with findings", icon: "risk", run: () => { S.f.has = true; if (S.table) sync(); } }]);
  try {
    await load();
    if (!alive) return;
    $("#ai-body").innerHTML = `<div id="ai-kpis" class="sx-kpis mx-kpis"></div><h3 class="mx-h3">MITRE ATLAS heat map</h3><p class="ui-muted mx-sub">Counts of real findings tagged against this taxonomy. A tactic name filters the list; a cell opens its category.</p><div id="ai-heat"></div><div id="ai-tools"></div><p class="ui-muted mx-sub" id="ai-count" role="status" aria-live="polite"></p><div id="ai-table"></div>`;
    paintTools(); sync(false); stampAge(container, S.loadedAt);
  } catch (e) { if (alive) $("#ai-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  refreshing(container, S, async () => { if (!(await load()) || !S.table) return false; sync(false); return true; });
}
