// Quantum Readiness, rebuilt: real findings whose title names classical asymmetric cryptography (RSA, ECDSA, Diffie-Hellman, the case Shor's algorithm breaks) or a legacy TLS or cipher weakness,
// classified by remediation/enrichment/quantum_readiness.py's disclosed keyword rule. This is NOT a quantum vulnerability scanner: it is an inventory of what a post-quantum migration would need
// to review, against a real, cited NIST migration timeline. The page draws that timeline with today marked, ranks assets by how much asymmetric crypto they carry and filters the findings.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, emptyState, onCleanup } from "../ui.js";
import { selectableTable, kpiStrip, pageActions, replaceSearch } from "../mxKit.js";
import { head, ageAndLive, stampAge, selectField, searchField, loading, barList, wireFacets, syncFacetControls, historyTiles, paintChips, refreshing, openFindingDrawer, callout, findingColumns } from "../infraKit.js";
import { QR_SPEC, parseFacets, facetsToSearch, filterQuantum, quantumByAsset, quantumTimeline, sortBy } from "../infraLogic.js";

export const title = "Quantum Readiness";
const CAT = { "asymmetric-crypto": ["Asymmetric crypto (RSA, ECDSA, DH)", "critical"], "legacy-protocol": ["Legacy TLS or cipher", "warn"] };
const SORT = { id: (f) => f.id, title: (f) => f.title, asset: (f) => f.asset && f.asset.name, cat: (f) => f.quantum_readiness.category, cve: (f) => f.cve };

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { f: parseFacets(window.location.search, QR_SPEC), d: null, loadedAt: 0, loading: false, table: null };
  const labels = { q: "Search", cat: "Category", asset: "Asset" };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Quantum readiness", sub: "An inventory of what a post-quantum migration would need to review: findings that name classical asymmetric cryptography or a legacy TLS or cipher weakness. A disclosed keyword classification of each finding's own title, not a live quantum-attack detector.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}
    ${callout('<strong>This is not a "quantum vulnerability scanner".</strong> No quantum computer able to break real-world RSA or ECDSA exists yet, and no such product category exists to honestly claim. Categories are a keyword match against each finding\'s own title, in the same "suggestion to verify" tier as the ATT&CK tags. The method and its limits are in the docstring of <code>remediation/enrichment/quantum_readiness.py</code>.', true)}<div id="qr-body">${loading(4)}</div></div>`;

  async function load() { const d = await api.quantumReadiness(); if (!alive) return false; S.d = d; S.loadedAt = Date.now(); return true; }
  const rows = () => sortBy(filterQuantum(S.d.findings, S.f), SORT[S.f.sort] || SORT.id, S.f.dir);

  function timeline() {
    const tl = quantumTimeline(S.d.nist_ir_8547);
    const W = 640; const x = (p) => Math.round(24 + (p / 100) * (W - 48));
    return `<section class="mx-card"><h3 class="mx-h3" style="margin:0">Migration timeline</h3><p class="ui-muted mx-sub">NIST finalised its post-quantum standards in August 2024. Draft IR 8547 (not final) proposes deprecating 112-bit classical parameters such as RSA-2048 and ECDSA P-256 by ${S.d.nist_ir_8547.deprecated_by} and disallowing them by ${S.d.nist_ir_8547.disallowed_by}. ${tl.yearsToDeprecation > 0 ? `That is ${tl.yearsToDeprecation} year${tl.yearsToDeprecation === 1 ? "" : "s"} from now.` : "That date has passed."}</p>
      <svg class="if-svg" viewBox="0 0 ${W} 110" role="img" aria-label="Timeline: ${tl.marks.map((m) => `${m.year} ${m.label}`).join("; ")}; today is ${tl.todayYear}">
        <rect class="if-tl-bar" x="24" y="46" width="${W - 48}" height="12" rx="6"/>
        ${tl.marks.map((m, i) => `<line class="if-tl-mark" x1="${x(m.pos)}" y1="38" x2="${x(m.pos)}" y2="66"/><text x="${x(m.pos)}" y="${i % 2 ? 90 : 28}" text-anchor="${m.pos < 8 ? "start" : m.pos > 92 ? "end" : "middle"}">${m.year}: ${escapeHtml(m.label.length > 40 ? `${m.label.slice(0, 39)}…` : m.label)}</text>`).join("")}
        <line class="if-tl-today" x1="${x(tl.today)}" y1="34" x2="${x(tl.today)}" y2="70"/><text x="${x(tl.today)}" y="104" text-anchor="middle" style="fill:var(--sx-crit);font-weight:700">Today</text></svg>
      <details class="mx-notes"><summary class="ui-muted mx-sub">What is the standard behind this, and what is not quantum at all?</summary><div class="mx-notes-body"><p>FIPS 203 (ML-KEM) replaces Diffie-Hellman and RSA for key exchange, FIPS 204 (ML-DSA) replaces RSA and ECDSA signatures, and FIPS 205 (SLH-DSA) is a hash-based backup. See <a href="https://csrc.nist.gov/pubs/fips/203/final" target="_blank" rel="noopener">csrc.nist.gov/pubs/fips/203</a> (and 204, 205). NSA's CNSA 2.0 is a separate schedule for national security systems (2025 to 2033), not the same dates as IR 8547.</p><p><strong>Asymmetric crypto</strong> findings are the genuinely quantum-relevant case. <strong>Legacy TLS or cipher</strong> findings (SSLv2/3, 3DES, RC4, export ciphers, MD5 or SHA-1 signatures) are already broken classically; they are included because a stack showing them is worth auditing for asymmetric use in the same modernisation effort.</p></div></details></section>`;
  }
  function paintKpis() {
    const s = S.d.summary; const assets = quantumByAsset(S.d.findings).length;
    const t = historyTiles("quanta.quantum.history", { total: s.total, asym: s.asymmetric_crypto, legacy: s.legacy_protocol, assets });
    kpiStrip($("#qr-kpis"), [
      t("total", "Quantum-relevant findings", s.total, { filterable: false }), t("asym", "Asymmetric crypto", s.asymmetric_crypto, { tone: s.asymmetric_crypto ? "danger" : "good", pressed: S.f.cat === "asymmetric-crypto" }),
      t("legacy", "Legacy TLS or cipher", s.legacy_protocol, { tone: s.legacy_protocol ? "warn" : "good", pressed: S.f.cat === "legacy-protocol" }), t("assets", "Assets affected", assets, { filterable: false }),
    ], (k) => { const v = { asym: "asymmetric-crypto", legacy: "legacy-protocol" }[k]; if (v) { S.f.cat = S.f.cat === v ? "" : v; sync(); } });
  }
  function paintTools() {
    $("#qr-tools").innerHTML = `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter findings">${searchField("q", S.f.q, "Id, CVE, title, asset, guidance")}${selectField("cat", "Category", [{ value: "", label: "All categories" }, ...Object.entries(CAT).map(([v, l]) => ({ value: v, label: l[0] }))], S.f.cat)}</div><div id="qr-chips"></div>`;
  }
  const columns = () => {
    const base = findingColumns({ ownerOf: () => "" }).filter((c) => ["t", "a"].includes(c.key));
    const wrap = (c) => ({ ...c, render: (f) => c.render(f), csv: (f) => c.csv(f) });
    return [...base.map(wrap),
      { key: "c", label: "Category", width: 200, sortKey: "cat", csv: (f) => (CAT[f.quantum_readiness.category] || [f.quantum_readiness.category])[0], render: (f) => chip((CAT[f.quantum_readiness.category] || [f.quantum_readiness.category, "neutral"])[0], { tone: (CAT[f.quantum_readiness.category] || [0, "neutral"])[1] }) },
      { key: "g", label: "Migration guidance", width: 420, csv: (f) => f.quantum_readiness.migration_guidance, render: (f) => `<span class="mx-title" title="${escapeHtml(f.quantum_readiness.migration_guidance)}">${escapeHtml(f.quantum_readiness.migration_guidance)}</span>` },
      { key: "cve", label: "CVE", width: 130, sortKey: "cve", hidden: true, csv: (f) => f.cve || "", render: (f) => (f.cve ? `<code>${escapeHtml(f.cve)}</code>` : '<span class="ui-muted">none</span>') },
    ];
  };
  function sync(urlToo = true) {
    if (urlToo) replaceSearch(facetsToSearch(S.f, QR_SPEC));
    paintKpis(); syncFacetControls(container, S); paintChips($("#qr-chips"), S, QR_SPEC, labels);
    const list = rows();
    $("#qr-count").textContent = `${list.length.toLocaleString()} of ${S.d.findings.length.toLocaleString()} findings`;
    const byAsset = quantumByAsset(filterQuantum(S.d.findings, { ...S.f, asset: "" })).slice(0, 8);
    $("#qr-assets").innerHTML = `<section class="mx-card"><h3 class="mx-h3" style="margin:0">Assets with the most asymmetric crypto</h3>${barList(byAsset.map((a) => ({ value: a.asset, label: a.asset, count: a.asymmetric + a.legacy, sub: `${a.asymmetric} asymmetric, ${a.legacy} legacy` })), { facet: "asset", current: S.f.asset, label: "Assets by quantum-relevant findings", empty: "No findings match." })}</section>`;
    if (S.table) { S.table.setRows(list); S.table.setSort({ key: S.f.sort, dir: S.f.dir }); return; }
    S.table = selectableTable($("#qr-table"), { rows: list, rowKey: (f) => f.id, caption: "Quantum-relevant findings", csvName: "quanta-quantum-readiness", storageKey: "quantum", rowHeight: 62, maxHeight: 520, virtualAt: 150, sort: { key: S.f.sort, dir: S.f.dir }, columns: columns(),
      onSort: (k) => { S.f.dir = S.f.sort === k && S.f.dir === "asc" ? "desc" : "asc"; S.f.sort = k; sync(false); }, onOpen: (f) => openFindingDrawer(f),
      emptyHtml: emptyState({ title: S.d.findings.length ? "Nothing matches these filters" : "No quantum-relevant findings", body: S.d.findings.length ? "Loosen a filter or clear them all." : "A finding appears here when its title names RSA, ECDSA or Diffie-Hellman use, or a legacy TLS or cipher weakness. None have been ingested; connect a scanner that checks TLS and run a sync.", actionLabel: S.d.findings.length ? "" : "Connect a scanner", actionHref: S.d.findings.length ? "" : "/connections", iconName: "certmgmt" }) });
  }
  wireFacets(container, S, QR_SPEC, () => sync());
  pageActions([{ label: "Quantum readiness: show asymmetric crypto findings", icon: "certmgmt", run: () => { S.f.cat = "asymmetric-crypto"; if (S.table) sync(); } }, { label: "Quantum readiness: show legacy TLS findings", icon: "certmgmt", run: () => { S.f.cat = "legacy-protocol"; if (S.table) sync(); } }]);
  try {
    await load();
    if (!alive) return;
    $("#qr-body").innerHTML = `<div id="qr-kpis" class="sx-kpis mx-kpis"></div>${timeline()}<div id="qr-tools"></div><div class="mx-split"><div><p class="ui-muted mx-sub" id="qr-count" role="status" aria-live="polite"></p><div id="qr-table"></div></div><div id="qr-assets"></div></div>`;
    paintTools(); sync(false); stampAge(container, S.loadedAt);
  } catch (e) { if (alive) $("#qr-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  refreshing(container, S, async () => { if (!(await load()) || !S.table) return false; sync(false); return true; });
}
