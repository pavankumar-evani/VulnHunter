// ML Insights: real, unsupervised scikit-learn models fit at request time against this estate's own findings and assets (remediation/enrichment/ml_insights.py).
// The page leads with what each model is: its method, how many samples it saw, and an honest confidence label that falls with the sample size. Output is advisory;
// it never feeds the deterministic remediation policy or priority rules. There is no supervised model here and no claim of prediction.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { openFindingDetail } from "../findingDetail.js";
import { groupLabelFor } from "../domainGrouping.js";
import { environmentCellHtml } from "../assetLookup.js";
import { chip, severityChip, emptyState, onCleanup, openDrawer, toast, debounce, dataAgeBadge, mountDataAge, tipAttr } from "../ui.js";
import { kpiStrip, pageHead, pageActions, replaceSearch, skeletonPage, tabBar, wireTabBar, selectableTable, meter } from "../mxKit.js";
import { sortRows } from "../tableMath.js";
import { modelCards, anomalySeverity, anomalyFraction, filterAnomalies } from "../intelLogic.js";
import { resetHost, failState, pageKeys, barRow } from "../intelKit.js";

export const title = "ML Insights";

const e = escapeHtml;
const TABS = [["anomalies", "Anomalous assets"], ["clusters", "Risk clusters"], ["method", "Method and limits"]];

function dominantGroupLabel(findings) {
  if (!findings.length) return "Other";
  const counts = new Map();
  for (const f of findings) { const l = groupLabelFor(f); counts.set(l, (counts.get(l) || 0) + 1); }
  let best = null; let n = -1;
  for (const [l, c] of counts) if (c > n) { best = l; n = c; }
  return best;
}

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const qs = new URLSearchParams(window.location.search);
  const S = { tab: TABS.some(([k]) => k === qs.get("tab")) ? qs.get("tab") : "anomalies", q: qs.get("q") || "", group: qs.get("group") || "", type: qs.get("type") || "", unowned: qs.get("unowned") === "true", sort: { key: "anomaly", dir: "asc" } };
  const url = () => { const p = new URLSearchParams(); if (S.tab !== "anomalies") p.set("tab", S.tab); if (S.q) p.set("q", S.q); if (S.group) p.set("group", S.group); if (S.type) p.set("type", S.type); if (S.unowned) p.set("unowned", "true"); replaceSearch(p.toString() ? `?${p}` : ""); };

  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "ML insights", sub: "Unsupervised machine learning fit at request time on your own findings and assets. Each card says which model, how many samples, and how much to trust it. It highlights where to look; it does not predict outcomes.", rightHtml: '<span id="ml-age"></span><button type="button" class="ui-btn ui-btn-ghost" id="ml-refit">Refit models</button>' })}
    <div id="ml-kpis" class="sx-kpis mx-kpis" hidden></div><div id="ml-cards" class="in-cards"></div><div id="ml-tabs" class="in-tabbar"></div><div id="ml-body">${skeletonPage(4)}</div></div>`;
  const $ = (s) => container.querySelector(s);
  const body = () => $("#ml-body");

  let A = null; let C = null; let rows = []; let members = new Map(); let table = null;
  async function load() {
    const [a, c, q] = await Promise.all([api.mlAssetAnomalies(), api.mlFindingClusters(), api.queue()]);
    A = a; C = c;
    const byAsset = new Map();
    for (const f of q.findings) { const n = f.asset && f.asset.name; if (!n) continue; if (!byAsset.has(n)) byAsset.set(n, []); byAsset.get(n).push(f); }
    rows = a.anomalies.map((x) => ({ ...x, groupLabel: dominantGroupLabel(byAsset.get(x.name) || []) }));
    const age = $("#ml-age"); age.innerHTML = dataAgeBadge(Date.now(), { label: "Fitted", fresh: 600000, stale: 3600000 }); mountDataAge(age);
  }

  function head() {
    const t = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#ml-kpis"), [t("fl", "Assets flagged", rows.length, { tone: rows.length ? "warn" : "good", hint: "Statistical outliers against peers of the same asset type." }), t("as", "Assets analysed", A.total_assets), t("cl", "Risk clusters", C.clusters.length), t("fi", "Findings analysed", C.total_findings),
      t("un", "Flagged and unowned", rows.filter((r) => !r.owner).length, { tone: rows.some((r) => !r.owner) ? "warn" : "good", hint: "An outlier nobody owns is the first to look at." })], () => {});
    $("#ml-cards").innerHTML = modelCards({ anomalies: A, clusters: C }).map((m) => `<div class="in-card"><h4>${e(m.name)}</h4><span class="ui-muted">${e(m.method)}</span>
      <dl class="in-kv"><dt>Samples</dt><dd>${m.n.toLocaleString()} ${e(m.unit)}</dd><dt>Output</dt><dd>${e(m.output)}</dd><dt>Confidence</dt><dd><span class="in-conf in-conf-${m.conf.level}"><i aria-hidden="true"></i>${e(m.conf.label)}</span></dd></dl><p class="ui-muted">${e(m.limits)}</p></div>`).join("");
  }

  const tabs = () => { $("#ml-tabs").innerHTML = tabBar("ML insight sections", TABS.map(([id, label]) => ({ id, label, count: id === "anomalies" ? rows.length : id === "clusters" ? C.clusters.length : undefined })), S.tab); };
  function show() { tabs(); url(); resetHost($("#ml-body")); ({ anomalies, clusters, method }[S.tab] || anomalies)(); }

  function anomalies() {
    const groups = [...new Set(rows.map((r) => r.groupLabel))].sort(); const types = [...new Set(rows.map((r) => r.type))].sort();
    const keys = { anomaly: (r) => r.anomaly_score, asset: (r) => r.name, findings: (r) => r.finding_count, kev: (r) => r.kev_count, risk: (r) => r.risk_score || 0, type: (r) => r.type };
    const view = () => { const f = filterAnomalies(rows, S); return sortRows(f, keys[S.sort.key] || keys.anomaly, ["asset", "type"].includes(S.sort.key) ? "text" : "number", S.sort.dir); };
    body().innerHTML = `<div class="in-page"><div class="in-toolbar" role="search"><input type="search" class="sx-field" id="ml-q" placeholder="Search asset, type, reason, owner" value="${e(S.q)}" aria-label="Search flagged assets">
        <select class="sx-field" id="ml-g" aria-label="Security domain"><option value="">All domains</option>${groups.map((g) => `<option${S.group === g ? " selected" : ""}>${e(g)}</option>`).join("")}</select>
        <select class="sx-field" id="ml-t" aria-label="Asset type"><option value="">All types</option>${types.map((g) => `<option${S.type === g ? " selected" : ""}>${e(g)}</option>`).join("")}</select>
        <label class="in-seg-wrap"><input type="checkbox" id="ml-u" ${S.unowned ? "checked" : ""}> Unowned only</label><span class="ui-muted mx-count" id="ml-n" role="status" aria-live="polite"></span></div>
      <p class="in-note">Scores come from the model's decision function: lower, and below zero, is more anomalous. Each asset's finding count, critical count, KEV count, severity mix and highest CVSS and EPSS, fit against one IsolationForest per asset type. "Why flagged" names the features that deviate most from peers, by z-score.</p><div id="ml-table"></div></div>`;
    const setCount = (n) => { $("#ml-n").textContent = `${n} of ${rows.length} flagged`; };
    table = selectableTable($("#ml-table"), { rows: view(), rowKey: (r) => r.name, caption: "Anomalous assets", csvName: "quanta-ml-anomalous-assets", storageKey: "ml-anomalies", rowHeight: 74, maxHeight: 560, sort: S.sort,
      onSort: (k) => { S.sort = { key: k, dir: S.sort.key === k && S.sort.dir === "desc" ? "asc" : "desc" }; table.setSort(S.sort); table.setRows(view()); },
      emptyHtml: emptyState({ title: rows.length ? "No flagged asset matches" : "No asset is a statistical outlier", body: rows.length ? "Loosen a filter." : "With few assets per type the model may flag nothing. That means no outlier against peers, not that nothing is wrong.", iconName: "ml" }),
      columns: [
        { key: "a", label: "Asset", width: 190, sortKey: "asset", csv: (r) => r.name, render: (r) => `<strong class="mx-clip" title="${e(r.name)}">${e(r.name)}</strong><div class="mx-sub">${e(r.groupLabel)}</div>` },
        { key: "t", label: "Type", width: 140, sortKey: "type", csv: (r) => r.type, render: (r) => `<span class="mx-clip">${e(r.type)}</span><div class="mx-sub">${environmentCellHtml(r.environment, e)}</div>` },
        { key: "s", label: "Anomaly score", width: 140, sortKey: "anomaly", csv: (r) => r.anomaly_score, render: (r) => `${meter(anomalyFraction(r.anomaly_score), { tone: anomalySeverity(r.anomaly_score) === "strong" ? "bad" : "warn", label: `Anomaly score ${r.anomaly_score}, ${anomalySeverity(r.anomaly_score)}` })} <code>${e(r.anomaly_score)}</code><div class="mx-sub">${anomalySeverity(r.anomaly_score)}</div>` },
        { key: "f", label: "Findings", width: 90, align: "right", sortKey: "findings", csv: (r) => r.finding_count, render: (r) => `${r.finding_count}<div class="mx-sub">${r.critical_count} critical</div>` },
        { key: "k", label: "KEV", width: 70, align: "right", sortKey: "kev", csv: (r) => r.kev_count, render: (r) => String(r.kev_count) },
        { key: "r", label: "Risk", width: 80, align: "right", sortKey: "risk", csv: (r) => r.risk_score, render: (r) => (typeof r.risk_score === "number" ? chip(String(r.risk_score), { tone: ["critical", "high"].includes(String(r.risk_tier || "").toLowerCase()) ? "bad" : "neutral", title: r.risk_tier || "" }) : '<span class="ui-muted">none</span>') },
        { key: "w", label: "Why flagged", width: 330, csv: (r) => (r.reasons || []).join("; "), render: (r) => ((r.reasons || []).length ? `<span class="mx-title" title="${e(r.reasons.join("; "))}">${e(r.reasons.slice(0, 2).join("; "))}${r.reasons.length > 2 ? ` (+${r.reasons.length - 2})` : ""}</span>` : '<span class="ui-muted">none given</span>') },
        { key: "o", label: "Owner", width: 150, csv: (r) => r.owner || "", render: (r) => (r.owner ? `<span class="mx-clip">${e(r.owner)}</span><div class="mx-sub">${e(r.team || "")}</div>` : '<span class="mx-unowned">unowned</span>') },
      ],
      onOpen: (r) => openDrawer({ title: r.name, html: `<div class="in-page"><dl class="in-kv"><dt>Type</dt><dd>${e(r.type)}</dd><dt>Domain</dt><dd>${e(r.groupLabel)}</dd><dt>Anomaly score</dt><dd>${e(r.anomaly_score)} (${anomalySeverity(r.anomaly_score)})</dd><dt>Findings</dt><dd>${r.finding_count}, ${r.critical_count} critical, ${r.kev_count} KEV</dd><dt>Owner</dt><dd>${e(r.owner || "unowned")}${r.team ? `, ${e(r.team)}` : ""}</dd></dl>
        <h3>Why it was flagged</h3><ul class="mx-list">${(r.reasons || []).map((x) => `<li>${e(x)}</li>`).join("") || "<li>No reason recorded.</li>"}</ul><p class="in-note">A flag means this asset differs from peers of its type on the features above. Check whether the difference is expected before acting.</p>
        <div class="in-actions"><a class="ui-btn" href="/queue?asset=${encodeURIComponent(r.name)}" data-link>Findings on this asset</a><a class="ui-btn ui-btn-ghost" href="/ownership" data-link>Assign an owner</a></div></div>` }) });
    setCount(view().length);
    const redo = () => { const v = view(); table.setRows(v); setCount(v.length); url(); };
    $("#ml-q").addEventListener("input", debounce((ev) => { S.q = ev.target.value; redo(); }, 150));
    $("#ml-g").addEventListener("change", (ev) => { S.group = ev.target.value; redo(); }); $("#ml-t").addEventListener("change", (ev) => { S.type = ev.target.value; redo(); }); $("#ml-u").addEventListener("change", (ev) => { S.unowned = ev.target.checked; redo(); });
  }

  function clusters() {
    const list = [...C.clusters].sort((a, b) => b.size - a.size); const max = Math.max(1, ...list.map((c) => c.size));
    body().innerHTML = `<div class="in-page"><p class="in-note">Findings grouped by KMeans into naturally occurring risk archetypes (severity, CVSS, EPSS, KEV and type). Each profile is computed from its actual members, not a label chosen in advance. The number of clusters is a modelling choice.</p>
      ${list.length ? `<div class="in-cards">${list.map((c) => `<div class="in-card"><h4>Cluster #${c.cluster_id}</h4><div class="in-chips">${c.dominant_severity ? severityChip(c.dominant_severity) : ""}${chip(c.dominant_asset_type || "mixed types")}${c.kev_count ? chip(`${c.kev_count} KEV`, { tone: "bad" }) : ""}</div>
        ${barRow({ label: "Size", value: c.size.toLocaleString(), ratio: c.size / max })}<dl class="in-kv"><dt>Average CVSS</dt><dd>${c.avg_cvss ?? "none"}</dd><dt>Average EPSS</dt><dd>${c.avg_epss != null ? `${(c.avg_epss * 100).toFixed(1)}%` : "none"}</dd></dl>
        <div class="in-card-foot"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-cluster="${c.cluster_id}">View members</button></div></div>`).join("")}</div>`
        : emptyState({ title: "No clusters", body: "There are too few findings to cluster. Ingest scanner data first.", actionLabel: "Connections", actionHref: "/connections", iconName: "ml" })}
      <div class="in-callout">Similar findings (TF-IDF with cosine similarity) are in any finding's detail: open a finding and look for "Similar findings".</div></div>`;
    body().querySelectorAll("[data-cluster]").forEach((b) => b.addEventListener("click", async () => {
      const id = Number(b.dataset.cluster); const d = openDrawer({ title: `Cluster #${id} members`, width: 640, html: '<div class="ui-skel ui-skel-table"></div>' });
      try {
        if (!members.has(id)) members.set(id, await api.mlFindingClusterMembers(id));
        const r = members.get(id);
        d.body.innerHTML = `<div class="in-page"><table class="in-table"><caption class="in-sr-only">Members of cluster ${id}</caption><thead><tr><th>ID</th><th>Asset</th><th>Severity</th><th class="num">CVSS</th><th>Title</th></tr></thead><tbody>${r.members.map((f) => `<tr><td><button type="button" class="in-tok" data-fid="${e(f.id)}">${e(f.id)}</button></td><td>${e(f.asset && f.asset.name)}</td><td>${severityChip(f.severity)}${f.kev && f.kev.listed ? " " + chip("KEV", { tone: "bad" }) : ""}</td><td class="num">${f.cvss ?? ""}</td><td>${e(f.title)}</td></tr>`).join("")}</tbody></table>
          ${r.total > r.members.length ? `<p class="ui-muted">Showing ${r.members.length} of ${r.total}.</p>` : ""}</div>`;
        d.body.addEventListener("click", (ev) => { const t = ev.target.closest("[data-fid]"); if (!t) return; const f = r.members.find((x) => x.id === t.dataset.fid); if (f) openFindingDetail(f); });
      } catch (er) { d.body.innerHTML = failState(er, "The members could not be loaded"); }
    }));
  }

  function method() {
    body().innerHTML = `<div class="in-page"><div class="in-panel"><h3>What this page is</h3><p class="in-lead">Scikit-learn models are fit when you open the page, on the data in this deployment. Nothing is trained elsewhere, and no model output feeds the deterministic <a href="/remediation-policy" data-link>remediation policy</a> or <a href="/priority-rules" data-link>priority rules</a>.</p></div>
      <div class="in-cols"><div class="in-panel"><h3>Why unsupervised only</h3><p>Anomaly detection, clustering and text similarity need no labelled examples. The labelled data in a typical deployment (a handful of asset-ownership entries) is nowhere near enough to validate a supervised prediction, so none is offered. Remediation-outcome prediction is deliberately not available.</p></div>
        <div class="in-panel"><h3>How to read confidence</h3><p>Confidence here is about sample size, not accuracy. Fewer than 30 samples is Low, up to 200 is Moderate, above that Reasonable. A Reasonable label means the model had enough data to find structure, not that every flag is a problem.</p></div>
        <div class="in-panel"><h3>What to do with a flag</h3><p>Treat it as a place to look. Open the asset, read why it differs from peers, and decide. A flag with an owner and a known reason can be ignored; an unowned outlier is worth an owner first.</p></div></div></div>`;
  }

  $("#ml-refit").addEventListener("click", async () => { $("#ml-refit").disabled = true; try { await load(); head(); show(); toast("Models refit on the current data.", { tone: "good" }); } catch (er) { toast(er.message, { tone: "bad" }); } $("#ml-refit").disabled = false; });
  wireTabBar($("#ml-tabs"), (id) => { S.tab = id; show(); });
  pageActions([{ label: "ML insights: refit models", run: () => $("#ml-refit").click() }, ...TABS.map(([id, l]) => ({ label: `ML insights: ${l}`, run: () => { S.tab = id; show(); } }))]);
  pageKeys({ 1: () => { S.tab = "anomalies"; show(); }, 2: () => { S.tab = "clusters"; show(); }, 3: () => { S.tab = "method"; show(); } });
  try { await load(); } catch (er) { body().innerHTML = failState(er, "ML insights could not be computed"); return; }
  if (!alive) return;
  head(); show();
}
