// Relationship graphs, as an explorer. One interactive graph per module (?module=soc|appsec|devsecops|infra|ai|remediation|grc|admin), built on the server from that module's own
// stored data (remediation/graphs/*) and drawn and analysed in the browser (graphView.js, graphTheory.js). The explorer adds a node finder, a route finder, overlays for
// choke points, single points of failure and clusters, layout spacing, and PNG and SVG export. With nothing recorded it says what to connect, instead of drawing an invented picture.
// Below the graph, an Ontology section (remediation/ontology): a conformance check of the graphs and named multi-hop questions whose result paths light up on the graph.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { renderGraphView } from "../graphView.js";
import { chip, toast, emptyState, onCleanup, debounce, tipAttr } from "../ui.js";
import { copyText, downloadText } from "../sxKit.js";
import { pageHead, pageActions } from "../mxKit.js";
import { findPath, pathHighlight, searchNodes, graphCounts } from "../intelLogic.js";
import { failState, pageKeys } from "../intelKit.js";

export const title = "Relationship graphs";

const e = escapeHtml;
const MODULES = [
  ["soc", "Threat Detection & Response"], ["appsec", "Application Security"], ["devsecops", "DevSecOps & Supply Chain"], ["infra", "Infrastructure & Exposure"],
  ["ai", "AI Security"], ["remediation", "Remediation & Workflow"], ["grc", "Risk, Governance & Compliance"], ["admin", "Administration"],
];
let lastResult = null;   // the last question result, kept so it is lit up again when the person switches module
const errText = (err, fallback) => (err && err.message ? err.message : fallback);

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const wanted = new URLSearchParams(window.location.search).get("module");
  const module = MODULES.some(([id]) => id === wanted) ? wanted : "soc";
  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "Relationship graphs", sub: "How things in a module are connected, drawn from what Quanta has recorded. Clusters, choke points and single points of failure are computed from the links, so the picture shows structure you cannot see in a table. Nothing is guessed: with no data it tells you what to connect.", rightHtml: '<span id="gx-stat"></span>' })}
    <nav class="in-rail" aria-label="Module graphs">${MODULES.map(([id, name]) => `<a href="/graphs?module=${id}" data-link ${id === module ? 'aria-current="page"' : ""}>${e(name)}<small>${id === module ? "showing" : "open"}</small></a>`).join("")}</nav>
    <div id="gx-explore" class="in-panel in-page" hidden></div><div id="gv-host"><div class="ui-skel ui-skel-card" style="height:360px"></div></div><section id="onto-host" class="in-panel in-page" aria-label="Ontology"></section></div>`;
  const $ = (s) => container.querySelector(s);
  const host = $("#gv-host");
  let view = null; let graph = null;
  const ontoView = () => view;
  renderOntology($("#onto-host"), module, ontoView);   // does not wait for the (possibly slow) graph

  try {
    graph = await api.graph(module);
    if (!alive) return;
    const c = graphCounts(graph);
    $("#gx-stat").innerHTML = c.nodes ? chip(`${c.nodes} nodes, ${c.edges} links`, { tone: "accent" }) : chip("nothing recorded yet", { tone: "warn" });
    host.innerHTML = `<h2 class="gv-title">${e(graph.title || "")}</h2><div id="gv-view"></div>`;
    view = renderGraphView(host.querySelector("#gv-view"), graph, { navigate: (href) => { window.history.pushState({}, "", href); window.dispatchEvent(new PopStateEvent("popstate")); } });
    if (view && view.destroy) onCleanup(() => view.destroy());
    if (lastResult && lastResult.count && view && view.setHighlight) view.setHighlight(highlightPaths(lastResult, module).paths);
    if (c.nodes) explorer();
    else host.insertAdjacentHTML("beforeend", emptyState({ title: "Nothing to draw yet", body: graph.note || "Connect the sources this module draws on, then come back.", actionLabel: "Connections", actionHref: "/connections", iconName: "infra" }));
  } catch (err) {
    host.innerHTML = failState(err, "The graph could not be loaded");
  }

  // ------------------------------------------------------------------ explorer controls
  function explorer() {
    const box = $("#gx-explore"); box.hidden = false;
    box.innerHTML = `<h3>Explore</h3><div class="in-toolbar">
        <div class="in-find"><input type="search" class="sx-field" id="gx-find" placeholder="Find a node (press f)" aria-label="Find a node and select it" autocomplete="off" role="combobox" aria-expanded="false" aria-controls="gx-find-list"><ul id="gx-find-list" role="listbox" hidden></ul></div>
        <div class="in-seg-wrap" role="group" aria-label="Overlays"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-ov="choke" aria-pressed="false" ${tipAttr("Size nodes by how many shortest routes pass through them (betweenness)")}>Choke points</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-ov="spof" aria-pressed="false" ${tipAttr("Mark nodes whose removal splits the graph (articulation points)")}>Single points of failure</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-ov="cluster" aria-pressed="false">Clusters</button></div>
        <label class="in-seg-wrap">Spacing <select class="sx-field" id="gx-gap" aria-label="Layout spacing"><option value="50">Tight</option><option value="90" selected>Normal</option><option value="160">Wide</option></select></label><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="gx-relayout">Re-run layout</button>
        <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="gx-png">Export PNG</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="gx-link">Copy link</button></div>
      <div class="in-toolbar" role="group" aria-label="Route finder"><strong>Route finder</strong>
        <div class="in-find"><input type="search" class="sx-field" id="gx-from" placeholder="From" aria-label="Route from" autocomplete="off"><ul id="gx-from-list" role="listbox" hidden></ul></div>
        <div class="in-find"><input type="search" class="sx-field" id="gx-to" placeholder="To" aria-label="Route to" autocomplete="off"><ul id="gx-to-list" role="listbox" hidden></ul></div>
        <button type="button" class="ui-btn sx-btn-sm" id="gx-route">Find route</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="gx-clear">Clear</button><span class="ui-muted" id="gx-route-out" role="status" aria-live="polite"></span></div>`;
    const ids = { from: null, to: null, find: null };
    const labelOf = (id) => ((graph.nodes.find((n) => n.id === id) || {}).label) || id;
    const picker = (inputSel, listSel, key, onPick) => {
      const input = $(inputSel); const list = $(listSel);
      const close = () => { list.hidden = true; input.setAttribute("aria-expanded", "false"); };
      const update = debounce(() => {
        const r = searchNodes(graph, input.value, 8); ids[key] = null;
        list.innerHTML = r.map((n) => `<li role="option"><button type="button" data-id="${e(n.id)}">${e(n.label)} <span class="ui-muted">${e((graph.kinds && graph.kinds[n.kind] && graph.kinds[n.kind].label) || n.kind || "")}</span></button></li>`).join("") || '<li class="ui-muted" style="padding:6px">No node matches.</li>';
        list.hidden = !input.value.trim(); input.setAttribute("aria-expanded", String(!list.hidden));
      }, 120);
      input.addEventListener("input", update);
      input.addEventListener("keydown", (ev) => { if (ev.key === "Escape") close(); if (ev.key === "Enter") { const first = list.querySelector("button[data-id]"); if (first) { ev.preventDefault(); first.click(); } } });
      list.addEventListener("click", (ev) => { const b = ev.target.closest("[data-id]"); if (!b) return; ids[key] = b.dataset.id; input.value = labelOf(b.dataset.id); close(); if (onPick) onPick(b.dataset.id); });
      const away = (ev) => { if (!list.contains(ev.target) && ev.target !== input) close(); };
      document.addEventListener("click", away); onCleanup(() => document.removeEventListener("click", away));
    };
    picker("#gx-find", "#gx-find-list", "find", (id) => { if (view && view.select) view.select(id, { center: true }); });
    picker("#gx-from", "#gx-from-list", "from"); picker("#gx-to", "#gx-to-list", "to");
    const gv = (name) => host.querySelector(`[data-gv="${name}"]`);
    const own = gv("search"); if (own) own.hidden = true;   // the explorer's node finder (with its list) replaces the view's plain search box
    const fire = (el, type) => el && el.dispatchEvent(new Event(type, { bubbles: true }));
    const state = { choke: false, spof: false, cluster: false };
    box.querySelectorAll("[data-ov]").forEach((b) => b.addEventListener("click", () => {
      const k = b.dataset.ov; state[k] = !state[k]; b.setAttribute("aria-pressed", String(state[k]));
      if (k === "choke") { const s = gv("sizeBy"); if (s) { s.value = state.choke ? "chokepoint" : "weight"; fire(s, "change"); } }
      if (k === "spof") { const s = gv("spof"); if (s) { s.checked = state.spof; fire(s, "change"); } }
      if (k === "cluster") { const s = gv("colorBy"); if (s) { s.value = state.cluster ? "cluster" : "kind"; fire(s, "change"); } }
    }));
    const relayout = () => { if (view && view.relayout) view.relayout({ gap: Number($("#gx-gap").value) }); };
    $("#gx-gap").addEventListener("change", relayout); $("#gx-relayout").addEventListener("click", relayout);
    $("#gx-png").addEventListener("click", () => exportPng());
    $("#gx-link").addEventListener("click", () => copyText(window.location.href, "Link copied"));
    $("#gx-route").addEventListener("click", () => {
      const out = $("#gx-route-out");
      if (!ids.from || !ids.to) { out.textContent = "Pick both ends from the lists."; return; }
      if (ids.from === ids.to) { out.textContent = "Pick two different nodes."; return; }
      const path = findPath(graph, ids.from, ids.to);
      if (!path) { out.textContent = `No route between ${labelOf(ids.from)} and ${labelOf(ids.to)}: they are in separate clusters.`; if (view && view.setHighlight) view.setHighlight([]); return; }
      if (view && view.setHighlight) view.setHighlight([pathHighlight(path)]);
      out.textContent = `${path.length - 1} hop${path.length === 2 ? "" : "s"}: ${path.map(labelOf).join(" to ")}`;
    });
    $("#gx-clear").addEventListener("click", () => { ids.from = ids.to = null; $("#gx-from").value = ""; $("#gx-to").value = ""; $("#gx-route-out").textContent = ""; if (view && view.setHighlight) view.setHighlight([]); });
  }

  async function exportPng() {
    if (!view || !view.svgText) return;
    try {
      const text = view.svgText(); const m = /width="(\d+)" height="(\d+)"/.exec(text);
      const w = m ? Number(m[1]) : 1200; const h = m ? Number(m[2]) : 800; const scale = Math.min(2, 4000 / Math.max(w, h));
      const img = new Image(); const url = URL.createObjectURL(new Blob([text], { type: "image/svg+xml;charset=utf-8" }));
      await new Promise((ok, no) => { img.onload = ok; img.onerror = () => no(new Error("The browser could not draw the graph to an image.")); img.src = url; });
      const canvas = document.createElement("canvas"); canvas.width = Math.round(w * scale); canvas.height = Math.round(h * scale);
      canvas.getContext("2d").drawImage(img, 0, 0, canvas.width, canvas.height); URL.revokeObjectURL(url);
      canvas.toBlob((blob) => { if (!blob) { toast("The image could not be created.", { tone: "bad" }); return; } const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = `${view.fileBase()}.png`; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); }, "image/png");
    } catch (er) { toast(er.message, { tone: "bad" }); }
  }
  pageActions([{ label: "Graphs: export PNG", run: exportPng }, { label: "Graphs: export SVG", run: () => view && view.svgText && downloadText(`${view.fileBase()}.svg`, view.svgText(), "image/svg+xml") }, { label: "Graphs: re-run layout", run: () => view && view.relayout && view.relayout({}) },
    ...MODULES.map(([id, name]) => ({ label: `Graphs: ${name}`, run: () => { window.history.pushState({}, "", `/graphs?module=${id}`); window.dispatchEvent(new PopStateEvent("popstate")); } }))]);
  pageKeys({ f: () => { const i = $("#gx-find"); if (i) i.focus(); }, r: () => view && view.relayout && view.relayout({}) });
}

// ------------------------------------------------------------------ ontology section
function pathText(p) {
  return p.nodes.map((n) => `${e(n.label || n.id)} <span class="ui-muted">(${e(n.class)})</span>`).join(" &rarr; ");
}
function factText(x) {
  const f = x.fact;
  if (!f) return "";
  if (!f.known) return `${e(x.relation)}: provenance unknown`;
  const bits = [f.source && `source ${f.source}`, f.source_kind, f.observed_at && `seen ${f.observed_at}`, f.confidence].filter(Boolean);
  return `${e(x.relation)}: ${e(bits.join(", "))}`;
}

// Map a result's estate ids onto this module graph's own ids through each node's origin, so the paths can be lit on the graph above.
export function highlightPaths(result, module) {
  const own = (n) => (n.origin || []).filter((o) => o.module === module).map((o) => o.id);
  const paths = [];
  let inside = 0, total = 0;
  const others = new Set();
  for (const p of result.paths || []) {
    const byId = new Map(p.nodes.map((n) => [n.id, own(n)]));
    const nodes = [], edges = [];
    for (const n of p.nodes) {
      total += 1;
      const ids = byId.get(n.id);
      if (ids.length) { inside += 1; nodes.push(...ids); } else for (const o of n.origin || []) others.add(o.module);
    }
    for (const x of p.edges) for (const s of byId.get(x.source) || []) for (const t of byId.get(x.target) || []) edges.push({ source: s, target: t });
    paths.push({ nodes, edges });
  }
  return { paths, inside, total, others: [...others].sort() };
}

function renderOntology(el, module, getView) {
  el.innerHTML = `<h3>Ontology</h3>
    <p class="in-note">The graphs above are checked against a shared vocabulary of classes and typed relations, and joined into one estate graph so a question can follow links across modules. Both tools below are for administrators.</p>
    <div class="in-cols in-cols-2"><div class="in-page"><h4 style="margin:0">Questions</h4><div id="on-qs" class="in-history" role="listbox" aria-label="Ontology questions"><div class="ui-skel ui-skel-card"></div></div></div>
      <div class="in-page"><div class="in-panel in-page" id="on-detail"><p class="ui-muted">Pick a question to read it and run it. The paths it finds light up on the graph above where they touch this module.</p></div>
        <div class="in-panel in-page"><div class="in-row"><button type="button" class="ui-btn ui-btn-ghost" id="on-validate">Check conformance</button><span id="on-status" class="ui-muted" aria-live="polite"></span></div><div id="on-report"></div></div></div></div><div id="on-result" aria-live="polite"></div>`;
  const q = (s) => el.querySelector(s);
  let questions = []; let current = "";

  const showQuestion = () => {
    const x = questions.find((y) => y.id === current);
    el.querySelectorAll("[data-q]").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.q === current)));
    q("#on-detail").innerHTML = x ? `<h4 style="margin:0">${e(x.title || x.id)}</h4><p>${e(x.question || "")}</p><pre class="in-pre">${e(x.text || x.error || "")}</pre><div><button type="button" class="ui-btn" id="on-run">Run question</button></div>` : '<p class="ui-muted">Pick a question to read it and run it.</p>';
    const run = q("#on-run"); if (run) run.addEventListener("click", runQuestion);
  };
  api.ontologyQuestions().then((d) => {
    questions = d.questions || [];
    q("#on-qs").innerHTML = questions.map((x) => `<button type="button" role="option" data-q="${e(x.id)}" aria-selected="false" ${x.error ? "disabled" : ""}>${e(x.title || x.id)}<small>${e(x.question || "")}</small></button>`).join("") || '<p class="ui-muted">No questions.</p>';
    if (lastResult && questions.some((x) => x.id === (lastResult.question || {}).id)) { current = lastResult.question.id; showQuestion(); showResult(lastResult); }
  }).catch((err) => { q("#on-qs").innerHTML = failState(err, "The questions could not be loaded"); });
  q("#on-qs").addEventListener("click", (ev) => { const b = ev.target.closest("[data-q]"); if (b) { current = b.dataset.q; showQuestion(); } });

  function showResult(res) {
    const view = getView(); const lit = highlightPaths(res, module);
    let lead;
    if (res.count) lead = `<p><strong>${res.count}</strong> result${res.count === 1 ? "" : "s"}.${res.note ? ` ${e(res.note)}` : ""}</p>`;
    else lead = `<div class="in-callout">No result. ${e(res.reason || "")}</div>`;
    let where = "";
    if (res.count) { const n = view && view.setHighlight ? view.setHighlight(lit.paths) : 0; where = `<p class="ui-muted">${n ? `${lit.inside} of ${lit.total} steps on these paths are lit on this graph.` : "None of these paths touches this module's graph."}${lit.others.length ? ` Other steps are in: ${e(lit.others.join(", "))}.` : ""}</p>`; }
    else if (view && view.setHighlight) view.setHighlight([]);
    const rows = (res.paths || []).slice(0, 25).map((p) => `<li>${pathText(p)}<br><span class="ui-muted">${p.edges.map(factText).join(" &middot; ")}</span></li>`).join("");
    q("#on-result").innerHTML = `<div class="in-panel in-page">${lead}${where}${rows ? `<ol class="mx-list">${rows}</ol>` : ""}${(res.question || {}).limits ? `<p class="in-note">${e(res.question.limits)}</p>` : ""}</div>`;
  }
  async function runQuestion() {
    if (!current) return;
    const btn = q("#on-run"); if (btn) btn.disabled = true;
    q("#on-result").innerHTML = '<div class="ui-skel ui-skel-card"></div>';
    try { lastResult = await api.ontologyQuery({ question: current }); showResult(lastResult); } catch (err) { q("#on-result").innerHTML = failState(err, "The question could not be run"); } finally { const b = q("#on-run"); if (b) b.disabled = false; }
  }
  q("#on-validate").addEventListener("click", async () => {
    q("#on-status").textContent = "Checking...";
    try {
      const r = await api.ontologyValidate();
      const counts = (rep) => Object.entries(rep.counts || {}).map(([k, v]) => `${v} ${k}`).join(", ");
      const prov = r.provenance || { facts: 0, with_any: 0 };
      q("#on-status").textContent = r.conforms ? "All graphs conform." : "Some graphs do not conform.";
      const all = [...Object.entries(r.modules || {}), ["estate", r.estate]];
      const rows = all.map(([m, rep]) => `<tr><td>${e(m)}</td><td>${rep.conforms ? chip("conforms", { tone: "good" }) : chip("does not conform", { tone: "bad" })}</td><td class="num">${rep.checked.nodes} / ${rep.checked.edges}</td><td>${e(counts(rep))}</td></tr>`).join("");
      const sample = all.flatMap(([m, rep]) => (rep.violations || []).slice(0, 3).map((v) => `<li><strong>${e(m)}</strong> ${e(v.rule)}: ${e(v.message)} <span class="ui-muted">${e(v.node || (v.edge ? `${v.edge.source} to ${v.edge.target}` : ""))}</span></li>`)).join("");
      q("#on-report").innerHTML = `<table class="in-table"><caption class="in-sr-only">Ontology conformance</caption><thead><tr><th>Graph</th><th>Result</th><th class="num">Nodes / links</th><th>Counts</th></tr></thead><tbody>${rows}</tbody></table>${sample ? `<ul class="mx-list">${sample}</ul>` : ""}
        <p class="in-note">Provenance: ${prov.with_any} of ${prov.facts} links in the estate graph say where they came from; the rest are unknown, not guessed.${(r.unavailable || []).length ? ` Unavailable: ${e(r.unavailable.join(", "))}.` : ""}</p>`;
    } catch (err) { q("#on-status").textContent = errText(err, "The check could not be run (administrators only)."); }
  });
}
