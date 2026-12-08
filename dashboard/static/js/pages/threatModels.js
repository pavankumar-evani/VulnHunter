// Threat models as a visual editor. A system is components, data flows and trust zones: drawn here as an SVG canvas with one lane per trust zone, a node per
// component and an arrow per flow (red dashed when unencrypted, green when encrypted, amber when not recorded). Threats from the STRIDE rules sit on the components
// they apply to, with the worst residual rating after recorded controls; select a component or a flow to edit it, drag a component into another lane to change its
// zone, and save when the model reads right. Decisions on a threat (accepted, mitigated, not applicable) are saved straight away and always need a reason when you
// accept a risk. Threats are computed by the server from the saved model, so they refresh when you save. Same API calls as before. Scores are for ranking and
// discussion, not a measurement.
import { api } from "../api.js";
import { kpiTile, toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, touchDataAge, mountCounters } from "../ui.js";
import { modal, downloadText } from "../sxKit.js";
import { selectableTable, pageActions, skeletonPage } from "../mxKit.js";
import { esc, badge, options, pills, wirePills } from "../asKit.js";
import {
  layoutModel, flowTone, threatOverlay, filterThreats, DECISIONS, needsReason, reductionText, addComponent, updateComponent, removeComponent, addFlow, updateFlow, removeFlow, addZone, removeZone,
  moveComponentToZone, modelProblems, modelSummary, sameModel, parseModelJson, editableModel, assetPatternList, COMPONENT_TYPES, PROTOCOLS, HANDLES, NODE_W, NODE_H, RATING_ORDER, sevRank,
} from "../appsecLogic.js";

export const title = "Threat Models";

const SAMPLE = {
  components: [
    { id: "users", name: "Customers", type: "external", trust_zone: "internet" },
    { id: "web", name: "Web portal", type: "process", internet_facing: true, trust_zone: "dmz", authn: true, input_validated: false, logging: true, rate_limited: false, assets: ["WEB-*"], handles: ["pii"] },
    { id: "db", name: "Customer database", type: "datastore", trust_zone: "internal", handles: ["pii", "payment"], encrypted_at_rest: false, logging: true, assets: ["DB-*"] },
  ],
  data_flows: [
    { from: "users", to: "web", protocol: "https", encrypted: true, authenticated: true, data: ["pii"] },
    { from: "web", to: "db", protocol: "sql", encrypted: false, authenticated: true, data: ["pii", "payment"] },
  ],
  trust_zones: [{ id: "internet", name: "Internet", trust: 0 }, { id: "dmz", name: "DMZ", trust: 1 }, { id: "internal", name: "Internal", trust: 2 }],
};
const CTL = { verified: ["good", "verified"], claimed: ["neutral", "recorded"], absent: ["critical", "absent"], unknown: ["neutral", "unknown"] };
const RATING_TONE = { Critical: "critical", High: "high", Medium: "warn", Low: "neutral" };
const TRI_PROPS = [["authn", "Authenticates callers"], ["input_validated", "Validates input"], ["logging", "Logs activity"], ["rate_limited", "Rate limited"], ["encrypted_at_rest", "Encrypted at rest"], ["privileged", "Runs with high privilege"], ["secrets_management", "Uses a secrets manager"], ["third_party", "Third-party or vendor operated"], ["sbom", "Has an SBOM"]];
const triVal = (v) => (v === true ? "yes" : v === false ? "no" : "");
const fromTri = (s) => (s === "yes" ? true : s === "no" ? false : undefined);
const TRI_OPTS = [{ value: "", label: "Not recorded" }, { value: "yes", label: "Yes" }, { value: "no", label: "No" }];

export async function render(container) {
  const id = new URLSearchParams(window.location.search).get("id");
  return id ? renderModel(container, Number(id)) : renderList(container);
}

// ------------------------------------------------------------------ the list
async function renderList(container) {
  let admin = false;
  try { admin = ((await api.authMe()).user || {}).role === "admin"; } catch { admin = false; }
  let alive = true; onCleanup(() => { alive = false; });
  container.innerHTML = `<div class="sx-page as-page">${skeletonPage(2)}</div>`;
  async function load() {
    const { models } = await api.threatModels();
    if (!alive) return;
    container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>Threat models</h2><p>Describe a system (its components, how data flows between them, and the trust zones they sit in) and Quanta raises the threats a STRIDE review would, from explicit rules you can read. Each threat is joined to the live findings on its assets and the security controls recorded for them, so a known-exploited flaw or a missing control moves its risk. Scores are for ranking and discussion, not a measurement.</p></div>
        <div class="sx-row"><span>${dataAgeBadge(Date.now())}</span><button type="button" class="ui-btn sx-btn-sm" id="tm-new">New model</button></div></div>
      ${models.length ? `<div class="as-grid3">${models.map((m) => `<article class="as-panel" aria-label="${esc(m.name)}"><div class="as-panel-head"><h3><a href="/threat-models?id=${m.id}" data-link>${esc(m.name)}</a></h3></div><p class="as-note" style="margin:0">${esc(m.description || "No description")}</p>
        <p class="as-row" style="margin:8px 0 0">${badge("neutral", `${m.components} components`)}${badge("neutral", `${m.flows} flows`)}</p><p class="as-note">Updated ${esc(m.updated_at)}</p><div class="as-row"><a class="ui-btn sx-btn-sm" href="/threat-models?id=${m.id}" data-link>Open</a><span class="as-spacer"></span>${admin ? `<button type="button" class="as-link as-link-danger" data-del="${m.id}" data-name="${esc(m.name)}">Delete</button>` : ""}</div></article>`).join("")}</div>`
        : `<div class="as-panel">${emptyState({ title: "No threat models yet", body: "Start from an example system you can edit, or draft one from your assets and the findings on them. The editor shows the system as a diagram with the threats on it.", actionLabel: "", iconName: "risk" })}${admin ? '<p><button type="button" class="ui-btn sx-btn-sm" id="tm-new2">Create the first model</button></p>' : ""}</div>`}</div>`;
    mountDataAge(container);
    const open = async () => {
      const f = await modal({ title: "New threat model", confirmLabel: "Create", description: "You can edit everything afterwards.",
        body: `<div class="as-form"><label>Name<input type="text" id="n-name" maxlength="120" placeholder="Customer portal" autofocus></label><label>Description<input type="text" id="n-desc" maxlength="1000"></label><label>Start from<select id="n-start"><option value="sample">An example system I can edit</option><option value="assets">My assets (drafted from the findings)</option><option value="empty">Empty</option></select></label></div>`,
        validate: (d) => (d.querySelector("#n-name").value.trim() ? "" : "Give the model a name."), collect: (d) => ({ name: d.querySelector("#n-name").value.trim(), description: d.querySelector("#n-desc").value, start: d.querySelector("#n-start").value }) });
      if (!f) return;
      try {
        const r = await api.createThreatModel({ name: f.name, description: f.description, model: f.start === "sample" ? SAMPLE : null });
        if (f.start === "assets") await api.seedThreatModel(r.id, []);
        window.history.pushState({}, "", `/threat-models?id=${r.id}`); window.dispatchEvent(new PopStateEvent("popstate"));
      } catch (err) { toast(err.message, { tone: "bad" }); }
    };
    for (const b of [container.querySelector("#tm-new"), container.querySelector("#tm-new2")]) if (b) { if (!admin) b.disabled = true; b.addEventListener("click", open); }
    container.querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async () => {
      const ok = await modal({ title: `Delete "${b.dataset.name}"?`, danger: true, confirmLabel: "Delete", description: "The model and its reviews are removed.", body: "" });
      if (!ok) return;
      try { await api.deleteThreatModel(Number(b.dataset.del)); toast("Model deleted.", { tone: "good" }); load(); } catch (err) { toast(err.message, { tone: "bad" }); }
    }));
  }
  await load();
  pageActions([{ label: "Threat models: create a new model", icon: "risk", run: () => container.querySelector("#tm-new, #tm-new2")?.click() }]);
}

// ------------------------------------------------------------------ one model
async function renderModel(container, id) {
  let admin = false;
  try { admin = ((await api.authMe()).user || {}).role === "admin"; } catch { admin = false; }
  let alive = true; onCleanup(() => { alive = false; });
  const S = { r: null, model: null, savedModel: null, sel: null, overlay: true, f: { rating: "all", status: "all", element: "all", q: "" }, loadedAt: Date.now(), busy: false };
  const $ = (s) => container.querySelector(s);
  container.innerHTML = `<div class="sx-page as-page">${skeletonPage(4)}</div>`;

  async function load() {
    const r = await api.threatModel(id);
    if (!alive) return;
    S.r = r; S.loadedAt = Date.now();
    const m = editableModel(r.model); S.savedModel = m; if (!S.model || !S.dirtyKeep) S.model = JSON.parse(JSON.stringify(m)); S.dirtyKeep = false;
    paint();
  }
  const dirty = () => !sameModel(S.model, S.savedModel);

  function paint() {
    const r = S.r; const s = r.summary;
    container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><p><a href="/threat-models" data-link class="sx-back">&larr; All models</a></p><h2>${esc(r.name)}</h2><p>${esc(r.description || "")} Last changed ${esc(r.updated_at)} by ${esc(r.updated_by || "")}.</p></div>
        <div class="sx-row"><span id="tm-age">${dataAgeBadge(S.loadedAt)}</span><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="tm-export">Export JSON</button>${admin ? '<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="tm-seed">Add from my assets</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="tm-json">Edit JSON</button>' : ""}</div></div>
      <div class="sx-kpis mx-kpis">${[["Threats", s.total, ""], ["Critical or high, inherent", s.by_rating.Critical + s.by_rating.High, "danger"], ["Critical or high, residual", (s.by_residual_rating || {}).Critical + (s.by_residual_rating || {}).High || 0, "danger"], ["With live findings", s.with_live_findings, "warn"], ["Still open", s.open, ""]].map(([l, v, t]) => `<div class="sx-kpi-cell">${kpiTile({ label: l, value: v, tone: v ? t : "" })}</div>`).join("")}</div>
      ${s.unconfirmed ? `<p class="as-note">${s.unconfirmed} threat(s) are <em>unconfirmed</em>: the model does not say whether the weakness exists, so they are questions to answer, scored one step lower. ${s.controls_unknown} have no recorded controls on their assets, so their residual risk equals the inherent risk. <a href="/controls" data-link>Record controls</a>.</p>` : ""}
      <div id="tm-bar"></div><div class="as-grid2" style="grid-template-columns:minmax(0,1.6fr) minmax(250px,1fr)"><div><div class="as-canvas-wrap" id="tm-canvas" tabindex="0" aria-label="System diagram"></div><div class="as-legend" style="margin-top:6px"><span class="as-tone-good">━ encrypted</span><span class="as-tone-bad">╍ not encrypted</span><span class="as-tone-warn">━ not recorded</span><span>Amber outline: internet-facing</span><span>Circle: threats on the component, coloured by worst residual rating</span></div></div>
        <aside class="as-panel" id="tm-inspector" aria-label="Inspector"></aside></div>
      <section class="as-panel"><div class="as-panel-head"><h3>Threats</h3></div><div id="tm-filters"></div><div id="tm-threats"></div></section></div>`;
    mountDataAge(container); mountCounters(container);
    paintBar(); paintCanvas(); paintInspector(); paintThreats();
  }
  function paintBar() {
    const d = dirty(); const probs = modelProblems(S.model);
    $("#tm-bar").innerHTML = `<div class="as-panel"><div class="as-tools"><span class="as-note" style="margin:0"><strong>${esc(modelSummary(S.model))}</strong>${d ? " &middot; unsaved changes" : ""}</span><span class="as-spacer"></span>
      ${admin ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-add="component">Add component</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-add="flow"${S.model.components.length < 2 ? " disabled" : ""}>Add data flow</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-add="zone">Add trust zone</button>` : ""}
      <label class="as-toggle"><input type="checkbox" id="tm-overlay" ${S.overlay ? "checked" : ""}> Show threats</label>
      ${d ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="tm-discard">Discard</button><button type="button" class="ui-btn sx-btn-sm" id="tm-save"${probs.length || !admin ? " disabled" : ""}>Save model</button>` : ""}</div>
      ${probs.length ? `<ul class="as-problems">${probs.map((p) => `<li class="err">${esc(p)}</li>`).join("")}</ul>` : ""}${d ? '<p class="as-note" style="margin:6px 0 0">The threats below reflect the saved model. Save to recompute them.</p>' : ""}</div>`;
  }

  // ---------------------------------------------------------------- the canvas
  function paintCanvas() {
    const L = layoutModel(S.model); const ov = threatOverlay(S.r.threats);
    const sel = S.sel; const W = Math.max(L.width, 380); const H = Math.max(L.height, 200);
    const lanes = L.lanes.map((l) => `<g><rect class="as-lane" x="${l.x + 4}" y="4" width="${l.w - 8}" height="${H - 8}" rx="10"/><text class="as-lane-t" x="${l.x + 14}" y="26">${esc(l.name)}${l.trust >= 0 ? ` (trust ${l.trust})` : ""}</text></g>`).join("");
    const edges = L.edges.map((e) => `<g><path class="as-edge-hit" d="M${e.x1},${e.y1} L${e.x2},${e.y2}" data-edge="${e.idx}"/><path class="as-edge ${flowTone(e.flow)}${sel && sel.type === "edge" && sel.idx === e.idx ? " sel" : ""}" d="M${e.x1},${e.y1} L${e.x2},${e.y2}" marker-end="url(#tm-arr)" data-edge="${e.idx}"><title>${esc(`${e.from} to ${e.to}: ${e.flow.protocol || "protocol not recorded"}${e.flow.encrypted === false ? ", not encrypted" : e.flow.encrypted === true ? ", encrypted" : ", encryption not recorded"}`)}</title></path><text class="as-edge-t" x="${e.mx}" y="${e.my - 6}">${esc(e.flow.protocol || "")}</text></g>`).join("");
    const nodes = L.nodes.map((n) => {
      const c = n.comp; const o = ov[c.id]; const rating = o ? o.worst : null;
      return `<g class="as-node${c.internet_facing ? " facing" : ""}${sel && sel.type === "node" && sel.id === c.id ? " sel" : ""}" data-node="${esc(c.id)}" transform="translate(${n.x},${n.y})" tabindex="0" role="button" aria-label="${esc(c.name)}, ${esc(c.type)}${o ? `, ${o.count} threat${o.count === 1 ? "" : "s"}, worst residual ${o.worst}` : ""}${c.internet_facing ? ", internet-facing" : ""}">
        <rect class="box" width="${NODE_W}" height="${NODE_H}" rx="9"/><text class="name" x="12" y="26">${esc(c.name).slice(0, 22)}</text><text class="kind" x="12" y="46">${esc(c.type)}${c.inferred ? " (inferred)" : ""}${c.trust_zone ? "" : " (no zone)"}</text>
        ${S.overlay && o ? `<g><circle class="badge-c as-r-${rating}" cx="${NODE_W - 4}" cy="4" r="12"/><text class="badge-t" x="${NODE_W - 4}" y="8">${o.count}</text></g>` : ""}</g>`;
    }).join("");
    $("#tm-canvas").innerHTML = S.model.components.length
      ? `<svg class="as-canvas" id="tm-svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="group" aria-label="Data flow diagram: ${esc(modelSummary(S.model))}"><defs><marker id="tm-arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 L10 5 L0 10 z" fill="var(--text-muted)"/></marker></defs>${lanes}${edges}${nodes}</svg>`
      : `<div style="padding:16px">${emptyState({ title: "No components yet", body: "Add the parts of the system: who uses it, what runs, where data is kept. Then connect them with data flows.", iconName: "risk" })}</div>`;
    wireCanvas();
  }
  function wireCanvas() {
    const svg = $("#tm-svg"); if (!svg) return;
    const pick = (el) => { const n = el.closest("[data-node]"); const e = el.closest("[data-edge]"); S.sel = n ? { type: "node", id: n.dataset.node } : e ? { type: "edge", idx: Number(e.dataset.edge) } : null; paintCanvas(); paintInspector(); };
    svg.addEventListener("keydown", (ev) => { if ((ev.key === "Enter" || ev.key === " ") && ev.target.closest("[data-node]")) { ev.preventDefault(); pick(ev.target); } });
    svg.addEventListener("click", (ev) => { if (S.justDragged) { S.justDragged = false; return; } if (ev.target.closest("[data-node],[data-edge]")) pick(ev.target); else if (ev.target.closest("svg")) { S.sel = null; paintCanvas(); paintInspector(); } });
    // dragging a component into another lane changes its zone (the zone is also a field in the inspector, for keyboard use)
    svg.addEventListener("pointerdown", (ev) => {
      const n = ev.target.closest("[data-node]"); if (!n || !admin || ev.button !== 0) return;
      const L = layoutModel(S.model); const startX = ev.clientX; const startY = ev.clientY; let moved = false; const rect = svg.getBoundingClientRect(); const scale = (Number(svg.getAttribute("width")) || rect.width) / rect.width;
      const node = L.nodes.find((x) => x.id === n.dataset.node); if (!node) return;
      const move = (e) => { const dx = e.clientX - startX; const dy = e.clientY - startY; if (!moved && Math.abs(dx) + Math.abs(dy) < 7) return; moved = true; n.setAttribute("transform", `translate(${node.x + dx * scale},${node.y + dy * scale})`); n.style.opacity = ".7"; };
      const up = (e) => {
        document.removeEventListener("pointermove", move); document.removeEventListener("pointerup", up);
        if (!moved) return;
        S.justDragged = true; setTimeout(() => { S.justDragged = false; }, 50);
        const x = (e.clientX - rect.left) * scale; const lane = L.lanes.find((l) => x >= l.x && x < l.x + l.w);
        if (lane && lane.id !== (node.comp.trust_zone || "")) { S.model = moveComponentToZone(S.model, node.id, lane.id); S.sel = { type: "node", id: node.id }; toast(`${node.comp.name} moved to ${lane.name}.`, { tone: "info", ms: 2500 }); paintBar(); }
        paintCanvas(); paintInspector();
      };
      document.addEventListener("pointermove", move); document.addEventListener("pointerup", up);
    });
  }

  // ---------------------------------------------------------------- the inspector
  function paintInspector() {
    const box = $("#tm-inspector"); const sel = S.sel;
    if (!sel) { box.innerHTML = `<h3 style="margin:0 0 6px;font-size:.95rem">Inspector</h3><p class="as-note" style="margin:0">Select a component or an arrow to see and edit it. ${admin ? "Drag a component into another lane to change its trust zone." : "An administrator edits the model."}</p>`; return; }
    if (sel.type === "node") {
      const c = S.model.components.find((x) => x.id === sel.id); if (!c) { S.sel = null; paintInspector(); return; }
      const ts = S.r.threats.filter((t) => (t.element || {}).id === c.id);
      box.innerHTML = `<div class="as-inspector"><h3 style="margin:0;font-size:.95rem">${esc(c.name)}</h3><span class="as-note" style="margin:0">${esc(c.id)}${c.inferred ? " &middot; inferred from your assets, check it" : ""}</span>
        <form id="comp-form" class="as-form" ${admin ? "" : "inert"}><label>Name<input type="text" name="name" value="${esc(c.name)}" maxlength="80"></label>
          <div class="as-form-grid"><label>Type<select name="type">${options(COMPONENT_TYPES, c.type)}</select></label><label>Trust zone<select name="trust_zone">${options(S.model.trust_zones.map((z) => ({ value: z.id, label: z.name })), c.trust_zone || "", "(none)")}</select></label></div>
          <label class="check"><input type="checkbox" name="internet_facing" ${c.internet_facing ? "checked" : ""}> Internet-facing</label>
          <div class="as-form-grid">${TRI_PROPS.map(([k, l]) => `<label>${esc(l)}<select name="${k}">${options(TRI_OPTS, triVal(c[k]))}</select></label>`).join("")}</div>
          <fieldset style="border:0;padding:0;margin:0"><legend class="as-note" style="margin:0 0 4px">Handles</legend><div class="as-chiprow">${HANDLES.map((h) => `<label class="as-toggle"><input type="checkbox" name="h-${h}" ${(c.handles || []).includes(h) ? "checked" : ""}> ${esc(h)}</label>`).join("")}</div></fieldset>
          <label>Assets that join it to findings and controls (names or patterns, comma separated)<input type="text" name="assets" value="${esc((c.assets || []).join(", "))}" placeholder="WEB-*, DB-01"></label>
          ${admin ? `<div class="as-row"><button type="submit" class="ui-btn sx-btn-sm">Apply</button><span class="as-spacer"></span><button type="button" class="as-link as-link-danger" id="comp-del">Remove component</button></div>` : ""}</form>
        <h4 style="margin:6px 0 0;font-size:.88rem">Threats on it (${ts.length})</h4>${ts.length ? `<ul class="mx-list">${ts.map((t) => `<li>${badge(RATING_TONE[t.residual_rating], t.residual_rating)} ${esc(t.title)} <span class="ui-muted">${esc(t.stride_name)}</span></li>`).join("")}</ul>` : '<p class="as-note" style="margin:0">None raised for this component.</p>'}</div>`;
      const f = $("#comp-form");
      if (f && admin) {
        f.addEventListener("submit", (e) => { e.preventDefault(); const patch = { name: f.name.value.trim() || c.name, type: f.type.value, trust_zone: f.trust_zone.value || undefined, internet_facing: f.internet_facing.checked || undefined, assets: assetPatternList(f.assets.value), handles: HANDLES.filter((h) => f.elements[`h-${h}`].checked) };
          for (const [k] of TRI_PROPS) patch[k] = fromTri(f.elements[k].value);
          if (!patch.assets.length) patch.assets = undefined; if (!patch.handles.length) patch.handles = undefined;
          S.model = updateComponent(S.model, c.id, patch); paintBar(); paintCanvas(); paintInspector(); });
        $("#comp-del").addEventListener("click", async () => { const ok = await modal({ title: `Remove ${c.name}?`, danger: true, confirmLabel: "Remove", description: "Its data flows are removed with it. Nothing is saved until you save the model.", body: "" }); if (!ok) return; S.model = removeComponent(S.model, c.id); S.sel = null; paintBar(); paintCanvas(); paintInspector(); });
      }
    } else {
      const fl = S.model.data_flows[sel.idx]; if (!fl) { S.sel = null; paintInspector(); return; }
      const name = (cid) => (S.model.components.find((c) => c.id === cid) || {}).name || cid;
      box.innerHTML = `<div class="as-inspector"><h3 style="margin:0;font-size:.95rem">${esc(name(fl.from))} to ${esc(name(fl.to))}</h3>
        <form id="flow-form" class="as-form" ${admin ? "" : "inert"}><div class="as-form-grid"><label>Protocol<select name="protocol">${options(PROTOCOLS, fl.protocol || "other", "(not recorded)")}</select></label><label>Encrypted in transit<select name="encrypted">${options(TRI_OPTS, triVal(fl.encrypted))}</select></label><label>Authenticated<select name="authenticated">${options(TRI_OPTS, triVal(fl.authenticated))}</select></label></div>
          <label>Data carried (comma separated)<input type="text" name="data" value="${esc((fl.data || []).join(", "))}" placeholder="pii, payment"></label>${admin ? `<div class="as-row"><button type="submit" class="ui-btn sx-btn-sm">Apply</button><span class="as-spacer"></span><button type="button" class="as-link as-link-danger" id="flow-del">Remove flow</button></div>` : ""}</form></div>`;
      const f = $("#flow-form");
      if (f && admin) {
        f.addEventListener("submit", (e) => { e.preventDefault(); S.model = updateFlow(S.model, sel.idx, { protocol: f.protocol.value || undefined, encrypted: fromTri(f.encrypted.value), authenticated: fromTri(f.authenticated.value), data: assetPatternList(f.data.value) }); paintBar(); paintCanvas(); paintInspector(); });
        $("#flow-del").addEventListener("click", async () => { const ok = await modal({ title: "Remove this data flow?", danger: true, confirmLabel: "Remove", description: "Nothing is saved until you save the model.", body: "" }); if (!ok) return; S.model = removeFlow(S.model, sel.idx); S.sel = null; paintBar(); paintCanvas(); paintInspector(); });
      }
    }
  }

  // ---------------------------------------------------------------- adding things
  async function addDialog(kind) {
    if (kind === "component") {
      const v = await modal({ title: "Add a component", confirmLabel: "Add", description: "A part of the system: an outside party, a process or a data store.",
        body: `<div class="as-form"><label>Name<input type="text" id="a-name" maxlength="80" autofocus placeholder="Payments API"></label><div class="as-form-grid"><label>Type<select id="a-type">${options(COMPONENT_TYPES, "process")}</select></label><label>Trust zone<select id="a-zone">${options(S.model.trust_zones.map((z) => ({ value: z.id, label: z.name })), "", "(none)")}</select></label></div></div>`,
        validate: (d) => (d.querySelector("#a-name").value.trim() ? "" : "Give the component a name."), collect: (d) => ({ name: d.querySelector("#a-name").value.trim(), type: d.querySelector("#a-type").value, trust_zone: d.querySelector("#a-zone").value || undefined }) });
      if (!v) return; S.model = addComponent(S.model, v); S.sel = { type: "node", id: S.model.components[S.model.components.length - 1].id };
    } else if (kind === "flow") {
      const comps = S.model.components.map((c) => ({ value: c.id, label: c.name }));
      const v = await modal({ title: "Add a data flow", confirmLabel: "Add", description: "Data moving from one component to another.",
        body: `<div class="as-form"><div class="as-form-grid"><label>From<select id="a-from">${options(comps, comps[0] && comps[0].value)}</select></label><label>To<select id="a-to">${options(comps, comps[1] && comps[1].value)}</select></label><label>Protocol<select id="a-proto">${options(PROTOCOLS, "https", "(not recorded)")}</select></label><label>Encrypted in transit<select id="a-enc">${options(TRI_OPTS, "")}</select></label></div></div>`,
        validate: (d) => (d.querySelector("#a-from").value === d.querySelector("#a-to").value ? "A flow needs two different components." : ""), collect: (d) => ({ from: d.querySelector("#a-from").value, to: d.querySelector("#a-to").value, protocol: d.querySelector("#a-proto").value || undefined, encrypted: fromTri(d.querySelector("#a-enc").value) }) });
      if (!v) return; S.model = addFlow(S.model, v); S.sel = { type: "edge", idx: S.model.data_flows.length - 1 };
    } else {
      const v = await modal({ title: "Add a trust zone", confirmLabel: "Add", description: "A boundary where the level of trust changes. Lower numbers are less trusted (0 is the internet).",
        body: `<div class="as-form"><label>Name<input type="text" id="z-name" maxlength="60" autofocus placeholder="Partner network"></label><label>Trust level<input type="number" id="z-trust" min="0" max="9" value="${S.model.trust_zones.length}"></label></div>`,
        validate: (d) => (d.querySelector("#z-name").value.trim() ? "" : "Give the zone a name."), collect: (d) => ({ name: d.querySelector("#z-name").value.trim(), trust: Number(d.querySelector("#z-trust").value) }) });
      if (!v) return; S.model = addZone(S.model, v.name, v.trust);
    }
    paintBar(); paintCanvas(); paintInspector();
  }
  async function save() {
    if (S.busy) return; S.busy = true;
    try { await api.updateThreatModel(id, { model: S.model }); toast("Model saved. The threats were recomputed.", { tone: "good" }); S.dirtyKeep = false; S.model = null; await load(); } catch (err) { toast(`Not saved: ${err.message}`, { tone: "bad", ms: 8000 }); } finally { S.busy = false; }
  }

  // ---------------------------------------------------------------- threats
  function paintThreats() {
    const r = S.r; const f = S.f; const els = r.model.components;
    const counts = (key, val) => r.threats.filter((t) => (key === "rating" ? t.residual_rating : (t.review || {}).status) === val).length;
    $("#tm-filters").innerHTML = `<div class="as-tools" role="search"><input type="search" class="sx-field" id="t-q" placeholder="Search threats" value="${esc(f.q)}" aria-label="Search threats" style="flex:1 1 160px"><select class="sx-field" id="t-el" aria-label="Component">${options([{ value: "all", label: "Every component" }, ...els.map((c) => ({ value: c.id, label: c.name }))], f.element)}</select></div>
      <div class="as-tools" style="margin-top:8px">${pills("Residual rating", [{ id: "all", label: "Any", count: r.threats.length }, ...RATING_ORDER.map((x) => ({ id: x, label: x, count: counts("rating", x) }))], f.rating)}${pills("Decision", [{ id: "all", label: "Any" }, ...DECISIONS.map((x) => ({ id: x, label: x, count: counts("status", x) }))], f.status)}</div>`;
    const rows = filterThreats(r.threats, f);
    selectableTable($("#tm-threats"), { columns: [
      { key: "risk", label: "Risk", width: 130, sortKey: null, render: (t) => `${badge(RATING_TONE[t.rating], t.rating)}<span class="mx-sub">${t.likelihood} x ${t.impact} = ${t.inherent_score}</span>`, csv: (t) => t.rating },
      { key: "threat", label: "Threat", width: 360, render: (t) => `<span class="mx-title">${esc(t.title)}</span>${t.confidence === "unconfirmed" ? ` ${badge("neutral", "unconfirmed")}` : ""}<span class="mx-sub">${esc(t.element.name)} &middot; ${esc(t.stride_name)} &middot; ${esc(t.rule_id)}${t.techniques.length ? ` &middot; ATT&amp;CK ${t.techniques.map(esc).join(", ")}` : ""}${t.cwe.length ? ` &middot; ${t.cwe.map(esc).join(", ")}` : ""}</span>`, csv: (t) => `${t.title} (${t.element.name})` },
      { key: "findings", label: "Live findings", width: 150, render: (t) => (t.findings.length ? `${t.findings.map((x) => `<a href="/queue?highlight=${encodeURIComponent(x.id)}" data-link>${esc(x.id)}</a>${x.kev ? " " + badge("critical", "KEV") : ""}`).join(", ")}${t.findings_total > t.findings.length ? ` +${t.findings_total - t.findings.length}` : ""}` : '<span class="ui-muted">none</span>'), csv: (t) => t.findings.map((x) => x.id).join("; ") },
      { key: "controls", label: "Mitigating controls", width: 220, render: (t) => `<span class="as-badge-row">${t.controls.map((c) => badge(CTL[c.status][0], `${c.label}: ${CTL[c.status][1]}`)).join("") || '<span class="ui-muted">none listed</span>'}</span>`, csv: (t) => t.controls.map((c) => `${c.label}: ${c.status}`).join("; ") },
      { key: "residual", label: "Residual", width: 130, render: (t) => `${badge(RATING_TONE[t.residual_rating], t.residual_rating)}<span class="mx-sub">${esc(reductionText(t))}</span>`, csv: (t) => `${t.residual_rating} ${t.residual_score}` },
      { key: "decision", label: "Decision", width: 170, render: (t) => `<select data-review="${esc(t.key)}" aria-label="Decision for ${esc(t.title)}"${admin ? "" : " disabled"}>${DECISIONS.map((st) => `<option value="${st}"${t.review.status === st ? " selected" : ""}>${st}</option>`).join("")}</select>${t.review.note ? `<span class="mx-sub" title="${esc(t.review.note)}">${esc(t.review.note)}</span>` : ""}`, csv: (t) => t.review.status },
    ], rows, rowKey: (t) => t.key, caption: "Threats", csvName: "quanta-threats", rowHeight: 64, maxHeight: 560, storageKey: "threats",
    onOpen: (t) => { S.sel = { type: "node", id: t.element.id }; paintCanvas(); paintInspector(); $("#tm-canvas").scrollIntoView({ behavior: "smooth", block: "nearest" }); },
    emptyHtml: emptyState({ title: r.threats.length ? "No threat matches the filters" : "No threats raised", body: r.threats.length ? "Clear a filter to see more." : "Add components and flows, or check the properties the rules look at. A property left out counts as not recorded.", iconName: "risk" }) });
    wirePills($("#tm-filters"), (pid, grp) => { const label = grp.getAttribute("aria-label"); if (label === "Residual rating") S.f.rating = pid; else S.f.status = pid; paintThreats(); });
    $("#t-q").addEventListener("input", (e) => { S.f.q = e.target.value; const keep = e.target.value; clearTimeout(S.tq); S.tq = setTimeout(() => { paintThreats(); const i = $("#t-q"); if (i) { i.focus(); i.setSelectionRange(keep.length, keep.length); } }, 250); });
    $("#t-el").addEventListener("change", (e) => { S.f.element = e.target.value; paintThreats(); });
  }

  container.addEventListener("click", async (e) => {
    const t = e.target;
    const add = t.closest("[data-add]"); if (add) { addDialog(add.dataset.add); return; }
    if (t.closest("#tm-save")) { save(); return; }
    if (t.closest("#tm-discard")) { S.model = JSON.parse(JSON.stringify(S.savedModel)); S.sel = null; paintBar(); paintCanvas(); paintInspector(); toast("Changes discarded.", { tone: "info" }); return; }
    if (t.closest("#tm-export")) { downloadText(`threat-model-${id}.json`, JSON.stringify({ name: S.r.name, description: S.r.description, model: S.model }, null, 2), "application/json"); return; }
    if (t.closest("#tm-seed")) {
      if (dirty()) { toast("Save or discard your changes first: drafted components are added to the saved model.", { tone: "warn" }); return; }
      const v = await modal({ title: "Add draft components from your assets", confirmLabel: "Add", description: "Components are drafted from the assets with the most findings and marked as inferred. Check them.", body: `<label>Asset names or patterns, comma separated (leave empty for the most-affected assets)<input type="text" id="s-pat" placeholder="WEB-*, DB-*" autofocus></label>`, collect: (d) => assetPatternList(d.querySelector("#s-pat").value) });
      if (v === null) return;
      try { const out = await api.seedThreatModel(id, v); toast(`${out.added} component(s) added, marked as inferred. Check them.`, { tone: "good" }); S.model = null; await load(); } catch (err) { toast(err.message, { tone: "bad" }); }
      return;
    }
    if (t.closest("#tm-json")) {
      const text = await modal({ title: "Edit the model as JSON", wide: true, confirmLabel: "Apply to the draft", description: "Components (id, name, type, internet_facing, trust_zone, authn, input_validated, logging, rate_limited, encrypted_at_rest, privileged, secrets_management, third_party, sbom, handles, assets), data flows (from, to, protocol, encrypted, authenticated, data) and trust zones. A property left out counts as not recorded.",
        body: `<textarea class="as-editor" id="j-text" spellcheck="false" style="min-height:300px" aria-label="Model JSON">${esc(JSON.stringify(S.model, null, 2))}</textarea>`, validate: (d) => { const p = parseModelJson(d.querySelector("#j-text").value); return p.ok ? "" : p.error; }, collect: (d) => parseModelJson(d.querySelector("#j-text").value).model });
      if (!text) return; S.model = text; S.sel = null; paintBar(); paintCanvas(); paintInspector();
    }
  });
  container.addEventListener("change", async (e) => {
    const t = e.target;
    if (t.id === "tm-overlay") { S.overlay = t.checked; paintCanvas(); return; }
    const key = t.dataset && t.dataset.review;
    if (key) {
      const status = t.value; let note = null;
      if (needsReason(status)) {
        const why = await modal({ title: status === "accepted" ? "Accept this risk?" : "Mark as not applicable?", confirmLabel: "Record the decision", description: "A reason is required and is shown with the threat.", body: `<label>Why?<input type="text" id="w-note" maxlength="500" autofocus></label>`, validate: (d) => (d.querySelector("#w-note").value.trim() ? "" : "A reason is required."), collect: (d) => d.querySelector("#w-note").value.trim() });
        if (!why) { await refresh(); return; } note = why;
      }
      try { await api.reviewThreat(id, { key, status, note }); toast("Decision recorded.", { tone: "good", ms: 2500 }); } catch (err) { toast(err.message, { tone: "bad" }); }
      await refresh();
    }
  });
  async function refresh() { S.dirtyKeep = true; await load(); }
  pageActions([{ label: "Threat model: add a component", icon: "risk", run: () => admin && addDialog("component") }, { label: "Threat model: add a data flow", icon: "risk", run: () => admin && addDialog("flow") }, { label: "Threat model: save the model", icon: "risk", run: () => { if (dirty()) save(); else toast("Nothing has changed.", { tone: "info" }); } }]);
  const onKey = (ev) => { if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "s") { ev.preventDefault(); if (dirty() && admin) save(); } };
  document.addEventListener("keydown", onKey); onCleanup(() => document.removeEventListener("keydown", onKey));
  const onUnload = (ev) => { if (S.model && S.savedModel && dirty()) { ev.preventDefault(); ev.returnValue = ""; } };
  window.addEventListener("beforeunload", onUnload); onCleanup(() => window.removeEventListener("beforeunload", onUnload));
  try { await load(); } catch (err) { container.innerHTML = `<div class="sx-page as-page"><div class="as-panel">${emptyState({ title: "This model could not be loaded", body: err.message || "It may have been deleted.", actionLabel: "All models", actionHref: "/threat-models", iconName: "risk" })}</div></div>`; }
  void touchDataAge; void sevRank;
}
