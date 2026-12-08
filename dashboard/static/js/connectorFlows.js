// The four page shapes built from connectorKit.js: a pull connector (test, preview, fetch), a push connector (rule, dry run, send, linked tickets),
// the OpenVAS scan engine (connect, launch, poll, import) and a reference page (guide only, plus the file import for CMDB).
import { api } from "./api.js";
import { escapeHtml, flash } from "./dom.js";
import { icon } from "./icons.js";
import { chip, onCleanup, debounce, emptyState } from "./ui.js";
import { modal, copyText } from "./sxKit.js";
import { skeletonPage } from "./mxKit.js";
import { SPECS } from "./connectorSpecs.js";
import * as K from "./connectorKit.js";

const { L, el } = K;
const now = () => (typeof performance !== "undefined" ? performance.now() : Date.now());

function workLayout() {
  return `<div id="cx-guide-host"></div><div class="cx-work"><div class="cx-col" id="cx-main"></div><div class="cx-col cx-col-side" id="cx-loghost"></div></div>`;
}

// ================================================================ pull
export async function renderPull(container, key) {
  const spec = SPECS[key];
  const page = K.shell(container, spec);
  const $ = (s) => page.querySelector(s);
  $("#cx-body").innerHTML = workLayout();
  $("#cx-main").innerHTML = `<section class="cx-card" aria-labelledby="cx-conn-h"><h3 id="cx-conn-h">Connection details</h3><div id="cx-formhost"></div><div id="cx-actionhost"></div><div id="cx-test-out" aria-live="polite"></div></section>
    <div id="cx-plan-out"></div><div id="cx-results"></div>`;
  const progress = { opened: true, test: null, ran: false };
  const guide = K.guide($("#cx-guide-host"), spec, progress);
  const form = K.credentialForm($("#cx-formhost"), spec);
  const log = K.runLog($("#cx-loghost"), { secrets: () => L.secretValues(spec, form.getValues()) });
  const stored = await K.storedPanel($("#cx-store"), spec, { onChange: (e) => log.add(e.level, e.text) });
  const state = { previewed: false, plan: null, busy: false };
  let actions;
  form.form.addEventListener("input", () => { state.previewed = false; }); // the plan describes the form as it was; editing it means previewing again

  const missing = (labels) => { form.markMissing(labels); $("#cx-test-out").innerHTML = K.missingHtml(labels); log.add("warn", `Not sent: ${labels.join(", ")} still empty.`); };

  async function test() {
    if (state.busy) return;
    const v = form.getValues();
    const miss = L.missingFields(spec, v);
    if (miss.length) return missing(miss);
    state.busy = true; actions.busy(true, "Testing...");
    log.add("info", `Testing the connection to ${spec.label}...`);
    const t0 = now();
    try {
      const r = await api[spec.api.test](form.body());
      const ms = now() - t0;
      $("#cx-test-out").innerHTML = K.passHtml(spec, r.message, ms);
      log.add("ok", `${r.message} (${L.elapsedLabel(ms)})`);
      progress.test = "pass";
    } catch (err) {
      $("#cx-test-out").innerHTML = K.explainHtml(spec, err.message);
      log.add("error", `Test failed: ${err.message}`);
      progress.test = "fail";
    } finally { state.busy = false; actions.busy(false); guide.update(progress); }
  }

  async function preview() {
    if (state.busy) return;
    const v = form.getValues();
    const miss = L.missingFields(spec, v, { onlyPreview: true });
    state.plan = L.describePlan(spec, v);
    $("#cx-plan-out").innerHTML = K.planHtml(state.plan, { note: miss.length ? `Not filled in yet: ${miss.join(", ")}. The plan updates when you preview again.` : "" });
    log.add("info", `Preview: ${state.plan.headline}.`);
    try {
      const r = await api[spec.api.fetch](L.previewBody(spec, v));
      log.add("info", `The server confirmed this is a dry run: ${r.message}`);
    } catch (err) { log.add("warn", `Dry-run check failed: ${err.message}`); }
    state.previewed = true;
    const card = $("#cx-plan-out"); if (card && card.scrollIntoView) card.scrollIntoView({ block: "nearest", behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  }

  async function run() {
    if (state.busy) return;
    if (!state.previewed) await preview();
    const v = form.getValues();
    const miss = L.missingFields(spec, v);
    if (miss.length) return missing(miss);
    const ok = await K.confirmRun({ title: `Fetch from ${spec.label}`, plan: state.plan, label: "Fetch now", ack: `I am authorised to read from ${spec.label} with these credentials, and I understand this writes ${spec.writes}.` });
    if (!ok) { log.add("info", "Cancelled before anything was sent."); return; }
    state.busy = true; actions.busy(true, "Fetching... a large source can take minutes.");
    log.add("info", `Fetching from ${spec.label}...`);
    const t0 = now();
    try {
      const r = await api[spec.api.fetch](form.body({ confirm: true }));
      const ms = now() - t0;
      K.resultsView($("#cx-results"), spec, L.summariseFetch(spec, r, ms));
      log.add("ok", `${r.message} (${L.elapsedLabel(ms)})`);
      progress.ran = true; progress.test = "pass";
      form.clearSecrets();
      log.add("info", "Credentials cleared from this page.");
      if (stored) stored.reload();
    } catch (err) {
      $("#cx-test-out").innerHTML = K.explainHtml(spec, err.message);
      log.add("error", `Fetch failed: ${err.message}`);
    } finally { state.busy = false; actions.busy(false); guide.update(progress); }
  }

  actions = K.actionRow($("#cx-actionhost"), [
    { id: "test", label: "Test connection", key: "T", icon: "scan", run: test, title: "Cheapest authenticated call: proves the credentials, nothing more" },
    { id: "preview", label: "Preview", key: "P", icon: "search", ghost: true, run: preview, title: "Shows exactly what a fetch will do. Sends no credentials." },
    { id: "run", label: "Fetch", key: "F", icon: "run", run, title: "Real fetch. Asks you to confirm first." },
    { id: "clear", label: "Clear credentials", ghost: true, run: () => { form.clearSecrets(); log.add("info", "Credentials cleared."); flash("Credentials cleared.", "info"); } },
  ]);
  K.bindKeys({ t: test, p: preview, f: run });
  K.paletteFor(spec, [
    { label: `${spec.label}: test connection`, icon: "scan", run: test },
    { label: `${spec.label}: preview what a fetch will do`, icon: "search", run: preview },
    { label: `${spec.label}: fetch (asks to confirm)`, icon: "run", run },
    { label: `${spec.label}: copy the run log`, icon: "document", run: () => { const t = log.text(); if (t) copyText(t, "Run log copied"); } },
    ...(stored && stored.connection() ? [{ label: `${spec.label}: sync the stored connection now`, icon: "clock", run: () => stored.syncNow() }] : []),
  ]);
  log.add("info", `${spec.label} page ready. Credentials you type here are never saved.`);
}

// ================================================================ push
function ruleForm(rule) {
  return `<div class="cx-rule-grid">
    <div class="cx-field"><label for="r-sev">Send findings at or above</label><select id="r-sev" class="cx-select">${L.SEVERITIES.map((s) => `<option${s === rule.min_severity ? " selected" : ""}>${s}</option>`).join("")}</select></div>
    <div class="cx-field"><label for="r-epss">Minimum EPSS <span class="cx-opt">(0 to 1, optional)</span></label><input id="r-epss" type="number" min="0" max="1" step="0.01" value="${rule.min_epss === null ? "" : escapeHtml(rule.min_epss)}" placeholder="0.5"></div>
    <div class="cx-field"><label for="r-max">Most tickets per run</label><input id="r-max" type="number" min="1" max="500" step="1" value="${escapeHtml(rule.max_per_run)}"></div>
    <label class="cx-check"><input type="checkbox" id="r-kev"${rule.kev_only ? " checked" : ""}> <span>Only findings on the CISA KEV list</span></label></div>`;
}

export async function renderPush(container, key) {
  const spec = SPECS[key];
  const page = K.shell(container, spec);
  const $ = (s) => page.querySelector(s);
  $("#cx-body").innerHTML = workLayout();
  $("#cx-main").innerHTML = `<section class="cx-card" aria-labelledby="cx-rule-h"><header class="cx-card-head"><h3 id="cx-rule-h">What to send: the rule</h3><span class="cx-fine">Applies to the scheduled push of a stored connection</span></header>
      <div id="cx-rule-form"></div><p class="cx-msg" id="cx-rule-sentence"></p><div id="cx-rule-out" aria-live="polite"></div>
      <div class="sx-row"><button type="button" class="ui-btn" id="cx-rule-save">Save rule to the stored connection</button><button type="button" class="ui-btn ui-btn-ghost" id="cx-rule-reset">Reset to the saved rule</button><span class="cx-fine" id="cx-rule-note" role="status"></span></div></section>
    <section class="cx-card" aria-labelledby="cx-send-h"><h3 id="cx-send-h">Dry run, then send</h3><p class="ui-muted">A dry run builds every ${escapeHtml(spec.dataKind === "events" ? "event" : "ticket")} and shows it without calling ${escapeHtml(spec.label)}. Sending needs your credentials and asks you to confirm. Both cover every current finding, not only the rule's selection.</p>
      <div id="cx-formhost"></div><div id="cx-actionhost"></div><div id="cx-test-out" aria-live="polite"></div></section>
    <div id="cx-plan-out"></div><div id="cx-payloads"></div><div id="cx-results"></div>
    <section class="cx-card" aria-labelledby="cx-links-h"><header class="cx-card-head"><h3 id="cx-links-h">Linked tickets</h3><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="cx-links-refresh">Refresh</button></header><div id="cx-links">${skeletonPage(2)}</div></section>`;
  const progress = { opened: true, test: null, ran: false };
  const guide = K.guide($("#cx-guide-host"), spec, progress);
  const form = K.credentialForm($("#cx-formhost"), spec);
  const log = K.runLog($("#cx-loghost"), { secrets: () => L.secretValues(spec, form.getValues()) });
  const stored = await K.storedPanel($("#cx-store"), spec, { onChange: (e) => log.add(e.level, e.text) });
  const state = { busy: false, previews: null, plan: null, saved: L.normaliseRule({}), rule: L.normaliseRule({}), admin: true };
  let actions;
  form.form.addEventListener("input", () => { state.previews = null; }); // the payloads were built from the form as it was; editing it means a new dry run

  // ---------- rule editor
  const conn = stored && stored.connection();
  if (conn && conn.config) state.saved = L.normaliseRule(conn.config);
  state.rule = { ...state.saved };
  const drawRule = () => { $("#cx-rule-form").innerHTML = ruleForm(state.rule); wireRule(); sentence(); };
  const readRule = () => L.normaliseRule({ min_severity: $("#r-sev").value, kev_only: $("#r-kev").checked, min_epss: $("#r-epss").value, max_per_run: $("#r-max").value });
  function sentence() {
    const errs = L.validateRule(state.rule);
    $("#cx-rule-sentence").textContent = errs.length ? errs.join(" ") : L.ruleSentence(state.rule);
    $("#cx-rule-sentence").classList.toggle("cx-msg-bad", errs.length > 0);
    const dirty = L.ruleChanged(state.rule, state.saved);
    $("#cx-rule-save").disabled = !conn || !dirty || errs.length > 0;
    $("#cx-rule-reset").disabled = !dirty;
    $("#cx-rule-note").textContent = !conn ? `No stored connection yet: add ${spec.label} in Connections to keep a rule and push on a schedule.` : dirty ? "Unsaved changes" : "Saved";
  }
  const matchPreview = debounce(async () => {
    const errs = L.validateRule(state.rule);
    if (errs.length) { $("#cx-rule-out").innerHTML = ""; return; }
    try {
      const r = await api.pushPreview(L.ruleQuery(state.rule, conn ? conn.id : null));
      $("#cx-rule-out").innerHTML = `<div class="cx-tiles">${[{ label: "Findings in total", value: r.total_findings }, { label: "Match the rule", value: r.matching, tone: r.matching ? "good" : "warn" }, { label: "Already pushed", value: r.already_pushed }, { label: "Would send next run", value: r.would_send, tone: r.would_send ? "good" : "" }].map(K.tileHtml).join("")}</div>
        ${r.sample.length ? `<div data-sample></div>` : `<p class="ui-muted">Nothing matches this rule right now. Loosen the severity, or untick KEV only.</p>`}`;
      if (r.sample.length) K.miniTable($("#cx-rule-out [data-sample]"), { title: "Next ones in line (most urgent first)", columns: [{ key: "id", label: "Finding" }, { key: "title", label: "Title" }, { key: "severity", label: "Severity" }, { key: "epss", label: "EPSS" }, { key: "kev", label: "KEV" }, { key: "asset", label: "Asset" }], rows: r.sample.map((x) => ({ ...x, kev: x.kev ? "Yes" : "No", epss: x.epss === null || x.epss === undefined ? "" : x.epss })), filename: `${spec.key}-rule-sample`, pageSize: 10 });
    } catch (err) {
      $("#cx-rule-out").innerHTML = err.status === 401 || err.status === 403 ? `<p class="ui-muted">Rule previews are for administrators.</p>` : `<p class="cx-msg cx-msg-bad">${escapeHtml(err.message)}</p>`;
    }
  }, 350);
  function wireRule() {
    const onChange = () => { state.rule = readRule(); sentence(); matchPreview(); };
    for (const id of ["#r-sev", "#r-epss", "#r-max", "#r-kev"]) $(id).addEventListener("input", onChange);
  }
  $("#cx-rule-reset").addEventListener("click", () => { state.rule = { ...state.saved }; drawRule(); matchPreview(); });
  $("#cx-rule-save").addEventListener("click", async () => {
    const errs = L.validateRule(state.rule);
    if (errs.length || !conn) return;
    try {
      await api.updateConnection(conn.id, { values: L.ruleToValues(state.rule) });
      state.saved = { ...state.rule };
      log.add("ok", `Rule saved: ${L.ruleSentence(state.rule)}`);
      flash("Rule saved.", "success"); sentence();
    } catch (err) { flash(err.message, "error"); log.add("error", `Rule not saved: ${err.message}`); }
  });
  drawRule(); matchPreview();

  // ---------- dry run and send
  const payloadView = (previews) => {
    const rows = previews.map((p) => ({ ...L.payloadRow(spec.key, p), _p: p }));
    $("#cx-payloads").innerHTML = `<div data-payload></div>`;
    K.miniTable($("#cx-payloads [data-payload]"), { title: `${previews.length} ${spec.dataKind === "events" ? "event" : "ticket"}${previews.length === 1 ? "" : "s"} that would be sent`, columns: L.PAYLOAD_COLUMNS[spec.key].concat([{ key: "_view", label: "Payload" }]), rows,
      filename: `${spec.key}-payloads`, empty: "There are no findings to send yet.",
      cell: (r, c) => (c.key === "_view" ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-payload="${escapeHtml(r.finding_id)}">View JSON</button>` : escapeHtml(r[c.key] ?? "")) });
    $("#cx-payloads").onclick = (e) => {
      const b = e.target.closest("[data-payload]"); if (!b || !b.dataset.payload) return;
      const hit = previews.find((p) => p.finding_id === b.dataset.payload);
      if (hit) modal({ title: `Payload for ${hit.finding_id}`, body: `<pre class="cx-pre">${escapeHtml(JSON.stringify(hit.body, null, 2))}</pre><p class="cx-fine">Exactly what would be sent. It contains no credentials.</p>`, hideConfirm: true, cancelLabel: "Close", wide: true });
    };
  };
  async function dryRun() {
    if (state.busy) return;
    state.busy = true; actions.busy(true, "Building the payloads...");
    log.add("info", "Dry run: building every payload without calling " + spec.label + ".");
    try {
      const r = await api[spec.api.send](L.previewBody(spec, form.getValues()));
      state.previews = r.previews;
      state.plan = L.describePushPlan(spec, form.getValues(), r.previews, null);
      $("#cx-plan-out").innerHTML = K.planHtml(state.plan, { note: state.plan.note });
      payloadView(r.previews);
      log.add("ok", `${r.previews.length} payload(s) built. Nothing was sent. ${r.message}`);
      progress.test = "pass";
    } catch (err) { log.add("error", `Dry run failed: ${err.message}`); $("#cx-test-out").innerHTML = K.explainHtml(spec, err.message); progress.test = "fail"; }
    finally { state.busy = false; actions.busy(false); guide.update(progress); }
  }
  async function send() {
    if (state.busy) return;
    if (!state.previews) await dryRun();
    if (!state.previews) return;
    const v = form.getValues();
    const miss = L.missingFields(spec, v);
    if (miss.length) { form.markMissing(miss); $("#cx-test-out").innerHTML = K.missingHtml(miss); log.add("warn", `Not sent: ${miss.join(", ")} still empty.`); return; }
    if (!state.previews.length) { flash("There are no findings to send.", "info"); return; }
    const ok = await K.confirmRun({ title: `Send to ${spec.label}`, plan: state.plan, label: `Send ${state.previews.length}`, danger: true, ack: `I am authorised to create ${state.previews.length} ${spec.dataKind === "events" ? "event" : "ticket"}${state.previews.length === 1 ? "" : "s"} in ${spec.label}, and I understand this cannot be undone from Quanta.` });
    if (!ok) { log.add("info", "Cancelled before anything was sent."); return; }
    state.busy = true; actions.busy(true, `Sending ${state.previews.length}...`);
    log.add("info", `Sending ${state.previews.length} to ${spec.label}...`);
    const t0 = now();
    try {
      const r = await api[spec.api.send](form.body({ confirm: true }));
      const ms = now() - t0;
      const rows = (r.results || []).map(L.resultRow);
      const s = L.sendSummary(r.results || []);
      $("#cx-results").innerHTML = `<section class="cx-card"><h3>Results</h3><div class="cx-tiles">${[{ label: "Attempted", value: s.total }, { label: spec.dataKind === "events" ? "Sent" : "Created", value: s.created, tone: s.created ? "good" : "" }, { label: "Already existed", value: s.existing }, { label: "Failed", value: s.error, tone: s.error ? "bad" : "" }, { label: "Took", value: L.elapsedLabel(ms), text: true }].map(K.tileHtml).join("")}</div>
        ${s.error ? `<p class="cx-msg cx-msg-bad">${s.error} failed. Quanta retries failed findings on the next run; see the Error column.</p>` : ""}</section><div data-res></div>`;
      K.miniTable($("#cx-results [data-res]"), { title: "Per-finding results", columns: L.RESULT_COLUMNS, rows, filename: `${spec.key}-results` });
      log.add(s.error ? "warn" : "ok", `${r.message} ${s.created} created, ${s.existing} already existed, ${s.error} failed (${L.elapsedLabel(ms)}).`);
      progress.ran = true; form.clearSecrets(); log.add("info", "Credentials cleared from this page.");
      loadLinks();
    } catch (err) { $("#cx-test-out").innerHTML = K.explainHtml(spec, err.message); log.add("error", `Send failed: ${err.message}`); }
    finally { state.busy = false; actions.busy(false); guide.update(progress); }
  }
  actions = K.actionRow($("#cx-actionhost"), [
    { id: "dry", label: "Dry run", key: "P", icon: "search", run: dryRun, title: "Builds every payload; calls nothing" },
    { id: "send", label: "Send", key: "S", icon: "run", ghost: true, run: send, title: "Real send. Asks you to confirm first." },
    { id: "clear", label: "Clear credentials", ghost: true, run: () => { form.clearSecrets(); log.add("info", "Credentials cleared."); flash("Credentials cleared.", "info"); } },
  ]);

  // ---------- linked tickets
  const links = { all: [], filter: "all", q: "" };
  async function loadLinks() {
    const host = $("#cx-links");
    try { links.all = (await api.ticketLinks(spec.system)).links; } catch (err) {
      host.innerHTML = err.status === 401 || err.status === 403 ? `<p class="ui-muted">Linked tickets are for administrators.</p>` : `<p class="cx-msg cx-msg-bad">${escapeHtml(err.message)}</p>`; return;
    }
    drawLinks();
  }
  function drawLinks() {
    const host = $("#cx-links");
    if (!links.all.length) { host.innerHTML = emptyState({ title: "No tickets linked yet", body: `Quanta links a finding to its ${spec.label} ${spec.dataKind === "events" ? "event" : "ticket"} the first time it sends one, and then follows its state.`, iconName: "document" }); return; }
    const st = L.linkStats(links.all);
    const tab = (id, label, n) => `<button type="button" class="cx-pill" data-f="${id}" aria-pressed="${links.filter === id}">${escapeHtml(label)} <span>${n}</span></button>`;
    host.innerHTML = `<div class="cx-pills" role="group" aria-label="Filter by state">${tab("all", "All", st.total)}${["open", "in_progress", "blocked", "resolved", "error"].map((x) => tab(x, L.LINK_LABEL[x], st[x])).join("")}</div><div data-links></div>`;
    host.querySelector(".cx-pills").addEventListener("click", (e) => { const b = e.target.closest("[data-f]"); if (b) { links.filter = b.dataset.f; drawLinks(); } });
    const rows = L.filterLinks(links.all, { state: links.filter }).map((l) => ({ finding_id: l.finding_id, title: l.title || "", ref: l.external_ref || "", state: L.LINK_LABEL[L.linkState(l)], updated: (l.updated_at || "").replace("T", " ").replace("Z", ""), error: l.last_error || "" }));
    K.miniTable(host.querySelector("[data-links]"), { title: "Tickets", columns: [{ key: "finding_id", label: "Finding" }, { key: "title", label: "Title" }, { key: "ref", label: "Ticket" }, { key: "state", label: "State" }, { key: "updated", label: "Updated" }, { key: "error", label: "Last error" }], rows, filename: `${spec.key}-links`, empty: "No tickets in this state.",
      cell: (r, c) => (c.key === "finding_id" ? `<a href="/queue?q=${encodeURIComponent(r.finding_id)}" data-link>${escapeHtml(r.finding_id)}</a>` : escapeHtml(r[c.key] ?? "")) });
  }
  $("#cx-links-refresh").addEventListener("click", loadLinks);
  loadLinks();

  K.bindKeys({ p: dryRun, s: send });
  K.paletteFor(spec, [
    { label: `${spec.label}: dry run (nothing is sent)`, icon: "search", run: dryRun },
    { label: `${spec.label}: send (asks to confirm)`, icon: "run", run: send },
    { label: `${spec.label}: refresh linked tickets`, icon: "document", run: loadLinks },
    { label: `${spec.label}: copy the run log`, icon: "document", run: () => { const t = log.text(); if (t) copyText(t, "Run log copied"); } },
  ]);
  log.add("info", `${spec.label} page ready. A dry run sends nothing.`);
}

// ================================================================ OpenVAS: connect, launch, poll, import
export async function renderScan(container, key) {
  const spec = SPECS[key];
  const page = K.shell(container, spec);
  const $ = (s) => page.querySelector(s);
  $("#cx-body").innerHTML = workLayout();
  $("#cx-main").innerHTML = `<section class="cx-card"><h3>1. Connect</h3><div id="cx-formhost"></div><div id="cx-actionhost"></div><div id="cx-test-out" aria-live="polite"></div></section>
    <section class="cx-card"><h3>2. Launch a scan</h3><div class="cx-callout-warn" role="note">${icon("exception", 16)} Scanning sends real traffic to the targets you name. Only scan hosts you own or are authorised in writing to test.</div>
      <form class="cx-form" id="cx-scan-form" novalidate autocomplete="off"><div class="cx-field"><label for="s-name">Target name</label><input id="s-name" placeholder="Corp LAN"></div>
        <div class="cx-field"><label for="s-hosts">Target hosts <span class="cx-req" aria-hidden="true">*</span></label><textarea id="s-hosts" rows="3" placeholder="10.20.30.0/24&#10;scanme.example.com" aria-describedby="s-hosts-h"></textarea><span class="cx-help" id="s-hosts-h">One per line or comma-separated: an IP, a host name or a CIDR range.</span></div>
        <details class="cx-adv"><summary>Advanced</summary><div class="cx-field"><label for="s-cfg">Scan config ID</label><input id="s-cfg" placeholder="daba56c8-73ec-11df-a475-002264764cea"><span class="cx-help">Defaults to Greenbone's stock "Full and fast".</span></div>
          <div class="cx-field"><label for="s-scn">Scanner ID</label><input id="s-scn" placeholder="08b69003-5fc2-4037-a479-93b440211c73"><span class="cx-help">Defaults to the stock "OpenVAS Default" scanner.</span></div></details>
        <div class="sx-row"><button type="button" class="ui-btn" id="cx-launch">${icon("run", 14)} Launch scan</button><span class="cx-fine" id="cx-launch-note" role="status"></span></div></form><div id="cx-plan-out"></div></section>
    <section class="cx-card"><h3>3. Track it, then import</h3><div class="cx-field"><label for="s-task">GVM task ID</label><input id="s-task" placeholder="filled in after Launch, or paste an existing one" autocomplete="off"></div>
      <div class="cx-progress" id="cx-progress" hidden><div class="cx-progress-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" aria-label="Scan progress"><i></i></div><span id="cx-progress-t" class="cx-fine" role="status"></span></div>
      <div class="sx-row"><button type="button" class="ui-btn ui-btn-ghost" id="cx-status">Check status</button><label class="cx-check"><input type="checkbox" id="s-auto"> <span>Check every 15 s</span></label><button type="button" class="ui-btn" id="cx-import">Import results</button></div></section>
    <div id="cx-results"></div>`;
  const progress = { opened: true, test: null, ran: false };
  const guide = K.guide($("#cx-guide-host"), spec, progress);
  const form = K.credentialForm($("#cx-formhost"), spec);
  const log = K.runLog($("#cx-loghost"), { secrets: () => L.secretValues(spec, form.getValues()) });
  const stored = await K.storedPanel($("#cx-store"), spec, { onChange: (e) => log.add(e.level, e.text) });
  const S = { busy: false, poll: null };
  onCleanup(() => clearInterval(S.poll));
  let actions;

  async function test() {
    if (S.busy) return;
    const v = form.getValues(); const miss = L.missingFields(spec, v);
    if (miss.length) { form.markMissing(miss); $("#cx-test-out").innerHTML = K.missingHtml(miss); return; }
    S.busy = true; actions.busy(true, "Testing...");
    const t0 = now(); log.add("info", "Testing the GMP connection...");
    try {
      const r = await api.openvasTestConnection(form.body({ port: Number(v.port) || 9390 }));
      $("#cx-test-out").innerHTML = K.passHtml(spec, r.message, now() - t0); log.add("ok", r.message); progress.test = "pass";
    } catch (err) { $("#cx-test-out").innerHTML = K.explainHtml(spec, err.message); log.add("error", `Test failed: ${err.message}`); progress.test = "fail"; }
    finally { S.busy = false; actions.busy(false); guide.update(progress); }
  }
  actions = K.actionRow($("#cx-actionhost"), [
    { id: "test", label: "Test connection", key: "T", icon: "scan", run: test },
    { id: "clear", label: "Clear credentials", ghost: true, run: () => { form.clearSecrets(); log.add("info", "Credentials cleared."); } },
  ]);
  const conn = () => ({ ...form.body(), port: Number(form.getValues().port) || 9390 });

  $("#cx-launch").addEventListener("click", async () => {
    if (S.busy) return;
    const hosts = $("#s-hosts").value;
    const targets = hosts.replace(/,/g, "\n").split("\n").map((x) => x.trim()).filter(Boolean);
    const miss = L.missingFields(spec, form.getValues());
    if (miss.length || !targets.length) { if (miss.length) form.markMissing(miss); $("#cx-launch-note").textContent = !targets.length ? "Enter at least one target host." : `Fill in: ${miss.join(", ")}.`; if (!targets.length) $("#s-hosts").focus(); return; }
    $("#cx-launch-note").textContent = "";
    const plan = { headline: `Launch a real authenticated scan of ${targets.length} target${targets.length === 1 ? "" : "s"}`, requests: ["Create a GVM target with these hosts", "Create a task with the chosen scan config and start it", ...targets.slice(0, 8).map((x) => `Target: ${x}`), ...(targets.length > 8 ? [`...and ${targets.length - 8} more`] : [])], writes: "a new target and task in GVM", writesWhat: "scan traffic to the hosts named", target: [], credentials: "Your credentials go to the Quanta server for this request only." };
    $("#cx-plan-out").innerHTML = K.planHtml({ ...plan, will_not: ["Import results (a separate step)", "Run until you confirm"] });
    const ok = await K.confirmRun({ title: "Launch a scan", plan, label: "Launch scan", danger: true, ack: `I own, or am authorised in writing to scan, all ${targets.length} target${targets.length === 1 ? "" : "s"} listed.` });
    if (!ok) { log.add("info", "Scan not launched."); return; }
    S.busy = true; actions.busy(true, "Launching...");
    log.add("info", `Launching a scan of ${targets.length} target(s)...`);
    try {
      const r = await api.openvasScanStart({ ...conn(), target_name: $("#s-name").value.trim(), hosts, scan_config_id: $("#s-cfg").value.trim(), scanner_id: $("#s-scn").value.trim(), confirm: true });
      log.add("ok", r.message);
      if (r.task_id) { $("#s-task").value = r.task_id; flash("Scan launched.", "success"); checkStatus(); }
    } catch (err) { log.add("error", `Launch failed: ${err.message}`); $("#cx-test-out").innerHTML = K.explainHtml(spec, err.message); }
    finally { S.busy = false; actions.busy(false); }
  });

  async function checkStatus() {
    const task = $("#s-task").value.trim();
    if (!task) { flash("Launch a scan first, or paste a GVM task ID.", "error"); return; }
    try {
      const r = await api.openvasScanStatus({ ...conn(), task_id: task });
      const pct = Math.max(0, Math.min(100, Number(r.progress) || 0));
      $("#cx-progress").hidden = false;
      const bar = $(".cx-progress-bar"); bar.setAttribute("aria-valuenow", String(pct)); bar.firstElementChild.style.width = `${pct}%`;
      $("#cx-progress-t").textContent = `${r.status}: ${pct}% complete`;
      log.add("info", `Task ${task}: ${r.status}, ${pct}%.`);
      if (/done|stopped|interrupted/i.test(String(r.status))) { clearInterval(S.poll); S.poll = null; $("#s-auto").checked = false; log.add("ok", `Scan ${r.status}. You can import the results.`); }
    } catch (err) { log.add("error", `Status check failed: ${err.message}`); clearInterval(S.poll); S.poll = null; $("#s-auto").checked = false; }
  }
  $("#cx-status").addEventListener("click", checkStatus);
  $("#s-auto").addEventListener("change", (e) => { clearInterval(S.poll); S.poll = null; if (e.target.checked) { checkStatus(); S.poll = setInterval(checkStatus, 15000); log.add("info", "Checking every 15 seconds. Switch it off or leave the page to stop."); } });
  $("#cx-import").addEventListener("click", async () => {
    if (S.busy) return;
    const task = $("#s-task").value.trim();
    if (!task) { flash("Launch a scan first, or paste a GVM task ID.", "error"); return; }
    const plan = L.describePlan(spec, form.getValues());
    const ok = await K.confirmRun({ title: "Import scan results", plan: { ...plan, headline: `Import the results of task ${task}` }, label: "Import", ack: `I want to read task ${task}'s results into ${spec.writes}.` });
    if (!ok) return;
    S.busy = true; actions.busy(true, "Importing...");
    const t0 = now(); log.add("info", `Importing results of ${task}...`);
    try {
      const r = await api.openvasScanImport({ ...conn(), task_id: task, confirm: true });
      K.resultsView($("#cx-results"), spec, L.summariseFetch(spec, r, now() - t0)); log.add("ok", r.message); progress.ran = true; form.clearSecrets(); log.add("info", "Credentials cleared from this page.");
    } catch (err) { log.add("error", `Import failed: ${err.message}`); $("#cx-test-out").innerHTML = K.explainHtml(spec, err.message); }
    finally { S.busy = false; actions.busy(false); guide.update(progress); }
  });
  K.bindKeys({ t: test });
  K.paletteFor(spec, [{ label: `${spec.label}: test connection`, icon: "scan", run: test }, { label: `${spec.label}: check scan status`, icon: "clock", run: checkStatus }, ...(stored && stored.connection() ? [{ label: `${spec.label}: sync the stored connection now`, icon: "clock", run: () => stored.syncNow() }] : [])]);
  log.add("info", "OpenVAS page ready. Launching a scan always asks first.");
}

// ================================================================ reference pages (CrowdStrike) and the CMDB file import
export async function renderReference(container, key, { extra = null, snippet = "" } = {}) {
  const spec = SPECS[key];
  const page = K.shell(container, spec);
  const $ = (s) => page.querySelector(s);
  $("#cx-store").innerHTML = `<section class="cx-card cx-store-card"><h3>${spec.kind === "file" ? "A file import, not a live sync" : "No dashboard form yet"}</h3><p class="ui-muted">${spec.kind === "file" ? "There is no live CMDB for Quanta to poll, so there is nothing to store or schedule. You bring a file; Quanta matches it." : "This connector is a Python module for now: there is no Test or Fetch button, so no stored connection or schedule either."}</p></section>`;
  const health = $("#cx-health"); if (health) health.innerHTML = chip(spec.kind === "file" ? "File import" : "Reference only", { tone: "neutral" });
  $("#cx-body").innerHTML = `<div id="cx-guide-host"></div><div id="cx-extra"></div>
    <section class="cx-card"><div class="cx-plan-grid"><div><h4>It reads</h4>${spec.reads.map((x) => `<p class="cx-line">${escapeHtml(x)}</p>`).join("")}</div>
      <div><h4>It writes</h4><p><code>${escapeHtml(spec.writes)}</code></p><p class="cx-fine">${escapeHtml(spec.writesWhat)}</p></div><div><h4>What next</h4>${spec.next.map((x) => `<p class="cx-line">${escapeHtml(x)}</p>`).join("")}</div></div></section>
    ${snippet ? `<section class="cx-card"><header class="cx-card-head"><h3>Using it from Python</h3><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="cx-copy-snippet">Copy</button></header><pre class="cx-pre">${escapeHtml(snippet)}</pre><p class="cx-fine">The values are placeholders. Keep real credentials in your own secret store, not in a script.</p></section>` : ""}`;
  K.guide($("#cx-guide-host"), spec, { opened: true, noSteps: true });
  const cs = $("#cx-copy-snippet"); if (cs) cs.addEventListener("click", () => copyText(snippet, "Snippet copied"));
  if (extra) await extra($("#cx-extra"), spec);
  K.paletteFor(spec, snippet ? [{ label: `${spec.label}: copy the Python snippet`, icon: "document", run: () => copyText(snippet, "Snippet copied") }] : []);
}
