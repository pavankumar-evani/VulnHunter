// SOAR as a playbook studio. A playbook is a short list of steps run against an alert. Quanta never acts on your systems itself: a step that changes something sends a
// signed request to an endpoint you own, and only after a second person approves. The studio draws the steps as a canvas, shows the approval gate and which steps sit behind it,
// puts each validation message beside the step it is about, and always starts with a dry run that contacts nothing.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, toast, emptyState, onCleanup, tipAttr, dataAgeBadge, mountDataAge } from "../ui.js";
import { modal, liveBadge, segmented, onSeg, fmtWhen, relTime } from "../sxKit.js";
import { kpiStrip, pageHead, pageActions, autoRefresh, replaceSearch, skeletonPage, tabBar, wireTabBar, copyButton, wireCopy } from "../mxKit.js";
import { copyText } from "../sxKit.js";
import { validatePlaybook, stepGates, playbookSummary, filterRuns, runStats, runTimeline } from "../intelLogic.js";
import { resetHost, failState, confirmBox, askText, pageKeys, barRow, plainMessage } from "../intelKit.js";

export const title = "SOAR Playbooks";

const e = escapeHtml;
const TABS = [["playbooks", "Playbooks"], ["studio", "Studio"], ["runs", "Runs"]];
const STATUS_TONE = { running: "info", "waiting-approval": "warn", completed: "good", failed: "bad", rejected: "neutral", cancelled: "neutral" };
const STEP_TONE = { ok: "good", "dry-run": "neutral", skipped: "neutral", waiting: "warn", approved: "good", rejected: "bad", failed: "bad", cancelled: "neutral" };
const OPS = ["eq", "ne", "in", "gte", "truthy", "falsy"];
const NOTE = "A playbook is a short list of steps run against an alert. Quanta never acts on your systems itself: steps that change something send a signed request to an endpoint you own, and only after a second person approves. Start with a dry run, which contacts nothing.";
const STEP_ICON = { investigate: "search", "enrich-indicators": "search", "add-note": "document", "update-alert": "queue", notify: "bell", "request-approval": "approved", "response-action": "run" };

const OP_WORD = { eq: "is", ne: "is not", in: "is one of", gte: "is at least", truthy: "is set", falsy: "is not set" };
const whenText = (w) => `${w.path} ${OP_WORD[w.op] || w.op}${w.op === "truthy" || w.op === "falsy" ? "" : ` ${Array.isArray(w.value) ? w.value.join(" / ") : w.value}`}`;
const blank = () => ({ id: null, name: "", description: "", trigger: { mode: "manual", min_severity: "High" }, enabled: true, steps: [{ type: "investigate", params: { reputation: false, siem: false } }] });
const fromTemplate = (t) => ({ id: null, name: t.name, description: t.description, trigger: { mode: t.trigger.mode, min_severity: t.trigger.min_severity || "High" }, enabled: true, steps: JSON.parse(JSON.stringify(t.steps)) });
const defaultParams = (t) => (t === "notify" ? { channel: "webhook", text: "" } : t === "response-action" ? { action: "create-ticket", target: "{title}" } : t === "investigate" ? { reputation: false, siem: false } : t === "request-approval" ? { message: "Approve this response?" } : {});

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const qs = new URLSearchParams(window.location.search);
  const S = { tab: TABS.some(([k]) => k === qs.get("tab")) ? qs.get("tab") : "playbooks", run: qs.get("run") ? Number(qs.get("run")) : null, filter: { status: "", playbook: "", dry: "", q: "" }, sel: 0, mode: "idle" };
  let catalog = null; let runs = []; let alertsOpen = []; let alertsAt = 0; let me = ""; let draft = null; let dirty = false;
  const url = () => { const p = new URLSearchParams(); if (S.tab !== "playbooks") p.set("tab", S.tab); if (S.tab === "runs" && S.run) p.set("run", String(S.run)); replaceSearch(p.toString() ? `?${p}` : ""); };

  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "SOAR playbooks", sub: NOTE, rightHtml: '<span id="so-live"></span><span id="so-age"></span><button type="button" class="ui-btn" id="so-new">New playbook</button>' })}
    <div id="so-kpis" class="sx-kpis mx-kpis" hidden></div><div id="so-tabs" class="in-tabbar"></div><div id="so-body">${skeletonPage(4)}</div></div>`;
  const $ = (s) => container.querySelector(s);
  const body = () => $("#so-body");
  const setLive = (m) => { S.mode = m; $("#so-live").innerHTML = liveBadge(m); };

  async function load() {
    const [c, r, m] = await Promise.allSettled([api.soarPlaybooks(), api.soarRuns(), api.authMe()]);
    if (c.status === "rejected") throw c.reason;
    catalog = c.value; runs = r.status === "fulfilled" ? r.value.runs : [];
    me = m.status === "fulfilled" ? ((m.value.user || {}).email || "") : "";
    const a = $("#so-age"); a.innerHTML = dataAgeBadge(Date.now(), { label: "Updated", fresh: 60000, stale: 600000 }); mountDataAge(a);
  }
  function kpis() {
    const st = runStats(runs); const pbs = catalog.playbooks;
    const t = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#so-kpis"), [t("pb", "Playbooks", pbs.length), t("on", "Enabled", pbs.filter((p) => p.enabled).length), t("auto", "Start by themselves", pbs.filter((p) => p.trigger.mode === "on-alert").length, { hint: `At most ${catalog.policy.auto_runs_per_hour} automatic runs an hour.` }),
      t("runs", "Runs", st.total), t("wait", "Waiting for approval", st.waiting, { tone: st.waiting ? "warn" : "good", hint: "A person other than the starter has to decide." }), t("fail", "Failed", st.failed, { tone: st.failed ? "danger" : "good" }),
      t("rate", "Finished successfully", st.successRate === null ? "n/a" : `${Math.round(st.successRate * 100)}%`, { hint: "Completed over completed plus failed. Dry runs are included." })], () => {});
  }
  const paintTabs = () => { $("#so-tabs").innerHTML = tabBar("SOAR sections", TABS.map(([id, label]) => ({ id, label, count: id === "playbooks" ? catalog.playbooks.length : id === "runs" ? runs.length : undefined })), S.tab); };
  function show() { paintTabs(); url(); resetHost($("#so-body")); ({ playbooks, studio, runs: runsTab }[S.tab] || playbooks)(); }

  // ------------------------------------------------------------------ canvas pieces
  const minimap = (p) => `<span class="in-minimap" role="img" aria-label="${p.steps.length} steps">${stepGates(p.steps, catalog).map((g) => `<i class="${g.role === "gate" ? "gate" : g.role === "exposed" ? "exposed" : g.role === "covered" ? "covered" : ""}"></i>`).join("")}</span>`;
  function stepSub(s) {
    const p = s.params || {};
    switch (s.type) {
      case "investigate": return [p.reputation ? "looks up indicators" : "", p.siem ? "searches the SIEM" : ""].filter(Boolean).join(", ") || "local investigation only";
      case "add-note": return p.text || "no text yet";
      case "update-alert": return [p.status ? `status ${p.status}` : "", p.assignee ? `assign ${p.assignee}` : ""].filter(Boolean).join(", ") || "nothing chosen yet";
      case "notify": return `${p.channel || "webhook"}: ${p.text || "no text yet"}`;
      case "request-approval": return p.message || "Approve this response?";
      case "response-action": { const a = catalog.actions[p.action]; return `${a ? a.label : p.action || "choose an action"} on ${p.target || "no target"}`; }
      default: return "";
    }
  }
  function canvasHtml(d, msgs, { sel = -1, status = null } = {}) {
    const gates = stepGates(d.steps, catalog);
    return `<div class="in-canvas" role="list" aria-label="Playbook steps">${d.steps.map((s, i) => {
      const g = gates[i]; const mine = msgs.filter((m) => m.step === i + 1); const lg = status && status[i];
      const cls = ["in-node", g.role === "gate" ? "in-gate" : "", g.role === "exposed" ? "in-exposed" : "", g.role === "covered" ? "in-covered" : "", i === sel ? "in-sel" : ""].join(" ");
      return `<div class="in-node-wrap" role="listitem">${i ? `<div class="in-link${gates[i - 1].role === "gate" || g.role === "gate" ? " in-link-gate" : ""}" aria-hidden="true"></div>` : ""}
        <${status ? "div" : "button"} ${status ? "" : `type="button" data-sel="${i}"`} class="${cls}" style="text-align:left;width:100%;font:inherit;color:inherit" ${i === sel ? 'aria-current="true"' : ""}>
          <div class="in-node-head"><span class="in-node-n">${i + 1}</span><span class="in-node-title">${e(catalog.step_types[s.type] || s.type)}</span>
            ${g.role === "gate" ? chip("approval gate", { tone: "warn" }) : g.role === "covered" ? chip("changes your environment, behind the gate", { tone: "good" }) : g.role === "exposed" ? chip("changes your environment, no gate", { tone: "bad" }) : ""}${s.when ? chip(`only if ${whenText(s.when)}`, { tone: "neutral" }) : ""}${lg ? chip(lg.status, { tone: STEP_TONE[lg.status] || "neutral" }) : ""}</div>
          <div class="in-node-sub">${e(stepSub(s))}</div>${lg && lg.detail ? `<div class="in-node-sub"><em>${e(lg.detail)}</em></div>` : ""}</${status ? "div" : "button"}>
        ${mine.length ? `<ul class="in-msgs" role="alert">${mine.map((m) => `<li class="in-msg in-msg-${m.level}">${e(m.text)}</li>`).join("")}</ul>` : ""}</div>`;
    }).join("")}</div>`;
  }

  // ------------------------------------------------------------------ playbooks
  function playbooks() {
    const pbs = catalog.playbooks;
    body().innerHTML = `<div class="in-page">${pbs.length ? `<div class="in-cards">${pbs.map((p) => { const sm = playbookSummary(p, catalog); const last = runs.find((r) => r.playbook_id === p.id); return `<div class="in-card in-pbcard"><h4>${e(p.name)} ${p.enabled ? "" : chip("off")}</h4><p class="ui-muted">${e(p.description || "No description.")}</p>
        <div class="in-chips">${chip(p.trigger.mode === "manual" ? "Started by a person" : `Automatic, ${p.trigger.min_severity} and above`, { tone: p.trigger.mode === "manual" ? "neutral" : "accent" })}${chip(`${sm.steps} step${sm.steps === 1 ? "" : "s"}`)}${sm.gates ? chip(`${sm.gates} approval gate${sm.gates === 1 ? "" : "s"}`, { tone: "warn" }) : ""}${sm.exposed ? chip(`${sm.exposed} ungated change`, { tone: "bad" }) : ""}</div>
        ${minimap(p)}<p class="ui-muted">${last ? `Last run ${e(relTime(last.started_at))}: ${e(last.status)}${last.dry_run ? " (dry run)" : ""}` : "Never run."}</p>
        <div class="in-card-foot"><button type="button" class="ui-btn sx-btn-sm" data-run="${p.id}">Run on an alert</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-edit="${p.id}">Open in studio</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-del="${p.id}">Delete</button></div></div>`; }).join("")}</div>`
      : emptyState({ title: "No playbooks yet", body: "Start from a template below, or build one in the studio. Every new playbook is run as a dry run first.", actionLabel: "Open the studio", actionHref: "/soar?tab=studio", iconName: "rules" })}
      <h3>Start from a template</h3><div class="in-cards">${catalog.templates.map((t, i) => `<div class="in-card"><h4>${e(t.name)}</h4><p>${e(t.description)}</p><div class="in-chips">${t.steps.map((s) => chip(s.type)).join("")}</div><div class="in-card-foot"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-tpl="${i}">Use this template</button></div></div>`).join("")}</div>
      <p class="in-note">Limits set by policy: at most ${catalog.policy.max_steps} steps; ${catalog.policy.require_second_person ? "a different person must approve" : "the starter may approve"}; ${catalog.policy.auto_runs_per_hour} automatic runs an hour. Add a "Response endpoint" and a "Notification webhook" on <a href="/connections" data-link>Connections</a> for steps that reach your systems.</p></div>`;
    body().querySelectorAll("[data-tpl]").forEach((b) => b.addEventListener("click", () => openStudio(fromTemplate(catalog.templates[Number(b.dataset.tpl)]))));
    body().querySelectorAll("[data-edit]").forEach((b) => b.addEventListener("click", () => openStudio(JSON.parse(JSON.stringify(catalog.playbooks.find((p) => p.id === Number(b.dataset.edit)))))));
    body().querySelectorAll("[data-run]").forEach((b) => b.addEventListener("click", () => startRun(catalog.playbooks.find((p) => p.id === Number(b.dataset.run)))));
    body().querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async () => {
      const p = catalog.playbooks.find((x) => x.id === Number(b.dataset.del));
      if (!(await confirmBox({ title: `Delete "${p.name}"`, confirmLabel: "Delete playbook", danger: true, body: "<p>Its past runs stay in the run history. This cannot be undone.</p>" }))) return;
      try { await api.soarDelete(p.id); toast("Playbook deleted.", { tone: "good" }); await refresh(); } catch (er) { toast(er.message, { tone: "bad" }); }
    }));
  }
  function openStudio(d) { draft = d; dirty = false; S.sel = 0; S.tab = "studio"; show(); }

  // ------------------------------------------------------------------ running
  // The alert list can be slow on a large estate (it is scored against the live queue), so it is read only when someone starts a run, and kept for a minute.
  async function openAlerts() {
    if (alertsAt && Date.now() - alertsAt < 60000) return alertsOpen;
    const r = await api.socAlerts(); alertsOpen = r.alerts.filter((a) => a.status !== "closed"); alertsAt = Date.now(); return alertsOpen;
  }
  async function startRun(pb) {
    try { await openAlerts(); } catch (er) { toast(`The alerts could not be loaded: ${er.message}`, { tone: "bad" }); return; }
    if (!alertsOpen.length) { toast("There is no open alert to run it on. Alerts arrive from your SIEM or XDR.", { tone: "warn", href: "/soc" }); return; }
    const r = await modal({ title: `Run "${pb.name}"`, confirmLabel: "Start", description: "A dry run shows what would happen and contacts nothing.",
      body: `<label class="in-field"><span>Alert</span><select id="rn-a" class="sx-field">${alertsOpen.map((a) => `<option value="${a.id}">#${a.id} ${e(a.title)} (${e(a.asset || "no host")})</option>`).join("")}</select></label>
        <label class="in-seg-wrap"><input type="checkbox" id="rn-d" checked> Dry run: contact nothing, change nothing</label>`, collect: (root) => ({ alert_id: Number(root.querySelector("#rn-a").value), dry_run: root.querySelector("#rn-d").checked }) });
    if (!r) return;
    try {
      if (!r.dry_run) {
        const pre = await api.soarRun(pb.id, r);
        if (!(await confirmBox({ title: "Start a real run", confirmLabel: "Start for real", danger: true, body: `<p>${e(plainMessage(pre.message))}</p><p>Steps:</p><pre>${e(pre.steps.map((s) => s.type).join("\n"))}</pre>` }))) return;
        r.confirm = true;
      }
      const run = await api.soarRun(pb.id, r);
      toast(`Run ${run.id} ${run.status}.`, { tone: run.status === "failed" ? "bad" : "good" });
      S.tab = "runs"; S.run = run.id; await refresh();
    } catch (er) { toast(er.message, { tone: "bad" }); }
  }

  // ------------------------------------------------------------------ studio
  function paramFields(s, i) {
    const p = s.params; const actions = Object.entries(catalog.actions).filter(([, v]) => v.allowed);
    const inp = (k, label, ph = "") => `<label class="in-field"><span>${label}</span><input class="sx-field" data-p="${k}" value="${e(Array.isArray(p[k]) ? p[k].join(", ") : p[k] || "")}" placeholder="${e(ph)}"></label>`;
    switch (s.type) {
      case "investigate": return `<label class="in-seg-wrap"><input type="checkbox" data-pc="reputation"${p.reputation ? " checked" : ""}> Look up indicators (looks outside Quanta)</label><label class="in-seg-wrap"><input type="checkbox" data-pc="siem"${p.siem ? " checked" : ""}> Search the SIEM (looks outside Quanta)</label>`;
      case "add-note": return inp("text", "Note", "Quanta recommends {verdict}");
      case "update-alert": return `<label class="in-field"><span>Status</span><select class="sx-field" data-p="status" data-rebuild><option value="">(leave)</option><option${p.status === "investigating" ? " selected" : ""}>investigating</option></select></label>${inp("assignee", "Assign to", "name@company.com")}`;
      case "notify": return `<label class="in-field"><span>Channel</span><select class="sx-field" data-p="channel" data-rebuild><option${p.channel === "webhook" ? " selected" : ""}>webhook</option><option${p.channel === "email" ? " selected" : ""}>email</option></select></label>${p.channel === "email" ? inp("to", "To (comma separated)", "soc@company.com") : ""}${inp("text", "Message", "{severity} alert on {asset}: {title}")}`;
      case "request-approval": return inp("message", "Question for the approver", "Isolate {asset}?");
      case "response-action": return `<label class="in-field"><span>Action</span><select class="sx-field" data-p="action" data-rebuild>${actions.map(([k, v]) => `<option value="${k}"${p.action === k ? " selected" : ""}>${e(v.label)}${v.destructive ? " (needs approval)" : ""}</option>`).join("")}</select></label>${inp("target", "Target", "{asset}, {user}, {first_ip}")}${inp("reason", "Reason (sent with the request)")}`;
      default: return '<p class="ui-muted">This step has no settings.</p>';
    }
  }
  function studio() {
    resetHost($("#so-body"));
    if (!draft) draft = blank();
    const d = draft;
    const check = () => validatePlaybook(d, catalog);
    const msgsHtml = (v) => `<div class="in-valid" role="status" aria-live="polite">${v.valid ? chip("Ready to save", { tone: "good" }) : chip(`${v.errors} problem${v.errors === 1 ? "" : "s"} to fix`, { tone: "bad" })}${v.warnings ? chip(`${v.warnings} warning${v.warnings === 1 ? "" : "s"}`, { tone: "warn" }) : ""}</div>`;
    const paintCanvas = () => { const v = check(); $("#st-canvas").innerHTML = canvasHtml(d, v.messages, { sel: S.sel }); $("#st-valid").innerHTML = msgsHtml(v) + (v.messages.filter((m) => m.step === null).map((m) => `<p class="in-msg in-msg-${m.level}">${e(m.text)}</p>`).join("")); $("#st-save").disabled = !v.valid; };
    const paintInspector = () => {
      const s = d.steps[S.sel];
      $("#st-insp").innerHTML = s ? `<h3>Step ${S.sel + 1}: ${e(catalog.step_types[s.type] || s.type)}</h3><div class="in-page">${paramFields(s, S.sel)}
        <details ${s.when ? "open" : ""}><summary>Run this step only if</summary><div class="in-toolbar"><input class="sx-field" data-wp value="${e(s.when ? s.when.path : "")}" placeholder="investigation.verdict" aria-label="Condition path"><select class="sx-field" data-wo aria-label="Operator"><option value="">(always)</option>${OPS.map((o) => `<option${s.when && s.when.op === o ? " selected" : ""}>${o}</option>`).join("")}</select><input class="sx-field" data-wv value="${s.when && s.when.value != null ? e(String(s.when.value)) : ""}" placeholder="value" aria-label="Condition value"></div></details>
        <div class="in-actions"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-mv="-1" ${S.sel === 0 ? "disabled" : ""}>Move up</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-mv="1" ${S.sel === d.steps.length - 1 ? "disabled" : ""}>Move down</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-rm>Remove step</button></div></div>` : emptyState({ title: "No step selected", body: "Add a step from the palette.", iconName: "rules" });
    };
    body().innerHTML = `<div class="in-studio"><div class="in-page"><div class="in-panel in-page"><div class="in-toolbar"><label class="in-field in-grow"><span>Name</span><input class="sx-field" id="st-name" value="${e(d.name)}" maxlength="120"></label>
          <label class="in-field"><span>Starts</span><select class="sx-field" id="st-mode"><option value="manual"${d.trigger.mode === "manual" ? " selected" : ""}>when a person starts it</option><option value="on-alert"${d.trigger.mode === "on-alert" ? " selected" : ""}>automatically on new alerts</option></select></label>
          ${d.trigger.mode === "on-alert" ? `<label class="in-field"><span>At or above</span><select class="sx-field" id="st-sev">${["Medium", "High", "Critical"].map((s) => `<option${d.trigger.min_severity === s ? " selected" : ""}>${s}</option>`).join("")}</select></label>` : ""}
          <label class="in-seg-wrap"><input type="checkbox" id="st-en" ${d.enabled ? "checked" : ""}> Enabled</label></div>
        <label class="in-field"><span>Description</span><input class="sx-field" id="st-desc" value="${e(d.description || "")}" maxlength="500"></label>
        ${d.trigger.mode === "on-alert" ? '<p class="in-note">An automatic playbook may only investigate locally, add notes, mark an alert investigating, notify, and open tickets. Looking outside Quanta or changing your environment is always started by a person.</p>' : ""}</div>
        <div id="st-valid"></div><div id="st-canvas"></div>
        <div class="in-panel"><h3>Add a step</h3><div class="in-actions">${Object.entries(catalog.step_types).map(([k, v]) => `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-add="${k}">${e(v)}</button>`).join("")}</div></div></div>
      <aside class="in-page in-sticky"><div class="in-panel" id="st-insp"></div><div class="in-panel in-page"><div class="in-actions"><button type="button" class="ui-btn" id="st-save">${d.id ? "Save changes" : "Save playbook"}</button>${d.id ? '<button type="button" class="ui-btn ui-btn-ghost" id="st-test">Dry run on an alert</button>' : ""}<button type="button" class="ui-btn ui-btn-ghost" id="st-discard">Discard</button></div>
        <p class="in-note">${d.id ? "Saved playbooks can be run from here as a dry run." : "Save the playbook first, then run it as a dry run."} The server checks these rules again when you save.</p></div></aside></div>`;
    paintCanvas(); paintInspector();
    const root = body();
    const touch = () => { dirty = true; paintCanvas(); };
    $("#st-name").addEventListener("input", (ev) => { d.name = ev.target.value; touch(); }); $("#st-desc").addEventListener("input", (ev) => { d.description = ev.target.value; dirty = true; });
    $("#st-mode").addEventListener("change", (ev) => { d.trigger.mode = ev.target.value; dirty = true; studio(); }); const sv = $("#st-sev"); if (sv) sv.addEventListener("change", (ev) => { d.trigger.min_severity = ev.target.value; dirty = true; });
    $("#st-en").addEventListener("change", (ev) => { d.enabled = ev.target.checked; dirty = true; });
    root.addEventListener("click", (ev) => {
      const sel = ev.target.closest("[data-sel]"); if (sel) { S.sel = Number(sel.dataset.sel); paintCanvas(); paintInspector(); return; }
      const add = ev.target.closest("[data-add]"); if (add) { d.steps.splice(S.sel + 1, 0, { type: add.dataset.add, params: defaultParams(add.dataset.add) }); S.sel = Math.min(S.sel + 1, d.steps.length - 1); dirty = true; paintCanvas(); paintInspector(); return; }
      const mv = ev.target.closest("[data-mv]"); if (mv) { const j = S.sel + Number(mv.dataset.mv); if (j >= 0 && j < d.steps.length) { [d.steps[S.sel], d.steps[j]] = [d.steps[j], d.steps[S.sel]]; S.sel = j; dirty = true; paintCanvas(); paintInspector(); } return; }
      if (ev.target.closest("[data-rm]")) { d.steps.splice(S.sel, 1); S.sel = Math.max(0, Math.min(S.sel, d.steps.length - 1)); dirty = true; paintCanvas(); paintInspector(); }
    });
    const insp = $("#st-insp");
    const setP = (el) => { const s = d.steps[S.sel]; if (!s) return; if (el.dataset.p) s.params[el.dataset.p] = el.dataset.p === "to" ? el.value.split(",").map((x) => x.trim()).filter(Boolean) : el.value; if (el.dataset.pc) s.params[el.dataset.pc] = el.checked; };
    const setWhen = () => { const s = d.steps[S.sel]; const path = insp.querySelector("[data-wp]").value.trim(); const op = insp.querySelector("[data-wo]").value; const val = insp.querySelector("[data-wv]").value; if (path && op) s.when = { path, op, value: op === "in" ? val.split(",").map((x) => x.trim()) : val === "true" ? true : val === "false" ? false : val }; else delete s.when; };
    insp.addEventListener("input", (ev) => { if (ev.target.matches("[data-p],[data-pc]")) setP(ev.target); else if (ev.target.matches("[data-wp],[data-wv]")) setWhen(); else return; touch(); });
    insp.addEventListener("change", (ev) => { if (ev.target.matches("[data-pc]")) { setP(ev.target); touch(); } if (ev.target.matches("[data-wo]")) { setWhen(); touch(); } if (ev.target.matches("[data-rebuild]")) { setP(ev.target); touch(); paintInspector(); } });
    $("#st-discard").addEventListener("click", async () => { if (dirty && !(await confirmBox({ title: "Discard changes", confirmLabel: "Discard", danger: true, body: "<p>The edits to this playbook have not been saved.</p>" }))) return; draft = null; dirty = false; S.tab = "playbooks"; show(); });
    $("#st-save").addEventListener("click", async () => {
      const v = check(); if (!v.valid) return;
      const trig = d.trigger.mode === "on-alert" ? { mode: "on-alert", min_severity: d.trigger.min_severity } : { mode: "manual" };
      const payload = { name: d.name, description: d.description, trigger: trig, steps: d.steps, enabled: d.enabled };
      try { const saved = d.id ? await api.soarUpdate(d.id, payload) : await api.soarAdd(payload); toast("Playbook saved.", { tone: "good" }); draft = JSON.parse(JSON.stringify(saved && saved.id ? saved : { ...d, ...payload })); dirty = false; await refresh(); } catch (er) { toast(er.message, { tone: "bad" }); }
    });
    const tst = $("#st-test"); if (tst) tst.addEventListener("click", () => startRun(catalog.playbooks.find((p) => p.id === d.id) || d));
  }

  // ------------------------------------------------------------------ runs
  function runsTab() {
    resetHost($("#so-body"));
    const open = S.run && runs.find((r) => r.id === S.run);
    if (open) return runDetail(open);
    const f = S.filter; const list = filterRuns(runs, f); const st = runStats(runs);
    body().innerHTML = `<div class="in-page"><div class="in-toolbar" role="search"><input type="search" class="sx-field" id="rn-q" placeholder="Search playbook, person, run or alert number" value="${e(f.q)}" aria-label="Search runs">
        <select class="sx-field" id="rn-s" aria-label="Status"><option value="">Any status</option>${Object.keys(STATUS_TONE).map((x) => `<option${f.status === x ? " selected" : ""}>${x}</option>`).join("")}</select>
        <select class="sx-field" id="rn-p" aria-label="Playbook"><option value="">Any playbook</option>${catalog.playbooks.map((p) => `<option value="${p.id}"${String(f.playbook) === String(p.id) ? " selected" : ""}>${e(p.name)}</option>`).join("")}</select>
        ${segmented("Kind", [{ id: "", label: "All", count: st.total }, { id: "dry", label: "Dry", count: st.dry }, { id: "real", label: "Real", count: st.total - st.dry }], f.dry)}<span class="ui-muted mx-count" role="status" aria-live="polite">${list.length} of ${runs.length}</span></div>
      ${list.length ? `<div class="ui-table-wrap"><table class="in-table"><caption class="in-sr-only">Playbook runs</caption><thead><tr><th>Run</th><th>Playbook</th><th>Alert</th><th>Status</th><th>Started</th><th>By</th></tr></thead><tbody>${list.map((r) => `<tr><td><button type="button" class="in-tok" data-open="${r.id}">#${r.id}</button> ${r.dry_run ? chip("dry") : ""}</td><td>${e(r.playbook_name)}</td><td><a href="/soc?q=${encodeURIComponent(`#${r.alert_id}`)}" data-link>#${r.alert_id}</a></td><td>${chip(r.status, { tone: STATUS_TONE[r.status] || "neutral" })}</td><td>${e(relTime(r.started_at))}</td><td>${e(r.started_by)}</td></tr>`).join("")}</tbody></table></div>`
        : emptyState({ title: runs.length ? "No run matches" : "No runs yet", body: runs.length ? "Loosen a filter." : "Run a playbook on an open alert. A dry run is the safe place to start.", actionLabel: runs.length ? "" : "Pick a playbook", actionHref: "/soar", iconName: "run" })}</div>`;
    const redo = debounce2(() => runsTab(), 200);
    $("#rn-q").addEventListener("input", (ev) => { f.q = ev.target.value; redo(); }); $("#rn-s").addEventListener("change", (ev) => { f.status = ev.target.value; runsTab(); }); $("#rn-p").addEventListener("change", (ev) => { f.playbook = ev.target.value; runsTab(); });
    onSeg(body(), (id) => { f.dry = id; runsTab(); });
    body().querySelectorAll("[data-open]").forEach((b) => b.addEventListener("click", () => { S.run = Number(b.dataset.open); show(); }));
  }
  function debounce2(fn, ms) { let t; return () => { clearTimeout(t); t = setTimeout(() => { const el = document.activeElement; const pos = el && el.selectionStart; fn(); const q = $("#rn-q"); if (q && el && el.id === "rn-q") { q.focus(); try { q.setSelectionRange(pos, pos); } catch { /* not a text field */ } } }, ms); }; }

  function runDetail(r) {
    const pb = catalog.playbooks.find((p) => p.id === r.playbook_id);
    const waiting = r.status === "waiting-approval"; const tl = runTimeline(r);
    const status = {}; for (const l of r.log) status[l.step - 1] = l;
    const pending = waiting ? (r.next_step || r.log.length + 1) - 1 : -1; if (pending >= 0 && !status[pending]) status[pending] = { status: "waiting", detail: (r.context.pending || {}).message || "Waiting for approval" };
    const dur = r.finished_at ? Math.max(0, Math.round((Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000)) : null;
    body().innerHTML = `<div class="in-page"><p><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="rd-back">&larr; All runs</button></p>
      <div class="in-row"><h3 style="margin:0">${e(r.playbook_name)}</h3>${chip(r.status, { tone: STATUS_TONE[r.status] || "neutral" })}${r.dry_run ? chip("dry run: nothing was contacted") : chip("real run", { tone: "warn" })}<span class="in-spacer"></span>${copyButton(`run-${r.id}`, "Copy run id")}</div>
      ${waiting ? `<div class="in-callout warn" role="alert"><strong>Waiting for approval.</strong> ${e((r.context.pending || {}).message || "")} ${r.started_by === me ? "<br>You started this run, so someone else has to approve it." : ""}
        <div class="in-actions" style="margin-top:8px">${r.started_by === me ? "" : '<button type="button" class="ui-btn" id="rd-ok">Approve</button><button type="button" class="ui-btn ui-btn-ghost" id="rd-no">Reject</button>'}<button type="button" class="ui-btn ui-btn-ghost" id="rd-cancel">Cancel run</button></div></div>` : ""}
      <div class="in-cols in-cols-2"><div class="in-page"><h3>Steps</h3>${pb ? canvasHtml({ steps: pb.steps }, [], { status }) : '<p class="ui-muted">The playbook was deleted, so only the log is available.</p>'}</div>
        <div class="in-page"><div class="in-panel"><h3>Result timeline</h3>${tl.length ? `<ol class="in-timeline">${tl.map((t) => `<li class="in-tl in-tl-${t.tone}"><strong>${t.step}. ${e(t.type)}</strong> ${chip(t.status, { tone: STEP_TONE[t.status] || "neutral" })}<time datetime="${e(t.at)}">${t.offsetSeconds != null ? `+${t.offsetSeconds}s` : e(fmtWhen(t.at))}</time><div>${e(t.detail)}</div></li>`).join("")}</ol>` : '<p class="ui-muted">Nothing has run yet.</p>'}</div>
          <div class="in-panel"><dl class="in-kv"><dt>Alert</dt><dd><a href="/soc?q=${encodeURIComponent(`#${r.alert_id}`)}" data-link>#${r.alert_id}</a></dd><dt>Started by</dt><dd>${e(r.started_by)}</dd><dt>Started</dt><dd>${e(fmtWhen(r.started_at))}</dd><dt>Finished</dt><dd>${r.finished_at ? `${e(fmtWhen(r.finished_at))} (${dur}s)` : "not yet"}</dd></dl></div></div></div></div>`;
    $("#rd-back").addEventListener("click", () => { S.run = null; show(); }); wireCopy(body(), (t) => copyText(t, "Copied"));
    const act = (fn, msg) => async () => { try { await fn(); toast(msg, { tone: "good" }); await refresh(); } catch (er) { toast(er.message, { tone: "bad" }); } };
    const ok = $("#rd-ok"), no = $("#rd-no"), cn = $("#rd-cancel");
    if (ok) ok.addEventListener("click", async () => { if (await confirmBox({ title: "Approve this step", confirmLabel: "Approve", body: `<p>${e((r.context.pending || {}).message || "")}</p><p class="ui-muted">Approving lets the run send the signed request that follows.</p>` })) act(() => api.soarApprove(r.id), "Approved.")(); });
    if (no) no.addEventListener("click", async () => { const why = await askText({ title: "Reject this run", label: "Why? (optional)", confirmLabel: "Reject" }); if (why !== null) act(() => api.soarReject(r.id, { reason: why }), "Rejected.")(); });
    if (cn) cn.addEventListener("click", async () => { if (await confirmBox({ title: "Cancel this run", confirmLabel: "Cancel run", danger: true, body: "<p>Steps that have not run will not run.</p>" })) act(() => api.soarCancel(r.id), "Cancelled.")(); });
  }

  async function refresh() { try { await load(); } catch (er) { if (alive) body().innerHTML = failState(er, "SOAR could not be loaded"); return; } if (!alive) return; kpis(); show(); }
  wireTabBar($("#so-tabs"), (id) => { S.tab = id; if (id !== "runs") S.run = null; show(); });
  $("#so-new").addEventListener("click", () => openStudio(blank()));
  pageActions([{ label: "SOAR: new playbook", run: () => openStudio(blank()) }, ...TABS.map(([id, l]) => ({ label: `SOAR: ${l}`, run: () => { S.tab = id; show(); } }))]);
  pageKeys({ n: () => openStudio(blank()), 1: () => { S.tab = "playbooks"; show(); }, 2: () => { S.tab = "studio"; show(); }, 3: () => { S.tab = "runs"; show(); } });
  autoRefresh(async () => { const a = document.activeElement; if (S.tab === "studio" || (a && body().contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) || document.querySelector(".sx-modal-root")) return; try { await load(); if (alive) { kpis(); show(); } } catch { /* keep the last view */ } }, { every: 20000, onMode: setLive });
  await refresh();
}
