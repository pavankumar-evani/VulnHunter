// The one connector experience: every connector page (pull, push, scan engine, reference, file import) is assembled from these parts so they look and behave alike.
//   header with connection health, last sync and data age  ->  verification badge  ->  guided steps (what you need, where to find it, what to grant)
//   ->  credential form  ->  Test / Preview / Run action row  ->  live run log  ->  results with drill-down tables.
// Credentials live only in the form's password inputs: never in storage, the address bar, the run log or the DOM after a run; cleared on a run and on leaving.
// Sits on ui.js / sxKit.js / mxKit.js and adds nothing to the global kit. Every value written into markup is escaped here.
import { api } from "./api.js";
import { escapeHtml, flash } from "./dom.js";
import { icon } from "./icons.js";
import { chip, onCleanup, dataAgeBadge, mountDataAge, emptyState } from "./ui.js";
import { modal, modalOpen, copyText, downloadText } from "./sxKit.js";
import { pageActions, skeletonPage, readJson, writeJson } from "./mxKit.js";
import { connectionHealth, nextRun, HEALTH_LABEL, HEALTH_TONE } from "./moduleLogic.js";
import { toCsv, ageLabel } from "./tableMath.js";
import * as L from "./connectorLogic.js";
import { VERIFICATION } from "./connectorSpecs.js";

const reduced = () => typeof window !== "undefined" && window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
export const el = (root, sel) => root.querySelector(sel);
const li = (items) => `<ul class="cx-list">${items.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>`;
const oli = (items) => `<ol class="cx-list cx-olist">${items.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ol>`;

// ---------------------------------------------------------------- shell
export function verifyBadge(spec) {
  return `<details class="cx-verify"><summary>${chip(VERIFICATION.badge, { tone: "warn" })}<span class="cx-verify-line">Built against ${escapeHtml(spec.vendor)}'s public API, unit-tested against fakes, never run against a live account.</span></summary>
    <p>${escapeHtml(VERIFICATION.statement)}</p><p>${escapeHtml(spec.limits)}</p></details>`;
}

export function shell(container, spec, { sub, rightExtra = "" } = {}) {
  container.innerHTML = `<div class="sx-page mx-page cx-page" data-connector="${escapeHtml(spec.key)}">
    <div class="sx-head"><div><h2>${escapeHtml(spec.label)}</h2><p>${escapeHtml(sub || spec.summary)}</p></div>
      <div class="sx-row cx-head-right"><span id="cx-health"></span><span id="cx-age"></span>${rightExtra}<a class="ui-btn ui-btn-ghost sx-btn-sm" href="/adaptors" data-link>${icon("adaptor", 14)} All connectors</a></div></div>
    ${verifyBadge(spec)}
    <div id="cx-store" class="cx-store" aria-live="polite">${skeletonPage(2)}</div>
    <div id="cx-body"></div></div>`;
  return container.querySelector(".cx-page");
}

// ---------------------------------------------------------------- guided steps
function stepperHtml(states, kind) {
  return `<ol class="cx-steps" aria-label="Steps to connect">${L.stepsFor(kind).map((s, i) => `<li class="cx-step cx-step-${states[s.id]}"${states[s.id] === "current" || states[s.id] === "failed" ? ' aria-current="step"' : ""}>
    <span class="cx-step-n" aria-hidden="true">${states[s.id] === "done" ? "&#10003;" : i + 1}</span><span class="cx-step-l">${escapeHtml(s.label)}<span class="ui-sr"> (${states[s.id]})</span></span></li>`).join("")}</ol>`;
}
export function guide(host, spec, progress) {
  const open = readJson("quanta.connectors.guide", {})[spec.key] !== false;
  host.innerHTML = `<section class="cx-card cx-guide" aria-labelledby="cx-guide-h"><header class="cx-card-head"><h3 id="cx-guide-h">Connect ${escapeHtml(spec.label)}</h3>
      <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="cx-guide-toggle" aria-expanded="${open}" aria-controls="cx-guide-body">${open ? "Hide the guide" : "Show the guide"}</button></header>
    ${progress.noSteps ? "" : `<div id="cx-stepper">${stepperHtml(L.stepStates(progress, spec.kind), spec.kind)}</div>`}
    <div id="cx-guide-body" class="cx-guide-grid"${open ? "" : " hidden"}>
      <div><h4>What you need</h4>${li(spec.needs)}</div>
      <div><h4>Where to find it</h4>${oli(spec.where)}</div>
      <div><h4>${spec.kind === "push" ? "What to grant (least privilege)" : spec.kind === "scan" ? "What to grant" : "What to grant (read-only)"}</h4>${li(spec.grant)}<p class="cx-fine">${escapeHtml(NO_WRITE_NOTE(spec))}</p></div></div></section>`;
  const toggle = el(host, "#cx-guide-toggle");
  toggle.addEventListener("click", () => {
    const body = el(host, "#cx-guide-body");
    const nowOpen = body.hidden;
    body.hidden = !nowOpen;
    toggle.setAttribute("aria-expanded", String(nowOpen));
    toggle.textContent = nowOpen ? "Hide the guide" : "Show the guide";
    writeJson("quanta.connectors.guide", { ...readJson("quanta.connectors.guide", {}), [spec.key]: nowOpen });
  });
  return { update(p) { const s = el(host, "#cx-stepper"); if (s) s.innerHTML = stepperHtml(L.stepStates(p, spec.kind), spec.kind); } };
}
const NO_WRITE_NOTE = (spec) => (spec.kind === "push" ? "Quanta writes tickets or events only when you confirm a send." : spec.kind === "scan" ? "Test and Import are read-only; launching a scan sends real traffic and always asks first." : "Nothing here changes data in the source system.");

// ---------------------------------------------------------------- stored connection: health, last sync, data age, cadence
export async function storedPanel(host, spec, { onChange } = {}) {
  let alive = true, timer = null;
  onCleanup(() => { alive = false; clearTimeout(timer); });
  const head = el(document, "#cx-health"), age = el(document, "#cx-age");
  async function load() {
    try { return { data: await api.connections(), denied: false }; } catch (err) { return { data: null, denied: err.status === 401 || err.status === 403, error: err }; }
  }
  async function draw() {
    const { data, denied, error } = await load();
    if (!alive) return null;
    if (!data) {
      if (head) head.innerHTML = chip(denied ? "Sign in as an administrator" : "Health unavailable", { tone: "neutral" });
      host.innerHTML = `<section class="cx-card cx-store-card"><h3>Stored connection</h3><p class="ui-muted">${denied ? "Stored connections and scheduling are for administrators. You can still read this page; the Test and Run buttons need an administrator account." : `Could not load stored connections: ${escapeHtml(error.message)}`}</p></section>`;
      return null;
    }
    const mine = spec.connType ? L.connectionsOfType(data.connections, spec.connType) : [];
    const c = mine[0] || null;
    if (!c) {
      if (head) head.innerHTML = chip("No stored connection", { tone: "neutral" });
      if (age) age.innerHTML = "";
      host.innerHTML = `<section class="cx-card cx-store-card"><h3>Stored connection</h3>
        <p class="ui-muted">${spec.connType ? `This page runs on credentials you type for one request, and keeps nothing. To pull on a schedule, store the credentials encrypted on the server: open <a href="/connections" data-link>Connections</a> and add <strong>${escapeHtml(spec.label)}</strong>.${data.encryption_available ? "" : " Storing credentials is switched off until an administrator sets QUANTA_ENCRYPTION_KEY."}` : "This source has no stored connection type."}</p></section>`;
      return null;
    }
    const health = connectionHealth(c);
    const next = nextRun(c);
    const ms = L.dataAgeMs(c);
    if (head) head.innerHTML = chip(`${HEALTH_LABEL[health]}${c.mode === "simulation" ? " (simulated)" : ""}`, { tone: HEALTH_TONE[health], title: c.last_message || "" });
    if (age) { age.innerHTML = c.last_run_at ? dataAgeBadge(Date.parse(c.last_run_at), { fresh: Math.max(c.schedule_minutes || 60, 15) * 60000, stale: Math.max(c.schedule_minutes || 60, 15) * 60000 * 3, label: "Last sync" }) : `<span class="ui-age"><span class="ui-age-text">Never synced</span></span>`; mountDataAge(document); }
    const tiles = L.syncTiles(c);
    host.innerHTML = `<section class="cx-card cx-store-card"><header class="cx-card-head"><h3>Stored connection: ${escapeHtml(c.name)}</h3>
        <div class="sx-row">${chip(HEALTH_LABEL[health], { tone: HEALTH_TONE[health] })}${c.mode === "simulation" ? chip("Simulated data", { tone: "info" }) : ""}${mine.length > 1 ? chip(`+${mine.length - 1} more`, { tone: "neutral" }) : ""}</div></header>
      ${c.last_message ? `<p class="cx-msg ${c.last_status === "error" ? "cx-msg-bad" : ""}">${escapeHtml(c.last_message)}</p>` : `<p class="ui-muted">It has not run yet.</p>`}
      ${tiles.length ? `<div class="cx-tiles">${tiles.map(tileHtml).join("")}</div>` : ""}
      <dl class="cx-facts"><div><dt>Cadence</dt><dd><label class="ui-sr" for="cx-sched">Sync cadence</label><select id="cx-sched" class="cx-select">${L.SCHEDULES.map(([v, l]) => `<option value="${v}"${v === Number(c.schedule_minutes) ? " selected" : ""}>${escapeHtml(l)}</option>`).join("")}</select></dd></div>
        <div><dt>Next run</dt><dd>${escapeHtml(next.label)}</dd></div><div><dt>Last run</dt><dd>${c.last_run_at ? `${escapeHtml(c.last_run_at.replace("T", " ").replace("Z", " UTC"))}${ms !== null ? ` (${escapeHtml(ageLabel(ms))})` : ""}` : "Never"}</dd></div>
        <div><dt>Enabled</dt><dd><label class="cx-toggle"><input type="checkbox" id="cx-enabled"${c.enabled ? " checked" : ""}> <span>${c.enabled ? "On" : "Off"}</span></label></dd></div></dl>
      <div class="sx-row"><button type="button" class="ui-btn" id="cx-sync"${health === "running" ? " disabled" : ""}>${icon("clock", 14)} Sync now</button>
        <a class="ui-btn ui-btn-ghost" href="/connections" data-link>Edit in Connections</a><span class="cx-fine" id="cx-sync-note" role="status"></span></div></section>`;
    const sched = el(host, "#cx-sched"), en = el(host, "#cx-enabled"), sync = el(host, "#cx-sync"), note = el(host, "#cx-sync-note");
    sched.addEventListener("change", async () => {
      try { await api.updateConnection(c.id, { schedule_minutes: Number(sched.value) }); flash(`Cadence set to ${L.scheduleLabel(sched.value).toLowerCase()}.`, "success"); await draw(); }
      catch (err) { flash(err.message, "error"); sched.value = String(c.schedule_minutes); }
    });
    en.addEventListener("change", async () => {
      try { await api.updateConnection(c.id, { enabled: en.checked }); flash(en.checked ? "Connection enabled." : "Connection switched off.", "success"); await draw(); }
      catch (err) { flash(err.message, "error"); en.checked = !en.checked; }
    });
    sync.addEventListener("click", () => syncNow(c, sync, note));
    return c;
  }
  async function syncNow(c, btn, note) {
    const startedAt = Date.now();
    btn.disabled = true; note.textContent = "Queued. Waiting for the worker...";
    try { await api.syncConnection(c.id); } catch (err) { flash(err.message, "error"); btn.disabled = false; note.textContent = ""; return; }
    if (onChange) onChange({ level: "info", text: `Sync queued for ${c.name}.` });
    let tries = 0;
    const tick = async () => {
      if (!alive) return;
      tries += 1;
      let fresh = null;
      try { fresh = L.connectionsOfType((await api.connections()).connections, spec.connType).find((x) => x.id === c.id) || null; } catch { /* retry */ }
      const state = L.pollSync(fresh, startedAt);
      if (state === "done" || state === "failed" || state === "gone") {
        if (onChange) onChange({ level: state === "failed" ? "error" : "ok", text: fresh ? fresh.last_message || "Sync finished." : "The connection was removed." });
        flash(fresh && fresh.last_message ? fresh.last_message : "Sync finished.", state === "failed" ? "error" : "success");
        await draw(); return;
      }
      if (tries >= 40) { note.textContent = "Still running in the background. This page will show the result next time you open it."; btn.disabled = false; return; }
      note.textContent = state === "running" ? "Syncing..." : "Queued. Waiting for the worker...";
      timer = setTimeout(tick, reduced() ? 2500 : 1500);
    };
    timer = setTimeout(tick, 1200);
  }
  const current = await draw();
  return { reload: draw, connection: () => current, syncNow: () => { const b = el(host, "#cx-sync"); if (b && !b.disabled) b.click(); } };
}

export function tileHtml(t) {
  return `<div class="cx-tile${t.tone ? ` cx-tile-${t.tone}` : ""}"><span class="cx-tile-l">${escapeHtml(t.label)}</span><span class="cx-tile-v${t.text ? " cx-tile-text" : ""}">${escapeHtml(t.value)}</span></div>`;
}

// ---------------------------------------------------------------- the credential form
// Secrets stay in password inputs: no value attribute, no persistence, no echo. getValues() reads them at the moment of a request only.
export function credentialForm(host, spec, { idPrefix = "f" } = {}) {
  const row = (fld) => {
    const id = `${idPrefix}-${fld.name}`;
    const req = fld.required ? ' <span class="cx-req" aria-hidden="true">*</span>' : ' <span class="cx-opt">(optional)</span>';
    if (fld.type === "checkbox") return `<label class="cx-check"><input type="checkbox" id="${id}" name="${escapeHtml(fld.name)}"> <span>${escapeHtml(fld.label)}</span></label>`;
    return `<div class="cx-field"><label for="${id}">${escapeHtml(fld.label)}${req}</label>
      <input id="${id}" name="${escapeHtml(fld.name)}" type="${fld.secret ? "password" : fld.type === "number" ? "number" : "text"}" autocomplete="${fld.secret ? "new-password" : "off"}" spellcheck="false" autocapitalize="off"
        placeholder="${escapeHtml(fld.placeholder)}"${fld.required ? ' aria-required="true"' : ""}${fld.value ? ` value="${escapeHtml(fld.value)}"` : ""}${fld.help ? ` aria-describedby="${id}-h"` : ""}>
      ${fld.help ? `<span class="cx-help" id="${id}-h">${escapeHtml(fld.help)}</span>` : ""}${fld.secret ? '<span class="cx-help cx-secret-note">Sent for this request only. Never stored.</span>' : ""}</div>`;
  };
  host.innerHTML = `<form class="cx-form" id="cx-form" novalidate autocomplete="off" aria-label="${escapeHtml(spec.label)} connection details">${spec.fields.map(row).join("")}</form>`;
  const form = el(host, "#cx-form");
  form.addEventListener("submit", (e) => e.preventDefault());
  const input = (name) => form.querySelector(`[name="${name}"]`);
  const api_ = {
    form,
    input,
    getValues() {
      const v = {};
      for (const fld of spec.fields) {
        const i = input(fld.name);
        v[fld.name] = fld.type === "checkbox" ? i.checked : fld.type === "number" ? (i.value === "" ? "" : Number(i.value)) : fld.secret ? i.value : i.value.trim();
      }
      return v;
    },
    // the request body: blank optional text fields are left out so the server's own defaults apply
    body(extra = {}) {
      const v = api_.getValues();
      const out = {};
      for (const fld of spec.fields) if (fld.type === "checkbox" || (v[fld.name] !== "" && v[fld.name] !== undefined)) out[fld.name] = v[fld.name];
      return { ...out, ...extra };
    },
    clearSecrets() { for (const fld of spec.fields) if (fld.secret) { const i = input(fld.name); if (i) i.value = ""; } },
    markMissing(labels) {
      for (const fld of spec.fields) { const i = input(fld.name); if (i) i.removeAttribute("aria-invalid"); }
      let first = null;
      for (const fld of spec.fields) if (labels.includes(fld.label)) { const i = input(fld.name); if (i) { i.setAttribute("aria-invalid", "true"); first = first || i; } }
      if (first) first.focus();
    },
  };
  form.addEventListener("input", (e) => { if (e.target.removeAttribute) e.target.removeAttribute("aria-invalid"); });
  onCleanup(() => api_.clearSecrets());
  return api_;
}

// ---------------------------------------------------------------- the live run log
export function runLog(host, { secrets = () => [] } = {}) {
  host.innerHTML = `<section class="cx-card cx-log" aria-labelledby="cx-log-h"><header class="cx-card-head"><h3 id="cx-log-h">Run log</h3>
      <div class="sx-row"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="cx-log-copy">Copy</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="cx-log-clear">Clear</button></div></header>
    <ol class="cx-log-list" id="cx-log-list" role="log" aria-live="polite" aria-relevant="additions" tabindex="0" aria-label="Run log"><li class="cx-log-empty">Nothing has run yet. Results of Test, Preview and Run appear here.</li></ol></section>`;
  const list = el(host, "#cx-log-list");
  let entries = [];
  const paint = () => {
    list.innerHTML = entries.length ? entries.map((e) => `<li class="cx-log-${escapeHtml(e.level)}"><time>${escapeHtml(L.clock(e.t))}</time><span class="cx-log-lv">${escapeHtml(e.level)}</span><span class="cx-log-tx">${escapeHtml(e.text)}</span></li>`).join("")
      : `<li class="cx-log-empty">Nothing has run yet. Results of Test, Preview and Run appear here.</li>`;
    list.scrollTop = list.scrollHeight;
  };
  const api_ = {
    add(level, text) { entries = L.appendLog(entries, { level, text: L.redact(text, secrets()) }); paint(); },
    text: () => L.logToText(entries),
    clear() { entries = []; paint(); },
    count: () => entries.length,
  };
  el(host, "#cx-log-copy").addEventListener("click", () => { if (entries.length) copyText(api_.text(), "Run log copied"); else flash("The log is empty.", "info"); });
  el(host, "#cx-log-clear").addEventListener("click", () => api_.clear());
  return api_;
}

// ---------------------------------------------------------------- explanations and results
export function explainHtml(spec, message) {
  const x = L.explainError(spec, message);
  return `<div class="cx-explain cx-explain-bad" role="alert"><h4>${icon("exception", 16)} ${escapeHtml(x.title)}</h4>
    <p class="cx-raw">${escapeHtml(x.raw)}</p><p class="cx-fix-h">How to fix it</p>${li(x.fix)}
    ${x.alsoCheck.length ? `<p class="cx-fine">Also possible: ${x.alsoCheck.map(escapeHtml).join("; ")}.</p>` : ""}</div>`;
}
export function missingHtml(labels) {
  return `<div class="cx-explain cx-explain-bad" role="alert"><h4>${icon("exception", 16)} Fill in the required fields</h4>${li(labels)}<p class="cx-fine">Nothing was sent.</p></div>`;
}
export function passHtml(spec, message, ms) {
  return `<div class="cx-explain cx-explain-good" role="status"><h4>${icon("approved", 16)} Connected</h4><p>${escapeHtml(message)}${ms ? ` <span class="cx-fine">(${escapeHtml(L.elapsedLabel(ms))})</span>` : ""}</p>
    <p class="cx-fine">This proves the credentials are accepted. It does not prove the account can read every asset: the preview and the first run show that.</p></div>`;
}

// A small filterable, paged table with CSV export, for result drill-downs. columns: array of keys (or {key,label}); rows: array of objects.
export function miniTable(host, { title, columns, rows, filename = "results", pageSize = 25, empty = "Nothing to show.", cell = null }) {
  const cols = columns.map((c) => (typeof c === "string" ? { key: c, label: c.replace(/_/g, " ").replace(/^./, (m) => m.toUpperCase()) } : c));
  let q = "", shown = pageSize;
  const id = `cx-mt-${Math.random().toString(36).slice(2, 8)}`;
  host.innerHTML = `<section class="cx-card cx-mini"><header class="cx-card-head"><h3>${escapeHtml(title)} <span class="cx-count" id="${id}-n"></span></h3>
    <div class="sx-row"><label class="ui-sr" for="${id}-q">Filter ${escapeHtml(title)}</label><input type="search" id="${id}-q" class="cx-search" placeholder="Filter" autocomplete="off">
    <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="${id}-csv">Export CSV</button></div></header>
    <div class="cx-table-wrap" tabindex="0" role="region" aria-label="${escapeHtml(title)} table"><table class="cx-table"><thead><tr>${cols.map((c) => `<th scope="col">${escapeHtml(c.label)}</th>`).join("")}</tr></thead><tbody id="${id}-b"></tbody></table></div>
    <div class="cx-more" id="${id}-m"></div></section>`;
  const body = el(host, `#${id}-b`), more = el(host, `#${id}-m`), count = el(host, `#${id}-n`);
  const filtered = () => (q ? rows.filter((r) => cols.some((c) => String(r[c.key] ?? "").toLowerCase().includes(q))) : rows);
  const paint = () => {
    const list = filtered();
    count.textContent = `(${list.length}${list.length !== rows.length ? ` of ${rows.length}` : ""})`;
    body.innerHTML = list.length ? list.slice(0, shown).map((r) => `<tr>${cols.map((c) => `<td>${cell ? cell(r, c) : escapeHtml(r[c.key] ?? "")}</td>`).join("")}</tr>`).join("")
      : `<tr><td colspan="${cols.length}" class="ui-muted">${escapeHtml(q ? "No row matches that filter." : empty)}</td></tr>`;
    more.innerHTML = list.length > shown ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-more>Show ${Math.min(pageSize, list.length - shown)} more (${list.length - shown} hidden)</button>` : "";
  };
  el(host, `#${id}-q`).addEventListener("input", (e) => { q = e.target.value.trim().toLowerCase(); shown = pageSize; paint(); });
  more.addEventListener("click", (e) => { if (e.target.closest("[data-more]")) { shown += pageSize; paint(); } });
  el(host, `#${id}-csv`).addEventListener("click", () => downloadText(`${filename}.csv`, toCsv(cols, filtered(), (r, c) => r[c.key]), "text/csv"));
  paint();
}

export function resultsView(host, spec, summary) {
  if (!summary || summary.kind === "none") { host.innerHTML = ""; return; }
  if (summary.kind === "preview") { host.innerHTML = `<section class="cx-card"><h3>Results</h3><p class="ui-muted">${escapeHtml(summary.notes[0] || "")}</p></section>`; return; }
  host.innerHTML = `<section class="cx-card" aria-labelledby="cx-res-h"><h3 id="cx-res-h">Results</h3><div class="cx-tiles">${summary.tiles.map(tileHtml).join("")}</div>
    ${summary.notes.map((n) => `<p class="cx-msg">${escapeHtml(n)}</p>`).join("")}
    ${spec.next && spec.next.length ? `<p class="cx-fix-h">What happens next</p>${li(spec.next)}` : ""}</section>${summary.tables.map((t) => `<div data-table="${escapeHtml(t.id)}"></div>`).join("")}`;
  for (const t of summary.tables) miniTable(el(host, `[data-table="${t.id}"]`), { title: t.title, columns: t.columns, rows: t.rows, filename: `${spec.key}-${t.id}` });
}

// ---------------------------------------------------------------- the plan card and the confirmation
export function planHtml(plan, { note = "" } = {}) {
  return `<section class="cx-card cx-plan" aria-labelledby="cx-plan-h"><h3 id="cx-plan-h">${icon("search", 16)} ${escapeHtml(plan.headline)}</h3>
    <div class="cx-plan-grid"><div><h4>It will</h4>${li(plan.requests)}${plan.target.length ? `<p class="cx-fine">${plan.target.map(escapeHtml).join(" &middot; ")}</p>` : ""}</div>
      <div><h4>It will write</h4><p><code>${escapeHtml(plan.writes)}</code></p><p class="cx-fine">${escapeHtml(plan.writesWhat)}</p></div>
      <div><h4>It will not</h4>${li(plan.will_not)}</div></div>
    ${note ? `<p class="cx-msg">${escapeHtml(note)}</p>` : ""}<p class="cx-fine">${escapeHtml(plan.credentials)}</p></section>`;
}
export function confirmRun({ title, plan, label, danger = false, ack }) {
  const body = `<div class="cx-confirm"><p><strong>${escapeHtml(plan.headline)}</strong></p>${li(plan.requests)}
    <p class="cx-fine">Writes: <code>${escapeHtml(plan.writes)}</code></p>${plan.target.length ? `<p class="cx-fine">${plan.target.map(escapeHtml).join(" &middot; ")}</p>` : ""}
    <label class="cx-check cx-ack"><input type="checkbox" data-ack> <span>${escapeHtml(ack)}</span></label></div>`;
  return modal({ title, body, confirmLabel: label, danger, validate: (root) => (root.querySelector("[data-ack]").checked ? "" : "Tick the box to confirm you are authorised to do this.") });
}

// ---------------------------------------------------------------- action row + shortcuts + palette
export function actionRow(host, actions) {
  host.innerHTML = `<div class="cx-actions" role="group" aria-label="Actions">${actions.map((a) => `<button type="button" class="ui-btn${a.ghost ? " ui-btn-ghost" : ""}${a.danger ? " sx-btn-danger" : ""}" data-act="${escapeHtml(a.id)}"${a.title ? ` title="${escapeHtml(a.title)}"` : ""}>${a.icon ? icon(a.icon, 14) : ""} ${escapeHtml(a.label)}${a.key ? ` <kbd>${escapeHtml(a.key)}</kbd>` : ""}</button>`).join("")}
    <span class="cx-fine cx-busy" id="cx-busy" role="status" aria-live="polite"></span></div>`;
  const by = Object.fromEntries(actions.map((a) => [a.id, a]));
  host.addEventListener("click", (e) => { const b = e.target.closest("[data-act]"); if (b && !b.disabled && by[b.dataset.act]) by[b.dataset.act].run(); });
  return {
    busy(on, text = "") { host.querySelectorAll("[data-act]").forEach((b) => { b.disabled = on; }); el(host, "#cx-busy").textContent = on ? text : ""; },
    disable(id, on) { const b = host.querySelector(`[data-act="${id}"]`); if (b) b.disabled = on; },
  };
}
// Single-key shortcuts for the page's own actions; ignored while typing, with a modifier, or while a dialog is open. Removed on route change.
export function bindKeys(map) {
  const on = (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || modalOpen()) return;
    const t = e.target;
    if (t && (t.isContentEditable || /^(input|textarea|select)$/i.test(t.tagName))) return;
    const fn = map[e.key.toLowerCase()];
    if (fn) { e.preventDefault(); fn(); }
  };
  document.addEventListener("keydown", on);
  onCleanup(() => document.removeEventListener("keydown", on));
}
export function paletteFor(spec, list) {
  pageActions([...list, { label: `${spec.label}: open all connectors`, icon: "adaptor", run: () => { history.pushState({}, "", "/adaptors"); window.dispatchEvent(new PopStateEvent("popstate")); } }]);
}

// ---------------------------------------------------------------- misc
export const pageError = (host, err, retry) => { host.innerHTML = `<div class="cx-card">${emptyState({ title: "This page could not load its data", body: err.message || String(err), iconName: "exception" })}<p style="text-align:center"><button type="button" class="ui-btn" id="cx-retry">Try again</button></p></div>`; const b = el(host, "#cx-retry"); if (b) b.addEventListener("click", retry); };
export { L };
