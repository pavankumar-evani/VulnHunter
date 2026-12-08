// Pipeline console: run the code scan (/quanta-scan) or the remediation plan (/remediate) from the dashboard, the same way the command line does. Safe by default: a dry run only
// shows the command that would run and spends nothing. A real run calls the Claude API and spends usage up to a cap you set, needs an administrator, and asks for a second,
// explicit confirmation that repeats the command and the cap. Quanta cannot see which agent a running pipeline is on; the log says what it knows (the command, the elapsed time,
// and new entries in the audit log) and nothing it does not.
import { api } from "../api.js";
import { toast, emptyState, onCleanup, registerShortcutHelp, dataAgeBadge, mountDataAge, touchDataAge } from "../ui.js";
import { modal, copyText, relTime } from "../sxKit.js";
import { selectableTable, pageActions, wireCopy, copyButton, replaceSearch } from "../mxKit.js";
import { esc, badge, panel, stepsHtml, field, nf } from "../asKit.js";
import { PIPELINES, pipelineSteps, validateBudget, validateTargetPath, allowanceText, runTone, elapsedText, newRunEntries, runCommandPreview, plural } from "../appsecLogic.js";

export const title = "Run a Pipeline";

const NOTE = "Run the code scan or the remediation plan from here, the same way the command line does. A dry run only shows what would run and spends nothing. A real run calls the Claude API and spends usage up to the cap you set.";
const POLL_MS = 5000;

export async function render(container) {
  let data;
  try { data = await api.runGet(); } catch (e) { container.innerHTML = `<div class="sx-page as-page"><div class="as-panel">${emptyState({ title: "The run console could not be loaded", body: e.message || "Try again in a moment.", iconName: "risk" })}</div></div>`; return; }
  let admin = false; let me = null;
  try { me = (await api.authMe()).user || null; admin = !!me && me.role === "admin"; } catch { admin = false; }
  const qs = new URLSearchParams(window.location.search);
  const S = {
    pipeline: qs.get("pipeline") === "remediate" ? "remediate" : "scan", path: qs.get("path") || "vulnerable-demo-app", extra: qs.get("extra") === "true", budget: qs.get("budget") || String(data.default_budget || "2.00"), finding: qs.get("finding") || "",
    armed: false, running: false, audit: data.audit_log || [], max: data.max_budget || 500, allowance: data.ai_allowance || {}, log: [], started: 0, result: null, loadedAt: Date.now(),
  };
  let alive = true; let tick = 0; let poll = 0;
  onCleanup(() => { alive = false; clearInterval(tick); clearInterval(poll); });
  const $ = (s) => container.querySelector(s);
  const stamp = () => new Date().toISOString().slice(11, 19);
  const addLog = (kind, text) => { S.log.push({ t: stamp(), kind, text }); paintLog(); };

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>Run a pipeline</h2><p>${esc(NOTE)}</p></div><div class="sx-row"><span id="rn-age">${dataAgeBadge(S.loadedAt, { label: "History loaded" })}</span></div></div>
    <div class="as-console"><div style="display:grid;gap:12px"><div id="rn-form"></div><div id="rn-steps"></div></div><div style="display:grid;gap:12px"><div id="rn-run"></div><div id="rn-result"></div></div></div>
    <div id="rn-history"></div></div>`;
  mountDataAge(container);

  const targetCheck = () => (S.pipeline === "scan" ? validateTargetPath(S.path) : { ok: true });
  const budgetCheck = () => validateBudget(S.budget, S.max);
  const findingOk = () => !S.finding || (S.pipeline === "remediate" && /^(FIND|VULN)-\d+$/.test(S.finding));
  const valid = () => targetCheck().ok && budgetCheck().ok && findingOk();
  const urlSync = () => { const p = new URLSearchParams(); if (S.pipeline !== "scan") p.set("pipeline", S.pipeline); if (S.pipeline === "scan" && S.path !== "vulnerable-demo-app") p.set("path", S.path); if (S.extra) p.set("extra", "true"); if (S.finding) p.set("finding", S.finding); replaceSearch(p.toString() ? `?${p}` : ""); };
  const preview = () => runCommandPreview(S.pipeline, { path: S.path, fix: S.extra, budget: S.budget }) + (S.pipeline === "remediate" && S.finding ? ` --finding-id ${S.finding}` : "");

  // ------------------------------------------------------------------ the form with the confirm gate
  function paintForm() {
    const p = PIPELINES[S.pipeline]; const tc = targetCheck(); const bc = budgetCheck(); const go = S.armed && admin;
    $("#rn-form").innerHTML = panel("What to run", `<form id="rn-f" class="as-form" novalidate>
      <div class="as-row" role="group" aria-label="Pipeline">${Object.entries(PIPELINES).map(([k, v]) => `<button type="button" class="as-pill" data-pipe="${k}" aria-pressed="${k === S.pipeline}">${esc(v.label)} <span class="ui-muted">${esc(v.command)}</span></button>`).join("")}</div>
      ${S.pipeline === "scan" ? field("Folder to scan", `<input type="text" id="rn-path" value="${esc(S.path)}" autocomplete="off" spellcheck="false" aria-invalid="${!tc.ok}" aria-describedby="rn-path-e">`, "A folder inside this Quanta repository, with forward slashes and no spaces.") + `<div class="as-inline-err" id="rn-path-e" role="alert"${tc.ok ? " hidden" : ""}>${esc(tc.error || "")}</div>` : field("Only one finding (optional)", `<input type="text" id="rn-finding" value="${esc(S.finding)}" placeholder="FIND-12" autocomplete="off" aria-invalid="${!findingOk()}">`, "Skips ingest, enrichment and planning and goes straight to the fixer for one already-approved finding.") + (findingOk() ? "" : `<div class="as-inline-err" role="alert">Use a finding id such as FIND-12.</div>`)}
      <label class="check"><input type="checkbox" id="rn-extra" ${S.extra ? "checked" : ""}> ${esc(p.flagLabel)} <code>${esc(p.flag)}</code></label>
      ${field("Spend cap, US dollars", `<input type="text" id="rn-budget" value="${esc(S.budget)}" inputmode="decimal" autocomplete="off" aria-invalid="${!bc.ok}" aria-describedby="rn-bud-e" style="max-width:140px">`, `The run stops once it reaches this. The default is ${data.default_budget}; the most allowed is ${S.max}. Quanta cannot predict the cost of a run: the cap is the most it can spend.`)}
      <div class="as-inline-err" id="rn-bud-e" role="alert"${bc.ok ? " hidden" : ""}>${esc(bc.error || "")}</div>
      <p class="as-note" style="margin:0">${esc(allowanceText(S.allowance))}${S.allowance && S.allowance.exceeded ? ` ${badge("critical", "Daily limit reached")}` : ""}</p>
      <div class="as-gate${go ? " armed" : ""}"><label class="check"><input type="checkbox" id="rn-arm" ${S.armed ? "checked" : ""} ${admin ? "" : "disabled"}> <span><strong>Run for real.</strong> I understand this calls the Claude API and spends real usage, up to the cap above. Leave this off for a dry run.</span></label>
        ${admin ? "" : `<p class="as-note" style="margin:0">${me ? "Only an administrator can run for real." : 'Sign in as an administrator to run for real. <a href="/login" data-link>Sign in</a>.'} A dry run needs no sign-in.</p>`}
        <div class="as-row"><button type="submit" class="ui-btn as-bigbtn${go ? " sx-btn-danger" : ""}" id="rn-go" ${valid() && !S.running ? "" : "disabled"}>${S.running ? "Running…" : go ? "Run for real…" : "Dry run (no spend)"}</button><span class="ui-muted" style="font-size:.78rem">Ctrl+Enter</span></div></div>
      <div><span class="ui-muted" style="font-size:.78rem">Command</span><div class="as-code-wrap"><code class="as-code as-mono" id="rn-cmd" style="padding-right:104px;white-space:normal;overflow-wrap:anywhere">${esc(preview())}</code>${copyButton(preview(), "Copy command")}</div></div></form>`);
    wireForm();
  }
  function wireForm() {
    const f = $("#rn-f");
    f.querySelectorAll("[data-pipe]").forEach((b) => b.addEventListener("click", () => { S.pipeline = b.dataset.pipe; S.extra = false; S.finding = ""; urlSync(); paintForm(); paintSteps(); }));
    const bind = (id, key, after) => { const el = $(id); if (el) el.addEventListener("input", () => { S[key] = el.value; urlSync(); after(); }); };
    const soft = () => { // update validation and the command without rebuilding the field being typed in
      const tc = targetCheck(); const bc = budgetCheck();
      const pe = $("#rn-path-e"); if (pe) { pe.textContent = tc.error || ""; pe.hidden = tc.ok; $("#rn-path").setAttribute("aria-invalid", String(!tc.ok)); }
      const be = $("#rn-bud-e"); be.textContent = bc.error || ""; be.hidden = bc.ok; $("#rn-budget").setAttribute("aria-invalid", String(!bc.ok));
      $("#rn-cmd").textContent = preview(); const cp = f.querySelector(".mx-copy"); if (cp) cp.dataset.copy = preview();
      $("#rn-go").disabled = !(valid() && !S.running);
    };
    bind("#rn-path", "path", soft); bind("#rn-budget", "budget", soft); bind("#rn-finding", "finding", () => { soft(); });
    $("#rn-extra").addEventListener("change", (e) => { S.extra = e.target.checked; urlSync(); paintForm(); paintSteps(); });
    $("#rn-arm").addEventListener("change", (e) => { S.armed = e.target.checked; paintForm(); });
    wireCopy(f, copyText);
    f.addEventListener("submit", (e) => { e.preventDefault(); if (valid() && !S.running) start(); });
  }
  function paintSteps() {
    const steps = pipelineSteps(S.pipeline, S.extra);
    $("#rn-steps").innerHTML = panel("What it does", `<ol class="as-pipe">${steps.map((s, i) => `<li class="${s.optional ? "optional" : ""}${S.running && i === 0 ? " running" : ""}"><span><code>${esc(s.name)}</code>${s.optional ? ` ${badge("neutral", "optional")}` : ""}<br><span class="ui-muted">${esc(s.what)}</span></span></li>`).join("")}</ol>
      <p class="as-note">Each agent has only the tools it needs: the scanner is read-only, the reporter can only write the report, and the fixer is the only one that touches git. Generated playbooks are never executed by Quanta.</p>`);
  }

  // ------------------------------------------------------------------ the run log
  function paintRun() {
    $("#rn-run").innerHTML = panel("Run log", `<div class="as-log" id="rn-log" role="log" aria-live="polite" aria-label="Run log" tabindex="0"></div><p class="as-note" id="rn-elapsed" aria-live="off">${S.running ? "" : "Nothing is running."}</p>`);
    paintLog();
  }
  function paintLog() {
    const el = $("#rn-log"); if (!el) return;
    el.innerHTML = S.log.length ? S.log.map((l) => `<div><span class="t">${esc(l.t)}</span> <span class="${l.kind}">${esc(l.text)}</span></div>`).join("") : `<span class="dim">Nothing yet. A dry run prints the command it would run; a real run reports its start, elapsed time and result here.</span>`;
    el.scrollTop = el.scrollHeight;
  }

  async function start() {
    const real = S.armed && admin;
    const body = { pipeline: S.pipeline, fix_or_generate: S.extra, path: S.pipeline === "scan" ? S.path.trim() : "vulnerable-demo-app", max_budget_usd: S.budget.trim(), confirm: false, ...(S.pipeline === "remediate" && S.finding ? { finding_id: S.finding } : {}) };
    if (real) {
      const ok = await modal({ title: "Run this for real?", danger: true, confirmLabel: "Run and spend usage", description: "This calls the Claude API and cannot be undone or refunded.",
        body: `<p>Pipeline: <strong>${esc(PIPELINES[S.pipeline].label)}</strong></p><p>Spend cap: <strong>$${esc(S.budget)}</strong> (the most this run can spend)</p><div class="as-code-wrap"><code class="as-code as-mono" style="white-space:normal;overflow-wrap:anywhere">${esc(preview())}</code></div>${S.extra ? `<p class="as-inline-warn">${S.pipeline === "scan" ? "Fixes are applied on a new branch and pushed to the remote." : "Playbooks and plans are generated; none is executed."}</p>` : ""}<p class="as-note">${esc(allowanceText(S.allowance))}</p>` });
      if (!ok) { addLog("dim", "Run cancelled before it started. Nothing was spent."); return; }
      body.confirm = true;
    }
    S.running = true; S.started = Date.now(); S.result = null; paintForm(); paintSteps(); paintResult();
    addLog("t", `${real ? "Starting a real run" : "Dry run"}: ${preview()}`);
    if (real) {
      addLog("dim", "The run is one request that ends when the pipeline exits. Quanta cannot see which agent it is on; the audit log is checked every few seconds for the result.");
      const before = S.audit.slice();
      tick = setInterval(() => { const el = $("#rn-elapsed"); if (el) el.textContent = `Running for ${elapsedText(Date.now() - S.started)} (cap $${S.budget}).`; }, 1000);
      poll = setInterval(async () => { try { const d = await api.runGet(); const fresh = newRunEntries(before, d.audit_log || []); if (fresh.length && alive) addLog("dim", `Audit log: new entry, exit code ${fresh[0].returncode}.`); } catch { /* the request itself reports the outcome */ } }, POLL_MS);
    }
    try {
      const r = await api.runPost(body);
      if (!alive) return;
      if (r.dry_run) addLog("ok", "Dry run only: nothing was executed and no usage was spent. Tick 'Run for real' to run it.");
      else addLog(r.exit_code === 0 ? "ok" : "err", `${r.message} (exit code ${r.exit_code}, ${elapsedText(Date.now() - S.started)}).`);
      S.result = { dry: r.dry_run, ok: r.exit_code === 0, message: r.message };
      if (!r.dry_run) { toast(r.message, { tone: r.exit_code === 0 ? "good" : "bad", ms: 8000 }); await reloadHistory(); }
    } catch (err) {
      if (!alive) return;
      addLog("err", err.message || String(err));
      toast(err.message || "The run request failed.", { tone: "bad", ms: 8000 });
      S.result = { dry: !real, ok: false, message: err.message };
      if (real) await reloadHistory();
    } finally {
      clearInterval(tick); clearInterval(poll); S.running = false; S.armed = false;
      if (alive) { paintForm(); paintSteps(); paintResult(); const el = $("#rn-elapsed"); if (el) el.textContent = "Nothing is running."; }
    }
  }

  // ------------------------------------------------------------------ what a finished run leaves behind
  async function paintResult() {
    const host = $("#rn-result"); if (!host) return;
    if (S.running || !S.result || S.result.dry) { host.innerHTML = ""; return; }
    let extra = "";
    if (S.pipeline === "scan" && S.result.ok) {
      try { const vh = await api.quanta_scan(); extra = vh.available ? `<p>${plural(vh.findings.length, "finding")} in the latest report, ${vh.auto_fixable ?? "?"} auto-fixable. Verification stays "Not yet verified" until a separate check re-reads each fix branch.</p>` : ""; } catch { /* the link below still works */ }
    }
    host.innerHTML = panel(S.result.ok ? "Run finished" : "Run did not succeed", `${extra}<p class="as-row">${S.pipeline === "scan" ? `<a class="ui-btn sx-btn-sm" href="/quanta-scan" data-link>Open the code scan results</a>` : `<a class="ui-btn sx-btn-sm" href="/remediate" data-link>Open the remediation plan</a><a class="ui-btn ui-btn-ghost sx-btn-sm" href="/queue" data-link>Live queue</a>`}</p>`);
  }

  // ------------------------------------------------------------------ history
  async function reloadHistory() {
    try { const d = await api.runGet(); S.audit = d.audit_log || []; S.allowance = d.ai_allowance || S.allowance; S.loadedAt = Date.now(); touchDataAge($("#rn-age .ui-age"), S.loadedAt); paintHistory(); paintForm(); } catch { /* keep what is shown */ }
  }
  function paintHistory() {
    const rows = S.audit.slice().reverse();
    $("#rn-history").innerHTML = panel("Recent real runs", `<div id="rn-table"></div><p class="as-note">Only real runs are logged: dry runs are not. Each row is the exit code of the pipeline process and the exact command.</p>`, { sub: "" });
    if (!rows.length) { $("#rn-table").innerHTML = emptyState({ title: "No real runs yet", body: "The audit log fills when an administrator runs a pipeline for real. Dry-run previews are deliberately not logged.", iconName: "scan" }); return; }
    selectableTable($("#rn-table"), {
      columns: [
        { key: "t", label: "When (UTC)", width: 190, render: (e) => `${esc(e.timestamp)}<span class="mx-sub">${esc(relTime(e.timestamp))}</span>`, csv: (e) => e.timestamp },
        { key: "p", label: "Pipeline", width: 120, render: (e) => esc(e.pipeline), csv: (e) => e.pipeline },
        { key: "c", label: "Result", width: 120, render: (e) => badge(runTone(e), e.returncode === 0 ? "Succeeded" : `Failed (${e.returncode})`), csv: (e) => e.returncode },
        { key: "cmd", label: "Command", width: 520, render: (e) => `<span class="as-mono">${esc(e.command)}</span>`, csv: (e) => e.command },
      ], rows, rowKey: (e) => `${e.timestamp}|${e.pipeline}|${e.command}`, caption: "Recent real pipeline runs", csvName: "quanta-run-history", rowHeight: 46, maxHeight: 360,
    });
  }

  paintForm(); paintSteps(); paintRun(); paintHistory();
  const onKey = (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey) && valid() && !S.running) { e.preventDefault(); start(); } };
  document.addEventListener("keydown", onKey); onCleanup(() => document.removeEventListener("keydown", onKey));
  registerShortcutHelp(["Ctrl/⌘", "Enter"], "Run console: start the run (a dry run unless 'Run for real' is ticked)");
  pageActions([
    { label: "Run: dry run of the code scan", icon: "scan", run: () => { S.pipeline = "scan"; S.armed = false; urlSync(); paintForm(); paintSteps(); $("#rn-go").focus(); } },
    { label: "Run: dry run of the remediation plan", icon: "scan", run: () => { S.pipeline = "remediate"; S.armed = false; urlSync(); paintForm(); paintSteps(); $("#rn-go").focus(); } },
    { label: "Run: open the audit history", icon: "scan", run: () => $("#rn-history").scrollIntoView({ behavior: "smooth" }) },
  ]);
  void stepsHtml; void nf;
}
