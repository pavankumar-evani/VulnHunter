// The SOC tools that sit under "More" on the SOC page, rebuilt on the kit: operational metrics (computed from case timestamps, never estimated), log and technique analysis,
// decision calibration, and the case view. Rendered inside the SOC page's panel, so it has no page header of its own: render(container, { tab, caseId }).
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, severityChip, toast, emptyState, onCleanup, tipAttr } from "../ui.js";
import { tabBar, wireTabBar, kpiStrip, stackedBar, meter } from "../mxKit.js";
import { fmtWhen } from "../sxKit.js";
import { fmtMinutes, fmtPct, metricTone, seriesBars } from "../intelLogic.js";
import { trendChart, barRow, failState, resetHost, confirmBox } from "../intelKit.js";

const TABS = [["metrics", "Metrics"], ["analyse", "Logs and techniques"], ["decisions", "Decisions"]];
const PRIO = { P1: "bad", P2: "warn", P3: "info", P4: "neutral" };
const SLA = { ok: "good", at_risk: "warn", breached: "bad" };
const NOTE = "Cases are worked in three queues: L1 triage, L2 investigation, L3 response and hunting. Priority is impact times urgency. Escalating, resolving or closing needs a written summary, so the next person never starts cold. Quanta records and measures the work; it never changes your systems.";
const e = escapeHtml;
const COLORS = ["var(--sx-crit)", "var(--sx-high)", "var(--sx-med)", "var(--sx-low)", "var(--brand-accent)", "var(--text-muted)"];

function slaCell(c) {
  const s = c.sla || {};
  const parts = ["ack", "pickup", "resolve"].filter((k) => s[k]).map((k) => `${k} ${s[k].done ? s[k].state : fmtMinutes(Math.max(0, s[k].remaining_minutes)) + " left"}`);
  return `${chip(s.worst || "none", { tone: SLA[s.worst] || "neutral" })} <span class="ui-muted">${e(parts.join(", "))}</span>`;
}

export async function render(container, { tab: initialTab = "metrics", caseId = null } = {}) {
  let alive = true;
  onCleanup(() => { alive = false; });
  let tab = TABS.some(([k]) => k === initialTab) ? initialTab : "metrics";
  let openCase = caseId ? Number(caseId) : null;
  let days = 30;

  container.innerHTML = `<div class="in-page"><p class="in-note">${NOTE}</p><div id="sm-tabs" class="in-tabbar"></div><div id="sm-kpis" class="sx-kpis mx-kpis" hidden></div><div id="sm-body"><div class="ui-skel ui-skel-table"></div></div></div>`;
  const $ = (s) => container.querySelector(s);
  const body = () => $("#sm-body");
  const paintTabs = () => { $("#sm-tabs").innerHTML = tabBar("More SOC tools", TABS.map(([id, label]) => ({ id, label })), openCase ? "" : tab); };
  const act = (fn, msg) => async () => { try { await fn(); toast(msg, { tone: "good" }); await show(); } catch (er) { toast(er.message, { tone: "bad" }); } };

  function logHtml(r) {
    if (!r.lines) return emptyState({ title: "No log lines to analyse", body: "Paste JSON, key=value or plain text lines.", iconName: "document" });
    const li = (a, none = "None found.") => (a.length ? `<ul class="mx-list">${a.join("")}</ul>` : `<p class="ui-muted">${none}</p>`);
    return `<div class="in-page"><p>${r.lines} lines read, ${r.with_timestamp} with a timestamp.</p><div class="in-cols">
      <div class="in-panel"><h4>Techniques suggested ${r.techniques_confident ? "" : chip("weak", { tone: "warn" })}</h4>${li((r.techniques || []).map((t) => `<li><strong>${e(t.id)}</strong> ${e(t.name || "")} (${Math.round(t.probability * 100)}%)<div class="ui-muted">${e((t.evidence || []).join(", "))}</div></li>`))}</div>
      <div class="in-panel"><h4>Regular-interval connections</h4>${li((r.beaconing || []).map((b) => `<li>${e(b.source)} to ${e(b.destination)}: ${b.events} events every about ${b.mean_interval_seconds}s <span class="ui-muted">(variation ${b.regularity_cv})</span></li>`))}</div>
      <div class="in-panel"><h4>Bursts</h4>${li((r.bursts || []).map((b) => `<li>${e(b.minute)}: ${b.events} events <span class="ui-muted">(z ${b.z_score}, normal ${b.baseline_mean}/min)</span></li>`))}</div>
      <div class="in-panel"><h4>Failures then success</h4>${li((r.auth_pattern || []).map((a) => `<li>${e(a.who)}: ${a.failures_before_success} failures, then a success at line ${a.success_line}</li>`))}</div>
      <div class="in-panel"><h4>Indicators</h4>${li(Object.entries(r.indicators || {}).map(([k, v]) => `<li>${e(k)}: ${e(v.join(", "))}</li>`))}</div>
      <div class="in-panel"><h4>Suspicious lines</h4>${li((r.suspicious_lines || []).map((s) => `<li>line ${s.n}: <code>${e(s.line)}</code></li>`))}</div></div><p class="in-note">${e(r.caveat || "")}</p></div>`;
  }

  async function caseView() {
    $("#sm-kpis").hidden = true;
    const c = await api.socCase(openCase);
    const { policy } = await api.socCases({ open_only: "true" });
    if (!alive) return;
    const isOpen = ["new", "in_progress", "pending", "escalated"].includes(c.status);
    const codes = policy.tiers[c.tier].may_resolve_as;
    resetHost($("#sm-body"));
    body().innerHTML = `<div class="in-page"><p><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="cv-back">&larr; Back to metrics</button></p>
      <div class="in-row">${chip(c.priority, { tone: PRIO[c.priority] || "neutral" })}<h3 style="margin:0">#${c.id} ${e(c.title)}</h3></div>
      <div class="in-badge-row">${chip(`${c.queue} queue`)}${chip(c.status)}${chip(`owner ${c.assignee || "none"}`)}${chip(`impact ${c.impact}`)}${severityChip(c.severity)}${slaCell(c)}</div>
      <div class="in-cols in-cols-2"><div class="in-page"><div class="in-panel"><h3>Summary</h3><p>${e(c.summary || c.generated_summary)}</p>${c.summary ? `<details><summary class="ui-muted">Generated from the case facts</summary><p class="ui-muted">${e(c.generated_summary)}</p></details>` : ""}
          <dl class="in-kv"><dt>Techniques</dt><dd>${c.techniques.map((t) => `<a class="in-tok" href="/hunting?technique=${encodeURIComponent(t.id)}" data-link ${tipAttr(t.name || t.id)}>${e(t.id)}</a>`).join(" ") || "none yet"}</dd><dt>Hosts</dt><dd>${e(c.assets.join(", ") || "none")}</dd><dt>Alerts</dt><dd>${c.alerts.map((a) => `#${a.id} ${e(a.title)}`).join("; ") || "none"}</dd></dl></div>
        <div class="in-panel"><h3>History</h3>${c.events.length ? `<ol class="in-timeline">${c.events.map((ev) => `<li class="in-tl"><strong>${e(ev.kind.replace("_", " "))}</strong> ${e(ev.actor || "")}<time datetime="${e(ev.created_at)}">${e(fmtWhen(ev.created_at))}</time>${ev.body ? `<div>${e(ev.body)}</div>` : ""}</li>`).join("")}</ol>` : '<p class="ui-muted">No events.</p>'}</div></div>
      <div class="in-page"><div class="in-panel in-page"><h3>Work the case</h3>
        ${isOpen ? `<div class="in-actions"><button type="button" class="ui-btn" data-do="assign">Take it</button>${c.suggested_assignee ? `<button type="button" class="ui-btn ui-btn-ghost" data-do="assign-sug">Assign to ${e(c.suggested_assignee)}</button>` : ""}<button type="button" class="ui-btn ui-btn-ghost" data-do="pending">Mark waiting</button></div>` : ""}
        <label class="in-field"><span>${isOpen ? "Note or summary (20 or more characters to escalate, resolve or close: what you found, what you did, what is left)" : c.status === "resolved" ? "Closing note (optional if the resolution summary stands)" : "Why reopen?"}</span><textarea id="txt" class="sx-field" rows="4"></textarea></label>
        <div class="in-actions">${isOpen ? `<button type="button" class="ui-btn ui-btn-ghost" data-do="note">Add note</button>${c.tier < 3 ? `<button type="button" class="ui-btn" data-do="escalate">Escalate to L${c.tier + 1}</button>` : ""}<select id="res" class="sx-field" aria-label="Resolution">${codes.map((x) => `<option>${e(x)}</option>`).join("")}</select><button type="button" class="ui-btn" data-do="resolve">Resolve</button>` : ""}
          ${c.status === "resolved" ? '<button type="button" class="ui-btn" data-do="close">Close</button><button type="button" class="ui-btn ui-btn-ghost" data-do="reopen">Reopen</button>' : ""}${c.status === "closed" ? '<button type="button" class="ui-btn ui-btn-ghost" data-do="reopen">Reopen</button>' : ""}</div></div>
        <div class="in-panel in-page"><h3>Investigate logs</h3><label class="in-field"><span>Paste log lines. They are analysed here; nothing leaves Quanta.</span><textarea id="logs" class="sx-field" rows="5"></textarea></label><div><button type="button" class="ui-btn ui-btn-ghost" id="runlogs">Analyse logs</button></div><div id="logout" aria-live="polite"></div></div></div></div></div>`;
    $("#cv-back").addEventListener("click", async () => { openCase = null; await show(); });
    const txt = () => ($("#txt") || {}).value || "";
    const doit = { assign: () => api.socCaseAct(c.id, "assign", {}), "assign-sug": () => api.socCaseAct(c.id, "assign", { assignee: c.suggested_assignee }), pending: () => api.socCaseAct(c.id, "pending", { reason: txt() }), note: () => api.socCaseAct(c.id, "note", { note: txt() }),
      escalate: () => api.socCaseAct(c.id, "escalate", { summary: txt() }), resolve: () => api.socCaseAct(c.id, "resolve", { resolution: $("#res").value, summary: txt() }), close: () => api.socCaseAct(c.id, "close", { summary: txt() }), reopen: () => api.socCaseAct(c.id, "reopen", { reason: txt() }) };
    body().querySelectorAll("[data-do]").forEach((b) => b.addEventListener("click", async () => {
      const what = b.dataset.do;
      if (["resolve", "close", "escalate"].includes(what) && !(await confirmBox({ title: `${what[0].toUpperCase()}${what.slice(1)} this case`, confirmLabel: what[0].toUpperCase() + what.slice(1), body: `<p>The summary you wrote is recorded with the case.</p><pre>${e(txt() || "(no summary written)")}</pre>` }))) return;
      act(doit[what], "Done.")();
    }));
    $("#runlogs").addEventListener("click", async () => { const out = $("#logout"); out.innerHTML = '<div class="ui-skel ui-skel-card"></div>'; try { out.innerHTML = logHtml(await api.socCaseLogs(c.id, { text: $("#logs").value })); } catch (er) { out.innerHTML = failState(er, "The logs could not be analysed"); } });
  }

  async function metrics() {
    const m = await api.socMetrics(days);
    if (!alive) return;
    const acc = m.recommendation_accuracy;
    const t = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#sm-kpis"), [t("o", "Opened", m.totals.opened), t("r", "Resolved", m.totals.resolved), t("n", "Open now", m.totals.open_now), t("u", "Unowned", m.totals.unowned_open, { tone: m.totals.unowned_open ? "warn" : "good" }),
      t("mtta", "MTTA", fmtMinutes(m.mtta_minutes), { hint: "Mean time from case opened to first acknowledgement." }), t("mttr", "MTTR", fmtMinutes(m.mttr_minutes), { hint: `Median ${fmtMinutes(m.mttr_median_minutes)}, 90th percentile ${fmtMinutes(m.mttr_p90_minutes)}.` }),
      t("fp", "False-positive rate", fmtPct(m.false_positive_rate), { tone: ({ good: "good", warn: "warn", bad: "danger", neutral: "" })[metricTone("fp", m.false_positive_rate)] }), t("esc", "Escalated", fmtPct(m.escalation.rate), { hint: `Reopened: ${fmtPct(m.escalation.reopen_rate)}.` }), t("auto", "Opened automatically", fmtPct(m.automation_rate))], () => {});
    const sla = ["ack", "pickup", "resolve"].map((c) => ({ c, ...m.sla[c] }));
    const days14 = m.daily.slice(-14);
    const chart = (key, color, label) => (days14.length ? trendChart(days14.map((d) => ({ label: d.date, value: d[key], detail: `${d.date}: ${d[key]} ${label}` })), { color, label: `${label} per day`, height: 130 }) : "");
    body().innerHTML = `<div class="in-page"><div class="in-toolbar"><label class="in-seg-wrap">Window <select class="sx-field" id="sm-days" aria-label="Window in days">${[7, 30, 90].map((d) => `<option value="${d}"${d === days ? " selected" : ""}>Last ${d} days</option>`).join("")}</select></label><span class="ui-muted">Computed from case timestamps. Nothing is estimated; a figure with no data says n/a.</span></div>
      <div class="in-cols"><div class="in-panel"><h3>From alert to action</h3><p class="in-note">${m.timing.alerts_received} alert(s) in the window.</p><dl class="in-kv"><dt>To first investigation</dt><dd>${fmtMinutes(m.timing.alert_to_investigation_minutes)}</dd><dt>To a case</dt><dd>${fmtMinutes(m.timing.alert_to_case_minutes)}</dd><dt>To a person acknowledging</dt><dd>${fmtMinutes(m.timing.alert_to_acknowledged_minutes)}</dd><dt>Investigated before anyone touched it</dt><dd>${fmtPct(m.timing.investigated_automatically_share)}</dd></dl></div>
        <div class="in-panel"><h3>Service levels</h3>${sla.map((s) => `<div class="in-bar ${metricTone("compliance", s.compliance)}"><span class="in-bar-l">${e(s.c)}<small>${s.met} of ${s.finished} met</small></span><span class="in-bar-t" aria-hidden="true"><i style="width:${Math.round((s.compliance || 0) * 100)}%"></i></span><b>${fmtPct(s.compliance)}</b></div>${s.open_at_risk || s.open_breached ? `<p class="ui-muted">${s.open_at_risk} open at risk, ${s.open_breached} open breached.</p>` : ""}`).join("")}</div>
        <div class="in-panel"><h3>Backlog</h3>${Object.keys(m.backlog.by_priority).length ? stackedBar(Object.entries(m.backlog.by_priority).map(([k, v], i) => ({ label: k, value: v, color: COLORS[i % COLORS.length] })), { label: "Backlog by priority", height: 12 }) : '<p class="ui-muted">Nothing open.</p>'}
          <p class="ui-muted">By queue: ${Object.entries(m.backlog.by_queue).map(([q, n]) => `${e(q)} ${n}`).join(", ") || "none"}. Oldest open: ${m.backlog.oldest_open_hours == null ? "n/a" : `${m.backlog.oldest_open_hours} h`}.</p></div></div>
      <div class="in-cols"><div class="in-panel"><h3>Opened per day</h3>${chart("opened", "var(--brand-accent)", "opened") || '<p class="ui-muted">No daily data.</p>'}</div><div class="in-panel"><h3>Resolved per day</h3>${chart("resolved", "var(--ui-good)", "resolved") || '<p class="ui-muted">No daily data.</p>'}</div></div>
      <div class="in-cols"><div class="in-panel"><h3>Does the recommendation hold up?</h3><p class="in-note">How often the analyst's resolution agreed with the first-look recommendation. ${m.recommendation_judged} case(s) judged.</p>${Object.entries(acc).map(([q, v]) => barRow({ label: q, value: `${v.agreed} of ${v.judged}`, ratio: v.rate || 0, sub: fmtPct(v.rate) })).join("") || '<p class="ui-muted">Nothing judged yet.</p>'}</div>
        <div class="in-panel"><h3>Resolution mix</h3>${Object.keys(m.resolution_mix).length ? Object.entries(m.resolution_mix).map(([q, n], i, all) => barRow({ label: q, value: n, ratio: n / Math.max(...all.map((x) => x[1])) })).join("") : '<p class="ui-muted">No resolved cases yet.</p>'}</div></div>
      <div class="in-panel"><h3>Analyst workload</h3>${m.analyst_workload.length ? `<table class="in-table"><caption class="in-sr-only">Analyst workload</caption><thead><tr><th>Analyst</th><th class="num">Open</th><th class="num">Resolved</th><th class="num">Mean time to resolve</th></tr></thead><tbody>${m.analyst_workload.map((a) => `<tr><td>${e(a.analyst)}</td><td class="num">${a.open}</td><td class="num">${a.resolved}</td><td class="num">${fmtMinutes(a.mean_minutes_to_resolve)}</td></tr>`).join("")}</tbody></table>` : emptyState({ title: "No assigned cases yet", body: "Assign a case to an analyst to see their workload.", iconName: "users" })}</div></div>`;
    $("#sm-days").addEventListener("change", async (ev) => { days = Number(ev.target.value); await show(); });
  }

  async function analyse() {
    $("#sm-kpis").hidden = true;
    resetHost($("#sm-body"));
    body().innerHTML = `<div class="in-cols"><div class="in-panel in-page"><h3>Identify techniques</h3><p class="in-note">Paste an alert, a log excerpt or your own notes. A Naive Bayes classifier trained on the technique phrase list, the hunt library and alerts your analysts confirmed gives likely ATT&amp;CK techniques with the words that drove each answer. It recognises wording, not behaviour: treat it as a lead.</p>
      <label class="in-field"><span>Text</span><textarea id="tt" class="sx-field" rows="5"></textarea></label><div><button type="button" class="ui-btn" id="tgo">Identify</button></div><div id="tout" aria-live="polite"></div></div>
      <div class="in-panel in-page"><h3>Analyse logs</h3><label class="in-field"><span>Log lines (JSON, key=value or plain text). Analysed here; nothing leaves Quanta.</span><textarea id="lt" class="sx-field" rows="7"></textarea></label><div><button type="button" class="ui-btn" id="lgo">Analyse</button></div><div id="lout" aria-live="polite"></div></div></div>`;
    $("#tgo").addEventListener("click", async () => {
      const out = $("#tout"); out.innerHTML = '<div class="ui-skel ui-skel-card"></div>';
      try { const r = await api.socTtp({ text: $("#tt").value }); out.innerHTML = r.techniques.length ? `<p>${r.confident ? chip("confident", { tone: "good" }) : chip("weak: not confident", { tone: "warn" })}</p>${r.techniques.map((t) => barRow({ label: `${t.id} ${t.name || ""}`, value: `${Math.round(t.probability * 100)}%`, ratio: t.probability, sub: `${t.tactic || ""} ${(t.evidence || []).join(", ")}`.trim(), href: `/hunting?technique=${encodeURIComponent(t.id)}` })).join("")}` : emptyState({ title: "No technique recognised", body: "Add more of the original wording from the alert or log.", iconName: "search" }); } catch (er) { out.innerHTML = failState(er, "The text could not be classified"); }
    });
    $("#lgo").addEventListener("click", async () => { const out = $("#lout"); out.innerHTML = '<div class="ui-skel ui-skel-card"></div>'; try { out.innerHTML = logHtml(await api.socAnalyseLogs({ text: $("#lt").value })); } catch (er) { out.innerHTML = failState(er, "The logs could not be analysed"); } });
  }

  async function decisions() {
    $("#sm-kpis").hidden = true;
    const r = await api.decisionCalibration();
    if (!alive) return;
    const entries = Object.entries(r.decisions);
    const recs = entries.flatMap(([n, d]) => (d.recommendations || []).map((x) => `<li><strong>${e(n)}</strong>: ${e(x.message)}</li>`)).join("");
    resetHost($("#sm-body"));
    body().innerHTML = `<div class="in-page"><p class="in-note">Every typed decision (alert verdict, finding routing, change approval) is logged with its stated probability and, later, what the person did with it. Nothing is called calibrated until enough outcomes exist. ${e(r.note)}</p>
      <div class="in-cols"><div class="in-panel"><h3>Judged outcomes</h3><p class="in-score">${r.judged_total}<small>of at least ${r.min_outcomes} needed per decision</small></p></div><div class="in-panel"><h3>Model calls avoided</h3><p class="in-score">${r.model_calls_avoided}<small>estimate: decisions the rules made without asking a model</small></p></div></div>
      <div class="in-cards">${entries.map(([name, d]) => { const measured = d.status === "measured"; return `<div class="in-card"><h4>${e(name)}</h4><div class="in-chips">${measured ? (d.calibrated ? chip("calibrated", { tone: "good" }) : chip("not calibrated", { tone: "bad" })) : chip("not enough outcomes", { tone: "neutral" })}</div>
        <dl class="in-kv"><dt>Logged</dt><dd>${d.logged}</dd><dt>Judged</dt><dd>${d.judged}${measured ? "" : ` of ${d.needed || r.min_outcomes} needed`}</dd>${measured ? `<dt>Brier</dt><dd>${d.brier}</dd><dt>ECE</dt><dd>${d.ece}</dd><dt>Overridden</dt><dd>${fmtPct(d.override_rate)}</dd>` : ""}</dl>
        ${measured || !d.message ? "" : `<p class="ui-muted">${e(d.message)}</p>`}${d.bands ? `<h5 style="margin:4px 0">Override rate by confidence band</h5>${Object.entries(d.bands).map(([b, v]) => barRow({ label: b, value: v.override_rate == null ? `${v.n}, too few` : `${fmtPct(v.override_rate)} of ${v.n}`, ratio: v.override_rate || 0 })).join("")}` : ""}
        <p class="ui-muted">Routes: ${Object.entries(d.routes).map(([k, n]) => `${e(k)} ${n}`).join(", ")}</p></div>`; }).join("")}</div>
      <div class="in-panel"><h3>Suggested changes</h3>${recs ? `<ul class="mx-list">${recs}</ul><p class="in-note">Advice only. Edit remediation/config/decision_policy.yaml yourself if you agree.</p>` : '<p class="ui-muted">None.</p>'}</div></div>`;
  }

  async function show() {
    paintTabs();
    const host = resetHost($("#sm-body")); host.innerHTML = '<div class="ui-skel ui-skel-table"></div>';
    try { if (openCase) return await caseView(); if (tab === "metrics") $("#sm-kpis").hidden = false; return await ({ metrics, analyse, decisions }[tab] || metrics)(); } catch (er) { if (alive) { $("#sm-kpis").hidden = true; body().innerHTML = failState(er, "This could not be loaded"); } }
  }
  wireTabBar($("#sm-tabs"), async (id) => { tab = id; openCase = null; await show(); });
  await show();
}
