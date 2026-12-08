// The hunting tools under the Threat Hunting page, rebuilt on the kit: overview, alert triage with the L1 investigation, threat-intelligence intake, proposed hunts, hunts and their
// leads, detection engineering (health tiers, ATT&CK coverage, rule inventory), the use-case pipeline, and the confirm-gated model helpers. Rendered inside the hunting page's panel:
// render(container, { tab }). Quanta is not a SIEM: every search in your SIEM is read-only and runs only after a person confirms it.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, severityChip, toast, emptyState, onCleanup, openDrawer, debounce, tipAttr } from "../ui.js";
import { tabBar, wireTabBar, kpiStrip, meter, copyButton, wireCopy } from "../mxKit.js";
import { fmtWhen, relTime, copyText, segmented, onSeg } from "../sxKit.js";
import { fmtPct, tierBoard, usecaseBoard, coverageBar, whyMatters, indicatorCount, relevanceBand, USECASE_STAGES } from "../intelLogic.js";
import { failState, confirmBox, askText, barRow, resetHost, plainMessage } from "../intelKit.js";

const e = escapeHtml;
const TABS = [["overview", "Overview"], ["alerts", "Alert triage"], ["intel", "Threat intel"], ["proposals", "Proposed hunts"], ["hunts", "Hunts"], ["detections", "Detection engineering"], ["usecases", "Use cases"], ["ai", "Model helpers"]];
const SEV_TONE = { Critical: "bad", High: "warn", Medium: "info", Low: "neutral", Informational: "neutral" };
const RESULTS = ["", "hits", "no-hits", "not-run", "error"];
const ASSESS = ["", "benign", "suspicious", "malicious"];
const VERDICT = { "likely-true-positive": "bad", "likely-false-positive": "good", "escalate-l2": "warn" };
const LEAD = { "not-run": "neutral", "no-hits": "good", "likely-fp": "good", "possible-tp": "warn", "confirmed-tp": "bad" };
const OVERALL = { incomplete: "neutral", "no-findings": "good", "low-confidence": "info", "multi-hit-correlated": "warn", "confirmed-compromise": "bad" };
const TIER = { high_fidelity: "good", healthy: "good", noisy: "warn", critical_noise: "bad", low_value: "warn", low_volume: "neutral" };
const TIER_LABEL = { high_fidelity: "High fidelity", healthy: "Healthy", noisy: "Noisy", critical_noise: "Critical noise", low_value: "Low value", low_volume: "Low volume" };
const NOTE = "Quanta is not a SIEM. It knows which assets carry exploitable vulnerabilities, so it proposes where to look, adds that context to alerts and judges how well your detections work. Searches in your SIEM are read-only and only run when you confirm.";

export async function render(container, { tab: initialTab = "alerts" } = {}) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const S = { tab: TABS.some(([k]) => k === initialTab) ? initialTab : "alerts", hunt: null, alert: null, alertQ: "", alertStatus: "", alertSev: "" };
  container.innerHTML = `<div class="in-page"><p class="in-note">${NOTE}</p><div id="hm-tabs" class="in-tabbar"></div><div id="hm-body"><div class="ui-skel ui-skel-table"></div></div></div>`;
  const $ = (s) => container.querySelector(s);
  const body = () => $("#hm-body");
  const techChips = (list) => (list || []).map((t) => `<a class="in-tok" href="/hunting?technique=${encodeURIComponent(t.technique_id)}" data-link ${tipAttr(t.technique_name || "")}>${e(t.technique_id)}</a>`).join(" ") || '<span class="ui-muted">none tagged</span>';
  const tabs = () => { $("#hm-tabs").innerHTML = tabBar("Hunting tools", TABS.map(([id, label]) => ({ id, label })), S.tab); };
  const act = (fn, msg) => async () => { try { await fn(); if (msg) toast(msg, { tone: "good" }); await show(); } catch (er) { toast(er.message, { tone: "bad" }); } };

  // ------------------------------------------------------------------ overview
  async function overview() {
    const o = await api.huntingOverview(); const m = o.metrics; const cov = coverageBar(m.coverage.hunted, m.coverage.estate_techniques);
    body().innerHTML = `<div class="in-page"><div id="hm-kpis" class="sx-kpis mx-kpis"></div>
      <div class="in-cols"><div class="in-panel"><h3>Hunt coverage</h3>${cov.pct === null ? '<p class="ui-muted">No ATT&amp;CK techniques are tagged on the current findings.</p>' : `${barRow({ label: "Techniques in open findings with a hunt", value: `${cov.covered} of ${cov.total}`, ratio: cov.covered / cov.total, tone: cov.pct >= 70 ? "good" : cov.pct >= 30 ? "warn" : "bad", sub: `${cov.pct}%` })}`}
          <p class="in-note">${m.hunts.detections_created} hunt(s) led to a new detection. ${m.queries.run} of ${m.queries.total} queries have a recorded result.</p>
          ${m.coverage.not_hunted.length ? `<h4>Not hunted yet</h4><div class="in-chips">${m.coverage.not_hunted.map((t) => `<a class="in-tok" href="/hunting?technique=${encodeURIComponent(t.technique_id)}" data-link ${tipAttr(`${t.technique_name}${t.library ? "" : " (no library queries)"}`)}>${e(t.technique_id)}${t.library ? "" : " *"}</a>`).join("")}</div><p class="ui-muted">* no library queries exist for it yet.</p>` : ""}</div>
        <div class="in-panel"><h3>Alerts</h3><dl class="in-kv"><dt>Received</dt><dd>${m.alerts.total}</dd><dt>Open</dt><dd>${m.alerts.open}</dd><dt>Closed</dt><dd>${m.alerts.closed}</dd><dt>True positive</dt><dd>${m.alerts.true_positive}</dd><dt>Benign or false positive</dt><dd>${m.alerts.false_positive}</dd></dl>
          <p class="in-note">Send alerts with an API key that has the <code>soc:write</code> scope: <code>POST /api/ingest/alerts</code>, or OCSF Detection Findings to <code>POST /api/ingest/alerts/ocsf</code>. Reports go to <code>POST /api/ingest/threat-intel</code>. To run searches and look up indicators, add a "Splunk search" and an "Indicator reputation" connection on <a href="/connections" data-link>Connections</a>.</p></div></div></div>`;
    const t = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#hm-kpis"), [t("p", "Hunts proposed from live exposure", o.proposals), t("c", "Hunts closed", m.hunts.closed), t("f", "Hunts that confirmed activity", m.hunts.confirmed, { tone: m.hunts.confirmed ? "danger" : "" }), t("a", "Alerts open", m.alerts.open, { tone: m.alerts.open ? "warn" : "good" })], () => {});
  }

  // ------------------------------------------------------------------ intel
  async function intel() {
    const { reports } = await api.huntingIntelList();
    body().innerHTML = `<div class="in-page"><details class="in-panel"><summary><strong>Analyse a report</strong> <span class="ui-muted">paste advisory text or a STIX 2.1 bundle</span></summary>
        <form id="inf" class="in-page" style="margin-top:8px"><p class="in-note">Quanta extracts the CVEs, ATT&amp;CK techniques, actors and indicators, scores how much it matters to your estate, and can start a hunt from it. The text stays in Quanta.</p>
        <div class="in-toolbar"><label class="in-field in-grow"><span>Title (optional)</span><input class="sx-field" name="title" maxlength="160"></label><label class="in-field in-grow"><span>Source (optional)</span><input class="sx-field" name="source" placeholder="advisory name or feed"></label></div>
        <label class="in-field"><span>Report text or STIX JSON</span><textarea class="sx-field" name="content" rows="7" required></textarea></label><div><button type="submit" class="ui-btn">Analyse report</button></div></form></details>
      <h3>Reports (${reports.length})</h3>${reports.length ? `<div class="in-cards">${reports.map((r) => { const w = whyMatters(r); return `<div class="in-card"><h4>${e(r.title)}</h4><span class="ui-muted">${e(r.source || "")} ${e(relTime(r.received_at))}</span>
        <div class="in-chips">${chip(`${r.priority} relevance ${r.relevance}`, { tone: r.priority === "high" ? "bad" : r.priority === "medium" ? "warn" : "neutral" })}${chip(`${r.extracted.cves.length} CVE`)}${chip(`${r.extracted.techniques.length} technique`)}${chip(`${indicatorCount(r)} indicator`)}</div>
        <p><b>Why.</b> ${e(w.headline)}</p>${r.extracted.actors.length ? `<p class="ui-muted">Actors: ${e(r.extracted.actors.join(", "))}</p>` : ""}
        <div class="in-card-foot">${r.hunt_id ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-gohunt="${r.hunt_id}">Open hunt</button>` : `<button type="button" class="ui-btn sx-btn-sm" data-hunt="${r.id}">Start a hunt</button>`}<a href="/threat-intel" data-link>In the intel feed</a></div></div>`; }).join("")}</div>` : emptyState({ title: "No reports yet", body: "Paste a report above, or add a report source on the Threat Intel page to have feeds read for you.", actionLabel: "Report sources", actionHref: "/threat-intel?tab=sources", iconName: "document" })}</div>`;
    $("#inf").addEventListener("submit", async (ev) => { ev.preventDefault(); const f = ev.target; try { const r = await api.huntingIntelAdd({ content: f.content.value, title: f.title.value || null, source: f.source.value || null }); toast(r.created ? `Analysed: ${r.priority} relevance.` : "That report was already analysed.", { tone: "good" }); await show(); } catch (er) { toast(er.message, { tone: "bad" }); } });
    body().querySelectorAll("[data-hunt]").forEach((b) => b.addEventListener("click", async () => { try { const h = await api.huntingIntelHunt(Number(b.dataset.hunt)); S.hunt = h.id; S.tab = "hunts"; await show(); } catch (er) { toast(er.message, { tone: "bad" }); } }));
    body().querySelectorAll("[data-gohunt]").forEach((b) => b.addEventListener("click", async () => { S.hunt = Number(b.dataset.gohunt); S.tab = "hunts"; await show(); }));
  }

  // ------------------------------------------------------------------ proposals
  async function proposals() {
    const { proposals: ps, note } = await api.huntingProposals();
    body().innerHTML = `<div class="in-page"><p class="in-note">${e(note)}</p>${ps.length ? `<div class="in-cards">${ps.map((p) => `<div class="in-card"><h4>${e(p.title)}</h4><p>${e(p.hypothesis)}</p><div>${techChips(p.techniques)}</div>
        <p><strong>Hosts:</strong> ${p.assets.slice(0, 8).map(e).join(", ")}${p.assets.length > 8 ? ` and ${p.assets.length - 8} more` : ""}</p><p class="ui-muted">${p.queries.length} ready-made queries. ${e(p.notes || "")}</p>
        <div class="in-card-foot"><button type="button" class="ui-btn sx-btn-sm" data-accept="${e(p.source_ref)}">Start this hunt</button></div></div>`).join("")}</div>`
      : emptyState({ title: "Nothing needs a hunt right now", body: "No open known-exploited or high-probability vulnerability is waiting for one. New proposals appear as findings and reports arrive.", iconName: "signal" })}</div>`;
    body().querySelectorAll("[data-accept]").forEach((b) => b.addEventListener("click", async () => { try { const h = await api.huntingAccept({ source_ref: b.dataset.accept }); S.hunt = h.id; S.tab = "hunts"; await show(); } catch (er) { toast(er.message, { tone: "bad" }); } }));
  }

  // ------------------------------------------------------------------ hunts
  async function hunts() {
    const { hunts: hs } = await api.huntingList();
    const h = S.hunt && hs.find((x) => x.id === S.hunt);
    if (h) return huntDetail(h);
    body().innerHTML = `<div class="in-page">${hs.length ? `<div class="ui-table-wrap"><table class="in-table"><caption class="in-sr-only">Hunts</caption><thead><tr><th>Hunt</th><th>Verdict</th><th>Status</th><th>Outcome</th><th class="num">Hosts</th><th></th></tr></thead><tbody>${hs.map((x) => `<tr><td><strong>${e(x.title)}</strong><div>${techChips(x.techniques)}</div></td><td>${chip(x.verdict.overall, { tone: OVERALL[x.verdict.overall] || "neutral" })}</td><td>${e(x.status)}</td><td>${e(x.outcome || "none yet")}</td><td class="num">${x.assets.length}</td><td><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-open="${x.id}">Open</button></td></tr>`).join("")}</tbody></table></div>`
      : emptyState({ title: "No hunts yet", body: "Start one from a proposal or a threat-intelligence report, or write your own below.", iconName: "search" })}
      <details class="in-panel"><summary><strong>Start a hunt of your own</strong></summary><form id="hf" class="in-page" style="margin-top:8px"><label class="in-field"><span>Title</span><input class="sx-field" name="title" required maxlength="200"></label><label class="in-field"><span>Hypothesis: what do you expect to find, and why?</span><textarea class="sx-field" name="hypothesis" rows="3" required></textarea></label><div><button type="submit" class="ui-btn">Create</button></div></form></details></div>`;
    body().querySelectorAll("[data-open]").forEach((b) => b.addEventListener("click", async () => { S.hunt = Number(b.dataset.open); await show(); }));
    $("#hf").addEventListener("submit", async (ev) => { ev.preventDefault(); try { const r = await api.huntingCreate({ title: ev.target.title.value, hypothesis: ev.target.hypothesis.value }); S.hunt = r.id; await show(); } catch (er) { toast(er.message, { tone: "bad" }); } });
  }

  function huntDetail(h) {
    const v = h.verdict;
    body().innerHTML = `<div class="in-page"><p><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="back">&larr; All hunts</button></p>
      <div class="in-row"><h3 style="margin:0">${e(h.title)}</h3>${chip(v.overall, { tone: OVERALL[v.overall] || "neutral" })}</div><p>${e(h.hypothesis)}</p><div>${techChips(h.techniques)}</div>
      <dl class="in-kv"><dt>Hosts in scope</dt><dd>${h.assets.map(e).join(", ") || "none"}</dd><dt>Data you need</dt><dd>${h.data_sources.map(e).join("; ") || "not specified"}</dd></dl>
      <div id="hd-kpis" class="sx-kpis mx-kpis"></div><p>${e(h.summary.headline)}</p>${h.summary.executive_summary.map((x) => `<p class="ui-muted">${e(x)}</p>`).join("")}
      ${v.correlated_entities.length ? `<div class="in-callout warn">The same entity appears in more than one lead: ${v.correlated_entities.map(e).join(", ")}</div>` : ""}
      ${h.queries.length ? `<div class="in-panel in-toolbar"><button type="button" class="ui-btn" id="run-all">Run all leads in the SIEM</button><label class="in-seg-wrap">Look back <select class="sx-field" id="ra-earliest"><option value="-24h">24 hours</option><option value="-7d">7 days</option><option value="-30d">30 days</option><option value="-90d">90 days</option><option value="-180d">180 days (needs a reason)</option></select></label><label class="in-seg-wrap">Why (past 90 days) <input class="sx-field" id="ra-why" size="30" placeholder="at least 20 characters"></label></div>` : ""}
      <h3>Leads</h3><p class="in-note">Run a lead in your SIEM from here (needs a "Splunk search" connection), or run the query yourself and record the result. Then say what you made of it. Unassessed hits are treated as possible true positives, never as benign.</p>
      ${h.queries.length ? h.queries.map((q, i) => `<div class="in-panel in-page"><div class="in-row"><strong>${e(q.technique)}: ${e(q.name)}</strong>${chip(v.leads[i], { tone: LEAD[v.leads[i]] || "neutral" })}</div><pre class="in-pre">${e(q.query)}</pre>
        ${q.ran_at ? `<p class="ui-muted">Ran ${e(fmtWhen(q.ran_at))} over ${e(q.window || "")}: ${q.error ? `failed (${e(q.error)})` : `${q.count} event(s)`}</p>` : ""}
        ${q.sample && q.sample.length ? `<div class="ui-table-wrap"><table class="in-table"><tbody>${q.sample.slice(0, 5).map((row) => `<tr>${Object.entries(row).slice(0, 6).map(([k, val]) => `<td><span class="ui-muted">${e(k)}</span> ${e(String(val))}</td>`).join("")}</tr>`).join("")}</tbody></table></div>` : ""}
        <div class="in-toolbar"><label class="in-seg-wrap">Result <select class="sx-field" data-q="${i}">${RESULTS.map((r) => `<option value="${r}"${(q.result || "") === r ? " selected" : ""}>${r || "(not recorded)"}</option>`).join("")}</select></label><label class="in-seg-wrap">My assessment <select class="sx-field" data-a="${i}">${ASSESS.map((r) => `<option value="${r}"${(q.assessment || "") === r ? " selected" : ""}>${r || "(not assessed)"}</option>`).join("")}</select></label><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-run="${i}">Run in SIEM</button></div></div>`).join("") : '<p class="ui-muted">No queries were generated; write them for your data model.</p>'}
      <form id="df" class="in-panel in-page"><label class="in-field"><span>Notes and findings</span><textarea class="sx-field" name="notes" rows="4">${e(h.notes || "")}</textarea></label><label class="in-field"><span>Follow-ups</span><textarea class="sx-field" name="follow_ups" rows="2">${e(h.follow_ups || "")}</textarea></label>
        <div class="in-toolbar"><label class="in-seg-wrap">Status <select class="sx-field" name="status">${["proposed", "active", "closed"].map((s) => `<option${s === h.status ? " selected" : ""}>${s}</option>`).join("")}</select></label><label class="in-seg-wrap">Outcome <select class="sx-field" name="outcome">${["", "confirmed", "not-found", "needs-data"].map((s) => `<option value="${s}"${(h.outcome || "") === s ? " selected" : ""}>${s || "(none yet)"}</option>`).join("")}</select></label>
        <label class="in-seg-wrap"><input type="checkbox" name="detection_created"${h.detection_created ? " checked" : ""}> This hunt led to a new detection</label></div>
        <div class="in-actions"><button type="submit" class="ui-btn">Save</button><a class="ui-btn ui-btn-ghost" href="/api/hunting/hunts/${h.id}/report?format=html">Report (HTML)</a><a class="ui-btn ui-btn-ghost" href="/api/hunting/hunts/${h.id}/report?format=md">Markdown for a ticket</a></div></form></div>`;
    const t = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#hd-kpis"), [t("r", "Leads run", `${h.summary.run} of ${h.summary.total}`), t("h", "Returned results", h.summary.with_hits, { tone: h.summary.with_hits ? "warn" : "" }), t("e", "Entities in the results", h.summary.entities.length), t("g", "Techniques without a rule", h.summary.gaps.length, { tone: h.summary.gaps.length ? "warn" : "good" })], () => {});
    $("#back").addEventListener("click", async () => { S.hunt = null; await show(); });
    const collect = () => h.queries.map((q, i) => ({ ...q, result: container.querySelector(`[data-q="${i}"]`).value || null, assessment: container.querySelector(`[data-a="${i}"]`).value || null }));
    body().querySelectorAll("[data-run]").forEach((b) => b.addEventListener("click", async () => {
      const i = Number(b.dataset.run);
      try {
        const pre = await api.huntingRunQuery(h.id, i, {});
        if (!(await confirmBox({ title: "Run this read-only search", confirmLabel: "Run search", body: `<p>It runs in "${e(pre.connection)}" over the last 24 hours.</p><pre>${e(pre.query)}</pre>` }))) return;
        const done = await api.huntingRunQuery(h.id, i, { confirm: true });
        toast(`The search found ${done.query.count} event(s).`, { tone: "good" }); await show();
      } catch (er) { toast(er.message, { tone: "bad" }); }
    }));
    const ra = $("#run-all");
    if (ra) ra.addEventListener("click", async () => {
      const b = { earliest: $("#ra-earliest").value, justification: $("#ra-why").value };
      try {
        const pre = await api.huntingRunAll(h.id, b);
        if (!(await confirmBox({ title: "Run all leads", confirmLabel: "Run them", body: `<p>${e(plainMessage(pre.message))}</p><pre>${e(pre.leads.map((l) => l.name).join("\n") || "none to run")}</pre>${pre.not_run_because_of_the_cap ? `<p class="ui-muted">${pre.not_run_because_of_the_cap} more are held back by the per-run cap of ${pre.cap}.</p>` : ""}` }))) return;
        const done = await api.huntingRunAll(h.id, { ...b, confirm: true });
        toast(`Ran ${done.ran} lead(s); ${done.failed} failed.`, { tone: done.failed ? "bad" : "good" }); await show();
      } catch (er) { toast(er.message, { tone: "bad" }); }
    });
    $("#df").addEventListener("submit", async (ev) => {
      ev.preventDefault(); const f = ev.target;
      const b = { notes: f.notes.value, follow_ups: f.follow_ups.value, status: f.status.value, detection_created: f.detection_created.checked, queries: collect() }; if (f.outcome.value) b.outcome = f.outcome.value;
      try { await api.huntingUpdate(h.id, b); toast("Saved.", { tone: "good" }); await show(); } catch (er) { toast(er.message, { tone: "bad" }); }
    });
  }

  // ------------------------------------------------------------------ alerts
  async function alerts() {
    const { alerts: as } = await api.socAlerts();
    const a = S.alert && as.find((x) => x.id === S.alert);
    if (a) return alertDetail(await api.socAlert(a.id));
    const list = as.filter((x) => (!S.alertStatus || x.status === S.alertStatus) && (!S.alertSev || x.severity === S.alertSev) && (!S.alertQ || `${x.title} ${x.asset || ""} ${x.rule_name || ""} ${x.technique || ""} ${x.source}`.toLowerCase().includes(S.alertQ.toLowerCase())));
    body().innerHTML = `<div class="in-page"><div class="in-toolbar" role="search"><input type="search" class="sx-field" id="al-q" placeholder="Search title, host, rule, technique" value="${e(S.alertQ)}" aria-label="Search alerts">
        <select class="sx-field" id="al-s" aria-label="Status"><option value="">Any status</option>${["new", "investigating", "closed"].map((x) => `<option${S.alertStatus === x ? " selected" : ""}>${x}</option>`).join("")}</select>
        <select class="sx-field" id="al-v" aria-label="Severity"><option value="">Any severity</option>${["Critical", "High", "Medium", "Low", "Informational"].map((x) => `<option${S.alertSev === x ? " selected" : ""}>${x}</option>`).join("")}</select><span class="ui-muted mx-count" role="status" aria-live="polite">${list.length} of ${as.length}</span></div>
      ${list.length ? `<ol class="in-feed" aria-label="Alerts">${list.map((x) => `<li class="in-item in-tone-${SEV_TONE[x.severity] === "bad" ? "bad" : SEV_TONE[x.severity] === "warn" ? "warn" : "neutral"}"><div class="in-item-main"><div class="in-item-title">${severityChip(x.severity)}<button type="button" data-open="${x.id}">${e(x.title)}</button></div>
        <p class="in-item-why"><b>Why it ranks here.</b> ${x.context.reasons.map(e).join("; ") || "No extra context."}</p><div class="in-item-meta"><span>${e(x.source)}${x.rule_name ? ` &middot; ${e(x.rule_name)}` : ""}</span>${x.asset ? `<span>host ${e(x.asset)}</span>` : ""}${x.technique ? `<a class="in-tok" href="/hunting?technique=${encodeURIComponent(x.technique)}" data-link>${e(x.technique)}</a>` : ""}${chip(x.status)}${x.disposition ? chip(x.disposition) : ""}</div></div>
        <div class="in-item-side"><div class="in-score">${x.context.priority}<small>priority</small></div></div></li>`).join("")}</ol>`
        : emptyState({ title: as.length ? "No alert matches" : "No alerts yet", body: as.length ? "Loosen a filter." : "Send alerts from your SIEM or XDR with a soc:write API key, or load simulated data from Connections.", actionLabel: as.length ? "" : "Connections", actionHref: "/connections", iconName: "bell" })}</div>`;
    const redo = debounce(() => alerts(), 220);
    $("#al-q").addEventListener("input", (ev) => { S.alertQ = ev.target.value; redo(); }); $("#al-s").addEventListener("change", (ev) => { S.alertStatus = ev.target.value; alerts(); }); $("#al-v").addEventListener("change", (ev) => { S.alertSev = ev.target.value; alerts(); });
    body().querySelectorAll("[data-open]").forEach((b) => b.addEventListener("click", async () => { S.alert = Number(b.dataset.open); await show(); }));
  }
  const table = (rows, head) => (rows.length ? `<div class="ui-table-wrap"><table class="in-table"><thead><tr>${head.map((x) => `<th>${x}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>` : "");
  function invPanel(r) {
    if (!r) return '<p class="ui-muted">Not investigated yet.</p>';
    const inv = r.investigation; const rep = inv.report;
    const head = `<div class="in-panel in-page"><div class="in-row">${chip(r.verdict, { tone: VERDICT[r.verdict] || "neutral" })}<span>confidence ${e(r.confidence)}</span><span class="ui-muted">${e(fmtWhen(r.created_at))}</span></div><p class="in-note">A recommendation for you to validate; nothing has been closed.</p>${rep ? `<p>${e(rep.gist)}</p>` : ""}<ul class="mx-list">${r.reasons.map((x) => `<li>${e(x)}</li>`).join("")}</ul></div>`;
    const md = `<details><summary>Report to paste into the ticket</summary><div class="in-actions">${copyButton(r.report_md, "Copy report")}</div><pre class="in-pre">${e(r.report_md)}</pre></details>`;
    if (!rep) return head + md;
    const att = rep.attack; const sec = (t, inner) => `<div class="in-panel"><h4 style="margin-top:0">${t}</h4>${inner}</div>`;
    return head + `<div class="in-cols">${sec("Historical correlation", rep.history.length ? `<ul class="mx-list">${rep.history.map((x) => `<li>${e(x.text)}</li>`).join("")}</ul>` : '<p class="ui-muted">The alert names no host, user or address to correlate.</p>')}
      ${sec("Associated entities", table(rep.entities.map((x) => [e(x.kind), e(x.value), e(x.detail)]), ["Kind", "Value", "Detail"]) || '<p class="ui-muted">None named in the alert.</p>')}
      ${sec("ATT&amp;CK", att ? `<p><a class="in-tok" href="/hunting?technique=${encodeURIComponent(att.id)}" data-link>${e(att.id)}</a> <strong>${e(att.name || "")}</strong> ${att.tactics.length ? `&middot; ${att.tactics.map(e).join(", ")}` : ""}</p>${att.what_to_check ? `<p>Check next: ${e(att.what_to_check)}</p>` : ""}${att.data_sources.length ? `<p class="ui-muted">Look in: ${att.data_sources.map(e).join("; ")}</p>` : ""}` : '<p class="ui-muted">The alert carries no technique.</p>')}
      ${sec("Attack flow", (rep.flow.stages.length ? `<p class="ui-muted">${rep.flow.stages.map(e).join(" &rarr; ")}</p>` : "") + table(rep.flow.steps.map((s) => [e(s.at || ""), (s.current ? "<strong>" : "") + e(s.title) + (s.current ? "</strong>" : ""), e(s.tactic || "none"), e(s.technique || "none")]), ["When", "Alert", "Tactic", "Technique"]))}
      ${sec("Indicators", inv.indicators.length ? table(inv.indicators.map((x) => [e(x.value), e(x.type), e(x.result || "not looked up"), x.malicious == null ? "none" : `${e(String(x.malicious))}${x.total ? ` of ${x.total}` : ""}`]), ["Indicator", "Type", "Result", "Flagged"]) + (inv.lookup_note ? `<p class="ui-muted">${e(inv.lookup_note)}</p>` : "") : '<p class="ui-muted">None in the alert.</p>')}
      ${sec("Blast radius", `<p>${e(rep.blast_radius.text)} <span class="ui-muted">Scope: ${e(rep.blast_radius.scope)}.</span></p>${rep.blast_radius.exposed.length ? `<ul class="mx-list">${rep.blast_radius.exposed.map((x) => `<li>${e(x)}</li>`).join("")}</ul>` : ""}`)}
      ${sec("What your tools did", `<p>${rep.tool_action.text ? `Reported outcome: ${e(rep.tool_action.text)}. ` : ""}${e(rep.tool_action.advice)}</p>`)}
      ${sec("Recommended actions", `<ul class="mx-list">${rep.actions.map((x) => `<li><strong>${e(x.action)}</strong>: ${e(x.why)}</li>`).join("")}</ul><div id="rec-out"></div>`)}</div>
      ${rep.widen_note ? `<div class="in-callout warn">${e(rep.widen_note)}</div>` : ""}
      ${sec("References", `<ul class="mx-list">${rep.references.map((x) => `<li>${e(x.kind)}: ${e(x.name)}${x.detail ? ` <span class="ui-muted">(${e(x.detail)})</span>` : ""}</li>`).join("")}</ul>`)}
      ${sec("Follow-ups", `<div id="fu-list">${rep.followups.map((f) => `<p><strong>${e(f.question)}</strong><br>${e(f.answer)}</p>`).join("") || '<p class="ui-muted">None asked yet.</p>'}</div>
        <div class="in-toolbar"><select id="fu-kind" class="sx-field" aria-label="Follow-up question"><option value="similar-alerts">Similar alerts involving</option><option value="entity-history">History of</option><option value="indicator-sightings">Where else was seen</option></select><input id="fu-value" class="sx-field" placeholder="host, user, address, domain or hash" aria-label="Value to ask about"><label class="in-seg-wrap"><input type="checkbox" id="fu-siem"> also search the SIEM (read-only)</label><button type="button" class="ui-btn ui-btn-ghost" id="fu-ask">Ask</button></div>`)}` + md;
  }
  async function alertDetail(a) {
    const c = a.context; let inv = null;
    try { inv = await api.socInvestigation(a.id); } catch { inv = null; }
    if (!alive) return;
    body().innerHTML = `<div class="in-page"><p><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="back">&larr; All alerts</button></p>
      <div class="in-row">${severityChip(a.severity)}<h3 style="margin:0">${e(a.title)}</h3></div><div class="in-badge-row">${chip(a.source)}${a.rule_name ? chip(`rule ${a.rule_name}`) : ""}${a.asset ? chip(`host ${a.asset}`) : ""}${a.technique ? `<a class="in-tok" href="/hunting?technique=${encodeURIComponent(a.technique)}" data-link>${e(a.technique)}</a>` : ""}${chip(a.status)}</div><p>${e(a.detail || "")}</p>
      <div class="in-cols in-cols-2"><div class="in-page"><div class="in-panel"><h3>What Quanta knows about this host</h3><p>Priority <strong>${c.priority}</strong>: ${c.reasons.map(e).join("; ")}.</p><p>Owner: ${e(c.owner || "none recorded")} &middot; ${c.open_findings} open finding(s), ${c.kev_findings} known-exploited.</p>
        ${c.findings.length ? `<ul class="mx-list">${c.findings.map((f) => `<li>${f.kev ? chip("KEV", { tone: "bad" }) + " " : ""}${f.related_to_alert ? chip("matches this alert", { tone: "warn" }) + " " : ""}<a href="/queue?highlight=${encodeURIComponent(f.id)}" data-link>${e(f.id)}</a> ${e(f.title || "")} <span class="ui-muted">(${e(f.severity || "")}${f.cve ? `, ${e(f.cve)}` : ""})</span></li>`).join("")}</ul>` : ""}</div>
        <div class="in-panel in-page"><h3>L1 investigation</h3><p class="in-note">Classifies the alert, reads the history of the rule and host, extracts the indicators and weighs the signals. Looking up indicators sends only the public ones to your reputation connection; searching your SIEM is read-only. Both ask first.</p>
          <div class="in-toolbar"><label class="in-seg-wrap"><input type="checkbox" id="inv-rep"> Look up indicators</label><label class="in-seg-wrap"><input type="checkbox" id="inv-siem"> Search the SIEM for matching events</label><button type="button" class="ui-btn" id="inv-run">Investigate</button></div>
          <div class="in-toolbar"><label class="in-seg-wrap">Look back <input id="inv-days" class="sx-field" type="number" min="1" max="365" placeholder="90" style="width:6em"> days</label><label class="in-seg-wrap">Why (needed past 90 days) <input id="inv-why" class="sx-field" size="30" placeholder="at least 20 characters"></label></div><div id="inv-out">${invPanel(inv)}</div></div>
        ${c.runbook ? `<div class="in-panel"><h3>Runbook: ${e(c.runbook.title)}</h3><ol class="mx-list">${c.runbook.steps.map((s) => `<li>${e(s)}</li>`).join("")}</ol><p class="in-note">Quanta shows the steps; responding stays with your team or SOAR.</p></div>` : ""}</div>
        <aside class="in-page in-sticky"><form id="af" class="in-panel in-page"><h3>Decide</h3><label class="in-field"><span>Status</span><select class="sx-field" name="status">${["new", "investigating", "closed"].map((s) => `<option${s === a.status ? " selected" : ""}>${s}</option>`).join("")}</select></label>
          <label class="in-field"><span>Disposition</span><select class="sx-field" name="disposition">${["", "true-positive", "benign", "false-positive", "needs-data"].map((s) => `<option value="${s}"${(a.disposition || "") === s ? " selected" : ""}>${s || "(none yet)"}</option>`).join("")}</select></label>
          <label class="in-field"><span>Assignee</span><input class="sx-field" name="assignee" value="${e(a.assignee || "")}" placeholder="name@company.com"></label><label class="in-field"><span>Notes</span><textarea class="sx-field" name="notes" rows="4">${e(a.notes || "")}</textarea></label><div><button type="submit" class="ui-btn">Save</button></div></form></aside></div></div>`;
    $("#back").addEventListener("click", async () => { S.alert = null; await show(); });
    wireCopy(body(), (t) => copyText(t, "Copied"));
    const ask = $("#fu-ask");
    if (ask) ask.addEventListener("click", async () => {
      const b = { kind: $("#fu-kind").value, value: $("#fu-value").value, siem: $("#fu-siem").checked };
      try {
        if (b.siem) { const pre = await api.socFollowUp(a.id, b); if (!(await confirmBox({ title: "Search the SIEM", confirmLabel: "Search", body: `<p>${e(plainMessage(pre.message))}</p><p class="ui-muted">Connection: ${e(pre.siem_connection)}. Read only.</p>` }))) return; b.confirm = true; }
        await api.socFollowUp(a.id, b); toast("Added to the report.", { tone: "good" }); await show();
      } catch (er) { toast(er.message, { tone: "bad" }); }
    });
    const rec = $("#rec-out");
    if (rec) api.socRecommendPlaybook(a.id).then((r) => { rec.innerHTML = r.recommendations.length ? `<p class="in-note">Playbooks that could carry this out (${e(r.basis)}):</p><ul class="mx-list">${r.recommendations.map((x) => `<li><a href="/soar" data-link><strong>${e(x.name)}</strong></a>: ${e(x.why)}${x.needs_second_person ? " Needs a second person." : ""}</li>`).join("")}</ul><p class="in-note">Start one on the SOAR page; a dry run comes first.</p>` : ""; }).catch(() => {});
    $("#inv-run").addEventListener("click", async () => {
      const b = { reputation: $("#inv-rep").checked, siem: $("#inv-siem").checked }; const days = Number($("#inv-days").value);
      if (days) { b.lookback_days = days; b.justification = $("#inv-why").value; }
      try {
        if (b.reputation || b.siem) {
          const pre = await api.socInvestigate(a.id, b);
          const html = `${pre.indicators_that_would_be_sent && pre.indicators_that_would_be_sent.length ? `<p>These public indicators will be sent to "${e(pre.reputation_connection)}":</p><pre>${e(pre.indicators_that_would_be_sent.join("\n"))}</pre>` : ""}${pre.siem_connection ? `<p>Read-only searches will run in "${e(pre.siem_connection)}".</p>` : ""}`;
          if (!(await confirmBox({ title: "Look outside Quanta", confirmLabel: "Continue", body: html || "<p>Continue?</p>" }))) return; b.confirm = true;
        }
        await api.socInvestigate(a.id, b); toast("Investigation recorded.", { tone: "good" }); await show();
      } catch (er) { toast(er.message, { tone: "bad" }); }
    });
    $("#af").addEventListener("submit", async (ev) => { ev.preventDefault(); const f = ev.target; const b = { status: f.status.value, assignee: f.assignee.value, notes: f.notes.value }; if (f.disposition.value) b.disposition = f.disposition.value; try { await api.socUpdateAlert(a.id, b); toast("Saved.", { tone: "good" }); await show(); } catch (er) { toast(er.message, { tone: "bad" }); } });
  }

  // ------------------------------------------------------------------ detections
  async function detections() {
    const o = await api.detectionsOverview(); const cov = coverageBar(o.coverage.estate_covered, o.coverage.estate_techniques); const board = tierBoard(o.rules);
    body().innerHTML = `<div class="in-page"><div id="dt-kpis" class="sx-kpis mx-kpis"></div><p class="in-note">${e(o.note)} Window: ${o.window_days} days.</p>
      <div class="in-actions"><button type="button" class="ui-btn ui-btn-ghost" id="snap">Record a snapshot</button><a class="ui-btn ui-btn-ghost" href="/api/detections/report?format=html">Summary report</a><span class="ui-muted">One snapshot is also taken weekly.</span></div>
      <h3>Rule health</h3>${o.rules.length ? `<div class="in-board" role="list">${board.map((c) => `<section class="in-col" role="listitem" aria-label="${e(TIER_LABEL[c.tier] || c.tier)}"><h4>${chip(TIER_LABEL[c.tier] || c.tier, { tone: TIER[c.tier] || "neutral" })}<span>${c.rules.length}</span></h4>${c.rules.map((r) => `<button type="button" class="in-mini" data-rule="${o.rules.indexOf(r)}"><strong>${e(r.rule)}</strong><small>${e(r.metrics.recommendation)} &middot; noise ${fmtPct(r.metrics.noise_rate)} &middot; ${r.metrics.decided} decided</small></button>`).join("") || '<p class="in-empty-col">None in this tier.</p>'}</section>`).join("")}</div>`
        : emptyState({ title: "No rules or alerts yet", body: "Import Sigma rules below and send alerts that name their rule. Health needs decided alerts to say anything.", iconName: "rules" })}
      <div class="in-cols"><div class="in-panel"><h3>ATT&amp;CK coverage of your estate</h3>${cov.pct === null ? '<p class="ui-muted">No techniques are tagged on current findings.</p>' : barRow({ label: "Techniques in open findings claimed by an enabled rule", value: `${cov.covered} of ${cov.total}`, ratio: cov.covered / cov.total, tone: cov.pct >= 70 ? "good" : cov.pct >= 30 ? "warn" : "bad", sub: `${cov.pct}%` })}
          ${o.coverage.gaps.length ? `<h4>Gaps</h4><ul class="mx-list">${o.coverage.gaps.map((g) => `<li><a class="in-tok" href="/hunting?technique=${encodeURIComponent(g.technique_id)}" data-link>${e(g.technique_id)}</a> ${e(g.technique_name)}: no enabled rule${g.hunt_queries ? "; hunt queries exist" : "; no hunt queries either"}</li>`).join("")}</ul>` : ""}</div>
        <div class="in-panel in-page"><h3>Rule inventory</h3><form id="imp" class="in-page"><label class="in-field"><span>Import Sigma rules (YAML file)</span><input type="file" name="file" accept=".yml,.yaml,.txt" required></label><div><button type="submit" class="ui-btn ui-btn-ghost">Import</button></div></form>
          <form id="addr" class="in-page"><label class="in-field"><span>Or add a rule by name, exactly as your alerts carry it</span><input class="sx-field" name="name" required></label><div class="in-toolbar"><input class="sx-field" name="platform" placeholder="Platform: Splunk, XSIAM, Sentinel" aria-label="Platform"><input class="sx-field" name="techniques" placeholder="Techniques: T1190, T1059" aria-label="ATT&CK techniques"></div><div><button type="submit" class="ui-btn ui-btn-ghost">Add</button></div></form></div></div>
      ${o.history.length ? `<p class="in-note">Snapshots: ${o.history.map((s) => `${e(s.created_at.slice(0, 10))} (${s.totals.rules} rules, noise ${fmtPct(s.totals.noise_rate)})`).join("; ")}</p>` : ""}</div>`;
    const t = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#dt-kpis"), [t("r", "Rules judged", o.totals.rules), t("n", "Noisy or critical noise", o.tier_counts.noisy + o.tier_counts.critical_noise, { tone: o.tier_counts.noisy + o.tier_counts.critical_noise ? "danger" : "good" }), t("nr", "Overall noise rate", fmtPct(o.totals.noise_rate)), t("c", "ATT&CK coverage of your estate", o.coverage.pct === null ? "n/a" : `${o.coverage.pct}%`, { tone: o.coverage.pct !== null && o.coverage.pct < 30 ? "warn" : "" })], () => {});
    $("#snap").addEventListener("click", act(() => api.detectionsAssess(), "Snapshot recorded."));
    body().querySelectorAll("[data-rule]").forEach((b) => b.addEventListener("click", () => ruleDrawer(o.rules[Number(b.dataset.rule)])));
    $("#imp").addEventListener("submit", async (ev) => { ev.preventDefault(); try { const r = await api.detectionsImport(await ev.target.file.files[0].text()); toast(`${r.imported} rule(s) imported.`, { tone: "good" }); await show(); } catch (er) { toast(er.message, { tone: "bad" }); } });
    $("#addr").addEventListener("submit", async (ev) => { ev.preventDefault(); const f = ev.target; try { await api.detectionsAddRule({ name: f.name.value, platform: f.platform.value || null, techniques: f.techniques.value.split(",").map((x) => x.trim()).filter(Boolean) }); toast("Rule added.", { tone: "good" }); await show(); } catch (er) { toast(er.message, { tone: "bad" }); } });
  }
  function ruleDrawer(r) {
    const m = r.metrics; const tu = r.tuning;
    const d = openDrawer({ title: r.rule, width: 640, html: `<div class="in-page"><div class="in-badge-row">${chip(m.tier_label, { tone: TIER[m.tier] || "neutral" })}${chip(m.recommendation)}${r.platform ? chip(r.platform) : chip("not in the inventory")}</div>
      <p>${m.alerts} alert(s), ${m.decided} decided: ${m.tp} true positive, ${m.benign} benign, ${m.fp} false positive. Median time to close ${m.median_resolution_hours ?? "n/a"} hours.</p>
      <p>${r.techniques.map((t) => `<a class="in-tok" href="/hunting?technique=${encodeURIComponent(t)}" data-link>${e(t)}</a>`).join(" ")}</p><p class="ui-muted">Noise by week: ${m.trend.map((w) => (w.noise_rate === null ? "none" : `${Math.round(w.noise_rate * 100)}%`)).join(", ")}</p>
      ${m.recurring_noise_entities.length ? `<h3>Recurring noise</h3><ul class="mx-list">${m.recurring_noise_entities.map((x) => `<li>${e(x.kind)} ${e(x.value)}: ${x.alerts} noise alert(s), ${fmtPct(x.share)} of the noise</li>`).join("")}</ul>` : ""}
      <h3>Tuning</h3>${tu ? `<p><strong>Suggested change:</strong> exclude ${tu.exclude_hosts.map(e).join(", ")}. ${e(tu.basis)} Estimated noise reduction ${fmtPct(tu.estimated_noise_reduction)}. <span class="ui-muted">${e(tu.note || "")}</span></p>${tu.before ? `<div class="in-cols"><div><strong>Before</strong><pre class="in-pre">${e(tu.before)}</pre></div><div><strong>After</strong><pre class="in-pre">${e(tu.after)}</pre></div></div>` : ""}` : '<p class="ui-muted">No single host accounts for enough of the noise to suggest an exclusion.</p>'}
      <div class="in-actions"><a class="ui-btn ui-btn-ghost" href="/api/detections/report?rule=${encodeURIComponent(r.rule)}&format=html">Tuning report (HTML)</a><a class="ui-btn ui-btn-ghost" href="/api/detections/report?rule=${encodeURIComponent(r.rule)}">Markdown for a ticket</a>
        ${r.rule_id ? `<button type="button" class="ui-btn ui-btn-ghost" data-toggle="${r.rule_id}">${r.enabled ? "Disable in inventory" : "Enable in inventory"}</button><button type="button" class="ui-btn ui-btn-ghost" data-del="${r.rule_id}">Remove</button>` : ""}</div></div>` });
    d.body.querySelectorAll("[data-toggle]").forEach((t) => t.addEventListener("click", async () => { try { await api.detectionsToggle(Number(t.dataset.toggle), !r.enabled); d.close(); await show(); } catch (er) { toast(er.message, { tone: "bad" }); } }));
    d.body.querySelectorAll("[data-del]").forEach((t) => t.addEventListener("click", async () => { if (!(await confirmBox({ title: "Remove this rule", confirmLabel: "Remove", danger: true, body: "<p>It leaves the inventory. Alerts that named it are kept.</p>" }))) return; try { await api.detectionsDelete(Number(t.dataset.del)); d.close(); await show(); } catch (er) { toast(er.message, { tone: "bad" }); } }));
  }

  // ------------------------------------------------------------------ use-case pipeline
  async function usecases() {
    let r; try { r = await api.detectionUsecases(); } catch (er) { body().innerHTML = failState(er, "Use cases are for administrators"); return; }
    const board = usecaseBoard(r.use_cases);
    body().innerHTML = `<div class="in-page"><p class="in-note">${e(r.note)}</p>${r.use_cases.length ? `<div class="in-board" role="list">${board.map((c) => `<section class="in-col" role="listitem" aria-label="${e(c.stage)}"><h4>${chip(c.stage, { tone: c.stage === "implemented" ? "good" : c.stage === "proposed" ? "accent" : "neutral" })}<span>${c.items.length}</span></h4>${c.items.map((u) => `<button type="button" class="in-mini" data-uc="${e(u.key)}"><strong>${e(u.title)}</strong><small>${e(u.kind)} &middot; score ${u.score} &middot; ${e(u.level || "")}</small></button>`).join("") || '<p class="in-empty-col">Empty.</p>'}</section>`).join("")}</div>`
      : emptyState({ title: "No use cases to propose", body: "They are built from findings, reports, hunts and alerts. Import some of each, then come back.", actionLabel: "Threat intel", actionHref: "/threat-intel", iconName: "rules" })}</div>`;
    body().querySelectorAll("[data-uc]").forEach((b) => b.addEventListener("click", () => ucDrawer(r.use_cases.find((u) => u.key === b.dataset.uc))));
  }
  function ucDrawer(u) {
    const d = openDrawer({ title: u.title, width: 680, html: `<div class="in-page"><div class="in-badge-row">${chip(u.status, { tone: u.status === "implemented" ? "good" : "accent" })}${chip(u.kind)}${chip(`score ${u.score}`)}${(u.techniques || []).map((t) => `<a class="in-tok" href="/hunting?technique=${encodeURIComponent(t)}" data-link>${e(t)}</a>`).join("")}</div>
      <p>${e(u.hypothesis)}</p>${u.evidence && u.evidence.reasons ? `<h3>Why it was proposed</h3><ul class="mx-list">${u.evidence.reasons.map((x) => `<li>${e(x)}</li>`).join("")}</ul>` : ""}
      ${u.data_sources && u.data_sources.length ? `<p class="ui-muted">Data needed: ${u.data_sources.map(e).join("; ")}</p>` : ""}
      <h3>Sigma draft</h3><p class="in-note">A draft is never counted as coverage until a rule is enabled.</p><div class="in-actions">${copyButton(u.sigma || "", "Copy Sigma")}</div><pre class="in-pre">${e(u.sigma || "")}</pre>
      <h3>Test plan</h3><ol class="mx-list">${(u.test_plan || []).map((x) => `<li>${e(x)}</li>`).join("")}</ol><h3>Expected false positives</h3><ul class="mx-list">${(u.expected_false_positives || []).map((x) => `<li>${e(x)}</li>`).join("")}</ul>
      ${u.note ? `<p><em>Decision note: ${e(u.note)}</em></p>` : ""}${u.ai_suggestion ? `<h3>Model suggestion</h3><pre class="in-pre">${e(u.ai_suggestion)}</pre>` : ""}
      <h3>Decide</h3><div class="in-actions">${["accepted", "implemented", "deferred", "rejected", "proposed"].filter((s) => s !== u.status).map((s) => `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-st="${s}">${s === "proposed" ? "Back to proposed" : s[0].toUpperCase() + s.slice(1)}</button>`).join("")}</div></div>` });
    wireCopy(d.body, (t) => copyText(t, "Copied"));
    d.body.querySelectorAll("[data-st]").forEach((b) => b.addEventListener("click", async () => {
      const st = b.dataset.st; let note = "";
      if (st !== "proposed") { note = await askText({ title: `Mark as ${st}`, label: "Why? The reason is kept with the decision.", minLength: 4, multiline: true, confirmLabel: "Record" }); if (note === null) return; }
      try { await api.detectionUsecaseStatus(u.key, { status: st, note }); toast("Recorded.", { tone: "good" }); d.close(); await show(); } catch (er) { toast(er.message, { tone: "bad" }); }
    }));
  }

  // ------------------------------------------------------------------ model helpers (confirm-gated)
  async function ai() {
    let alertsList = []; let ucs = [];
    try { alertsList = (await api.socAlerts()).alerts; } catch { alertsList = []; }
    try { ucs = (await api.detectionUsecases()).use_cases; } catch { ucs = []; }
    body().innerHTML = `<div class="in-page"><div class="in-callout warn"><strong>These two helpers can spend model usage.</strong> Each one first shows the exact prompt that would be sent (free, nothing leaves Quanta). Only a confirmed run calls the model. Output is a draft for you to edit; it is never saved or run for you.</div>
      <div class="in-cols"><form id="ai1" class="in-panel in-page"><h3>Draft a playbook for an alert type</h3><p class="in-note">The prompt carries the alert's category, technique and rule, never its free text. The draft goes through the same validator as any playbook.</p>
        <label class="in-field"><span>Alert</span><select class="sx-field" name="alert">${alertsList.map((a) => `<option value="${a.id}">#${a.id} ${e(a.title)}</option>`).join("") || "<option value=''>No alerts</option>"}</select></label><div><button type="submit" class="ui-btn" ${alertsList.length ? "" : "disabled"}>Preview the prompt</button></div><div id="ai1-out" aria-live="polite"></div></form>
        <form id="ai2" class="in-panel in-page"><h3>Refine a use case</h3><p class="in-note">A sharper hypothesis, evasions, false-positive sources and test ideas. Counts and ids only are sent.</p>
        <label class="in-field"><span>Use case</span><select class="sx-field" name="uc">${ucs.map((u) => `<option value="${e(u.key)}">${e(u.title)}</option>`).join("") || "<option value=''>No use cases</option>"}</select></label><div><button type="submit" class="ui-btn" ${ucs.length ? "" : "disabled"}>Preview the prompt</button></div><div id="ai2-out" aria-live="polite"></div></form></div></div>`;
    const wire = (formSel, outSel, preview, send, render) => $(formSel).addEventListener("submit", async (ev) => {
      ev.preventDefault(); const out = $(outSel);
      try {
        const pre = await preview(ev.target);
        out.innerHTML = `<h4>Prompt preview</h4><p class="in-note">${e(plainMessage(pre.message || ""))}</p><pre class="in-pre in-ai-prompt">${e(pre.prompt)}</pre><button type="button" class="ui-btn" id="${outSel.slice(1)}-go">Ask the model (spends usage)</button>`;
        out.querySelector("button").addEventListener("click", async () => {
          if (!(await confirmBox({ title: "Call the model", confirmLabel: "Ask the model", danger: true, body: "<p>This spends real API usage against your plan and is counted in AI usage. The preview above is exactly what is sent.</p>" }))) return;
          out.querySelector("button").disabled = true;
          try { out.insertAdjacentHTML("beforeend", render(await send(ev.target))); } catch (er) { toast(er.message, { tone: "bad" }); out.querySelector("button").disabled = false; }
        });
      } catch (er) { out.innerHTML = failState(er, "The preview could not be built"); }
    });
    wire("#ai1", "#ai1-out", (f) => api.soarDraftPlaybook(Number(f.alert.value), false), (f) => api.soarDraftPlaybook(Number(f.alert.value), true),
      (r) => `<h4>Draft ${r.draft.ok ? chip("valid", { tone: "good" }) : chip("not valid yet", { tone: "warn" })}</h4><pre class="in-pre">${e(JSON.stringify(r.draft.playbook || r.draft, null, 2))}</pre><p class="in-note">${e(r.note)} Copy it into the <a href="/soar?tab=studio" data-link>SOAR studio</a> to edit and save.</p>`);
    wire("#ai2", "#ai2-out", (f) => api.detectionUsecaseRefine(f.uc.value, false), (f) => api.detectionUsecaseRefine(f.uc.value, true),
      (r) => `<h4>Suggestion</h4><pre class="in-pre">${e(r.use_case.ai_suggestion || "")}</pre><p class="in-note">It is stored beside the use case; open it on the Use cases tab.</p>`);
  }

  async function show() {
    tabs(); resetHost($("#hm-body")).innerHTML = '<div class="ui-skel ui-skel-table"></div>';
    try { await ({ overview, intel, proposals, hunts, alerts, detections, usecases, ai }[S.tab] || alerts)(); } catch (er) { if (alive) body().innerHTML = failState(er, "This could not be loaded"); }
  }
  wireTabBar($("#hm-tabs"), async (id) => { S.tab = id; S.hunt = null; S.alert = null; await show(); });
  await show();
}
