// Notification Settings: who is told about what, and how. The top of the page is a matrix of event x channel built from the real subscriptions (alert rules and
// the report schedule); a subscription can be added or switched on and off with a "review the change" step that shows the exact lines that will differ before
// anything is saved. The YAML editors are still here, under Advanced, for anything the form does not cover.
//
// Honest limits: in-app notifications (the bell and the Inbox) need no subscription - they are computed live. Email needs SMTP on the server
// (SMTP_HOST, SMTP_PORT, SMTP_FROM_ADDRESS); without it a subscription can be previewed and saved but nothing is sent. Sending a test email and running the checks
// are the same confirm-gated actions as before.
import { api } from "../api.js";
import { escapeHtml, flash } from "../dom.js";
import { QUEUE_SCAN_TYPES, SCAN_TYPE_LABELS } from "../scanTypes.js";
import { onCleanup, dataAgeBadge, mountDataAge, skeleton, emptyState } from "../ui.js";
import { modal } from "../sxKit.js";
import { pageHead, pageActions } from "../mxKit.js";
import { icon } from "../icons.js";
import { EVENTS, notificationMatrix, parseSubscriptions, appendSubscription, setSubscriptionEnabled, validateSubscription, splitRecipients, lineDiff } from "../adminLogic.js";

export const title = "Notification Settings";

const CADENCES = ["weekly", "monthly", "quarterly", "half-yearly", "yearly"];
const ALERT_TYPES = [
  { value: "critical", label: "Critical Vulnerabilities" },
  { value: "zero_day", label: "Zero-Day Findings (KEV + Exploit Criteria match)" },
  { value: "threat_intel", label: "Threat Intel Matches (MITRE ATT&CK threat-actor group)" },
];
const scopeOptions = (selected) => `<option value="all"${selected === "all" ? " selected" : ""}>All sub-domains (landscape-wide)</option>` +
  QUEUE_SCAN_TYPES.map((s) => `<option value="${s}"${s === selected ? " selected" : ""}>${escapeHtml(SCAN_TYPE_LABELS[s])}</option>`).join("");

const diffHtml = (before, after) => {
  const d = lineDiff(before, after);
  if (!d.length) return `<p class="ui-muted">No difference.</p>`;
  return `<pre class="ad-codediff" aria-label="Lines that will change">${d.map((l) => `<span class="${l.type === "+" ? "ad-add" : "ad-del"}">${l.type} ${escapeHtml(l.line)}</span>`).join("")}</pre>`;
};

export async function render(container) {
  container.innerHTML = `${skeleton("card", 2)}`;
  let alive = true;
  onCleanup(() => { alive = false; });
  let status; let schedule; let alerts; let assetsData;
  try {
    [status, schedule, alerts, assetsData] = await Promise.all([api.notificationStatus(), api.getReportSchedule(), api.getAlertRules(), api.assetsList()]);
  } catch (err) { container.innerHTML = `<div class="ad-note ad-note-warn" role="alert">Could not load notification settings: ${escapeHtml(err.message)}</div>`; return; }
  if (!alive) return;
  const teams = [...new Set(assetsData.assets.map((a) => a.team).filter(Boolean))].sort();
  const texts = { alert: alerts.rules_text, report: schedule.rules_text };

  const saveText = async (kind, text) => {
    const res = kind === "alert" ? await api.saveAlertRules(text) : await api.saveReportSchedule(text);
    texts[kind] = text; flash(res.message || "Saved.", "success"); paint();
  };
  // Show the exact change, then save. `kind` is "alert" or "report".
  async function confirmSave(kind, next, heading) {
    if (next === texts[kind]) { flash("Nothing changed.", "info"); return; }
    const ok = await modal({ title: heading, confirmLabel: "Save", description: "Review the lines that change. The server checks the whole file and refuses it if it is invalid.",
      body: `${diffHtml(texts[kind], next)}<p class="ad-note" role="note">Subscriptions are saved to the rules file on the server. Changes to notification rules are not written to the Activity Log in this build.</p>` });
    if (!ok) return;
    try { await saveText(kind, next); } catch (err) { flash(err.message, "error"); }
  }

  function paint() {
    if (!alive) return;
    const matrix = notificationMatrix({ alertText: texts.alert, reportText: texts.report, smtp: status.smtp_configured });
    const subs = [...parseSubscriptions(texts.alert).map((s) => ({ ...s, kind: "alert" })), ...parseSubscriptions(texts.report).map((s) => ({ ...s, kind: "report" }))];
    container.innerHTML = `
      ${pageHead({ title: "Notification Settings", sub: `Scheduled reports and alert emails, per event and channel. Checked every ${Math.round(status.check_interval_seconds / 60)} min while the server runs; for delivery independent of uptime point a real cron at "Run checks now".`, rightHtml: dataAgeBadge(Date.now()) })}
      ${status.smtp_configured
        ? `<div class="ad-note ad-note-good" role="note"><strong>Email is on.</strong> SMTP is configured; mail is sent from <code>${escapeHtml(status.from_address)}</code>.</div>`
        : `<div class="ad-note ad-note-warn" role="note"><strong>Email is not configured on this server.</strong> You can preview and save subscriptions, but nothing is sent until an administrator sets <code>SMTP_HOST</code>, <code>SMTP_PORT</code> and <code>SMTP_FROM_ADDRESS</code> (optionally <code>SMTP_USERNAME</code>, <code>SMTP_PASSWORD</code>, <code>SMTP_USE_TLS</code>) on the server and restarts it. Due subscriptions are skipped and reported, never silently dropped.</div>`}
      <section class="ad-card" aria-labelledby="nm-h"><h3 id="nm-h">Who is told about what</h3>
        <div class="ad-tablewrap"><table class="ad-table ad-matrix"><caption class="ui-sr">Notification events by channel</caption>
          <thead><tr><th scope="col">Event</th><th scope="col">In-app</th><th scope="col">Email</th><th scope="col">Recipients</th><th scope="col"><span class="ui-sr">Actions</span></th></tr></thead><tbody>
          ${matrix.map((r) => `<tr><th scope="row"><strong>${escapeHtml(r.label)}</strong><small>${escapeHtml(r.hint)}</small></th>
            <td><span class="ad-cell ${r.inapp.on ? "on" : "off"}"><span aria-hidden="true">${r.inapp.on ? "&#10003;" : "&mdash;"}</span><span>${r.inapp.on ? "On" : "Not applicable"}</span></span><small>${escapeHtml(r.inapp.note)}</small></td>
            <td><span class="ad-cell ${r.email.on ? (r.email.deliverable ? "on" : "warn") : "off"}"><span aria-hidden="true">${r.email.on ? (r.email.deliverable ? "&#10003;" : "!") : "&mdash;"}</span><span>${r.email.on ? "On" : "Off"}</span></span><small>${escapeHtml(r.email.note)}</small></td>
            <td class="ad-recips">${r.email.recipients.length ? r.email.recipients.map((e) => `<span class="ad-pill">${escapeHtml(e)}</span>`).join(" ") : '<span class="ui-muted">nobody</span>'}</td>
            <td><button type="button" class="ui-btn ui-btn-ghost" data-add="${escapeHtml(r.id)}">Add email subscription</button></td></tr>`).join("")}</tbody></table></div></section>

      <section class="ad-card" aria-labelledby="ns-h"><h3 id="ns-h">Subscriptions <span class="ui-muted">(${subs.length})</span></h3>
        ${subs.length ? `<div class="ad-tablewrap"><table class="ad-table"><caption class="ui-sr">All subscriptions</caption><thead><tr><th>Id</th><th>Event</th><th>Scope</th><th>Team</th><th>Recipients</th><th>Enabled</th></tr></thead><tbody>
          ${subs.map((s) => `<tr><td><code>${escapeHtml(s.id || "")}</code></td><td>${escapeHtml(s.kind === "alert" ? (EVENTS.find((e) => e.id === s.alert_type) || { label: s.alert_type }).label : `Report, ${s.cadence || "weekly"}`)}</td><td>${escapeHtml(s.scope || "all")}</td><td>${escapeHtml(s.team || "all teams")}</td>
            <td>${(s.recipients || []).map((e) => escapeHtml(e)).join(", ") || '<span class="ui-muted">none</span>'}</td>
            <td><button type="button" role="switch" class="ad-switch" aria-checked="${s.enabled}" aria-label="${escapeHtml(s.id)} enabled" data-toggle="${escapeHtml(s.kind)}:${escapeHtml(s.id)}"><span></span></button></td></tr>`).join("")}</tbody></table></div>`
          : emptyState({ title: "No subscriptions yet", body: "Add an email subscription from the matrix above. In-app notifications work without one." })}</section>

      <section class="ad-card" aria-labelledby="nt-h"><h3 id="nt-h">Preview, send a test, run the checks</h3>
        <p class="ui-muted">Build a real report or alert email from live data without saving a subscription. Nothing is sent until you give a recipient and tick the confirmation.</p>
        <form class="ad-form ad-form-row" id="preview-form">
          <label class="ad-field">Kind<select name="kind" id="preview-kind"><option value="report">Scheduled report</option><option value="alert">Team alert</option></select></label>
          <label class="ad-field">Sub-domain<select name="scope">${scopeOptions("all")}</select></label>
          <label class="ad-field">Team<select name="team"><option value="">All teams</option>${teams.map((t) => `<option value="${escapeHtml(t)}">${escapeHtml(t)}</option>`).join("")}</select></label>
          <label class="ad-field" id="preview-period-label">Cadence<select name="period">${CADENCES.map((c) => `<option value="${c}">${c[0].toUpperCase() + c.slice(1)}</option>`).join("")}</select></label>
          <label class="ad-field" id="preview-alert-type-label" hidden>Alert type<select name="alert_type">${ALERT_TYPES.map((a) => `<option value="${a.value}">${escapeHtml(a.label)}</option>`).join("")}</select></label>
          <div class="ad-actions"><button type="submit" class="ui-btn">Preview</button></div></form>
        <div id="preview-output" aria-live="polite"></div>
        <div class="ad-actions"><button type="button" class="ui-btn ui-btn-ghost" id="run-checks-now">Run checks now</button><span class="ui-muted">The same check the background timer runs: real sends if SMTP is configured.</span></div>
        <div id="run-checks-output" aria-live="polite"></div></section>

      <details class="ad-card ad-advanced"><summary><strong>Advanced: edit the rules files</strong></summary>
        <p class="ui-muted">The exact YAML the server reads. Saving shows the changed lines first.</p>
        <form class="ad-yaml" data-yaml="report"><label class="ad-field">Scheduled reports<textarea name="rules_text" spellcheck="false" rows="12">${escapeHtml(texts.report)}</textarea></label><button type="submit" class="ui-btn ui-btn-ghost">Review and save report schedule</button></form>
        <form class="ad-yaml" data-yaml="alert"><label class="ad-field">Team alert subscriptions<textarea name="rules_text" spellcheck="false" rows="12">${escapeHtml(texts.alert)}</textarea></label><button type="submit" class="ui-btn ui-btn-ghost">Review and save alert rules</button></form></details>`;
    mountDataAge(container);
    wire();
  }

  async function addSubscription(eventId) {
    const isReport = eventId === "report";
    const existing = parseSubscriptions(isReport ? texts.report : texts.alert).map((s) => s.id);
    const v = await modal({ title: `Add email subscription: ${EVENTS.find((e) => e.id === eventId).label}`, confirmLabel: "Review", wide: true,
      description: status.smtp_configured ? "" : "SMTP is not configured: the subscription will be saved but nothing is sent until it is.",
      body: `<div class="ad-form"><label class="ad-field">Id<input name="id" maxlength="60" placeholder="e.g. infra-critical-platform" required></label>
        <label class="ad-field">Sub-domain<select name="scope">${scopeOptions("all")}</select></label>
        <label class="ad-field">Team<select name="team"><option value="">All teams</option>${teams.map((t) => `<option value="${escapeHtml(t)}">${escapeHtml(t)}</option>`).join("")}</select></label>
        ${isReport ? `<label class="ad-field">Cadence<select name="cadence">${CADENCES.map((c) => `<option>${c}</option>`).join("")}</select></label>` : ""}
        <label class="ad-field">Recipients (emails, separated by commas or spaces)<textarea name="recipients" rows="2" placeholder="team@example.com"></textarea></label></div>`,
      validate: (d) => { const sub = read(d); return Object.values(validateSubscription(sub, existing))[0] || ""; },
      collect: (d) => read(d) });
    if (!v) return;
    function read(d) { const g = (n) => (d.querySelector(`[name=${n}]`) || { value: "" }).value; return { id: g("id").trim(), alert_type: isReport ? undefined : eventId, scope: g("scope"), team: g("team"), cadence: g("cadence") || undefined, recipients: splitRecipients(g("recipients")), enabled: true }; }
    await confirmSave(isReport ? "report" : "alert", appendSubscription(isReport ? texts.report : texts.alert, v, isReport ? "report" : "alert"), "Add this subscription?");
  }

  function wire() {
    container.querySelectorAll("[data-add]").forEach((b) => b.addEventListener("click", () => addSubscription(b.dataset.add)));
    container.querySelectorAll("[data-toggle]").forEach((b) => b.addEventListener("click", () => {
      const [kind, id] = b.dataset.toggle.split(":");
      const on = b.getAttribute("aria-checked") === "true";
      confirmSave(kind, setSubscriptionEnabled(texts[kind], id, !on), `${on ? "Disable" : "Enable"} ${id}?`);
    }));
    container.querySelectorAll("[data-yaml]").forEach((f) => f.addEventListener("submit", (e) => { e.preventDefault(); confirmSave(f.dataset.yaml, f.rules_text.value, `Save the ${f.dataset.yaml === "alert" ? "alert rules" : "report schedule"}?`); }));
    container.querySelector("#preview-kind").addEventListener("change", (e) => {
      const isAlert = e.target.value === "alert";
      container.querySelector("#preview-period-label").hidden = isAlert; container.querySelector("#preview-alert-type-label").hidden = !isAlert;
    });
    const previewOutput = container.querySelector("#preview-output");
    let lastBody = null;
    function renderPreview(body, result) {
      lastBody = body;
      previewOutput.innerHTML = `<h4>Subject</h4><p><strong>${escapeHtml(result.subject)}</strong></p>
        ${typeof result.matched_count === "number" ? `<p class="ui-muted">${result.matched_count} finding(s) currently match.</p>` : ""}
        <h4>Body (plain text)</h4><pre class="ad-code">${escapeHtml(result.body_text)}</pre>
        <div class="ad-note ad-note-warn" role="note">Preview only: nothing has been sent. Give a real recipient and tick the box to send this exact email through the configured SMTP relay.</div>
        <form class="ad-form ad-form-row" id="send-test-form"><label class="ad-field">Recipient<input type="email" name="recipient" placeholder="you@example.com" required></label>
          <label class="ad-check"><input type="checkbox" name="confirm"> I understand this sends a real email</label>
          <div class="ad-actions"><button type="submit" class="ui-btn">Send test email</button></div></form><div id="send-test-result"></div>`;
      previewOutput.querySelector("#send-test-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        const form = event.target; const out = previewOutput.querySelector("#send-test-result");
        out.innerHTML = skeleton("text", 1);
        try { const r = await api.notificationSendTest({ ...lastBody, recipient: form.recipient.value, confirm: form.confirm.checked }); out.innerHTML = ""; flash(r.message, r.preview_only ? "info" : "success"); } catch (err) { out.innerHTML = ""; flash(err.message, "error"); }
      });
    }
    container.querySelector("#preview-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const f = event.target;
      const body = { kind: f.kind.value, scope: f.scope.value, team: f.team.value, period: f.period.value, alert_type: f.alert_type.value };
      previewOutput.innerHTML = skeleton("text", 1);
      try { renderPreview(body, await api.notificationPreview(body)); } catch (err) { previewOutput.innerHTML = ""; flash(err.message, "error"); }
    });
    container.querySelector("#run-checks-now").addEventListener("click", async () => {
      const output = container.querySelector("#run-checks-output");
      output.innerHTML = skeleton("text", 1);
      try {
        const result = await api.notificationRunChecksNow();
        const rows = [...result.report_results, ...result.alert_results];
        output.innerHTML = rows.length ? `<div class="ad-tablewrap"><table class="ad-table"><caption class="ui-sr">Check results</caption><thead><tr><th>Subscription</th><th>Status</th><th>Detail</th></tr></thead><tbody>${rows.map((r) =>
          `<tr><td><code>${escapeHtml(r.id)}</code></td><td><span class="ad-pill ad-pill-${r.status === "sent" ? "good" : r.status === "error" ? "bad" : "warn"}">${escapeHtml(r.status)}</span></td><td>${escapeHtml(r.reason || (r.recipients ? r.recipients.join(", ") : "") || (typeof r.new_count === "number" ? `${r.new_count} new` : ""))}</td></tr>`).join("")}</tbody></table></div>`
          : `<p class="ui-muted">No enabled subscription is due right now.</p>`;
      } catch (err) { output.innerHTML = ""; flash(err.message, "error"); }
    });
  }

  pageActions([{ label: "Notification settings: run checks now", icon: "mail", run: () => { const b = container.querySelector("#run-checks-now"); if (b) b.click(); } }]);
  paint();
  void icon;
}
