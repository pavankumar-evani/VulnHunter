// Admin Settings: the one place an administrator configures what affects every user - which real Claude Code model to use, an optional per-user daily token cap
// (enforced server-side before a call is made), plus real recorded usage and cost per user and read-only system health. Settings are grouped, searchable, and
// every save goes through a "review the change" step that shows exactly what will differ and says honestly whether the change is audit-logged.
//
// Deliberately does NOT expose SMTP, the session secret, SSO or storage limits as editable: those are environment variables this running web process cannot
// safely rewrite for itself. They are shown read-only with the exact variable to set, and never with a value.
import { api } from "../api.js";
import { escapeHtml, flash } from "../dom.js";
import { getCurrentUser } from "../auth.js";
import { CONNECTORS } from "../adaptorCatalog.js";
import { onCleanup, kpiTile, mountCounters, dataAgeBadge, mountDataAge, touchDataAge, debounce } from "../ui.js";
import { modal, copyText } from "../sxKit.js";
import { pageHead, pageActions, skeletonPage, replaceSearch, meter } from "../mxKit.js";
import { icon } from "../icons.js";
import { SETTINGS_INDEX, SETTING_GROUPS, searchSettings, diffGovernance, formatUptime } from "../adminLogic.js";

export const title = "Admin Settings";

const MODEL_LABELS = { sonnet: "Sonnet", opus: "Opus", fable: "Fable" };
const money = (n) => `$${Number(n || 0).toFixed(4)}`;

function timeAgo(iso) {
  if (!iso) return "never";
  const mins = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const h = Math.round(mins / 60);
  return h < 24 ? `${h}h ago` : `${Math.round(h / 24)}d ago`;
}
const pill = (text, tone = "") => `<span class="ad-pill${tone ? ` ad-pill-${tone}` : ""}">${escapeHtml(text)}</span>`;

export async function render(container) {
  const user = await getCurrentUser(true);
  if (!user) {
    window.history.pushState({}, "", "/login?redirect=/admin");
    window.dispatchEvent(new PopStateEvent("popstate"));
    return;
  }
  if (user.role !== "admin") {
    container.innerHTML = `<div class="ad-note ad-note-warn" role="note"><strong>Administrators only.</strong> This page configures AI model policy and token limits that affect every user.
      Signed in as <strong>${escapeHtml(user.email)}</strong> (role: ${escapeHtml(user.role)}).</div>`;
    return;
  }
  container.innerHTML = skeletonPage(4);
  let alive = true;
  onCleanup(() => { alive = false; });

  let governance; let usageData; let status; let oidc = { enabled: false };
  async function load() {
    [governance, usageData, status] = await Promise.all([api.getAiGovernance(), api.aiUsage(), api.status()]);
    try { oidc = await api.authOidcConfig(); } catch { oidc = { enabled: false }; }
  }
  try { await load(); } catch (err) { container.innerHTML = `<div class="ad-note ad-note-warn" role="alert">Could not load settings: ${escapeHtml(err.message)}</div>`; return; }
  if (!alive) return;

  // The editable draft. "saved" is what the server has; the change preview is the difference.
  let draft = JSON.parse(JSON.stringify({ default_model: governance.default_model || null, daily_token_limit_per_user: governance.daily_token_limit_per_user ?? null, per_user_overrides: governance.per_user_overrides || {} }));
  const saved = () => ({ default_model: governance.default_model || null, daily_token_limit_per_user: governance.daily_token_limit_per_user ?? null, per_user_overrides: governance.per_user_overrides || {} });
  let query = new URLSearchParams(window.location.search).get("q") || "";

  const sections = {
    ai: () => {
      const dirty = diffGovernance(saved(), draft).length;
      const ov = Object.entries(draft.per_user_overrides);
      return `<form id="ad-ai-form" novalidate>
        <div class="ad-form">
          <label class="ad-field" data-setting="model">AI model
            <select name="default_model"><option value="">No preference (Claude Code's own default)</option>${Object.entries(MODEL_LABELS).map(([v, l]) => `<option value="${v}"${draft.default_model === v ? " selected" : ""}>${l}</option>`).join("")}</select>
            <small>Passed as Claude Code's <code>--model</code> to every AI Assist, trend analysis, code scan and remediation call. "No preference" omits the flag.</small></label>
          <label class="ad-field" data-setting="limit">Default daily token limit per user
            <input type="number" name="daily_token_limit_per_user" min="0" step="1000" placeholder="Unlimited" value="${draft.daily_token_limit_per_user ?? ""}">
            <small>Checked on the server before every real AI call; a user over the limit gets a 429 instead of a call. Blank means unlimited.</small></label>
        </div>
        <h4 data-setting="overrides">Per-user overrides</h4>
        <p class="ui-muted">An override takes precedence over the default limit for that one person.</p>
        ${ov.length ? `<div class="ad-tablewrap"><table class="ad-table"><caption class="ui-sr">Per-user token overrides</caption><thead><tr><th>User</th><th class="num">Daily limit (tokens)</th><th><span class="ui-sr">Remove</span></th></tr></thead><tbody>
          ${ov.map(([e, l]) => `<tr><td>${escapeHtml(e)}</td><td class="num">${l === null ? "Unlimited" : l.toLocaleString()}</td><td><button type="button" class="ui-btn ui-btn-ghost" data-rm="${escapeHtml(e)}">Remove</button></td></tr>`).join("")}</tbody></table></div>` : `<p class="ui-muted">No overrides: everyone uses the default limit.</p>`}
        <div class="ad-inline"><label class="ad-field">User email<input type="email" name="ov_email" placeholder="user@example.com"></label>
          <label class="ad-field">Daily limit<input type="number" name="ov_limit" min="0" step="1000"></label>
          <button type="button" class="ui-btn ui-btn-ghost" id="ad-ov-add">Add or update</button></div>
        <div class="ad-savebar" role="status"><span>${dirty ? `${dirty} unsaved change${dirty === 1 ? "" : "s"}` : "No unsaved changes"}</span>
          <button type="button" class="ui-btn ui-btn-ghost" id="ad-ai-reset"${dirty ? "" : " disabled"}>Discard</button>
          <button type="submit" class="ui-btn"${dirty ? "" : " disabled"}>Review and save</button></div></form>`;
    },
    usage: () => {
      const users = [...new Set([...Object.keys(usageData.all_time_by_user), ...Object.keys(usageData.today_by_user)])].sort();
      const b = usageData.budget;
      const row = (label, r) => `<tr><td>${label}</td><td class="num">${r.call_count}</td><td class="num">${r.total_tokens.toLocaleString()}</td><td class="num">${money(r.total_cost_usd)}</td><td class="num">${r.unknown_cost_calls || 0}</td></tr>`;
      return `<div class="ad-kpis">${kpiTile({ label: "Spend cap per AI call", value: b.max_cost_usd_per_call, decimals: 2, suffix: " USD", hint: "The --max-budget-usd value passed to every Claude Code call." })}
        ${kpiTile({ label: "Spent today", value: b.today.total_cost_usd, decimals: 4, suffix: " USD" })}${kpiTile({ label: "Spent all time", value: b.all_time.total_cost_usd, decimals: 4, suffix: " USD" })}</div>
        <p class="ui-muted">Every figure comes from Quanta's own recorded calls; nothing is estimated. "Unknown usage" is a real call whose response had no figures Quanta could find; it is never counted as zero cost.</p>
        <div class="ad-tablewrap"><table class="ad-table"><caption>Spend by window</caption><thead><tr><th>Window</th><th class="num">Calls</th><th class="num">Tokens</th><th class="num">Cost</th><th class="num">Unknown usage</th></tr></thead><tbody>
          ${row("Today", b.today)}${row("Last 7 days", b.last_7_days)}${row("Last 30 days", b.last_30_days)}${row("All time", b.all_time)}</tbody></table></div>
        <h4>By user</h4>${users.length ? `<div class="ad-tablewrap"><table class="ad-table"><caption class="ui-sr">AI usage by user</caption><thead><tr><th>User</th><th class="num">Calls</th><th class="num">Tokens</th><th class="num">Cost</th><th class="num">Tokens today</th><th class="num">Unknown</th></tr></thead><tbody>
          ${users.map((e) => { const at = usageData.all_time_by_user[e] || { call_count: 0, total_tokens: 0, total_cost_usd: 0, unknown_cost_calls: 0 }; const td = usageData.today_by_user[e] || { total_tokens: 0 };
            return `<tr><td>${escapeHtml(e)}</td><td class="num">${at.call_count}</td><td class="num">${at.total_tokens.toLocaleString()}</td><td class="num">${money(at.total_cost_usd)}</td><td class="num">${td.total_tokens.toLocaleString()}</td><td class="num">${at.unknown_cost_calls || 0}</td></tr>`; }).join("")}</tbody></table></div>` : `<p class="ui-muted">No real AI calls recorded yet.</p>`}`;
    },
    system: () => {
      const ds = status.data_stores || {};
      const store = (label, f) => (!f || !f.exists ? `<tr><td>${label}</td><td colspan="2" class="ui-muted">Not created yet (nothing written)</td></tr>` : `<tr><td>${label}</td><td class="num">${f.record_count === null ? pill("Unreadable", "bad") : `${f.record_count.toLocaleString()} record(s)`}</td><td>${timeAgo(f.last_modified)}</td></tr>`);
      return `<div class="ad-kpis">
        ${kpiTile({ label: "Overall status", value: String(status.status).toUpperCase(), tone: status.status === "ok" ? "good" : "bad" })}
        ${kpiTile({ label: "Uptime (this process)", value: formatUptime(status.uptime_seconds) })}
        ${kpiTile({ label: "Notification scheduler", value: status.notification_scheduler_alive ? "Running" : "Stopped", tone: status.notification_scheduler_alive ? "good" : "bad" })}
        ${kpiTile({ label: "Threat intel (KEV and EPSS)", value: status.threat_intel && status.threat_intel.available ? "Available" : "Unavailable", tone: status.threat_intel && status.threat_intel.available ? "good" : "warn" })}</div>
        ${status.remediation_findings_error ? `<div class="ad-note ad-note-warn" role="alert">Findings file error: ${escapeHtml(status.remediation_findings_error)}</div>` : ""}
        ${status.environment ? `<p class="ui-muted">Environment: <strong>${escapeHtml(status.environment.environment || "unknown")}</strong> &middot; version ${escapeHtml(String(status.app_version || status.environment.version || ""))}</p>` : ""}
        <div class="ad-tablewrap"><table class="ad-table"><caption>Data store freshness</caption><thead><tr><th>Store</th><th class="num">Size</th><th>Last written</th></tr></thead><tbody>
          ${store("Exceptions", ds.exceptions)}${store("Remediation approvals", ds.remediation_approvals)}${store("Activity log", ds.activity_log)}${store("AI usage log", ds.ai_usage_log)}</tbody></table></div>`;
    },
    env: () => {
      const rows = [
        ["smtp", "SMTP (scheduled reports and alerts)", status.smtp_configured, status.smtp_configured ? "Configured" : "Not configured: reports and alerts are previewed, never sent"],
        ["secret", "Session secret", status.session_secret_configured, status.session_secret_configured ? "Set" : "Random per process: every restart signs everyone out"],
        ["sso", "Single sign-on (OIDC)", !!oidc.enabled, oidc.enabled ? `Configured (${oidc.provider_name || "provider"})` : "Not configured: the SSO button is hidden, local sign-in works"],
      ];
      const reads = SETTINGS_INDEX.find((s) => s.id === "reads");
      return `<p class="ui-muted">These are environment variables on the server. Quanta shows whether each is set, never its value, and cannot change them from here. Set them where the server is deployed, then restart.</p>
        <ul class="ad-envlist">${rows.map(([id, label, ok, note]) => { const s = SETTINGS_INDEX.find((x) => x.id === id); return `<li data-setting="${id}"><span class="ad-dot ${ok ? "ad-dot-good" : "ad-dot-warn"}" aria-hidden="true"></span><div><strong>${escapeHtml(label)}</strong> ${pill(ok ? "Set" : "Not set", ok ? "good" : "warn")}<div class="ui-muted">${escapeHtml(note)}</div><code>${escapeHtml(s.env)}</code> <button type="button" class="ad-copy" data-copy="${escapeHtml(s.env)}" aria-label="Copy variable names for ${escapeHtml(label)}">Copy names</button></div></li>`; }).join("")}
        <li data-setting="reads"><span class="ad-dot" aria-hidden="true"></span><div><strong>${escapeHtml(reads.label)}</strong><div class="ui-muted">Controlled by an environment variable. With it off, any read route answers without a login unless production mode is on.</div><code>${escapeHtml(reads.env)}</code> <button type="button" class="ad-copy" data-copy="${escapeHtml(reads.env)}" aria-label="Copy variable name">Copy name</button></div></li></ul>`;
    },
    connectors: () => {
      const liveC = CONNECTORS.filter((c) => c.status === "live"); const ref = CONNECTORS.filter((c) => c.status === "reference");
      return `<p class="ui-muted"><strong>${liveC.length}</strong> connector(s) have a working preview or send form in this dashboard; <strong>${ref.length}</strong> more are catalogued but not wired to a page. Credentials are stored encrypted on <a href="/connections" data-link>Connections</a>, or entered fresh on each connector's page.</p>
        ${meter(CONNECTORS.length ? liveC.length / CONNECTORS.length : 0, { label: `${liveC.length} of ${CONNECTORS.length} connectors wired` })}
        <div class="ad-tablewrap"><table class="ad-table"><caption class="ui-sr">Wired connectors</caption><thead><tr><th>Connector</th><th>Category</th><th>Status</th><th><span class="ui-sr">Open</span></th></tr></thead><tbody>
        ${liveC.map((c) => `<tr><td>${escapeHtml(c.label)}</td><td>${escapeHtml(c.category)}</td><td>${pill("Wired", "good")}</td><td><a href="/adaptors?connector=${encodeURIComponent(c.key)}" data-link>Open</a></td></tr>`).join("")}</tbody></table></div>
        <details class="ad-details"><summary>${ref.length} reference-only connectors (not yet wired)</summary><ul class="ad-cols">${ref.map((c) => `<li>${escapeHtml(c.label)} <span class="ui-muted">${escapeHtml(c.category)}</span></li>`).join("")}</ul></details>`;
    },
    people: () => `<p>Accounts, roles, teams and ownership live on <a href="/admin/people" data-link><strong>People</strong></a>. Finding assignments are worked from <a href="/assignments" data-link>Assignments</a>, and the workload picture is on <a href="/ownership" data-link>Ownership Analytics</a>.</p>
      <p class="ui-muted">Role changes and team assignments are not written to the Activity Log in this build.</p>`,
  };

  function paint() {
    if (!alive) return;
    const hits = searchSettings(SETTINGS_INDEX, query);
    const shown = new Set(hits.map((h) => h.group));
    container.innerHTML = `
      ${pageHead({ title: "Admin Settings", sub: "Model policy, token limits, usage and cost, and the state of the server. Search a setting by name, variable or what it does.", rightHtml: `${dataAgeBadge(Date.now())}<button type="button" class="ui-btn ui-btn-ghost" id="ad-refresh">Refresh</button>` })}
      <div class="ad-bar"><label class="ad-search ad-grow"><span class="ui-sr">Search settings</span>${icon("search", 15)}<input type="search" id="ad-sq" placeholder="Search settings, e.g. smtp, tokens, session" value="${escapeHtml(query)}" autocomplete="off"></label>
        <span class="ui-muted" role="status" id="ad-sq-n">${query ? `${hits.length} setting${hits.length === 1 ? "" : "s"} match` : `${SETTINGS_INDEX.length} settings in ${SETTING_GROUPS.length} groups`}</span></div>
      <div class="ad-split ad-split-settings">
        <nav class="ad-toc" aria-label="Setting groups">${SETTING_GROUPS.map((g) => `<a href="#ad-g-${g.id}"${shown.has(g.id) ? "" : ' class="ad-dim"'}>${escapeHtml(g.label)}</a>`).join("")}</nav>
        <div class="ad-main">${SETTING_GROUPS.filter((g) => shown.has(g.id)).map((g) => `<section class="ad-card" id="ad-g-${g.id}" aria-labelledby="ad-h-${g.id}"><h3 id="ad-h-${g.id}">${escapeHtml(g.label)}</h3>${sections[g.id]()}</section>`).join("") ||
          `<div class="ui-empty"><h3>No setting matches "${escapeHtml(query)}"</h3><p>Try a variable name such as SMTP_HOST, or a word like tokens, cost or health.</p></div>`}</div></div>`;
    mountCounters(container); mountDataAge(container);
    wire();
  }

  function wire() {
    const q = container.querySelector("#ad-sq");
    q.addEventListener("input", debounce((e) => { query = e.target.value; replaceSearch(query ? `?q=${encodeURIComponent(query)}` : ""); const pos = e.target.selectionStart; paint(); const n = container.querySelector("#ad-sq"); n.focus(); n.setSelectionRange(pos, pos); }, 180));
    container.querySelector("#ad-refresh").addEventListener("click", async () => { try { await load(); paint(); touchDataAge(container.querySelector("[data-age-ts]")); flash("Refreshed.", "success"); } catch (err) { flash(err.message, "error"); } });
    const form = container.querySelector("#ad-ai-form");
    if (!form) return;
    form.default_model.addEventListener("change", () => { draft.default_model = form.default_model.value || null; paint(); });
    form.daily_token_limit_per_user.addEventListener("change", () => { const v = form.daily_token_limit_per_user.value; draft.daily_token_limit_per_user = v === "" ? null : Math.max(0, Number(v)); paint(); });
    form.querySelector("#ad-ov-add").addEventListener("click", () => {
      const email = form.ov_email.value.trim(); const limit = form.ov_limit.value;
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || limit === "") { flash("Enter a valid email and a limit.", "error"); return; }
      draft.per_user_overrides = { ...draft.per_user_overrides, [email]: Number(limit) }; paint();
    });
    form.addEventListener("click", (e) => { const r = e.target.closest("[data-rm]"); if (r) { const next = { ...draft.per_user_overrides }; delete next[r.dataset.rm]; draft.per_user_overrides = next; paint(); } });
    form.querySelector("#ad-ai-reset").addEventListener("click", () => { draft = JSON.parse(JSON.stringify(saved())); paint(); });
    form.addEventListener("submit", async (e) => { e.preventDefault(); await review(); });
  }

  async function review() {
    const changes = diffGovernance(saved(), draft);
    if (!changes.length) return;
    const audit = SETTINGS_INDEX.find((s) => s.id === "model").audit;
    const ok = await modal({ title: "Review changes", confirmLabel: "Save changes",
      description: "These apply to every user on the next real AI call.",
      body: `<ul class="ad-diff">${changes.map((c) => `<li><strong>${escapeHtml(c.field)}</strong><span class="ad-from">${escapeHtml(c.from)}</span><span aria-hidden="true">&rarr;</span><span class="ad-to">${escapeHtml(c.to)}</span></li>`).join("")}</ul>
        <p class="ad-note" role="note"><strong>Audit:</strong> ${escapeHtml(audit)}</p>` });
    if (!ok) return;
    try {
      const res = await api.saveAiGovernance(draft);
      governance = { ...governance, default_model: res.default_model, daily_token_limit_per_user: res.daily_token_limit_per_user, per_user_overrides: res.per_user_overrides || draft.per_user_overrides };
      draft = JSON.parse(JSON.stringify(saved()));
      flash("Settings saved.", "success");
      paint();
    } catch (err) { flash(err.message, "error"); }
  }

  container.addEventListener("click", (e) => { const c = e.target.closest("[data-copy]"); if (c) copyText(c.dataset.copy, "Copied"); });
  pageActions([
    { label: "Admin settings: search settings", icon: "search", run: () => { const q = container.querySelector("#ad-sq"); if (q) q.focus(); } },
    { label: "Admin settings: refresh", icon: "rules", run: () => { const b = container.querySelector("#ad-refresh"); if (b) b.click(); } },
  ]);
  paint();
}
