// Pure logic behind the rebuilt Administration, account and help pages (People, Admin Settings, Notification Settings, Access Governance, Support, FAQ,
// Inbox). No DOM, no network: everything here takes plain data and returns plain data, so it is tested under Node (tests/test_admin_ui_js.py).

// ---------------------------------------------------------------- People
export const ROLES = ["user", "admin"];
export const NO_TEAM = "(no team)";

export function peopleFacets(users) {
  const roles = {}; const teams = {};
  for (const u of users || []) {
    roles[u.role] = (roles[u.role] || 0) + 1;
    const t = u.team || NO_TEAM;
    teams[t] = (teams[t] || 0) + 1;
  }
  return { roles, teams };
}

export function filterPeople(users, { q = "", role = "", team = "" } = {}) {
  const needle = String(q || "").trim().toLowerCase();
  return (users || []).filter((u) => {
    if (role && u.role !== role) return false;
    if (team === NO_TEAM && u.team) return false;
    if (team && team !== NO_TEAM && u.team !== team) return false;
    if (needle && !`${u.name || ""} ${u.email || ""} ${u.team || ""}`.toLowerCase().includes(needle)) return false;
    return true;
  });
}

// What a role and team actually allow. Mirrors the server (rbac.py: one boolean, admin vs login; team narrows queries) - the server is the real boundary.
const ADMIN_ONLY = [
  "Open the administration pages (Connections, Users & Teams, Admin Settings, policies)",
  "Run a real pipeline or ask AI for a real (paid) response",
  "Send to ServiceNow, Jira or Splunk",
  "Edit priority rules, exploit criteria and remediation policy",
  "Approve remediation and revoke exceptions",
  "See SOC, hunting, risk and compliance pages",
];
const EVERY_USER = [
  "Sign in, read dashboards and the queue",
  "Create exceptions and edit asset owner or facing metadata",
  "Open and follow support tickets, work assignments routed to them",
  "Acknowledge policies and review access they are asked to certify",
];
export function effectiveAccess(user) {
  if (!user) return { scope: "", can: [], cannot: [], summary: "" };
  const admin = user.role === "admin";
  const scope = admin ? "Organisation-wide" : user.team ? `Team "${user.team}" only` : "Organisation-wide (no team assigned)";
  const note = admin ? "Administrators are never narrowed by team."
    : user.team ? "Queue, assets, exceptions, approvals and assignments show only this team's findings."
      : "With no team the views are unfiltered. Assign a team to narrow them.";
  return { scope, summary: note, can: admin ? [...EVERY_USER, ...ADMIN_ONLY] : EVERY_USER, cannot: admin ? [] : ADMIN_ONLY };
}

// Plan a bulk action over selected people, with the guards the page must show before anything is sent.
// action: "role" (value admin|user), "team" (value team name or "" to clear). `me` is the signed-in email.
export function planBulk(users, selected, action, value, me) {
  const byEmail = new Map((users || []).map((u) => [u.email, u]));
  const admins = (users || []).filter((u) => u.role === "admin").length;
  const apply = []; const skip = [];
  let adminsLeft = admins;
  for (const email of selected || []) {
    const u = byEmail.get(email);
    if (!u) { skip.push({ email, reason: "Not found" }); continue; }
    if (action === "role") {
      if (u.role === value) { skip.push({ email, reason: `Already ${value}` }); continue; }
      if (u.role === "admin" && value !== "admin") {
        if (email === me) { skip.push({ email, reason: "You cannot demote yourself" }); continue; }
        if (adminsLeft <= 1) { skip.push({ email, reason: "Would leave no administrator" }); continue; }
        adminsLeft -= 1;
      }
      apply.push({ email, from: u.role, to: value });
    } else if (action === "team") {
      const to = value || null;
      if ((u.team || null) === to) { skip.push({ email, reason: to ? `Already on ${to}` : "Already has no team" }); continue; }
      apply.push({ email, from: u.team || null, to });
    } else skip.push({ email, reason: "Unknown action" });
  }
  return { apply, skip };
}

export function validateInvite({ email = "", name = "", password = "", role = "user" } = {}, existing = []) {
  const errors = {};
  const e = String(email).trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) errors.email = "Enter a valid email address.";
  else if ((existing || []).some((u) => u.email.toLowerCase() === e)) errors.email = "An account with this email already exists.";
  if (!String(name).trim()) errors.name = "Enter a name.";
  if (String(password).length < 8) errors.password = "At least 8 characters.";
  if (!ROLES.includes(role)) errors.role = "Choose a role.";
  return errors;
}

export function passwordStrength(pw) {
  const s = String(pw || "");
  let score = 0;
  if (s.length >= 8) score += 1;
  if (s.length >= 12) score += 1;
  if (/[a-z]/.test(s) && /[A-Z]/.test(s)) score += 1;
  if (/\d/.test(s) && /[^A-Za-z0-9]/.test(s)) score += 1;
  return { score, label: ["Too short", "Weak", "Fair", "Good", "Strong"][s.length < 8 ? 0 : Math.max(1, score)] };
}

// A readable temporary password. `rand(n)` returns an integer in [0, n) and must come from crypto.getRandomValues in the browser.
export function generatePassword(rand, length = 16) {
  const sets = ["abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "!@#$%*-_+="];
  const all = sets.join("");
  const out = sets.map((set) => set[rand(set.length)]);
  while (out.length < length) out.push(all[rand(all.length)]);
  for (let i = out.length - 1; i > 0; i -= 1) { const j = rand(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join("");
}

// ---------------------------------------------------------------- Admin settings: search index and change preview
// editable: changed on this page. readonly: an environment variable or system fact, shown with the exact variable to set.
export const SETTINGS_INDEX = [
  { id: "model", group: "ai", label: "AI model", kind: "editable", keywords: "claude sonnet opus fable default model --model", audit: "Not written to the Activity Log in this build. Takes effect on the next AI call." },
  { id: "limit", group: "ai", label: "Default daily token limit per user", kind: "editable", keywords: "tokens cap quota limit 429 daily", audit: "Not written to the Activity Log in this build. Checked on the server before every AI call." },
  { id: "overrides", group: "ai", label: "Per-user token overrides", kind: "editable", keywords: "override exception user limit tokens", audit: "Not written to the Activity Log in this build." },
  { id: "usage", group: "usage", label: "AI usage by user", kind: "readonly", keywords: "calls tokens cost spend recorded usage" },
  { id: "budget", group: "usage", label: "AI spend and budget", kind: "readonly", keywords: "dollars cost budget max-budget-usd spend cap" },
  { id: "health", group: "system", label: "System health", kind: "readonly", keywords: "status uptime scheduler smtp threat intel kev epss" },
  { id: "stores", group: "system", label: "Data store freshness", kind: "readonly", keywords: "exceptions approvals activity log ai usage log database last written" },
  { id: "smtp", group: "env", label: "SMTP (email delivery)", kind: "readonly", env: "SMTP_HOST, SMTP_PORT, SMTP_FROM_ADDRESS", keywords: "email mail relay reports alerts" },
  { id: "secret", group: "env", label: "Session secret", kind: "readonly", env: "QUANTA_SESSION_SECRET", keywords: "session cookie sign signed restart secret" },
  { id: "sso", group: "env", label: "Single sign-on", kind: "readonly", env: "OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, OIDC_REDIRECT_URI", keywords: "oidc sso identity provider okta azure" },
  { id: "reads", group: "env", label: "Require sign-in for reads", kind: "readonly", env: "QUANTA_REQUIRE_LOGIN_FOR_READS", keywords: "public reads anonymous login gate production" },
  { id: "connectors", group: "connectors", label: "Connector and adaptor health", kind: "readonly", keywords: "tenable qualys openvas prisma cortex infoblox axonius active directory servicenow jira splunk" },
  { id: "people", group: "people", label: "Users, teams and ownership", kind: "readonly", keywords: "users accounts roles teams ownership people" },
];
export const SETTING_GROUPS = [
  { id: "ai", label: "AI model and limits" },
  { id: "usage", label: "Usage and spend" },
  { id: "system", label: "System health" },
  { id: "env", label: "Environment" },
  { id: "connectors", label: "Connectors" },
  { id: "people", label: "People" },
];

export function searchSettings(index, q) {
  const words = String(q || "").toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return index;
  return index.filter((s) => {
    const hay = `${s.label} ${s.keywords || ""} ${s.env || ""} ${s.group}`.toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}

const fmtVal = (v) => (v === null || v === undefined || v === "" ? "unset" : typeof v === "number" ? v.toLocaleString("en-US") : String(v));
// [{field, from, to}] for what a save would change; nothing when nothing changed.
export function diffGovernance(before, after) {
  const out = [];
  if ((before.default_model || null) !== (after.default_model || null)) out.push({ field: "AI model", from: fmtVal(before.default_model), to: fmtVal(after.default_model) });
  if ((before.daily_token_limit_per_user ?? null) !== (after.daily_token_limit_per_user ?? null)) out.push({ field: "Default daily token limit", from: fmtVal(before.daily_token_limit_per_user), to: fmtVal(after.daily_token_limit_per_user) });
  const a = before.per_user_overrides || {}; const b = after.per_user_overrides || {};
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
    if (!(k in a)) out.push({ field: `Override for ${k}`, from: "none", to: fmtVal(b[k]) });
    else if (!(k in b)) out.push({ field: `Override for ${k}`, from: fmtVal(a[k]), to: "removed" });
    else if (a[k] !== b[k]) out.push({ field: `Override for ${k}`, from: fmtVal(a[k]), to: fmtVal(b[k]) });
  }
  return out;
}

export function formatUptime(seconds) {
  const s = Math.max(0, Math.floor(seconds || 0));
  const d = Math.floor(s / 86400); const h = Math.floor((s % 86400) / 3600); const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

// ---------------------------------------------------------------- Notification settings: event x channel matrix
export const EVENTS = [
  { id: "critical", label: "Critical vulnerabilities", kind: "alert", hint: "A finding's severity is Critical." },
  { id: "zero_day", label: "Zero-day findings", kind: "alert", hint: "On the CISA KEV list and matching an exploit-criteria rule." },
  { id: "threat_intel", label: "Threat-intel matches", kind: "alert", hint: "Correlates to a documented threat-actor group." },
  { id: "report", label: "Scheduled security reports", kind: "report", hint: "Weekly through yearly, scoped to a sub-domain and team." },
];
export const CHANNELS = [
  { id: "inapp", label: "In-app" },
  { id: "email", label: "Email" },
];

// Reads the subscriptions out of the rules YAML text without a YAML library. Handles the documented shape only: a `subscriptions:` list of flat maps,
// with `recipients` as an inline list. Anything it does not understand is ignored (the text is never rewritten from this).
export function parseSubscriptions(text) {
  const out = [];
  let cur = null;
  let inList = false;
  for (const raw of String(text || "").split(/\r?\n/)) {
    if (/^\s*#/.test(raw) || !raw.trim()) continue;
    if (/^subscriptions:\s*\[\s*\]\s*$/.test(raw)) return [];
    if (/^subscriptions:\s*$/.test(raw)) { inList = true; continue; }
    if (!inList) continue;
    const item = raw.match(/^\s*-\s+(\w+):\s*(.*)$/);
    const kv = raw.match(/^\s+(\w+):\s*(.*)$/);
    if (item) { cur = {}; out.push(cur); cur[item[1]] = clean(item[2]); } else if (kv && cur) cur[kv[1]] = clean(kv[2]);
  }
  return out.map((s) => ({ ...s, enabled: s.enabled !== false, recipients: Array.isArray(s.recipients) ? s.recipients : [] }));
}
function clean(v) {
  const s = String(v).replace(/\s+#.*$/, "").trim();
  if (s === "true") return true;
  if (s === "false") return false;
  const list = s.match(/^\[(.*)\]$/);
  if (list) return list[1].split(",").map((x) => x.trim().replace(/^["']|["']$/g, "")).filter(Boolean);
  return s.replace(/^["']|["']$/g, "");
}

// Count of enabled email subscriptions per event, from the two YAML texts. In-app is always on: the bell reads live data and needs no subscription.
export function notificationMatrix({ alertText = "", reportText = "", smtp = false } = {}) {
  const alerts = parseSubscriptions(alertText);
  const reports = parseSubscriptions(reportText);
  return EVENTS.map((e) => {
    const subs = (e.kind === "alert" ? alerts.filter((s) => s.alert_type === e.id) : reports);
    const live = subs.filter((s) => s.enabled);
    const recipients = [...new Set(live.flatMap((s) => s.recipients))];
    return {
      ...e,
      inapp: { on: e.kind === "alert", note: e.kind === "alert" ? "Shown in the bell and Inbox" : "Reports are emailed only" },
      email: { on: live.length > 0, count: live.length, total: subs.length, recipients, deliverable: smtp, note: !smtp && live.length ? "SMTP is not configured, so nothing is sent yet" : live.length ? `${live.length} subscription(s)` : subs.length ? "All disabled" : "No subscription" },
    };
  });
}

const q = (s) => `"${String(s).replace(/"/g, "'")}"`;
// A new subscription block for the alert-rules or report-schedule YAML. Returns the full new text (nothing is saved here).
export function appendSubscription(text, sub, kind = "alert") {
  const lines = kind === "alert"
    ? [`  - id: ${q(sub.id)}`, `    alert_type: ${q(sub.alert_type)}`, `    scope: ${q(sub.scope || "all")}`, `    team: ${q(sub.team || "")}`, `    recipients: [${(sub.recipients || []).map(q).join(", ")}]`, `    enabled: ${sub.enabled === false ? "false" : "true"}`]
    : [`  - id: ${q(sub.id)}`, `    scope: ${q(sub.scope || "all")}`, `    team: ${q(sub.team || "")}`, `    cadence: ${q(sub.cadence || "weekly")}`, `    recipients: [${(sub.recipients || []).map(q).join(", ")}]`, `    enabled: ${sub.enabled === false ? "false" : "true"}`];
  const block = lines.join("\n");
  const src = String(text || "");
  if (/^subscriptions:\s*\[\s*\]\s*$/m.test(src)) return src.replace(/^subscriptions:\s*\[\s*\]\s*$/m, `subscriptions:\n${block}`);
  if (/^subscriptions:\s*$/m.test(src)) return `${src.replace(/\s*$/, "")}\n${block}\n`;
  return `${src.replace(/\s*$/, "")}\nsubscriptions:\n${block}\n`;
}
// Flip `enabled` for one subscription block, leaving every other line (and comment) untouched. Returns the same text if the id is not found.
export function setSubscriptionEnabled(text, id, enabled) {
  const lines = String(text || "").split("\n");
  const wanted = String(id);
  const unq = (v) => v.trim().replace(/\s+#.*$/, "").replace(/^["']|["']$/g, "");
  let start = -1; let indent = "";
  for (let i = 0; i < lines.length; i += 1) {
    const m = lines[i].match(/^(\s*)-\s+id:\s*(.*)$/);
    if (m && unq(m[2]) === wanted) { start = i; indent = m[1]; break; }
  }
  if (start < 0) return String(text || "");
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i += 1) {
    const l = lines[i];
    const next = l.startsWith(`${indent}- `) || (l.trim() && !l.startsWith("#") && !/^\s/.test(l));
    if (next) { end = i; break; }
  }
  const value = `enabled: ${enabled ? "true" : "false"}`;
  for (let i = start + 1; i < end; i += 1) if (/^\s+enabled:/.test(lines[i])) { lines[i] = lines[i].replace(/enabled:.*/, value); return lines.join("\n"); }
  let at = end;
  while (at > start + 1 && !lines[at - 1].trim()) at -= 1;
  lines.splice(at, 0, `${indent}  ${value}`);
  return lines.join("\n");
}
export function validateSubscription(sub, existingIds = []) {
  const errors = {};
  if (!/^[a-z0-9][a-z0-9-_]{1,60}$/i.test(sub.id || "")) errors.id = "Use letters, digits, dashes (2-60 characters).";
  else if (existingIds.includes(sub.id)) errors.id = "That id is already used.";
  const rec = sub.recipients || [];
  if (!rec.length) errors.recipients = "Add at least one email address.";
  else if (rec.some((r) => !/^[^\s@,]+@[^\s@,]+\.[^\s@,]+$/.test(r))) errors.recipients = "One of the addresses is not valid.";
  return errors;
}
export function splitRecipients(text) { return String(text || "").split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean); }
// Lines that differ between two texts, for the "what will change" preview (simple line diff, order-preserving).
export function lineDiff(before, after) {
  const a = String(before || "").split("\n"); const b = String(after || "").split("\n");
  const bs = new Set(b); const as = new Set(a);
  return [...a.filter((l) => !bs.has(l)).map((l) => ({ type: "-", line: l })), ...b.filter((l) => !as.has(l)).map((l) => ({ type: "+", line: l }))];
}

// ---------------------------------------------------------------- Support: queue, SLA, priority matrix, routing explanation
export const IMPACTS = ["individual", "team", "organization"];
export const URGENCIES = ["low", "normal", "high", "urgent"];
// Priority = impact weight x urgency weight, compared with the thresholds in support_sla.yaml (served by GET /api/support/policy). The server decides;
// this reproduces the same rule so the page can show the whole grid and explain a ticket's priority.
export const DEFAULT_SLA_POLICY = {
  impact_weights: { individual: 1, team: 2, organization: 3 },
  urgency_weights: { low: 1, normal: 2, high: 3, urgent: 4 },
  priority_thresholds: [{ priority: "P1", min_score: 9 }, { priority: "P2", min_score: 6 }, { priority: "P3", min_score: 3 }, { priority: "P4", min_score: 0 }],
};
export function priorityFor(impact, urgency, policy = DEFAULT_SLA_POLICY) {
  const p = { ...DEFAULT_SLA_POLICY, ...(policy || {}) };
  const score = (p.impact_weights[impact || "individual"] ?? 1) * (p.urgency_weights[urgency || "normal"] ?? 2);
  for (const r of p.priority_thresholds) if (score >= r.min_score) return r.priority;
  return p.priority_thresholds[p.priority_thresholds.length - 1].priority;
}
export function priorityMatrix(policy) { return IMPACTS.map((i) => ({ impact: i, cells: URGENCIES.map((u) => ({ urgency: u, priority: priorityFor(i, u, policy) })) })); }

const ACTIVE = new Set(["open", "in_progress", "waiting_on_requester"]);
export const isActive = (t) => ACTIVE.has(t.status);
export function slaState(t) {
  if (!t.sla || !t.sla.priority) return { state: "none", minutes: null };
  const done = t.status === "resolved" || t.status === "closed";
  const clocks = done ? [t.sla.resolution] : [t.sla.response, t.sla.resolution];
  const order = ["breached", "missed", "at_risk", "ok", "paused", "met", "n/a"];
  let worst = null;
  for (const c of clocks) {
    if (!c) continue;
    if (!worst || order.indexOf(c.state) < order.indexOf(worst.state)) worst = c;
  }
  return worst ? { state: worst.state, minutes: worst.minutes_remaining ?? null } : { state: "none", minutes: null };
}
export function minutesLabel(m) {
  if (m === null || m === undefined) return "";
  const a = Math.abs(m);
  const t = a >= 1440 ? `${Math.round(a / 1440)}d` : a >= 60 ? `${Math.round(a / 60)}h` : `${a}m`;
  return m < 0 ? `${t} over` : `${t} left`;
}
const URGENCY_RANK = { breached: 0, missed: 0, at_risk: 1, ok: 2, paused: 3, none: 4, met: 5 };
// Inbox order: breached first, then at risk, then least time left; resolved last.
export function sortInbox(tickets) {
  return [...(tickets || [])].sort((x, y) => {
    const sx = slaState(x); const sy = slaState(y);
    const dx = isActive(x) ? 0 : 1; const dy = isActive(y) ? 0 : 1;
    if (dx !== dy) return dx - dy;
    if (URGENCY_RANK[sx.state] !== URGENCY_RANK[sy.state]) return URGENCY_RANK[sx.state] - URGENCY_RANK[sy.state];
    return (sx.minutes ?? 1e9) - (sy.minutes ?? 1e9);
  });
}
export function filterTickets(tickets, { q = "", status = "", priority = "", mine = "", breached = false } = {}, me = "") {
  const needle = String(q).trim().toLowerCase();
  return (tickets || []).filter((t) => {
    if (status === "open_all" ? !isActive(t) : status && t.status !== status) return false;
    if (priority && t.priority !== priority) return false;
    if (mine === "assigned" && t.assignee_email !== me) return false;
    if (mine === "unassigned" && t.assignee_email) return false;
    if (breached && !["breached", "missed"].includes(slaState(t).state)) return false;
    if (needle && !`${t.ref} ${t.subject} ${t.requester_email || ""} ${t.finding_id || ""} ${t.team || ""}`.toLowerCase().includes(needle)) return false;
    return true;
  });
}
export function queueCounts(tickets, me = "") {
  const act = (tickets || []).filter(isActive);
  return {
    open: act.length,
    breached: act.filter((t) => ["breached", "missed"].includes(slaState(t).state)).length,
    atRisk: act.filter((t) => slaState(t).state === "at_risk").length,
    unassigned: act.filter((t) => !t.assignee_email).length,
    mine: act.filter((t) => t.assignee_email === me).length,
  };
}
// Why a ticket went where it did, from what the ticket itself carries. The routing rules live in support_routing.yaml; the server applied them.
export function routingExplanation(t) {
  const parts = [];
  parts.push(t.team ? `Routed to ${t.team}.` : "Not routed to a team: no routing rule matched, so an administrator triages it.");
  if (t.kind) parts.push(`Type "${t.kind}" is one of the inputs to the routing rules.`);
  if (t.finding_id) parts.push(`It names finding ${t.finding_id}, so the owning team of that asset can be used.`);
  if (t.priority) parts.push(`Priority ${t.priority} comes from impact "${t.impact || "individual"}" and urgency "${t.severity}".`);
  return parts.join(" ");
}

// ---------------------------------------------------------------- Access governance: boards and SoD summary
export function campaignBoard(items) {
  const cols = { pending: [], certified: [], revoke: [] };
  for (const i of items || []) {
    if (!i.decision) cols.pending.push(i);
    else if (i.decision === "revoke") cols.revoke.push(i);
    else cols.certified.push(i);
  }
  return cols;
}
export function campaignProgress(c) {
  const total = c.total || 0;
  const pct = total ? Math.round(((c.decided || 0) / total) * 100) : 0;
  const due = Date.parse(c.due_date);
  let state = "on-track";
  if (c.status !== "open") state = "closed";
  else if (!Number.isNaN(due) && due < Date.now() && pct < 100) state = "overdue";
  else if (pct === 100) state = "complete";
  return { pct, state };
}
export function reviewerLoad(items) {
  const m = new Map();
  for (const i of items || []) {
    const r = i.reviewer || "(no reviewer)";
    const e = m.get(r) || { reviewer: r, total: 0, pending: 0 };
    e.total += 1; if (!i.decision) e.pending += 1;
    m.set(r, e);
  }
  return [...m.values()].sort((a, b) => b.pending - a.pending);
}
export function severityRank(s) { return { Critical: 0, High: 1, Medium: 2, Low: 3 }[s] ?? 4; }
export function precheckTone(verdict) {
  const v = String(verdict || "").toLowerCase();
  if (/conflict|block|not\s+allow|deny|reject/.test(v)) return "bad";
  if (/review|caution|privileg|approval/.test(v)) return "warn";
  return "good";
}

// ---------------------------------------------------------------- FAQ
const FAQ_RULES = [
  ["Security and access", /log ?in|log ?out|password|session|\bsso\b|oidc|rbac|\brole|\bauth|\btls\b|https|secret|api key|permission|access governance|mcp|confidence gate|who can/i],
  ["AI and machine learning", /\bai\b|machine learning|\bml\b|prompt|llm|model|claude|insights|ask quanta/i],
  ["Detection and response", /\bsoc\b|hunt|alert|detection|soar|incident|siem|sigma|dark web|threat|cases?\b/i],
  ["Remediation and fixes", /remediat|playbook|\bfix|patch|pull request|approval|exception|rollback|ansible|auto-?apply|assign|merge|verification/i],
  ["Applications and supply chain", /application|dependenc|graph|devsecops|github|gitlab|webhook|container|cloud|kubernetes|\biac\b|\bsca\b|runtime|api security|waf|sbom|production|development/i],
  ["Data and connectors", /connector|tenable|qualys|openvas|armis|splunk|servicenow|jira|ingest|csv|sarif|import|scanner|scan\b|scanning|feed|cvd|kev|epss|simulat|demo data|integrity|where does my data/i],
  ["Assets and ownership", /asset|owner|inventory|team|eol|ticket|control|attest|register/i],
  ["Risk and compliance", /compliance|soc2|nist|pci|grc|risk|posture|audit|certif|framework|licen[cs]|patent|cost|budget/i],
  ["Getting started", /command palette|dashboard|inbox|notification|where do i|how do i use|support|bug|help|design system|palette|guidance|read the/i],
];
export function categorize(question) {
  for (const [cat, re] of FAQ_RULES) if (re.test(question)) return cat;
  return "General";
}
export const FAQ_CATEGORIES = [...FAQ_RULES.map((r) => r[0]), "General"];
export function slugify(s) { return String(s).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80); }
export function buildFaq(pairs) {
  const used = new Set();
  return pairs.map(([question, answer]) => {
    let slug = slugify(question); let n = 2;
    while (used.has(slug)) slug = `${slugify(question).slice(0, 74)}-${n++}`;
    used.add(slug);
    return { question, answer, slug, category: categorize(question) };
  });
}
// Ranks by where the words match: question beats answer; every word must appear somewhere.
export function searchFaq(items, query, category = "") {
  const words = String(query || "").toLowerCase().split(/\s+/).filter(Boolean);
  const pool = category ? items.filter((i) => i.category === category) : items;
  if (!words.length) return pool;
  const scored = [];
  for (const i of pool) {
    const qh = i.question.toLowerCase(); const ah = i.answer.toLowerCase();
    if (!words.every((w) => qh.includes(w) || ah.includes(w))) continue;
    scored.push({ i, s: words.reduce((a, w) => a + (qh.includes(w) ? 3 : 0) + (ah.includes(w) ? 1 : 0), 0) });
  }
  return scored.sort((a, b) => b.s - a.s).map((x) => x.i);
}
export function faqCounts(items) {
  const m = {};
  for (const i of items) m[i.category] = (m[i.category] || 0) + 1;
  return m;
}
