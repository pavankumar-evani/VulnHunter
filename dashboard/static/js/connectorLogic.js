// Pure logic behind the connector pages and the connector gallery (no DOM, no network): explaining a failed test, checking a form, redacting secrets from a run
// log, describing what a Fetch or a Send will do before it happens, summarising what came back, the push-rule model, ticket-link statistics, and the gallery's
// search, facets and status. Run under Node by tests/test_connectors_ui_js.py.
import { GENERIC_FIXES, VERIFICATION } from "./connectorSpecs.js";

export const SEVERITIES = ["Critical", "High", "Medium", "Low"];
export const SCHEDULES = [[0, "Manual only"], [15, "Every 15 minutes"], [60, "Hourly"], [360, "Every 6 hours"], [1440, "Daily"], [10080, "Weekly"]];

// ---------------------------------------------------------------- errors
// The vendor-specific fixes win over the generic ones; the first match is the headline and any other generic match is added as a second thing to check.
export function explainError(spec, message) {
  const raw = String(message == null ? "" : message).trim();
  const mine = (spec && spec.errors) || [];
  const hit = mine.find((e) => e.match.test(raw));
  const generic = GENERIC_FIXES.filter((g) => g.match.test(raw));
  if (hit) return { id: "vendor", title: hit.title, fix: [...hit.fix], alsoCheck: [], raw };
  if (generic.length) return { id: generic[0].id, title: generic[0].title, fix: [...generic[0].fix], alsoCheck: generic.slice(1, 2).map((g) => g.title), raw };
  return { id: "unknown", title: "The connection did not succeed", fix: ["Read the message from the source system below: it usually names the problem.", "Check every field for typos and that this server can reach the source.", "Try again; if it keeps failing, copy the run log into a support ticket."], alsoCheck: [], raw };
}

// ---------------------------------------------------------------- form checks
export function missingFields(spec, values, { onlyPreview = false } = {}) {
  const out = [];
  for (const fld of spec.fields) {
    if (onlyPreview && fld.secret) continue;
    if (!fld.required || fld.type === "checkbox") continue;
    const v = values[fld.name];
    if (v === undefined || v === null || String(v).trim() === "") out.push(fld.label);
  }
  if (spec.key === "openvas") {
    const hasHost = String(values.hostname || "").trim() || String(values.socket_path || "").trim();
    if (!hasHost) out.unshift("GVM host or socket path");
  }
  return out;
}
export const secretValues = (spec, values) => spec.fields.filter((fld) => fld.secret).map((fld) => String(values[fld.name] || "")).filter((v) => v.length >= 4);
export const secretFieldNames = (spec) => spec.fields.filter((fld) => fld.secret).map((fld) => fld.name);

// A body for a request without credentials (an unconfirmed fetch or a preview): never a secret, and only the fields marked safe to show (a host or a URL).
export function previewBody(spec, values) {
  const out = { confirm: false };
  for (const fld of spec.fields) if (fld.preview && !fld.secret && values[fld.name] !== undefined && values[fld.name] !== "") out[fld.name] = values[fld.name];
  return out;
}

// ---------------------------------------------------------------- the run log
export function redact(text, secrets = []) {
  let out = String(text == null ? "" : text);
  for (const s of secrets) if (s && s.length >= 4) out = out.split(s).join("[hidden]");
  return out;
}
export function appendLog(log, entry, max = 200) {
  const next = [...log, { t: entry.t === undefined ? Date.now() : entry.t, level: entry.level || "info", text: entry.text }];
  return next.length > max ? next.slice(next.length - max) : next;
}
const pad = (n) => String(n).padStart(2, "0");
export const clock = (t) => { const d = new Date(t); return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`; };
export const logToText = (log) => log.map((e) => `${clock(e.t)} UTC  ${String(e.level).toUpperCase().padEnd(5)} ${e.text}`).join("\n");
export function elapsedLabel(ms) {
  if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`;
  const s = ms / 1000;
  return s < 60 ? `${s.toFixed(1)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
}

// ---------------------------------------------------------------- what a run will do
// Shown BEFORE anything happens, and again in the confirmation. Only fields marked `preview` (a host, a URL: never a credential) are echoed.
export function describePlan(spec, values = {}) {
  const echoed = spec.fields.filter((fld) => fld.preview && values[fld.name] !== undefined && String(values[fld.name]).trim() !== "" && values[fld.name] !== false)
    .map((fld) => `${fld.label}: ${fld.type === "checkbox" ? "yes" : String(values[fld.name]).trim()}`);
  const push = spec.kind === "push";
  return {
    headline: push ? `Create or update ${spec.writesWhat} in ${spec.label}` : `Read from ${spec.label} and write ${spec.writesWhat}`,
    target: echoed,
    requests: [...spec.reads],
    writes: spec.writes,
    writesWhat: spec.writesWhat,
    credentials: "Your credentials go from this page to the Quanta server for this one request. They are not saved, logged or put in the address bar, and they are cleared when you leave.",
    will_not: push ? ["Delete or close anything in " + spec.label, "Send anything until you confirm"] : ["Change anything in " + spec.label, "Create findings in the queue (that is a separate step)", "Run until you confirm"],
    next: spec.next,
  };
}

export function describePushPlan(spec, values, previews, rulePreview = null) {
  const base = describePlan(spec, values);
  const n = previews ? previews.length : 0;
  return {
    ...base,
    headline: `Send ${n} finding${n === 1 ? "" : "s"} to ${spec.label}`,
    count: n,
    scheduled: rulePreview ? { matching: rulePreview.matching, would_send: rulePreview.would_send, already_pushed: rulePreview.already_pushed } : null,
    note: "This send covers every current finding. The severity, KEV and EPSS rule applies to the scheduled push of a stored connection.",
  };
}

// ---------------------------------------------------------------- what came back
// Tiles and drill-down tables for a Fetch result. Only numbers the server really returned are shown; nothing is inferred.
export function summariseFetch(spec, result, ms = 0) {
  if (!result) return { kind: "none", tiles: [], tables: [], notes: [] };
  if (result.preview_only) return { kind: "preview", tiles: [], tables: [], notes: [result.message || "Nothing was fetched."] };
  const tiles = [];
  const tables = [];
  const notes = [];
  if (Array.isArray(result.matched) || Array.isArray(result.unmatched) || Array.isArray(result.skipped)) {
    const m = (result.matched || []).length, u = (result.unmatched || []).length, s = (result.skipped || []).length;
    tiles.push({ label: "Records", value: m + u + s, tone: "" }, { label: "Matched an asset", value: m, tone: m ? "good" : "" }, { label: "Stored for later", value: u, tone: "" }, { label: "Skipped", value: s, tone: s ? "warn" : "" });
    if (m) tables.push({ id: "matched", title: "Matched an existing asset", columns: ["asset_name", "ip", "mac"], rows: result.matched });
    if (u) tables.push({ id: "unmatched", title: "No findings yet (stored)", columns: ["asset_name", "ip", "mac"], rows: result.unmatched });
    if (s) tables.push({ id: "skipped", title: "Skipped", columns: ["asset_name", "reason"], rows: result.skipped });
  } else {
    tiles.push({ label: "Records", value: result.count == null ? 0 : result.count, tone: result.count ? "good" : "warn" });
    if (result.written_to) tiles.push({ label: "Written to", value: result.written_to, tone: "", text: true });
    if (result.count === 0) notes.push("The source returned nothing. Check the account can see the assets, and that the source has data for the period.");
  }
  if (ms) tiles.push({ label: "Took", value: elapsedLabel(ms), tone: "", text: true });
  return { kind: spec.dataKind, tiles, tables, notes };
}

// "Fetched 12 finding(s): 3 new, 9 updated, 2 no longer reported." and the asset and push variants: numbers for the last-sync panel, null when a number is absent.
export function parseSyncMessage(message) {
  const m = String(message || "");
  const num = (re) => { const x = re.exec(m); return x ? Number(x[1]) : null; };
  return {
    simulated: /^simulation:/i.test(m),
    fetched: num(/fetched (\d+)/i), added: num(/(\d+) new/i), updated: num(/(\d+) updated/i), removed: num(/(\d+) no longer reported/i),
    matched: num(/(\d+) matched/i), stored: num(/(\d+) stored/i), skipped: num(/(\d+) skipped/i) ?? num(/skipped (\d+)/i),
    matching: num(/(\d+) matching/i), sent: num(/(\d+) sent/i), failed: num(/(\d+) failed/i),
  };
}
export function syncTiles(conn) {
  if (!conn || !conn.last_message) return [];
  const p = parseSyncMessage(conn.last_message);
  const out = [];
  const add = (label, v, tone = "") => { if (v !== null) out.push({ label, value: v, tone }); };
  add("Fetched", p.fetched); add("New", p.added, p.added ? "good" : ""); add("Updated", p.updated); add("No longer reported", p.removed);
  add("Matched", p.matched); add("Stored", p.stored); add("Skipped", p.skipped, p.skipped ? "warn" : "");
  add("Matching rule", p.matching); add("Sent", p.sent, p.sent ? "good" : ""); add("Failed", p.failed, p.failed ? "bad" : "");
  return out;
}

// ---------------------------------------------------------------- stored connection for this connector
export function connectionsOfType(connections, connType) {
  return (connections || []).filter((c) => c.type === connType).sort((a, b) => Number(b.enabled) - Number(a.enabled) || String(a.name).localeCompare(String(b.name)));
}
export function dataAgeMs(conn, now = Date.now()) {
  const t = Date.parse((conn && conn.last_run_at) || "");
  return Number.isFinite(t) ? Math.max(0, now - t) : null;
}
export const scheduleLabel = (minutes) => (SCHEDULES.find(([v]) => v === Number(minutes)) || [0, minutes ? `Every ${minutes} minutes` : "Manual only"])[1];
export function pollSync(conn, startedAt) { // has the sync we started finished? `last_run_at` moves on finish.
  if (!conn) return "gone";
  if (conn.last_status === "running") return "running";
  const t = Date.parse(conn.last_run_at || "");
  return Number.isFinite(t) && t >= startedAt - 1000 ? (conn.last_status === "error" ? "failed" : "done") : "waiting";
}

// ---------------------------------------------------------------- guided steps
export const STEPS = [
  { id: "need", label: "What you need" },
  { id: "find", label: "Where to find it" },
  { id: "grant", label: "What to grant" },
  { id: "test", label: "Test" },
  { id: "run", label: "Preview and run" },
];
export function stepsFor(kind) {
  if (kind !== "push") return STEPS;
  return STEPS.map((s) => (s.id === "test" ? { id: "test", label: "Dry run" } : s.id === "run" ? { id: "run", label: "Send" } : s));
}
export function stepStates(progress, kind = "pull") {
  const done = { need: !!progress.opened, find: !!progress.opened, grant: !!progress.opened, test: progress.test === "pass", run: !!progress.ran };
  let current = null;
  const out = {};
  for (const s of stepsFor(kind)) {
    if (done[s.id]) out[s.id] = "done";
    else if (current === null) { current = s.id; out[s.id] = progress.test === "fail" && s.id === "test" ? "failed" : "current"; } else out[s.id] = "todo";
  }
  return out;
}

// ---------------------------------------------------------------- push rule
export function normaliseRule(rule = {}) {
  const r = { min_severity: SEVERITIES.includes(rule.min_severity) ? rule.min_severity : "High", kev_only: rule.kev_only === true || rule.kev_only === "true", min_epss: null, max_per_run: 50 };
  if (rule.min_epss !== undefined && rule.min_epss !== null && String(rule.min_epss).trim() !== "") r.min_epss = Number(rule.min_epss);
  if (rule.max_per_run !== undefined && rule.max_per_run !== null && String(rule.max_per_run).trim() !== "") r.max_per_run = Number(rule.max_per_run);
  return r;
}
export function validateRule(rule) {
  const errs = [];
  if (!SEVERITIES.includes(rule.min_severity)) errs.push("Choose a minimum severity.");
  if (rule.min_epss !== null && !(Number.isFinite(rule.min_epss) && rule.min_epss >= 0 && rule.min_epss <= 1)) errs.push("EPSS must be a number from 0 to 1.");
  if (!(Number.isInteger(rule.max_per_run) && rule.max_per_run >= 1 && rule.max_per_run <= 500)) errs.push("Most tickets per run must be a whole number from 1 to 500.");
  return errs;
}
export const ruleToValues = (rule) => ({ min_severity: rule.min_severity, kev_only: !!rule.kev_only, min_epss: rule.min_epss === null ? "" : String(rule.min_epss), max_per_run: String(rule.max_per_run) });
export function ruleSentence(rule) {
  const parts = [`${rule.min_severity} or higher`];
  if (rule.kev_only) parts.push("on the CISA KEV list");
  if (rule.min_epss !== null) parts.push(`EPSS at least ${rule.min_epss}`);
  return `Findings that are ${parts.join(", ")}; at most ${rule.max_per_run} per run.`;
}
export const ruleChanged = (a, b) => JSON.stringify(normaliseRule(a)) !== JSON.stringify(normaliseRule(b));
export function ruleQuery(rule, connectionId = null) {
  const p = new URLSearchParams({ min_severity: rule.min_severity, kev_only: rule.kev_only ? "true" : "false", max_per_run: String(rule.max_per_run) });
  if (rule.min_epss !== null) p.set("min_epss", String(rule.min_epss));
  if (connectionId !== null && connectionId !== undefined) p.set("connection_id", String(connectionId));
  return p.toString();
}
// The same test the server applies, so the page can say what a rule would catch in a list it already holds.
const RANK = { Critical: 4, High: 3, Medium: 2, Low: 1 };
export function ruleMatches(finding, rule) {
  if ((RANK[finding.severity] || 0) < RANK[rule.min_severity]) return false;
  if (rule.kev_only && !(finding.kev && finding.kev.listed)) return false;
  if (rule.min_epss !== null && ((finding.epss && finding.epss.score) || 0) < rule.min_epss) return false;
  return true;
}

// ---------------------------------------------------------------- ticket links
export const LINK_STATES = ["open", "in_progress", "blocked", "resolved", "error"];
export const LINK_LABEL = { open: "Open", in_progress: "In progress", blocked: "Blocked", resolved: "Resolved", error: "Failed to send", unknown: "No state yet" };
export function linkState(l) { if (l.last_error && !l.external_ref) return "error"; return LINK_STATES.includes(l.state) ? l.state : "unknown"; }
export function linkStats(links) {
  const k = { total: links.length, open: 0, in_progress: 0, blocked: 0, resolved: 0, error: 0, unknown: 0 };
  for (const l of links) k[linkState(l)] += 1;
  return k;
}
export function filterLinks(links, { state = "all", q = "" } = {}) {
  const needle = String(q).trim().toLowerCase();
  return links.filter((l) => (state === "all" || linkState(l) === state)
    && (!needle || [l.finding_id, l.external_ref, l.title, l.last_error].some((x) => String(x || "").toLowerCase().includes(needle))));
}

// ---------------------------------------------------------------- the gallery
export const GALLERY_STATUS = { connected: "Connected", failing: "Failing", stored: "Stored, not running", available: "Ready to connect", reference: "Reference only" };
export function galleryStatus(item, conns) {
  if (item.status !== "live") return "reference";
  const mine = item.connType ? connectionsOfType(conns, item.connType) : [];
  if (!mine.length) return "available";
  if (mine.some((c) => c.last_status === "error")) return "failing";
  if (mine.some((c) => c.enabled && c.last_status === "ok")) return "connected";
  return "stored";
}
export function filterGallery(items, { q = "", category = "all", kind = "all", status = "all", vendor = "all" } = {}, statusOf = () => "available") {
  const needle = String(q).trim().toLowerCase();
  return items.filter((i) => (category === "all" || i.category === category)
    && (kind === "all" || (i.kind || "pull") === kind)
    && (vendor === "all" || i.vendor === vendor)
    && (status === "all" || statusOf(i) === status)
    && (!needle || [i.label, i.vendor, i.category, i.blurb].some((x) => String(x || "").toLowerCase().includes(needle))));
}
export function galleryFacets(items, statusOf = () => "available") {
  const count = (get) => { const m = new Map(); for (const i of items) { const v = get(i); if (v) m.set(v, (m.get(v) || 0) + 1); } return [...m.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))); };
  return { category: count((i) => i.category), kind: count((i) => i.kind || "pull"), vendor: count((i) => i.vendor), status: count(statusOf) };
}
export const KIND_LABEL = { pull: "Pull", push: "Push", scan: "Scan engine", file: "File import", reference: "Reference" };
export function parseGalleryState(search) {
  const p = new URLSearchParams(search || "");
  const pick = (k) => p.get(k) || "all";
  return { q: p.get("q") || "", category: pick("category"), kind: pick("kind"), status: pick("status"), vendor: pick("vendor") };
}
export function galleryStateToSearch(s) {
  const p = new URLSearchParams();
  if (s.q) p.set("q", s.q);
  for (const k of ["category", "kind", "status", "vendor"]) if (s[k] && s[k] !== "all") p.set(k, s[k]);
  const out = p.toString();
  return out ? `?${out}` : "";
}

// ---------------------------------------------------------------- storage safety
// The only browser-storage keys this feature may write. A credential never has a key here, and a test asserts the pages touch no other key.
export const SAFE_STORAGE_KEYS = ["quanta.connectors.guide", "quanta.connectors.view"];
export const isSafeStorageKey = (k) => SAFE_STORAGE_KEYS.includes(k);
export const verificationText = () => VERIFICATION;

// ---------------------------------------------------------------- push payloads and results, one row shape for every system
export const PAYLOAD_COLUMNS = {
  jira: [{ key: "finding_id", label: "Finding" }, { key: "summary", label: "Summary" }, { key: "detail", label: "Issue type" }, { key: "extra", label: "Labels" }],
  servicenow: [{ key: "finding_id", label: "Finding" }, { key: "summary", label: "Short description" }, { key: "detail", label: "Urgency" }, { key: "extra", label: "Impact" }],
  splunk: [{ key: "finding_id", label: "Finding" }, { key: "summary", label: "Title" }, { key: "detail", label: "Severity" }, { key: "extra", label: "Sourcetype / index" }],
};
export function payloadRow(system, p) {
  const b = (p && p.body) || {};
  if (system === "jira") { const fl = b.fields || {}; return { finding_id: p.finding_id, summary: fl.summary || "", detail: (fl.issuetype || {}).name || "", extra: (fl.labels || []).join(", ") }; }
  if (system === "servicenow") return { finding_id: p.finding_id, summary: b.short_description || "", detail: b.urgency === undefined ? "" : String(b.urgency), extra: b.impact === undefined ? "" : String(b.impact) };
  const ev = b.event || {};
  return { finding_id: p.finding_id, summary: ev.title || "", detail: ev.severity || "", extra: `${b.sourcetype || ""} / ${b.index || "(HEC default)"}` };
}
export const RESULT_COLUMNS = [{ key: "finding_id", label: "Finding" }, { key: "status", label: "Status" }, { key: "ref", label: "Ticket" }, { key: "error", label: "Error" }];
export const resultRow = (r) => ({ finding_id: r.finding_id, status: r.status || "", ref: r.issue_key || r.incident_number || "", error: r.error || "" });
export function sendSummary(results) {
  const k = { total: results.length, created: 0, existing: 0, error: 0 };
  for (const r of results) { if (r.status === "error") k.error += 1; else if (r.status === "created" || r.status === "sent") k.created += 1; else k.existing += 1; }
  return k;
}

// ---------------------------------------------------------------- the catalog, enriched with what the gallery needs
const VENDOR_RULES = [[/^aws\b/i, "AWS"], [/^microsoft\b|^active directory|^entra/i, "Microsoft"], [/palo alto|^prisma|^cortex/i, "Palo Alto Networks"], [/synopsys|^black duck|^polaris/i, "Synopsys"],
  [/^gcp\b/i, "Google"], [/^mandiant/i, "Mandiant"], [/^openvas|greenbone/i, "Greenbone"], [/^jira/i, "Atlassian"], [/^tenable/i, "Tenable"], [/^qualys/i, "Qualys"], [/^ibm\b/i, "IBM"],
  [/^elastic/i, "Elastic"], [/^cisco/i, "Cisco"], [/^fortinet/i, "Fortinet"], [/^f5\b/i, "F5"], [/^rapid7/i, "Rapid7"], [/^cmdb/i, "Any CMDB"], [/^sonarqube/i, "Sonar"], [/^crowdstrike/i, "CrowdStrike"], [/^recorded future/i, "Recorded Future"]];
export function vendorOf(item) {
  if (item.vendor) return item.vendor;
  const hit = VENDOR_RULES.find(([re]) => re.test(item.label));
  return hit ? hit[1] : String(item.label).split(/[\s/(]/)[0];
}
const SPEC_KEY_FOR = { "cortex-xsiam": "cortexXsiam", "active-directory": "activeDirectory", "cmdb-import": "cmdbConnector" };
export function enrichCatalog(items, specs) {
  return items.map((i) => {
    const spec = specs[SPEC_KEY_FOR[i.key] || i.key] || null;
    return { ...i, vendor: spec ? spec.vendor : vendorOf(i), kind: spec ? spec.kind : (i.status !== "live" ? "reference" : i.kind || "pull"), connType: spec ? spec.connType : null, path: spec ? spec.path : null, specKey: spec ? spec.key : null };
  });
}
export function galleryCounts(items, statusOf) {
  const k = { connected: 0, failing: 0, stored: 0, available: 0, reference: 0 };
  for (const i of items) k[statusOf(i)] += 1;
  return k;
}
