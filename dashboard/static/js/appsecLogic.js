// Pure logic for the rebuilt Application security, DevSecOps and Remediation pages: the AppSec hub, API security explorer, DevSecOps matrix, secure design wizard,
// threat model canvas, the plan/scan/run console and the report builder. No DOM, so it runs under Node (tests/test_appsec_ui_js.py).

export const SEVERITIES = ["Critical", "High", "Medium", "Low"];
export const sevRank = (s) => { const i = SEVERITIES.indexOf(s); return i < 0 ? 9 : i; };
export const pct = (n, d) => (d ? Math.round((n / d) * 100) : 0);
export const worstSeverity = (list) => list.reduce((w, s) => (sevRank(s) < sevRank(w) ? s : w), "Low");
export function countBy(items, get) { const m = {}; for (const x of items) { const k = get(x) ?? "Unknown"; m[k] = (m[k] || 0) + 1; } return m; }
export function sevCounts(items, get = (f) => f.severity) { const c = { Critical: 0, High: 0, Medium: 0, Low: 0 }; for (const x of items) { const s = get(x); if (s in c) c[s] += 1; } return c; }
export const plural = (n, one, many = `${one}s`) => `${Number(n).toLocaleString()} ${n === 1 ? one : many}`;
export function clamp(n, lo, hi) { return Math.min(hi, Math.max(lo, n)); }

// ---------------------------------------------------------------- SAST categories (moved here so the hub and the scan page share one definition)
const CWE_CATEGORY = {
  "CWE-89": "Injection", "CWE-78": "Injection", "CWE-95": "Injection", "CWE-502": "Injection", "CWE-79": "Injection", "CWE-611": "Injection", "CWE-98": "Injection",
  "CWE-798": "Secrets", "CWE-256": "Auth/Crypto", "CWE-347": "Auth/Crypto", "CWE-489": "Insecure Config", "CWE-1321": "Insecure Config", "CWE-276": "Insecure Config",
  "CWE-250": "Container", "CWE-284": "API", "CWE-863": "API", "CWE-942": "API", "CWE-915": "API",
};
export const isDockerFile = (file) => /^dockerfile\b|docker-compose/i.test(file || "");
export function categoryFor(cwe, file) {
  if (cwe) { const key = String(cwe).split(/[,\s]/)[0]; if (CWE_CATEGORY[key]) return CWE_CATEGORY[key]; }
  if (isDockerFile(file)) return "Container";
  return "Other";
}

// ---------------------------------------------------------------- AppSec hub
export const APP_SCAN_TYPES = ["sca", "dast", "secrets", "container"];
export const appFindings = (findings) => findings.filter((f) => APP_SCAN_TYPES.includes(f.scan_type) && f.status !== "resolved" && f.status !== "closed");
export const isKev = (f) => !!(f.kev && f.kev.listed);
export const epssOf = (f) => (f.epss && typeof f.epss.score === "number" ? f.epss.score : null);
export const isHighEpss = (f, t = 0.5) => (epssOf(f) ?? 0) >= t;

export function queueHref(params = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "" && v !== false) q.set(k, v === true ? "true" : String(v));
  const s = q.toString();
  return s ? `/queue?${s}` : "/queue";
}

export function categoryRows({ sast = [], queue = [] }) {
  const byCat = (c) => sast.filter((f) => categoryFor(f.CWE, f.File) === c);
  const sev = (list, get) => sevCounts(list, get);
  const q = (type) => queue.filter((f) => f.scan_type === type);
  const rows = [
    { id: "sast", label: "Static analysis (code scan)", list: sast, get: (f) => f.Severity, href: "/quanta-scan", note: "Source-code findings from the last code scan." },
    { id: "sca", label: "Dependencies (SCA)", list: q("sca"), get: (f) => f.severity, href: queueHref({ category: "sca" }), note: "Vulnerable third-party libraries." },
    { id: "dast", label: "Running app (DAST)", list: q("dast"), get: (f) => f.severity, href: queueHref({ category: "dast" }), note: "Findings from a runtime scan." },
    { id: "secrets", label: "Repository secret scanning", list: q("secrets"), get: (f) => f.severity, href: queueHref({ category: "secrets" }), note: "Secrets committed to a repository." },
    { id: "container", label: "Container images", list: q("container"), get: (f) => f.severity, href: queueHref({ category: "container" }), note: "Image and base-layer findings from scanners." },
    { id: "code-secrets", label: "Secrets in code", list: byCat("Secrets"), get: (f) => f.Severity, href: "/quanta-scan?category=Secrets", note: "Hardcoded credentials found by the code scan (part of static analysis).", subset: true },
    { id: "dockerfile", label: "Dockerfile and build", list: byCat("Container"), get: (f) => f.Severity, href: "/quanta-scan?category=Container", note: "Root user, unpinned image, baked-in secrets (part of static analysis).", subset: true },
    { id: "api-code", label: "API issues in code", list: byCat("API"), get: (f) => f.Severity, href: "/quanta-scan?category=API", note: "Missing auth, permissive CORS, mass assignment (part of static analysis).", subset: true },
  ];
  return rows.map((r) => ({ id: r.id, label: r.label, count: r.list.length, sev: sev(r.list, r.get), href: r.href, note: r.note, subset: !!r.subset }));
}
// The honest total: the subset rows are already inside static analysis, so they are not added again.
export const distinctTotal = (rows) => rows.filter((r) => !r.subset).reduce((s, r) => s + r.count, 0);

export function exposure(findings) {
  const kev = findings.filter(isKev);
  const high = findings.filter((f) => isHighEpss(f));
  const both = findings.filter((f) => isKev(f) && isHighEpss(f));
  return {
    total: findings.length, kev: kev.length, highEpss: high.length, both: both.length,
    ransomware: kev.filter((f) => /known/i.test(String((f.kev || {}).known_ransomware_campaign_use || "")) && !/unknown/i.test(String((f.kev || {}).known_ransomware_campaign_use || ""))).length,
    poc: findings.filter((f) => f.poc_available === true).length,
  };
}
export function topExposed(findings, n = 10) {
  const score = (f) => (isKev(f) ? 1000 : 0) + (epssOf(f) ?? 0) * 100 + (4 - Math.min(3, sevRank(f.severity))) * 10 + (f.poc_available ? 5 : 0);
  return findings.slice().sort((a, b) => score(b) - score(a) || String(a.id).localeCompare(String(b.id))).slice(0, n);
}

export function riskScore(app) { return (app.critical || 0) * 10 + (app.kev || 0) * 8 + Math.min(app.findings || 0, 60) * 0.5 + (app.internet_facing ? 6 : 0) + (app.business_criticality === "critical" ? 8 : app.business_criticality === "high" ? 4 : 0); }
export function rankApplications(apps) { return apps.map((a) => ({ ...a, risk: riskScore(a) })).sort((a, b) => b.risk - a.risk || String(a.name).localeCompare(String(b.name))); }
export function riskTone(risk, max) { const f = max ? risk / max : 0; return f >= 0.66 ? "bad" : f >= 0.33 ? "warn" : "good"; }
export function supplyChain(apps, unregistered = []) {
  const withSbom = apps.filter((a) => a.sbom).length;
  return { registered: apps.length, withSbom, withoutSbom: apps.length - withSbom, coverage: pct(withSbom, apps.length), unregistered: unregistered.length, depFindings: apps.reduce((s, a) => s + (a.dependency_findings || 0), 0), noRepo: apps.filter((a) => !a.repo).length };
}
export const AGE_BUCKETS = ["0-30 days", "31-60 days", "61-90 days", "Over 90 days"];
export function ageBuckets(findings, now = Date.now()) {
  const out = Object.fromEntries(AGE_BUCKETS.map((b) => [b, 0])); let unknown = 0;
  for (const f of findings) {
    const t = Date.parse(f.first_seen);
    if (Number.isNaN(t)) { unknown += 1; continue; }
    const d = Math.floor((now - t) / 86400000);
    out[d <= 30 ? AGE_BUCKETS[0] : d <= 60 ? AGE_BUCKETS[1] : d <= 90 ? AGE_BUCKETS[2] : AGE_BUCKETS[3]] += 1;
  }
  return { buckets: out, unknown };
}
export function teamBreakdown(findings, teamByAsset) {
  const m = {};
  for (const f of findings) { const t = (teamByAsset && teamByAsset.get((f.asset || {}).name)) || "Unassigned"; m[t] = m[t] || { team: t, total: 0, critical: 0, kev: 0 }; m[t].total += 1; if (f.severity === "Critical") m[t].critical += 1; if (isKev(f)) m[t].kev += 1; }
  return Object.values(m).sort((a, b) => b.critical - a.critical || b.total - a.total);
}
export function velocityView(vel) {
  if (!vel) return null;
  const weeks = (vel.merged_per_week || []).map((w) => w.merged);
  const merged = weeks.reduce((s, n) => s + n, 0);
  return { proposals: vel.proposals || 0, open: (vel.open_pull_requests || {}).count || 0, waiting: (vel.open_pull_requests || {}).waiting_for_review || 0, failing: (vel.open_pull_requests || {}).failing_checks || 0,
    merged12: merged, weeks, verified: (vel.outcomes || {}).verified || 0, stillPresent: (vel.outcomes || {}).still_present || 0, medianToVerified: ((vel.stages || {}).created_to_verified || {}).median_hours ?? null };
}
export const fmtHours = (h) => (h == null ? "no data yet" : h < 48 ? `${Math.round(h)} h` : `${(h / 24).toFixed(1)} days`);

// ---------------------------------------------------------------- API security explorer
export const METHOD_ORDER = ["GET", "POST", "PUT", "PATCH", "DELETE"];
export function endpointBadges(ep) {
  const out = [];
  if (ep.state === "shadow") out.push({ id: "shadow", label: "Shadow", tone: "critical", why: "Seen in traffic but not in any specification you loaded." });
  if (ep.deprecated && (ep.calls || 0) > 0) out.push({ id: "zombie", label: "Zombie", tone: "high", why: "Marked deprecated in the specification but still receiving calls." });
  if (ep.state === "spec-only") out.push({ id: "drift", label: "Not seen", tone: "neutral", why: "Documented, but no traffic has been seen for it. It may be unused or logs may be missing." });
  if (ep.state === "undocumented") out.push({ id: "undocumented", label: "No spec", tone: "warn", why: "No specification has been loaded for this service." });
  if (ep.auth_state === "open-observed") out.push({ id: "open", label: "Open (observed)", tone: "critical", why: "Calls were served with no credentials." });
  else if (ep.auth_state === "open-declared") out.push({ id: "open-declared", label: "Open (declared)", tone: "high", why: "The specification declares no authentication." });
  if (ep.sensitive) out.push({ id: "sensitive", label: "Sensitive data", tone: "warn", why: "Carries data in one of your top two classes." });
  return out;
}
export function filterEndpoints(eps, { q = "", badge = "", method = "" } = {}) {
  const needle = String(q).trim().toLowerCase();
  return eps.filter((e) => (!method || e.method === method) && (!needle || `${e.method} ${e.template} ${e.service} ${e.owner || ""}`.toLowerCase().includes(needle)) && (!badge || endpointBadges(e).some((b) => b.id === badge)));
}
export function badgeCounts(eps) { const m = {}; for (const e of eps) for (const b of endpointBadges(e)) m[b.id] = (m[b.id] || 0) + 1; return m; }
export function sortEndpoints(eps, key = "risk", dir = "desc") {
  const risk = (e) => endpointBadges(e).reduce((s, b) => s + ({ critical: 4, high: 3, warn: 2, neutral: 1 }[b.tone] || 0), 0) * 10 + (e.findings || 0);
  const val = { risk, calls: (e) => e.calls || 0, findings: (e) => e.findings || 0, endpoint: (e) => `${e.template} ${e.method}`, service: (e) => e.service, last_seen: (e) => e.last_seen || "" }[key] || risk;
  const m = dir === "asc" ? 1 : -1;
  return eps.slice().sort((a, b) => { const x = val(a); const y = val(b); return (x < y ? -1 : x > y ? 1 : 0) * m || String(a.template).localeCompare(String(b.template)); });
}
// Data-class heat map: rows are your classes, columns are services; a cell is the number of endpoints in that service carrying the class.
export function dataClassHeat(eps) {
  const classes = new Map(); const services = new Set(); const cells = {};
  for (const e of eps) {
    services.add(e.service);
    for (const c of (e.data && e.data.classes) || []) {
      classes.set(c.name, Math.min(classes.get(c.name) ?? 99, c.priority ?? 99));
      const k = `${c.name}\u0000${e.service}`; cells[k] = (cells[k] || 0) + 1;
    }
  }
  const rows = [...classes.entries()].sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0])).map(([name, priority]) => ({ name, priority }));
  const cols = [...services].sort();
  const max = Math.max(0, ...Object.values(cells));
  return { rows, cols, cell: (name, svc) => cells[`${name}\u0000${svc}`] || 0, max };
}
export const heatLevel = (n, max) => (!n ? 0 : max <= 1 ? 3 : Math.min(4, 1 + Math.floor((n / max) * 4 - 0.001)));
export function groupFindingsByRule(findings, owasp = {}) {
  const m = new Map();
  for (const f of findings) { const g = m.get(f.rule) || { rule: f.rule, name: f.owasp || owasp[f.rule] || "", count: 0, worst: "Low", items: [] }; g.count += 1; g.items.push(f); g.worst = worstSeverity([g.worst, f.severity]); m.set(f.rule, g); }
  const num = (r) => Number(String(r).replace(/\D+(\d+).*/, "$1")) || 99;
  return [...m.values()].sort((a, b) => num(a.rule) - num(b.rule));
}
export function filterApiFindings(findings, { sev = "", rule = "", q = "" } = {}) {
  const n = String(q).trim().toLowerCase();
  return findings.filter((f) => (!sev || f.severity === sev) && (!rule || f.rule === rule) && (!n || `${f.title} ${f.path} ${f.service}`.toLowerCase().includes(n))).sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
}
// Put exactly the request Quanta generated on one line, ready to paste. Placeholders stay as $NAME: the person fills them in.
export function curlPlaceholders(req) { return req && req.command ? { command: req.command, placeholders: (req.placeholders || []).map((p) => `$${p}`) } : null; }
export const POLICY_STEPS = ["Drafted", "Second approval", "Sent to your endpoint", "Applied at the edge"];
// Where a protection policy is in its workflow. Monitor policies need no approval; a blocking policy cannot be sent until a different administrator approves that version.
export function policyWorkflow(p) {
  const block = p.mode === "block";
  const push = p.push_state || "draft";
  const sent = ["sent", "applied", "rejected", "failed", "pending-push"].includes(push);
  const steps = [{ label: "Drafted", state: "done", detail: `Version ${p.version}` }];
  steps.push(block ? { label: "Second approval", state: p.approved ? "done" : "current", detail: p.approved ? `Approved by ${p.approved_by}` : "A different administrator must approve this version" } : { label: "Second approval", state: "skipped", detail: "Not needed in monitor mode" });
  const canSend = !block || p.approved;
  steps.push({ label: "Sent to your endpoint", state: sent ? (push === "failed" ? "failed" : "done") : canSend ? "current" : "todo", detail: sent ? push : canSend ? "Ready to send after a dry run" : "Waiting for approval" });
  steps.push({ label: "Applied at the edge", state: push === "applied" ? "done" : push === "rejected" ? "failed" : sent && push !== "failed" ? "current" : "todo", detail: push === "applied" ? "Reported by your automation" : push === "rejected" ? "Rejected by your automation" : "Your automation reports the result" });
  return steps;
}
export function policyKindLabel(meta, kind) { return ((meta.kinds || []).find((k) => k.id === kind) || {}).label || kind; }
export function policyScopeText(p) { return (p.scope.endpoints || []).join("; ") || (p.scope.services || []).join("; ") || "all endpoints"; }
export function rolloutProgress(r) { return { done: r.done, total: r.total, pct: pct(r.done, r.total), phases: (r.phases || []).map((ph) => ({ phase: ph.phase, done: ph.done, total: ph.total, pct: pct(ph.done, ph.total) })) }; }
export function policyFormBody(v, kind) {
  const lines = (s) => String(s || "").split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
  const csv = (s) => String(s || "").split(",").map((x) => x.trim()).filter(Boolean);
  const n = (x) => (x === "" || x == null ? null : Number(x));
  const params = {};
  if (kind === "rate-limit") Object.assign(params, { limit: n(v.limit), window_seconds: Number(v.window), by: v.by_rl, ...(v.by_rl === "actor" ? { actor_header: v.actor_header } : {}) });
  if (kind === "malicious-source") Object.assign(params, { cidrs: lines(v.cidrs), reason: v.reason });
  if (kind === "geo-restriction") Object.assign(params, { countries: csv(v.countries), type: v.geo_type, ...(v.geo_class ? { data_class: v.geo_class } : {}) });
  if (kind === "data-loss") Object.assign(params, { by: v.by_dl, window_seconds: Number(v.dl_window), ...(v.max_records ? { max_records: n(v.max_records) } : {}), ...(v.max_bytes ? { max_bytes: n(v.max_bytes) } : {}), ...(v.dl_class ? { data_class: v.dl_class } : {}) });
  if (kind === "custom-signature") Object.assign(params, { target: v.target, match: v.match, pattern: v.pattern, ...(v.target === "header" ? { header_name: v.header_name } : {}) });
  return { name: v.name, kind, mode: v.mode, enabled: !!v.enabled, description: v.description || "", scope: { endpoints: lines(v.endpoints), services: csv(v.services) }, params };
}
export function policyProblems(body) {
  const out = [];
  if (!String(body.name || "").trim()) out.push("Give the policy a name.");
  const p = body.params || {};
  if (body.kind === "rate-limit" && !(p.limit > 0)) out.push("Requests allowed must be a number above zero.");
  if (body.kind === "malicious-source" && !(p.cidrs || []).length) out.push("Add at least one address or range.");
  if (body.kind === "geo-restriction" && !(p.countries || []).length) out.push("Add at least one two-letter country code.");
  if (body.kind === "geo-restriction" && (p.countries || []).some((c) => !/^[A-Za-z]{2}$/.test(c))) out.push("Country codes are two letters, such as US or DE.");
  if (body.kind === "data-loss" && !p.max_records && !p.max_bytes) out.push("Set a most-records or most-bytes limit.");
  if (body.kind === "custom-signature" && !String(p.pattern || "").trim()) out.push("Enter the pattern to match.");
  if (body.kind === "custom-signature" && p.match === "regex") { try { new RegExp(p.pattern); } catch { out.push("That regular expression does not compile."); } }
  return out;
}
export const bytesText = (n) => { n = Number(n || 0); if (n >= 1073741824) return `${(n / 1073741824).toFixed(1)} GB`; if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`; if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`; return `${n} B`; };

// ---------------------------------------------------------------- DevSecOps
export const CONTROL_STATUS = {
  failing: { label: "Failing", tone: "critical", glyph: "!" }, "no-evidence": { label: "No evidence yet", tone: "warn", glyph: "?" },
  "not-observable": { label: "Not observable", tone: "neutral", glyph: "-" }, evidenced: { label: "Evidenced", tone: "good", glyph: "✓" },
};
export const STATUS_ORDER = ["failing", "no-evidence", "not-observable", "evidenced"];
export function controlFrameworks(c) {
  const out = [];
  for (const x of c.owasp_cicd || []) out.push({ family: "OWASP CI/CD", id: x });
  for (const x of c.ssdf || []) out.push({ family: "NIST SSDF", id: x });
  return out;
}
export const FRAMEWORK_FAMILIES = ["OWASP CI/CD", "NIST SSDF"];
export function filterControls(controls, { stage = "all", family = "all", status = "all", q = "" } = {}, statusOf = (c) => c.status) {
  const n = String(q).trim().toLowerCase();
  return controls.filter((c) => (stage === "all" || c.stage === stage) && (family === "all" || (family === "custom" ? c.custom : controlFrameworks(c).some((f) => f.family === family)))
    && (status === "all" || statusOf(c) === status) && (!n || `${c.title} ${c.why || ""} ${c.id}`.toLowerCase().includes(n)));
}
export function statusCounts(controls, statusOf = (c) => c.status) { const m = { failing: 0, "no-evidence": 0, "not-observable": 0, evidenced: 0 }; for (const c of controls) { const s = statusOf(c); if (s in m) m[s] += 1; } return m; }
export function pickRepos(repos, n = 6, wanted = []) {
  const known = new Set(repos.map((r) => r.asset));
  const chosen = wanted.filter((w) => known.has(w));
  if (chosen.length) return chosen.slice(0, 12);
  const score = (r) => (r.counts.failing || 0) * 3 + (r.counts.evidenced || 0) * 2 + (r.counts.recorded_implemented || 0);
  return repos.slice().sort((a, b) => score(b) - score(a) || a.asset.localeCompare(b.asset)).slice(0, n).map((r) => r.asset);
}
// rows: one per control with its status in each chosen repository (from GET /api/devsecops/repos) and the fleet counts (from the overview's per_control).
export function matrixRows(library, perControl, details) {
  const fleet = new Map((perControl || []).map((p) => [p.id, p]));
  return library.map((c) => {
    const f = fleet.get(c.id) || {};
    const cells = {};
    for (const [repo, d] of Object.entries(details)) { const m = (d.controls || []).find((x) => x.id === c.id); cells[repo] = m ? { status: m.status, detail: m.detail, recorded: m.recorded } : { status: "not-observable", detail: "", recorded: null }; }
    return { control: c, fleet: { evidenced: f.evidenced || 0, failing: f.failing || 0, noEvidence: f.no_evidence || 0 }, cells };
  });
}
export const CONTROL_STATES = ["implemented", "planned", "not-applicable", "not-implemented"];
export function validControlState(s) { return CONTROL_STATES.includes(s); }
export const FACTORY_LANES = ["queued", "in-progress", "pr-opened", "merged", "merged-still-reported", "resolved-in-latest-scan", "wont-fix"];
export const FACTORY_LABEL = { queued: "Queued", "in-progress": "In progress", "pr-opened": "Pull request opened", merged: "Merged", "merged-still-reported": "Merged, still reported", "resolved-in-latest-scan": "Resolved by a scan", "wont-fix": "Won't fix" };
export function factoryGroups(items) { const g = Object.fromEntries(FACTORY_LANES.map((l) => [l, []])); for (const i of items) (g[i.shown_state] || (g[i.shown_state] = [])).push(i); return g; }
// States an administrator may set by hand. "Resolved in latest scan" and "merged still reported" come from the scan, never from a person.
export const SETTABLE_STATES = ["queued", "in-progress", "pr-opened", "merged", "wont-fix"];
export function validPrUrl(u) { return /^https:\/\/[^\s/]+\/\S+$/.test(String(u || "").trim()); }
export function evidenceText(e) { return e ? (e.scan_type ? `a ${e.scan_type} scan was uploaded` : e.clean_of ? `a pipeline check found none of ${e.clean_of.join(", ")}` : JSON.stringify(e)) : "recorded by a person"; }
export function customControlBody(v) {
  const evv = String(v.evv || "").trim();
  const evidence = v.evk === "scan_type" ? { scan_type: evv } : v.evk === "clean_of" ? { clean_of: evv.split(",").map((t) => t.trim()).filter(Boolean) } : null;
  return { stage: v.stage, title: v.title, why: v.why, how: v.how, keywords: String(v.keywords || "").split(",").map((t) => t.trim()).filter(Boolean), evidence };
}
export function customControlProblems(v, existingIds = []) {
  const out = [];
  if (!/^org-[a-z0-9][a-z0-9-]{1,60}$/.test(String(v.id || "").trim())) out.push("The id starts with org- and uses lower-case letters, digits and dashes.");
  else if (existingIds.includes(String(v.id).trim())) out.push("A control with that id exists; saving replaces it.");
  for (const k of ["title", "why", "how"]) if (!String(v[k] || "").trim()) out.push(`Fill in ${k === "why" ? "why it matters" : k === "how" ? "how to put it in place" : "the title"}.`);
  if (v.evk && !String(v.evv || "").trim()) out.push("Say which scan type or rule ids provide the evidence.");
  return out.filter((m) => !m.startsWith("A control with that id"));
}

// ---------------------------------------------------------------- Secure design wizard
export function wizardSteps(questions, per = 4) {
  const steps = [];
  for (let i = 0; i < questions.length; i += per) steps.push({ index: steps.length, questions: questions.slice(i, i + per) });
  return steps;
}
export const answerCount = (answers) => Object.values(answers).filter((v) => v !== "" && v != null).length;
export function stepProgress(steps, answers) { return steps.map((s) => ({ index: s.index, answered: s.questions.filter((q) => answers[q.id]).length, total: s.questions.length })); }
export function cleanAnswers(answers) { const o = {}; for (const [k, v] of Object.entries(answers)) if (v !== "" && v != null) o[k] = v; return o; }
export function groupRequirements(result) { return { must: (result.requirements || []).filter((r) => r.priority === "must"), should: (result.requirements || []).filter((r) => r.priority !== "must") }; }
export function requirementsCsv(result) {
  const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const rows = [["Priority", "Requirement", "Why", "ASVS", "Pipeline controls"]];
  for (const r of result.requirements || []) rows.push([r.priority, r.requirement, r.why, r.asvs || "", (r.controls || []).map((c) => c.title).join("; ")]);
  return rows.map((r) => r.map(q).join(",")).join("\r\n");
}
export function strideSummary(prompts) { const m = {}; for (const p of prompts || []) m[p.name] = (m[p.name] || 0) + 1; return m; }
export function designFileName(name, ext) { return `security-requirements-${String(name || "system").replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").toLowerCase() || "system"}.${ext}`; }

// ---------------------------------------------------------------- Threat model canvas
export const RATING_ORDER = ["Critical", "High", "Medium", "Low"];
export const NODE_W = 176; export const NODE_H = 62; export const LANE_GAP = 56; export const ROW_GAP = 28; export const TOP = 48;
export const COMPONENT_TYPES = ["external", "process", "datastore"];
export const PROTOCOLS = ["https", "http", "tls", "sql", "grpc", "amqp", "ssh", "ldap", "smb", "other"];
export function layoutModel(model) {
  const comps = model.components || [];
  const zones = (model.trust_zones || []).slice().sort((a, b) => a.trust - b.trust);
  const zoneIds = zones.map((z) => z.id);
  const lanes = zones.map((z) => ({ id: z.id, name: z.name, trust: z.trust, items: [] }));
  const unzoned = { id: "", name: "Unzoned", trust: -1, items: [] };
  for (const c of comps) { const lane = lanes.find((l) => l.id === c.trust_zone); (lane || unzoned).items.push(c); }
  if (unzoned.items.length) lanes.push(unzoned);
  if (!lanes.length) lanes.push({ id: "", name: "System", trust: 0, items: [] });
  const laneW = NODE_W + LANE_GAP;
  const nodes = []; const laneBoxes = [];
  lanes.forEach((l, li) => {
    laneBoxes.push({ id: l.id, name: l.name, trust: l.trust, x: li * laneW, w: laneW, count: l.items.length });
    l.items.forEach((c, ri) => nodes.push({ id: c.id, x: li * laneW + LANE_GAP / 2, y: TOP + ri * (NODE_H + ROW_GAP), w: NODE_W, h: NODE_H, comp: c, lane: li }));
  });
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const edges = [];
  (model.data_flows || []).forEach((f, idx) => {
    const a = byId.get(f.from); const b = byId.get(f.to);
    if (!a || !b) return;
    const leftToRight = a.x < b.x; const sameLane = a.x === b.x;
    const x1 = sameLane ? a.x + a.w / 2 : leftToRight ? a.x + a.w : a.x; const x2 = sameLane ? b.x + b.w / 2 : leftToRight ? b.x : b.x + b.w;
    const y1 = sameLane ? (a.y < b.y ? a.y + a.h : a.y) : a.y + a.h / 2; const y2 = sameLane ? (a.y < b.y ? b.y : b.y + b.h) : b.y + b.h / 2;
    edges.push({ idx, from: f.from, to: f.to, x1, y1, x2, y2, flow: f, mx: (x1 + x2) / 2, my: (y1 + y2) / 2 });
  });
  const rows = Math.max(1, ...lanes.map((l) => l.items.length));
  return { nodes, lanes: laneBoxes, edges, width: Math.max(1, lanes.length) * laneW, height: TOP + rows * (NODE_H + ROW_GAP), zoneIds };
}
export function flowTone(f) { return f.encrypted === false ? "bad" : f.encrypted === true ? "good" : "warn"; }
// Threat overlay: per component, how many threats and the worst residual rating (from GET /api/threat-models/{id}).
export function threatOverlay(threats) {
  const m = {};
  for (const t of threats || []) {
    const id = (t.element || {}).id;
    if (!id) continue;
    const o = m[id] || { count: 0, open: 0, worst: "Low", worstInherent: "Low", kev: 0 };
    o.count += 1; if (t.review && t.review.status === "open") o.open += 1;
    o.worst = worstSeverity([o.worst, t.residual_rating]); o.worstInherent = worstSeverity([o.worstInherent, t.rating]); if ((t.findings || []).some((f) => f.kev)) o.kev += 1;
    m[id] = o;
  }
  return m;
}
export function filterThreats(threats, { rating = "all", status = "all", element = "all", q = "" } = {}) {
  const n = String(q).trim().toLowerCase();
  return threats.filter((t) => (rating === "all" || t.residual_rating === rating) && (status === "all" || (t.review || {}).status === status) && (element === "all" || (t.element || {}).id === element)
    && (!n || `${t.title} ${t.description} ${t.rule_id} ${(t.element || {}).name}`.toLowerCase().includes(n))).sort((a, b) => sevRank(a.residual_rating) - sevRank(b.residual_rating) || b.residual_score - a.residual_score);
}
export const DECISIONS = ["open", "accepted", "mitigated", "not-applicable"];
export const needsReason = (status) => status === "accepted" || status === "not-applicable";
export function reductionText(t) { return t.controls_known ? `${t.inherent_score} to ${t.residual_score}` : `${t.inherent_score} (controls unknown, so no reduction)`; }
export function uniqueId(base, existing) {
  const slug = String(base || "item").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "item";
  let id = slug; let n = 2;
  while (existing.includes(id)) { id = `${slug}-${n}`; n += 1; }
  return id;
}
const clone = (m) => JSON.parse(JSON.stringify(m || { components: [], data_flows: [], trust_zones: [] }));
// Strip fields the server computes so the model can be saved back unchanged.
export function editableModel(model) {
  const m = clone(model);
  return { components: (m.components || []).map(({ inferred, ...rest }) => (inferred ? { ...rest, inferred } : rest)), data_flows: (m.data_flows || []).map(({ name, from_type, to_type, crosses_zones, id, ...rest }) => rest), trust_zones: m.trust_zones || [] };
}
export function addComponent(model, comp) {
  const m = clone(model);
  const id = uniqueId(comp.id || comp.name, m.components.map((c) => c.id));
  m.components.push({ ...comp, id });
  return m;
}
export function updateComponent(model, id, patch) { const m = clone(model); m.components = m.components.map((c) => (c.id === id ? { ...c, ...patch, id } : c)); return m; }
export function removeComponent(model, id) { const m = clone(model); m.components = m.components.filter((c) => c.id !== id); m.data_flows = m.data_flows.filter((f) => f.from !== id && f.to !== id); return m; }
export function addFlow(model, flow) { const m = clone(model); m.data_flows.push(flow); return m; }
export function updateFlow(model, idx, patch) { const m = clone(model); m.data_flows = m.data_flows.map((f, i) => (i === idx ? { ...f, ...patch } : f)); return m; }
export function removeFlow(model, idx) { const m = clone(model); m.data_flows = m.data_flows.filter((_, i) => i !== idx); return m; }
export function addZone(model, name, trust) { const m = clone(model); const id = uniqueId(name, m.trust_zones.map((z) => z.id)); m.trust_zones.push({ id, name, trust: Number(trust) || 0 }); return m; }
export function removeZone(model, id) { const m = clone(model); m.trust_zones = m.trust_zones.filter((z) => z.id !== id); m.components = m.components.map((c) => (c.trust_zone === id ? { ...c, trust_zone: undefined } : c)); return m; }
export function moveComponentToZone(model, id, zoneId) { return updateComponent(model, id, { trust_zone: zoneId || undefined }); }
export function modelProblems(model) {
  const out = []; const ids = (model.components || []).map((c) => c.id);
  const dup = ids.find((x, i) => ids.indexOf(x) !== i);
  if (dup) out.push(`Two components share the id "${dup}".`);
  (model.components || []).forEach((c) => { if (!String(c.name || "").trim()) out.push(`Component "${c.id}" has no name.`); if (c.trust_zone && !(model.trust_zones || []).some((z) => z.id === c.trust_zone)) out.push(`"${c.name || c.id}" is in a zone that does not exist.`); });
  (model.data_flows || []).forEach((f, i) => { if (!ids.includes(f.from) || !ids.includes(f.to)) out.push(`Flow ${i + 1} connects a component that is not in the model.`); if (f.from === f.to) out.push(`Flow ${i + 1} connects a component to itself.`); });
  return out;
}
export function modelSummary(model) { return `${(model.components || []).length} components, ${(model.data_flows || []).length} flows, ${(model.trust_zones || []).length} zones`; }
export function sameModel(a, b) { return JSON.stringify(editableModel(a)) === JSON.stringify(editableModel(b)); }
export function parseModelJson(text) {
  let v;
  try { v = JSON.parse(text); } catch (e) { return { ok: false, error: `That is not valid JSON (${e.message}).` }; }
  if (!v || typeof v !== "object" || Array.isArray(v)) return { ok: false, error: "The model must be an object with components, data_flows and trust_zones." };
  const m = { components: v.components || [], data_flows: v.data_flows || [], trust_zones: v.trust_zones || [] };
  if (![m.components, m.data_flows, m.trust_zones].every(Array.isArray)) return { ok: false, error: "components, data_flows and trust_zones must each be a list." };
  return { ok: true, model: m };
}
export function assetPatternList(text) { return String(text || "").split(",").map((x) => x.trim()).filter(Boolean); }
export const HANDLES = ["pii", "payment", "credentials", "health", "secrets", "intellectual-property"];

// ---------------------------------------------------------------- Plan, scan and run console
export function planFilter(rows, { tier = "all", target = "all", kev = false, q = "" } = {}) {
  const n = String(q).trim().toLowerCase();
  return rows.filter((r) => (tier === "all" || r["Risk Tier"] === tier) && (target === "all" || r["Automation Target"] === target) && (!kev || r.KEV === "Yes")
    && (!n || `${r.ID} ${r.Asset} ${r.Title} ${r.CVE}`.toLowerCase().includes(n)));
}
export function planKpis(rows) {
  return { total: rows.length, kev: rows.filter((r) => r.KEV === "Yes").length, auto: rows.filter((r) => r["Risk Tier"] === "auto-approvable").length, manual: rows.filter((r) => r["Risk Tier"] === "manual-only").length,
    change: rows.filter((r) => r["Risk Tier"] === "needs-change-approval").length, noFixer: rows.filter((r) => !r["Automation Target"] || /^(none|manual|n\/a)/i.test(r["Automation Target"])).length };
}
export const TIER_TONE = { "auto-approvable": "good", "needs-change-approval": "warn", "manual-only": "critical" };
export function scanKpis(findings) {
  const sev = sevCounts(findings, (f) => f.Severity);
  return { total: findings.length, ...sev, autoFixable: findings.filter((f) => f["Auto-fixable?"] === "Yes").length, verified: findings.filter((f) => f.verification && f.verification.status === "resolved").length, stillPresent: findings.filter((f) => f.verification && f.verification.status === "still-present").length, unverified: findings.filter((f) => !f.verification).length };
}
export function scanFilter(findings, { severity = "all", category = "all", fixable = "all", verified = "all", q = "" } = {}) {
  const n = String(q).trim().toLowerCase();
  return findings.filter((f) => (severity === "all" || f.Severity === severity) && (category === "all" || categoryFor(f.CWE, f.File) === category)
    && (fixable === "all" || (fixable === "yes") === (f["Auto-fixable?"] === "Yes"))
    && (verified === "all" || (verified === "none" ? !f.verification : f.verification && f.verification.status === verified))
    && (!n || `${f.ID} ${f.Title} ${f.File} ${f.CWE}`.toLowerCase().includes(n)));
}
export const VERIFY_LABEL = { resolved: ["good", "Resolved"], "still-present": ["critical", "Still present"], inconclusive: ["warn", "Inconclusive"] };
export const PIPELINES = {
  scan: { label: "Code scan", command: "/quanta-scan", agents: [["vuln-scanner", "Read-only scan of the target for injection, secrets, auth, config and Docker issues"], ["vuln-triage-reporter", "Writes SECURITY_REPORT.md from the findings"]], optional: ["vuln-fixer", "Applies safe fixes on a new branch and pushes it"], flag: "--fix", flagLabel: "Also apply fixes on a new branch" },
  remediate: { label: "Remediation plan", command: "/remediate", agents: [["vuln-ingest-normalizer", "Normalises scanner exports into one schema"], ["threat-intel-enricher", "Adds CISA KEV and EPSS data"], ["remediation-planner", "Writes REMEDIATION_PLAN.md"]], optional: ["remediation-fixer-*", "Generates playbooks and plans; never executes them"], flag: "--generate", flagLabel: "Also generate playbooks and plans" },
};
export function pipelineSteps(pipeline, extra) { const p = PIPELINES[pipeline]; if (!p) return []; return [...p.agents.map(([name, what]) => ({ name, what, optional: false })), ...(extra ? [{ name: p.optional[0], what: p.optional[1], optional: true }] : [])]; }
export function validateBudget(text, max = 500) {
  const raw = String(text ?? "").trim();
  if (!raw) return { ok: false, error: "Enter a spend cap in US dollars." };
  if (!/^\d+(\.\d+)?$/.test(raw)) return { ok: false, error: "The cap must be a plain number such as 2.00." };
  const v = Number(raw);
  if (!(v > 0)) return { ok: false, error: "The cap must be above zero." };
  if (v > max) return { ok: false, error: `The cap cannot be more than ${max} dollars.` };
  return { ok: true, value: v, text: raw };
}
export function validateTargetPath(p) {
  const s = String(p ?? "").trim();
  if (!s) return { ok: false, error: "Enter the folder to scan." };
  if (s.length > 300) return { ok: false, error: "That path is too long." };
  if (/\s/.test(s)) return { ok: false, error: "The path cannot contain spaces." };
  if (s.startsWith("-")) return { ok: false, error: "The path cannot start with a dash." };
  if (s.includes("..")) return { ok: false, error: "The path cannot contain .." };
  if (/\\|^[A-Za-z]:/.test(s)) return { ok: false, error: "Use forward slashes and no drive letter." };
  return { ok: true, value: s };
}
export function allowanceText(a) {
  if (!a || a.limit == null) return "No daily token limit is set for you.";
  const left = Math.max(0, a.limit - (a.used_today || 0));
  return `${(a.used_today || 0).toLocaleString()} of ${a.limit.toLocaleString()} tokens used today, ${left.toLocaleString()} left.`;
}
export function runTone(entry) { return entry.returncode === 0 ? "good" : "critical"; }
export function elapsedText(ms) { const s = Math.floor(ms / 1000); return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`; }
export function newRunEntries(before, after) { const seen = new Set(before.map((e) => `${e.timestamp}|${e.pipeline}|${e.command}`)); return after.filter((e) => !seen.has(`${e.timestamp}|${e.pipeline}|${e.command}`)); }
export function runCommandPreview(pipeline, { path, fix, budget }) {
  const p = PIPELINES[pipeline];
  if (!p) return "";
  const parts = ["python cli/quanta.py", pipeline, ...(pipeline === "scan" ? [path || "<path>"] : []), ...(fix ? [p.flag] : []), `--max-budget-usd ${budget || "?"}`];
  return parts.join(" ");
}

// ---------------------------------------------------------------- Reports
export const PERIODS = ["daily", "weekly", "monthly", "quarterly", "half-yearly", "yearly"];
export const periodLabel = (p) => p.split("-").map((w) => w[0].toUpperCase() + w.slice(1)).join("-");
export const REPORT_SECTIONS = [
  { id: "sla", label: "SLA position", on: true }, { id: "threat", label: "Threat intelligence (KEV and EPSS)", on: true }, { id: "volume", label: "Findings and playbooks", on: true }, { id: "top", label: "Top priority findings", on: true },
];
export const REPORT_TEMPLATES = [
  { id: "executive", label: "Executive summary", period: "monthly", sections: ["sla", "threat", "volume"], blurb: "The four numbers a board asks about, with no finding-level detail." },
  { id: "sla", label: "SLA review", period: "weekly", sections: ["sla", "top"], blurb: "Where the clock has run out and what to work next." },
  { id: "threat", label: "Threat exposure", period: "weekly", sections: ["threat", "top"], blurb: "Known-exploited and likely-to-be-exploited findings." },
  { id: "full", label: "Full snapshot", period: "quarterly", sections: ["sla", "threat", "volume", "top"], blurb: "Everything the report contains." },
];
export function reportToMarkdown(d, sections = REPORT_SECTIONS.map((s) => s.id)) {
  const out = [`# Quanta ${periodLabel(d.period)} security report`, `Generated ${d.generated_at} UTC`, ""];
  if (sections.includes("sla")) out.push("## SLA position", `- Breached: ${d.sla.breached}`, `- At risk: ${d.sla.at_risk}`, `- On track: ${d.sla.on_track}`, "");
  if (sections.includes("threat")) out.push("## Threat intelligence", `- CISA KEV-listed: ${d.kev_count}`, `- High EPSS: ${d.high_epss_count}`, "");
  if (sections.includes("volume")) out.push("## Findings and playbooks", `- Infrastructure findings: ${d.remediation_total}`, `- Code vulnerabilities: ${d.quanta_scan_total}`, `- Playbooks generated: ${d.playbook_count}`, "");
  if (sections.includes("top")) { out.push("## Top priority findings", "| ID | Priority | Asset | Title |", "|---|---|---|---|"); for (const f of d.top_priority_findings || []) out.push(`| ${[f.id, f.priority, f.asset, f.title].map((c) => String(c ?? "").replace(/\|/g, "/").replace(/\s+/g, " ")).join(" | ")} |`); out.push(""); }
  return out.join("\n");
}
export function reportHistoryPush(history, entry, max = 12) { return [entry, ...history.filter((h) => !(h.period === entry.period && h.template === entry.template && h.at === entry.at))].slice(0, max); }
export function recipientsProblems(text) {
  const list = String(text || "").split(/[,\s;]+/).filter(Boolean);
  if (!list.length) return { ok: false, list, error: "Add at least one email address." };
  const bad = list.find((e) => !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e));
  return bad ? { ok: false, list, error: `"${bad}" does not look like an email address.` } : { ok: true, list };
}
export const SCHEDULE_SCOPES = ["all", "infra-vm", "sca", "cert-mgmt", "dast", "iac", "secrets", "runtime", "ai-ml"];
export const SCHEDULE_CADENCES = ["weekly", "monthly", "quarterly", "half-yearly", "yearly"];
export function subscriptionBlock({ id, scope, team, cadence, recipients, enabled = true }) {
  const q = (v) => JSON.stringify(String(v));
  return [`  - id: ${q(id)}`, `    scope: ${q(scope)}`, `    team: ${q(team)}`, `    cadence: ${q(cadence)}`, `    recipients: [${recipients.map(q).join(", ")}]`, `    enabled: ${enabled ? "true" : "false"}`].join("\n");
}
export function addSubscriptionText(text, sub) {
  const block = subscriptionBlock(sub);
  const eol = /\r\n/.test(text) ? "\r\n" : "\n";
  const lines = String(text).split(/\r?\n/);
  const i = lines.findIndex((l) => /^subscriptions:\s*(\[\s*\])?\s*(#.*)?$/.test(l));
  const b = block.split("\n");
  if (i < 0) return `${String(text).replace(/\s+$/, "")}${eol}${eol}subscriptions:${eol}${b.join(eol)}${eol}`;
  if (/\[\s*\]/.test(lines[i])) { lines[i] = "subscriptions:"; lines.splice(i + 1, 0, ...b); return lines.join(eol); }
  let end = lines.length;
  while (end > i + 1 && !lines[end - 1].trim()) end -= 1;
  lines.splice(end, 0, ...b);
  return lines.join(eol);
}
export function uniqueSubscriptionId(existing, scope, team, cadence) {
  const base = `${scope}-${cadence}-${String(team || "all").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "all"}`;
  let id = base; let n = 2;
  while (existing.includes(id)) { id = `${base}-${n}`; n += 1; }
  return id;
}
// Flip `enabled:` inside one subscription block, leaving every comment and every other line as it was. Returns null when the id is not found.
export function setSubscriptionEnabled(text, id, enabled) {
  const eol = /\r\n/.test(text) ? "\r\n" : "\n";
  const lines = String(text).split(/\r?\n/);
  const q = String(id).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const start = lines.findIndex((l) => new RegExp(`^\\s*-\\s*id:\\s*["']?${q}["']?\\s*(#.*)?$`).test(l));
  if (start < 0) return null;
  const indent = lines[start].match(/^\s*/)[0].length;
  let end = start + 1;
  while (end < lines.length && (!lines[end].trim() || lines[end].match(/^\s*/)[0].length > indent)) end += 1;
  for (let i = start + 1; i < end; i += 1) {
    if (/^\s+enabled:/.test(lines[i])) { lines[i] = lines[i].replace(/enabled:\s*\S+/, `enabled: ${enabled ? "true" : "false"}`); return lines.join(eol); }
  }
  lines.splice(start + 1, 0, `${" ".repeat(indent + 2)}enabled: ${enabled ? "true" : "false"}`);
  return lines.join(eol);
}
