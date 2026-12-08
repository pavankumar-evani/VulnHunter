// Pure logic behind the rebuilt threat-intelligence, SOAR and AI pages (no DOM, no fetch). Run under Node by tests/test_intel_ui_js.py.
// Nothing here invents data: every function takes what the API returned and says "unknown" (null) rather than a guess when the input is thin.

const DAY = 86400000;
const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);
const arr = (v) => (Array.isArray(v) ? v : []);
const lc = (v) => String(v == null ? "" : v).toLowerCase();

// ---------------------------------------------------------------- data age and source health
// state: fresh | aging | stale | unknown. Thresholds are in milliseconds; the same shape the kit's data-age badge uses.
export function ageState(ts, now = Date.now(), { fresh = 3600000, stale = 24 * 3600000 } = {}) {
  const t = typeof ts === "number" ? ts : Date.parse(ts);
  if (!Number.isFinite(t)) return { state: "unknown", ms: null, label: "never" };
  const ms = Math.max(0, now - t);
  const state = ms <= fresh ? "fresh" : ms <= stale ? "aging" : "stale";
  const m = Math.round(ms / 60000);
  const label = m < 1 ? "just now" : m < 60 ? `${m} min ago` : m < 2880 ? `${Math.round(m / 60)} h ago` : `${Math.round(m / 1440)} d ago`;
  return { state, ms, label };
}

// One row per report source / dark-web source: ok | error | off | never. A source that has never polled is "never", not "ok".
export function sourceHealth(s, now = Date.now(), opts = {}) {
  if (s.enabled === false) return { state: "off", label: "off" };
  const err = /^(error|fail)/i.test(String(s.last_status || "")) || !!s.last_error;
  if (err) return { state: "error", label: "error" };
  const polled = s.last_poll_at || s.last_run_at || null;
  if (!polled && !s.last_status) return { state: "never", label: "never polled" };
  const a = ageState(polled, now, opts);
  return { state: a.state === "stale" ? "stale" : "ok", label: a.state === "stale" ? `stale, ${a.label}` : `ok, ${a.label}` };
}
export function healthSummary(sources, now = Date.now(), opts = {}) {
  const out = { total: 0, ok: 0, error: 0, off: 0, never: 0, stale: 0 };
  for (const s of arr(sources)) { out.total += 1; out[sourceHealth(s, now, opts).state] += 1; }
  return out;
}

// ---------------------------------------------------------------- threat-intelligence reports
export function relevanceBand(score) {
  const n = num(score);
  if (n === null) return "unknown";
  return n >= 70 ? "high" : n >= 40 ? "medium" : "low";
}

// "Why this matters to you": the server's own reasons first (they are computed from your estate), then plain counts of what was extracted.
export function whyMatters(report) {
  const r = report || {};
  const x = r.extracted || {};
  const reasons = arr(r.reasons).slice();
  const facts = [];
  if (arr(x.cves).length) facts.push(`${x.cves.length} CVE${x.cves.length === 1 ? "" : "s"} named`);
  if (arr(x.techniques).length) facts.push(`${x.techniques.length} ATT&CK technique${x.techniques.length === 1 ? "" : "s"}`);
  const iocs = arr(x.ips).length + arr(x.domains).length + arr(x.hashes).length + arr(x.urls).length;
  if (iocs) facts.push(`${iocs} indicator${iocs === 1 ? "" : "s"} to sweep`);
  if (arr(x.actors).length) facts.push(`actor${x.actors.length === 1 ? "" : "s"}: ${x.actors.join(", ")}`);
  const headline = reasons.length ? reasons[0] : facts.length ? `Nothing in your estate matched yet. The report names ${facts.join(", ")}.` : "The report names nothing Quanta could extract.";
  return { headline, reasons, facts, matched: reasons.length > 0 };
}

export function indicatorCount(report) {
  const x = (report && report.extracted) || {};
  return arr(x.ips).length + arr(x.domains).length + arr(x.hashes).length + arr(x.urls).length;
}

// Technique heat strip: how many reports name each technique (rolled up to the parent too), and the highest relevance among them.
export function techniqueHeat(reports, { limit = 24 } = {}) {
  const m = new Map();
  for (const r of arr(reports)) {
    const seen = new Set();
    for (const t of arr(r.extracted && r.extracted.techniques)) {
      const id = String(t).toUpperCase();
      for (const key of new Set([id, id.split(".")[0]])) {
        if (seen.has(key)) continue;
        seen.add(key);
        const cur = m.get(key) || { id: key, count: 0, maxRelevance: 0, reports: [] };
        cur.count += 1; cur.maxRelevance = Math.max(cur.maxRelevance, num(r.relevance) || 0); cur.reports.push(r.id);
        m.set(key, cur);
      }
    }
  }
  const rows = [...m.values()].sort((a, b) => b.count - a.count || b.maxRelevance - a.maxRelevance || a.id.localeCompare(b.id));
  const max = rows.reduce((s, x) => Math.max(s, x.count), 0) || 1;
  return rows.slice(0, limit).map((x) => ({ ...x, level: Math.max(1, Math.ceil((x.count / max) * 4)) }));
}

// Names of actors across reports, with the reports that name each (a plain count; attribution is never inferred).
export function actorMentions(reports) {
  const m = new Map();
  for (const r of arr(reports)) {
    for (const a of arr(r.extracted && r.extracted.actors)) {
      const k = String(a).trim();
      if (!k) continue;
      const cur = m.get(k.toLowerCase()) || { name: k, reports: [], techniques: new Set(), maxRelevance: 0 };
      cur.reports.push(r.id); cur.maxRelevance = Math.max(cur.maxRelevance, num(r.relevance) || 0);
      for (const t of arr(r.extracted.techniques)) cur.techniques.add(String(t).toUpperCase());
      m.set(k.toLowerCase(), cur);
    }
  }
  return [...m.values()].map((x) => ({ ...x, techniques: [...x.techniques].sort() })).sort((a, b) => b.reports.length - a.reports.length || a.name.localeCompare(b.name));
}

// ---------------------------------------------------------------- the unified feed
// Items: { kind: report|zero-day|cvd|kev, id, key, title, ts (ms or null), score (0..100 or null), tone, cves, techniques, source, detail, href }
const KIND_LABEL = { report: "Report", "zero-day": "Zero-day match", cvd: "Disclosure", kev: "Known exploited" };
export const feedKindLabel = (k) => KIND_LABEL[k] || k;
const ts = (v) => { const t = typeof v === "number" ? v : Date.parse(v); return Number.isFinite(t) ? t : null; };

export function buildFeed({ reports = [], zeroDays = [], cvd = [], kev = [] } = {}) {
  const out = [];
  for (const r of arr(reports)) {
    out.push({ kind: "report", id: r.id, key: `report:${r.id}`, title: r.title || `Report ${r.id}`, ts: ts(r.published_at) ?? ts(r.received_at), score: num(r.relevance), tone: r.priority === "high" ? "bad" : r.priority === "medium" ? "warn" : "neutral",
      cves: arr(r.extracted && r.extracted.cves).slice(), techniques: arr(r.extracted && r.extracted.techniques).slice(), source: r.source || "", detail: whyMatters(r).headline, href: r.url || "" });
  }
  for (const z of arr(zeroDays)) {
    out.push({ kind: "zero-day", id: z.cve, key: `zero-day:${z.cve}`, title: `${z.cve}: ${[z.vendor, z.product].filter(Boolean).join(" ")}`, ts: ts(z.date_added), score: z.ransomware ? 90 : 70, tone: z.ransomware ? "bad" : "warn",
      cves: [z.cve], techniques: [], source: "CISA KEV", detail: `Matched on ${arr(z.matched_on).join(", ")}${arr(z.seen_in).length ? `; seen in ${z.seen_in.join(", ")}` : ""}${z.ransomware ? "; used by ransomware" : ""}`, href: "" });
  }
  for (const c of arr(cvd)) {
    out.push({ kind: "cvd", id: c.id, key: `cvd:${c.id}`, title: c.title || c.id, ts: ts(c.published), score: arr(c.finding_ids).length ? 80 : arr(c.cves).length ? 55 : 30, tone: arr(c.finding_ids).length ? "bad" : "neutral",
      cves: arr(c.cves).slice(), techniques: [], source: "Anthropic CVD", detail: `${arr(c.match_basis).join(" + ") || "no match basis"}${arr(c.finding_ids).length ? `; findings ${c.finding_ids.join(", ")}` : ""}`, href: c.url || "" });
  }
  for (const f of arr(kev)) {
    out.push({ kind: "kev", id: f.id, key: `kev:${f.id}`, title: `${f.cve || f.title} on ${(f.asset && f.asset.name) || "an asset"}`, ts: ts(f.first_seen), score: num(f.score), tone: "bad",
      cves: f.cve ? [f.cve] : [], techniques: arr(f.attack_techniques).map((t) => (typeof t === "string" ? t : t && (t.technique_id || t.id))).filter(Boolean), source: "Your queue", detail: `${f.priority || ""} priority, KEV-listed finding ${f.id}`, href: `/queue?highlight=${encodeURIComponent(f.id)}` });
  }
  return out.sort((a, b) => (b.ts ?? -1) - (a.ts ?? -1) || (b.score ?? -1) - (a.score ?? -1) || a.key.localeCompare(b.key));
}

// The feed in the order a person asks for: the timeline (newest first) or the most relevant to this estate first. Items with no date or no score go last.
export function sortFeed(items, by = "newest") {
  const a = arr(items).slice();
  const byTs = (x, y) => (y.ts ?? -1) - (x.ts ?? -1); const byScore = (x, y) => (y.score ?? -1) - (x.score ?? -1);
  return a.sort(by === "relevance" ? (x, y) => byScore(x, y) || byTs(x, y) || x.key.localeCompare(y.key) : (x, y) => byTs(x, y) || byScore(x, y) || x.key.localeCompare(y.key));
}

// Actor names in reports often include aliases of one group (APT29 and Cozy Bear). idByName maps a lower-case name to a catalog group id when the catalog knows it;
// names sharing an id become one entry that lists the other names it was seen under. A name the catalog does not know stays on its own: nothing is merged on a guess.
export function mergeActors(mentions, idByName = new Map()) {
  const by = new Map();
  for (const m of arr(mentions)) {
    const id = idByName.get(lc(m.name)) || null;
    const key = id ? `id:${id}` : `name:${lc(m.name)}`;
    const cur = by.get(key);
    if (!cur) { by.set(key, { name: m.name, id, aliases: [], reports: [...m.reports], techniques: [...m.techniques], maxRelevance: m.maxRelevance }); continue; }
    cur.aliases.push(m.name);
    for (const r of m.reports) if (!cur.reports.includes(r)) cur.reports.push(r);
    cur.techniques = [...new Set([...cur.techniques, ...m.techniques])].sort();
    cur.maxRelevance = Math.max(cur.maxRelevance, m.maxRelevance);
  }
  return [...by.values()].sort((a, b) => b.reports.length - a.reports.length || a.name.localeCompare(b.name));
}

// How a catalog entry (a group or a piece of software) relates to this estate: which of its techniques your findings are tagged with and which your reports name.
// Parent techniques count for their sub-techniques and the reverse. This is overlap, never attribution.
export function techniqueOverlap(entryTechniques, tagged, reported) {
  const norm = (t) => String(t).toUpperCase();
  const has = (set, id) => set.has(id) || set.has(id.split(".")[0]) || [...set].some((x) => x.split(".")[0] === id);
  const ids = arr(entryTechniques).map(norm);
  const T = new Set(arr([...(tagged || [])]).map(norm)); const R = new Set(arr([...(reported || [])]).map(norm));
  const taggedHits = ids.filter((id) => has(T, id)); const reportedHits = ids.filter((id) => has(R, id));
  return { taggedHits, reportedHits, any: taggedHits.length > 0 || reportedHits.length > 0 };
}

export function filterFeed(items, { kinds = [], q = "", minScore = 0, technique = "", cve = "" } = {}) {
  const want = new Set(arr(kinds));
  const needle = lc(q).trim();
  return arr(items).filter((i) => {
    if (want.size && !want.has(i.kind)) return false;
    if ((i.score ?? 0) < minScore) return false;
    if (technique && !arr(i.techniques).some((t) => String(t).toUpperCase().startsWith(String(technique).toUpperCase()))) return false;
    if (cve && !arr(i.cves).some((c) => lc(c) === lc(cve))) return false;
    if (needle && !lc(`${i.title} ${i.detail} ${i.source} ${arr(i.cves).join(" ")} ${arr(i.techniques).join(" ")}`).includes(needle)) return false;
    return true;
  });
}
export function feedCounts(items) {
  const c = { all: 0, report: 0, "zero-day": 0, cvd: 0, kev: 0 };
  for (const i of arr(items)) { c.all += 1; c[i.kind] = (c[i.kind] || 0) + 1; }
  return c;
}

// ---------------------------------------------------------------- pivots
// What a token is, so the page can pivot from it to the findings, hunts and incidents that mention it.
export function classifyToken(raw) {
  const v = String(raw == null ? "" : raw).trim();
  if (/^CVE-\d{4}-\d{4,}$/i.test(v)) return { kind: "cve", value: v.toUpperCase() };
  if (/^T\d{4}(\.\d{3})?$/i.test(v)) return { kind: "technique", value: v.toUpperCase() };
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return { kind: "ip", value: v };
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(v)) return { kind: "hash", value: v.toLowerCase() };
  if (/^https?:\/\//i.test(v)) return { kind: "url", value: v };
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(v)) return { kind: "domain", value: v.toLowerCase() };
  return v ? { kind: "name", value: v } : { kind: "none", value: "" };
}
// Links use only routes that already take a search or technique parameter. Where a route cannot take the value, no link is offered.
export function pivotLinks(raw) {
  const t = classifyToken(raw);
  const q = encodeURIComponent(t.value);
  const links = [];
  if (t.kind === "cve") links.push({ label: "Findings with this CVE", href: `/queue?q=${q}` }, { label: "Zero-day watch", href: `/zero-day-watch?cve=${q}` });
  if (t.kind === "technique") links.push({ label: "Hunts for this technique", href: `/hunting?technique=${q}` }, { label: "Findings tagged with it", href: `/queue?q=${q}` });
  if (["ip", "domain", "hash", "url"].includes(t.kind)) links.push({ label: "Incidents and alerts naming it", href: `/soc?q=${q}` }, { label: "Findings mentioning it", href: `/queue?q=${q}` });
  if (t.kind === "name") links.push({ label: "Search incidents", href: `/soc?q=${q}` });
  return { token: t, links };
}

// ---------------------------------------------------------------- zero-day watch and dark-web
export function zeroDayWindow(r) {
  const items = arr(r && r.items);
  const ransomware = items.filter((i) => i.ransomware).length;
  const overdue = items.filter((i) => { const t = ts(i.due_date); return t !== null && t < Date.now(); }).length;
  return { matches: items.length, ransomware, overdue, entries: num(r && r.catalog_entries_in_window), tracked: num(r && r.already_tracked) };
}
export function dueState(due, now = Date.now()) {
  const t = ts(due);
  if (t === null) return { state: "none", label: "no due date" };
  const d = Math.ceil((t - now) / DAY);
  return d < 0 ? { state: "overdue", label: `${-d} d overdue` } : d === 0 ? { state: "today", label: "due today" } : { state: "open", label: `due in ${d} d` };
}
export function hitSummary(hits) {
  const c = { total: 0, new: 0, reviewing: 0, actioned: 0, dismissed: 0, critical: 0 };
  for (const h of arr(hits)) { c.total += 1; c[h.status] = (c[h.status] || 0) + 1; if (h.severity === "Critical" && h.status === "new") c.critical += 1; }
  return c;
}
export function splitLines(text) { return String(text || "").split("\n").map((x) => x.trim()).filter(Boolean); }

// ---------------------------------------------------------------- ML insights: honest confidence
// Sample size decides the wording. Nothing is called "confident" below the floors, and a supervised claim is never made.
export function sampleConfidence(n, { low = 30, ok = 200 } = {}) {
  const k = num(n) || 0;
  return k < low ? { level: "low", label: `Low: only ${k} sample${k === 1 ? "" : "s"}` } : k < ok ? { level: "medium", label: `Moderate: ${k} samples` } : { level: "ok", label: `Reasonable: ${k.toLocaleString("en-US")} samples` };
}
export function modelCards({ anomalies, clusters }) {
  const a = anomalies || {}; const c = clusters || {};
  const flagged = arr(a.anomalies).length;
  const cl = arr(c.clusters);
  return [
    { id: "anomaly", name: "Asset anomaly detection", method: "IsolationForest, one model per asset type", unit: "assets", n: num(a.total_assets) || 0, output: `${flagged} flagged`, conf: sampleConfidence(a.total_assets),
      limits: "Unsupervised: flags statistical outliers against peers of the same type. The model is set to flag about 5% of each type by design, so the count says which assets are the most unusual, not how many have a problem. An outlier is not necessarily a problem, and a normal asset is not necessarily safe." },
    { id: "cluster", name: "Finding risk archetypes", method: "KMeans over severity, CVSS, EPSS, KEV and type", unit: "findings", n: num(c.total_findings) || 0, output: `${cl.length} cluster${cl.length === 1 ? "" : "s"}`, conf: sampleConfidence(c.total_findings),
      limits: "The clusters are described from their members; the number of clusters is a modelling choice, not a fact about your estate." },
    { id: "similar", name: "Similar findings", method: "TF-IDF with cosine similarity", unit: "findings", n: num(c.total_findings) || 0, output: "on every finding", conf: sampleConfidence(c.total_findings),
      limits: "Matches wording, not behaviour. Available in the finding detail." },
  ];
}
// IsolationForest's decision_function: lower is more anomalous, and a negative score is what gets flagged. So the more negative, the stronger.
export function anomalySeverity(score) {
  const n = num(score);
  return n === null ? "unknown" : n <= -0.15 ? "strong" : n <= -0.05 ? "moderate" : "borderline";
}
export function anomalyFraction(score) {
  const n = num(score);
  return n === null ? 0 : Math.max(0.04, Math.min(1, -n / 0.3));
}
export function filterAnomalies(rows, { q = "", group = "", type = "", unowned = false } = {}) {
  const needle = lc(q).trim();
  return arr(rows).filter((a) => (!group || a.groupLabel === group) && (!type || a.type === type) && (!unowned || !a.owner) && (!needle || lc(`${a.name} ${a.type} ${arr(a.reasons).join(" ")} ${a.owner || ""} ${a.team || ""}`).includes(needle)));
}

// ---------------------------------------------------------------- SOAR studio
export const TRIGGER_SAFE_STEPS = ["investigate", "add-note", "update-alert", "notify", "request-approval", "response-action"];
// Mirrors the server's save-time rules so a mistake is shown beside the step before the request is sent. The server stays the authority.
export function validatePlaybook(draft, catalog) {
  const msgs = [];
  const steps = arr(draft && draft.steps);
  const pol = (catalog && catalog.policy) || {};
  const actions = (catalog && catalog.actions) || {};
  const add = (step, level, text) => msgs.push({ step, level, text });
  if (!String((draft && draft.name) || "").trim()) add(null, "error", "Give the playbook a name.");
  if (!steps.length) add(null, "error", "A playbook needs at least one step.");
  if (pol.max_steps && steps.length > pol.max_steps) add(null, "error", `At most ${pol.max_steps} steps are allowed (this has ${steps.length}).`);
  let approved = false;
  const auto = draft && draft.trigger && draft.trigger.mode === "on-alert";
  steps.forEach((s, i) => {
    const p = s.params || {};
    const n = i + 1;
    if (s.type === "request-approval") approved = true;
    if (s.type === "add-note" && !String(p.text || "").trim()) add(n, "error", "The note needs text.");
    if (s.type === "notify") {
      if (!String(p.text || "").trim()) add(n, "error", "The notification needs text.");
      if (p.channel === "email" && !String(Array.isArray(p.to) ? p.to.join(",") : p.to || "").trim()) add(n, "error", "Give at least one email address.");
    }
    if (s.type === "update-alert" && !p.status && !p.assignee) add(n, "error", "Choose a status or an assignee.");
    if (s.type === "response-action") {
      const a = actions[p.action];
      if (!p.target) add(n, "warn", "A target is usually needed, such as {asset}.");
      if (a && a.allowed === false) add(n, "error", "Policy does not allow this response action.");
      const destructive = !!(a && a.destructive);
      if (destructive && !approved) add(n, "error", "This changes your environment, so a request-approval step must come before it.");
      if (auto && !["create-ticket", "enrich-asset"].includes(p.action)) add(n, "error", "An automatic playbook may only open tickets or enrich an asset. Start this one by hand.");
    }
    if (auto && s.type === "investigate" && (p.reputation || p.siem)) add(n, "error", "An automatic playbook may only investigate locally (no indicator lookup, no SIEM search).");
    if (auto && s.type === "request-approval") add(n, "warn", "Nobody is waiting at an automatic run; the approval step will pause it until someone opens it.");
    if (s.when && (!s.when.path || !s.when.op)) add(n, "error", "A condition needs a path and an operator.");
  });
  return { messages: msgs, errors: msgs.filter((m) => m.level === "error").length, warnings: msgs.filter((m) => m.level === "warn").length, valid: !msgs.some((m) => m.level === "error") };
}
// For each step: is it behind an approval gate, does it need one, is it a gate. Drives the canvas.
export function stepGates(steps, catalog) {
  const actions = (catalog && catalog.actions) || {};
  let gated = false;
  return arr(steps).map((s, i) => {
    if (s.type === "request-approval") { gated = true; return { index: i, role: "gate" }; }
    if (s.type === "response-action") {
      const a = actions[(s.params || {}).action];
      const destructive = !!(a && a.destructive);
      return { index: i, role: destructive ? (gated ? "covered" : "exposed") : "safe" };
    }
    return { index: i, role: "none" };
  });
}
export function playbookSummary(p, catalog) {
  const g = stepGates(p.steps, catalog);
  return { steps: arr(p.steps).length, gates: g.filter((x) => x.role === "gate").length, exposed: g.filter((x) => x.role === "exposed").length, changes: g.filter((x) => x.role === "covered" || x.role === "exposed").length };
}

export function filterRuns(runs, { status = "", playbook = "", dry = "", q = "" } = {}) {
  const needle = lc(q).trim();
  return arr(runs).filter((r) => (!status || r.status === status) && (!playbook || String(r.playbook_id) === String(playbook) || r.playbook_name === playbook) && (dry === "" || (dry === "dry" ? !!r.dry_run : !r.dry_run))
    && (!needle || lc(`${r.playbook_name} ${r.started_by} #${r.id} #${r.alert_id} ${r.alert_id}`).includes(needle)));
}
export function runStats(runs) {
  const c = { total: 0, completed: 0, failed: 0, waiting: 0, running: 0, dry: 0 };
  for (const r of arr(runs)) {
    c.total += 1; if (r.dry_run) c.dry += 1;
    if (r.status === "completed") c.completed += 1; else if (r.status === "failed") c.failed += 1; else if (r.status === "waiting-approval") c.waiting += 1; else if (r.status === "running") c.running += 1;
  }
  const done = c.completed + c.failed;
  return { ...c, successRate: done ? c.completed / done : null };
}
// Dry-run result timeline: every logged step with the time since the run started, so a gap shows where a run waited.
export function runTimeline(run) {
  const start = ts(run && run.started_at);
  return arr(run && run.log).map((l) => {
    const t = ts(l.at);
    return { step: l.step, type: l.type, status: l.status, detail: l.detail || "", at: l.at, offsetSeconds: start !== null && t !== null ? Math.round((t - start) / 1000) : null,
      tone: ["failed", "rejected"].includes(l.status) ? "bad" : ["waiting"].includes(l.status) ? "warn" : ["ok", "approved"].includes(l.status) ? "good" : "neutral" };
  });
}
export function nextPendingStep(run, totalSteps) {
  const done = arr(run && run.log).length;
  return totalSteps && done < totalSteps ? done + 1 : null;
}

// ---------------------------------------------------------------- SOC metrics and detections
export function metricTone(kind, value) {
  const v = num(value);
  if (v === null) return "neutral";
  if (kind === "compliance") return v >= 0.9 ? "good" : v >= 0.7 ? "warn" : "bad";
  if (kind === "fp") return v <= 0.3 ? "good" : v <= 0.6 ? "warn" : "bad";
  return "neutral";
}
export function fmtMinutes(v) { const n = num(v); return n === null ? "n/a" : n >= 120 ? `${(n / 60).toFixed(1)} h` : `${Math.round(n)} min`; }
export function fmtPct(v) { const n = num(v); return n === null ? "n/a" : `${Math.round(n * 100)}%`; }
export function seriesBars(rows, key) {
  const max = Math.max(1, ...arr(rows).map((r) => num(r[key]) || 0));
  return arr(rows).map((r) => ({ label: r.date, value: num(r[key]) || 0, ratio: (num(r[key]) || 0) / max }));
}
export const TIER_ORDER = ["critical_noise", "noisy", "low_value", "healthy", "high_fidelity", "low_volume"];
export function tierBoard(rules) {
  const cols = Object.fromEntries(TIER_ORDER.map((t) => [t, []]));
  for (const r of arr(rules)) { const t = r.metrics && r.metrics.tier; (cols[t] || (cols[t] = [])).push(r); }
  return TIER_ORDER.map((t) => ({ tier: t, rules: cols[t] })).filter((c) => c.rules.length || ["critical_noise", "noisy", "healthy", "high_fidelity"].includes(c.tier));
}
// Use-case pipeline: proposed -> accepted -> implemented, with deferred and rejected as exits. Stages are the status the API reports; anything else is "other".
export const USECASE_STAGES = ["proposed", "accepted", "implemented", "deferred", "rejected"];
export function usecaseBoard(items) {
  const cols = Object.fromEntries(USECASE_STAGES.map((s) => [s, []]));
  const other = [];
  for (const u of arr(items)) { const s = lc(u.status); if (cols[s]) cols[s].push(u); else other.push(u); }
  const out = USECASE_STAGES.map((s) => ({ stage: s, items: cols[s] }));
  if (other.length) out.push({ stage: "other", items: other });
  return out;
}
export function coverageBar(covered, total) {
  const t = num(total) || 0; const c = Math.min(num(covered) || 0, t);
  return { pct: t ? Math.round((c / t) * 100) : null, covered: c, total: t };
}

// ---------------------------------------------------------------- AI usage (FinOps)
export function movingAverage(values, window = 7) {
  const v = arr(values).map((x) => num(x) || 0);
  return v.map((_, i) => { const s = v.slice(Math.max(0, i - window + 1), i + 1); return s.reduce((a, b) => a + b, 0) / s.length; });
}
// Last `window` days against the `window` before. Null when there is not enough history to say, never zero.
export function periodDelta(daily, key, window = 7) {
  const v = arr(daily).map((d) => num(d[key]) || 0);
  if (v.length < window * 2) return null;
  const cur = v.slice(-window).reduce((a, b) => a + b, 0);
  const prev = v.slice(-window * 2, -window).reduce((a, b) => a + b, 0);
  return { current: cur, previous: prev, change: prev === 0 ? null : (cur - prev) / prev };
}
export function budgetGauge(b) {
  const used = num(b && b.used_pct) ?? 0; const proj = num(b && b.projected_pct) ?? used;
  const tone = b && (b.state === "exceeded" || used >= 100) ? "bad" : b && (b.state === "alert" || proj >= 100 || used >= (num(b.alert_pct) || 80)) ? "warn" : "good";
  return { used: Math.min(used, 150), projected: Math.min(proj, 150), tone, over: used >= 100, willExceed: proj >= 100 && used < 100 };
}
export function budgetLabel(b) {
  const lim = [b.limit_usd ? `$${Number(b.limit_usd).toLocaleString("en-US", { maximumFractionDigits: 2 })}` : null, b.limit_tokens ? `${Number(b.limit_tokens).toLocaleString("en-US")} tokens` : null].filter(Boolean).join(" / ");
  return `${b.scope === "org" ? "Whole organization" : `${b.scope}: ${b.scope_value}`}, ${b.period}, ${lim || "no limit"}`;
}
export function share(rows, key = "tokens") {
  const total = arr(rows).reduce((s, r) => s + (num(r[key]) || 0), 0);
  return arr(rows).map((r) => ({ ...r, share: total ? (num(r[key]) || 0) / total : 0 }));
}
export function costPer(totals, per = 1000) {
  const cost = num(totals && totals.cost_usd); const t = num(totals && totals.tokens);
  if (cost === null || !t || (totals.requests_with_unknown_cost || 0) > 0) return null; // a partly unknown cost never produces a unit price
  return (cost / t) * per;
}
export function cacheSavings(totals) {
  const r = num(totals && totals.cache_read_tokens); const i = num(totals && totals.input_tokens);
  return r === null || !i ? null : { tokens: r, pct: Math.round((r / i) * 1000) / 10 };
}
export function anomalousDays(daily, anomalies) {
  const flagged = new Set(arr(anomalies).map((a) => a.date));
  return arr(daily).map((d) => ({ ...d, flagged: flagged.has(d.date) }));
}
export function fmtCompact(n) {
  const v = num(n); if (v === null) return "-";
  const a = Math.abs(v);
  return a >= 1e9 ? `${(v / 1e9).toFixed(1)}B` : a >= 1e6 ? `${(v / 1e6).toFixed(1)}M` : a >= 1e3 ? `${(v / 1e3).toFixed(1)}k` : String(Math.round(v));
}

// ---------------------------------------------------------------- Ask Quanta
// The structured query that ran, as parse chips. Only what the server said it parsed is shown: nothing is inferred here.
export function queryChips(query) {
  const q = query || {};
  const chips = [];
  if (q.intent) chips.push({ key: "intent", label: "Intent", value: String(q.intent) });
  const walk = (obj, prefix) => {
    for (const [k, v] of Object.entries(obj)) {
      if (prefix === "" && k === "intent") continue;
      if (v === null || v === undefined || v === "" || (Array.isArray(v) && !v.length)) continue;
      // "params" and "filters" are wrappers, not words a person said: the chip is named for the field inside them.
      const path = prefix && !["params", "filters"].includes(prefix.split(".").pop()) ? `${prefix}.${k}` : k;
      if (v && typeof v === "object" && !Array.isArray(v)) walk(v, ["params", "filters"].includes(k) ? (prefix ? `${prefix}.${k}` : k) : path);
      else chips.push({ key: path, label: k.replace(/_/g, " "), value: Array.isArray(v) ? v.join(", ") : String(v) });
    }
  };
  walk(q, "");
  return chips;
}

export function pushHistory(history, entry, max = 20) {
  const text = String((entry && entry.q) || "").trim();
  if (!text) return arr(history).slice(0, max);
  const rest = arr(history).filter((h) => lc(h.q) !== lc(text));
  return [{ q: text, at: entry.at || null, kind: entry.kind || "", summary: String(entry.summary || "").slice(0, 160) }, ...rest].slice(0, max);
}
export function suggestFollowUps(result) {
  const out = [];
  const q = (result && result.query) || {};
  const rows = (result && result.result && result.result.rows) || [];
  if (rows.length && rows[0] && typeof rows[0] === "object") {
    const first = Object.values(rows[0])[0];
    if (first) out.push(`${first}`);
  }
  if (q.intent === "count") out.push("list them");
  return [...new Set(out)].slice(0, 4);
}
export function rowsToCsv(columns, rows) {
  const esc = (v) => { let s = String(v == null ? "" : v); if (/^[=+\-@]/.test(s)) s = `'${s}`; return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  return [columns.map(esc).join(","), ...arr(rows).map((r) => columns.map((c) => esc(r[c])).join(","))].join("\r\n");
}

// ---------------------------------------------------------------- graphs
// Path finder over a graph the server returned: breadth-first over undirected links, so it works without the view's own state.
export function findPath(graph, from, to) {
  if (!graph || !from || !to) return null;
  if (from === to) return [from];
  const adj = new Map();
  for (const e of arr(graph.edges)) {
    if (!adj.has(e.source)) adj.set(e.source, []);
    if (!adj.has(e.target)) adj.set(e.target, []);
    adj.get(e.source).push(e.target); adj.get(e.target).push(e.source);
  }
  if (!adj.has(from) || !adj.has(to)) return null;
  const prev = new Map([[from, null]]);
  const queue = [from];
  while (queue.length) {
    const cur = queue.shift();
    for (const nx of adj.get(cur) || []) {
      if (prev.has(nx)) continue;
      prev.set(nx, cur);
      if (nx === to) { const path = [to]; let p = cur; while (p !== null) { path.unshift(p); p = prev.get(p); } return path; }
      queue.push(nx);
    }
  }
  return null;
}
export function pathHighlight(path) {
  const p = arr(path);
  return { nodes: p.slice(), edges: p.slice(1).map((t, i) => ({ source: p[i], target: t })) };
}
export function searchNodes(graph, q, limit = 8) {
  const needle = lc(q).trim();
  if (!needle) return [];
  return arr(graph && graph.nodes).filter((n) => lc(`${n.label} ${n.id}`).includes(needle)).slice(0, limit).map((n) => ({ id: n.id, label: n.label || n.id, kind: n.kind }));
}
export function graphCounts(graph) {
  const nodes = arr(graph && graph.nodes).length; const edges = arr(graph && graph.edges).length;
  return { nodes, edges, density: nodes > 1 ? edges / (nodes * (nodes - 1) / 2) : null };
}

// ---------------------------------------------------------------- generated remediation playbooks (the detail view)
// Header comments ("# Finding: FIND-1", "# Rollback: ...") and the task names, read straight from the file text. Nothing is inferred.
export function playbookHeader(content) {
  const out = {}; const rest = [];
  for (const line of String(content || "").split("\n")) {
    const t = line.trim();
    if (t === "---") break;
    if (!t.startsWith("#")) { if (t) break; continue; }
    const m = /^#\s*([A-Za-z][A-Za-z ]{1,30}):\s*(.+)$/.exec(t);
    if (m) out[m[1].trim().toLowerCase()] = m[2].trim(); else rest.push(t.replace(/^#\s*/, ""));
  }
  return { fields: out, notes: rest.filter(Boolean) };
}
export function taskOutline(content) {
  const tasks = []; let play = null; let section = "tasks";
  for (const raw of String(content || "").split("\n")) {
    const line = raw.replace(/\s+$/, "");
    const p = /^-\s+name:\s*(.+)$/.exec(line);
    if (p) { play = p[1].replace(/^["']|["']$/g, ""); continue; }
    const s = /^\s{2,4}(pre_tasks|tasks|post_tasks|handlers):/.exec(line);
    if (s) { section = s[1]; continue; }
    const t = /^\s{4,8}-\s+name:\s*(.+)$/.exec(line);
    if (t) tasks.push({ name: t[1].replace(/^["']|["']$/g, ""), section, play });
  }
  return tasks;
}
export function lintGroups(lint) {
  const l = lint || {};
  return { passed: !!l.passed, errors: arr(l.errors), warnings: arr(l.warnings) };
}
