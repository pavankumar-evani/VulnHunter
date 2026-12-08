// Pure logic for the policy studios (priority rules, remediation policy, exploit criteria, report schedule): a small reader for the subset of YAML these files use,
// targeted text edits that keep the file's comments (the comments are the documentation), a line diff for "what will change", inline validation, and the rule cards.
// No DOM here, so it runs under Node (tests/test_appsec_ui_js.py). The server still parses and validates on save with PyYAML; this only helps the person before then.

// ---------------------------------------------------------------- a reader for the YAML subset these config files use
function fail(line, message) { const e = new Error(`line ${line}: ${message}`); e.line = line; return e; }

function stripComment(raw) {
  let q = "";
  for (let i = 0; i < raw.length; i += 1) {
    const c = raw[i];
    if (q) { if (c === q && raw[i - 1] !== "\\") q = ""; continue; }
    if (c === '"' || c === "'") { if (i === 0 || /[\s:[{,-]/.test(raw[i - 1])) q = c; continue; }
    if (c === "#" && (i === 0 || /\s/.test(raw[i - 1]))) return raw.slice(0, i).replace(/\s+$/, "");
  }
  return raw.replace(/\s+$/, "");
}

function convertScalar(s) {
  const t = s.trim();
  if (t === "" || t === "~" || t === "null" || t === "Null" || t === "NULL") return null;
  if (t === "true" || t === "True" || t === "TRUE") return true;
  if (t === "false" || t === "False" || t === "FALSE") return false;
  if (/^[-+]?\d+$/.test(t)) return Number(t);
  if (/^[-+]?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?$/.test(t)) return Number(t);
  if (t.length >= 2 && t[0] === '"' && t[t.length - 1] === '"') { try { return JSON.parse(t); } catch { return t.slice(1, -1); } }
  if (t.length >= 2 && t[0] === "'" && t[t.length - 1] === "'") return t.slice(1, -1).replace(/''/g, "'");
  return t;
}

// flow collections: {a: 1, b: [x, y]} and [a, b]
function parseFlow(str, line) {
  let i = 0;
  const ws = () => { while (i < str.length && /\s/.test(str[i])) i += 1; };
  function value(stop) {
    ws();
    if (str[i] === "{") return map();
    if (str[i] === "[") return list();
    if (str[i] === '"' || str[i] === "'") {
      const q = str[i]; let j = i + 1;
      while (j < str.length && !(str[j] === q && str[j - 1] !== "\\")) j += 1;
      if (j >= str.length) throw fail(line, "unterminated quote");
      const out = convertScalar(str.slice(i, j + 1)); i = j + 1; return out;
    }
    let j = i;
    while (j < str.length && !stop.includes(str[j])) j += 1;
    const out = convertScalar(str.slice(i, j)); i = j; return out;
  }
  function map() {
    const o = {}; i += 1; ws();
    while (i < str.length && str[i] !== "}") {
      let j = i;
      while (j < str.length && str[j] !== ":" && str[j] !== "}") j += 1;
      if (str[j] !== ":") throw fail(line, "expected a colon inside { }");
      const key = String(convertScalar(str.slice(i, j))); i = j + 1;
      o[key] = value([",", "}"]); ws();
      if (str[i] === ",") { i += 1; ws(); }
    }
    if (str[i] !== "}") throw fail(line, "a { was never closed");
    i += 1; return o;
  }
  function list() {
    const a = []; i += 1; ws();
    while (i < str.length && str[i] !== "]") {
      a.push(value([",", "]"])); ws();
      if (str[i] === ",") { i += 1; ws(); }
    }
    if (str[i] !== "]") throw fail(line, "a [ was never closed");
    i += 1; return a;
  }
  const out = value([]); ws();
  if (i < str.length) throw fail(line, "unexpected text after the value");
  return out;
}

function splitKey(text) {
  let q = "";
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (q) { if (c === q) q = ""; continue; }
    if (c === '"' || c === "'") { q = c; continue; }
    if (c === ":" && (i === text.length - 1 || text[i + 1] === " ")) return { key: String(convertScalar(text.slice(0, i))), rest: text.slice(i + 1).trim() };
  }
  return null;
}

// Returns { value, warnings } or throws an Error with .line. Warnings: a key repeated in one mapping (PyYAML keeps the last one without saying so).
export function parseYaml(text) {
  const warnings = [];
  const lines = [];
  String(text || "").split(/\r?\n/).forEach((raw, i) => {
    if (/^ *\t/.test(raw)) throw fail(i + 1, "a tab is used for indentation; YAML allows spaces only");
    const s = stripComment(raw);
    if (!s.trim() || /^---\s*$/.test(s.trim())) return;
    lines.push({ n: i + 1, indent: s.match(/^ */)[0].length, text: s.trim() });
  });
  let pos = 0;
  const isSeq = (l) => l.text === "-" || l.text.startsWith("- ");
  function scalarOrFlow(rest, n) {
    if (rest[0] === "{" || rest[0] === "[") return parseFlow(rest, n);
    if (rest === "|" || rest === ">" || /^[|>][-+]?$/.test(rest)) throw fail(n, "block scalars (| and >) are not read by this preview");
    return convertScalar(rest);
  }
  function block(indent) { return isSeq(lines[pos]) ? seq(indent) : map(indent); }
  function map(indent) {
    const obj = {};
    while (pos < lines.length && lines[pos].indent === indent && !isSeq(lines[pos])) {
      const l = lines[pos];
      const kv = splitKey(l.text);
      if (!kv) throw fail(l.n, `expected "key: value", found "${l.text.slice(0, 40)}"`);
      pos += 1;
      if (Object.prototype.hasOwnProperty.call(obj, kv.key)) warnings.push({ line: l.n, message: `"${kv.key}" appears twice in the same section; the later one wins` });
      if (kv.rest === "") {
        const nx = lines[pos];
        if (nx && (nx.indent > indent || (nx.indent === indent && isSeq(nx)))) obj[kv.key] = block(nx.indent); else obj[kv.key] = null;
      } else obj[kv.key] = scalarOrFlow(kv.rest, l.n);
    }
    if (pos < lines.length && lines[pos].indent > indent) throw fail(lines[pos].n, "this line is indented further than the section above it");
    return obj;
  }
  function seq(indent) {
    const arr = [];
    while (pos < lines.length && lines[pos].indent === indent && isSeq(lines[pos])) {
      const l = lines[pos];
      const item = l.text.slice(1).trim();
      pos += 1;
      if (item === "") {
        const nx = lines[pos];
        arr.push(nx && nx.indent > indent ? block(nx.indent) : null);
      } else if (!/^[{["']/.test(item) && splitKey(item)) {
        const offset = l.text.length - l.text.slice(1).trimStart().length;
        pos -= 1; lines[pos] = { n: l.n, indent: indent + offset, text: item };
        arr.push(map(indent + offset));
      } else arr.push(scalarOrFlow(item, l.n));
    }
    return arr;
  }
  if (!lines.length) return { value: null, warnings };
  const value = block(lines[0].indent);
  if (pos < lines.length) throw fail(lines[pos].n, "unexpected content (check the indentation)");
  return { value, warnings };
}

// ---------------------------------------------------------------- validation shown inline while editing
export function validateText(text, { required = [] } = {}) {
  const problems = []; const warnings = [];
  if (!String(text || "").trim()) return { ok: false, problems: [{ line: 0, message: "The document is empty." }], warnings, value: null };
  let value = null;
  try { const r = parseYaml(text); value = r.value; warnings.push(...r.warnings); } catch (e) { problems.push({ line: e.line || 0, message: e.message.replace(/^line \d+: /, "") }); }
  if (value !== null && (typeof value !== "object" || Array.isArray(value))) problems.push({ line: 1, message: "The document must be a set of named sections." });
  else if (value) for (const k of required) if (!(k in value)) problems.push({ line: 0, message: `Missing section: ${k}` });
  return { ok: !problems.length, problems, warnings, value };
}

// ---------------------------------------------------------------- line diff (what will change on save)
// Returns [{ type: "same"|"add"|"del", text, a, b }] with 1-based line numbers on each side.
export function diffLines(oldText, newText) {
  const a = String(oldText ?? "").split(/\r?\n/); const b = String(newText ?? "").split(/\r?\n/);
  let s = 0;
  while (s < a.length && s < b.length && a[s] === b[s]) s += 1;
  let ea = a.length; let eb = b.length;
  while (ea > s && eb > s && a[ea - 1] === b[eb - 1]) { ea -= 1; eb -= 1; }
  const midA = a.slice(s, ea); const midB = b.slice(s, eb);
  const out = [];
  for (let i = 0; i < s; i += 1) out.push({ type: "same", text: a[i], a: i + 1, b: i + 1 });
  const n = midA.length; const m = midB.length;
  if (n * m > 2_000_000) {
    midA.forEach((t, i) => out.push({ type: "del", text: t, a: s + i + 1, b: null }));
    midB.forEach((t, i) => out.push({ type: "add", text: t, a: null, b: s + i + 1 }));
  } else {
    const w = m + 1; const dp = new Uint32Array((n + 1) * w);
    for (let i = n - 1; i >= 0; i -= 1) for (let j = m - 1; j >= 0; j -= 1) dp[i * w + j] = midA[i] === midB[j] ? dp[(i + 1) * w + j + 1] + 1 : Math.max(dp[(i + 1) * w + j], dp[i * w + j + 1]);
    let i = 0; let j = 0;
    while (i < n && j < m) {
      if (midA[i] === midB[j]) { out.push({ type: "same", text: midA[i], a: s + i + 1, b: s + j + 1 }); i += 1; j += 1; }
      else if (dp[(i + 1) * w + j] >= dp[i * w + j + 1]) { out.push({ type: "del", text: midA[i], a: s + i + 1, b: null }); i += 1; }
      else { out.push({ type: "add", text: midB[j], a: null, b: s + j + 1 }); j += 1; }
    }
    while (i < n) { out.push({ type: "del", text: midA[i], a: s + i + 1, b: null }); i += 1; }
    while (j < m) { out.push({ type: "add", text: midB[j], a: null, b: s + j + 1 }); j += 1; }
  }
  for (let k = ea; k < a.length; k += 1) out.push({ type: "same", text: a[k], a: k + 1, b: eb + (k - ea) + 1 });
  return out;
}
export const diffStats = (d) => ({ added: d.filter((x) => x.type === "add").length, removed: d.filter((x) => x.type === "del").length });
// Keep only changed lines and `context` lines around them; gaps become { type: "gap", skipped }.
export function collapseDiff(d, context = 2) {
  const keep = new Array(d.length).fill(false);
  d.forEach((x, i) => { if (x.type !== "same") for (let k = Math.max(0, i - context); k <= Math.min(d.length - 1, i + context); k += 1) keep[k] = true; });
  const out = []; let skipped = 0;
  d.forEach((x, i) => { if (keep[i]) { if (skipped) { out.push({ type: "gap", skipped }); skipped = 0; } out.push(x); } else skipped += 1; });
  if (skipped && out.length) out.push({ type: "gap", skipped });
  return out;
}

// ---------------------------------------------------------------- targeted edits that keep comments
// setScalar(text, ["sla_days", "Critical"], 5): rewrites the value on that one line, leaves everything else (comments included) alone. Returns the new text,
// or null when the path is not a plain "key: value" line (a flow map, a list item, or a key that is not there).
const splitLines = (text) => String(text).split(/\r?\n/);
const joinLines = (lines, original) => lines.join(/\r\n/.test(String(original)) ? "\r\n" : "\n");

export function setScalar(text, path, value) {
  const lines = splitLines(text);
  const indentOf = (s) => s.match(/^ */)[0].length;
  const skip = (s) => !s.trim() || s.trim().startsWith("#");
  const unquote = (k) => k.replace(/^["']|["']$/g, "");
  let lo = 0; let hi = lines.length;
  for (let depth = 0; depth < path.length; depth += 1) {
    let found = -1; let child = -1;
    for (let i = lo; i < hi; i += 1) {
      const raw = lines[i];
      if (skip(raw)) continue;
      const ind = indentOf(raw);
      if (child < 0) child = ind;
      if (ind < child) break;
      if (ind > child) continue;
      const m = raw.match(/^\s*("[^"]*"|'[^']*'|[^\s#:][^:]*?):(\s|$)/);
      if (m && unquote(m[1]) === String(path[depth])) { found = i; break; }
    }
    if (found < 0) return null;
    if (depth === path.length - 1) {
      const m = lines[found].match(/^(\s*(?:"[^"]*"|'[^']*'|[^\s#:][^:]*?):\s*)(\S.*?)?(\s+#.*)?$/);
      if (!m || !m[2] || /^[{[]/.test(m[2])) return null;
      const bare = typeof value === "string" && /^(true|false|null|[-+]?\d+(\.\d+)?)$/.test(value);
      const v = typeof value === "string" && !bare ? JSON.stringify(value) : String(value);
      lines[found] = `${m[1]}${v}${m[3] || ""}`;
      return joinLines(lines, text);
    }
    lo = found + 1; hi = lines.length;
    const base = indentOf(lines[found]);
    for (let i = lo; i < lines.length; i += 1) if (!skip(lines[i]) && indentOf(lines[i]) <= base) { hi = i; break; }
  }
  return null;
}

// The preset buttons on Priority Rules (pure CVSS, VPR-style) flip two "enabled" flags.
export function withOverrideToggled(text, key, enabled) {
  const out = setScalar(text, [key, "enabled"], enabled);
  return out === null ? text : out;
}
export function applyModelPreset(text, model) {
  if (model === "cvss") return withOverrideToggled(withOverrideToggled(text, "kev_override", false), "epss_escalation", false);
  if (model === "vpr") return withOverrideToggled(withOverrideToggled(text, "kev_override", true), "epss_escalation", true);
  return text;
}

// ---------------------------------------------------------------- list of rules ("- id: ...") for the exploit criteria editor
export function ruleBlocks(text) {
  const lines = splitLines(text);
  const starts = [];
  let inRules = false;
  lines.forEach((l, i) => { if (/^rules:\s*(#.*)?$/.test(l)) inRules = true; else if (inRules && /^\s*-\s+id:\s*/.test(l)) starts.push(i); });
  return starts.map((s, k) => {
    let end = (k + 1 < starts.length ? starts[k + 1] : lines.length) - 1;
    // trailing blanks and comment lines belong to the gap between rules, not to this rule
    while (end > s && (!lines[end].trim() || lines[end].trim().startsWith("#"))) end -= 1;
    const id = lines[s].replace(/^\s*-\s+id:\s*/, "").replace(/\s+#.*$/, "").replace(/^["']|["']$/g, "").trim();
    return { id, start: s, end };
  });
}
export function renderRuleBlock({ id, label, enabled = true, conditions = {} }) {
  const q = (v) => JSON.stringify(String(v));
  const cond = Object.entries(conditions).filter(([, v]) => v !== undefined && v !== "any").map(([k, v]) => `      ${k}: ${typeof v === "string" ? q(v) : v}`);
  return [`  - id: ${id}`, `    label: ${q(label)}`, `    enabled: ${enabled ? "true" : "false"}`, `    conditions:`, ...(cond.length ? cond : ["      {}"])].join("\n");
}
export function replaceRule(text, id, block) {
  const b = ruleBlocks(text).find((x) => x.id === id);
  if (!b) return null;
  const lines = splitLines(text);
  lines.splice(b.start, b.end - b.start + 1, ...block.split("\n"));
  return joinLines(lines, text);
}
export function removeRule(text, id) {
  const b = ruleBlocks(text).find((x) => x.id === id);
  if (!b) return null;
  const lines = splitLines(text);
  let end = b.end;
  if (lines[end + 1] !== undefined && !lines[end + 1].trim()) end += 1;
  lines.splice(b.start, end - b.start + 1);
  return joinLines(lines, text);
}
export function appendRule(text, block) {
  const t = String(text).replace(/\s+$/, "");
  const eol = /\r\n/.test(t) ? "\r\n" : "\n";
  return `${t}${eol}${eol}${block.split("\n").join(eol)}${eol}`;
}
export function setRuleEnabled(text, id, enabled) {
  const b = ruleBlocks(text).find((x) => x.id === id);
  if (!b) return null;
  const lines = splitLines(text);
  for (let i = b.start; i <= b.end; i += 1) {
    if (/^\s+enabled:\s*/.test(lines[i])) { lines[i] = lines[i].replace(/(enabled:\s*)\S+/, `$1${enabled ? "true" : "false"}`); return joinLines(lines, text); }
  }
  lines.splice(b.start + 1 + (lines[b.start + 1] && /^\s+label:/.test(lines[b.start + 1]) ? 1 : 0), 0, `    enabled: ${enabled ? "true" : "false"}`);
  return joinLines(lines, text);
}
export function slugId(label) { return String(label || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60); }

export const EXPLOIT_CONDITIONS = [
  { key: "kev_listed", label: "Listed in CISA KEV", kind: "tri" },
  { key: "poc_available", label: "Public proof of concept", kind: "tri" },
  { key: "user_interaction_required", label: "User interaction required", kind: "tri" },
  { key: "epss_min", label: "EPSS at least", kind: "num" },
];
export function conditionPhrase(key, value) {
  const c = EXPLOIT_CONDITIONS.find((x) => x.key === key);
  const label = c ? c.label : key;
  if (key === "epss_min") return `EPSS at least ${Math.round(Number(value) * 100)}%`;
  if (value === true) return label;
  if (value === false) return `No: ${label.toLowerCase()}`;
  return `${label}: ${value}`;
}
export function exploitRules(text) {
  const { value } = parseYaml(text);
  return ((value && value.rules) || []).map((r) => ({ id: r.id, label: r.label || r.id, enabled: r.enabled !== false, conditions: r.conditions || {} }));
}
// Compare counts from a preview of the saved text with counts from the edited text: [{id,label,before,after,delta,state}]
export function compareCounts(saved, edited) {
  const before = new Map((saved || []).map((c) => [c.id, c]));
  const after = new Map((edited || []).map((c) => [c.id, c]));
  const ids = [...new Set([...before.keys(), ...after.keys()])];
  return ids.map((id) => {
    const b = before.get(id); const a = after.get(id);
    const state = !b ? "new" : !a ? "removed" : a.count === b.count ? "same" : "changed";
    return { id, label: (a || b).label, before: b ? b.count : null, after: a ? a.count : null, delta: (a ? a.count : 0) - (b ? b.count : 0), state };
  });
}

// ---------------------------------------------------------------- rule cards for the studios
export const TIERS = ["Critical", "High", "Medium", "Low"];
const num = (v, d = "-") => (typeof v === "number" ? v : d);
export function priorityCards(rules) {
  const r = rules || {};
  const cards = [];
  if (r.sla_days) cards.push({ id: "sla", title: "SLA windows", sub: "Days to fix, per priority tier", fields: TIERS.map((t) => ({ path: ["sla_days", t], label: t, value: r.sla_days[t], kind: "number", suffix: "days" })) });
  if (r.sla_risk_tier_multiplier) cards.push({ id: "mult", title: "SLA multiplier by asset risk", sub: "Shortens or stretches the window for the asset's risk tier", fields: TIERS.map((t) => ({ path: ["sla_risk_tier_multiplier", t], label: t, value: r.sla_risk_tier_multiplier[t], kind: "number", suffix: "x", step: 0.05 })) });
  if (r.kev_override) cards.push({ id: "kev", title: "Known-exploited override", sub: `A CISA KEV finding is raised to ${r.kev_override.forces_priority || "Critical"}`, toggle: { path: ["kev_override", "enabled"], value: r.kev_override.enabled !== false }, fields: [] });
  if (r.epss_escalation) cards.push({ id: "epss", title: "High-EPSS escalation", sub: `At or above the threshold: at least ${r.epss_escalation.forces_priority_at_least || "High"}`, toggle: { path: ["epss_escalation", "enabled"], value: r.epss_escalation.enabled !== false }, fields: [{ path: ["epss_escalation", "threshold"], label: "Threshold", value: r.epss_escalation.threshold, kind: "number", step: 0.05, suffix: "EPSS" }] });
  if (r.priority_thresholds) cards.push({ id: "thr", title: "Score thresholds", sub: "Minimum weighted score for each tier", fields: TIERS.map((t) => ({ path: ["priority_thresholds", t], label: t, value: r.priority_thresholds[t], kind: "number", suffix: "pts" })) });
  if (r.severity_weights) cards.push({ id: "sev", title: "Severity weights", sub: "Points from the scanner's severity", fields: TIERS.map((t) => ({ path: ["severity_weights", t], label: t, value: r.severity_weights[t], kind: "number", suffix: "pts" })) });
  if (r.asset_criticality_keywords) cards.push({ id: "kw", title: "Asset name keywords", sub: "Points when the asset name contains the word", fields: Object.entries(r.asset_criticality_keywords).map(([k, v]) => ({ path: ["asset_criticality_keywords", k], label: k, value: v, kind: "number", suffix: "pts" })) });
  if (r.asset_type_weights) cards.push({ id: "types", title: "Asset type weights", sub: "Points by the kind of asset", fields: Object.entries(r.asset_type_weights).map(([k, v]) => ({ path: ["asset_type_weights", k], label: k, value: v, kind: "number", suffix: "pts" })) });
  return cards;
}
// A plain-language reading of the thresholds: "Critical from 6 points".
export function thresholdSentence(rules) {
  const t = (rules && rules.priority_thresholds) || {};
  return TIERS.map((k) => `${k} from ${num(t[k])}`).join(", ");
}
// What score does a finding of a given severity on an asset reach (for the "try it" box)?
export function sampleScore(rules, { severity, assetName = "", assetType = "", kev = false, epss = null }) {
  const r = rules || {};
  let score = ((r.severity_weights || {})[severity]) || 0;
  const kws = r.asset_criticality_keywords || {};
  let kw = kws.default || 0;
  for (const [k, v] of Object.entries(kws)) { if (k !== "default" && String(assetName).toLowerCase().includes(k)) { kw = v; break; } }
  score += kw + (((r.asset_type_weights || {})[assetType]) || 0);
  const th = r.priority_thresholds || {};
  let tier = "Low";
  for (const t of [...TIERS].reverse()) if (score >= (th[t] ?? 0)) tier = t;
  const reasons = [];
  const rank = (t) => TIERS.indexOf(t);
  if (r.kev_override && r.kev_override.enabled && kev) { if (rank(r.kev_override.forces_priority || "Critical") < rank(tier)) tier = r.kev_override.forces_priority || "Critical"; reasons.push("known-exploited override"); }
  if (r.epss_escalation && r.epss_escalation.enabled && epss !== null && epss >= (r.epss_escalation.threshold ?? 1)) { const f = r.epss_escalation.forces_priority_at_least || "High"; if (rank(f) < rank(tier)) tier = f; reasons.push("EPSS escalation"); }
  return { score, tier, reasons };
}

export const CHANGE_TYPES = ["standard", "normal", "emergency"];
export const CADENCES = ["weekly", "monthly", "quarterly", "half-yearly", "yearly", "on-demand"];
export function policyCards(rules) {
  const policies = (rules && rules.policies) || {};
  return Object.entries(policies).map(([domain, p]) => {
    const w = p.maintenance_window || {};
    return {
      domain, change_type: p.change_type, cadence: p.cadence, auto_remediate: !!p.auto_remediate, restart_required: !!p.restart_required,
      downtime_expected: !!p.downtime_expected, approval_group: p.requires_approval_group || null, pam_backend: p.pam_backend && p.pam_backend !== "none" ? p.pam_backend : null,
      rollout: p.rollout || null, window: w.day_of_week ? `${w.day_of_week} ${w.start_time || "?"}-${w.end_time || "?"} ${w.timezone || ""}`.trim() : null,
    };
  });
}
// Which domain policy governs a finding, in the engine's own order: dev environment, quantum-crypto, infra category, scan type, default.
export function resolveDomain(rules, { environment = "", quantum = false, infra = "", scanType = "" } = {}) {
  const policies = (rules && rules.policies) || {};
  if (environment === "dev" && policies.dev) return { domain: "dev", why: "the asset is tagged as a dev environment" };
  if (quantum && policies["quantum-crypto"]) return { domain: "quantum-crypto", why: "the finding is a classical-crypto migration" };
  if (infra && policies[infra]) return { domain: infra, why: `its infrastructure category is ${infra}` };
  if (scanType && policies[scanType]) return { domain: scanType, why: `its scan type is ${scanType}` };
  return { domain: "default", why: "nothing more specific matched" };
}
export function resolvePolicy(rules, ctx) {
  const { domain, why } = resolveDomain(rules, ctx);
  const base = ((rules.policies || {})[domain]) || (rules.policies || {}).default || {};
  const p = { ...base, domain, why, emergency: false };
  if (rules.kev_emergency_override && rules.kev_emergency_override.enabled && ctx.kev && p.change_type !== "emergency") { p.change_type = "emergency"; p.auto_remediate = false; p.emergency = true; }
  const profiles = rules.rollout_profiles || {};
  const name = p.emergency ? "emergency" : p.rollout || "staged";
  p.rollout_profile = profiles[name] ? name : "staged";
  p.rings = profiles[p.rollout_profile] || [];
  return p;
}
export function domainsUsingProfile(rules, profile) { return Object.entries((rules && rules.policies) || {}).filter(([, p]) => (p.rollout || "staged") === profile).map(([d]) => d); }

// Rollout rings of a profile as a readable chain: "canary 5% (soak 24 h) > pilot 25% (soak 48 h) > broad 100%".
export function ringsSentence(rings) {
  return (rings || []).map((r) => `${r.ring} ${r.percent}%${r.soak_hours ? ` (soak ${r.soak_hours} h)` : ""}`).join(" > ");
}
export function changeTone(type) { return type === "emergency" ? "critical" : type === "normal" ? "warn" : "good"; }

// Impact sentence from the server preview of /api/priority-rules/preview
export function impactSummary(p) {
  if (!p) return "";
  if (!p.changed) return `No finding changes tier. All ${p.total.toLocaleString()} stay where they are.`;
  const top = Object.entries(p.moves || {}).slice(0, 3).map(([k, n]) => `${n.toLocaleString()} ${k}`).join(", ");
  return `${p.changed.toLocaleString()} of ${p.total.toLocaleString()} findings change tier (${top}).`;
}
export function breachDelta(p) {
  if (!p) return 0;
  return (p.sla_breached_after || 0) - (p.sla_breached_before || 0);
}

// ---------------------------------------------------------------- the draft/saved pair every studio edits
const norm = (t) => String(t ?? "").replace(/\r\n/g, "\n");
export function makeStudio(saved, { required = [] } = {}) {
  let savedText = String(saved ?? ""); let draft = savedText; let cacheKey = null; let cache = null;
  const validation = () => { if (cacheKey !== draft) { cache = validateText(draft, { required }); cacheKey = draft; } return cache; };
  return {
    get saved() { return savedText; }, get draft() { return draft; },
    setDraft(t) { draft = String(t ?? ""); },
    dirty: () => norm(draft) !== norm(savedText),
    validation,
    diff: () => diffLines(norm(savedText), norm(draft)),
    stats() { return diffStats(this.diff()); },
    revert() { draft = savedText; },
    markSaved(t) { savedText = String(t ?? draft); draft = savedText; cacheKey = null; },
    // Edit one plain value through setScalar; returns false when that line is not a plain "key: value".
    edit(path, value) { const out = setScalar(draft, path, value); if (out === null) return false; draft = out; return true; },
    canSave() { return this.dirty() && validation().ok; },
  };
}
// Dotted paths that differ between two parsed documents (for "changed" highlighting on cards).
export function changedPaths(oldRules, newRules, prefix = []) {
  const out = [];
  const a = oldRules && typeof oldRules === "object" ? oldRules : {}; const b = newRules && typeof newRules === "object" ? newRules : {};
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
    const p = [...prefix, k];
    if (a[k] && b[k] && typeof a[k] === "object" && typeof b[k] === "object" && !Array.isArray(a[k]) && !Array.isArray(b[k])) out.push(...changedPaths(a[k], b[k], p));
    else if (JSON.stringify(a[k]) !== JSON.stringify(b[k])) out.push(p.join("."));
  }
  return out;
}
