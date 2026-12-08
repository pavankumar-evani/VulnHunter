// Pure logic behind the rebuilt Infrastructure & assets pages (asset inventory, mappings, hubs, firewall, controls, blast radius, attack chains, dependencies, AI vulnerabilities).
// No DOM, no network: everything here takes plain data and returns plain data so it can be tested under Node (tests/test_infra_ui_js.py).
import { slaStatusOf, ageBucketOf } from "./queueLogic.js";

// ---------------------------------------------------------------- facet state kept in the URL
// spec: { key: { def: "", values: [..] | null (any text), bool: false } }. Unknown keys and values outside `values` fall back to the default.
export function parseFacets(search, spec) {
  const p = new URLSearchParams(search || "");
  const out = {};
  for (const [k, s] of Object.entries(spec)) {
    const raw = p.get(k);
    if (s.bool) { out[k] = raw === "true" || raw === "1"; continue; }
    if (raw === null || raw === undefined) { out[k] = s.def ?? ""; continue; }
    out[k] = s.values && !s.values.includes(raw) ? (s.def ?? "") : raw.slice(0, 200);
  }
  return out;
}
export function facetsToSearch(state, spec, extra = {}) {
  const p = new URLSearchParams();
  for (const [k, s] of Object.entries(spec)) {
    const v = state[k];
    if (s.bool) { if (v) p.set(k, "true"); continue; }
    if (v !== undefined && v !== null && v !== "" && v !== (s.def ?? "")) p.set(k, String(v));
  }
  for (const [k, v] of Object.entries(extra)) if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
}
export function activeFacets(state, spec, labels = {}) {
  const out = [];
  for (const [k, s] of Object.entries(spec)) {
    const v = state[k];
    if (s.bool ? v : (v !== "" && v !== undefined && v !== null && v !== (s.def ?? ""))) out.push({ key: k, label: labels[k] || k, value: s.bool ? "on" : String(v) });
  }
  return out;
}
export function clearFacet(state, spec, key) {
  const s = spec[key];
  return { ...state, [key]: s && s.bool ? false : (s && s.def) || "" };
}

// ---------------------------------------------------------------- generic helpers
export const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
export function matchText(q, ...parts) {
  const terms = String(q || "").toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return true;
  const hay = parts.filter((x) => x !== null && x !== undefined).join(" ").toLowerCase();
  return terms.every((t) => hay.includes(t));
}
// Sort a list by a getter. Numbers sort numerically, everything else as natural text; empty values go last whichever way you sort.
export function sortBy(list, getter, dir = "asc") {
  const m = dir === "asc" ? 1 : -1;
  return list.map((x, i) => [x, i]).sort((a, b) => {
    const va = getter(a[0]); const vb = getter(b[0]);
    const ea = va === null || va === undefined || va === ""; const eb = vb === null || vb === undefined || vb === "";
    if (ea || eb) return ea === eb ? a[1] - b[1] : ea ? 1 : -1;
    const c = typeof va === "number" && typeof vb === "number" ? va - vb : String(va).localeCompare(String(vb), undefined, { numeric: true, sensitivity: "base" });
    return c ? c * m : a[1] - b[1];
  }).map((p) => p[0]);
}
export function countBy(list, getter) {
  const m = new Map();
  for (const x of list) { const k = getter(x); if (k === null || k === undefined || k === "") continue; m.set(k, (m.get(k) || 0) + 1); }
  return [...m.entries()].map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count || String(a.value).localeCompare(String(b.value)));
}
export const pct = (part, whole) => (whole ? Math.round((100 * part) / whole) : 0);

// ---------------------------------------------------------------- asset inventory
export const TIER_ORDER = ["Critical", "High", "Medium", "Low"];
export const tierRank = (t) => { const i = TIER_ORDER.indexOf(t); return i < 0 ? -1 : TIER_ORDER.length - i; };
export const ASSET_SPEC = {
  q: { def: "" }, type: { def: "" }, tier: { def: "" }, env: { def: "", values: ["", "prod", "staging", "dev", "unknown"] },
  owner: { def: "", values: ["", "owned", "unowned", "suggested"] }, eol: { def: "", values: ["", "eol", "eol-soon", "supported", "unknown"] },
  kev: { bool: true }, sort: { def: "risk" }, dir: { def: "desc", values: ["asc", "desc"] },
};
// Older deep links use ?risk_tier=Critical,High and ?owner=unassigned (the Home page tiles); keep them working.
export function parseAssetState(search) {
  const st = parseFacets(search, ASSET_SPEC);
  const p = new URLSearchParams(search || "");
  const legacy = p.get("risk_tier");
  if (legacy && !st.tier) st.tier = legacy.split(",").map((t) => t.trim()).filter((t) => TIER_ORDER.includes(t)).join(",");
  if (p.get("owner") === "unassigned") st.owner = "unowned";
  return st;
}
const tierSet = (t) => new Set(String(t || "").split(",").filter(Boolean));
export function eolOf(a) { return (a.eol_status && a.eol_status.status) || "unknown"; }
export function filterAssets(assets, f) {
  const tiers = tierSet(f.tier);
  return assets.filter((a) => {
    if (f.type && a.type !== f.type) return false;
    if (tiers.size && !tiers.has(a.risk_tier)) return false;
    if (f.env && (a.environment || "unknown") !== f.env) return false;
    if (f.owner === "owned" && !a.owner) return false;
    if (f.owner === "unowned" && a.owner) return false;
    if (f.owner === "suggested" && !(a.suggestion && !a.owner)) return false;
    if (f.eol && eolOf(a) !== f.eol) return false;
    if (f.kev && !(a.kev_count > 0)) return false;
    return matchText(f.q, a.name, a.ip, a.mac, a.os, a.type, a.owner, a.team);
  });
}
export const ASSET_SORTERS = {
  name: (a) => a.name, type: (a) => a.type, ip: (a) => a.ip, findings: (a) => num(a.finding_count), severity: (a) => tierRank(a.highest_severity),
  kev: (a) => num(a.kev_count), risk: (a) => (typeof a.risk_score === "number" ? a.risk_score : null), env: (a) => a.environment, owner: (a) => a.owner, team: (a) => a.team,
  eol: (a) => ({ eol: 3, "eol-soon": 2, supported: 1, unknown: 0 }[eolOf(a)]),
};
export function sortAssets(assets, key, dir) { return sortBy(assets, ASSET_SORTERS[key] || ASSET_SORTERS.risk, dir); }
export function assetKpis(assets) {
  const c = { total: assets.length, critical: 0, kev: 0, unowned: 0, eol: 0, suggested: 0, findings: 0 };
  for (const a of assets) {
    if (a.risk_tier === "Critical" || a.risk_tier === "High") c.critical += 1;
    if (a.kev_count > 0) c.kev += 1;
    if (!a.owner) c.unowned += 1;
    if (!a.owner && a.suggestion) c.suggested += 1;
    const e = eolOf(a); if (e === "eol" || e === "eol-soon") c.eol += 1;
    c.findings += num(a.finding_count);
  }
  return c;
}
export function assetFacetCounts(assets) {
  return { types: countBy(assets, (a) => a.type), tiers: TIER_ORDER.map((t) => ({ value: t, count: assets.filter((a) => a.risk_tier === t).length })), envs: countBy(assets, (a) => a.environment || "unknown") };
}
// Optimistic edits: return a new list with the patch applied, and the previous record so the caller can roll back on failure.
export function applyAssetPatch(assets, name, patch) {
  let prev = null;
  const next = assets.map((a) => { if (a.name !== name) return a; prev = a; return { ...a, ...patch }; });
  return { next, prev };
}
export function rollbackAsset(assets, prev) { return prev ? assets.map((a) => (a.name === prev.name ? prev : a)) : assets; }
export function suggestionPatch(a) { return a.suggestion ? { owner: a.suggestion.owner, team: a.suggestion.team || a.team || null, suggestion: null } : null; }
export function validateIp(ip) {
  const v = String(ip || "").trim();
  if (!v) return "";
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(v);
  if (v4) return v4.slice(1).every((x) => Number(x) <= 255) ? "" : "Each part of an IPv4 address is 0 to 255.";
  if (/^[0-9a-f:]+$/i.test(v) && v.includes(":") && v.length <= 45) return "";
  return "Enter an IPv4 or IPv6 address, or leave it empty.";
}
export function validateMac(mac) {
  const v = String(mac || "").trim();
  return !v || /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(v) ? "" : "A MAC address looks like aa:bb:cc:dd:ee:ff.";
}

// ---------------------------------------------------------------- findings hubs (infrastructure, OT, certificates)
export const HUB_SPEC = {
  q: { def: "" }, sev: { def: "", values: ["", "Critical", "High", "Medium", "Low"] }, sub: { def: "" }, sla: { def: "", values: ["", "breached", "at_risk"] },
  age: { def: "", values: ["", "0-30", "31-60", "61-90", "90+"] }, seen: { def: "", values: ["", "7", "30", "90"] }, owner: { def: "", values: ["", "unowned"] },
  kev: { bool: true }, asset: { def: "" }, prov: { def: "" }, dev: { def: "" }, sort: { def: "priority" }, dir: { def: "desc", values: ["asc", "desc"] },
};
export function hubFilter(findings, f, { subOf = () => "", ownerOf = () => "", today = new Date() } = {}) {
  const seenDays = Number(f.seen) || 0;
  return findings.filter((x) => {
    if (f.sev && x.severity !== f.sev) return false;
    if (f.sub && subOf(x) !== f.sub) return false;
    if (f.sla && slaStatusOf(x) !== f.sla) return false;
    if (f.age && ageBucketOf(x.first_seen, today) !== f.age) return false;
    if (seenDays) { const t = Date.parse(x.first_seen); if (!Number.isFinite(t) || (today - t) / 86400000 > seenDays) return false; }
    if (f.owner === "unowned" && ownerOf(x)) return false;
    if (f.kev && !(x.kev && x.kev.listed)) return false;
    if (f.asset && !(x.asset && x.asset.name === f.asset)) return false;
    if (f.prov && (x.cloud_provider || "Not attributed") !== f.prov) return false;
    if (f.dev && ((x.asset && x.asset.os) || "Unknown device") !== f.dev) return false;
    return matchText(f.q, x.id, x.title, x.cve, x.asset && x.asset.name, x.asset && x.asset.os);
  });
}
export function hubKpis(findings, ownerOf = () => "") {
  const c = { total: findings.length, critical: 0, high: 0, kev: 0, breached: 0, atRisk: 0, unowned: 0, assets: 0 };
  const names = new Set();
  for (const f of findings) {
    if (f.severity === "Critical") c.critical += 1; else if (f.severity === "High") c.high += 1;
    if (f.kev && f.kev.listed) c.kev += 1;
    const s = slaStatusOf(f); if (s === "breached") c.breached += 1; else if (s === "at_risk") c.atRisk += 1;
    if (!ownerOf(f)) c.unowned += 1;
    if (f.asset && f.asset.name) names.add(f.asset.name);
  }
  c.assets = names.size;
  return c;
}
export function severityMix(findings) {
  const out = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const f of findings) if (f.severity in out) out[f.severity] += 1;
  return out;
}
export function ageBuckets(findings, today = new Date()) {
  const order = ["0-30", "31-60", "61-90", "90+"];
  const m = Object.fromEntries(order.map((b) => [b, 0]));
  for (const f of findings) { const b = ageBucketOf(f.first_seen, today); if (b) m[b] += 1; }
  return order.map((b) => ({ bucket: b, count: m[b] }));
}
export function hubSorters() {
  const P = { Critical: 3, High: 2, Medium: 1, Low: 0 };
  return {
    priority: (f) => P[f.priority] ?? -1, score: (f) => (typeof f.score === "number" ? f.score : null), id: (f) => f.id, title: (f) => f.title, asset: (f) => f.asset && f.asset.name,
    severity: (f) => P[f.severity] ?? -1, cvss: (f) => (typeof f.cvss === "number" ? f.cvss : null), epss: (f) => (f.epss ? f.epss.score : null), kev: (f) => (f.kev && f.kev.listed ? 1 : 0),
    sla: (f) => (f.sla && typeof f.sla.days_remaining === "number" ? f.sla.days_remaining : null), first_seen: (f) => f.first_seen, owner: (f) => f.owner,
  };
}
export function sortHub(findings, key, dir) { const s = hubSorters(); return sortBy(findings, s[key] || s.priority, dir); }
// Certificate findings have no sub-type field; a title keyword says which kind of certificate problem it is. Anything that does not match is "Other".
export function certKind(title) {
  const t = String(title || "").toLowerCase();
  if (/expired|has expired|no longer valid/.test(t)) return "Expired";
  if (/expir|renew/.test(t)) return "Expiring";
  if (/ssl ?v[23]|tls ?1\.[01]|protocol|deprecated|legacy/.test(t)) return "Weak protocol";
  if (/cipher|rc4|3des|md5|sha-?1|weak|key size|short key|1024/.test(t)) return "Weak crypto";
  if (/self[- ]signed|untrusted|chain|hostname|mismatch|revoked/.test(t)) return "Trust or chain";
  return "Other";
}
// Overlap of two findings lists by id, used for "what changed since the last visit" style deltas.
export function newSince(current, knownIds) { return current.filter((f) => !knownIds.has(f.id)).length; }

// ---------------------------------------------------------------- mappings (vulnerability -> assets, asset -> vulnerabilities, subnets)
export const MAP_SPEC = { q: { def: "" }, sev: { def: "", values: ["", "Critical", "High", "Medium", "Low"] }, min: { def: "" }, owner: { def: "", values: ["", "unowned"] }, type: { def: "" }, view: { def: "" }, sort: { def: "" }, dir: { def: "desc", values: ["asc", "desc"] } };
export function filterVulnGroups(groups, f) {
  const min = Number(f.min) || 0;
  return groups.filter((g) => (!f.sev || g.severity === f.sev) && g.assetCount >= min && (f.owner !== "unowned" || g.owners.includes("Unowned")) && matchText(f.q, g.title, g.cve, g.assetNames.join(" ")));
}
export function filterAssetGroups(groups, f) {
  const min = Number(f.min) || 0;
  return groups.filter((g) => g.vulnCount >= min && (!f.type || g.type === f.type) && (f.owner !== "unowned" || g.owner === "Unowned") && (!f.sev || (f.sev === "Critical" ? g.criticalCount > 0 : true)) && matchText(f.q, g.name, g.type, g.os, g.owner, g.team));
}
export function filterSubnets(groups, f) {
  const min = Number(f.min) || 0;
  return groups.filter((g) => g.vulnCount >= min && matchText(f.q, g.subnet, g.assetNames.join(" ")));
}
// Share of the visible list that the top N rows account for: "five vulnerabilities touch 61% of affected assets" style headline.
export function concentration(groups, getValue, topN = 5) {
  const vals = groups.map(getValue).map(num).sort((a, b) => b - a);
  const total = vals.reduce((s, v) => s + v, 0);
  const top = vals.slice(0, topN).reduce((s, v) => s + v, 0);
  return { total, top, share: pct(top, total), topN: Math.min(topN, vals.length) };
}

// ---------------------------------------------------------------- blast radius
export const BLAST_SPEC = { q: { def: "" }, tier: { def: "", values: ["", "Critical", "High", "Medium", "Low"] }, type: { def: "" }, facing: { def: "" }, risk: { bool: true }, sort: { def: "blast" }, dir: { def: "desc", values: ["asc", "desc"] } };
export function filterBlast(assets, f, immediateNames = new Set()) {
  return assets.filter((a) => (!f.tier || a.blast_radius_tier === f.tier) && (!f.type || a.type === f.type) && (!f.facing || (a.blast_radius_factors && a.blast_radius_factors.facing) === f.facing) && (!f.risk || immediateNames.has(a.name)) && matchText(f.q, a.name, a.type, a.ip, a.blast_radius_factors && a.blast_radius_factors.matched_criticality_keyword));
}
export const BLAST_SORTERS = {
  name: (a) => a.name, type: (a) => a.type, blast: (a) => num(a.blast_radius_score), kev: (a) => num(a.kev_count), likelihood: (a) => (typeof a.likelihood_score === "number" ? a.likelihood_score : null),
  facing: (a) => a.blast_radius_factors && a.blast_radius_factors.facing, keyword: (a) => a.blast_radius_factors && a.blast_radius_factors.matched_criticality_keyword,
};
export function sortBlast(assets, key, dir) { return sortBy(assets, BLAST_SORTERS[key] || BLAST_SORTERS.blast, dir); }
export function blastKpis(assets, immediate) {
  const c = { total: assets.length, high: 0, immediate: immediate.length, kevAssets: 0, internet: 0 };
  for (const a of assets) {
    if (a.blast_radius_tier === "Critical" || a.blast_radius_tier === "High") c.high += 1;
    if (a.kev_count > 0) c.kevAssets += 1;
    if (a.blast_radius_factors && /internet|external|public/i.test(a.blast_radius_factors.facing || "")) c.internet += 1;
  }
  return c;
}
// Scatter points: x = blast radius, y = likelihood (0 when unknown). Down-sampled to the highest-blast points so thousands of assets stay readable.
export function scatterPoints(assets, { max = 400, width = 560, height = 280, pad = 34 } = {}) {
  const pts = sortBy(assets, (a) => num(a.blast_radius_score), "desc").slice(0, max);
  const innerW = width - pad * 2; const innerH = height - pad * 2;
  return pts.map((a) => ({
    name: a.name, tier: a.blast_radius_tier, x: Math.round(pad + (Math.min(100, num(a.blast_radius_score)) / 100) * innerW), y: Math.round(height - pad - (Math.min(100, num(a.likelihood_score)) / 100) * innerH),
    r: a.kev_count > 0 ? 5 : 3.2, kev: a.kev_count > 0, blast: num(a.blast_radius_score), likelihood: num(a.likelihood_score),
  }));
}
export const COVERAGE_TONE = { available: "good", partial: "warn", not_available: "critical" };
export function coverageSummary(coverage) {
  const c = { available: 0, partial: 0, not_available: 0 };
  for (const d of coverage) if (d.status in c) c[d.status] += 1;
  return c;
}

// ---------------------------------------------------------------- attack chains
export const CHAIN_SPEC = { q: { def: "" }, pivot: { bool: true }, sort: { def: "pivots", values: ["pivots", "size", "asset"] } };
export function chainSize(c) { return c.entry.length + c.pivots.length + c.impact.length; }
export function filterChains(chains, f) {
  const out = chains.filter((c) => (!f.pivot || c.pivots.length > 0) && matchText(f.q, c.asset_name, [...c.entry, ...c.pivots, ...c.impact].map((x) => `${x.id} ${x.title} ${x.technique_id}`).join(" ")));
  const key = f.sort || "pivots";
  return key === "asset" ? sortBy(out, (c) => c.asset_name, "asc") : sortBy(out, key === "size" ? chainSize : (c) => c.pivots.length, "desc");
}
// Which pivot findings sit in the most chains: fixing one of these breaks the most paths. Returns [{id,title,technique_id,chains,assets}].
export function pivotLeaders(chains) {
  const m = new Map();
  for (const c of chains) for (const p of c.pivots) {
    if (!m.has(p.id)) m.set(p.id, { id: p.id, title: p.title, technique_id: p.technique_id, chains: 0, assets: new Set() });
    const e = m.get(p.id); e.chains += 1; e.assets.add(c.asset_name);
  }
  return [...m.values()].map((e) => ({ ...e, assets: [...e.assets] })).sort((a, b) => b.chains - a.chains || a.id.localeCompare(b.id));
}
// Lay one chain out as three columns of nodes with an edge from every entry to every pivot and every pivot to every impact (or entry to impact when there is no pivot).
export function chainLayout(chain, { colW = 210, nodeH = 40, gap = 10, pad = 12, colGap = 70 } = {}) {
  const cols = [chain.entry, chain.pivots, chain.impact];
  const maxN = Math.max(1, ...cols.map((c) => c.length));
  const height = pad * 2 + maxN * nodeH + (maxN - 1) * gap;
  const width = pad * 2 + colW * 3 + colGap * 2;
  const nodes = []; const pos = {};
  cols.forEach((col, ci) => {
    const colH = col.length * nodeH + (col.length - 1) * gap;
    col.forEach((f, i) => {
      const n = { id: f.id, title: f.title, technique: f.technique_id, stage: ["entry", "pivot", "impact"][ci], x: pad + ci * (colW + colGap), y: pad + (height - pad * 2 - colH) / 2 + i * (nodeH + gap), w: colW, h: nodeH };
      nodes.push(n); (pos[ci] = pos[ci] || []).push(n);
    });
  });
  const edges = [];
  const link = (a, b) => { for (const x of a || []) for (const y of b || []) edges.push({ from: x.id, to: y.id, x1: x.x + x.w, y1: x.y + x.h / 2, x2: y.x, y2: y.y + y.h / 2 }); };
  if (pos[1] && pos[1].length) { link(pos[0], pos[1]); link(pos[1], pos[2]); } else link(pos[0], pos[2]);
  return { width, height, nodes, edges };
}

// ---------------------------------------------------------------- dependencies
export const DEP_SPEC = { q: { def: "" }, eco: { def: "" }, fix: { def: "", values: ["", "known", "unknown"] }, kind: { def: "", values: ["", "direct", "transitive"] }, sort: { def: "radius" }, dir: { def: "desc", values: ["asc", "desc"] } };
export function filterPackages(pkgs, f) {
  return pkgs.filter((p) => {
    const d = p.dependency || {};
    if (f.eco && (d.ecosystem || "unknown") !== f.eco) return false;
    if (f.fix === "known" && !d.fixed_version) return false;
    if (f.fix === "unknown" && d.fixed_version) return false;
    if (f.kind === "direct" && d.direct !== true) return false;
    if (f.kind === "transitive" && d.direct !== false) return false;
    return matchText(f.q, d.package, d.version, d.ecosystem, (p.findings || []).map((x) => `${x.id} ${x.title}`).join(" "));
  });
}
export const DEP_SORTERS = { package: (p) => p.dependency.package, radius: (p) => (p.blast_radius || []).length, findings: (p) => (p.findings || []).length, eco: (p) => p.dependency.ecosystem, version: (p) => p.dependency.version };
export function sortPackages(pkgs, key, dir) { return sortBy(pkgs, DEP_SORTERS[key] || DEP_SORTERS.radius, dir); }
export function depKpis(pkgs) {
  const c = { packages: pkgs.length, findings: 0, fixable: 0, radius: 0, transitive: 0 };
  const ids = new Set();
  for (const p of pkgs) {
    for (const f of p.findings || []) ids.add(f.id);
    if (p.dependency.fixed_version) c.fixable += 1;
    c.radius += (p.blast_radius || []).length;
    if (p.dependency.direct === false) c.transitive += 1;
  }
  c.findings = ids.size;
  return c;
}
// Star layout for a package and the components that depend on it: the package in the middle, dependants on a ring.
export function starLayout(centre, spokes, { size = 280, max = 14 } = {}) {
  const shown = spokes.slice(0, max); const c = size / 2; const r = size / 2 - 52;
  return { centre: { label: centre, x: c, y: c }, nodes: shown.map((label, i) => { const a = (-Math.PI / 2) + (i * 2 * Math.PI) / Math.max(1, shown.length); return { label, x: Math.round(c + Math.cos(a) * r), y: Math.round(c + Math.sin(a) * r) }; }), more: Math.max(0, spokes.length - shown.length), size };
}

// ---------------------------------------------------------------- firewall
export const FW_SEVERITIES = ["Critical", "High", "Medium", "Low"];
export const FW_SPEC = { tab: { def: "" }, sev: { def: "", values: ["", ...FW_SEVERITIES] }, dev: { def: "" }, q: { def: "" }, state: { def: "" }, status: { def: "" }, sort: { def: "" }, dir: { def: "desc", values: ["asc", "desc"] } };
export function filterFwFindings(findings, f) {
  return findings.filter((x) => (!f.sev || x.severity === f.sev) && (!f.dev || x.device === f.dev) && matchText(f.q, x.id, x.rule, x.title, x.detail, x.device));
}
export function filterRecert(rules, f) { return rules.filter((x) => (!f.state || x.state === f.state) && (!f.dev || x.device === f.dev) && matchText(f.q, x.rule, x.owner, x.device)); }
export function filterRequests(reqs, f) { return reqs.filter((r) => (!f.status || r.status === f.status) && matchText(f.q, r.justification, r.request && [r.request.sources, r.request.destinations, r.request.services].flat().join(" "), r.requested_by)); }
export function fwSeverityMix(findings) { const m = Object.fromEntries(FW_SEVERITIES.map((s) => [s, 0])); for (const f of findings) if (f.severity in m) m[f.severity] += 1; return m; }
export function deviceTone(score) { return score >= 70 ? "critical" : score >= 40 ? "warn" : "good"; }
export function validateRecert({ decision, note }) {
  if (!["keep", "modify", "remove"].includes(decision)) return "Choose keep, modify or remove.";
  if (decision !== "keep" && String(note || "").trim().length < 4) return "Say what should change, or why the rule should go.";
  return "";
}
const listOf = (v) => String(v || "").split(",").map((x) => x.trim()).filter(Boolean);
export const splitList = listOf;
export function validateFwRequest(f) {
  if (!listOf(f.sources).length) return "Say where the traffic comes from.";
  if (!listOf(f.destinations).length) return "Say where it needs to go.";
  if (!listOf(f.services).length) return "Say which services, for example tcp/9000 or https.";
  if (String(f.justification || "").trim().length < 8) return "Give a reason of at least a few words.";
  if (f.days !== "" && f.days !== null && f.days !== undefined && !(Number(f.days) >= 1 && Number(f.days) <= 3650)) return "Days must be between 1 and 3650, or empty for no end date.";
  return "";
}
export function validateRejection(note) { return String(note || "").trim().length >= 4 ? "" : "A rejection needs a reason."; }
export function portLeaders(ports) { return ports.slice().sort((a, b) => (b.risky ? 1 : 0) - (a.risky ? 1 : 0) || b.rules.length - a.rules.length); }

// ---------------------------------------------------------------- recorded security controls
export const CTL_SPEC = { q: { def: "" }, cls: { def: "" }, state: { def: "", values: ["", "verified", "claimed"] }, sort: { def: "last_seen" }, dir: { def: "desc", values: ["asc", "desc"] } };
export function filterControls(controls, f) { return controls.filter((c) => (!f.cls || c.control_class === f.cls) && (!f.state || c.state === f.state) && matchText(f.q, c.asset_name, c.name, c.source, c.control_class)); }
export function controlKpis(controls, classes) {
  const assets = new Set(controls.map((c) => c.asset_name));
  const used = new Set(controls.map((c) => c.control_class));
  return { total: controls.length, verified: controls.filter((c) => c.state === "verified").length, claimed: controls.filter((c) => c.state === "claimed").length, assets: assets.size, classesUsed: used.size, classesTotal: Object.keys(classes || {}).length };
}
export function classCoverage(controls, classes) {
  return Object.entries(classes || {}).map(([key, label]) => { const items = controls.filter((c) => c.control_class === key); return { key, label, count: items.length, verified: items.filter((c) => c.state === "verified").length }; }).sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}
export function validateControl({ asset_name, control_class, name }, classes) {
  if (!String(asset_name || "").trim()) return "Say which asset, or a pattern such as WEB-*.";
  if (!(control_class in (classes || {}))) return "Choose a kind of control.";
  if (String(name || "").trim().length < 3) return "Say what the control is.";
  return "";
}
export function removeControl(controls, id) { const prev = controls.find((c) => c.id === id) || null; return { next: controls.filter((c) => c.id !== id), prev }; }
export function restoreControl(controls, prev) { return prev ? [...controls, prev].sort((a, b) => a.id - b.id) : controls; }

// ---------------------------------------------------------------- compensating controls watchlist
export const CC_SPEC = { q: { def: "" }, flag: { def: "", values: ["", "eol", "zero-day", "exception"] }, group: { def: "" }, sort: { def: "priority" }, dir: { def: "desc", values: ["asc", "desc"] } };
export function ccFlags(f) {
  const flags = [];
  if (f.severity === "Critical" && f.eol_status && ["eol", "eol-soon"].includes(f.eol_status.status)) flags.push({ code: "eol", label: f.eol_status.status === "eol" ? "Critical + EOL" : "Critical + EOL soon" });
  const matches = f.exploit_criteria_matches || [];
  if (f.kev && f.kev.listed && matches.length) flags.push({ code: "zero-day", label: "Actively exploited, matches exploit criteria", detail: matches.map((m) => m.label).join("; ") });
  if (f.exception) flags.push({ code: "exception", label: `Exception approved (${f.exception.id})`, exceptionId: f.exception.id });
  return flags;
}
export function filterCc(rows, f) { return rows.filter((r) => (!f.flag || r.flags.some((x) => x.code === f.flag)) && (!f.group || r.groupLabel === f.group) && matchText(f.q, r.f.id, r.f.cve, r.f.title, r.f.asset && r.f.asset.name, (r.f.compensating_controls || []).join(" "))); }

// ---------------------------------------------------------------- ownership
export function ownerShare(parts) {
  const total = parts.assigned + parts.team_only + parts.unowned;
  return { total, assigned: pct(parts.assigned, total), team_only: pct(parts.team_only, total), unowned: pct(parts.unowned, total) };
}
export function loadShare(users) { const max = Math.max(0, ...users.map((u) => u.open)); return users.map((u) => ({ ...u, share: max ? Math.round((100 * u.open) / max) : 0 })); }
export function removeUrgent(list, id) { const prev = list.find((f) => f.id === id) || null; return { next: list.filter((f) => f.id !== id), prev }; }
export function restoreUrgent(list, prev) { return prev ? [prev, ...list] : list; }

// ---------------------------------------------------------------- asset policy
export function policySummary(rules) {
  const names = new Set();
  let touching = 0;
  for (const r of rules) { touching += r.matched_assets.length; for (const a of r.matched_assets) names.add(a); }
  return { rules: rules.length, matches: touching, distinctAssets: names.size, empty: rules.filter((r) => !r.matched_assets.length).map((r) => r.rule_name), overlap: touching - names.size };
}
export function policyLineInfo(text) { const lines = String(text || "").split("\n"); return { lines: lines.length, chars: String(text || "").length, rules: (String(text || "").match(/^\s*-\s*name\s*:/gm) || []).length }; }

// ---------------------------------------------------------------- quantum readiness
export function quantumTimeline(ir8547, today = new Date()) {
  const y = today.getFullYear() + today.getMonth() / 12;
  const start = 2024; const end = Math.max(Number(ir8547.disallowed_by) || 2035, today.getFullYear()) + 1;
  const at = (yr) => Math.round(((yr - start) / (end - start)) * 1000) / 10;
  return { start, end, today: Math.max(0, Math.min(100, at(y))), todayYear: today.getFullYear(), marks: [{ year: 2024, label: "NIST FIPS 203, 204, 205 finalised", pos: at(2024) }, { year: Number(ir8547.deprecated_by), label: "112-bit classical deprecated (draft IR 8547)", pos: at(Number(ir8547.deprecated_by)) }, { year: Number(ir8547.disallowed_by), label: "Disallowed (draft IR 8547)", pos: at(Number(ir8547.disallowed_by)) }], yearsToDeprecation: Number(ir8547.deprecated_by) - today.getFullYear() };
}
export const QR_SPEC = { q: { def: "" }, cat: { def: "", values: ["", "asymmetric-crypto", "legacy-protocol"] }, asset: { def: "" }, sort: { def: "id" }, dir: { def: "asc", values: ["asc", "desc"] } };
export function filterQuantum(findings, f) { return findings.filter((x) => (!f.cat || x.quantum_readiness.category === f.cat) && (!f.asset || (x.asset && x.asset.name === f.asset)) && matchText(f.q, x.id, x.cve, x.title, x.asset && x.asset.name, x.quantum_readiness.migration_guidance)); }
export function quantumByAsset(findings) {
  const m = new Map();
  for (const f of findings) { const n = (f.asset && f.asset.name) || "Unknown"; const e = m.get(n) || { asset: n, asymmetric: 0, legacy: 0 }; if (f.quantum_readiness.category === "asymmetric-crypto") e.asymmetric += 1; else e.legacy += 1; m.set(n, e); }
  return [...m.values()].sort((a, b) => b.asymmetric - a.asymmetric || b.legacy - a.legacy || a.asset.localeCompare(b.asset));
}

// ---------------------------------------------------------------- AI vulnerability taxonomy
export const AI_SPEC = { q: { def: "" }, tactic: { def: "" }, has: { bool: true }, open: { def: "" } };
export const ATLAS_TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Collection", "ML Attack Staging", "Exfiltration", "Impact"];
export function orderTactics(heatmap) {
  const present = new Set(heatmap.map((r) => r.atlas_tactic));
  return [...ATLAS_TACTIC_ORDER.filter((t) => present.has(t)), ...[...present].filter((t) => !ATLAS_TACTIC_ORDER.includes(t)).sort()];
}
export function heatLevel(count, max) { if (!count) return 0; const r = max ? count / max : 0; return r >= 0.75 ? 4 : r >= 0.5 ? 3 : r >= 0.25 ? 2 : 1; }
export function mergeAi(vulns, heatmap) {
  const counts = new Map(heatmap.map((r) => [r.id, r.count]));
  return vulns.map((v) => ({ ...v, count: counts.get(v.id) || 0 }));
}
export function filterAi(items, f) { return items.filter((v) => (!f.tactic || v.atlas_tactic === f.tactic) && (!f.has || v.count > 0) && matchText(f.q, v.name, v.summary, v.remediation, v.atlas_technique_id, v.atlas_technique_name)); }
// ---------------------------------------------------------------- bulk work with a concurrency limit
// Runs fn(item) for every item, at most `limit` at a time, and reports each outcome; one failure never stops the others.
export async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      try { results[i] = { item: items[i], ok: true, value: await fn(items[i], i) }; } catch (error) { results[i] = { item: items[i], ok: false, error }; }
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, items.length || 1)) }, worker));
  return results;
}
export const BULK_MAX = 200;
export function bulkPlan(selectedNames, assets, kind) {
  const byName = new Map(assets.map((a) => [a.name, a]));
  const picked = [...selectedNames].map((n) => byName.get(n)).filter(Boolean);
  const usable = kind === "suggestion" ? picked.filter((a) => !a.owner && a.suggestion) : picked;
  return { picked: picked.length, usable: usable.slice(0, BULK_MAX), skipped: picked.length - usable.length, truncated: Math.max(0, usable.length - BULK_MAX) };
}

export function aiKpis(items) { return { categories: items.length, withFindings: items.filter((v) => v.count > 0).length, findings: items.reduce((s, v) => s + v.count, 0), tactics: new Set(items.map((v) => v.atlas_tactic)).size }; }
