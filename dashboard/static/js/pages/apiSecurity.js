// API security explorer: an inventory of your APIs built from the specifications you load and the gateway, WAF or access logs you import, checked against the OWASP
// API Security Top 10 (2023). The inventory is a sortable table with shadow, zombie and drift badges; each finding carries its evidence chain and a placeholder-only
// request; protection policies move through a visible workflow with a second-administrator approval and a dry run before anything is sent; your data classes show as a
// heat map; the rollout checklist shows progress. Quanta reads exports and records; it cannot see traffic nobody gives it and it never changes a firewall or WAF.
// Everything is built against public documentation and has not been run against a live traffic source. Same API calls as before; every confirmation is a dialog.
import { api } from "../api.js";
import { icon } from "../icons.js";
import { kpiTile, toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, touchDataAge, mountCounters, openDrawer, debounce } from "../ui.js";
import { modal, copyText, downloadText, liveBadge } from "../sxKit.js";
import { selectableTable, tabBar, wireTabBar, autoRefresh, pageActions, skeletonPage, replaceSearch, wireCopy, copyButton, meter } from "../mxKit.js";
import { esc, badge, sevBadge, nf, pctText, panel, barRows, pills, wirePills, stepsHtml, codeBlock, readFileText, options } from "../asKit.js";
import {
  endpointBadges, filterEndpoints, badgeCounts, sortEndpoints, dataClassHeat, heatLevel, groupFindingsByRule, filterApiFindings, policyWorkflow, policyKindLabel, policyScopeText,
  rolloutProgress, policyFormBody, policyProblems, bytesText, SEVERITIES,
} from "../appsecLogic.js";

export const title = "API Security";

const TABS = [["overview", "Overview"], ["inventory", "Inventory"], ["findings", "Findings"], ["policies", "Protection policies"], ["data", "Data classes"], ["callers", "Callers"], ["metrics", "Metrics"], ["import", "Import"], ["ci", "CI and rollout"]];
const NOTE = "An inventory of your APIs built from the specifications you load and the gateway, WAF or access logs you import, checked against the OWASP API Security Top 10 (2023). Quanta reads exports and records; it cannot see traffic nobody gives it, and it never changes a firewall or WAF. Everything here is built against public documentation and has not been run against a live traffic source.";
const WINDOWS = [60, 120, 300, 600];
const DL_WINDOWS = [60, 300, 3600, 86400];
const PUSH_TONE = { draft: "neutral", sent: "warn", applied: "good", rejected: "critical", failed: "critical", "pending-push": "high" };

export async function render(container) {
  let admin = false;
  try { admin = ((await api.authMe()).user || {}).role === "admin"; } catch { admin = false; }
  const qs = new URLSearchParams(window.location.search);
  const S = {
    tab: TABS.some(([k]) => k === qs.get("tab")) ? qs.get("tab") : "overview", mode: "idle", loadedAt: Date.now(), busy: false,
    filt: { service: qs.get("service") || "", state: qs.get("state") || "", exposure: qs.get("exposure") || "", auth: qs.get("auth") || "", q: qs.get("q") || "" },
    badge: qs.get("badge") || "", sort: { key: "risk", dir: "desc" }, ff: { sev: "", rule: "", q: "" }, mdays: 30, track: "", overview: null, endpoints: null, findings: null, table: null, openRule: "",
  };
  let alive = true; onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const fail = (e) => toast(e && e.message ? e.message : String(e), { tone: "bad", ms: 8000 });
  const guard = async (fn) => { if (S.busy) return; S.busy = true; try { await fn(); } catch (e) { fail(e); } finally { S.busy = false; } };
  const ask = (o) => modal({ confirmLabel: "Confirm", ...o });

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>API security</h2><p>${esc(NOTE)}</p></div><div class="sx-row"><span id="as-live"></span><span id="as-age">${dataAgeBadge(S.loadedAt)}</span></div></div>
    <div id="as-kpis" class="sx-kpis mx-kpis"></div><div id="as-tabs"></div><div id="as-body">${skeletonPage(3)}</div></div>`;
  mountDataAge(container);
  const setLive = (m) => { S.mode = m; const el = $("#as-live"); if (el) el.innerHTML = liveBadge(m === "live" ? "live" : m === "poll" ? "poll" : "idle"); };

  // ---------------------------------------------------------------- shared loads
  async function loadOverview() { S.overview = await api.apiSecOverview(); S.loadedAt = Date.now(); touchDataAge($("#as-age .ui-age"), S.loadedAt); }
  async function loadEndpoints() { S.endpoints = await api.apiSecEndpoints(S.filt); }
  async function loadFindings() { S.findings = await api.apiSecFindings(); }

  function paintKpis() {
    const s = S.overview.summary; const open = (s.by_auth["open-observed"] || 0);
    const tile = (label, value, extra = {}, to = "") => `<div class="sx-kpi-cell">${kpiTile({ label, value, ...extra, href: to })}</div>`;
    $("#as-kpis").innerHTML = [
      tile("Endpoints", s.endpoints, {}, "/api-security?tab=inventory"), tile("Services", s.services), tile("Shadow endpoints", s.by_state.shadow || 0, { tone: s.by_state.shadow ? "danger" : "good", hint: "Seen in traffic, not in any specification." }, "/api-security?tab=inventory&badge=shadow"),
      tile("Open, no credentials", open, { tone: open ? "danger" : "good", hint: "Served calls that carried no credentials." }, "/api-security?tab=inventory&badge=open"),
      tile("Critical or high findings", (s.by_severity.Critical || 0) + (s.by_severity.High || 0), { tone: (s.by_severity.Critical || 0) + (s.by_severity.High || 0) ? "danger" : "good" }, "/api-security?tab=findings"),
      tile("Gaps to close", s.gaps, { tone: s.gaps ? "warn" : "good", hint: "What the data could not decide. Nothing here is treated as fine." }),
    ].join("");
    mountCounters($("#as-kpis"));
  }
  function paintTabs() {
    const s = S.overview.summary;
    const counts = { inventory: s.endpoints, findings: s.findings, policies: s.policies, data: s.classes };
    $("#as-tabs").innerHTML = tabBar("API security views", TABS.map(([id, label]) => ({ id, label, count: counts[id] || undefined })), S.tab);
    wireTabBar($("#as-tabs .mx-tabs"), (id) => go(id));
  }
  function go(id) {
    S.tab = id;
    const u = new URL(window.location.href);
    if (id === "overview") u.searchParams.delete("tab"); else u.searchParams.set("tab", id);
    if (id !== "inventory") ["service", "state", "exposure", "auth", "q", "badge"].forEach((k) => u.searchParams.delete(k));
    window.history.replaceState({}, "", u);
    paintTabs(); show();
  }
  const bodyHtml = (h) => { $("#as-body").innerHTML = h; };
  async function show() {
    try { await views[S.tab](); } catch (e) { bodyHtml(`<div class="as-panel">${emptyState({ title: "This view could not be loaded", body: e.message || "Try again in a moment.", iconName: "risk" })}</div>`); }
  }

  // ---------------------------------------------------------------- overview
  async function overview() {
    const d = S.overview; const s = d.summary;
    if (!S.endpoints) { try { await loadEndpoints(); } catch { S.endpoints = { endpoints: [] }; } }
    if (!S.findings) { try { await loadFindings(); } catch { S.findings = { findings: [], owasp: {} }; } }
    const bc = badgeCounts(S.endpoints.endpoints);
    const sig = [["shadow", "Shadow", "critical"], ["zombie", "Zombie", "high"], ["open", "Open (observed)", "critical"], ["open-declared", "Open (declared)", "high"], ["drift", "Not seen", "neutral"], ["sensitive", "Sensitive data", "warn"], ["undocumented", "No spec", "warn"]];
    const owasp = S.findings.owasp || {};
    const rules = Object.entries(s.by_rule).map(([k, v]) => ({ label: `${k.replace(":2023", "")} ${owasp[k] || ""}`.trim(), value: v, tone: "bad", href: `/api-security?tab=findings&rule=${encodeURIComponent(k)}` }));
    const ro = rolloutProgress(d.rollout);
    bodyHtml(`${s.endpoints ? "" : `<div class="as-panel">${emptyState({ title: "Nothing in the inventory yet", body: "Load an OpenAPI file and import an access-log export, or push records from your log shipper. The inventory, findings and drift appear as soon as there is data.", actionLabel: "Open Import", actionHref: "/api-security?tab=import", iconName: "api" })}</div>`}
      <div class="as-grid2"><div class="as-grid" style="display:grid;gap:12px">
        ${panel("Signals worth a look", `<div class="as-chiprow">${sig.map(([id, label, tone]) => `<a class="as-pill" href="/api-security?tab=inventory&badge=${id}" data-link>${esc(label)} <b>${bc[id] || 0}</b></a>`).join("")}</div><p class="as-note">Each badge is a rule over what was seen: shadow means in traffic but not in a spec; zombie means deprecated yet still called; open means calls served with no credentials. They are reasons to look, not verdicts.</p>`)}
        ${panel("OWASP API Top 10 findings", barRows(rules, { empty: "No findings. Rules raise nothing when the data they need is missing; see the gaps." }), { actions: `<a href="/api-security?tab=findings" data-link>All findings</a>` })}
        ${panel("Specifications", d.specs.length ? `<div class="as-scroll"><table class="data-table"><thead><tr><th>Service</th><th>Title</th><th>Version</th><th>Operations</th><th>Loaded</th><th></th></tr></thead><tbody>${d.specs.map((x) => `<tr><td>${esc(x.service)}</td><td>${esc(x.title)}</td><td>${esc(x.version)}</td><td>${x.endpoints}</td><td>${esc((x.uploaded_at || "").slice(0, 10))}<br><span class="ui-muted">${esc(x.uploaded_by || "")}</span></td><td>${admin ? `<button type="button" class="as-link as-link-danger" data-delspec="${esc(x.service)}">Remove</button>` : ""}</td></tr>`).join("")}</tbody></table></div>` : `<p class="as-note">No specifications loaded yet. <a href="/api-security?tab=import" data-link>Import one</a>.</p>`)}
      </div><div style="display:grid;gap:12px;align-content:start">
        ${panel("Onboarding", `<div class="as-row"><strong>${ro.done} of ${ro.total}</strong> steps done ${meter(ro.pct / 100, { tone: ro.pct > 66 ? "" : "warn", label: `${ro.pct}% of onboarding steps done` })}</div><p class="as-note"><a href="/api-security?tab=ci" data-link>Open the checklist</a></p>`)}
        ${panel(`Gaps (${d.gaps.length})`, d.gaps.length ? `<ul class="mx-list">${d.gaps.slice(0, 12).map((g) => `<li><strong>${esc(g.kind)}</strong> ${esc(g.subject)}<br><span class="ui-muted">${esc(g.detail)}</span></li>`).join("")}</ul>${d.gaps.length > 12 ? `<p class="as-note">${d.gaps.length - 12} more.</p>` : ""}` : `<p class="as-note">No gaps.</p>`)}
        ${panel("Service-to-service calls", d.dependencies.length ? `<ul class="mx-list">${d.dependencies.map((x) => `<li>${esc(x.source_service)} calls ${esc(x.dest_service)} <span class="ui-muted">(${esc(x.dest_exposure || "unknown")}, ${nf(x.calls)} calls, last ${esc(x.last_seen)})</span></li>`).join("")}</ul>` : `<p class="as-note">None recorded. Records that name a source service populate this.</p>`)}
      </div></div>
      <ul class="as-note">${d.limits.map((l) => `<li>${esc(l)}</li>`).join("")}</ul>`);
    container.querySelectorAll("[data-delspec]").forEach((b) => b.addEventListener("click", () => guard(async () => {
      const ok = await ask({ title: `Remove the specification for ${b.dataset.delspec}?`, danger: true, confirmLabel: "Remove", description: "Its endpoints stay in the inventory as observed only.", body: "" });
      if (!ok) return;
      await api.apiSecSpecDelete(b.dataset.delspec); toast("Specification removed.", { tone: "good" }); await refreshAll();
    })));
  }

  // ---------------------------------------------------------------- inventory
  const INV_COLS = (list) => [
    { key: "endpoint", label: "Endpoint", width: 300, sortKey: "endpoint", render: (v) => `<strong>${esc(v.method)}</strong> <span class="as-mono">${esc(v.template)}</span><span class="mx-sub">${esc(v.service)}${v.deprecated ? " &middot; deprecated" : ""}</span>`, csv: (v) => `${v.method} ${v.template}` },
    { key: "signals", label: "Signals", width: 220, sortKey: "risk", render: (v) => `<span class="as-badge-row">${endpointBadges(v).map((b) => badge(b.tone, b.label, b.why)).join("") || '<span class="ui-muted">none</span>'}</span>`, csv: (v) => endpointBadges(v).map((b) => b.label).join("; ") },
    { key: "exposure", label: "Exposure", width: 100, render: (v) => esc(v.exposure), csv: (v) => v.exposure },
    { key: "auth", label: "Authentication", width: 150, render: (v) => (v.auth_state === "authenticated" ? esc(v.auth_mechanisms.join(", ") || "authenticated") : v.auth_state === "unknown" ? '<span class="ui-muted">unknown</span>' : badge(v.auth_state === "open-observed" ? "critical" : "high", v.auth_state)), csv: (v) => v.auth_state },
    { key: "data", label: "Data (your classes)", width: 190, render: (v) => `${v.data.classes.map((c) => badge(c.priority <= 2 ? "high" : "neutral", c.name)).join(" ")}${v.data.unclassified.length ? ` <span class="mx-sub" title="Seen, not mapped to any of your classes">${v.data.unclassified.length} unclassified</span>` : ""}${!v.data.classes.length && !v.data.unclassified.length ? '<span class="ui-muted">none seen</span>' : ""}`, csv: (v) => v.data.classes.map((c) => c.name).join("; ") },
    { key: "owner", label: "Owner", width: 120, render: (v) => esc(v.owner || "-"), csv: (v) => v.owner || "" },
    { key: "calls", label: "Calls", width: 80, align: "right", sortKey: "calls", render: (v) => `<span class="as-num">${nf(v.calls)}</span>`, csv: (v) => v.calls },
    { key: "last_seen", label: "Last seen", width: 100, sortKey: "last_seen", render: (v) => esc(v.last_seen || "never"), csv: (v) => v.last_seen || "" },
    { key: "findings", label: "Findings", width: 80, align: "right", sortKey: "findings", render: (v) => (v.findings ? `<strong>${v.findings}</strong>` : '<span class="ui-muted">0</span>'), csv: (v) => v.findings },
  ];
  async function inventory() {
    if (!S.endpoints) await loadEndpoints();
    const d = S.endpoints; const f = S.filt;
    const bc = badgeCounts(d.endpoints);
    bodyHtml(`<div class="as-panel"><div class="as-tools" role="search"><input type="search" class="sx-field" id="i-q" placeholder="Search path, service or owner" value="${esc(f.q)}" aria-label="Search the inventory" style="min-width:200px;flex:1 1 200px">
        <select class="sx-field" id="i-service" aria-label="Service">${options(d.services, f.service, "All services")}</select><select class="sx-field" id="i-state" aria-label="State">${options(d.states, f.state, "Any state")}</select>
        <select class="sx-field" id="i-exposure" aria-label="Exposure">${options(d.exposures, f.exposure, "Any exposure")}</select><select class="sx-field" id="i-auth" aria-label="Authentication">${options(["authenticated", "open-observed", "open-declared", "unknown"], f.auth, "Any authentication")}</select></div>
      <div style="margin-top:8px">${pills("Signal", [{ id: "", label: "All", count: d.endpoints.length }, ...["shadow", "zombie", "open", "open-declared", "drift", "sensitive", "undocumented"].filter((b) => bc[b] || S.badge === b).map((b) => ({ id: b, label: { shadow: "Shadow", zombie: "Zombie", open: "Open (observed)", "open-declared": "Open (declared)", drift: "Not seen", sensitive: "Sensitive data", undocumented: "No spec" }[b], count: bc[b] || 0 }))], S.badge)}</div></div>
      <div id="i-table"></div>`);
    wirePills($("#as-body"), (id) => { S.badge = id; replaceSearch(urlFor()); paintInv(); container.querySelectorAll("[data-pill]").forEach((p) => p.setAttribute("aria-pressed", String(p.dataset.pill === id))); });
    const ch = (id, key) => $(id).addEventListener("change", async (e) => { S.filt[key] = e.target.value; replaceSearch(urlFor()); await loadEndpoints(); inventory(); });
    ch("#i-service", "service"); ch("#i-state", "state"); ch("#i-exposure", "exposure"); ch("#i-auth", "auth");
    $("#i-q").addEventListener("input", debounce(async (e) => { S.filt.q = e.target.value; replaceSearch(urlFor()); await loadEndpoints(); paintInv(); }, 300));
    paintInv();
  }
  const urlFor = () => { const u = new URLSearchParams(); u.set("tab", "inventory"); Object.entries(S.filt).forEach(([k, v]) => v && u.set(k, v)); if (S.badge) u.set("badge", S.badge); return `?${u.toString()}`; };
  function paintInv() {
    const d = S.endpoints; const rows = sortEndpoints(filterEndpoints(d.endpoints, { badge: S.badge }), S.sort.key, S.sort.dir);
    const host = $("#i-table"); if (!host) return;
    S.table = selectableTable(host, {
      columns: INV_COLS(d), rows, rowKey: (r) => r.id, sort: { key: S.sort.key, dir: S.sort.dir }, caption: "API endpoint inventory", csvName: "quanta-api-inventory", storageKey: "api-inventory", rowHeight: 56,
      onSort: (k) => { S.sort = { key: k, dir: S.sort.key === k && S.sort.dir === "desc" ? "asc" : "desc" }; paintInv(); },
      onOpen: (r) => endpointDrawer(r.id),
      emptyHtml: emptyState({ title: S.badge ? "No endpoint carries that signal" : "No endpoints match", body: S.badge ? "Clear the signal filter to see everything." : "Change or clear the filters, or import a specification or access logs.", actionLabel: "Import data", actionHref: "/api-security?tab=import", iconName: "api" }),
    });
  }
  async function endpointDrawer(id) {
    let r; try { r = await api.apiSecEndpoint(id); } catch (e) { fail(e); return; }
    const v = r.endpoint; const o = r.observed; const list = S.endpoints;
    const dr = openDrawer({ title: `${v.method} ${v.template}`, width: 700, html: `<p class="ui-muted">${esc(v.service)} &middot; ${esc(v.exposure)} (${esc(v.exposure_basis)}) &middot; first seen ${esc(v.first_seen || "never")}, last ${esc(v.last_seen || "never")}</p>
      <div class="as-badge-row">${endpointBadges(v).map((b) => badge(b.tone, b.label, b.why)).join("")}</div>
      <h3 class="mx-h3">What it is</h3><dl class="mx-facts"><div class="mx-fact"><dt>Authentication</dt><dd>${esc(v.auth_state)}${v.auth_mechanisms.length ? ` (${esc(v.auth_mechanisms.join(", "))})` : ""}</dd></div><div class="mx-fact"><dt>Statuses seen</dt><dd>${Object.entries(o.status_counts).map(([k, n]) => `${esc(k)} x${n}`).join(", ") || "none"}</dd></div>
        <div class="mx-fact"><dt>Data</dt><dd>${v.data.classes.map((c) => `${esc(c.name)} (priority ${c.priority})`).join(", ") || "no class of yours"}${v.data.unclassified.length ? `; unclassified: ${esc(v.data.unclassified.join(", "))}` : ""}</dd></div><div class="mx-fact"><dt>Fields seen</dt><dd>${esc((o.response_fields || []).slice(0, 25).join(", ")) || "none"}</dd></div></dl>
      ${r.policies.length ? `<p><strong>Policies covering it:</strong> ${r.policies.map((p) => `${esc(p.name)} (${esc(p.mode)})`).join(", ")}</p>` : ""}
      <h3 class="mx-h3">Findings</h3>${r.findings.length ? r.findings.map(findingHtml).join("") : '<p class="as-note">None.</p>'}
      ${r.trend.flags && r.trend.flags.length ? `<div class="mx-callout mx-callout-warn">Moved: ${r.trend.flags.map((f) => `${esc(f.metric)} ${esc(f.change)}`).join("; ")}</div>` : ""}
      <h3 class="mx-h3">Last 14 days</h3>${r.series.length ? `<div class="as-scroll"><table class="data-table"><thead><tr><th>Day</th><th>Calls</th><th>Error rate</th><th>Latency</th><th>Bytes out</th><th>Events</th></tr></thead><tbody>${r.series.slice(-14).reverse().map((x) => `<tr><td>${esc(x.day)}</td><td>${nf(x.calls)}</td><td>${pctText(x.error_rate)}</td><td>${x.avg_latency_ms ?? "n/a"} ms</td><td>${bytesText(x.bytes_out)}</td><td>${x.security_events}</td></tr>`).join("")}</tbody></table></div>` : '<p class="as-note">No metrics.</p>'}
      <h3 class="mx-h3">Callers</h3>${r.callers.length ? `<div class="as-scroll"><table class="data-table"><thead><tr><th>Caller</th><th>Calls</th><th>Bytes out</th><th>Most objects in a day</th></tr></thead><tbody>${r.callers.map((c) => `<tr><td>${esc(c.actor)}</td><td>${nf(c.calls)}</td><td>${bytesText(c.bytes_out)}</td><td>${c.max_distinct_objects}</td></tr>`).join("")}</tbody></table></div>` : '<p class="as-note">No caller activity.</p>'}
      <h3 class="mx-h3">Ownership and status</h3>${admin ? `<form id="ep-form" class="as-form"><div class="as-form-grid"><label>Owner<input type="text" name="owner" value="${esc(v.owner || "")}" placeholder="team or person"></label>
        <label>Exposure<select name="exposure"><option value="">(from the data)</option>${list.exposures.map((x) => `<option${x === v.exposure && v.exposure_basis === "set by a person" ? " selected" : ""}>${esc(x)}</option>`).join("")}</select></label>
        <label>Status<select name="status">${list.statuses.map((x) => `<option${x === v.status ? " selected" : ""}>${esc(x)}</option>`).join("")}</select></label><label>Notes<input type="text" name="notes" value="${esc(v.notes || "")}"></label></div><div><button type="submit" class="ui-btn sx-btn-sm">Save</button></div></form>` : '<p class="as-note">An administrator can set the owner, exposure and status.</p>'}` });
    wireCopy(dr.body, copyText);
    const form = dr.body.querySelector("#ep-form");
    if (form) form.addEventListener("submit", (e) => { e.preventDefault(); guard(async () => { await api.apiSecEndpointUpdate(id, { owner: form.owner.value, exposure: form.exposure.value || null, status: form.status.value, notes: form.notes.value }); toast("Saved.", { tone: "good" }); dr.close(); await loadEndpoints(); if (S.tab === "inventory") inventory(); }); });
  }

  // ---------------------------------------------------------------- findings
  function findingHtml(f) {
    const steps = f.evidence.map((e) => `<li><strong>${esc(e.step)}</strong> <small>(${esc(e.source)})</small><br>${esc(e.detail)}</li>`).join("");
    let req = "";
    if (f.request) {
      req = f.request.command
        ? `<p style="margin:8px 0 2px"><strong>Request to confirm a true or false positive</strong></p>${codeBlock(f.request.command, { label: "Copy request" })}<p class="as-note">Expect: ${esc(f.request.expect)} ${esc(f.request.note || "")}${f.request.placeholders && f.request.placeholders.length ? ` Replace ${f.request.placeholders.map((p) => `<code>$${esc(p)}</code>`).join(", ")} with your own values; Quanta never fills in a credential.` : ""}</p>`
        : `<p class="as-note">${esc(f.request.note || "")}</p>`;
    }
    return `<details class="as-req ${f.severity === "Critical" || f.severity === "High" ? "must" : "should"}" style="margin:8px 0"><summary>${sevBadge(f.severity)} <strong>${esc(f.title)}</strong> <span class="ui-muted">${esc(f.rule)} &middot; ${esc(f.service)}</span></summary>
      <p>${esc(f.why)}</p><p style="margin:0"><strong>Evidence chain</strong> (${f.evidence.length} steps)</p><ol class="as-chain">${steps}</ol>${req}<p><strong>How to fix it</strong><br>${esc(f.fix)}</p></details>`;
  }
  async function findings() {
    if (!S.findings) await loadFindings();
    const d = S.findings;
    if (qs.get("rule") && !S.ff.rule && Object.keys(d.owasp).includes(qs.get("rule"))) S.ff.rule = qs.get("rule");
    const groups = groupFindingsByRule(d.findings, d.owasp);
    const rows = filterApiFindings(d.findings, S.ff);
    bodyHtml(`<div class="as-grid2"><div style="display:grid;gap:12px">
      <div class="as-panel"><div class="as-tools" role="search"><input type="search" class="sx-field" id="f-q" placeholder="Search a finding" value="${esc(S.ff.q)}" aria-label="Search findings" style="flex:1 1 180px">
        ${pills("Severity", [{ id: "", label: "All", count: d.findings.length }, ...SEVERITIES.map((s) => ({ id: s, label: s, count: d.findings.filter((f) => f.severity === s).length }))], S.ff.sev)}
        ${admin ? '<button type="button" class="ui-btn sx-btn-sm" id="f-pub">Publish to the main queue</button>' : ""}</div>
        <p class="as-note">${esc(d.note)} Publishing sends the complete current set (source api-security, scan type DAST); a finding leaves the queue when the data no longer shows it. You see a dry run first.</p></div>
      ${rows.length ? rows.slice(0, 200).map(findingHtml).join("") : `<div class="as-panel">${emptyState({ title: d.findings.length ? "No finding matches" : "No findings", body: d.findings.length ? "Clear a filter to see more." : "Rules raise nothing when the data they need is missing. See the gaps on the Overview tab, and import specifications and access logs.", actionLabel: d.findings.length ? "" : "Open Import", actionHref: d.findings.length ? "" : "/api-security?tab=import", iconName: "api" })}</div>`}
      ${rows.length > 200 ? `<p class="as-note">Showing 200 of ${rows.length}. Narrow the filters.</p>` : ""}</div>
      <div style="display:grid;gap:12px;align-content:start">${panel("OWASP API Security Top 10 (2023)", `<div class="as-bars">${Object.entries(d.owasp).map(([k, name]) => { const g = groups.find((x) => x.rule === k); return `<div><span class="mx-clip"><button type="button" class="as-link" data-rule="${esc(k)}" aria-pressed="${k === S.ff.rule}">${esc(k.replace(":2023", ""))} ${esc(name)}</button></span><span class="as-bar ${g ? "bad" : ""}" role="img" aria-label="${g ? g.count : 0} findings"><i style="width:${g ? Math.min(100, g.count * 25) : 0}%"></i></span><b>${g ? g.count : 0}</b></div>`; }).join("")}</div><p class="as-note">${S.ff.rule ? '<button type="button" class="as-link" data-rule="">Show every category</button>' : "Select a category to filter."}</p>`)}</div></div>`);
    wirePills($("#as-body"), (id) => { S.ff.sev = id; findings(); });
    $("#f-q").addEventListener("input", debounce((e) => { S.ff.q = e.target.value; findings().then(() => { const i = $("#f-q"); if (i) { i.focus(); i.setSelectionRange(i.value.length, i.value.length); } }); }, 250));
    container.querySelectorAll("[data-rule]").forEach((b) => b.addEventListener("click", () => { S.ff.rule = b.dataset.rule; findings(); }));
    wireCopy($("#as-body"), copyText);
    const pub = $("#f-pub");
    if (pub) pub.addEventListener("click", () => guard(async () => {
      const dry = await api.apiSecPublish({});
      if (!dry.preview_only) { toast("Published.", { tone: "good" }); return; }
      const ok = await ask({ title: "Publish the findings to the main queue?", confirmLabel: "Publish", description: "This is a dry run: nothing has been sent yet.", body: `<p>${esc(dry.message)}</p><p class="as-note">${dry.findings} finding${dry.findings === 1 ? "" : "s"} would be published as source api-security, scan type DAST.</p>` });
      if (!ok) return;
      const r = await api.apiSecPublish({ confirm: true }); toast(`Published ${r.published} finding(s).`, { tone: "good" }); await refreshAll();
    }));
  }

  // ---------------------------------------------------------------- callers
  async function callers() {
    const d = await api.apiSecCallers(30);
    bodyHtml(`<div class="as-panel"><p class="as-note" style="margin:0">What each caller reached. Indicators fire on thresholds in api_security.yaml: ${nf(d.thresholds.scraping_calls_per_actor_day)} calls to one endpoint in a day, ${bytesText(d.thresholds.exfil_bytes_per_actor_day)} returned in a day, ${d.thresholds.bola_distinct_objects_per_actor_day} distinct object ids on one endpoint in a day. They are reasons to look, not verdicts. Caller identities are stored ${d.actor_handling === "hash" ? "as one-way hashes" : "as received"}.</p></div><div id="c-table"></div>`);
    selectableTable($("#c-table"), {
      columns: [
        { key: "actor", label: "Caller", width: 220, render: (c) => `<span class="as-mono">${esc(c.actor)}</span>`, csv: (c) => c.actor }, { key: "calls", label: "Calls", width: 80, align: "right", render: (c) => nf(c.calls), csv: (c) => c.calls },
        { key: "bytes", label: "Bytes returned", width: 120, align: "right", render: (c) => bytesText(c.bytes_out), csv: (c) => c.bytes_out }, { key: "endpoints", label: "Endpoints", width: 90, align: "right", render: (c) => c.endpoints, csv: (c) => c.endpoints },
        { key: "days", label: "Days", width: 70, align: "right", render: (c) => c.days, csv: (c) => c.days }, { key: "ind", label: "Indicators", width: 240, render: (c) => `<span class="as-badge-row">${c.indicators.map((i) => badge(i === "sensitive" ? "neutral" : "high", i)).join("")}</span>`, csv: (c) => c.indicators.join("; ") },
      ], rows: d.callers, rowKey: (c) => c.actor, caption: "Callers", csvName: "quanta-api-callers", onOpen: (c) => callerDrawer(c.actor), rowHeight: 48,
      emptyHtml: emptyState({ title: "No caller activity", body: "Records need an actor or a client address. Import an access-log export that carries one.", actionLabel: "Open Import", actionHref: "/api-security?tab=import", iconName: "api" }),
    });
  }
  async function callerDrawer(actor) {
    const d = await api.apiSecCaller(actor);
    const dr = openDrawer({ title: d.actor, width: 680, html: `<p class="ui-muted">${esc(d.first_day)} to ${esc(d.last_day)} (${d.days} day(s)) &middot; ${nf(d.calls)} calls &middot; ${bytesText(d.bytes_out)} returned${d.addresses.length ? ` &middot; from ${esc(d.addresses.join(", "))}` : ""}</p>
      <p><strong>Your data classes reached:</strong> ${d.data_classes.map((c) => `${esc(c.name)} (priority ${c.priority})`).join(", ") || "none"}</p>
      <h3 class="mx-h3">Indicators</h3>${d.indicators.length ? `<ul class="mx-list">${d.indicators.map((i) => `<li>${badge("neutral", i.type)} ${esc(i.detail)}</li>`).join("")}</ul>` : '<p class="as-note">None.</p>'}
      <h3 class="mx-h3">Endpoints reached</h3><div class="as-scroll"><table class="data-table"><thead><tr><th>Endpoint</th><th>Calls</th><th>Errors</th><th>Bytes</th><th>Most objects</th><th>Data</th></tr></thead><tbody>${d.endpoints.map((e) => `<tr><td>${esc(e.method)} ${esc(e.template)}<br><span class="ui-muted">${esc(e.service)} &middot; ${esc(e.exposure)}</span></td><td>${nf(e.calls)}</td><td>${nf(e.errors)}</td><td>${bytesText(e.bytes_out)}</td><td>${e.max_distinct_objects}</td><td>${esc(e.data_classes.join(", "))}</td></tr>`).join("")}</tbody></table></div>
      <h3 class="mx-h3">Draft protection policies</h3><p class="as-note">${esc(d.note)}</p>${d.suggested_policies.length ? d.suggested_policies.map((p, i) => `<p>${esc(p.name)} <span class="ui-muted">(${esc(p.kind)}, ${esc(p.mode)})</span> ${admin ? `<button type="button" class="as-link" data-draft="${i}">Save as a policy</button>` : ""}</p>`).join("") : '<p class="as-note">None suggested.</p>'}` });
    dr.body.querySelectorAll("[data-draft]").forEach((b) => b.addEventListener("click", () => guard(async () => { await api.apiSecPolicyAdd(d.suggested_policies[Number(b.dataset.draft)]); toast("Saved as a policy in monitor mode. Review it on the Protection policies tab.", { tone: "good" }); await refreshAll(); })));
  }

  // ---------------------------------------------------------------- data classes
  async function dataTab() {
    if (!S.endpoints) { try { await loadEndpoints(); } catch { S.endpoints = { endpoints: [] }; } }
    const d = await api.apiSecClassification();
    const heat = dataClassHeat(S.endpoints.endpoints);
    bodyHtml(`<div class="as-panel"><p class="as-note" style="margin:0">${esc(d.note)}</p></div>
      ${panel("Where your data classes appear", heat.rows.length ? `<div class="as-scroll"><table class="as-heat" aria-label="Endpoints per data class and service"><thead><tr><th scope="col">Class (priority)</th>${heat.cols.map((c) => `<th scope="col">${esc(c)}</th>`).join("")}</tr></thead><tbody>${heat.rows.map((r) => `<tr><th scope="row">${esc(r.name)} <span class="ui-muted">(${r.priority})</span></th>${heat.cols.map((c) => { const n = heat.cell(r.name, c); return `<td class="l${heatLevel(n, heat.max)}" aria-label="${esc(r.name)} in ${esc(c)}: ${n} endpoints">${n || ""}</td>`; }).join("")}</tr>`).join("")}</tbody></table></div><p class="as-note">Each cell is the number of endpoints in that service that carry the class. Darker means more.</p>` : `<p class="as-note">No class of yours was seen on any endpoint yet. Import a framework below, then import traffic that shows response fields.</p>`)}
      ${panel("Your framework", d.classes.length ? `<div class="as-scroll"><table class="data-table"><thead><tr><th>Class</th><th>Priority</th><th>Detectors</th><th>Your own field patterns</th><th>Endpoints</th><th>Description</th></tr></thead><tbody>${d.classes.map((c) => `<tr><td>${esc(c.name)}</td><td>${c.priority}</td><td>${esc(c.detectors.join(", "))}</td><td>${esc(c.field_patterns.join(", "))}</td><td>${d.endpoints_by_class[c.name] || 0}</td><td>${esc(c.description || "")}</td></tr>`).join("")}</tbody></table></div>${admin ? '<p><button type="button" class="as-link as-link-danger" id="cls-clear">Remove the framework</button></p>' : ""}` : `<p class="as-note">No framework imported. Data seen in APIs is reported as unclassified, never assumed sensitive.</p>`)}
      ${admin ? panel("Import a framework", `<p class="as-note">${esc(d.format)}</p><form id="cls-form" class="as-form"><label>File<input type="file" name="file"></label><label>Or paste<textarea name="content" rows="6" placeholder="name,priority,description,detectors,field_patterns&#10;Restricted,1,Highest,payment-card;national-id,loyaltyid&#10;Internal,3,,email;phone,"></textarea></label><label class="check"><input type="checkbox" name="replace" checked> Replace the current framework</label><div><button type="submit" class="ui-btn sx-btn-sm">Import</button></div></form>`) : ""}
      ${panel("Kinds of data seen and not yet mapped", Object.keys(d.unclassified).length ? `<div class="as-chiprow">${Object.entries(d.unclassified).map(([k, n]) => badge("warn", `${k}: ${n}`)).join("")}</div>` : `<p class="as-note">Everything seen is mapped to one of your classes.</p>`)}
      ${panel("What Quanta can recognise", `<p class="as-note" style="margin:0">${d.detectors.map((x) => esc(x.id)).join(", ")}. Add your own field-name patterns for data only you know about.</p>`)}`);
    const form = $("#cls-form");
    if (form) form.addEventListener("submit", (e) => { e.preventDefault(); guard(async () => { const text = (await readFileText(form.file)) || form.content.value; if (!text.trim()) throw new Error("Choose a file or paste your framework"); await api.apiSecClassificationImport({ content: text, replace: form.replace.checked }); toast("Framework imported.", { tone: "good" }); await refreshAll(); }); });
    const clr = $("#cls-clear");
    if (clr) clr.addEventListener("click", () => guard(async () => { const ok = await ask({ title: "Remove your classification framework?", danger: true, confirmLabel: "Remove", description: "Data seen in APIs becomes unclassified again.", body: "" }); if (ok) { await api.apiSecClassificationClear(); await refreshAll(); } }));
  }

  // ---------------------------------------------------------------- policies
  function policyFormHtml(meta, p) {
    const x = p || { name: "", kind: "rate-limit", mode: "monitor", enabled: true, scope: {}, params: {}, description: "" }; const pr = x.params || {};
    const classes = `<option value="">(none)</option>${meta.classes.map((c) => `<option${pr.data_class === c ? " selected" : ""}>${esc(c)}</option>`).join("")}`;
    return `<form id="pol-form" class="as-form"><div class="as-form-grid"><label>Name<input type="text" name="name" value="${esc(x.name)}" maxlength="120" required></label>
      <label>Kind<select name="kind" ${p ? "disabled" : ""}>${meta.kinds.map((k) => `<option value="${esc(k.id)}"${k.id === x.kind ? " selected" : ""}>${esc(k.label)}</option>`).join("")}</select></label>
      <label>Mode<select name="mode">${options(meta.modes, x.mode)}</select><span class="hint">New policies start in monitor mode. Blocking needs a second administrator.</span></label></div>
      <label class="check"><input type="checkbox" name="enabled"${x.enabled ? " checked" : ""}> Enabled</label>
      <label>Endpoints it applies to, one per line (blank for all)<textarea name="endpoints" rows="3" placeholder="GET /users/{id}&#10;* /admin/*">${esc((x.scope.endpoints || []).join("\n"))}</textarea></label><label>Services (comma separated, optional)<input type="text" name="services" value="${esc((x.scope.services || []).join(", "))}"></label>
      <div data-kind="rate-limit" class="as-form-grid"><label>Requests allowed<input type="number" name="limit" value="${esc(pr.limit ?? 100)}"></label><label>Per window (seconds)<select name="window">${options(WINDOWS, pr.window_seconds ?? 60)}</select></label><label>Count by<select name="by_rl">${options(["ip", "actor"], pr.by ?? "ip")}</select></label><label>Header carrying the caller identity (when counting by actor)<input type="text" name="actor_header" value="${esc(pr.actor_header || "")}"></label></div>
      <div data-kind="malicious-source"><label>Addresses or CIDR ranges, one per line<textarea name="cidrs" rows="3">${esc((pr.cidrs || []).join("\n"))}</textarea></label><label>Reason<input type="text" name="reason" value="${esc(pr.reason || "")}"></label></div>
      <div data-kind="geo-restriction" class="as-form-grid"><label>Countries (two-letter codes, comma separated)<input type="text" name="countries" value="${esc((pr.countries || []).join(", "))}"></label><label>Type<select name="geo_type">${options(["deny", "allow-only"], pr.type ?? "deny")}</select></label><label>Only for data class<select name="geo_class">${classes}</select></label></div>
      <div data-kind="data-loss" class="as-form-grid"><label>Count by<select name="by_dl">${options(["actor", "ip"], pr.by ?? "actor")}</select></label><label>Window (seconds)<select name="dl_window">${options(DL_WINDOWS, pr.window_seconds ?? 86400)}</select></label><label>Most records<input type="number" name="max_records" value="${esc(pr.max_records ?? "")}"></label><label>Most bytes<input type="number" name="max_bytes" value="${esc(pr.max_bytes ?? "")}"></label><label>Data class<select name="dl_class">${classes}</select></label><p class="hint" style="grid-column:1/-1">Counts what leaves in responses, so it needs an enforcement point that sees responses (a gateway or sidecar). No web application firewall rule is generated for it.</p></div>
      <div data-kind="custom-signature" class="as-form-grid"><label>Inspect<select name="target">${options(["header", "query", "body", "uri_path"], pr.target ?? "header")}</select></label><label>Header name (for a header)<input type="text" name="header_name" value="${esc(pr.header_name || "")}"></label><label>Match<select name="match">${options(["contains", "exact", "starts_with", "regex"], pr.match ?? "contains")}</select></label><label>Pattern<input type="text" name="pattern" value="${esc(pr.pattern || "")}" maxlength="400"></label></div>
      <label>Description<input type="text" name="description" value="${esc(x.description || "")}"></label></form>`;
  }
  function formValues(form, fixedKind) {
    const v = {}; new FormData(form).forEach((val, k) => { v[k] = val; });
    v.enabled = form.elements.enabled.checked; v.kind = fixedKind || v.kind; return v;
  }
  async function policyDialog(meta, p) {
    const sync = (e) => { const f = document.querySelector("#pol-form"); if (!f || !e.target.closest("#pol-form")) return; const kind = p ? p.kind : f.elements.kind.value; f.querySelectorAll("[data-kind]").forEach((el) => { el.hidden = el.dataset.kind !== kind; }); };
    document.addEventListener("change", sync);
    setTimeout(() => sync({ target: document.querySelector("#pol-form") || document.body }), 60);
    const body = await modal({
      title: p ? `Edit policy: ${p.name}` : "New protection policy", confirmLabel: "Save", wide: true,
      description: "Policies describe what to enforce; Quanta never changes your WAF or gateway. A blocking policy can only be sent after a different administrator approves that version, and any edit voids the approval.",
      body: policyFormHtml(meta, p),
      validate: (d) => { const f = d.querySelector("#pol-form"); const err = policyProblems(policyFormBody(formValues(f, p ? p.kind : null), p ? p.kind : f.elements.kind.value)); return err[0] || ""; },
      collect: (d) => { const f = d.querySelector("#pol-form"); const kind = p ? p.kind : f.elements.kind.value; return policyFormBody(formValues(f, kind), kind); },
    });
    document.removeEventListener("change", sync);
    if (!body) return;
    await guard(async () => { if (p) await api.apiSecPolicyUpdate(p.id, body); else await api.apiSecPolicyAdd(body); toast("Policy saved.", { tone: "good" }); await refreshAll(); });
  }
  async function policies() {
    const d = await api.apiSecPolicies();
    bodyHtml(`<div class="as-panel"><div class="as-panel-head"><h3>Protection policies</h3>${admin ? '<button type="button" class="ui-btn sx-btn-sm" id="new-pol">New policy</button>' : ""}</div>
      <p class="as-note" style="margin:0">${esc(d.note)} New policies start in monitor mode. A blocking policy can only be sent after a different administrator approves that version, and any edit voids the approval. Connect the endpoint on the Connections page (type: API protection policy endpoint).</p></div>
      ${d.policies.length ? d.policies.map((p) => `<article class="as-panel as-policy" aria-label="${esc(p.name)}"><div class="as-panel-head"><h3>${esc(p.name)} ${p.enabled ? "" : badge("neutral", "disabled")}</h3><span class="as-row">${badge(p.mode === "block" ? "critical" : "good", p.mode)} ${badge("neutral", `v${p.version}`)} ${badge(PUSH_TONE[p.push_state] || "neutral", p.push_state)}</span></div>
        <p class="as-note" style="margin:0">${esc(policyKindLabel(d.meta, p.kind))} &middot; applies to ${esc(policyScopeText(p))}${p.description ? ` &middot; ${esc(p.description)}` : ""}</p>${stepsHtml(policyWorkflow(p))}
        <div class="as-row">${admin ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-act="edit" data-id="${p.id}">Edit</button>${p.mode === "block" && !p.approved ? `<button type="button" class="ui-btn sx-btn-sm" data-act="approve" data-id="${p.id}">Approve this version</button>` : ""}` : ""}
          <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-act="art" data-id="${p.id}">Rules to review</button>${admin ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-act="push" data-id="${p.id}"${p.mode === "block" && !p.approved ? " disabled title=\"Approve this version first\"" : ""}>Send to my endpoint</button>` : ""}
          <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-act="hist" data-id="${p.id}">History</button>${admin ? `<span class="as-spacer"></span><button type="button" class="as-link as-link-danger" data-act="del" data-id="${p.id}">Delete</button>` : ""}</div></article>`).join("") : `<div class="as-panel">${emptyState({ title: "No protection policies yet", body: admin ? "Start with a rate limit or a malicious-source list in monitor mode, then promote it once you trust it. Caller investigations can draft one for you." : "An administrator creates policies.", iconName: "api" })}</div>`}
      ${panel("Audit trail", d.log.events.length ? `<div class="as-scroll"><table class="data-table"><thead><tr><th>When</th><th>Policy</th><th>Action</th><th>By</th><th>Detail</th></tr></thead><tbody>${d.log.events.slice(0, 40).map((e) => `<tr><td>${esc(e.at)}</td><td>${esc(e.policy_name)} v${e.version ?? ""}</td><td>${esc(e.action)}</td><td>${esc(e.actor || "")}</td><td class="wrap-cell">${esc(JSON.stringify(e.detail || {}))}</td></tr>`).join("")}</tbody></table></div>` : '<p class="as-note">Nothing yet.</p>', { sub: "Every change, approval, send and reported edge result." })}
      ${panel("Sends", d.log.pushes.length ? `<div class="as-scroll"><table class="data-table"><thead><tr><th>When</th><th>Policy</th><th>Mode</th><th>Status</th><th>Endpoint answered</th><th>Edge result by</th><th>Detail</th></tr></thead><tbody>${d.log.pushes.slice(0, 30).map((x) => `<tr><td>${esc(x.sent_at)}</td><td>${esc(x.policy_name)} v${x.version}</td><td>${esc(x.mode)}</td><td>${esc(x.status)}</td><td>${x.http_status ?? ""}</td><td>${esc(x.reported_by || "")}</td><td class="wrap-cell">${esc(x.message || "")}</td></tr>`).join("")}</tbody></table></div>` : '<p class="as-note">Nothing sent yet.</p>')}
      <p class="as-note">Your automation can report the edge result with <code>POST /api/inbound/api-policy-status</code> (API key with the api:write scope): {"push_id": N, "status": "applied" or "rejected", "detail": "..."}. Each result raises an alert on the notification webhook and by email (set QUANTA_ALERT_EMAIL and SMTP).</p>`);
    const np = $("#new-pol"); if (np) np.addEventListener("click", () => policyDialog(d.meta, null));
    container.querySelectorAll("[data-act]").forEach((b) => b.addEventListener("click", () => guard(async () => {
      const id = Number(b.dataset.id); const p = d.policies.find((x) => x.id === id); const act = b.dataset.act;
      if (act === "edit") { S.busy = false; await policyDialog(d.meta, p); return; }
      if (act === "approve") { const ok = await ask({ title: `Approve ${p.name}, version ${p.version}?`, confirmLabel: "Approve", description: "A different administrator from the one who wrote it must approve a blocking policy. Any edit voids the approval.", body: `<p class="as-note">${esc(policyScopeText(p))}</p>` }); if (!ok) return; await api.apiSecPolicyApprove(id); toast("Approved this version.", { tone: "good" }); await refreshAll(); return; }
      if (act === "del") { const ok = await ask({ title: `Delete ${p.name}?`, danger: true, confirmLabel: "Delete", description: "Nothing already applied at your edge is changed.", body: "" }); if (!ok) return; await api.apiSecPolicyDelete(id); toast("Policy deleted.", { tone: "good" }); await refreshAll(); return; }
      if (act === "art") { await artifactDrawer(p, d.meta); return; }
      if (act === "hist") { const h = await api.apiSecPolicyHistory(id); openDrawer({ title: `History: ${p.name}`, width: 560, html: h.events.length ? `<ol class="mx-timeline">${h.events.map((e) => `<li><span class="mx-when">${esc(e.at)}</span> <strong>${esc(e.action)}</strong> by ${esc(e.actor || "")}<br><span class="ui-muted">${esc(JSON.stringify(e.detail || {}))}</span></li>`).join("")}</ol>` : '<p class="as-note">No events.</p>' }); return; }
      if (act === "push") {
        const dry = await api.apiSecPolicyPush(id, {});
        if (!dry.preview_only) return;
        const ok = await ask({ title: `Send ${p.name} to your endpoint?`, confirmLabel: "Send", wide: true, description: "This is a dry run: nothing has been sent. Sending posts a signed request to your own endpoint. Your automation decides whether to apply it; Quanta changes nothing at your edge.", body: `<dl class="mx-facts"><div class="mx-fact"><dt>Endpoint</dt><dd>${esc(dry.connection || "(connected endpoint)")}</dd></div><div class="mx-fact"><dt>Policy</dt><dd>${esc(p.name)}, version ${p.version}, ${esc(p.mode)} mode</dd></div></dl><p>${esc(dry.message)}</p>` });
        if (!ok) return;
        const r = await api.apiSecPolicyPush(id, { confirm: true });
        toast(r.push.status === "sent" ? "Sent. Your automation decides whether to apply it." : `Not delivered: ${r.push.message}`, { tone: r.push.status === "sent" ? "good" : "bad", ms: 8000 }); await refreshAll();
      }
    })));
  }
  async function artifactDrawer(p, meta) {
    const targets = Object.entries(meta.targets);
    const first = await api.apiSecPolicyArtifact(p.id, targets[0][0]);
    const paint = (a) => `${a.supported ? codeBlock(JSON.stringify(a.artifact, null, 2), { label: "Copy rules" }) : '<div class="mx-callout mx-callout-warn">No rule can be generated for this target.</div>'}<ul class="mx-list">${a.notes.map((n) => `<li>${esc(n)}</li>`).join("")}</ul>`;
    const dr = openDrawer({ title: `Rules to review: ${p.name}`, width: 640, html: `<p class="as-note">For review only. Quanta never applies these.</p><p><select id="art-target" class="sx-field" aria-label="Target">${targets.map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join("")}</select></p><div id="art-out">${paint(first)}</div>` });
    wireCopy(dr.body, copyText);
    dr.body.querySelector("#art-target").addEventListener("change", (e) => guard(async () => { dr.body.querySelector("#art-out").innerHTML = paint(await api.apiSecPolicyArtifact(p.id, e.target.value)); }));
  }

  // ---------------------------------------------------------------- metrics
  async function metricsTab() {
    const d = await api.apiSecMetrics(S.mdays, ""); const t = d.total;
    bodyHtml(`<div class="as-tools"><label>Period <select id="m-days" class="sx-field" aria-label="Days">${[7, 14, 30, 90].map((x) => `<option${x === S.mdays ? " selected" : ""} value="${x}">${x} days</option>`).join("")}</select></label></div>
      ${t ? `<div class="sx-kpis mx-kpis">${[["Calls", nf(t.calls)], ["Error rate", pctText(t.error_rate)], ["Average latency", t.avg_latency_ms === null ? "n/a" : `${t.avg_latency_ms} ms`], ["Bytes returned", bytesText(t.bytes_out)], ["Security events", nf(t.security_events)]].map(([l, v]) => `<div class="sx-kpi-cell">${kpiTile({ label: l, value: v })}</div>`).join("")}</div>` : `<div class="as-panel">${emptyState({ title: "No traffic metrics yet", body: "Import an access-log export, or have your log shipper push records.", actionLabel: "Open Import", actionHref: "/api-security?tab=import", iconName: "api" })}</div>`}
      ${d.moved.length ? `<div class="mx-callout mx-callout-warn">${d.moved.length} endpoint(s) moved compared with the previous window: ${d.moved.slice(0, 6).map((m) => `${esc(`${m.method} ${m.template}`)} (${m.flags.map((f) => `${esc(f.metric)} ${esc(f.change)}`).join(", ")})`).join("; ")}</div>` : ""}<div id="m-table"></div><p class="as-note">${esc(d.definition)}</p>`);
    $("#m-days").addEventListener("change", (e) => { S.mdays = Number(e.target.value); metricsTab().catch(fail); });
    if (d.endpoints.length) selectableTable($("#m-table"), { columns: [
      { key: "ep", label: "Endpoint", width: 260, render: (e) => `<strong>${esc(e.method)}</strong> <span class="as-mono">${esc(e.template)}</span><span class="mx-sub">${esc(e.service)}</span>`, csv: (e) => `${e.method} ${e.template}` },
      { key: "calls", label: "Calls", width: 80, align: "right", render: (e) => nf(e.calls), csv: (e) => e.calls }, { key: "errors", label: "Errors", width: 80, align: "right", render: (e) => nf(e.errors), csv: (e) => e.errors }, { key: "rate", label: "Error rate", width: 90, align: "right", render: (e) => pctText(e.error_rate), csv: (e) => e.error_rate },
      { key: "avg", label: "Avg latency", width: 100, align: "right", render: (e) => (e.avg_latency_ms === null ? "n/a" : `${e.avg_latency_ms} ms`), csv: (e) => e.avg_latency_ms }, { key: "max", label: "Max latency", width: 100, align: "right", hidden: true, render: (e) => (e.max_latency_ms === null ? "n/a" : `${e.max_latency_ms} ms`), csv: (e) => e.max_latency_ms },
      { key: "bin", label: "Bytes in", width: 90, align: "right", hidden: true, render: (e) => bytesText(e.bytes_in), csv: (e) => e.bytes_in }, { key: "bout", label: "Bytes out", width: 90, align: "right", render: (e) => bytesText(e.bytes_out), csv: (e) => e.bytes_out },
      { key: "act", label: "Distinct callers", width: 100, align: "right", render: (e) => e.distinct_actors, csv: (e) => e.distinct_actors }, { key: "sec", label: "Security events", width: 100, align: "right", render: (e) => e.security_events, csv: (e) => e.security_events },
    ], rows: d.endpoints, rowKey: (e) => `${e.service}${e.method}${e.template}`, caption: "Endpoint metrics", csvName: "quanta-api-metrics", rowHeight: 52, storageKey: "api-metrics" });
  }

  // ---------------------------------------------------------------- import
  async function importTab() {
    const services = S.overview.services;
    bodyHtml(`<div class="as-grid2"><div style="display:grid;gap:12px">
      ${admin ? panel("1. Load an OpenAPI or Swagger specification", `<form id="spec-form" class="as-form"><div class="as-form-grid"><label>Service name<input type="text" name="service" placeholder="shop-api (default: from the spec title)"></label><label>File<input type="file" name="file" accept=".json,.yaml,.yml,.txt"></label></div><label>Or paste it<textarea name="content" rows="5" placeholder="openapi: 3.0.0 ..."></textarea></label><div><button type="submit" class="ui-btn sx-btn-sm">Import specification</button></div></form>
        <form id="fetch-form" class="as-form" style="margin-top:12px"><div class="as-form-grid"><label>Or fetch it from a URL<input type="text" name="url" placeholder="https://specs.example.com/shop/openapi.yaml"></label><label>Service name<input type="text" name="service"></label></div><div class="as-row"><button type="submit" class="ui-btn ui-btn-ghost sx-btn-sm">Fetch specification</button><span class="as-note">Quanta's server makes this request, so you are asked to confirm. Redirects are not followed.</span></div></form><div id="spec-result"></div>`) : panel("1. Specifications", `<p class="as-note">An administrator loads specifications.</p>`)}
      ${admin ? panel("2. Import an access-log export", `<p class="as-note" style="margin:0 0 6px">From your API gateway, load balancer, WAF or proxy. JSON lines, a JSON array, common or combined log format, or CSV with a header row. Query-string values, bodies and tokens are never kept.</p><form id="log-form" class="as-form"><div class="as-form-grid"><label>Service name (for records that carry no host)<input type="text" name="service"></label><label>Format<select name="format"><option value="">Detect</option><option>jsonl</option><option>json</option><option>clf</option><option>csv</option></select></label><label>File<input type="file" name="file"></label></div><label>Or paste<textarea name="content" rows="4"></textarea></label><div><button type="submit" class="ui-btn sx-btn-sm">Import records</button></div></form><div id="log-result"></div>`) : ""}</div>
      <div style="display:grid;gap:12px;align-content:start">
      ${panel("3. Or have your log shipper push them", codeBlock(`curl -sS -X POST "$QUANTA_URL/api/ingest/api-traffic" -H "Authorization: Bearer $QUANTA_API_KEY" -H "Content-Type: application/json" \\\n  -d '{"service":"shop-api","records":[{"method":"GET","path":"/v1/users/42","status":200,"latency_ms":12,"bytes_out":512,"actor":"u-17","client_ip":"203.0.113.9","auth":"bearer"}]}'`, { label: "Copy command" }) + `<p class="as-note">Create the key on the Connections page with the api:write scope. The same key uploads specifications from a pipeline (<code>POST /api/ingest/openapi?service=...</code>). See docs/INTEGRATION_API.md.</p>`)}
      ${panel("4. Drift and a specification generated from traffic", `<div class="as-form"><label>Service<select id="drift-service" class="as-field">${services.length ? services.map((x) => `<option>${esc(x)}</option>`).join("") : "<option value=''>(no services yet)</option>"}</select></label><div class="as-row"><button type="button" id="drift-go" class="ui-btn ui-btn-ghost sx-btn-sm">Show drift against traffic</button><button type="button" id="gen-go" class="ui-btn ui-btn-ghost sx-btn-sm">Download generated specification</button></div></div><div id="drift-out"></div>`)}</div></div>`);
    wireCopy($("#as-body"), copyText);
    const showSpec = (r) => { $("#spec-result").innerHTML = `<div class="mx-callout" style="margin-top:10px">${esc(r.service)}: ${r.operations} operations (${r.added} new, ${r.updated} updated${r.removed_from_spec ? `, ${r.removed_from_spec} no longer in the spec` : ""}). ${r.drift.shadow.length} shadow endpoint(s) seen in traffic, ${r.drift.documented_never_seen.length} documented but never seen.${r.plain_http_servers.length ? ` The spec lists a plain-HTTP server: ${esc(r.plain_http_servers.join(", "))}` : ""}</div>`; };
    const sf = $("#spec-form");
    if (sf) sf.addEventListener("submit", (e) => { e.preventDefault(); guard(async () => { const text = (await readFileText(sf.file)) || sf.content.value; if (!text.trim()) throw new Error("Choose a file or paste a specification"); showSpec(await api.apiSecSpecUpload({ content: text, service: sf.service.value || null })); toast("Specification imported.", { tone: "good" }); await loadOverview(); paintKpis(); paintTabs(); S.endpoints = null; S.findings = null; }); });
    const ff = $("#fetch-form");
    if (ff) ff.addEventListener("submit", (e) => { e.preventDefault(); guard(async () => {
      const body = { url: ff.url.value.trim(), service: ff.service.value || null };
      const dry = await api.apiSecSpecFetch(body);
      if (!dry.preview_only) { showSpec(dry); return; }
      const ok = await ask({ title: "Fetch this specification?", confirmLabel: "Fetch it", description: "Quanta's server will make this request.", body: `<p>${esc(dry.message)}</p><p class="as-mono">${esc(dry.url)}</p>` });
      if (!ok) return;
      showSpec(await api.apiSecSpecFetch({ ...body, confirm: true })); toast("Specification fetched.", { tone: "good" }); await loadOverview(); paintKpis(); paintTabs(); S.endpoints = null; S.findings = null;
    }); });
    const lf = $("#log-form");
    if (lf) lf.addEventListener("submit", (e) => { e.preventDefault(); guard(async () => {
      const text = (await readFileText(lf.file)) || lf.content.value; if (!text.trim()) throw new Error("Choose a file or paste records");
      const r = await api.apiSecImportLogs(lf.service.value, lf.format.value, text);
      $("#log-result").innerHTML = `<div class="mx-callout" style="margin-top:10px">${nf(r.records)} records read (${nf(r.read.skipped)} skipped, format ${esc(r.read.format)}): ${r.endpoints} endpoint(s), ${r.new_endpoints} new. ${Object.entries(r.drift).map(([s, x]) => `${esc(s)}: ${x.shadow.length} shadow`).join("; ")}</div>`;
      toast("Records imported.", { tone: "good" }); await loadOverview(); paintKpis(); paintTabs(); S.endpoints = null; S.findings = null;
    }); });
    $("#drift-go").addEventListener("click", () => guard(async () => {
      const s = $("#drift-service").value; if (!s) { toast("No service yet. Import a specification or logs first.", { tone: "warn" }); return; }
      const dr = await api.apiSecDrift(s);
      const t = (rows, cols) => (rows.length ? `<div class="as-scroll"><table class="data-table"><thead><tr>${cols.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>` : '<p class="as-note">None.</p>');
      $("#drift-out").innerHTML = `${dr.note ? `<div class="mx-callout">${esc(dr.note)}</div>` : ""}<p>${dr.documented} documented, ${dr.observed} observed.</p><h4>Shadow (in traffic, not in the spec)</h4>${t(dr.shadow.map((x) => `<tr><td>${esc(x.method)} ${esc(x.template)}</td><td>${nf(x.calls)}</td><td>${esc(x.last_seen)}</td></tr>`), ["Endpoint", "Calls", "Last seen"])}<h4>Documented but never seen</h4>${t(dr.documented_never_seen.map((x) => `<tr><td>${esc(x.method)} ${esc(x.template)}</td></tr>`), ["Endpoint"])}`;
    }));
    $("#gen-go").addEventListener("click", () => guard(async () => { const s = $("#drift-service").value; if (!s) return; downloadText(`${s}-observed.openapi.json`, JSON.stringify(await api.apiSecGeneratedSpec(s), null, 2), "application/json"); }));
  }

  // ---------------------------------------------------------------- CI and rollout
  async function ciTab() {
    const [t, r] = await Promise.all([api.apiSecCiTemplates(), api.apiSecRollout(S.track)]);
    S.track = r.track; const ro = rolloutProgress(r);
    bodyHtml(`<div class="as-grid2"><div style="display:grid;gap:12px">
      ${panel("Shift left: API tests in the pipeline", `<p class="as-note" style="margin:0 0 8px">Your pipeline runs an API security tester against a staging deployment and posts the results to <code>POST /api/ingest/api-test-results</code> with an API key (scope api:write). The response carries <code>gate.passed</code>; the job fails when it is false. Failures become findings in the queue and a passing run counts as evidence for the DevSecOps control "APIs are tested against the OWASP API Security Top 10". Gate: fail on <strong>${esc(t.gate.fail_on)}</strong> or above (override with <code>?fail_on=</code>; use <code>?report_only=true</code> to start without blocking). A SARIF file can go to <code>/api/ingest/sarif?scan_type=dast</code> instead. ${esc(t.note)}</p>
        <label class="as-form">Template<select id="tpl" class="as-field" aria-label="CI template">${Object.keys(t.templates).map((k) => `<option>${esc(k)}</option>`).join("")}</select></label><div id="tpl-out">${codeBlock(t.templates["github-actions"] || Object.values(t.templates)[0], { label: "Copy template" })}</div>`)}
      ${panel("Maturity journey", `<div class="as-chiprow">${r.maturity.map((m) => badge(m.reached ? "good" : "neutral", `${m.reached ? "✓ " : ""}${m.title}${m.observed ? "" : " (not measured)"}`)).join("")}</div>`)}
      ${panel("Who does what", `<div class="as-scroll"><table class="data-table"><thead><tr><th>Team</th><th>Uses</th><th>In Quanta</th></tr></thead><tbody>${r.roles.map((x) => `<tr><td>${esc(x.role)}</td><td class="wrap-cell">${esc(x.uses)}</td><td class="wrap-cell">${esc(x.quanta)}</td></tr>`).join("")}</tbody></table></div><p class="as-note">${esc(r.sso_note)}</p>`)}</div>
      <div style="display:grid;gap:12px;align-content:start">${panel("Onboarding and rollout", `<label class="as-form"><span class="hint">Track</span><select id="track" class="as-field" aria-label="Rollout track">${r.tracks.map((x) => `<option value="${esc(x.id)}"${x.id === r.track ? " selected" : ""}>${esc(x.title)}</option>`).join("")}</select></label><p class="as-note">${esc((r.tracks.find((x) => x.id === r.track) || {}).note || "")}</p>
        <p><strong>${ro.done} of ${ro.total}</strong> steps done ${meter(ro.pct / 100, { tone: ro.pct > 66 ? "" : "warn", label: `${ro.pct}% done` })}</p><p class="as-note">Steps marked observed are ticked from data; stated steps are ticked by an administrator.</p>
        ${r.phases.map((ph) => `<h4 style="margin:10px 0 4px">${esc(ph.phase)} <span class="ui-muted">(${ph.done}/${ph.total})</span></h4><ul style="list-style:none;margin:0;padding:0;display:grid;gap:6px">${ph.items.map((i) => `<li style="display:grid;grid-template-columns:24px 1fr;gap:6px">${i.basis === "stated" && admin ? `<input type="checkbox" data-step="${esc(i.id)}"${i.done ? " checked" : ""} aria-label="${esc(i.title)}">` : `<span aria-hidden="true">${i.done ? "✓" : "○"}</span>`}<span><strong>${esc(i.title)}</strong> <span class="as-badge neutral">${esc(i.basis)}</span><br><span class="ui-muted">${esc(i.detail)}</span>${i.note ? `<br><span class="as-note">${esc(i.note)}${i.set_by ? ` (${esc(i.set_by)})` : ""}</span>` : ""}</span></li>`).join("")}</ul>`).join("")}`)}</div></div>`);
    wireCopy($("#as-body"), copyText);
    $("#tpl").addEventListener("change", (e) => { $("#tpl-out").innerHTML = codeBlock(t.templates[e.target.value], { label: "Copy template" }); });
    $("#track").addEventListener("change", (e) => { S.track = e.target.value; ciTab().catch(fail); });
    container.querySelectorAll("[data-step]").forEach((c) => c.addEventListener("change", () => guard(async () => {
      let note = "";
      if (c.checked) { const r2 = await modal({ title: "Add a note (optional)", confirmLabel: "Tick it", description: "A note for whoever reads the checklist later.", body: `<label>Note<input type="text" id="n-note" maxlength="300" autofocus></label>`, collect: (d) => d.querySelector("#n-note").value.trim() }); if (r2 === null) { c.checked = false; return; } note = r2; }
      await api.apiSecRolloutSet(c.dataset.step, { done: c.checked, note }); await loadOverview(); paintKpis(); ciTab().catch(fail);
    })));
  }

  const views = { overview, inventory, findings, policies, data: dataTab, callers, metrics: metricsTab, import: importTab, ci: ciTab };
  async function refreshAll() { await loadOverview(); S.endpoints = null; S.findings = null; if (!alive) return; paintKpis(); paintTabs(); await show(); }

  try { await loadOverview(); } catch (e) { $("#as-body").innerHTML = `<div class="as-panel">${emptyState({ title: "API security could not be loaded", body: e.message || "Try again in a moment.", iconName: "risk" })}</div>`; return; }
  paintKpis(); paintTabs(); await show();
  autoRefresh(async () => { if (S.busy || document.querySelector(".sx-modal-root,.ui-drawer-root")) return; if (["overview", "inventory", "findings", "metrics"].includes(S.tab)) { try { await loadOverview(); S.endpoints = null; S.findings = null; paintKpis(); paintTabs(); if (S.tab !== "inventory" || !S.table) await show(); } catch { /* the next tick retries */ } } }, { every: 60000, onMode: setLive });
  pageActions([{ label: "API security: open the inventory", icon: "api", run: () => go("inventory") }, { label: "API security: open the findings", icon: "api", run: () => go("findings") }, { label: "API security: import specifications or logs", icon: "api", run: () => go("import") }, { label: "API security: protection policies", icon: "api", run: () => go("policies") }]);
  void icon; void copyButton; void sevBadge;
}
