// Firewall Rules, rebuilt. Rules are read from your exports (CSV, JSON, PAN-OS XML or FortiGate policy text): what is overly broad, unused, shadowed or exposed to the internet, who must re-confirm
// each rule, and access requests checked against the rules before anyone reviews them. Quanta never changes a firewall: a person's decision is recorded here and whoever manages the firewall
// makes the change. Tabs keep it short, findings and recertification are virtualised tables with detail drawers, recertification and request decisions are dialogs (no browser prompts) that
// show the result at once and put it back if the server refuses, and a new request is a drawer form that checks itself before it is sent.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, severityChip, emptyState, toast, onCleanup, openDrawer } from "../ui.js";
import { selectableTable, kpiStrip, tabBar, wireTabBar, pageActions, replaceSearch, stackedBar, meter } from "../mxKit.js";
import { head, ageAndLive, stampAge, selectField, searchField, loading, barList, wireFacets, syncFacetControls, historyTiles, paintChips, refreshing, confirmDialog, decisionDialog, callout } from "../infraKit.js";
import { FW_SPEC, FW_SEVERITIES, parseFacets, facetsToSearch, filterFwFindings, filterRecert, filterRequests, fwSeverityMix, deviceTone, validateRecert, validateFwRequest, validateRejection, splitList, portLeaders, sortBy, num } from "../infraLogic.js";

export const title = "Firewall Rules";
const NOTE = "Firewall rules read from your exports: what is overly broad, unused, shadowed or exposed to the internet, who must re-confirm each rule, and access requests checked against the rules before anyone reviews them. Quanta never changes a firewall.";
const RECERT = { current: "good", "due-soon": "warn", overdue: "critical", "removal-requested": "high", "change-requested": "high" };
const REQ = { submitted: "warn", approved: "good", rejected: "critical", implemented: "good", withdrawn: "neutral" };
const RISK = { low: "good", medium: "warn", high: "critical" };
const VERDICT = { "already-allowed": ["good", "Already allowed"], "blocked-by-rule": ["critical", "Blocked by a deny rule"], "needs-new-rule": ["warn", "Needs a new rule"] };
const SEV_COLOR = { Critical: "var(--sx-crit)", High: "var(--sx-high)", Medium: "var(--sx-med)", Low: "var(--sx-low)" };
const AFTER = { keep: "current", modify: "change-requested", remove: "removal-requested" };

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  let admin = false;
  try { admin = ((await api.authMe()).user || {}).role === "admin"; } catch { admin = false; }
  const TABS = admin ? [["overview", "Overview"], ["findings", "Findings"], ["recert", "Recertification"], ["requests", "Access requests"], ["import", "Import rules"]] : [["requests", "Access requests"]];
  const S = { f: parseFacets(window.location.search, FW_SPEC), data: null, reqs: [], loadedAt: 0, loading: false, busy: 0, table: null };
  if (!TABS.some(([k]) => k === S.f.tab)) S.f.tab = TABS[0][0];
  const labels = { q: "Search", sev: "Severity", dev: "Device", state: "State", status: "Status" };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Firewall rules", sub: NOTE, rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="fw-tabs"></div><div id="fw-body">${loading(4)}</div></div>`;
  const body = () => $("#fw-body");
  const urlNow = () => replaceSearch(facetsToSearch(S.f, { ...FW_SPEC, sort: { def: "" }, dir: { def: "desc" } }, {}));
  const fail = (e) => { if (alive) body().innerHTML = emptyState({ title: e.status === 403 ? "This tab is for administrators" : "This could not be loaded", body: e.message, iconName: "risk" }); };
  async function loadOverview() { S.data = await api.firewallOverview(); S.loadedAt = Date.now(); }
  async function loadRequests() { S.reqs = (await api.firewallRequests()).requests; S.loadedAt = Date.now(); }
  const noRules = () => (S.data && !S.data.summary.rules ? callout("No firewall rules are held yet. Use the Import rules tab to load a CSV, JSON, PAN-OS XML or FortiGate policy export. Findings, exposure and recertification fill in from it.", true) : "");
  const goTab = (id, patch = {}) => { S.f.tab = id; S.f.q = ""; S.f.sev = ""; S.f.state = ""; S.f.status = ""; S.f.dev = ""; Object.assign(S.f, patch); S.table = null; urlNow(); return show(); };

  // ---------------------------------------------------------------- overview
  async function overview() {
    await loadOverview(); if (!alive) return;
    const d = S.data; const s = d.summary; const e = d.exposure; const mix = fwSeverityMix(d.findings);
    const t = historyTiles("quanta.firewall.history", { rules: s.rules, crit: s.by_severity.Critical, risky: e.risky_exposed, overdue: d.recert.counts.overdue, findings: s.findings });
    body().innerHTML = `${noRules()}<div id="fw-kpis" class="sx-kpis mx-kpis"></div>
      <div class="mx-split"><section class="mx-card"><h3 class="mx-h3" style="margin:0">Devices</h3><div id="fw-devices"></div></section>
        <section class="mx-card"><h3 class="mx-h3" style="margin:0">Findings by severity</h3>${stackedBar(FW_SEVERITIES.map((k) => ({ value: mix[k], label: k, color: SEV_COLOR[k] })), { label: "Firewall findings by severity", height: 14 })}<div class="if-legend">${FW_SEVERITIES.map((k) => `<button type="button" class="if-link" data-sevgo="${k}">${k}: ${mix[k]}</button>`).join("")}</div>
          <h3 class="mx-h3">Access requests</h3><p>${d.requests.total} in total. Median ${d.requests.median_hours_to_decision ?? "n/a"} hours to a decision and ${d.requests.median_hours_to_implemented ?? "n/a"} hours to done. ${d.requests.already_allowed} were already allowed, ${d.requests.auto_approvable} could have been approved without review.</p></section></div>
      <section class="mx-card"><h3 class="mx-h3" style="margin:0">What the internet can reach</h3><p class="ui-muted mx-sub">Ports opened by enabled allow rules with an any source on an internet-facing zone. Zones are matched by words like untrust, wan, internet and outside. Red marks management or database ports.</p>
        ${e.ports.length ? barList(portLeaders(e.ports).map((p) => ({ value: String(p.port), label: `${p.port}${p.name ? ` (${p.name})` : ""}`, count: p.rules.length, sub: `${p.rules.slice(0, 3).map((r) => `${r.rule} on ${r.device}`).join("; ")}${p.rules.length > 3 ? ` and ${p.rules.length - 3} more` : ""}${p.all_unused ? " (no recent hits)" : ""}`, color: p.risky ? "var(--sx-crit)" : "var(--brand-accent)" })), { facet: "port", label: "Internet-reachable ports by rule count", empty: "Nothing is open to the internet." }) : '<p class="ui-muted">No port is opened to the internet by an enabled allow rule.</p>'}
        ${e.wide_open_rules.length ? callout(`Open on every port to the internet: ${e.wide_open_rules.map((r) => `${escapeHtml(r.rule)} (${escapeHtml(r.device)})`).join(", ")}`, true) : ""}</section>`;
    kpiStrip($("#fw-kpis"), [
      t("rules", "Rules held", s.rules, { filterable: false, goodWhen: "up" }), t("crit", "Critical findings", s.by_severity.Critical, { tone: s.by_severity.Critical ? "danger" : "good" }),
      t("risky", "Risky ports open to the internet", e.risky_exposed, { tone: e.risky_exposed ? "danger" : "good" }), t("overdue", "Rules overdue for recertification", d.recert.counts.overdue, { tone: d.recert.counts.overdue ? "danger" : "good" }),
      t("findings", "Findings in total", s.findings, { filterable: false }),
    ], (k) => { if (k === "crit") goTab("findings", { sev: "Critical" }); else if (k === "overdue") goTab("recert", { state: "overdue" }); });
    selectableTable($("#fw-devices"), { rows: s.devices, rowKey: (x) => x.device, caption: "Firewall devices", csvName: "quanta-firewall-devices", rowHeight: 50, maxHeight: 340, columns: [
      { key: "d", label: "Device", width: 170, csv: (x) => x.device, render: (x) => `<strong>${escapeHtml(x.device)}</strong>` }, { key: "r", label: "Rules", width: 70, align: "right", csv: (x) => x.rules, render: (x) => x.rules },
      { key: "e", label: "Enabled", width: 80, align: "right", csv: (x) => x.enabled, render: (x) => x.enabled }, { key: "a", label: "Allow", width: 70, align: "right", csv: (x) => x.allow, render: (x) => x.allow },
      { key: "s", label: "Risk score", width: 150, csv: (x) => x.score, render: (x) => `${chip(String(x.score), { tone: deviceTone(x.score) })} ${meter(Math.min(1, num(x.score) / 100), { label: `Risk score ${x.score}` })}` },
      { key: "x", label: "", width: 90, render: (x) => `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm if-danger" data-deldev="${escapeHtml(x.device)}" aria-label="Remove ${escapeHtml(x.device)} and its rules from Quanta">Remove</button>` },
    ], emptyHtml: emptyState({ title: "No devices yet", body: "Import a firewall's rules to see it here.", actionLabel: "Import rules", actionHref: "/firewall?tab=import", iconName: "infra" }) });
  }
  async function removeDevice(name) {
    if (!(await confirmDialog({ title: `Remove ${name} from Quanta?`, confirmLabel: "Remove", danger: true, body: "<p>Its rules, findings and recertification records leave Quanta. The firewall itself is not touched.</p>" }))) return;
    try { await api.firewallDeleteDevice(name); toast(`${name} removed.`, { tone: "good" }); await overview(); } catch (e) { toast(e.message, { tone: "bad", ms: 7000 }); }
  }

  // ---------------------------------------------------------------- findings
  async function findings() {
    if (!S.data) await loadOverview(); if (!alive) return;
    const d = S.data;
    body().innerHTML = `${noRules()}<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter findings">${searchField("q", S.f.q, "Rule, device, finding")}${selectField("sev", "Severity", [{ value: "", label: "Any" }, ...FW_SEVERITIES.map((x) => ({ value: x, label: x }))], S.f.sev)}${selectField("dev", "Device", [{ value: "", label: "All devices" }, ...d.devices.map((x) => ({ value: x, label: x }))], S.f.dev)}</div><div id="fw-chips"></div><p class="ui-muted mx-sub" id="fw-count" role="status" aria-live="polite"></p><div id="fw-table"></div>`;
    S.table = selectableTable($("#fw-table"), { rows: [], rowKey: (f) => f.id, caption: "Firewall findings", csvName: "quanta-firewall-findings", storageKey: "fw-findings", rowHeight: 74, maxHeight: 560, virtualAt: 120, onOpen: openFinding, columns: [
      { key: "s", label: "Severity", width: 110, csv: (f) => f.severity, render: (f) => `${severityChip(f.severity)}<div class="mx-sub">${escapeHtml(f.id)}</div>` },
      { key: "r", label: "Rule", width: 220, csv: (f) => `${f.device} ${f.rule}`, render: (f) => `<strong class="mx-clip">${escapeHtml(f.rule)}</strong><div class="mx-sub">${escapeHtml(f.device)} #${escapeHtml(String(f.position ?? ""))}</div>` },
      { key: "t", label: "Finding", width: 340, csv: (f) => `${f.title}: ${f.detail}`, render: (f) => `<strong class="mx-title">${escapeHtml(f.title)}</strong><div class="mx-sub">${escapeHtml(f.detail)}</div>` },
      { key: "w", label: "What to do", width: 340, csv: (f) => f.recommendation, render: (f) => `<span class="mx-title">${escapeHtml(f.recommendation)}</span>` },
    ], emptyHtml: emptyState({ title: d.findings.length ? "No finding matches" : "No firewall findings", body: d.findings.length ? "Loosen a filter or clear them all." : "Findings (any-any rules, internet-exposed risky ports, broad services, shadowed or unused rules) appear once rules are imported.", actionLabel: d.findings.length ? "" : "Import rules", actionHref: d.findings.length ? "" : "/firewall?tab=import", iconName: "approved" }) });
    syncFindings();
  }
  function syncFindings() {
    syncFacetControls(container, S); paintChips($("#fw-chips"), S, FW_SPEC, labels);
    const list = filterFwFindings(S.data.findings, S.f);
    $("#fw-count").textContent = `${list.length.toLocaleString()} of ${S.data.findings.length.toLocaleString()} findings`;
    S.table.setRows(list);
  }
  function openFinding(f) {
    openDrawer({ title: f.title, width: 520, html: `<div class="mx-drawer-meta">${severityChip(f.severity)}${chip(f.id, { tone: "neutral" })}${chip(f.device, { tone: "neutral" })}</div><dl class="mx-facts"><div class="mx-fact"><dt>Rule</dt><dd>${escapeHtml(f.rule)}</dd></div><div class="mx-fact"><dt>Position</dt><dd>${escapeHtml(String(f.position ?? "n/a"))}</dd></div></dl>
      <h3 class="mx-h3">What was found</h3><p>${escapeHtml(f.detail)}</p><h3 class="mx-h3">What to do</h3><p>${escapeHtml(f.recommendation)}</p><p class="ui-muted mx-sub">Quanta never changes a firewall. Make the change on the device, then re-import its rules to confirm.</p>` });
  }

  // ---------------------------------------------------------------- recertification
  async function recert() {
    if (!S.data) await loadOverview(); if (!alive) return;
    const r = S.data.recert;
    body().innerHTML = `<p class="ui-muted">Every enabled allow rule is re-confirmed by its owner every ${r.interval_days} days. A person's decision is recorded here; the change itself is made on the firewall by whoever manages it.</p><div id="fw-kpis" class="sx-kpis mx-kpis"></div>
      <div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter rules">${searchField("q", S.f.q, "Rule, owner, device")}${selectField("dev", "Device", [{ value: "", label: "All devices" }, ...S.data.devices.map((x) => ({ value: x, label: x }))], S.f.dev)}</div><div id="fw-chips"></div><p class="ui-muted mx-sub" id="fw-count" role="status" aria-live="polite"></p><div id="fw-table"></div>`;
    S.table = selectableTable($("#fw-table"), { rows: [], rowKey: (x) => `${x.device}|${x.key}`, caption: "Rules to recertify", csvName: "quanta-firewall-recertification", storageKey: "fw-recert", rowHeight: 62, maxHeight: 560, virtualAt: 120, columns: [
      { key: "r", label: "Rule", width: 260, csv: (x) => `${x.device} ${x.rule}`, render: (x) => `<strong class="mx-clip">${escapeHtml(x.rule)}</strong><div class="mx-sub">${escapeHtml(x.device)}</div>` },
      { key: "o", label: "Owner", width: 160, csv: (x) => x.owner || "", render: (x) => (x.owner ? escapeHtml(x.owner) : '<span class="mx-unowned">none</span>') },
      { key: "s", label: "State", width: 150, csv: (x) => x.state, render: (x) => chip(x.state.replace("-", " "), { tone: RECERT[x.state] || "neutral" }) }, { key: "d", label: "Due", width: 110, csv: (x) => x.due, render: (x) => escapeHtml(x.due || "") },
      { key: "l", label: "Last decision", width: 300, csv: (x) => (x.decision ? `${x.decision} by ${x.certified_by}` : ""), render: (x) => (x.decision ? `${escapeHtml(x.decision)} by ${escapeHtml(x.certified_by || "")}<div class="mx-sub">${escapeHtml(x.decision_note || "")}</div>` : '<span class="ui-muted">none yet</span>') },
      { key: "x", label: "", width: 100, render: (x) => `<button type="button" class="ui-btn sx-btn-sm" data-cert="${escapeHtml(`${x.device}|${x.key}`)}">Decide</button>` },
    ], emptyHtml: emptyState({ title: "No allow rules to recertify", body: "Enabled allow rules appear here once a firewall's rules are imported.", actionLabel: "Import rules", actionHref: "/firewall?tab=import", iconName: "approved" }) });
    syncRecert();
  }
  function syncRecert() {
    const r = S.data.recert;
    const t = historyTiles("quanta.firewall.recert", { overdue: r.counts.overdue, due: r.counts["due-soon"], current: r.counts.current });
    kpiStrip($("#fw-kpis"), Object.entries(r.counts).map(([k, v]) => t(k, k.replace("-", " "), v, { tone: k === "overdue" && v ? "danger" : k === "current" ? "good" : "", pressed: S.f.state === k, goodWhen: k === "current" ? "up" : "down" })), (k) => { S.f.state = S.f.state === k ? "" : k; urlNow(); syncRecert(); });
    syncFacetControls(container, S); paintChips($("#fw-chips"), S, FW_SPEC, labels);
    const list = filterRecert(r.rules, S.f);
    $("#fw-count").textContent = `${list.length.toLocaleString()} of ${r.rules.length.toLocaleString()} rules`;
    S.table.setRows(list);
  }
  async function decideRecert(id) {
    const x = S.data.recert.rules.find((y) => `${y.device}|${y.key}` === id); if (!x) return;
    const r = await decisionDialog({ title: `Recertify "${x.rule}"`, description: `${x.device}${x.owner ? `, owner ${x.owner}` : ""}. Keep it, change it, or remove it.`, choices: [{ value: "keep", label: "Keep", hint: "Still needed as it is." }, { value: "modify", label: "Modify", hint: "Needs a change; say what." }, { value: "remove", label: "Remove", hint: "No longer needed; say why." }], noteLabel: "Note (required unless you keep it)", validate: validateRecert });
    if (!r) return;
    const prev = { ...x };
    Object.assign(x, { state: AFTER[r.decision], decision: r.decision, decision_note: r.note, certified_by: "you" }); S.busy += 1; syncRecert();
    try { await api.firewallCertify({ device: prev.device, key: prev.key, decision: r.decision, note: r.note }); toast("Decision recorded.", { tone: "good", ms: 2500 }); await loadOverview(); if (alive && S.f.tab === "recert") syncRecert(); }
    catch (e) { Object.assign(x, prev); syncRecert(); toast(`Not recorded: ${e.message}. The rule is back as it was.`, { tone: "bad", ms: 7000 }); }
    finally { S.busy -= 1; }
  }

  // ---------------------------------------------------------------- access requests
  function reqCard(r) {
    const c = r.check; const v = VERDICT[c.verdict] || ["neutral", c.verdict];
    return `<article class="mx-card if-req" data-rid="${r.id}"><div class="mx-card-head"><span>${chip(r.status, { tone: REQ[r.status] || "neutral" })} ${chip(v[1], { tone: v[0] })} ${chip(`${c.risk} risk`, { tone: RISK[c.risk] || "neutral" })}${c.auto_approvable ? ` ${chip("could be approved without review", { tone: "good" })}` : ""}</span><span class="mx-sub">#${r.id} by ${escapeHtml(r.requester)} &middot; ${escapeHtml(String(r.created_at || "").slice(0, 16).replace("T", " "))}</span></div>
      <div class="if-flow"><strong>${c.asked.sources.map(escapeHtml).join(", ")}</strong><span class="if-arrow" aria-label="to">&rarr;</span><strong>${c.asked.destinations.map(escapeHtml).join(", ")}</strong> on ${c.asked.services.map(escapeHtml).join(", ")}${r.request.days ? ` for ${r.request.days} days` : " (no end date)"}</div>
      <p class="ui-muted">${escapeHtml(r.justification)}</p>${c.reasons.length ? `<ul class="mx-list">${c.reasons.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>` : ""}${c.path ? `<p class="ui-muted mx-sub">Path to the internet: ${c.path.map((p) => `${escapeHtml(p.asset)} ${escapeHtml(p.verdict)}`).join("; ")}</p>` : ""}
      ${r.decided_by ? `<p class="ui-muted mx-sub">Decided by ${escapeHtml(r.decided_by)}: ${escapeHtml(r.decision_note || "no note")}</p>` : ""}
      ${admin && (r.status === "submitted" || r.status === "approved") ? `<div class="mx-drawer-actions">${r.status === "submitted" ? `<button type="button" class="ui-btn sx-btn-sm" data-dec="${r.id}:approved">Approve</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-dec="${r.id}:rejected">Reject</button>` : `<button type="button" class="ui-btn sx-btn-sm" data-dec="${r.id}:implemented">Mark implemented on the firewall</button>`}</div>` : ""}</article>`;
  }
  async function requests() {
    await loadRequests(); if (!alive) return;
    if (admin && !S.data) { try { await loadOverview(); } catch { /* the list still works */ } }
    body().innerHTML = `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter requests">${searchField("q", S.f.q, "Addresses, services, reason")}${selectField("status", "Status", [{ value: "", label: "Any" }, ...["submitted", "approved", "rejected", "implemented", "withdrawn"].map((x) => ({ value: x, label: x }))], S.f.status)}<button type="button" class="ui-btn" id="fw-new">Ask for access</button></div><div id="fw-chips"></div>
      <p class="ui-muted mx-sub" id="fw-count" role="status" aria-live="polite"></p><div id="fw-reqs" class="mx-grid-cards"></div>`;
    syncRequests();
  }
  function syncRequests() {
    syncFacetControls(container, S); paintChips($("#fw-chips"), S, FW_SPEC, labels);
    const list = filterRequests(S.reqs, S.f);
    $("#fw-count").textContent = `${admin ? "All requests" : "Your requests"}: ${list.length} of ${S.reqs.length}`;
    $("#fw-reqs").innerHTML = list.length ? list.map(reqCard).join("") : `<div style="grid-column:1/-1">${emptyState({ title: S.reqs.length ? "No request matches" : "No access requests yet", body: S.reqs.length ? "Loosen a filter or clear them all." : "Say who needs to reach what. Quanta checks the request against the firewall rules it holds: already allowed, blocked by a deny rule, or a new rule is needed, and how risky it is.", iconName: "infra" })}</div>`;
  }
  function openNew() {
    const dr = openDrawer({ title: "Ask for access", width: 520, html: `<p class="ui-muted">Quanta checks the request against the rules it holds and tells you whether it is already allowed, blocked by a deny rule, or needs a new rule, and how risky it is.</p><form id="fw-form" class="if-form" novalidate>
      <label class="if-field if-wide"><span>From (addresses or networks, comma separated)</span><input class="sx-field" name="sources" placeholder="10.0.5.5, 10.0.6.0/24" autocomplete="off"></label><label class="if-field if-wide"><span>To</span><input class="sx-field" name="destinations" placeholder="10.1.1.9" autocomplete="off"></label>
      <label class="if-field if-wide"><span>Services</span><input class="sx-field" name="services" placeholder="tcp/9000, https" autocomplete="off"></label><label class="if-field"><span>Needed for (days, blank for no end date)</span><input class="sx-field" name="days" type="number" min="1" max="3650"></label>
      <label class="if-field"><span>From zone (optional)</span><input class="sx-field" name="src_zone" placeholder="trust" autocomplete="off"></label><label class="if-field"><span>To zone (optional)</span><input class="sx-field" name="dst_zone" placeholder="dmz" autocomplete="off"></label>
      <label class="if-field if-wide"><span>Why</span><textarea class="sx-field" name="justification" rows="3"></textarea></label><p class="sx-modal-error if-wide" id="fw-err" role="alert" hidden></p><div class="if-wide mx-drawer-actions"><button type="submit" class="ui-btn">Check and submit</button></div></form>` });
    dr.body.querySelector("#fw-form").addEventListener("submit", async (ev) => {
      ev.preventDefault(); const f = ev.target; const err = dr.body.querySelector("#fw-err");
      const bad = validateFwRequest({ sources: f.sources.value, destinations: f.destinations.value, services: f.services.value, justification: f.justification.value, days: f.days.value });
      if (bad) { err.textContent = bad; err.hidden = false; return; }
      err.hidden = true; f.querySelector("button[type=submit]").disabled = true;
      try { await api.firewallRequest({ sources: splitList(f.sources.value), destinations: splitList(f.destinations.value), services: splitList(f.services.value), days: f.days.value ? Number(f.days.value) : null, justification: f.justification.value.trim(), src_zone: f.src_zone.value || null, dst_zone: f.dst_zone.value || null }); toast("Request submitted.", { tone: "good" }); dr.close(); await requests(); }
      catch (e) { err.textContent = e.message; err.hidden = false; f.querySelector("button[type=submit]").disabled = false; }
    });
  }
  async function decide(id, status) {
    const r = S.reqs.find((x) => x.id === id); if (!r) return;
    let note = "";
    if (status === "rejected") { const o = await decisionDialog({ title: `Reject request #${id}`, choices: [{ value: "rejected", label: "Reject", hint: "The requester sees the reason." }], noteLabel: "Why (required)", validate: ({ note: n }) => validateRejection(n) }); if (!o) return; note = o.note; }
    else if (status === "approved") { const o = await decisionDialog({ title: `Approve request #${id}`, choices: [{ value: "approved", label: "Approve", hint: "The firewall team still has to make the change." }], noteLabel: "Note (optional)" }); if (!o) return; note = o.note; }
    else if (!(await confirmDialog({ title: `Mark request #${id} implemented?`, confirmLabel: "Mark implemented", body: "<p>Confirm only once the change is live on the firewall. Re-import its rules afterwards to check.</p>" }))) return;
    const prev = { ...r }; Object.assign(r, { status, decision_note: note, decided_by: "you" }); S.busy += 1; syncRequests();
    try { await api.firewallDecide(id, { status, note }); toast(`Request #${id} is ${status}.`, { tone: "good", ms: 2500 }); await loadRequests(); if (alive) syncRequests(); }
    catch (e) { Object.assign(r, prev); syncRequests(); toast(`Not recorded: ${e.message}. The request is back as it was.`, { tone: "bad", ms: 7000 }); }
    finally { S.busy -= 1; }
  }

  // ---------------------------------------------------------------- import
  function importTab() {
    body().innerHTML = `<p class="ui-muted">Load a firewall's rules from an export: CSV (common Palo Alto and FortiGate column names), JSON, PAN-OS configuration XML, or FortiGate <code>config firewall policy</code> text. Importing replaces that device's rules, so what is no longer in the export is reported as gone.</p>
      <form id="fw-imp" class="if-form"><label class="if-field"><span>Firewall name</span><input class="sx-field" name="device" placeholder="edge-fw-1" required autocomplete="off"></label><label class="if-field"><span>Format</span><select class="sx-field" name="format"><option value="">Detect</option><option>csv</option><option>json</option><option>panos</option><option>fortigate</option></select></label>
        <label class="if-field if-wide"><span>Export file</span><input class="sx-field" type="file" name="file" required></label><div class="if-wide"><button type="submit" class="ui-btn">Import</button></div></form><div id="fw-imp-out" role="status"></div>`;
    $("#fw-imp").addEventListener("submit", async (ev) => {
      ev.preventDefault(); const f = ev.target; const btn = f.querySelector("button[type=submit]"); btn.disabled = true;
      try { const r = await api.firewallImport(f.device.value.trim(), f.format.value, await f.file.files[0].text()); $("#fw-imp-out").innerHTML = callout(`<strong>${r.rules} rules read (${escapeHtml(r.format)}).</strong> ${r.added} new, ${r.removed} gone.`); toast(`${r.rules} rules read; ${r.added} new, ${r.removed} gone.`, { tone: "good" }); S.data = null; }
      catch (e) { toast(e.message, { tone: "bad", ms: 8000 }); } finally { btn.disabled = false; }
    });
  }

  let tabsPainted = false;
  const paintTabs = () => {
    if (!tabsPainted) { $("#fw-tabs").innerHTML = TABS.length > 1 ? tabBar("Firewall sections", TABS.map(([id, label]) => ({ id, label })), S.f.tab) : ""; tabsPainted = true; return; }
    container.querySelectorAll("#fw-tabs [data-tab]").forEach((b) => { const on = b.dataset.tab === S.f.tab; b.setAttribute("aria-selected", String(on)); b.tabIndex = on ? 0 : -1; });
  };
  async function show() {
    paintTabs(); S.table = null;
    body().innerHTML = loading(3);
    try { await ({ overview, findings, recert, requests, import: importTab }[S.f.tab])(); if (alive) stampAge(container, S.loadedAt || Date.now()); } catch (e) { fail(e); }
  }
  if (TABS.length > 1) wireTabBar($("#fw-tabs"), (id) => { if (id !== S.f.tab) goTab(id); });
  wireFacets(container, S, FW_SPEC, () => { urlNow(); if (S.f.tab === "findings" && S.table) syncFindings(); else if (S.f.tab === "recert" && S.table) syncRecert(); else if (S.f.tab === "requests") syncRequests(); });
  container.addEventListener("click", (e) => {
    const dev = e.target.closest("[data-deldev]"); if (dev) { removeDevice(dev.dataset.deldev); return; }
    const sg = e.target.closest("[data-sevgo]"); if (sg) { goTab("findings", { sev: sg.dataset.sevgo }); return; }
    const c = e.target.closest("[data-cert]"); if (c) { e.stopPropagation(); decideRecert(c.dataset.cert); return; }
    const d = e.target.closest("[data-dec]"); if (d) { const [id, st] = d.dataset.dec.split(":"); decide(Number(id), st); return; }
    if (e.target.closest("#fw-new")) openNew();
  });
  pageActions([{ label: "Firewall: ask for access", icon: "infra", run: () => { goTab("requests"); } }, ...(admin ? [{ label: "Firewall: show rules overdue for recertification", icon: "infra", run: () => goTab("recert", { state: "overdue" }) }, { label: "Firewall: import a firewall's rules", icon: "infra", run: () => goTab("import") }] : [])]);
  await show();
  refreshing(container, S, async () => {
    if (S.busy || !["overview", "findings", "recert"].includes(S.f.tab) || !S.data) return false;
    await loadOverview();
    if (S.f.tab === "overview") { await overview(); } else if (S.f.tab === "findings" && S.table) syncFindings(); else if (S.f.tab === "recert" && S.table) syncRecert();
    return true;
  }, { guard: () => S.busy > 0 });
}
