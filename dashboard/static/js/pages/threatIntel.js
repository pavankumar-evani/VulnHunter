// Threat Intelligence workbench. One feed that joins what Quanta has been told (reports, CISA KEV matches, coordinated-disclosure advisories) with what it holds
// (KEV-listed findings in your queue), each item scored for relevance to YOUR estate with the reason written out. Actors and software come from two honest sources:
// the names your own reports mention, joined to the MITRE ATT&CK catalog when the hunting knowledge base is installed, and the reference list of documented groups
// cross-checked against the techniques tagged on your findings. Nothing here is a live feed Quanta did not receive, and a shared technique is never attribution.
import { api } from "../api.js";
import { escapeHtml, flash } from "../dom.js";
import { getTenant, filterByTenant, tenantBannerHtml } from "../tenant.js";
import { correlateFindings, INDUSTRIES } from "../threatActorGroups.js";
import { CONNECTORS } from "../adaptorCatalog.js";
import { THREAT_INTEL_FEEDS } from "../threatIntelFeeds.js";
import { groupLabelFor } from "../domainGrouping.js";
import { groupVulnerabilitiesByType } from "../rankings.js";
import { buildOwnerTeamMaps } from "../assetLookup.js";
import { openGroupDetail } from "../groupDetail.js";
import { sourcesFor, remediationStatusFor, REMEDIATION_STATUS_LABELS } from "../threatIntelTagging.js";
import { mountReportSources } from "../reportSources.js";
import { icon } from "../icons.js";
import { kpiTile, chip, severityChip, emptyState, onCleanup, openDrawer, toast, debounce, tipAttr } from "../ui.js";
import { modal, modalOpen, liveBadge, segmented, onSeg, relTime, fmtWhen } from "../sxKit.js";
import { selectableTable, kpiStrip, tabBar, wireTabBar, pageActions, replaceSearch, autoRefresh, skeletonPage, popover, pageHead } from "../mxKit.js";
import { sortRows } from "../tableMath.js";
import { buildFeed, filterFeed, sortFeed, mergeActors, techniqueOverlap, feedCounts, feedKindLabel, whyMatters, techniqueHeat, actorMentions, relevanceBand, pivotLinks, classifyToken, indicatorCount, ageState } from "../intelLogic.js";
import { resetHost, barRow, heatStrip, healthStrip, ageLine, mountAges, failState, pageKeys, confirmBox, plainMessage } from "../intelKit.js";

export const title = "Threat Intel";

const TABS = [["feed", "Intelligence feed"], ["actors", "Actors and software"], ["techniques", "Techniques"], ["zerodays", "Zero-days in your queue"], ["sources", "Sources and feeds"]];
const KINDS = [["report", "Reports"], ["zero-day", "Zero-day matches"], ["cvd", "Disclosures"], ["kev", "Known exploited"]];
const NOTE = "Everything Quanta has been told about threats, joined to what it holds about your estate. Each item carries a relevance score with the reason in words. A shared technique is a cross-reference, not attribution.";

const isZeroDay = (f) => f.kev && f.kev.listed && (f.exploit_criteria_matches || []).length > 0;
const go = (path) => { window.history.pushState({}, "", path); window.dispatchEvent(new PopStateEvent("popstate")); };
const e = escapeHtml;

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const qs = new URLSearchParams(window.location.search);
  const S = { tab: TABS.some(([k]) => k === qs.get("tab")) ? qs.get("tab") : "feed", kinds: new Set((qs.get("kinds") || "").split(",").filter((k) => KINDS.some(([x]) => x === k))), q: qs.get("q") || "", min: Number(qs.get("min")) || 0,
    technique: (qs.get("technique") || "").toUpperCase(), cve: qs.get("cve") || "", order: qs.get("order") === "relevance" ? "relevance" : "newest", shown: 40, industry: "all", mode: "idle", known: new Set(), sort: { key: "priority", dir: "desc" }, table: null };
  const D = { queue: null, plan: null, assets: null, fresh: null, reports: null, zero: null, cvd: null, sources: null, know: null, loadedAt: null, errors: [] };
  const url = () => { const p = new URLSearchParams(); if (S.tab !== "feed") p.set("tab", S.tab); if (S.kinds.size) p.set("kinds", [...S.kinds].join(",")); if (S.q) p.set("q", S.q); if (S.min) p.set("min", String(S.min)); if (S.technique) p.set("technique", S.technique); if (S.cve) p.set("cve", S.cve); if (S.order !== "newest") p.set("order", S.order); replaceSearch(p.toString() ? `?${p}` : ""); };

  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "Threat intelligence", sub: NOTE, rightHtml: '<span id="ti-live"></span><span id="ti-age"></span><button type="button" class="ui-btn ui-btn-ghost" id="ti-analyse">Analyse a report</button><button type="button" class="ui-btn" id="ti-refresh">Refresh KEV and EPSS</button>' })}
    <div id="ti-tenant"></div><div id="ti-kpis" class="sx-kpis mx-kpis" hidden></div><div id="ti-tabs" class="in-tabbar"></div><div id="ti-body">${skeletonPage(4)}</div></div>`;
  const $ = (s) => container.querySelector(s);
  const body = () => $("#ti-body");
  const setLive = (m) => { S.mode = m; const el = $("#ti-live"); if (el) el.innerHTML = liveBadge(m); };

  // ------------------------------------------------------------------ data
  async function load() {
    const keys = ["queue", "plan", "assets", "fresh", "reports", "zero", "cvd", "sources", "know"];
    const calls = [api.queue(), api.remediate(), api.assetsList(), api.threatIntelFreshness(), api.huntingIntelList(), api.zeroDayWatch(30), api.cvdAdvisories(), api.intelSources(), api.huntKnowledgeStatus()];
    const res = await Promise.allSettled(calls);
    D.errors = [];
    res.forEach((r, i) => { D[keys[i]] = r.status === "fulfilled" ? r.value : null; if (r.status === "rejected" && !(r.reason && (r.reason.status === 403 || r.reason.status === 401 || r.reason.status === 404))) D.errors.push(`${keys[i]}: ${r.reason && r.reason.message}`); });
    if (!D.queue) throw new Error("The finding queue could not be loaded.");
    D.loadedAt = Date.now();
    D.findings = filterByTenant(D.queue.findings);
    const { ownerByAssetName, teamByAssetName } = buildOwnerTeamMaps((D.assets && D.assets.assets) || []);
    D.owners = ownerByAssetName; D.teams = teamByAssetName;
    const vulnGroups = groupVulnerabilitiesByType(D.findings);
    const countByKey = new Map(vulnGroups.map((g) => [g.key, g.assetCount]));
    const plan = (D.plan && D.plan.plan) || {};
    D.planById = new Map((plan.available ? plan.queue : []).map((row) => [row.ID, row]));
    D.zeroDays = D.findings.filter(isZeroDay).map((f) => ({ ...f, domainLabel: groupLabelFor(f), assetsImpacted: countByKey.get(f.cve || f.title) || 1, remediationStatus: remediationStatusFor(f, D.planById) }));
    D.kevFindings = D.findings.filter((f) => f.kev && f.kev.listed);
    D.groups = correlateFindings(D.findings);
    D.reportList = (D.reports && D.reports.reports) || [];
    const sig = D.reportList.map((r) => r.id).join(","); if (sig !== D.sig) { D.sig = sig; D.actorIds = null; }   // names are looked up again only when the reports change
    const kev30 = [...D.kevFindings].sort((a, b) => (b.score || 0) - (a.score || 0)).slice(0, 30);
    D.feed = buildFeed({ reports: D.reportList, zeroDays: (D.zero && D.zero.items) || [], cvd: ((D.cvd && D.cvd.matches) || []), kev: kev30 });
    D.catalog = !!(D.know && D.know.catalog && D.know.catalog.available);
    const ago = $("#ti-age"); if (ago) { ago.innerHTML = ageLine(D.loadedAt, "Loaded"); mountAges(ago); }
  }

  function kpis() {
    const reports = D.reportList; const high = reports.filter((r) => relevanceBand(r.relevance) === "high").length;
    const t = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#ti-kpis"), [
      t("reports", "Reports", reports.length, { hint: D.reports ? "Threat reports Quanta has been given or has fetched." : "Reports are available to administrators." }),
      t("high", "High relevance", high, { tone: high ? "danger" : "", hint: "Reports whose CVEs, techniques or indicators match your estate." }),
      t("zd", "Zero-day matches", D.zero ? D.zero.total_matches : "n/a", { tone: D.zero && D.zero.total_matches ? "warn" : "", hint: "Recent CISA KEV entries for products you appear to run, with no finding yet." }),
      t("kev", "KEV-listed findings", D.kevFindings.length, { tone: D.kevFindings.length ? "danger" : "good", hint: "Findings in your queue on CISA's Known Exploited list." }),
      t("cvd", "Disclosures matched", D.cvd ? D.cvd.matched : "n/a", { hint: "Stored coordinated-disclosure advisories that name something you run." }),
      t("actors", "Actors named", actorMentions(D.reportList).length, { hint: "Distinct actor names found in your reports." }),
    ], () => {});
  }

  function paintTabs() { $("#ti-tabs").innerHTML = tabBar("Threat intelligence sections", TABS.map(([id, label]) => ({ id, label })), S.tab); }
  function show() { paintTabs(); url(); resetHost($("#ti-body")); ({ feed, actors, techniques, zerodays, sources }[S.tab] || feed)(); }

  // ------------------------------------------------------------------ pivots and detail
  function tokenButton(raw) {
    const t = classifyToken(raw);
    return `<button type="button" class="in-tok" data-pivot="${e(raw)}" aria-haspopup="dialog" aria-expanded="false" ${tipAttr(`Pivot from ${t.kind} ${raw}`)}>${e(raw)}</button>`;
  }
  function wirePivots(root) {
    root.addEventListener("click", (ev) => {
      const b = ev.target.closest("[data-pivot]"); if (!b || !root.contains(b)) return;
      const { links, token } = pivotLinks(b.dataset.pivot);
      popover(b, `<div class="in-pop-links"><strong>${e(token.value)}</strong>${links.map((l) => `<a href="${e(l.href)}" data-link>${e(l.label)}</a>`).join("") || '<span class="ui-muted">No pivots for this kind of value.</span>'}
        <a href="#" data-filter-token="${e(token.value)}">Filter this feed to it</a></div>`, { label: `Pivot from ${token.value}` });
    });
    root.addEventListener("click", (ev) => {
      const f = ev.target.closest("[data-filter-token]"); if (!f) return;
      ev.preventDefault(); const t = classifyToken(f.dataset.filterToken);
      if (t.kind === "cve") { S.cve = t.value; S.technique = ""; } else if (t.kind === "technique") { S.technique = t.value; S.cve = ""; } else { S.q = t.value; }
      S.tab = "feed"; show();
    });
  }

  function reportDrawer(id) {
    const r = D.reportList.find((x) => x.id === id); if (!r) return;
    const w = whyMatters(r); const x = r.extracted || {};
    const list = (label, items) => (items && items.length ? `<dt>${label}</dt><dd><span class="in-chips">${items.map((v) => tokenButton(v)).join("")}</span></dd>` : "");
    const d = openDrawer({ title: r.title, width: 560, html: `<div class="in-page"><div class="in-badge-row">${chip(`${r.priority} relevance`, { tone: r.priority === "high" ? "bad" : r.priority === "medium" ? "warn" : "neutral" })}<span class="in-score">${r.relevance}</span>${r.source ? chip(r.source) : ""}</div>
      <h3>Why this matters to you</h3>${w.reasons.length ? `<ul class="mx-list">${w.reasons.map((x2) => `<li>${e(x2)}</li>`).join("")}</ul>` : `<p class="ui-muted">${e(w.headline)}</p>`}
      <h3>What the report names</h3><dl class="in-kv">${list("CVEs", x.cves)}${list("Techniques", x.techniques)}${list("Actors", x.actors)}${list("Addresses", x.ips)}${list("Domains", x.domains)}${list("Hashes", x.hashes)}${list("URLs", x.urls)}</dl>
      <p class="ui-muted">Received ${e(fmtWhen(r.received_at))}${r.received_by ? ` by ${e(r.received_by)}` : ""}.${r.why_triggered ? ` ${e(r.why_triggered)}` : ""}</p>
      <div class="in-actions">${r.hunt_id ? `<a class="ui-btn" href="/hunting?tab=hunts" data-link>Open the hunt</a>` : `<button type="button" class="ui-btn" id="rd-hunt">Start a hunt from it</button>`}${r.url ? `<a class="ui-btn ui-btn-ghost" href="${e(r.url)}" target="_blank" rel="noopener noreferrer">Original report</a>` : ""}</div></div>` });
    wirePivots(d.body);
    const hb = d.body.querySelector("#rd-hunt");
    if (hb) hb.addEventListener("click", async () => { hb.disabled = true; try { await api.huntingIntelHunt(r.id); toast("Hunt started.", { tone: "good", href: "/hunting?tab=hunts" }); d.close(); await refresh(true); } catch (er) { toast(er.message, { tone: "bad" }); hb.disabled = false; } });
  }

  const estateTagged = () => { const t = new Set(); for (const f of D.findings) for (const x of f.attack_techniques || []) { const id = typeof x === "string" ? x : x && (x.technique_id || x.id); if (id) t.add(String(id).toUpperCase()); } return t; };
  const reportTechniques = () => new Set(D.reportList.flatMap((r) => (r.extracted && r.extracted.techniques) || []).map((t) => String(t).toUpperCase()));
  async function catalogDrawer(kind, id, label) {
    const d = openDrawer({ title: label, width: 580, html: '<div class="ui-skel ui-skel-card"></div>' });
    try {
      if (kind === "group") {
        const r = await api.huntKnowledgeGroup(id); const g = r.group; const rel = r.relevance_to_you || {};
        d.body.innerHTML = `<div class="in-page"><p>${e((g.description || "").slice(0, 600))}</p>
          <div class="in-callout${rel.techniques_tagged_in_your_estate && rel.techniques_tagged_in_your_estate.length ? " warn" : ""}"><strong>Why this matters to you.</strong> ${rel.named_in_reports && rel.named_in_reports.length ? `Named in ${rel.named_in_reports.length} of your report${rel.named_in_reports.length === 1 ? "" : "s"}: ${rel.named_in_reports.map((x) => e(x.title)).join("; ")}. ` : "Not named in any of your reports. "}
            ${rel.techniques_tagged_in_your_estate && rel.techniques_tagged_in_your_estate.length ? `Uses ${rel.techniques_tagged_in_your_estate.length} technique(s) tagged on your findings: ${rel.techniques_tagged_in_your_estate.map(tokenButton).join(" ")}. ` : "None of its techniques are tagged on your findings. "}${rel.industry_match ? `Documented against your industry (${e(rel.industry || "")}). ` : ""}<span class="ui-muted">${e(rel.note || "")}</span></div>
          <h3>Software it uses (${(g.software_details || []).length})</h3><div class="in-cards">${(g.software_details || []).slice(0, 12).map((s) => `<button type="button" class="in-card in-click" data-sw="${e(s.id)}" data-label="${e(s.name || s.id)}"><h4>${e(s.name || s.id)}</h4><span class="ui-muted">${e(s.type || "")}</span></button>`).join("") || '<p class="ui-muted">None recorded.</p>'}</div>
          <h3>Techniques (${(g.technique_details || []).length})</h3><div class="in-chips">${(g.technique_details || []).slice(0, 40).map((t) => `<a class="in-tok" href="/hunting?technique=${encodeURIComponent(t.id)}" data-link ${tipAttr(t.name || t.id)}>${e(t.id)}</a>`).join("")}</div>
          <h3>Hunts you could start</h3>${(r.scenarios || []).length ? `<ul class="mx-list">${r.scenarios.map((s) => `<li>${e(s.title)}</li>`).join("")}</ul><a href="/hunting?tab=library" data-link>Open the hunting library</a>` : '<p class="ui-muted">No library scenario covers its techniques yet.</p>'}
          <p class="ui-muted"><a href="${e(g.url)}" target="_blank" rel="noopener noreferrer">MITRE ATT&amp;CK page</a>. Source: the catalog installed in this deployment, which is a snapshot of MITRE's public data.</p></div>`;
      } else {
        const r = await api.huntKnowledgeSoftwareItem(id); const s = r.software;
        const ov = techniqueOverlap((s.technique_details || []).map((t) => t.id).concat(s.techniques || []), estateTagged(), reportTechniques());
        d.body.innerHTML = `<div class="in-page"><div class="in-badge-row">${chip(s.type || "software")}${(s.platforms || []).map((p) => chip(p)).join("")}</div><p>${e((s.description || "").slice(0, 600))}</p>
          <div class="in-callout${ov.taggedHits.length ? " warn" : ""}"><strong>Why this matters to you.</strong> ${ov.taggedHits.length ? `It uses ${ov.taggedHits.length} technique(s) tagged on your findings: ${[...new Set(ov.taggedHits)].slice(0, 8).map(tokenButton).join(" ")}. ` : "None of its techniques are tagged on your findings. "}${ov.reportedHits.length ? `${[...new Set(ov.reportedHits)].length} of them are named in your reports. ` : "None are named in your reports. "}<span class="ui-muted">Technique overlap is a cross-reference, not a sign this software is present.</span></div>
          <h3>Groups documented using it (${(s.groups || []).length})</h3><div class="in-chips">${(s.groups || []).map((g) => `<button type="button" class="in-tok" data-grp="${e(g.id)}" data-label="${e(g.name)}">${e(g.name)}</button>`).join("") || '<span class="ui-muted">None recorded.</span>'}</div>
          <h3>Techniques (${(s.technique_details || []).length})</h3><div class="in-chips">${(s.technique_details || []).slice(0, 40).map((t) => `<a class="in-tok" href="/hunting?technique=${encodeURIComponent(t.id)}" data-link ${tipAttr(t.name || t.id)}>${e(t.id)}</a>`).join("")}</div>
          <p class="ui-muted"><a href="${e(s.url)}" target="_blank" rel="noopener noreferrer">MITRE ATT&amp;CK page</a></p></div>`;
      }
      wirePivots(d.body);
      d.body.addEventListener("click", (ev) => {
        const sw = ev.target.closest("[data-sw]"); const gr = ev.target.closest("[data-grp]");
        if (sw) { d.close(); setTimeout(() => catalogDrawer("software", sw.dataset.sw, sw.dataset.label), 230); }
        if (gr) { d.close(); setTimeout(() => catalogDrawer("group", gr.dataset.grp, gr.dataset.label), 230); }
      });
    } catch (er) { d.body.innerHTML = failState(er, "The catalog entry could not be loaded"); }
  }

  // ------------------------------------------------------------------ feed
  function feed() {
    const items = D.feed; const counts = feedCounts(items); const heat = techniqueHeat(D.reportList, { limit: 14 });
    const draw = () => {
      const list = sortFeed(filterFeed(items, { kinds: [...S.kinds], q: S.q, minScore: S.min, technique: S.technique, cve: S.cve }), S.order);
      const host = $("#ti-list");
      const fresh = list.slice(0, S.shown);
      host.innerHTML = fresh.length ? `<ol class="in-feed" aria-label="Intelligence feed">${fresh.map((i) => {
        const band = i.score == null ? "" : relevanceBand(i.score);
        const isNew = S.known.size && !S.known.has(i.key);
        return `<li class="in-item in-tone-${e(i.tone)}${isNew ? " in-new" : ""}"><div class="in-item-main"><div class="in-item-title">${chip(feedKindLabel(i.kind), { tone: i.kind === "kev" ? "bad" : "accent" })}
          ${i.kind === "report" ? `<button type="button" data-report="${e(i.id)}">${e(i.title)}</button>` : i.href ? `<a href="${e(i.href)}" ${i.href.startsWith("/") ? "data-link" : 'target="_blank" rel="noopener noreferrer"'}>${e(i.title)}</a>` : `<span>${e(i.title)}</span>`}</div>
          <p class="in-item-why"><b>Why this matters.</b> ${e(i.detail)}</p>
          <div class="in-item-meta">${i.cves.slice(0, 4).map(tokenButton).join("")}${i.techniques.slice(0, 5).map(tokenButton).join("")}<span>${e(i.source)}</span>${i.ts ? `<span>${e(relTime(new Date(i.ts).toISOString()))}</span>` : ""}</div></div>
          <div class="in-item-side">${i.score == null ? '<span class="ui-muted">unscored</span>' : `<div class="in-score">${i.score}<small>${e(band)} relevance</small></div>`}</div></li>`;
      }).join("")}</ol>${list.length > S.shown ? `<p><button type="button" class="ui-btn ui-btn-ghost" id="ti-more">Show ${Math.min(40, list.length - S.shown)} more (${list.length - S.shown} left)</button></p>` : ""}`
        : emptyState({ title: items.length ? "Nothing matches these filters" : "No intelligence yet", body: items.length ? "Loosen a filter, or clear the search." : "Add a report source on the Sources tab, paste a report with Analyse a report, or fetch the CISA catalog from Zero-day watch.", actionLabel: items.length ? "" : "Zero-day watch", actionHref: "/zero-day-watch", iconName: "signal" });
      $("#ti-count").textContent = `${list.length} of ${items.length} item${items.length === 1 ? "" : "s"}`;
      const more = $("#ti-more"); if (more) more.addEventListener("click", () => { S.shown += 40; draw(); });
    };
    body().innerHTML = `<div class="in-cols in-cols-2"><div class="in-page">
        <div class="in-toolbar" role="search" aria-label="Filter the feed"><input type="search" class="sx-field" id="ti-q" placeholder="Search title, CVE, technique, source" value="${e(S.q)}" aria-label="Search the feed">
          <select class="sx-field" id="ti-min" aria-label="Minimum relevance"><option value="0">Any relevance</option><option value="40"${S.min === 40 ? " selected" : ""}>Medium and up</option><option value="70"${S.min === 70 ? " selected" : ""}>High only</option></select>
          <select class="sx-field" id="ti-order" aria-label="Order"><option value="newest">Newest first</option><option value="relevance"${S.order === "relevance" ? " selected" : ""}>Most relevant first</option></select>
          <span class="ui-muted mx-count" id="ti-count" role="status" aria-live="polite"></span></div>
        ${segmented("Kind", [{ id: "", label: "All", count: counts.all }, ...KINDS.map(([id, label]) => ({ id, label, count: counts[id] || 0 }))], S.kinds.size === 1 ? [...S.kinds][0] : "")}
        <div class="mx-chips">${S.technique ? `<button type="button" class="mx-fchip" data-clear="technique">Technique ${e(S.technique)} &times;</button>` : ""}${S.cve ? `<button type="button" class="mx-fchip" data-clear="cve">${e(S.cve)} &times;</button>` : ""}</div>
        <div id="ti-list"></div></div>
      <aside class="in-page"><div class="in-panel"><h3>Technique heat</h3><p class="in-note">How many of your reports name each technique. Select one to filter the feed.</p>${heat.length ? heatStrip(heat, { href: (r) => `/threat-intel?technique=${encodeURIComponent(r.id)}` }) : '<p class="ui-muted">No reports name a technique yet.</p>'}</div>
        <div class="in-panel"><h3>Where it comes from</h3>${KINDS.map(([id, label]) => barRow({ label, value: counts[id] || 0, ratio: counts.all ? (counts[id] || 0) / counts.all : 0 })).join("")}
          <p class="in-note">KEV-listed findings are capped at the 30 highest scored here; the Zero-days tab lists them all.</p>
          ${D.errors.length ? `<div class="in-callout warn">Some sources did not answer: ${e(D.errors.join("; "))}</div>` : ""}</div></aside></div>`;
    draw();
    $("#ti-q").addEventListener("input", debounce((ev) => { S.q = ev.target.value; S.shown = 40; url(); draw(); }, 180));
    $("#ti-min").addEventListener("change", (ev) => { S.min = Number(ev.target.value); S.shown = 40; url(); draw(); });
    $("#ti-order").addEventListener("change", (ev) => { S.order = ev.target.value; S.shown = 40; url(); draw(); });
    onSeg(body(), (id, group) => { if (group.getAttribute("aria-label") !== "Kind") return; S.kinds = id ? new Set([id]) : new Set(); S.shown = 40; group.querySelectorAll("[data-seg]").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.seg === id))); url(); draw(); });
    body().addEventListener("click", (ev) => {
      const c = ev.target.closest("[data-clear]"); if (c) { S[c.dataset.clear] = ""; show(); return; }
      const r = ev.target.closest("[data-report]"); if (r) reportDrawer(Number(r.dataset.report));
      const h = ev.target.closest("a[href^='/threat-intel']"); if (h && h.closest(".in-heat")) { ev.preventDefault(); const t = new URL(h.href).searchParams.get("technique"); S.technique = t || ""; show(); }
    });
    wirePivots(body());
    S.known = new Set(items.map((i) => i.key));
  }

  // ------------------------------------------------------------------ actors and software
  // Look each named actor up in the catalog once (by name or alias) so two names for one group become one card. A name the catalog does not know stays as it is.
  async function resolveActors() {
    D.actorIds = new Map();
    const names = actorMentions(D.reportList).map((a) => a.name);
    await Promise.all(names.map(async (n) => { try { const r = await api.huntKnowledgeSearch(n, "group", 3); const hit = (r.results || [])[0]; if (hit) D.actorIds.set(n.toLowerCase(), hit.id); } catch { /* leave it unresolved */ } }));
    if (alive && S.tab === "actors") actors();
  }
  function actors() {
    resetHost($("#ti-body"));
    const named = mergeActors(actorMentions(D.reportList), D.actorIds || new Map());
    if (D.catalog && !D.actorIds && named.length) resolveActors();
    const groups = S.industry === "all" ? D.groups : D.groups.filter((g) => (g.targetIndustries || []).includes(S.industry));
    body().innerHTML = `<div class="in-page"><div class="in-callout${D.catalog ? "" : " warn"}">${D.catalog ? "The ATT&CK catalog is installed, so an actor named in a report opens its documented techniques, software and relevance to you." : "The ATT&CK catalog is not installed in this deployment (run scripts/build_hunt_knowledge.py), so names below are shown without their catalog entry."}
        Actor names are matched by name or alias, not attributed.</div>
      <h3>Named in your reports (${named.length})</h3>
      ${named.length ? `<div class="in-cards">${named.map((a) => `<button type="button" class="in-card in-click" data-actor="${e(a.name)}"${a.id ? ` data-gid="${e(a.id)}"` : ""}><h4>${e(a.name)}</h4>${a.aliases.length ? `<span class="ui-muted">also named ${e(a.aliases.join(", "))} in your reports</span>` : ""}<p>Named in ${a.reports.length} report${a.reports.length === 1 ? "" : "s"}, top relevance ${a.maxRelevance}.</p>
        <div class="in-chips">${a.techniques.slice(0, 6).map((t) => `<span class="in-tok">${e(t)}</span>`).join("")}</div><div class="in-card-foot">${D.catalog ? '<span class="ui-muted">Open the catalog entry</span>' : ""}</div></button>`).join("")}</div>`
        : emptyState({ title: "No actor is named in your reports", body: "Reports that name groups such as APT29 or FIN7 land here, joined to the catalog. Add a report source or analyse a report.", actionLabel: "Report sources", actionHref: "/threat-intel?tab=sources", iconName: "users" })}
      <h3>Software and malware families</h3>
      <div class="in-toolbar"><input type="search" class="sx-field" id="sw-q" placeholder="Search the catalog, for example QakBot or Cobalt Strike" aria-label="Search software in the ATT&CK catalog" ${D.catalog ? "" : "disabled"}><select class="sx-field" id="sw-type" aria-label="Software type" ${D.catalog ? "" : "disabled"}><option value="">Malware and tools</option><option value="malware">Malware</option><option value="tool">Tools</option></select></div>
      <div id="sw-out" class="in-cards">${D.catalog ? '<p class="ui-muted">Type a name to search.</p>' : ""}</div>
      <h3>Documented groups relevant to your estate (${groups.length})</h3>
      <p class="in-note">A reference list of MITRE-documented groups, cross-checked against the techniques tagged on your findings. "Active" is MITRE's own catalog status, not a signal from your environment.</p>
      <div class="in-toolbar"><label class="in-seg-wrap">Industry <select class="sx-field" id="ti-ind"><option value="all">All industries</option>${INDUSTRIES.map((i) => `<option value="${e(i)}"${S.industry === i ? " selected" : ""}>${e(i)}</option>`).join("")}</select></label></div>
      ${groups.length ? `<div class="in-cards">${groups.map((g) => `<button type="button" class="in-card in-click" data-group="${e(g.name)}"><h4>${e(g.name)}</h4><span class="ui-muted">${e(g.aliases.slice(0, 3).join(", "))}</span><p>${e(g.summary)}</p>
        <div class="in-chips">${g.matchedTechniqueIds.slice(0, 6).map((t) => `<span class="in-tok">${e(t)}</span>`).join("")}</div><div class="in-card-foot">${chip(`${g.findingCount} matching finding${g.findingCount === 1 ? "" : "s"}`, { tone: g.findingCount ? "warn" : "neutral" })}${(g.targetIndustries || []).slice(0, 2).map((i) => chip(i)).join("")}</div></button>`).join("")}</div>`
        : emptyState({ title: "No documented group matches", body: "No group in the reference list is documented against this industry, or shares a technique with your current findings.", iconName: "search" })}</div>`;
    body().addEventListener("click", async (ev) => {
      const a = ev.target.closest("[data-actor]"); const g = ev.target.closest("[data-group]"); const sw = ev.target.closest("[data-sw-id]");
      if (sw) { catalogDrawer("software", sw.dataset.swId, sw.dataset.label); return; }
      if (g) { const grp = D.groups.find((x) => x.name === g.dataset.group); if (grp) openGroupDetail(grp, D.findings, D.owners, D.teams, D.planById); return; }
      if (!a) return;
      if (!D.catalog) { toast("The ATT&CK catalog is not installed in this deployment.", { tone: "warn" }); return; }
      if (a.dataset.gid) { catalogDrawer("group", a.dataset.gid, a.dataset.actor); return; }
      try { const r = await api.huntKnowledgeSearch(a.dataset.actor, "group", 3); const hit = (r.results || [])[0]; if (hit) catalogDrawer("group", hit.id, hit.name); else toast(`${a.dataset.actor} is not in the catalog under that name or an alias.`, { tone: "warn" }); } catch (er) { toast(er.message, { tone: "bad" }); }
    });
    $("#ti-ind").addEventListener("change", (ev) => { S.industry = ev.target.value; actors(); });
    const find = debounce(async () => {
      const q = $("#sw-q").value.trim(); const out = $("#sw-out"); if (!q) { out.innerHTML = '<p class="ui-muted">Type a name to search.</p>'; return; }
      try { const r = await api.huntKnowledgeSoftwareList(q, $("#sw-type").value); out.innerHTML = r.software.length ? r.software.map((s) => `<button type="button" class="in-card in-click" data-sw-id="${e(s.id)}" data-label="${e(s.name)}"><h4>${e(s.name)}</h4><span class="ui-muted">${e(s.type)}${s.aliases.length ? `, also ${e(s.aliases.slice(0, 2).join(", "))}` : ""}</span><p>${e((s.description || "").slice(0, 140))}</p><div class="in-card-foot">${chip(`${s.techniques} technique${s.techniques === 1 ? "" : "s"}`)}</div></button>`).join("") : `<p class="ui-muted">Nothing in the catalog matches "${e(q)}".</p>`; } catch (er) { out.innerHTML = failState(er, "The catalog could not be searched"); }
    }, 250);
    $("#sw-q").addEventListener("input", find); $("#sw-type").addEventListener("change", find);
  }

  // ------------------------------------------------------------------ techniques
  function techniques() {
    const rows = techniqueHeat(D.reportList, { limit: 60 });
    const tagged = new Map();
    for (const f of D.findings) for (const t of f.attack_techniques || []) { const id = typeof t === "string" ? t : t && (t.technique_id || t.id); if (id) tagged.set(id, (tagged.get(id) || 0) + 1); }
    const topTagged = [...tagged.entries()].sort((a, b) => b[1] - a[1]).slice(0, 12);
    body().innerHTML = `<div class="in-cols"><div class="in-panel"><h3>Named in reports</h3><p class="in-note">Darker means more of your reports name the technique. A technique here and also tagged on your findings is the strongest signal on this page.</p>${rows.length ? heatStrip(rows) : '<p class="ui-muted">No report names a technique yet.</p>'}
      ${rows.length ? `<table class="in-table"><caption class="in-sr-only">Techniques named in reports</caption><thead><tr><th>Technique</th><th class="num">Reports</th><th class="num">Top relevance</th><th class="num">Tagged on your findings</th><th></th></tr></thead><tbody>${rows.slice(0, 20).map((r) => `<tr><td>${tokenButton(r.id)}</td><td class="num">${r.count}</td><td class="num">${r.maxRelevance}</td><td class="num">${tagged.get(r.id) || 0}</td><td><a href="/threat-intel?technique=${encodeURIComponent(r.id)}" data-link data-filter-feed="${e(r.id)}">Filter feed</a></td></tr>`).join("")}</tbody></table>` : ""}</div>
      <div class="in-panel"><h3>Tagged on your findings</h3><p class="in-note">The ATT&CK techniques Quanta tagged on the findings in your queue.</p>${topTagged.length ? topTagged.map(([id, n]) => barRow({ label: id, value: n, ratio: n / topTagged[0][1], href: `/hunting?technique=${encodeURIComponent(id)}` })).join("") : '<p class="ui-muted">No finding carries an ATT&CK technique yet.</p>'}</div></div>`;
    wirePivots(body());
    body().addEventListener("click", (ev) => { const f = ev.target.closest("[data-filter-feed]"); if (f) { ev.preventDefault(); S.technique = f.dataset.filterFeed; S.tab = "feed"; show(); } const h = ev.target.closest(".in-heat a"); if (h) { ev.preventDefault(); S.technique = new URL(h.href).searchParams.get("technique") || ""; S.tab = "feed"; show(); } });
  }

  // ------------------------------------------------------------------ zero-days in your queue
  function zerodays() {
    const all = D.zeroDays; const domains = [...new Set(all.map((f) => f.domainLabel))].sort();
    const st = { domain: "" };
    const sortKeys = { priority: (f) => f.priority, id: (f) => f.id, cve: (f) => f.cve || f.title, severity: (f) => f.severity, domain: (f) => f.domainLabel, assets: (f) => f.assetsImpacted, status: (f) => f.remediationStatus };
    const rows = () => { const r = all.filter((f) => !st.domain || f.domainLabel === st.domain); return sortRows(r, sortKeys[S.sort.key] || sortKeys.priority, S.sort.key === "assets" ? "number" : "text", S.sort.dir); };
    body().innerHTML = `<div class="in-page"><p class="in-note">Actively exploited (CISA KEV) findings that also match a configured <a href="/exploit-criteria" data-link>exploit criteria</a> rule. Remediation status is the generated plan's risk tier; Quanta never marks a finding fixed on its own.</p>
      <div class="in-toolbar"><select class="sx-field" id="zd-dom" aria-label="Security domain"><option value="">All domains (${all.length})</option>${domains.map((d) => `<option value="${e(d)}">${e(d)}</option>`).join("")}</select></div><div id="zd-table"></div></div>`;
    S.table = selectableTable($("#zd-table"), { rows: rows(), rowKey: (f) => f.id, caption: "Zero-days in your queue", csvName: "quanta-zero-days", storageKey: "ti-zerodays", rowHeight: 52, maxHeight: 560, sort: S.sort,
      onSort: (k) => { S.sort = { key: k, dir: S.sort.key === k && S.sort.dir === "desc" ? "asc" : "desc" }; S.table.setSort(S.sort); S.table.setRows(rows()); },
      onOpen: (f) => go(`/queue?highlight=${encodeURIComponent(f.id)}`),
      emptyHtml: emptyState({ title: "No finding matches an exploit-criteria rule", body: "A finding appears here when it is on CISA's KEV list and also matches a rule on the exploit-criteria page.", actionLabel: "Exploit criteria", actionHref: "/exploit-criteria", iconName: "signal" }),
      columns: [
        { key: "p", label: "Priority", width: 90, sortKey: "priority", csv: (f) => f.priority, render: (f) => `<span class="mx-prio mx-prio-${e(String(f.priority || "").toLowerCase())}"><i></i>${e(f.priority)}</span>` },
        { key: "id", label: "ID", width: 90, sortKey: "id", csv: (f) => f.id, render: (f) => `<a href="/queue?highlight=${encodeURIComponent(f.id)}" data-link>${e(f.id)}</a>` },
        { key: "c", label: "CVE or title", width: 240, sortKey: "cve", csv: (f) => f.cve || f.title, render: (f) => `<span class="mx-clip" title="${e(f.cve || f.title)}">${e(f.cve || f.title)}</span>` },
        { key: "s", label: "Severity", width: 100, sortKey: "severity", csv: (f) => f.severity, render: (f) => severityChip(f.severity) },
        { key: "d", label: "Domain", width: 170, sortKey: "domain", csv: (f) => f.domainLabel, render: (f) => `<span class="mx-clip">${e(f.domainLabel)}</span>` },
        { key: "src", label: "Source", width: 130, csv: (f) => sourcesFor(f).join(", "), render: (f) => e(sourcesFor(f).join(", ") || "none") },
        { key: "r", label: "Remediation", width: 150, sortKey: "status", csv: (f) => REMEDIATION_STATUS_LABELS[f.remediationStatus] || "Unknown", render: (f) => e(REMEDIATION_STATUS_LABELS[f.remediationStatus] || "Unknown (no plan entry)") },
        { key: "a", label: "Assets", width: 80, align: "right", sortKey: "assets", csv: (f) => f.assetsImpacted, render: (f) => String(f.assetsImpacted) },
        { key: "m", label: "Matched rules", width: 220, csv: (f) => (f.exploit_criteria_matches || []).map((m) => m.label).join("; "), render: (f) => `<span class="mx-clip">${e((f.exploit_criteria_matches || []).map((m) => m.label).join("; "))}</span>` },
        { key: "as", label: "Asset", width: 160, csv: (f) => f.asset && f.asset.name, render: (f) => `<span class="mx-clip">${e(f.asset && f.asset.name)}</span>` },
      ] });
    $("#zd-dom").addEventListener("change", (ev) => { st.domain = ev.target.value; S.table.setRows(rows()); });
  }

  // ------------------------------------------------------------------ sources and feeds
  function sources() {
    const fr = D.fresh;
    const feedConnectors = CONNECTORS.filter((c) => c.category === "Threat Intelligence");
    const srcs = (D.sources && D.sources.sources) || [];
    const kevAge = fr && fr.available ? ageState(fr.last_refreshed, Date.now(), { fresh: 26 * 3600000, stale: 72 * 3600000 }) : null;
    body().innerHTML = `<div class="in-page"><div class="in-row">${D.sources ? healthStrip(srcs) : '<span class="ui-muted">Report sources are managed by administrators.</span>'}
        <span class="in-panel in-grow">${fr && fr.available ? `<strong>CISA KEV and FIRST.org EPSS</strong> last refreshed ${e(new Date(fr.last_refreshed).toLocaleString())} (${e(kevAge.label)}), covering ${fr.cve_count.toLocaleString()} CVE(s) in your findings. Recommended cadence: ${e(fr.recommended_cadence.cisa_kev || "daily")}. ${kevAge.state === "stale" ? chip("stale", { tone: "bad" }) : ""}` : "No findings file yet, so there is nothing to refresh."}</span></div>
      <div id="ti-rs"></div>
      <h3>Reference feeds</h3><p class="in-note">"Live in this app" feeds are wired up. Every other row is a verified source address with no poller behind it yet. Refresh cadence is the configured target, not a claim that a scheduled job runs today.</p>
      <div class="ui-table-wrap"><table class="in-table"><caption class="in-sr-only">Threat intelligence feeds</caption><thead><tr><th>Feed</th><th>Category</th><th>Status</th><th>Cadence</th></tr></thead><tbody>${THREAT_INTEL_FEEDS.map((f) => `<tr><td><a href="${e(f.url)}" target="_blank" rel="noopener noreferrer">${e(f.name)}</a>${f.note ? `<div class="ui-muted">${e(f.note)}</div>` : ""}</td><td>${e(f.category)}</td><td>${f.integrated ? chip("Live in this app", { tone: "good" }) : chip("Reference only")}</td><td>${e(f.refreshCadence)}</td></tr>`).join("")}</tbody></table></div>
      <h3>Intelligence platforms</h3><div class="in-cards">${feedConnectors.map((c) => `<a class="in-card in-click" href="/adaptors?connector=${encodeURIComponent(c.key)}" data-link><h4>${icon(c.iconName, 18)} ${e(c.label)}</h4><p>${e(c.blurb)}</p></a>`).join("")}</div>
      <div class="in-callout">Ingestion today: reports through the sources above or <code>POST /api/ingest/threat-intel</code>, findings through the generic webhook adapter. Quanta does not parse arbitrary raw logs from many formats, and it has no live dark-web feed: see <a href="/dark-web-watch" data-link>Dark web watch</a> for what it does instead.</div></div>`;
    mountReportSources($("#ti-rs"));
  }

  // ------------------------------------------------------------------ actions
  async function analyse() {
    const r = await modal({ title: "Analyse a report", wide: true, confirmLabel: "Analyse", description: "Paste advisory text or a STIX 2.1 bundle. Quanta extracts CVEs, techniques, actors and indicators and scores them against your estate. The text stays in Quanta.",
      body: `<label class="in-field"><span>Title (optional)</span><input id="an-t" class="sx-field" maxlength="160"></label><label class="in-field"><span>Source (optional)</span><input id="an-s" class="sx-field" placeholder="advisory name or feed"></label><label class="in-field"><span>Report text or STIX JSON</span><textarea id="an-c" class="sx-field" rows="8"></textarea></label>`,
      validate: (root) => (root.querySelector("#an-c").value.trim().length < 20 ? "Paste at least a few sentences." : ""), collect: (root) => ({ content: root.querySelector("#an-c").value, title: root.querySelector("#an-t").value || null, source: root.querySelector("#an-s").value || null }) });
    if (!r) return;
    try { const x = await api.huntingIntelAdd(r); toast(x.created ? `Analysed: ${x.priority} relevance.` : "That report was already analysed.", { tone: x.created ? "good" : "info" }); await refresh(true); } catch (er) { toast(er.message, { tone: "bad" }); }
  }
  async function refreshIntel() {
    try {
      const pre = await api.threatIntelRefreshNow(false);
      const ok = await confirmBox({ title: "Refresh CISA KEV and FIRST.org EPSS", confirmLabel: "Refresh now", description: "Two free public API calls. No Claude usage is spent.", body: `<p>${e(plainMessage(pre.message))}</p><p class="ui-muted">This updates the findings file in place: it only adds KEV and EPSS data to CVEs already there.</p>` });
      if (!ok) return;
      const r = await api.threatIntelRefreshNow(true);
      flash(r.message, "success"); await refresh(true);
    } catch (er) { toast(er.message, { tone: "bad" }); }
  }

  async function refresh(force) {
    try { await load(); } catch (er) { if (alive) body().innerHTML = failState(er, "Threat intelligence could not be loaded"); return; }
    if (!alive) return;
    kpis();
    const a = document.activeElement; const typing = !force && a && body().contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName);
    if (force || !(typing || modalOpen())) show();
    if (force) $("#ti-age").innerHTML = ageLine(Date.now(), "Updated"), mountAges($("#ti-age"));
  }

  $("#ti-tenant").innerHTML = tenantBannerHtml();
  wireTabBar($("#ti-tabs"), (id) => { S.tab = id; show(); });
  $("#ti-analyse").addEventListener("click", analyse);
  $("#ti-refresh").addEventListener("click", refreshIntel);
  pageActions([{ label: "Threat intel: analyse a report", run: analyse }, { label: "Threat intel: refresh KEV and EPSS", run: refreshIntel }, { label: "Threat intel: open the feed", run: () => { S.tab = "feed"; show(); } }, { label: "Threat intel: actors and software", run: () => { S.tab = "actors"; show(); } }]);
  pageKeys({ f: () => { S.tab = "feed"; show(); const q = $("#ti-q"); if (q) q.focus(); }, a: analyse });
  autoRefresh(() => refresh(false), { every: 60000, onMode: setLive });
  await refresh(false);
}
