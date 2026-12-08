// Dark Web Watch as a live monitor. Quanta matches your watch terms against public ransomware leak-site lists and asks credential-exposure services about your own domains,
// and takes in what your analysts' own tools produce. It never connects to Tor, crawls an onion site or stores a password. Every source shows its health and age.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, severityChip, toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, tipAttr } from "../ui.js";
import { liveBadge, segmented, onSeg } from "../sxKit.js";
import { kpiStrip, pageHead, pageActions, autoRefresh, replaceSearch, skeletonPage, tabBar, wireTabBar } from "../mxKit.js";
import { hitSummary, sourceHealth, splitLines } from "../intelLogic.js";
import { resetHost, failState, confirmBox, askText, healthDot, healthStrip, pageKeys, plainMessage } from "../intelKit.js";

export const title = "Dark Web Watch";

const TABS = [["hits", "Hits"], ["sources", "Sources"], ["terms", "Watch terms"], ["import", "Import"]];
const MODE = { feed: "Feed, active", lookup: "Lookup, your key", import: "Import tool output", guide: "Reference" };
const NOTE = "Quanta watches for your organization's name in public ransomware leak-site lists and in credential-exposure services, and takes in the output of the crawlers and platforms your analysts run. It never connects to Tor, crawls an onion site, or stores a password. A new hit raises a SOC alert, which flows into triage, cases and playbooks.";
const e = escapeHtml;
const STATES = ["reviewing", "actioned", "dismissed"];
const STATE_LABEL = { reviewing: "Start reviewing", actioned: "Mark actioned", dismissed: "Dismiss" };

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const qs = new URLSearchParams(window.location.search);
  const S = { tab: TABS.some(([k]) => k === qs.get("tab")) ? qs.get("tab") : "hits", status: qs.get("status") || "new", sev: "", mode: "idle" };
  let data = null; let loadedAt = null;

  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "Dark web watch", sub: NOTE, rightHtml: '<span id="dw-live"></span><span id="dw-age"></span>' })}
    <div id="dw-health"></div><div id="dw-kpis" class="sx-kpis mx-kpis" hidden></div><div id="dw-tabs" class="in-tabbar"></div><div id="dw-body">${skeletonPage(4)}</div></div>`;
  const $ = (s) => container.querySelector(s);
  const body = () => $("#dw-body");
  const url = () => { const p = new URLSearchParams(); if (S.tab !== "hits") p.set("tab", S.tab); if (S.tab === "hits" && S.status !== "new") p.set("status", S.status); replaceSearch(p.toString() ? `?${p}` : ""); };
  const setLive = (m) => { S.mode = m; $("#dw-live").innerHTML = liveBadge(m); };
  const run = async (fn, okMsg) => { try { const r = await fn(); if (okMsg) toast(typeof okMsg === "function" ? okMsg(r) : okMsg, { tone: "good" }); await load(); paint(); return r; } catch (er) { toast(er.message, { tone: "bad" }); return null; } };

  async function load() {
    data = await api.darkwebOverview(); loadedAt = Date.now();
    const a = $("#dw-age"); if (a) { a.innerHTML = dataAgeBadge(loadedAt, { label: "Checked", fresh: 120000, stale: 900000 }); mountDataAge(a); }
  }
  function head() {
    const h = hitSummary(data.hits); const srcs = data.sources.filter((s) => s.mode === "feed" || s.mode === "lookup");
    const on = srcs.filter((s) => s.enabled).length;
    const bad = srcs.filter((s) => sourceHealth(s).state === "error").length;
    $("#dw-health").innerHTML = healthStrip(srcs);
    const t = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#dw-kpis"), [t("new", "New hits", h.new || 0, { tone: h.new ? "danger" : "good" }), t("crit", "Critical and new", h.critical, { tone: h.critical ? "danger" : "good" }), t("rev", "Under review", h.reviewing || 0), t("act", "Actioned", h.actioned || 0), t("on", "Sources on", `${on} of ${srcs.length}`, { tone: on ? "" : "warn" }),
      t("bad", "Sources failing", bad, { tone: bad ? "danger" : "good" }), t("terms", "Watch terms", ["domains", "brands", "vendors", "keywords"].reduce((n, k) => n + ((data.terms[k] || []).length), 0), { tone: data.has_terms ? "" : "warn", hint: "Nothing is matched until you add terms." })], () => {});
  }
  function paintTabs() { $("#dw-tabs").innerHTML = tabBar("Dark web watch sections", TABS.map(([id, label]) => ({ id, label, count: id === "hits" ? data.hit_counts.new || 0 : undefined })), S.tab); }
  function paint() { head(); paintTabs(); url(); resetHost($("#dw-body")); ({ hits, sources, terms, import: importTab }[S.tab] || hits)(); }

  function hits() {
    resetHost($("#dw-body"));
    const all = data.hits; const counts = hitSummary(all);
    const list = all.filter((h) => (S.status === "all" || h.status === S.status) && (!S.sev || h.severity === S.sev));
    body().innerHTML = `${data.has_terms ? "" : `<div class="in-callout warn"><strong>No watch terms yet.</strong> Add your domains and brand names on the Watch terms tab; until then nothing is matched. <a href="/dark-web-watch?tab=terms" data-link data-go-terms>Add terms</a></div>`}
      <div class="in-toolbar">${segmented("Status", [{ id: "new", label: "New", count: counts.new || 0 }, { id: "reviewing", label: "Reviewing", count: counts.reviewing || 0 }, { id: "actioned", label: "Actioned", count: counts.actioned || 0 }, { id: "dismissed", label: "Dismissed", count: counts.dismissed || 0 }, { id: "all", label: "All", count: counts.total }], S.status)}
        <select class="sx-field" id="dw-sev" aria-label="Severity"><option value="">Any severity</option>${["Critical", "High", "Medium", "Low", "Informational"].map((x) => `<option${S.sev === x ? " selected" : ""}>${x}</option>`).join("")}</select></div>
      ${list.length ? `<ol class="in-feed" aria-label="Hits">${list.map((h) => `<li class="in-item in-tone-${h.severity === "Critical" || h.severity === "High" ? "bad" : h.severity === "Medium" ? "warn" : "neutral"}"><div class="in-item-main"><div class="in-item-title">${severityChip(h.severity)}<strong>${e(h.title)}</strong></div>
          <p class="in-item-why"><b>Matched.</b> ${e(h.term_kind)} "${e(h.term)}" in ${e(h.source)} (${e(h.kind)}).</p>${h.detail ? `<p class="ui-muted">${e(h.detail)}</p>` : ""}${h.url ? `<p class="ui-muted in-pre-wrap">${e(h.url)}</p>` : ""}${h.note ? `<p><em>${e(h.note)}</em></p>` : ""}
          <div class="in-item-meta">${chip(h.status, { tone: h.status === "new" ? "warn" : "neutral" })}${h.alert_id ? `<a href="/soc?q=${encodeURIComponent(`#${h.alert_id}`)}" data-link>Alert #${h.alert_id}</a>` : ""}</div></div>
          <div class="in-item-side">${STATES.filter((s) => s !== h.status).map((s) => `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-hit="${h.id}" data-st="${s}">${STATE_LABEL[s]}</button>`).join("")}</div></li>`).join("")}</ol>`
        : emptyState({ title: S.status === "new" ? "No new hits" : "Nothing in this view", body: "That is the good outcome: nothing public matched your terms since the last check. This is not proof that nothing is exposed, only that nothing Quanta can see matched.", actionLabel: "Check the sources", actionHref: "/dark-web-watch?tab=sources", iconName: "signal" })}`;
    onSeg(body(), (id) => { S.status = id; url(); hits(); });
    $("#dw-sev").addEventListener("change", (ev) => { S.sev = ev.target.value; hits(); });
    const goTerms = body().querySelector("[data-go-terms]"); if (goTerms) goTerms.addEventListener("click", (ev) => { ev.preventDefault(); S.tab = "terms"; paint(); });
    body().querySelectorAll("[data-hit]").forEach((b) => b.addEventListener("click", async () => {
      const st = b.dataset.st; let note = "";
      if (st !== "reviewing") { note = await askText({ title: st === "actioned" ? "Record what you did" : "Why is this not you, or not a risk?", label: "Note", minLength: 4, multiline: true, confirmLabel: "Record decision", description: "The decision and the note are kept with the hit." }); if (note === null) return; }
      run(() => api.darkwebHitStatus(Number(b.dataset.hit), { status: st, note }), "Saved.");
    }));
  }

  function sources() {
    const rank = { feed: 0, lookup: 1, import: 2, guide: 3 };
    const list = [...data.sources].sort((a, b) => rank[a.mode] - rank[b.mode]);
    body().innerHTML = `<div class="in-page"><p class="in-note">Four ways in. <strong>Feed</strong>: Quanta reads a public list on a schedule. <strong>Lookup</strong>: Quanta asks a service about your domains, with your key. <strong>Import</strong>: you paste or post what a tool produced. <strong>Reference</strong>: for analysts; not ingested.</p>
      <div class="in-cards">${list.map((s) => { const h = sourceHealth(s); const live = s.mode === "feed" || s.mode === "lookup"; return `<div class="in-card"><h4>${e(s.name)}</h4><span class="ui-muted">${e(s.category)}${s.needs ? ` &middot; needs ${e(s.needs)}` : ""}</span>
        <div class="in-chips">${chip(MODE[s.mode])}${live ? healthDot(h.state, h.label) : ""}${s.mode === "lookup" && !s.connected ? chip("no connection", { tone: "warn" }) : ""}</div>
        <p>${e(s.how)}</p>${s.last_status ? `<p class="ui-muted">Last: ${e(s.last_status)}${s.last_count != null ? `, ${s.last_count} record(s)` : ""}</p>` : ""}
        <div class="in-card-foot">${s.mode === "feed" || (s.mode === "lookup" && s.connected) ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-toggle="${e(s.id)}" data-on="${s.enabled ? 0 : 1}">${s.enabled ? "Turn off" : "Turn on"}</button><button type="button" class="ui-btn sx-btn-sm" data-run="${e(s.id)}" data-name="${e(s.name)}">Run now</button>` : s.mode === "lookup" ? '<a class="ui-btn sx-btn-sm" href="/connections" data-link>Add connection</a>' : ""}${s.url ? `<a href="${e(s.url)}" target="_blank" rel="noopener noreferrer">Site</a>` : ""}</div></div>`; }).join("")}</div></div>`;
    body().querySelectorAll("[data-toggle]").forEach((b) => b.addEventListener("click", () => run(() => api.darkwebEnable(b.dataset.toggle, { enabled: b.dataset.on === "1" }), "Saved.")));
    body().querySelectorAll("[data-run]").forEach((b) => b.addEventListener("click", () => run(async () => {
      let r = await api.darkwebRun(b.dataset.run, { confirm: false });
      if (r.preview_only) {
        const ok = await confirmBox({ title: `Run ${b.dataset.name} now`, confirmLabel: "Run now", body: `<p>${e(plainMessage(r.message))}</p>${(r.domains_that_would_be_sent || []).length ? `<p>Only these domains would be sent:</p><pre>${e(r.domains_that_would_be_sent.join("\n"))}</pre>` : ""}` });
        if (!ok) return null; r = await api.darkwebRun(b.dataset.run, { confirm: true });
      }
      return r;
    }, (r) => (r ? `Done: ${r.new} new hit(s), ${r.known} already known.${r.note ? ` ${r.note}` : ""}` : "Cancelled."))));
  }

  function terms() {
    const s = data.settings; const lines = (a) => (a || []).join("\n");
    const field = (name, label, hint) => `<label class="in-field"><span>${label}</span><textarea name="${name}" class="sx-field" rows="4" aria-describedby="h-${name}">${e(lines(data.terms[name]))}</textarea><small id="h-${name}" class="ui-muted">${hint}</small></label>`;
    body().innerHTML = `<div class="in-page"><p class="in-note">Terms never leave Quanta: feeds are downloaded whole and matched here. Only your <strong>domains</strong> are ever sent to a credential-exposure service. One per line.</p>
      <form id="tf" class="in-cols">${field("domains", "Your domains", "Sent to credential-exposure lookups you enable.")}${field("brands", "Brand, product and subsidiary names", "Matched locally. Under four characters only matches a whole victim name.")}${field("vendors", "Suppliers and partners", "Rated one level lower.")}${field("keywords", "Other keywords", "Matched locally.")}
        <div class="in-page"><label class="in-seg-wrap"><input type="checkbox" name="auto" ${s.auto_alert ? "checked" : ""}> A new hit also raises a SOC alert</label><div><button type="submit" class="ui-btn">Save terms</button></div>
        <p class="in-note">Severity, polling interval and other settings are in remediation/config/darkweb_watch.yaml.</p></div></form></div>`;
    $("#tf").addEventListener("submit", (ev) => { ev.preventDefault(); const f = ev.target; run(() => api.darkwebTerms({ domains: splitLines(f.domains.value), brands: splitLines(f.brands.value), vendors: splitLines(f.vendors.value), keywords: splitLines(f.keywords.value), settings: { auto_alert: f.auto.checked } }), "Terms saved."); });
  }

  function importTab() {
    const imp = data.sources.filter((s) => s.mode === "import" || s.mode === "guide");
    body().innerHTML = `<div class="in-page"><p class="in-note">Run your crawlers and monitoring tools in an isolated environment you control, then paste their output here, or have your pipeline post it to <code>POST /api/ingest/darkweb</code> with an API key that has the <code>darkweb:write</code> scope. Quanta keeps only the lines that name your watch terms and the onion addresses beside them; the rest is discarded.</p>
      <form id="imf" class="in-panel in-page"><label class="in-field"><span>Which tool or platform produced it</span><select name="source" class="sx-field">${imp.map((s) => `<option value="${e(s.id)}">${e(s.name)}</option>`).join("")}</select></label>
        <label class="in-field"><span>Output</span><textarea name="text" class="sx-field" rows="10" required></textarea></label><div><button type="submit" class="ui-btn">Match against my terms</button></div><div id="im-out" role="status" aria-live="polite"></div></form></div>`;
    $("#imf").addEventListener("submit", async (ev) => {
      ev.preventDefault(); const f = ev.target;
      try { const r = await api.darkwebImport({ source: f.source.value, text: f.text.value }); $("#im-out").innerHTML = `<div class="in-callout">${r.lines} lines read, ${r.onion_addresses} onion addresses seen: <strong>${r.new} new hit(s)</strong>, ${r.known} already known, ${r.alerts} alert(s) raised.</div>`; await load(); head(); paintTabs(); } catch (er) { toast(er.message, { tone: "bad" }); }
    });
  }

  wireTabBar($("#dw-tabs"), (id) => { S.tab = id; paint(); });
  pageActions(TABS.map(([id, l]) => ({ label: `Dark web watch: ${l}`, run: () => { S.tab = id; paint(); } })));
  pageKeys({ 1: () => { S.tab = "hits"; paint(); }, 2: () => { S.tab = "sources"; paint(); }, 3: () => { S.tab = "terms"; paint(); }, 4: () => { S.tab = "import"; paint(); } });
  autoRefresh(async () => { const a = document.activeElement; if (a && body().contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) return; try { await load(); if (alive) paint(); } catch { /* keep the last view */ } }, { every: 60000, onMode: setLive });
  try { await load(); } catch (er) { body().innerHTML = failState(er, "Dark web watch could not be loaded"); return; }
  paint();
}
