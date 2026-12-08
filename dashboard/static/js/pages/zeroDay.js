// Zero-day Watch as a live monitor: CISA KEV entries added recently for products the estate appears to run (a name match, not a version check), plus the stored
// coordinated-disclosure feed. Every panel says how old its data is and where it came from; the feed fetch asks first and says exactly what it will do.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, tipAttr } from "../ui.js";
import { liveBadge, segmented, onSeg, fmtWhen } from "../sxKit.js";
import { kpiStrip, pageHead, pageActions, autoRefresh, replaceSearch, skeletonPage, stackedBar } from "../mxKit.js";
import { zeroDayWindow, dueState, ageState, buildFeed } from "../intelLogic.js";
import { resetHost, failState, confirmBox, healthDot, barRow, pageKeys, plainMessage } from "../intelKit.js";

export const title = "Zero-day Watch";

const NOTE = "Vulnerabilities CISA has just confirmed are being exploited, in products your estate appears to run, that your scanners have not reported yet. A name match, not a version check: it tells you where to look first.";
const CVD_NOTE = "Anthropic's public coordinated-vulnerability-disclosure feed (red.anthropic.com/2026/cvd). Read only; nothing about your estate is sent. A CVE match is exact; a name match is not a version check. Built against public docs and never run against the live feed: the payload schema is assumed, so check the first fetch.";
const e = escapeHtml;
const WINDOWS = [7, 14, 30, 90];

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const qs = new URLSearchParams(window.location.search);
  const S = { days: WINDOWS.includes(Number(qs.get("days"))) ? Number(qs.get("days")) : 30, cve: qs.get("cve") || "", ransomware: false, mode: "idle" };
  let kev = null; let cvd = null; let fresh = null; let kevErr = null; let cvdErr = null; let loadedAt = null;

  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "Zero-day watch", sub: NOTE, rightHtml: '<span id="zd-live"></span><span id="zd-age"></span><button type="button" class="ui-btn ui-btn-ghost" id="zd-reload">Check now</button>' })}
    <div id="zd-health"></div><div id="zd-kpis" class="sx-kpis mx-kpis" hidden></div><div id="zd-body">${skeletonPage(4)}</div></div>`;
  const $ = (s) => container.querySelector(s);
  const url = () => { const p = new URLSearchParams(); if (S.days !== 30) p.set("days", String(S.days)); if (S.cve) p.set("cve", S.cve); replaceSearch(p.toString() ? `?${p}` : ""); };
  const setLive = (m) => { S.mode = m; $("#zd-live").innerHTML = liveBadge(m); };

  async function load() {
    const [a, b, c] = await Promise.allSettled([api.zeroDayWatch(S.days), api.cvdAdvisories(), api.threatIntelFreshness()]);
    kev = a.status === "fulfilled" ? a.value : null; kevErr = a.status === "rejected" ? a.reason : null;
    cvd = b.status === "fulfilled" ? b.value : null; cvdErr = b.status === "rejected" ? b.reason : null;
    fresh = c.status === "fulfilled" ? c.value : null;
    loadedAt = Date.now();
    const age = $("#zd-age"); if (age) { age.innerHTML = dataAgeBadge(loadedAt, { label: "Checked", fresh: 120000, stale: 900000 }); mountDataAge(age); }
  }

  function health() {
    const kevAge = fresh && fresh.available ? ageState(fresh.last_refreshed, Date.now(), { fresh: 26 * 3600000, stale: 72 * 3600000 }) : { state: "unknown", label: "never" };
    const adv = (cvd && cvd.advisories) || [];
    const newest = adv.map((x) => Date.parse(x.published)).filter(Number.isFinite).sort((x, y) => y - x)[0];
    const cvdAge = newest ? ageState(newest, Date.now(), { fresh: 7 * 86400000, stale: 60 * 86400000 }) : { state: "unknown", label: "none stored" };
    const dot = (name, err, a, extra = "") => `<span class="in-strip">${name}: ${err ? healthDot("error", "failing") : a.state === "unknown" ? healthDot("never", a.label) : healthDot(a.state === "stale" ? "stale" : "ok", a.label)} ${extra}</span>`;
    $("#zd-health").innerHTML = `<div class="in-row">${dot("CISA KEV and EPSS data", kevErr, kevAge, fresh && fresh.available ? `<span class="ui-muted">${fresh.cve_count.toLocaleString()} CVEs covered</span>` : "")}
      ${dot("Disclosure feed", cvdErr, cvdAge, cvd ? `<span class="ui-muted">${cvd.total} stored</span>` : "")}</div>`;
  }

  function kpis() {
    const w = zeroDayWindow(kev || {});
    const t = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#zd-kpis"), [
      t("ent", `Added in ${S.days} days`, w.entries ?? "n/a", { hint: "Entries CISA added to its Known Exploited Vulnerabilities catalog in this window." }),
      t("trk", "Already your findings", w.tracked ?? "n/a", { hint: "Your scanners already report these, so the queue covers them." }),
      t("mat", "Look like your products", w.matches, { tone: w.matches ? "warn" : "good", hint: "Name matches with no finding yet. Check the version." }),
      t("rw", "Used by ransomware", w.ransomware, { tone: w.ransomware ? "danger" : "good" }),
      t("od", "Past CISA due date", w.overdue, { tone: w.overdue ? "danger" : "good", hint: "The federal remediation due date has passed." }),
      t("cvd", "Disclosures matched", cvd ? cvd.matched : "n/a", { tone: cvd && cvd.matched ? "warn" : "" }),
    ], () => {});
  }

  function draw() {
    resetHost($("#zd-body"));
    const items = ((kev && kev.items) || []).filter((i) => (!S.cve || i.cve.toLowerCase() === S.cve.toLowerCase()) && (!S.ransomware || i.ransomware));
    const cvdMatches = (cvd && cvd.matches) || [];
    $("#zd-body").innerHTML = `<div class="in-cols in-cols-2"><div class="in-page"><div class="in-toolbar">${segmented("Window in days", WINDOWS.map((d) => ({ id: String(d), label: `${d} days` })), String(S.days))}
        <label class="in-seg-wrap"><input type="checkbox" id="zd-rw" ${S.ransomware ? "checked" : ""}> Ransomware only</label>${S.cve ? `<button type="button" class="mx-fchip" id="zd-clear">${e(S.cve)} &times;</button>` : ""}<span class="ui-muted mx-count" role="status" aria-live="polite">${items.length} match${items.length === 1 ? "" : "es"}</span></div>
      ${kevErr ? failState(kevErr, "The CISA catalog check failed") : items.length ? `<ol class="in-feed" aria-label="CISA KEV matches">${items.map((i) => { const d = dueState(i.due_date); return `<li class="in-item in-tone-${i.ransomware ? "bad" : "warn"}"><div class="in-item-main"><div class="in-item-title">${chip(i.ransomware ? "Ransomware" : "KEV", { tone: i.ransomware ? "bad" : "warn" })}<strong>${e(i.cve)}</strong><span>${e(i.vendor)} ${e(i.product)}</span></div>
          <p class="in-item-why"><b>Why it matched.</b> Your estate has ${e(i.matched_on.join(" and "))} (${e(i.seen_in.join(", "))}).</p><p class="ui-muted">${e(i.name || "")}</p>
          <div class="in-item-meta"><span>Added ${e(i.date_added)}</span>${d.state === "none" ? "" : chip(d.label, { tone: d.state === "overdue" ? "bad" : d.state === "today" ? "warn" : "neutral" })}<a href="/queue?q=${encodeURIComponent(i.cve)}" data-link>Findings with this CVE</a><a href="/threat-intel?cve=${encodeURIComponent(i.cve)}" data-link>In the intel feed</a></div>
          <details><summary class="ui-muted">Required action</summary><p>${e(i.required_action || "none given")}</p></details></div></li>`; }).join("")}</ol>`
        : emptyState({ title: S.cve || S.ransomware ? "Nothing matches the filter" : "Nothing new matches your estate", body: "Entries appear when CISA adds a product whose name matches something in your asset inventory or findings and no finding exists for it yet.", actionLabel: "Asset inventory", actionHref: "/assets", iconName: "signal" })}
      ${kev ? `<p class="in-note">${e(kev.note)}</p>` : ""}</div>
      <aside class="in-page"><div class="in-panel"><h3>Anthropic disclosure feed</h3><p class="in-note">${e(CVD_NOTE)}</p>
        <div class="in-actions"><button type="button" class="ui-btn ui-btn-ghost" id="cvd-test">Test connection</button><button type="button" class="ui-btn" id="cvd-fetch">Fetch feed</button></div><p class="ui-muted" id="cvd-msg" role="status" aria-live="polite"></p>
        ${cvdErr ? failState(cvdErr, "The feed could not be read") : `<p>${cvd.total} stored, ${cvd.with_cve} with a CVE, <strong>${cvd.matched}</strong> matching your estate.</p>
        ${cvdMatches.length ? `<ul class="in-history">${cvdMatches.slice(0, 8).map((m) => `<li><a href="${e(m.url)}" target="_blank" rel="noopener noreferrer">${e(m.title || m.id)}</a><small>${e(m.vendor)} ${e(m.product)}, ${e(m.severity || "no severity")}, ${e(m.match_basis.join(" + "))}${m.finding_ids.length ? `, findings ${e(m.finding_ids.join(", "))}` : ""}</small></li>`).join("")}</ul>`
          : emptyState({ title: "No stored advisory matches", body: cvd.total ? "None of the stored advisories names something you run." : "Nothing is stored yet. Fetch the feed to read it.", iconName: "document" })}`}</div></aside></div>`;
    onSeg($("#zd-body"), (id) => { S.days = Number(id); url(); refresh(); });
    $("#zd-rw").addEventListener("change", (ev) => { S.ransomware = ev.target.checked; draw(); });
    const clr = $("#zd-clear"); if (clr) clr.addEventListener("click", () => { S.cve = ""; url(); draw(); });
    const msg = $("#cvd-msg");
    $("#cvd-test").addEventListener("click", async () => { msg.textContent = "Testing..."; try { await api.cvdTest(); msg.textContent = "The feed answered."; } catch (er) { msg.textContent = er.message; } });
    $("#cvd-fetch").addEventListener("click", async () => {
      try {
        const pre = await api.cvdFetch({ confirm: false });
        if (!(await confirmBox({ title: "Fetch the disclosure feed", confirmLabel: "Fetch now", body: `<p>${e(plainMessage(pre.message))}</p><p class="ui-muted">Read only. Nothing about your estate is sent.</p>` }))) return;
        msg.textContent = "Fetching...";
        const res = await api.cvdFetch({ confirm: true });
        msg.textContent = `${res.fetched} fetched, ${res.new} new, ${res.updated} updated.`; toast("Disclosure feed fetched.", { tone: "good" });
        await refresh();
      } catch (er) { msg.textContent = er.message; }
    });
  }

  async function refresh() { await load(); if (!alive) return; health(); kpis(); draw(); }
  $("#zd-reload").addEventListener("click", () => { refresh(); });
  pageActions([{ label: "Zero-day watch: check now", run: () => refresh() }, ...WINDOWS.map((d) => ({ label: `Zero-day watch: last ${d} days`, run: () => { S.days = d; url(); refresh(); } }))]);
  pageKeys({ r: () => refresh() });
  autoRefresh(refresh, { every: 120000, onMode: setLive });
  await refresh();
}
