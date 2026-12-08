// AI Usage as a FinOps view: tokens, requests and spend by team, application, model and source, budgets with gauges that show where the period is heading, unusual days,
// models outside the approved list, and AI applications nobody has reviewed. Quanta stores counts only, never prompts or responses. A cost is shown only where the source
// reported it or you entered a price; a request with neither is counted separately and never as zero, and no unit price is computed from a partly unknown total.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, kpiTile, toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, tipAttr } from "../ui.js";
import { modal, liveBadge, segmented, onSeg } from "../sxKit.js";
import { kpiStrip, pageHead, pageActions, autoRefresh, replaceSearch, skeletonPage, tabBar, wireTabBar } from "../mxKit.js";
import { movingAverage, periodDelta, budgetGauge, budgetLabel, share, costPer, cacheSavings, anomalousDays, fmtCompact } from "../intelLogic.js";
import { failState, confirmBox, barRow, gauge, trendChart, resetHost, pageKeys } from "../intelKit.js";

export const title = "AI Usage";

const e = escapeHtml;
const fmt = (n) => (n === null || n === undefined ? "none" : Number(n).toLocaleString());
const usd = (n) => `$${Number(n || 0).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const TABS = [["overview", "Overview"], ["breakdown", "Breakdown"], ["budgets", "Budgets"], ["apps", "AI applications"]];
const DIMS = [["by_team", "Team"], ["by_application", "Application"], ["by_model", "Model"], ["by_source", "Source"], ["top_users", "User"]];
const STATE_TONE = { ok: "good", alert: "warn", exceeded: "bad" };

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const qs = new URLSearchParams(window.location.search);
  const S = { days: [7, 30, 90].includes(Number(qs.get("days"))) ? Number(qs.get("days")) : 30, tab: TABS.some(([k]) => k === qs.get("tab")) ? qs.get("tab") : "overview", dim: DIMS.some(([k]) => k === qs.get("by")) ? qs.get("by") : "by_team", mode: "idle" };
  let s = null; let apps = null; let avoided = null;
  const url = () => { const p = new URLSearchParams(); if (S.days !== 30) p.set("days", String(S.days)); if (S.tab !== "overview") p.set("tab", S.tab); if (S.tab === "breakdown" && S.dim !== "by_team") p.set("by", S.dim); replaceSearch(p.toString() ? `?${p}` : ""); };

  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "AI usage", sub: "Tokens and spend across the organization by team, application and model, budgets, unusual days, and AI tools nobody has reviewed. Quanta stores counts only, never prompts or responses.", rightHtml: '<span id="au-live"></span><span id="au-age"></span><button type="button" class="ui-btn" id="au-budget">Add budget</button>' })}
    <div id="au-cov"></div><div id="au-kpis" class="sx-kpis mx-kpis" hidden></div><div id="au-tabs" class="in-tabbar"></div><div id="au-body">${skeletonPage(4)}</div></div>`;
  const $ = (q) => container.querySelector(q);
  const body = () => $("#au-body");
  const setLive = (m) => { S.mode = m; $("#au-live").innerHTML = liveBadge(m); };

  async function load() {
    const [a, b] = await Promise.all([api.aiUsageSummary(S.days), api.aiApps()]);
    s = a; apps = b;
    try { avoided = (await api.decisionCalibration()).model_calls_avoided; } catch { avoided = null; }
    const age = $("#au-age"); age.innerHTML = dataAgeBadge(Date.now(), { label: "Updated", fresh: 120000, stale: 900000 }); mountDataAge(age);
  }
  function head() {
    const t = s.totals; const cp = costPer(t); const cs = cacheSavings(t); const srcs = s.coverage.sources_reporting;
    $("#au-cov").innerHTML = `<div class="in-callout ${srcs.length > 1 ? "" : "warn"}"><strong>What this covers.</strong> ${e(s.coverage.note)} Sources reporting: ${srcs.length ? srcs.map(e).join(", ") : "none yet"}. Add a provider connection on <a href="/connections" data-link>Connections</a>, send OpenTelemetry or gateway events with an API key, or upload a proxy log under AI applications.</div>`;
    const tile = (key, label, value, extra = {}) => ({ key, label, value, filterable: false, ...extra });
    kpiStrip($("#au-kpis"), [tile("tok", "Tokens", fmtCompact(t.tokens), { hint: `${fmt(t.tokens)} tokens in ${S.days} days.` }), tile("req", "Requests", fmt(t.requests)),
      tile("cost", "Known cost", usd(t.cost_usd), { hint: t.requests_with_unknown_cost ? `${fmt(t.requests_with_unknown_cost)} requests have no known cost and are not counted here.` : "Every request had a reported or priced cost.", tone: t.requests_with_unknown_cost ? "warn" : "" }),
      tile("unit", "Cost per 1,000 tokens", cp === null ? "n/a" : `$${cp.toFixed(4)}`, { hint: cp === null ? "Not computed while any request has an unknown cost." : "Known cost divided by tokens." }),
      tile("cache", "Input served from cache", t.cache_hit_pct === null ? "n/a" : `${t.cache_hit_pct}%`, { hint: cs ? `${fmt(cs.tokens)} input tokens read from cache.` : "No cache data reported." }),
      ...(avoided === null ? [] : [tile("avoid", "Model calls avoided", fmt(avoided), { hint: "Decisions Quanta's rules made without asking a model (an estimate of the calls a model-every-time design would have made)." })])], () => {});
  }
  const tabs = () => { $("#au-tabs").innerHTML = tabBar("AI usage sections", TABS.map(([id, label]) => ({ id, label, count: id === "budgets" ? s.budgets.length : id === "apps" ? apps.apps.length : undefined })), S.tab); };
  function show() { tabs(); url(); resetHost($("#au-body")); ({ overview, breakdown, budgets, apps: appsTab }[S.tab] || overview)(); }

  // ------------------------------------------------------------------ overview
  function overview() {
    const days = anomalousDays(s.daily, s.anomalies); const tokensPts = days.map((d) => ({ label: d.date, value: d.tokens, flagged: d.flagged, detail: `${d.date}: ${fmt(d.tokens)} tokens, ${fmt(d.requests)} requests, ${usd(d.cost_usd)}${d.flagged ? " (flagged as unusual)" : ""}` }));
    const costPts = days.map((d) => ({ label: d.date, value: d.cost_usd, flagged: d.flagged, detail: `${d.date}: ${usd(d.cost_usd)}` }));
    const dt = periodDelta(s.daily, "tokens"); const dc = periodDelta(s.daily, "cost_usd");
    const delta = (d, f) => (d === null ? '<span class="ui-muted">Not enough history for a week-on-week change.</span>' : `<span>${f(d.current)} in the last 7 days against ${f(d.previous)} the 7 before${d.change === null ? "" : `: ${d.change >= 0 ? "up" : "down"} ${Math.abs(Math.round(d.change * 100))}%`}.</span>`);
    body().innerHTML = `<div class="in-page"><div class="in-toolbar">${segmented("Period", [7, 30, 90].map((d) => ({ id: String(d), label: `${d} days` })), String(S.days))}</div>
      <div class="in-cols"><div class="in-panel"><h3>Tokens per day</h3>${tokensPts.length ? trendChart(tokensPts, { avg: movingAverage(tokensPts.map((p) => p.value), 7), label: "Tokens per day", fmt: fmtCompact }) : emptyState({ title: "No usage in this period", body: "Send events with an API key, add a provider connection, or widen the period.", actionLabel: "Connections", actionHref: "/connections", iconName: "ai" })}
          <div class="in-legend"><span><i></i>per day</span><span><i class="avg"></i>7-day average</span><span>Red dots are days flagged as unusual.</span></div><p>${delta(dt, fmtCompact)}</p></div>
        <div class="in-panel"><h3>Known cost per day</h3>${costPts.length ? trendChart(costPts, { color: "var(--ui-good)", avg: movingAverage(costPts.map((p) => p.value), 7), label: "Known cost per day", fmt: (v) => `$${v.toFixed(2)}` }) : '<p class="ui-muted">No cost recorded.</p>'}<p>${delta(dc, (v) => usd(v))}</p><p class="in-note">Days where some requests had no known cost under-count here.</p></div></div>
      <div class="in-cols"><div class="in-panel"><h3>Worth a look</h3>${s.anomalies.length ? `<ul class="mx-list">${s.anomalies.map((a) => `<li><strong>${e(a.date)}</strong> ${e(a.detail)}</li>`).join("")}</ul>` : '<p class="ui-muted">No day stands out against the rest of the period.</p>'}</div>
        <div class="in-panel"><h3>Models outside the approved list</h3>${s.outside_allowed_models && s.outside_allowed_models.length ? `<ul class="mx-list">${s.outside_allowed_models.map((m) => `<li><strong>${e(m.model)}</strong>: ${fmt(m.tokens)} tokens in ${fmt(m.requests)} requests</li>`).join("")}</ul><p class="in-note">The approved list is in <code>ai_usage_policy.yaml</code>. Quanta reports; it does not block.</p>` : '<p class="ui-muted">Every model in use is on the approved list (or no list is set).</p>'}</div></div>
      ${s.budgets.length ? `<div class="in-panel"><h3>Budgets</h3><div class="in-cards">${s.budgets.slice(0, 4).map((b) => { const g = budgetGauge(b); return `<div class="in-card"><h4>${e(budgetLabel(b))}</h4>${gauge({ ...g, label: budgetLabel(b) })}${chip(b.state, { tone: STATE_TONE[b.state] || "neutral" })}</div>`; }).join("")}</div></div>` : ""}</div>`;
    onSeg(body(), (id) => { S.days = Number(id); url(); refresh(); });
  }

  // ------------------------------------------------------------------ breakdown
  function breakdown() {
    const rows = share(s[S.dim] || [], "tokens").slice(0, 15); const unknown = (r) => r.cost_known_requests && !r.cost_complete;
    body().innerHTML = `<div class="in-page"><div class="in-toolbar">${segmented("Group by", DIMS.map(([id, label]) => ({ id, label })), S.dim)}<span class="ui-muted">Top ${rows.length} by tokens, last ${S.days} days.</span></div>
      ${rows.length ? `<div class="ui-table-wrap"><table class="in-table"><caption class="in-sr-only">Usage by ${e((DIMS.find(([k]) => k === S.dim) || [])[1] || "")}</caption><thead><tr><th>Name</th><th>Share of tokens</th><th class="num">Requests</th><th class="num">Tokens</th><th class="num">Cost</th></tr></thead><tbody>${rows.map((r) => `<tr><td>${e(r.name)}</td><td style="min-width:140px"><span class="in-meter" role="img" aria-label="${Math.round(r.share * 100)}% of tokens"><i style="width:${Math.round(r.share * 100)}%"></i></span> ${Math.round(r.share * 100)}%</td><td class="num">${fmt(r.requests)}</td><td class="num">${fmt(r.tokens)}</td><td class="num">${r.cost_known_requests ? usd(r.cost_usd) : "none"}${unknown(r) ? ` <span class="ui-muted" ${tipAttr("Some requests have no known cost")}>+ unknown</span>` : ""}</td></tr>`).join("")}</tbody></table></div>`
        : emptyState({ title: "Nothing recorded for this grouping", body: "Events that carry a team, application or user show up here.", iconName: "ai" })}</div>`;
    onSeg(body(), (id) => { S.dim = id; url(); breakdown(); });
  }

  // ------------------------------------------------------------------ budgets
  async function addBudget() {
    const r = await modal({ title: "Add a budget", confirmLabel: "Add budget", description: "A budget watches usage. It warns at the percentage you set; it never blocks.",
      body: `<div class="in-page"><label class="in-field"><span>Applies to</span><select id="b-scope" class="sx-field"><option value="org">Whole organization</option><option value="team">A team</option><option value="application">An application</option></select></label>
        <label class="in-field"><span>Team or application name (only for team or application)</span><input id="b-val" class="sx-field"></label><label class="in-field"><span>Period</span><select id="b-per" class="sx-field"><option value="month">Month</option><option value="week">Week</option><option value="day">Day</option></select></label>
        <label class="in-field"><span>Limit in US dollars</span><input id="b-usd" class="sx-field" type="number" min="0" step="0.01"></label><label class="in-field"><span>Limit in tokens</span><input id="b-tok" class="sx-field" type="number" min="0" step="1"></label><label class="in-field"><span>Warn at (%)</span><input id="b-pct" class="sx-field" type="number" min="1" max="100" value="80"></label></div>`,
      validate: (root) => { const sc = root.querySelector("#b-scope").value; if (sc !== "org" && !root.querySelector("#b-val").value.trim()) return "Name the team or application."; if (!root.querySelector("#b-usd").value && !root.querySelector("#b-tok").value) return "Set a dollar limit, a token limit, or both."; return ""; },
      collect: (root) => { const num = (v) => (v === "" ? null : Number(v)); return { scope: root.querySelector("#b-scope").value, scope_value: root.querySelector("#b-val").value.trim() || null, period: root.querySelector("#b-per").value, limit_usd: num(root.querySelector("#b-usd").value), limit_tokens: num(root.querySelector("#b-tok").value), alert_pct: Number(root.querySelector("#b-pct").value) }; } });
    if (!r) return;
    try { await api.aiAddBudget(r); toast("Budget added.", { tone: "good" }); S.tab = "budgets"; await refresh(); } catch (er) { toast(er.message, { tone: "bad" }); }
  }
  function budgets() {
    body().innerHTML = `<div class="in-page">${s.budgets.length ? `<div class="in-cards">${s.budgets.map((b) => { const g = budgetGauge(b); return `<div class="in-card"><h4>${e(budgetLabel(b))}</h4><span class="ui-muted">Period starting ${e(b.period_start)}</span>${gauge({ ...g, label: budgetLabel(b) })}
        <div class="in-chips">${chip(b.state, { tone: STATE_TONE[b.state] || "neutral" })}${g.willExceed ? chip("on track to exceed", { tone: "warn" }) : ""}${g.over ? chip("over the limit", { tone: "bad" }) : ""}</div><div class="in-card-foot"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-del="${b.id}">Delete</button></div></div>`; }).join("")}</div>
      <p class="in-note">The solid mark is the limit. The dashed mark is where the period is heading at the current rate.</p>`
      : `${emptyState({ title: "No budgets set", body: "A budget turns a number you care about into a warning before it is a bill.", iconName: "ai" })}<div><button type="button" class="ui-btn" id="au-empty-add">Add a budget</button></div>`}</div>`;
    body().querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async () => { if (!(await confirmBox({ title: "Delete this budget", confirmLabel: "Delete", danger: true, body: "<p>Usage is still recorded. Only the warning goes away.</p>" }))) return; try { await api.aiDeleteBudget(Number(b.dataset.del)); toast("Budget deleted.", { tone: "good" }); await refresh(); } catch (er) { toast(er.message, { tone: "bad" }); } }));
    const act = body().querySelector("#au-empty-add"); if (act) act.addEventListener("click", addBudget);
  }

  // ------------------------------------------------------------------ applications
  function appsTab() {
    body().innerHTML = `<div class="in-page"><p class="in-note">Recognised from the proxy, DNS or identity logs you give Quanta (${fmt(apps.known_services)} known AI services). New ones start as unreviewed. Quanta records and reports; it does not block.</p>
      ${apps.apps.length ? `<div class="ui-table-wrap"><table class="in-table"><caption class="in-sr-only">AI applications found</caption><thead><tr><th>Application</th><th>Domain</th><th class="num">Users</th><th class="num">Requests</th><th>Seen in</th><th>Status</th></tr></thead><tbody>${apps.apps.map((a) => `<tr><td>${e(a.name)}</td><td><code>${e(a.domain)}</code></td><td class="num">${fmt(a.users_seen)}</td><td class="num">${fmt(a.requests_seen)}</td><td>${a.signals.map(e).join(", ")}</td>
        <td><select class="sx-field" data-app="${a.id}" aria-label="Status of ${e(a.name)}">${["unreviewed", "sanctioned", "blocked"].map((st) => `<option value="${st}"${a.status === st ? " selected" : ""}>${st}</option>`).join("")}</select></td></tr>`).join("")}</tbody></table></div>`
        : emptyState({ title: "No AI applications found yet", body: "Upload a proxy or DNS export. Quanta matches its domains against a list of known AI services.", iconName: "search" })}
      <div class="in-panel in-page"><h3>Upload a proxy or DNS export</h3><p class="in-note">A CSV with <code>domain</code>, optional <code>user</code> and <code>count</code>, or any text log. It is read here; only domain, user and count are kept.</p><label class="in-field"><span>File</span><input type="file" id="disc-file"></label></div></div>`;
    body().querySelectorAll("[data-app]").forEach((sel) => sel.addEventListener("change", async () => { try { await api.aiSetApp(Number(sel.dataset.app), { status: sel.value }); toast("Saved.", { tone: "good" }); } catch (er) { toast(er.message, { tone: "bad" }); } }));
    $("#disc-file").addEventListener("change", async (ev) => { if (!ev.target.files[0]) return; try { const r = await api.aiDiscovery(ev.target.files[0], "proxy-log"); toast(`${r.services} AI service(s) found, ${r.new} new.`, { tone: "good" }); await refresh(); } catch (er) { toast(er.message, { tone: "bad" }); } });
  }

  async function refresh() { try { await load(); } catch (er) { if (alive) body().innerHTML = failState(er, "AI usage could not be loaded"); return; } if (!alive) return; head(); show(); }
  wireTabBar($("#au-tabs"), (id) => { S.tab = id; show(); });
  $("#au-budget").addEventListener("click", addBudget);
  pageActions([{ label: "AI usage: add a budget", run: addBudget }, ...[7, 30, 90].map((d) => ({ label: `AI usage: last ${d} days`, run: () => { S.days = d; refresh(); } })), ...TABS.map(([id, l]) => ({ label: `AI usage: ${l}`, run: () => { S.tab = id; show(); } }))]);
  pageKeys({ b: addBudget, 1: () => { S.tab = "overview"; show(); }, 2: () => { S.tab = "breakdown"; show(); }, 3: () => { S.tab = "budgets"; show(); }, 4: () => { S.tab = "apps"; show(); } });
  autoRefresh(async () => { const a = document.activeElement; if (a && body().contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName)) return; if (document.querySelector(".sx-modal-root")) return; try { await load(); if (alive) { head(); show(); } } catch { /* keep the last view */ } }, { every: 60000, onMode: setLive });
  await refresh();
}
