// Reports: build a security report from live data, preview it, download it (HTML or Markdown) and schedule it by email. A report is a snapshot of the data Quanta holds right now:
// there is no history store yet, so every period summarises the same current moment, and the page says so. Scheduling edits report_schedule_rules.yaml through the same
// save API as before, after a review of the exact change; email only goes out when an administrator has configured SMTP on the server.
import { api } from "../api.js";
import { toast, emptyState, onCleanup, dataAgeBadge, mountDataAge, touchDataAge, registerShortcutHelp, debounce, kpiTile, mountCounters } from "../ui.js";
import { modal, copyText, downloadText, segmented, onSeg, relTime } from "../sxKit.js";
import { tabBar, wireTabBar, pageActions, replaceSearch, readJson, writeJson, stackedBar, selectableTable, popover } from "../mxKit.js";
import { esc, badge, panel, barRows, field, options, problemList, listen } from "../asKit.js";
import { savebarHtml, reviewAndSave, historyHtml } from "../studioKit.js";
import { makeStudio, parseYaml } from "../policyLogic.js";
import {
  PERIODS, periodLabel, REPORT_SECTIONS, REPORT_TEMPLATES, reportToMarkdown, reportHistoryPush, recipientsProblems, SCHEDULE_SCOPES, SCHEDULE_CADENCES, addSubscriptionText, uniqueSubscriptionId,
  setSubscriptionEnabled, plural,
} from "../appsecLogic.js";

export const title = "Reports";

const NOTE = "Build a security report from live data, preview it, download it, and schedule it by email. A report is a snapshot of what Quanta holds right now: there is no history store yet, so every period summarises the same current moment.";
const TABS = [{ id: "build", label: "Build a report" }, { id: "schedule", label: "Schedule by email" }, { id: "history", label: "Schedule history" }];
const HISTORY_KEY = "quanta.report.history";
const SCOPE_LABEL = { all: "Everything", "infra-vm": "Infrastructure", sca: "Dependencies (SCA)", "cert-mgmt": "Certificates", dast: "Running app (DAST)", iac: "Infrastructure as code", secrets: "Secrets", runtime: "Container runtime", "ai-ml": "AI and ML" };
const TIER_COLOR = { "auto-approvable": "var(--sx-good)", "needs-change-approval": "var(--sx-warn)", "manual-only": "var(--sx-crit)" };
const PRI = { Critical: "critical", High: "high", Medium: "warn", Low: "neutral" };

export async function render(container) {
  let admin = false;
  try { admin = ((await api.authMe()).user || {}).role === "admin"; } catch { admin = false; }
  const qs = new URLSearchParams(window.location.search);
  const tpl0 = REPORT_TEMPLATES.find((t) => t.id === qs.get("template")) || REPORT_TEMPLATES[0];
  const S = {
    tab: TABS.some((t) => t.id === qs.get("tab")) ? qs.get("tab") : "build", template: tpl0.id, period: PERIODS.includes(qs.get("period")) ? qs.get("period") : tpl0.period, scope: SCHEDULE_SCOPES.includes(qs.get("scope")) ? qs.get("scope") : "all", team: qs.get("team") || "",
    sections: (qs.get("sections") ? qs.get("sections").split(",").filter((s) => REPORT_SECTIONS.some((x) => x.id === s)) : tpl0.sections), data: null, loading: false, err: "", generatedFor: "", teams: [], smtp: null, history: readJson(HISTORY_KEY, []), studio: null, loadedAt: Date.now(),
  };
  if (!S.sections.length) S.sections = tpl0.sections;
  let alive = true; onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>Reports</h2><p>${esc(NOTE)}</p></div><div class="sx-row"><span id="rp-age">${dataAgeBadge(S.loadedAt, { label: "Page loaded" })}</span></div></div>
    <div id="rp-tabs">${tabBar("Report views", TABS, S.tab)}</div><div id="rp-body"></div><div id="rp-save"></div></div>`;
  mountDataAge(container);
  const urlSync = () => {
    const p = new URLSearchParams();
    if (S.tab !== "build") p.set("tab", S.tab);
    if (S.template !== REPORT_TEMPLATES[0].id) p.set("template", S.template);
    if (S.period !== (REPORT_TEMPLATES.find((t) => t.id === S.template) || REPORT_TEMPLATES[0]).period) p.set("period", S.period);
    if (S.scope !== "all") p.set("scope", S.scope);
    if (S.team) p.set("team", S.team);
    const def = (REPORT_TEMPLATES.find((t) => t.id === S.template) || REPORT_TEMPLATES[0]).sections.join(",");
    if (S.sections.join(",") !== def) p.set("sections", S.sections.join(","));
    replaceSearch(p.toString() ? `?${p}` : "");
  };

  // ------------------------------------------------------------------ build and preview
  const orderedSections = () => REPORT_SECTIONS.map((s) => s.id).filter((id) => S.sections.includes(id));
  const reportKey = () => `${S.period}|${S.scope}|${S.team}`;
  const generate = debounce(async () => {
    if (!alive) return;
    S.loading = true; S.err = ""; paintPreview();
    const key = reportKey();
    try { const d = await api.reportGenerate(S.period, S.scope, S.team); if (!alive || key !== reportKey()) return; S.data = d; S.generatedFor = key; }
    catch (e) { if (alive) S.err = e.message || "The report could not be generated."; }
    S.loading = false; if (alive) paintPreview();
  }, 250);

  function paintBuild() {
    $("#rp-body").innerHTML = `<div class="as-grid2" style="grid-template-columns:minmax(0,320px) minmax(0,1fr)"><div style="display:grid;gap:12px;align-content:start">
        ${panel("Start from a template", `<div class="as-templates" role="group" aria-label="Report templates">${REPORT_TEMPLATES.map((t) => `<button type="button" class="as-template" data-tpl="${esc(t.id)}" aria-pressed="${t.id === S.template}"><strong>${esc(t.label)}</strong><small>${esc(t.blurb)}</small></button>`).join("")}</div>`)}
        ${panel("Shape it", `<div class="as-form"><div><span class="ui-muted" style="font-size:.78rem">Period</span>${segmented("Report period", PERIODS.map((p) => ({ id: p, label: periodLabel(p) })), S.period)}</div>
          ${field("Scope", `<select id="rb-scope" class="as-field">${options(SCHEDULE_SCOPES.map((s) => ({ value: s, label: SCOPE_LABEL[s] || s })), S.scope)}</select>`, "Limit the report to one kind of finding.")}
          ${field("Team (optional)", `<input type="text" id="rb-team" class="as-field" list="rb-teams" value="${esc(S.team)}" placeholder="All teams" autocomplete="off"><datalist id="rb-teams">${S.teams.map((t) => `<option value="${esc(t)}">`).join("")}</datalist>`, "A team name as it appears in asset ownership.")}
          <fieldset style="border:0;padding:0;margin:0"><legend class="ui-muted" style="font-size:.78rem">Sections</legend>${REPORT_SECTIONS.map((s) => `<label class="check"><input type="checkbox" data-sec="${esc(s.id)}" ${S.sections.includes(s.id) ? "checked" : ""}> ${esc(s.label)}</label>`).join("")}</fieldset></div>`)}
        <div id="rp-recent"></div></div>
      <div><div class="as-row" style="margin-bottom:8px" id="rp-actions"></div><div id="rp-preview"></div></div></div>`;
    paintRecent(); paintActions(); paintPreview();
    $("#rp-body").querySelectorAll("[data-tpl]").forEach((b) => b.addEventListener("click", () => { const t = REPORT_TEMPLATES.find((x) => x.id === b.dataset.tpl); S.template = t.id; S.period = t.period; S.sections = t.sections.slice(); urlSync(); paintBuild(); generate(); }));
    onSeg($("#rp-body"), (id) => { S.period = id; urlSync(); paintBuild(); generate(); });
    $("#rb-scope").addEventListener("change", (e) => { S.scope = e.target.value; urlSync(); generate(); paintActions(); });
    $("#rb-team").addEventListener("input", debounce((e) => { S.team = e.target.value.trim(); urlSync(); generate(); paintActions(); }, 400));
    $("#rp-body").querySelectorAll("[data-sec]").forEach((c) => c.addEventListener("change", () => {
      const next = REPORT_SECTIONS.map((s) => s.id).filter((id) => ($(`[data-sec="${id}"]`) || {}).checked);
      if (!next.length) { c.checked = true; toast("A report needs at least one section.", { tone: "warn" }); return; }
      S.sections = next; urlSync(); paintPreview(); paintActions();
    }));
  }
  const htmlHref = () => `/api/reports/generate.html?period=${encodeURIComponent(S.period)}${S.scope !== "all" ? `&scope=${encodeURIComponent(S.scope)}` : ""}${S.team ? `&team=${encodeURIComponent(S.team)}` : ""}&download=true`;
  function paintActions() {
    const el = $("#rp-actions"); if (!el) return;
    const ready = S.data && S.generatedFor === reportKey() && !S.err;
    el.innerHTML = `<a class="ui-btn sx-btn-sm" href="${esc(htmlHref())}" id="rp-html" rel="noopener" ${ready ? "" : 'aria-disabled="true"'}>Download HTML</a>
      <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="rp-md" ${ready ? "" : "disabled"}>Download Markdown</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="rp-copy" ${ready ? "" : "disabled"}>Copy Markdown</button>
      <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="rp-link">Copy link to this setup</button>`;
    const note = (kind) => { S.history = reportHistoryPush(S.history, { period: S.period, template: S.template, scope: S.scope, team: S.team, sections: S.sections, kind, at: new Date().toISOString() }); writeJson(HISTORY_KEY, S.history); paintRecent(); };
    $("#rp-html").addEventListener("click", (e) => { if (!ready) { e.preventDefault(); return; } note("html"); });
    $("#rp-md").addEventListener("click", () => { downloadText(`quanta-${S.period}-report.md`, reportToMarkdown(S.data, orderedSections())); note("md"); });
    $("#rp-copy").addEventListener("click", async () => { await copyText(reportToMarkdown(S.data, orderedSections()), "Markdown copied"); note("copy"); });
    $("#rp-link").addEventListener("click", () => copyText(`${window.location.origin}${window.location.pathname}${window.location.search}`, "Link copied"));
  }
  function paintRecent() {
    const el = $("#rp-recent"); if (!el) return;
    el.innerHTML = panel("Recent downloads on this browser", S.history.length ? `<ul class="mx-list">${S.history.slice(0, 6).map((h, i) => `<li><button type="button" class="as-link" data-redo="${i}">${esc(periodLabel(h.period))} ${esc((REPORT_TEMPLATES.find((t) => t.id === h.template) || { label: h.template }).label)}${h.scope && h.scope !== "all" ? ` (${esc(SCOPE_LABEL[h.scope] || h.scope)})` : ""}</button> <span class="ui-muted">${esc(h.kind)}, ${esc(relTime(h.at))}</span></li>`).join("")}</ul><p class="as-note">Kept only in this browser. Select one to set the builder up the same way.</p>` : `<p class="as-note">Nothing downloaded from this browser yet.</p>`);
    el.querySelectorAll("[data-redo]").forEach((b) => b.addEventListener("click", () => { const h = S.history[Number(b.dataset.redo)]; S.template = h.template; S.period = h.period; S.scope = h.scope || "all"; S.team = h.team || ""; S.sections = (h.sections && h.sections.length ? h.sections : REPORT_SECTIONS.map((s) => s.id)); urlSync(); paintBuild(); generate(); }));
  }

  function paintPreview() {
    const el = $("#rp-preview"); if (!el) return;
    if (S.err) { el.innerHTML = `<div class="as-panel">${emptyState({ title: "The report could not be generated", body: S.err, iconName: "risk" })}</div>`; paintActions(); return; }
    if (!S.data) { el.innerHTML = `<div class="as-paper" aria-busy="true"><div class="ui-skel ui-skel-card"><i class="ui-skel-line w50 tall"></i><i class="ui-skel-line"></i><i class="ui-skel-line w80"></i></div></div>`; return; }
    const d = S.data; const has = (id) => S.sections.includes(id); const stale = S.loading || S.generatedFor !== reportKey();
    const tile = (label, value, href, tone = "", hint = "") => `<div class="sx-kpi-cell">${kpiTile({ label, value, href, tone, hint })}</div>`;
    const tiers = Object.entries(d.risk_tier_counts || {}); const assets = Object.entries(d.asset_type_breakdown || {}).sort((a, b) => b[1] - a[1]).slice(0, 8);
    el.innerHTML = `<article class="as-paper" aria-label="Report preview"${stale ? ' aria-busy="true"' : ""} style="${stale ? "opacity:.6" : ""}">
      <header><h3 style="margin:0">Quanta ${esc(periodLabel(d.period))} security report</h3><p class="as-note" style="margin:2px 0 0">Generated ${esc(String(d.generated_at).replace("T", " ").slice(0, 19))} UTC${d.scope && d.scope !== "all" ? ` &middot; scope: ${esc(SCOPE_LABEL[d.scope] || d.scope)}` : ""}${d.team ? ` &middot; team: ${esc(d.team)}` : ""}${stale ? " &middot; updating..." : ""}</p>${d.scope_note ? `<p class="as-note">${esc(d.scope_note)}</p>` : ""}</header>
      <p class="as-inline-warn" style="margin:0">Snapshot: no history is stored, so the ${esc(d.period)} report shows the same current data as any other period.</p>
      ${has("sla") ? `<section><h4 style="margin:0 0 6px">SLA position</h4><div class="sx-kpis mx-kpis">${tile("SLA breached", d.sla.breached, "/queue?slaStatus=breached", d.sla.breached ? "danger" : "good")}${tile("SLA at risk", d.sla.at_risk, "/queue?slaStatus=at_risk", d.sla.at_risk ? "warn" : "good")}${tile("On track", d.sla.on_track, "/queue?slaStatus=on_track", "good")}</div></section>` : ""}
      ${has("threat") ? `<section><h4 style="margin:0 0 6px">Threat intelligence</h4><div class="sx-kpis mx-kpis">${tile("CISA KEV-listed", d.kev_count, "/queue?kevOnly=true", d.kev_count ? "danger" : "good", "Confirmed exploited in the wild.")}${tile("EPSS 50% or more", d.high_epss_count, "/queue?highEpssOnly=true", d.high_epss_count ? "warn" : "good")}</div></section>` : ""}
      ${has("volume") ? `<section><h4 style="margin:0 0 6px">Findings and playbooks</h4><div class="sx-kpis mx-kpis">${tile("Infrastructure findings", d.remediation_total, "/queue")}${tile("Code vulnerabilities", d.quanta_scan_total, "/quanta-scan", "", `${d.quanta_scan_auto_fixable ?? 0} auto-fixable`)}${tile("Playbooks generated", d.playbook_count, "/remediate")}</div>
        ${tiers.length ? `<div style="margin-top:10px">${stackedBar(tiers.map(([k, v]) => ({ label: k, value: v, color: TIER_COLOR[k] || "var(--sx-info)" })), { label: "Findings by risk tier", height: 10 })}<p class="as-note">${tiers.map(([k, v]) => `${esc(k)}: ${v.toLocaleString()}`).join(" &middot; ")}</p></div>` : ""}
        ${assets.length ? `<div style="margin-top:10px">${barRows(assets.map(([label, value]) => ({ label, value })))}</div>` : ""}</section>` : ""}
      ${has("top") ? `<section><h4 style="margin:0 0 6px">Top priority findings</h4>${d.top_priority_findings.length ? `<div class="as-scroll"><table class="data-table"><thead><tr><th scope="col">ID</th><th scope="col">Priority</th><th scope="col">Asset</th><th scope="col">Title</th></tr></thead><tbody>${d.top_priority_findings.map((f) => `<tr><td><a href="/queue?highlight=${encodeURIComponent(f.id)}" data-link>${esc(f.id)}</a></td><td>${badge(PRI[f.priority] || "neutral", f.priority)}</td><td>${esc(f.asset)}</td><td>${esc(f.title)}</td></tr>`).join("")}</tbody></table></div>` : `<p class="as-note">No findings to rank.</p>`}</section>` : ""}</article>`;
    mountCounters(el); paintActions();
  }

  // ------------------------------------------------------------------ schedule
  const subsOf = (text) => { const v = parseYaml(text); const s = v && v.value && v.value.subscriptions; return Array.isArray(s) ? s : []; };
  function paintSchedule() {
    const subs = (() => { try { return subsOf(S.studio.draft); } catch { return []; } })(); const savedIds = (() => { try { return subsOf(S.studio.saved).map((x) => x.id); } catch { return []; } })();
    const v = S.studio.validation(); const smtp = S.smtp;
    $("#rp-body").innerHTML = `${panel("Email delivery", smtp ? (smtp.smtp_configured ? `<p class="as-inline-ok" style="margin:0">SMTP is configured: schedules deliver from <code>${esc(smtp.from_address)}</code> once enabled.</p>` : `<p class="as-inline-warn" style="margin:0">SMTP is not configured on this server, so a schedule can be saved but nothing is sent until an administrator sets <code>SMTP_HOST</code>, <code>SMTP_PORT</code> and <code>SMTP_FROM_ADDRESS</code>. Due schedules are logged as skipped, never silently dropped.</p>`) : `<p class="as-note">Delivery status could not be loaded.</p>`, { actions: `<a class="as-link" href="/notification-settings" data-link>Notification settings</a>` })}
      ${panel(`Subscriptions (${subs.length})`, subs.length ? `<div id="sub-table"></div>` : emptyState({ title: "No schedule yet", body: "A subscription sends one report, for one kind of finding and one team, on a cadence, to a list of recipients. Add one to start. Nothing sends until SMTP is configured.", iconName: "document" }), { actions: admin ? `<button type="button" class="ui-btn sx-btn-sm" id="sub-add">Add a subscription</button>` : `<span class="ui-muted">Administrators can edit the schedule.</span>` })}
      <details class="as-panel"${v.ok ? "" : " open"}><summary class="as-link">Edit the file directly</summary><textarea class="as-editor${v.ok ? "" : " invalid"}" id="y-text" spellcheck="false" aria-label="Report schedule YAML" aria-describedby="y-problems">${esc(S.studio.draft)}</textarea><div id="y-problems">${problemList(v)}</div><p class="as-note">Plain YAML; the comments explain each field. The server checks it again on save and rejects an invalid file.</p></details>
      <p class="as-note">For per-team critical, zero-day and threat-intel email alerts (a different feature) see <a href="/notification-settings" data-link>Notification settings</a>.</p>`;
    if (subs.length) selectableTable($("#sub-table"), {
      columns: [
        { key: "id", label: "Subscription", width: 240, render: (s) => `<span class="as-mono">${esc(s.id)}</span>${savedIds.includes(s.id) ? "" : ` ${badge("warn", "unsaved")}`}`, csv: (s) => s.id },
        { key: "scope", label: "Scope", width: 150, render: (s) => esc(SCOPE_LABEL[s.scope] || s.scope), csv: (s) => s.scope },
        { key: "team", label: "Team", width: 160, render: (s) => esc(s.team || ""), csv: (s) => s.team },
        { key: "cad", label: "Cadence", width: 110, render: (s) => esc(s.cadence), csv: (s) => s.cadence },
        { key: "rec", label: "Recipients", width: 240, render: (s) => esc((s.recipients || []).join(", ")), csv: (s) => (s.recipients || []).join(" ") },
        { key: "on", label: "Enabled", width: 110, render: (s) => (admin ? `<label class="as-toggle"><input type="checkbox" data-subon="${esc(s.id)}" ${s.enabled === false ? "" : "checked"} aria-label="Enabled: ${esc(s.id)}"> ${s.enabled === false ? "Off" : "On"}</label>` : badge(s.enabled === false ? "neutral" : "good", s.enabled === false ? "Off" : "On")), csv: (s) => (s.enabled === false ? "off" : "on") },
      ], rows: subs, rowKey: (s) => s.id, caption: "Report subscriptions", csvName: "quanta-report-subscriptions", rowHeight: 48, maxHeight: 360,
    });
    paintSavebar();
  }
  function paintSavebar() { $("#rp-save").innerHTML = S.tab === "schedule" && S.studio.dirty() ? savebarHtml(S.studio) : ""; }
  async function addSubscription() {
    const existing = (() => { try { return subsOf(S.studio.draft).map((s) => s.id); } catch { return []; } })();
    const sub = await modal({ title: "Add a subscription", confirmLabel: "Add to the schedule", description: "This adds an entry to the schedule. You review the change and save it afterwards; nothing is sent until SMTP is configured.", wide: true,
      body: `<div class="as-form">${field("Scope", `<select id="n-scope">${options(SCHEDULE_SCOPES.map((s) => ({ value: s, label: SCOPE_LABEL[s] || s })), "all")}</select>`)}${field("Team", `<input type="text" id="n-team" list="rb-teams2" placeholder="Team name as in asset ownership" autocomplete="off"><datalist id="rb-teams2">${S.teams.map((t) => `<option value="${esc(t)}">`).join("")}</datalist>`)}${field("Cadence", `<select id="n-cad">${options(SCHEDULE_CADENCES, "monthly")}</select>`)}${field("Recipients", `<textarea id="n-rec" rows="2" placeholder="name@example.com, other@example.com"></textarea>`, "Email addresses separated by commas or spaces.")}</div>`,
      validate: (d) => { if (!d.querySelector("#n-team").value.trim()) return "Enter the team this report is for."; return recipientsProblems(d.querySelector("#n-rec").value).error || ""; },
      collect: (d) => ({ scope: d.querySelector("#n-scope").value, team: d.querySelector("#n-team").value.trim(), cadence: d.querySelector("#n-cad").value, recipients: recipientsProblems(d.querySelector("#n-rec").value).list }) });
    if (!sub) return;
    S.studio.setDraft(addSubscriptionText(S.studio.draft, { id: uniqueSubscriptionId(existing, sub.scope, sub.team, sub.cadence), ...sub, enabled: true }));
    paintSchedule(); toast("Added to the draft. Review and save to apply it.", { tone: "info" });
  }
  async function review() {
    const saved = await reviewAndSave({ studio: S.studio, title: "Save the report schedule?", noun: "the report schedule", admin, save: (text) => api.saveReportSchedule(text), savedMessage: "Report schedule saved." });
    if (saved) { paintSchedule(); }
  }
  listen(container, "click", (e) => {
    const t = e.target;
    if (t.closest("#sub-add")) addSubscription();
    const s = t.closest("[data-studio]");
    if (s && s.dataset.studio === "revert") { S.studio.revert(); paintSchedule(); toast("Changes discarded.", { tone: "info" }); }
    if (s && s.dataset.studio === "review") review();
  });
  listen(container, "change", (e) => {
    const c = e.target.closest("[data-subon]"); if (!c) return;
    const next = setSubscriptionEnabled(S.studio.draft, c.dataset.subon, c.checked);
    if (next === null) { toast("That subscription is not a plain entry in the file. Change it in the YAML below.", { tone: "warn" }); c.checked = !c.checked; return; }
    S.studio.setDraft(next); paintSchedule();
  });
  listen(container, "input", (e) => {
    if (e.target.id !== "y-text") return;
    S.studio.setDraft(e.target.value); const v = S.studio.validation();
    $("#y-problems").innerHTML = problemList(v); e.target.classList.toggle("invalid", !v.ok); paintSavebar();
  });

  async function paintHistory() {
    $("#rp-body").innerHTML = panel("Audit trail", `<div id="h-list" class="as-note">Loading...</div>`);
    const html = await historyHtml("policy.report_schedule.save", { empty: "Saves of the schedule are recorded here with who made them and how many lines changed. Recipient addresses are deliberately not copied into the log." });
    if (alive && S.tab === "history") $("#h-list").outerHTML = `<div id="h-list">${html}</div>`;
  }

  async function show() {
    $("#rp-save").innerHTML = "";
    if (S.tab === "build") { paintBuild(); if (!S.data || S.generatedFor !== reportKey()) generate(); }
    else if (S.tab === "schedule") { if (!S.studio) { try { const r = await api.getReportSchedule(); S.studio = makeStudio(r.rules_text); } catch (e) { $("#rp-body").innerHTML = `<div class="as-panel">${emptyState({ title: "The schedule could not be loaded", body: e.message, iconName: "risk" })}</div>`; return; } } if (alive) paintSchedule(); }
    else paintHistory();
  }
  const setTab = (id) => { S.tab = id; container.querySelectorAll(".mx-tabs [data-tab]").forEach((b) => { b.setAttribute("aria-selected", String(b.dataset.tab === id)); b.tabIndex = b.dataset.tab === id ? 0 : -1; }); urlSync(); show(); };
  wireTabBar($("#rp-tabs .mx-tabs"), setTab);

  Promise.all([api.notificationStatus().catch(() => null), api.teams().catch(() => ({ teams: [] }))]).then(([smtp, teams]) => {
    if (!alive) return; S.smtp = smtp; S.teams = ((teams && teams.teams) || []).map((t) => (typeof t === "string" ? t : t.name)).filter(Boolean);
    if (S.tab === "schedule" && S.studio) paintSchedule();
  });
  await show();

  const onKey = (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s" && S.tab === "schedule" && S.studio && S.studio.dirty()) { e.preventDefault(); review(); return; }
    if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) || document.querySelector(".sx-modal-root,.ui-drawer-root,.pal-backdrop")) return;
    const n = Number(e.key); if (n >= 1 && n <= TABS.length) { e.preventDefault(); setTab(TABS[n - 1].id); }
  };
  document.addEventListener("keydown", onKey); onCleanup(() => document.removeEventListener("keydown", onKey));
  const onUnload = (e) => { if (S.studio && S.studio.dirty()) { e.preventDefault(); e.returnValue = ""; } };
  window.addEventListener("beforeunload", onUnload); onCleanup(() => window.removeEventListener("beforeunload", onUnload));
  registerShortcutHelp(["1", "to", "3"], "Reports: switch view"); registerShortcutHelp(["Ctrl/⌘", "S"], "Reports: review and save the schedule");
  pageActions([
    ...REPORT_TEMPLATES.map((t) => ({ label: `Reports: build the ${t.label.toLowerCase()}`, icon: "document", run: () => { S.tab = "build"; S.template = t.id; S.period = t.period; S.sections = t.sections.slice(); setTab("build"); generate(); } })),
    { label: "Reports: schedule a report by email", icon: "document", run: () => setTab("schedule") },
  ]);
  void touchDataAge; void popover; void plural;
}
