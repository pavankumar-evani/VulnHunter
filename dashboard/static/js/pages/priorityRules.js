// Priority rules studio: how a finding's priority tier and SLA clock are decided, as readable rule cards you can edit, a "try a finding" box, the raw YAML with
// inline validation, and the audit trail. Nothing is written until you review the diff and the impact on today's findings and confirm. The same save API as
// before (POST /api/priority-rules), the same server-side validation; edits to the YAML keep its comments.
import { api } from "../api.js";
import { toast, onCleanup, debounce, dataAgeBadge, mountDataAge, touchDataAge } from "../ui.js";
import { tabBar, wireTabBar, pageActions } from "../mxKit.js";
import { esc, options, problemList } from "../asKit.js";
import { savebarHtml, reviewAndSave, historyHtml } from "../studioKit.js";
import { makeStudio, parseYaml, priorityCards, sampleScore, thresholdSentence, applyModelPreset, impactSummary, breachDelta, changedPaths, TIERS } from "../policyLogic.js";
import { SEVERITIES } from "../appsecLogic.js";

export const title = "Configure Priority Rules";

const REQUIRED = ["sla_days", "severity_weights", "asset_criticality_keywords", "asset_type_weights", "priority_thresholds", "kev_override", "epss_escalation"];
const TABS = [{ id: "rules", label: "Rules" }, { id: "try", label: "Try a finding" }, { id: "yaml", label: "YAML" }, { id: "history", label: "History" }];
const modelOf = (rules) => {
  const k = rules && rules.kev_override && rules.kev_override.enabled; const e = rules && rules.epss_escalation && rules.epss_escalation.enabled;
  return k && e ? "VPR-style (threat-intel aware)" : !k && !e ? "Pure CVSS and severity" : "Custom mix of overrides";
};

export async function render(container) {
  let admin = false;
  try { admin = ((await api.authMe()).user || {}).role === "admin"; } catch { admin = false; }
  const data = await api.getPriorityRules();
  const studio = makeStudio(data.rules_text, { required: REQUIRED });
  const S = { tab: new URLSearchParams(window.location.search).get("tab") || "rules", impact: null, impactFor: null, impactErr: "", trial: { severity: "High", asset: "WIN-DC01", type: "windows-server", kev: false, epss: "" }, loadedAt: Date.now() };
  if (!TABS.some((t) => t.id === S.tab)) S.tab = "rules";
  let alive = true; onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const rulesOf = (text) => { try { return parseYaml(text).value || {}; } catch { return null; } };

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>Priority rules</h2><p>How Quanta decides a finding's priority tier and its SLA clock: severity, the asset it sits on, and whether it is known to be exploited. Changes apply to the <a href="/queue" data-link>live Remediation Queue</a> and the SLA numbers the moment you save, with no pipeline re-run. They do not change the static <code>REMEDIATION_PLAN.md</code> snapshot.</p></div>
    <div class="sx-row"><span id="pr-age">${dataAgeBadge(S.loadedAt)}</span></div></div>
    <div id="pr-summary"></div>${tabBar("Priority rules views", TABS, S.tab)}<div id="pr-body"></div><div id="pr-save"></div></div>`;
  mountDataAge(container);

  // ---------------------------------------------------------------- impact (server preview of the unsaved text; never writes)
  const refreshImpact = debounce(async () => {
    if (!alive) return;
    if (!studio.dirty()) { S.impact = null; S.impactFor = null; S.impactErr = ""; paintSummary(); return; }
    const v = studio.validation();
    if (!v.ok) { S.impact = null; S.impactErr = "Fix the problems in the document to see the impact."; paintSummary(); return; }
    const text = studio.draft;
    try { const r = await api.previewPriorityRules(text); if (!alive || text !== studio.draft) return; S.impact = r; S.impactFor = text; S.impactErr = ""; } catch (e) { S.impact = null; S.impactErr = e.message; }
    paintSummary();
  }, 450);
  const impactHtml = (p) => {
    if (!p) return "";
    const tiers = (key) => `<div class="as-tiers">${TIERS.map((t) => `<div class="as-tier"><span>${t}</span><b>${(p[key][t] ?? 0).toLocaleString()}</b></div>`).join("")}</div>`;
    const d = breachDelta(p);
    return `<div class="as-impact ${p.changed ? "changed" : "same"}"><strong>${esc(impactSummary(p))}</strong>
      <div class="as-grid2" style="gap:10px"><div><span class="as-note">Today</span>${tiers("by_tier_before")}</div><div><span class="as-note">With your edits</span>${tiers("by_tier_after")}</div></div>
      <p class="as-note" style="margin:0">SLA breaches: ${p.sla_breached_before.toLocaleString()} now, ${p.sla_breached_after.toLocaleString()} with your edits${d ? ` (${d > 0 ? "+" : ""}${d.toLocaleString()})` : ""}.</p>
      ${p.examples.length ? `<details><summary>Examples (${p.examples.length} of ${p.changed.toLocaleString()})</summary><ul class="mx-list">${p.examples.map((e) => `<li><a href="/queue?highlight=${encodeURIComponent(e.id)}" data-link>${esc(e.id)}</a> ${esc(e.title || "")} on ${esc(e.asset || "?")}: ${esc(e.from)} to ${esc(e.to)}</li>`).join("")}</ul></details>` : ""}</div>`;
  };

  function paintSummary() {
    if (!alive) return;
    const saved = rulesOf(studio.saved) || {}; const draft = rulesOf(studio.draft);
    const th = draft || saved;
    $("#pr-summary").innerHTML = `<div class="as-panel"><div class="as-panel-head"><h3>Current model: ${esc(modelOf(th))}</h3><span class="as-row">
        <button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-preset="cvss">Pure CVSS and severity</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-preset="vpr">VPR-style (default)</button></span></div>
      <p class="as-note" style="margin:0 0 6px">Pure CVSS uses severity and asset weights only. VPR-style also raises any CISA KEV listed or high-EPSS finding regardless of severity; it follows the same idea as Tenable's VPR, not its proprietary formula. Either preset only edits two switches below; every weight stays yours to change. ${esc(thresholdSentence(th))}.</p>
      ${studio.dirty() ? (S.impact ? impactHtml(S.impact) : `<div class="as-impact"><span class="as-note">${esc(S.impactErr || "Working out what this would change...")}</span></div>`) : ""}</div>`;
    $("#pr-save").innerHTML = studio.dirty() ? savebarHtml(studio) : "";
  }

  // ---------------------------------------------------------------- panels
  function paintRules() {
    const draft = rulesOf(studio.draft); const saved = rulesOf(studio.saved);
    if (!draft) { $("#pr-body").innerHTML = `<div class="as-panel">${problemList(studio.validation())}<p class="as-note">The cards come back when the YAML reads again. Fix it on the <button type="button" class="as-link" data-goto="yaml">YAML tab</button>.</p></div>`; return; }
    const changed = new Set(changedPaths(saved, draft));
    const cards = priorityCards(draft);
    $("#pr-body").innerHTML = `<div class="as-rules">${cards.map((c) => `<section class="as-rule${c.toggle && !c.toggle.value ? " is-off" : ""}" aria-label="${esc(c.title)}"><div><h4>${esc(c.title)}</h4><p class="as-note" style="margin:2px 0 0">${esc(c.sub)}</p></div>
      ${c.toggle ? `<label class="as-toggle"><input type="checkbox" data-toggle="${esc(c.toggle.path.join("."))}" ${c.toggle.value ? "checked" : ""}> ${c.toggle.value ? "On" : "Off"}</label>` : ""}
      ${c.fields.map((f) => `<div class="as-fieldrow"><label for="f-${esc(f.path.join("-"))}">${esc(f.label)}</label><input id="f-${esc(f.path.join("-"))}" type="number" step="${f.step || 1}" value="${esc(f.value)}" data-path="${esc(f.path.join("."))}" class="${changed.has(f.path.join(".")) ? "dirty" : ""}" aria-label="${esc(c.title)}: ${esc(f.label)}"><span class="suffix">${esc(f.suffix || "")}</span></div>`).join("")}</section>`).join("")}</div>
      <p class="as-note">Anything not shown as a card (comments, extra sections) stays in the YAML and is kept exactly as it is when you edit a card.</p>`;
  }
  function paintTry() {
    const t = S.trial; const saved = rulesOf(studio.saved); const draft = rulesOf(studio.draft);
    const run = (rules) => (rules ? sampleScore(rules, { severity: t.severity, assetName: t.asset, assetType: t.type, kev: t.kev, epss: t.epss === "" ? null : Number(t.epss) }) : null);
    const a = run(saved); const b = run(draft);
    const types = Object.keys((saved || {}).asset_type_weights || {});
    const line = (r, label) => (r ? `<div class="as-impact"><span class="as-note">${label}</span><strong>${esc(r.tier)}</strong> <span class="ui-muted">score ${r.score}${r.reasons.length ? `, ${esc(r.reasons.join(" and "))}` : ""}</span></div>` : "");
    $("#pr-body").innerHTML = `<div class="as-panel"><div class="as-panel-head"><h3>Try a finding</h3></div><p class="as-note" style="margin:0 0 8px">Describe a finding and see which tier it lands in with the saved rules and with your edits. This is the same arithmetic the queue uses (severity weight, asset keyword, asset type, then the KEV and EPSS overrides); it does not look at real findings.</p>
      <div class="as-trial as-form"><label>Severity<select id="t-sev">${options(SEVERITIES, t.severity)}</select></label><label>Asset name<input type="text" id="t-asset" value="${esc(t.asset)}" aria-describedby="t-asset-h"></label>
      <label>Asset type<select id="t-type">${options(types, t.type, "(none)")}</select></label><label>EPSS (0 to 1)<input type="number" id="t-epss" min="0" max="1" step="0.05" value="${esc(t.epss)}"></label>
      <label class="check"><input type="checkbox" id="t-kev" ${t.kev ? "checked" : ""}> Listed in CISA KEV</label></div><span id="t-asset-h" class="as-note">Keywords such as dc, auth or db are matched against the name.</span>
      <div class="as-grid2" style="margin-top:10px">${line(a, "With the saved rules")}${line(b, studio.dirty() ? "With your edits" : "With your edits (none yet)")}</div></div>`;
  }
  function paintYaml() {
    const v = studio.validation();
    $("#pr-body").innerHTML = `<div class="as-panel"><div class="as-panel-head"><h3>Rules as YAML</h3><span class="ui-muted" id="y-count">${studio.draft.split(/\r?\n/).length} lines</span></div>
      <textarea class="as-editor${v.ok ? "" : " invalid"}" id="y-text" spellcheck="false" aria-label="Priority rules YAML" aria-describedby="y-problems">${esc(studio.draft)}</textarea><div id="y-problems">${problemList(v)}</div>
      <p class="as-note">Plain YAML. The server checks it again on save and rejects an invalid file rather than breaking every page that reads it. Comments in the file explain each section.</p></div>`;
  }
  async function paintHistory() {
    $("#pr-body").innerHTML = `<div class="as-panel"><div class="as-panel-head"><h3>Audit trail</h3></div><div id="h-list" class="as-note">Loading...</div></div>`;
    const html = await historyHtml("policy.priority_rules.save", { empty: "Saves from this page are recorded here with who made them and the lines that changed." });
    if (alive && S.tab === "history") $("#h-list").outerHTML = `<div id="h-list">${html}</div>`;
  }
  const paintBody = () => ({ rules: paintRules, try: paintTry, yaml: paintYaml, history: paintHistory }[S.tab] || paintRules)();
  const setTab = (id) => { S.tab = id; container.querySelectorAll(".mx-tabs [data-tab]").forEach((b) => { b.setAttribute("aria-selected", String(b.dataset.tab === id)); b.tabIndex = b.dataset.tab === id ? 0 : -1; }); const u = new URL(window.location.href); if (id === "rules") u.searchParams.delete("tab"); else u.searchParams.set("tab", id); window.history.replaceState({}, "", u); paintBody(); };
  wireTabBar(container.querySelector(".mx-tabs"), setTab);

  const touched = () => { paintSummary(); refreshImpact(); };
  const edited = () => { touched(); if (S.tab === "try") paintTry(); };

  container.addEventListener("input", debounce((e) => {
    if (e.target.matches("[data-path]")) {
      const path = e.target.dataset.path.split("."); const raw = e.target.value;
      if (raw === "" || Number.isNaN(Number(raw))) return;
      if (!studio.edit(path, Number(raw))) { toast("That value is not a plain line in the file. Change it on the YAML tab.", { tone: "warn" }); return; }
      e.target.classList.add("dirty"); edited();
    }
  }, 250));
  container.addEventListener("input", (e) => {
    if (e.target.id === "y-text") {
      studio.setDraft(e.target.value); const v = studio.validation();
      $("#y-problems").innerHTML = problemList(v); e.target.classList.toggle("invalid", !v.ok); $("#y-count").textContent = `${studio.draft.split(/\r?\n/).length} lines`; touched();
    }
    const t = e.target;
    if (t.id === "t-asset") { S.trial.asset = t.value; paintTrySoft(); }
    if (t.id === "t-epss") { S.trial.epss = t.value; paintTrySoft(); }
  });
  function paintTrySoft() { const keep = document.activeElement && document.activeElement.id; const pos = document.activeElement && document.activeElement.selectionStart; paintTry(); const el = keep && $(`#${keep}`); if (el) { el.focus(); try { el.setSelectionRange(pos, pos); } catch { /* number input */ } } }
  container.addEventListener("change", (e) => {
    const t = e.target;
    if (t.matches("[data-toggle]")) { if (!studio.edit(t.dataset.toggle.split("."), t.checked)) toast("That switch is not a plain line in the file. Change it on the YAML tab.", { tone: "warn" }); paintRules(); edited(); }
    if (t.id === "t-sev") { S.trial.severity = t.value; paintTry(); } if (t.id === "t-type") { S.trial.type = t.value; paintTry(); } if (t.id === "t-kev") { S.trial.kev = t.checked; paintTry(); }
  });
  async function review() {
    const saved = await reviewAndSave({ studio, title: "Save the priority rules?", noun: "the priority rules", admin, impact: async () => { const p = S.impactFor === studio.draft && S.impact ? S.impact : await api.previewPriorityRules(studio.draft); return impactHtml(p); }, save: (text) => api.savePriorityRules(text), savedMessage: "Priority rules saved. The live queue and SLA dashboard now reflect them." });
    if (saved) { S.impact = null; touchDataAge($("#pr-age .ui-age"), Date.now()); paintSummary(); paintBody(); }
  }
  container.addEventListener("click", (e) => {
    const t = e.target;
    const preset = t.closest("[data-preset]");
    if (preset) { studio.setDraft(applyModelPreset(studio.draft, preset.dataset.preset)); toast(preset.dataset.preset === "cvss" ? "Pure CVSS preset applied to the draft. Review it, then save." : "VPR-style preset applied to the draft. Review it, then save.", { tone: "info" }); paintBody(); touched(); return; }
    const go = t.closest("[data-goto]"); if (go) { setTab(go.dataset.goto); return; }
    const s = t.closest("[data-studio]");
    if (s && s.dataset.studio === "revert") { studio.revert(); S.impact = null; paintBody(); paintSummary(); toast("Changes discarded.", { tone: "info" }); }
    if (s && s.dataset.studio === "review") review();
  });
  const onKey = (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") { e.preventDefault(); if (studio.dirty()) review(); } };
  document.addEventListener("keydown", onKey); onCleanup(() => document.removeEventListener("keydown", onKey));
  pageActions([{ label: "Priority rules: review and save changes", icon: "document", run: () => { if (studio.dirty()) review(); else toast("Nothing has changed.", { tone: "info" }); } },
    { label: "Priority rules: use the pure CVSS model", icon: "document", run: () => { studio.setDraft(applyModelPreset(studio.draft, "cvss")); paintBody(); touched(); } },
    { label: "Priority rules: use the VPR-style model", icon: "document", run: () => { studio.setDraft(applyModelPreset(studio.draft, "vpr")); paintBody(); touched(); } }]);
  const onUnload = (e) => { if (studio.dirty()) { e.preventDefault(); e.returnValue = ""; } };
  window.addEventListener("beforeunload", onUnload); onCleanup(() => window.removeEventListener("beforeunload", onUnload));
  paintSummary(); paintBody();
}
