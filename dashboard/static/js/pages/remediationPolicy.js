// Remediation policy studio: how a finding actually gets remediated, per domain (cadence, ITIL change type, whether it needs an approval click, the maintenance
// window, the approval group, the PAM backend and the staged rollout rings). Domain cards you can edit, the rollout profiles, a "which policy applies" tester, the raw
// YAML with inline validation, and the audit trail. Nothing is written until you review the diff and the impact on today's findings. Same save API as before
// (POST /api/remediation-policy). Quanta never connects to or executes anything against infrastructure: "auto-remediate" only means no per-instance Approve click.
import { api } from "../api.js";
import { toast, onCleanup, debounce, dataAgeBadge, mountDataAge, touchDataAge } from "../ui.js";
import { tabBar, wireTabBar, pageActions } from "../mxKit.js";
import { esc, badge, options, problemList } from "../asKit.js";
import { savebarHtml, reviewAndSave, historyHtml } from "../studioKit.js";
import { makeStudio, parseYaml, policyCards, resolvePolicy, ringsSentence, changeTone, changedPaths, domainsUsingProfile, CHANGE_TYPES, CADENCES } from "../policyLogic.js";

export const title = "Remediation Policy";

const TABS = [{ id: "domains", label: "Domains" }, { id: "rollout", label: "Rollout rings" }, { id: "test", label: "Which policy applies?" }, { id: "yaml", label: "YAML" }, { id: "history", label: "History" }];
const FIELD_LABEL = { change_type: "Change type", cadence: "Cadence", auto_remediate: "Auto-remediate", downtime_expected: "Downtime expected", requires_approval_group: "Approval group", rollout_profile: "Rollout", domain: "Domain" };

export async function render(container) {
  let admin = false;
  try { admin = ((await api.authMe()).user || {}).role === "admin"; } catch { admin = false; }
  const data = await api.getRemediationPolicy();
  const studio = makeStudio(data.rules_text, { required: ["policies"] });
  const S = { tab: new URLSearchParams(window.location.search).get("tab") || "domains", impact: null, impactFor: null, impactErr: "", ctx: { environment: "", infra: "", scanType: "", kev: false, quantum: false }, loadedAt: Date.now() };
  if (!TABS.some((t) => t.id === S.tab)) S.tab = "domains";
  let alive = true; onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const rulesOf = (text) => { try { return parseYaml(text).value || {}; } catch { return null; } };

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>Remediation policy</h2><p>The operational layer on top of classification. Per domain (servers, end-user devices, dev-tagged assets, network and the rest) it decides the patch cadence, whether a human approval click is needed, the maintenance window, who may approve, and which PAM backend a generated playbook references. Edits reach the <a href="/queue" data-link>live Remediation Queue</a> as soon as you save.</p></div>
    <div class="sx-row"><span id="rp-age">${dataAgeBadge(S.loadedAt)}</span></div></div>
    <div class="mx-callout mx-callout-warn"><strong>Quanta never connects to or runs anything against your infrastructure.</strong> "Auto-remediate" only means the generated playbook needs no per-instance Approve click before it is considered ready. A person or your own system (SCCM, Ansible Tower or AWX, your change pipeline) still has to run it. A CISA KEV finding always becomes an emergency change, whatever its domain says.</div>
    <div id="rp-summary"></div>${tabBar("Remediation policy views", TABS, S.tab)}<div id="rp-body"></div><div id="rp-save"></div></div>`;
  mountDataAge(container);

  const refreshImpact = debounce(async () => {
    if (!alive) return;
    if (!studio.dirty()) { S.impact = null; S.impactErr = ""; paintSummary(); return; }
    if (!studio.validation().ok) { S.impact = null; S.impactErr = "Fix the problems in the document to see the impact."; paintSummary(); return; }
    const text = studio.draft;
    try { const r = await api.previewRemediationPolicy(text); if (!alive || text !== studio.draft) return; S.impact = r; S.impactFor = text; S.impactErr = ""; } catch (e) { S.impact = null; S.impactErr = e.message; }
    paintSummary();
  }, 450);
  const impactHtml = (p) => {
    if (!p) return "";
    const fields = Object.entries(p.by_field || {}).map(([k, n]) => badge("warn", `${FIELD_LABEL[k] || k}: ${n.toLocaleString()}`));
    return `<div class="as-impact ${p.changed ? "changed" : "same"}"><strong>${p.changed ? `${p.changed.toLocaleString()} of ${p.total.toLocaleString()} findings would be handled differently.` : `No finding is handled differently. All ${p.total.toLocaleString()} keep the same policy.`}</strong>
      ${fields.length ? `<div class="as-moves">${fields.join("")}</div>` : ""}${Object.keys(p.by_domain || {}).length ? `<p class="as-note" style="margin:0">By domain: ${Object.entries(p.by_domain).map(([d, n]) => `${esc(d)} ${n.toLocaleString()}`).join(", ")}.</p>` : ""}
      <p class="as-note" style="margin:0">Findings that need no approval click: ${p.auto_remediate_before.toLocaleString()} now, ${p.auto_remediate_after.toLocaleString()} with your edits.</p>
      ${p.examples.length ? `<details><summary>Examples (${p.examples.length})</summary><ul class="mx-list">${p.examples.map((e) => `<li><a href="/queue?highlight=${encodeURIComponent(e.id)}" data-link>${esc(e.id)}</a> ${esc(e.title || "")}: ${e.changes.map((c) => `${esc(FIELD_LABEL[c.field] || c.field)} ${esc(String(c.from))} to ${esc(String(c.to))}`).join("; ")}</li>`).join("")}</ul></details>` : ""}</div>`;
  };
  function paintSummary() {
    if (!alive) return;
    $("#rp-summary").innerHTML = studio.dirty() ? `<div class="as-panel"><div class="as-panel-head"><h3>What your edits would do</h3></div>${S.impact ? impactHtml(S.impact) : `<div class="as-impact"><span class="as-note">${esc(S.impactErr || "Working out what this would change...")}</span></div>`}</div>` : "";
    $("#rp-save").innerHTML = studio.dirty() ? savebarHtml(studio) : "";
  }

  function paintDomains() {
    const draft = rulesOf(studio.draft); const saved = rulesOf(studio.saved);
    if (!draft) { $("#rp-body").innerHTML = `<div class="as-panel">${problemList(studio.validation())}<p class="as-note">The cards come back when the YAML reads again. Fix it on the <button type="button" class="as-link" data-goto="yaml">YAML tab</button>.</p></div>`; return; }
    const changed = new Set(changedPaths(saved, draft)); const cards = policyCards(draft);
    const sel = (domain, key, list, cur) => `<select data-edit="${esc(domain)}.${key}" aria-label="${esc(domain)}: ${esc(FIELD_LABEL[key] || key)}" class="${changed.has(`policies.${domain}.${key}`) ? "dirty" : ""}">${options(list, cur)}</select>`;
    const chk = (domain, key, label, cur) => `<label class="as-toggle"><input type="checkbox" data-edit="${esc(domain)}.${key}" ${cur ? "checked" : ""}> ${esc(label)}</label>`;
    $("#rp-body").innerHTML = `<div class="as-grid3">${cards.map((c) => `<article class="as-domain" aria-label="${esc(c.domain)} domain"><h4>${esc(c.domain)} ${badge(changeTone(c.change_type), c.change_type || "?")}${c.auto_remediate ? badge("good", "no approval click") : badge("neutral", "approval click")}</h4>
      <div class="as-form-grid"><label>Change type${sel(c.domain, "change_type", CHANGE_TYPES, c.change_type)}</label><label>Cadence${sel(c.domain, "cadence", CADENCES, c.cadence)}</label></div>
      <div class="as-row">${chk(c.domain, "auto_remediate", "Auto-remediate", c.auto_remediate)}${chk(c.domain, "restart_required", "Restart", c.restart_required)}${chk(c.domain, "downtime_expected", "Downtime", c.downtime_expected)}</div>
      <dl><dt>Window</dt><dd>${esc(c.window || "none set")}</dd><dt>Approvers</dt><dd>${esc(c.approval_group || "no group required")}</dd><dt>PAM backend</dt><dd>${esc(c.pam_backend || "none")}</dd><dt>Rollout</dt><dd>${esc(c.rollout || "staged")}</dd></dl></article>`).join("")}</div>
      <p class="as-note">The maintenance window, approval group, communication template, PAM path and rollout profile are edited on the YAML tab, where their comments explain them.</p>`;
  }
  function paintRollout() {
    const r = rulesOf(studio.draft) || {};
    const profiles = r.rollout_profiles || {};
    $("#rp-body").innerHTML = Object.keys(profiles).length ? `<div class="as-grid3">${Object.entries(profiles).map(([name, rings]) => `<div class="as-panel"><div class="as-panel-head"><h3>${esc(name)}</h3></div><ol class="as-steps" style="flex-direction:column">${rings.map((x) => `<li class="as-step current" style="flex:none"><strong>${esc(x.ring)}: ${x.percent}% of affected assets</strong>${x.soak_hours ? `soak ${x.soak_hours} h before the next ring` : "final ring"}</li>`).join("")}</ol>
      <p class="as-note">${esc(ringsSentence(rings))}</p><p class="as-note">Used by: ${domainsUsingProfile(r, name).map(esc).join(", ") || "no domain"}${name === "emergency" ? " and every KEV (emergency) change" : ""}.</p></div>`).join("")}</div>
      <p class="as-note">Rings stage a fix: a small canary first, then a pilot, then everything else, with a soak period in between during which a failed health check stops the rollout. Generated playbooks take a <code>rollout_ring</code> variable; whoever runs the playbook honours the rings.</p>`
      : `<div class="as-panel"><p class="as-note">No rollout profiles are defined. Findings use the built-in staged profile.</p></div>`;
  }
  function paintTest() {
    const r = rulesOf(studio.draft); const saved = rulesOf(studio.saved); const c = S.ctx;
    if (!r) { $("#rp-body").innerHTML = `<div class="as-panel">${problemList(studio.validation())}</div>`; return; }
    const domains = Object.keys(r.policies || {});
    const show = (rules, label) => { const p = resolvePolicy(rules, c); return `<div class="as-impact"><span class="as-note">${label}</span><strong>${esc(p.domain)}</strong> <span class="ui-muted">because ${esc(p.why)}${p.emergency ? "; a KEV finding is escalated to an emergency change" : ""}</span>
      <div class="as-domain" style="border:0;padding:0"><dl><dt>Change type</dt><dd>${esc(p.change_type)}</dd><dt>Cadence</dt><dd>${esc(p.cadence)}</dd><dt>Approval click</dt><dd>${p.auto_remediate ? "not needed" : "needed"}</dd><dt>Rollout</dt><dd>${esc(ringsSentence(p.rings) || p.rollout_profile)}</dd></dl></div></div>`; };
    $("#rp-body").innerHTML = `<div class="as-panel"><div class="as-panel-head"><h3>Which policy applies?</h3></div><p class="as-note" style="margin:0 0 8px">Describe a finding. The order is the engine's own: a dev-tagged asset, then quantum-crypto, then the infrastructure category, then the scan type, then default.</p>
      <div class="as-form as-form-grid"><label>Asset environment<select id="c-env">${options(["dev", "staging", "prod"], c.environment, "(not recorded)")}</select></label><label>Infrastructure category<select id="c-infra">${options(domains, c.infra, "(none)")}</select></label>
      <label>Scan type<select id="c-scan">${options(domains, c.scanType, "(none)")}</select></label><label class="check"><input type="checkbox" id="c-kev" ${c.kev ? "checked" : ""}> Listed in CISA KEV</label><label class="check"><input type="checkbox" id="c-q" ${c.quantum ? "checked" : ""}> Classical-crypto migration</label></div>
      <div class="as-grid2" style="margin-top:10px">${show(saved || r, "With the saved policy")}${show(r, studio.dirty() ? "With your edits" : "With your edits (none yet)")}</div></div>`;
  }
  function paintYaml() {
    const v = studio.validation();
    $("#rp-body").innerHTML = `<div class="as-panel"><div class="as-panel-head"><h3>Policy as YAML</h3><span class="ui-muted" id="y-count">${studio.draft.split(/\r?\n/).length} lines</span></div>
      <textarea class="as-editor${v.ok ? "" : " invalid"}" id="y-text" spellcheck="false" aria-label="Remediation policy YAML" aria-describedby="y-problems" style="min-height:460px">${esc(studio.draft)}</textarea><div id="y-problems">${problemList(v)}</div>
      <p class="as-note">Domain resolution order: an asset's environment tag (Asset Inventory) if it is dev and a dev policy exists, then quantum-crypto, then its infrastructure category, then its scan type, then default. The server validates again on save.</p></div>`;
  }
  async function paintHistory() {
    $("#rp-body").innerHTML = `<div class="as-panel"><div class="as-panel-head"><h3>Audit trail</h3></div><div id="h-list" class="as-note">Loading...</div></div>`;
    const html = await historyHtml("policy.remediation_policy.save", { empty: "Saves from this page are recorded here with who made them and the lines that changed." });
    if (alive && S.tab === "history") $("#h-list").outerHTML = `<div id="h-list">${html}</div>`;
  }
  const paintBody = () => ({ domains: paintDomains, rollout: paintRollout, test: paintTest, yaml: paintYaml, history: paintHistory }[S.tab] || paintDomains)();
  const setTab = (id) => { S.tab = id; container.querySelectorAll(".mx-tabs [data-tab]").forEach((b) => { b.setAttribute("aria-selected", String(b.dataset.tab === id)); b.tabIndex = b.dataset.tab === id ? 0 : -1; }); const u = new URL(window.location.href); if (id === "domains") u.searchParams.delete("tab"); else u.searchParams.set("tab", id); window.history.replaceState({}, "", u); paintBody(); };
  wireTabBar(container.querySelector(".mx-tabs"), setTab);
  const touched = () => { paintSummary(); refreshImpact(); };

  container.addEventListener("input", (e) => {
    if (e.target.id === "y-text") { studio.setDraft(e.target.value); const v = studio.validation(); $("#y-problems").innerHTML = problemList(v); e.target.classList.toggle("invalid", !v.ok); $("#y-count").textContent = `${studio.draft.split(/\r?\n/).length} lines`; touched(); }
  });
  container.addEventListener("change", (e) => {
    const t = e.target;
    if (t.dataset && t.dataset.edit) {
      const [domain, key] = t.dataset.edit.split("."); const value = t.type === "checkbox" ? t.checked : t.value;
      if (!studio.edit(["policies", domain, key], value)) toast("That setting is not a plain line in the file. Change it on the YAML tab.", { tone: "warn" });
      paintDomains(); touched(); return;
    }
    const m = { "c-env": ["environment", t.value], "c-infra": ["infra", t.value], "c-scan": ["scanType", t.value], "c-kev": ["kev", t.checked], "c-q": ["quantum", t.checked] }[t.id];
    if (m) { S.ctx[m[0]] = m[1]; paintTest(); }
  });
  async function review() {
    const saved = await reviewAndSave({ studio, title: "Save the remediation policy?", noun: "the remediation policy", admin, impact: async () => impactHtml(S.impactFor === studio.draft && S.impact ? S.impact : await api.previewRemediationPolicy(studio.draft)), save: (text) => api.saveRemediationPolicy(text), savedMessage: "Remediation policy saved. The live queue now reflects these cadence, approval and window rules." });
    if (saved) { S.impact = null; touchDataAge($("#rp-age .ui-age"), Date.now()); paintSummary(); paintBody(); }
  }
  container.addEventListener("click", (e) => {
    const go = e.target.closest("[data-goto]"); if (go) { setTab(go.dataset.goto); return; }
    const s = e.target.closest("[data-studio]");
    if (s && s.dataset.studio === "revert") { studio.revert(); S.impact = null; paintBody(); paintSummary(); toast("Changes discarded.", { tone: "info" }); }
    if (s && s.dataset.studio === "review") review();
  });
  const onKey = (ev) => { if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "s") { ev.preventDefault(); if (studio.dirty()) review(); } };
  document.addEventListener("keydown", onKey); onCleanup(() => document.removeEventListener("keydown", onKey));
  pageActions([{ label: "Remediation policy: review and save changes", icon: "document", run: () => { if (studio.dirty()) review(); else toast("Nothing has changed.", { tone: "info" }); } }, { label: "Remediation policy: show rollout rings", icon: "document", run: () => setTab("rollout") }]);
  const onUnload = (ev) => { if (studio.dirty()) { ev.preventDefault(); ev.returnValue = ""; } };
  window.addEventListener("beforeunload", onUnload); onCleanup(() => window.removeEventListener("beforeunload", onUnload));
  paintSummary(); paintBody();
}
