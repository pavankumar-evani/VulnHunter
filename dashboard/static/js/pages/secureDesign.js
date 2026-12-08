// Secure design assistant as a guided wizard: answer a few questions about a system you are about to build and get the security requirements (each with the OWASP ASVS
// reference it draws on), the pipeline controls that enforce them and the STRIDE questions to take into the design review. Rule-based, so the same answers always give the
// same list; a question you leave as "Do not know" is not counted as "no". A starting list for a design review, not a threat model. Export as Markdown, CSV or JSON.
// Same API calls as before (GET /api/secure-design/questions, POST /api/secure-design/assess).
import { api } from "../api.js";
import { kpiTile, toast, emptyState, onCleanup, debounce, mountCounters } from "../ui.js";
import { copyText, downloadText } from "../sxKit.js";
import { pageActions } from "../mxKit.js";
import { esc, badge, panel } from "../asKit.js";
import { wizardSteps, answerCount, stepProgress, cleanAnswers, groupRequirements, requirementsCsv, strideSummary, designFileName } from "../appsecLogic.js";

export const title = "Secure Design";

const DRAFT_KEY = "quanta.securedesign.draft";
const store = { get() { try { return JSON.parse(window.localStorage.getItem(DRAFT_KEY) || "null"); } catch { return null; } }, set(v) { try { window.localStorage.setItem(DRAFT_KEY, JSON.stringify(v)); } catch { /* private window: the draft is just not kept */ } }, clear() { try { window.localStorage.removeItem(DRAFT_KEY); } catch { /* nothing to clear */ } } };

export async function render(container) {
  let qs;
  try { qs = (await api.designQuestions()).questions; } catch (err) { container.innerHTML = `<div class="sx-page as-page"><div class="as-panel">${emptyState({ title: "The questions could not be loaded", body: err.message || "Try again in a moment.", iconName: "risk" })}</div></div>`; return; }
  const steps = wizardSteps(qs, 4);
  const draft = store.get() || {};
  const S = { step: 0, name: draft.name || "", answers: draft.answers && typeof draft.answers === "object" ? draft.answers : {}, result: null, live: null, busy: false };
  let alive = true; onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const saveDraft = () => store.set({ name: S.name, answers: S.answers });

  container.innerHTML = `<div class="sx-page as-page"><div class="sx-head"><div><h2>Secure design</h2><p>Describe what you are about to build. Each answer that applies raises the security requirements a reviewer would ask for, names the DevSecOps controls that enforce them, and lists the threat questions to take into the design review. It is rule-based, so the same answers always give the same list, and every requirement shows the standard it draws on. Leave a question as "Do not know" if you do not know: it is then not counted as "no".</p></div></div><div id="sd-body"></div></div>`;

  // ---------------------------------------------------------------- wizard
  const liveCount = debounce(async () => {
    const a = cleanAnswers(S.answers);
    if (!alive || !Object.keys(a).length) { S.live = null; paintLive(); return; }
    try { const r = await api.designAssess({ answers: a, name: S.name.trim() || "the system" }); if (!alive) return; const g = groupRequirements(r); S.live = { must: g.must.length, should: g.should.length, controls: r.controls.length }; } catch { S.live = null; }
    paintLive();
  }, 500);
  function paintLive() {
    const el = $("#sd-live"); if (!el) return;
    el.innerHTML = S.live ? `<strong>${S.live.must}</strong> required, <strong>${S.live.should}</strong> recommended, <strong>${S.live.controls}</strong> pipeline controls so far.` : "Answer a question to see the requirements build up.";
  }
  function paintWizard() {
    const prog = stepProgress(steps, S.answers);
    const total = qs.length; const done = answerCount(S.answers);
    const st = steps[S.step];
    $("#sd-body").innerHTML = `<div class="as-wizard"><nav aria-label="Design questionnaire steps"><ol class="as-stepper">${steps.map((s) => `<li><button type="button" data-step="${s.index}" ${s.index === S.step ? 'aria-current="step"' : ""} class="${prog[s.index].answered === prog[s.index].total ? "done" : ""}"><span class="n">${prog[s.index].answered === prog[s.index].total ? "✓" : s.index + 1}</span><span>${esc(stepTitle(s))}<br><span class="ui-muted" style="font-size:.74rem">${prog[s.index].answered} of ${prog[s.index].total} answered</span></span></button></li>`).join("")}</ol>
      <p class="as-note" id="sd-live" role="status" aria-live="polite" style="margin-top:10px"></p><p class="as-note">${done} of ${total} questions answered.</p></nav>
      <section class="as-panel" aria-label="Step ${S.step + 1} of ${steps.length}"><div class="as-panel-head"><h3>Step ${S.step + 1} of ${steps.length}</h3><span class="ui-muted">${done} of ${total} answered</span></div>
        ${S.step === 0 ? `<div class="as-form" style="margin-bottom:6px"><label for="sd-name">System name<input type="text" id="sd-name" maxlength="100" value="${esc(S.name)}" placeholder="orders-service"></label></div>` : ""}
        ${st.questions.map((q) => questionHtml(q)).join("")}
        <div class="as-row" style="margin-top:12px"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-nav="back"${S.step === 0 ? " disabled" : ""}>Back</button><span class="as-spacer"></span><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-nav="reset">Start again</button>
          ${S.step < steps.length - 1 ? '<button type="button" class="ui-btn sx-btn-sm" data-nav="next">Next</button>' : ""}<button type="button" class="ui-btn sx-btn-sm" data-nav="finish"${done ? "" : " disabled"}>Get the requirements</button></div></section></div>`;
    paintLive(); if (done) liveCount();
  }
  const stepTitle = (s) => (s.questions[0] ? shortLabel(s.questions[0].label) + (s.questions.length > 1 ? " and more" : "") : "Questions");
  const shortLabel = (l) => { const t = String(l).replace(/\?$/, ""); return t.length > 34 ? `${t.slice(0, 33)}…` : t; };
  function questionHtml(q) {
    const opts = q.type === "yesno" ? [["yes", "Yes"], ["no", "No"]] : (q.options || []).map((o) => [o, o]);
    const cur = S.answers[q.id] || "";
    return `<fieldset class="as-q" style="border:0;margin:0;padding:10px 0 0"><legend>${esc(q.label)}</legend><div class="as-choices">${[...opts, ["", "Do not know"]].map(([v, l], i) => `<label class="as-choice"><input type="radio" name="q-${esc(q.id)}" value="${esc(v)}" data-q="${esc(q.id)}" ${cur === v ? "checked" : ""}><span>${esc(l)}</span></label>`).join("")}</div></fieldset>`;
  }

  // ---------------------------------------------------------------- result
  function resultHtml(r) {
    const g = groupRequirements(r); const stride = strideSummary(r.threat_prompts);
    const reqCard = (x) => `<article class="as-req ${x.priority === "must" ? "must" : "should"}"><h4>${esc(x.requirement)}</h4><span class="as-note" style="margin:0">${esc(x.why)}</span><span class="as-badge-row">${x.asvs ? badge("neutral", `OWASP ASVS 4.0 ${x.asvs}`) : ""}${(x.controls || []).map((c) => `<a href="/devsecops?q=${encodeURIComponent(c.title)}" data-link class="as-badge neutral">${esc(c.title)}</a>`).join("")}</span></article>`;
    return `<div class="sx-kpis mx-kpis"><div class="sx-kpi-cell">${kpiTile({ label: "Required", value: g.must.length, tone: g.must.length ? "danger" : "" })}</div><div class="sx-kpi-cell">${kpiTile({ label: "Recommended", value: g.should.length })}</div><div class="sx-kpi-cell">${kpiTile({ label: "Pipeline controls", value: r.controls.length })}</div><div class="sx-kpi-cell">${kpiTile({ label: "Questions for the threat model", value: r.threat_prompts.length })}</div></div>
      <div class="as-panel"><div class="as-panel-head"><h3>${esc(S.name.trim() || "The system")}</h3><span class="as-row"><button type="button" class="ui-btn sx-btn-sm" data-exp="md">Download Markdown</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-exp="csv">CSV</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-exp="json">JSON</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-exp="copy">Copy Markdown</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-nav="edit">Edit the answers</button></span></div>
        <p class="as-note" style="margin:0">${r.unanswered.length ? `${r.unanswered.length} question(s) were not answered and are not counted as "no". ` : ""}${esc(r.note)} See where a repository stands against these controls on <a href="/devsecops" data-link>DevSecOps</a>, and model the design on <a href="/threat-models" data-link>Threat models</a>.</p></div>
      ${g.must.length ? panel("Required", `<div class="as-grid3" style="grid-template-columns:repeat(auto-fill,minmax(min(100%,320px),1fr))">${g.must.map(reqCard).join("")}</div>`) : ""}${g.should.length ? panel("Recommended", `<div class="as-grid3" style="grid-template-columns:repeat(auto-fill,minmax(min(100%,320px),1fr))">${g.should.map(reqCard).join("")}</div>`) : ""}
      ${panel("Questions for the threat model", `${Object.keys(stride).length ? `<div class="as-chiprow" style="margin-bottom:8px">${Object.entries(stride).map(([k, n]) => badge("neutral", `${k}: ${n}`)).join("")}</div>` : ""}<ul class="mx-list">${r.threat_prompts.map((t) => `<li><strong>${esc(t.name)}</strong>: ${esc(t.prompt)}</li>`).join("")}</ul>`)}
      ${panel("Pipeline controls to put in place", `<div class="as-chiprow">${r.controls.map((c) => `<a class="as-pill" href="/devsecops?q=${encodeURIComponent(c.title)}" data-link>${esc(c.title)} <span class="ui-muted">(${esc(c.stage)})</span></a>`).join("")}</div>`)}`;
  }
  const noResult = () => `<div class="as-panel">${emptyState({ title: "None of the rules apply to those answers", body: 'Answer more questions, or answer "yes" where the system does that.', actionLabel: "", iconName: "search" })}<p><button type="button" class="ui-btn sx-btn-sm" data-nav="edit">Edit the answers</button></p></div>`;

  async function finish() {
    if (S.busy) return; S.busy = true;
    try {
      const answers = cleanAnswers(S.answers); const name = S.name.trim() || "the system";
      S.result = await api.designAssess({ answers, name }); S.answersSent = answers;
      $("#sd-body").innerHTML = S.result.requirements.length ? resultHtml(S.result) : noResult(); mountCounters($("#sd-body"));
      window.scrollTo({ top: 0 }); const h = $("#sd-body h3"); if (h) { h.tabIndex = -1; h.focus(); }
    } catch (err) { toast(err.message, { tone: "bad" }); } finally { S.busy = false; }
  }
  async function exportAs(kind) {
    const name = S.name.trim() || "the system";
    if (kind === "csv") { downloadText(designFileName(name, "csv"), requirementsCsv(S.result), "text/csv"); return; }
    if (kind === "json") { downloadText(designFileName(name, "json"), JSON.stringify({ name, answers: S.answersSent, ...S.result }, null, 2), "application/json"); return; }
    const res = await fetch("/api/secure-design/assess?format=markdown", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ answers: S.answersSent, name }) });
    if (!res.ok) { toast("The Markdown could not be produced.", { tone: "bad" }); return; }
    const text = await res.text();
    if (kind === "copy") { copyText(text, "Markdown copied"); return; }
    downloadText(designFileName(name, "md"), text, "text/markdown");
  }

  container.addEventListener("input", (e) => { if (e.target.id === "sd-name") { S.name = e.target.value; saveDraft(); } });
  container.addEventListener("change", (e) => { const q = e.target.dataset && e.target.dataset.q; if (q) { if (e.target.value) S.answers[q] = e.target.value; else delete S.answers[q]; saveDraft(); const dn = $("#sd-body .as-wizard .as-panel-head .ui-muted"); if (dn) dn.textContent = `${answerCount(S.answers)} of ${qs.length} answered`; const fin = $('[data-nav="finish"]'); if (fin) fin.disabled = !answerCount(S.answers); liveCount(); const li = container.querySelectorAll(".as-stepper button"); const prog = stepProgress(steps, S.answers); li.forEach((b, i) => { const sub = b.querySelector(".ui-muted"); if (sub) sub.textContent = `${prog[i].answered} of ${prog[i].total} answered`; b.classList.toggle("done", prog[i].answered === prog[i].total); b.querySelector(".n").textContent = prog[i].answered === prog[i].total ? "✓" : String(i + 1); }); } });
  container.addEventListener("click", (e) => {
    const t = e.target;
    const s = t.closest("[data-step]"); if (s) { S.step = Number(s.dataset.step); S.result = null; paintWizard(); return; }
    const n = t.closest("[data-nav]");
    if (n) {
      const k = n.dataset.nav;
      if (k === "next" && S.step < steps.length - 1) { S.step += 1; paintWizard(); }
      else if (k === "back" && S.step > 0) { S.step -= 1; paintWizard(); }
      else if (k === "reset") { S.answers = {}; S.name = ""; S.step = 0; S.live = null; store.clear(); paintWizard(); toast("Answers cleared.", { tone: "info" }); }
      else if (k === "finish") finish();
      else if (k === "edit") { S.step = 0; S.result = null; paintWizard(); }
      return;
    }
    const x = t.closest("[data-exp]"); if (x && S.result) exportAs(x.dataset.exp).catch((er) => toast(er.message, { tone: "bad" }));
  });
  pageActions([{ label: "Secure design: start again", icon: "document", run: () => { S.answers = {}; S.name = ""; S.step = 0; store.clear(); paintWizard(); } }, { label: "Secure design: get the requirements", icon: "document", run: () => { if (answerCount(S.answers)) finish(); else toast("Answer at least one question first.", { tone: "warn" }); } }]);
  paintWizard();
  if (draft.answers && Object.keys(draft.answers).length) toast("Your earlier answers were restored. Choose Start again to clear them.", { tone: "info", ms: 5000 });
}
