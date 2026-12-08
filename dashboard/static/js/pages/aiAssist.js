// AI Assist as a conversational workbench: pick a finding, pick what you want (explain it, draft remediation steps, write an executive summary), read the exact prompt that would be
// sent (free, nothing leaves Quanta), then decide whether to spend model usage on it. The call is confirm-gated twice over: the preview comes first and a dialog asks before the
// model is called. Responses stay in this page's history for the session; only the questions you asked are remembered in this browser.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, toast, emptyState, onCleanup } from "../ui.js";
import { copyText, downloadText, relTime } from "../sxKit.js";
import { pageHead, pageActions, readJson, writeJson, skeletonPage } from "../mxKit.js";
import { enhanceSelect } from "../searchableSelect.js";
import { failState, confirmBox, pageKeys } from "../intelKit.js";

export const title = "AI Assist";

const e = escapeHtml;
const ACTIONS = [["explain", "Explain it", "Plain English: what the finding is, why it matters, what is exposed."], ["remediate", "Draft remediation steps", "A reviewable list of steps. Nothing is run or changed."], ["summarize", "Executive summary", "Two or three sentences for someone who will not read the detail."]];
const HIST_KEY = "quanta.aiassist.recent";

async function loadFindingOptions() {
  const [remediate, quantaScan] = await Promise.all([api.remediate(), api.quanta_scan()]);
  const remediationOptions = remediate.findings.map((f) => ({ id: f.id, label: `${f.id} - ${f.title}` }));
  const codeOptions = (quantaScan.available ? quantaScan.findings : []).map((f) => ({ id: f.ID, label: `${f.ID} - ${f.Title}` }));
  return [...remediationOptions, ...codeOptions];
}

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "AI assist", sub: "Ask Claude to explain a finding, draft remediation guidance or write an executive summary, grounded in that finding's real data. Previewing is free; asking spends model usage and asks you first." })}${skeletonPage(2)}</div>`;
  let options;
  try { options = await loadFindingOptions(); } catch (er) { container.querySelector(".in-page").innerHTML = failState(er, "Findings could not be loaded"); return; }
  if (!alive) return;
  const qs = new URLSearchParams(window.location.search);
  const S = { finding: qs.get("finding_id") || (options[0] && options[0].id) || "", action: ACTIONS.some(([k]) => k === qs.get("action")) ? qs.get("action") : "explain", turns: [], pending: null };
  const recent = () => readJson(HIST_KEY, []);

  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "AI assist", sub: "Ask Claude to explain a finding, draft remediation guidance or write an executive summary, grounded in that finding's real data. Previewing is free; asking spends model usage and asks you first.", rightHtml: '<a class="ui-btn ui-btn-ghost" href="/ai-usage" data-link>See AI usage</a>' })}
    <div class="in-cols in-cols-2"><div class="in-page"><div id="aa-turns" class="in-chat" aria-live="polite"></div>
        <form id="aa-form" class="in-composer" aria-label="Ask about a finding"><label class="in-field"><span>Finding</span><select name="finding" class="sx-field">${options.map((o) => `<option value="${e(o.id)}" ${o.id === S.finding ? "selected" : ""}>${e(o.label)}</option>`).join("")}</select></label>
          <div role="radiogroup" aria-label="What should the AI do" class="in-suggest">${ACTIONS.map(([id, label, hint]) => `<button type="button" role="radio" aria-checked="${id === S.action}" data-act="${id}" title="${e(hint)}">${e(label)}</button>`).join("")}</div>
          <p class="in-note" id="aa-hint">${e(ACTIONS.find(([k]) => k === S.action)[2])}</p><div class="in-row"><button type="submit" class="ui-btn" id="aa-preview">Preview the prompt (free)</button><span class="ui-muted">Nothing is sent until you confirm.</span></div></form></div>
      <aside class="in-page"><div class="in-panel"><h3>How this is kept safe</h3><ul class="mx-list"><li>The preview shows exactly what would be sent. Read it first.</li><li>A dialog asks again before the model is called, because it spends real usage against your plan.</li><li>Use is counted in <a href="/ai-usage" data-link>AI usage</a>, and a governance limit can refuse a call.</li><li>The answer is advice. Nothing is changed or run.</li></ul></div>
        <div class="in-panel"><h3>Recent questions</h3><ul class="in-history" id="aa-recent"></ul></div></aside></div></div>`;
  const $ = (s) => container.querySelector(s);
  const form = $("#aa-form");
  enhanceSelect(form.finding, { placeholder: "Type a finding ID or title" });
  const paintRecent = () => { const r = recent(); $("#aa-recent").innerHTML = r.length ? r.map((x, i) => `<li><button type="button" data-r="${i}">${e(x.finding)} <small>${e(x.action)}, ${e(relTime(x.at))}</small></button></li>`).join("") : '<li class="ui-muted">Nothing yet.</li>'; };
  const remember = (finding, action) => writeJson(HIST_KEY, [{ finding, action, at: new Date().toISOString() }, ...recent().filter((x) => !(x.finding === finding && x.action === action))].slice(0, 8));
  paintRecent();

  const turnHtml = (t, i) => `<div class="in-turn" data-turn="${i}"><div class="in-q"><strong>${e(ACTIONS.find(([k]) => k === t.action)[1])}</strong> on ${e(t.finding)}</div>
    <div class="in-a">${t.error ? failState(t.error, "That did not work") : t.state === "preview" ? `<div class="in-row">${chip("preview only", { tone: "neutral" })}<span class="ui-muted">Nothing was sent.</span></div><details open><summary>The prompt that would be sent</summary><pre class="in-pre in-ai-prompt">${e(t.prompt)}</pre></details>
        <div class="in-actions"><button type="button" class="ui-btn" data-ask="${i}">Ask the model (spends usage)</button><button type="button" class="ui-btn ui-btn-ghost" data-copy-prompt="${i}">Copy the prompt</button></div>`
        : t.state === "asking" ? '<div class="ui-skel ui-skel-card"></div><p class="ui-muted">Asking Claude. This calls the real API and can take a little while.</p>'
        : `<div class="in-row">${chip("model response", { tone: "good" })}</div><div class="in-lead" style="white-space:pre-wrap">${e(t.response)}</div><details><summary>The prompt that was sent</summary><pre class="in-pre in-ai-prompt">${e(t.prompt)}</pre></details>
          <div class="in-actions"><button type="button" class="ui-btn ui-btn-ghost" data-copy="${i}">Copy the answer</button><button type="button" class="ui-btn ui-btn-ghost" data-save="${i}">Download as text</button></div>`}</div></div>`;
  const paintTurns = () => { $("#aa-turns").innerHTML = S.turns.length ? S.turns.map(turnHtml).join("") : emptyState({ title: "Ask about a finding", body: "Choose a finding and what you want. You will see the prompt before anything is sent.", iconName: "ai" }); const last = $("#aa-turns").lastElementChild; if (last && S.turns.length) last.scrollIntoView({ block: "nearest" }); };
  paintTurns();

  form.querySelectorAll("[data-act]").forEach((b) => b.addEventListener("click", () => { S.action = b.dataset.act; form.querySelectorAll("[data-act]").forEach((x) => x.setAttribute("aria-checked", String(x === b))); $("#aa-hint").textContent = ACTIONS.find(([k]) => k === S.action)[2]; }));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const finding = form.finding.value; if (!finding) { toast("Choose a finding first.", { tone: "warn" }); return; }
    S.finding = finding; const turn = { finding, action: S.action, state: "preview", prompt: "", response: "" };
    S.turns.push(turn); paintTurns(); remember(finding, S.action); paintRecent();
    try { const r = await api.aiAssist({ finding_id: finding, action: S.action, confirm: false }); turn.prompt = r.prompt; } catch (er) { turn.error = er; }
    paintTurns();
  });
  $("#aa-turns").addEventListener("click", async (ev) => {
    const ask = ev.target.closest("[data-ask]"); const cp = ev.target.closest("[data-copy-prompt]"); const c = ev.target.closest("[data-copy]"); const sv = ev.target.closest("[data-save]");
    if (cp) copyText(S.turns[Number(cp.dataset.copyPrompt)].prompt, "Prompt copied");
    if (c) copyText(S.turns[Number(c.dataset.copy)].response, "Answer copied");
    if (sv) { const t = S.turns[Number(sv.dataset.save)]; downloadText(`quanta-ai-${t.finding}-${t.action}.txt`, `${t.response}\n\n--- Prompt sent ---\n${t.prompt}\n`, "text/plain"); }
    if (!ask) return;
    const t = S.turns[Number(ask.dataset.ask)];
    if (!(await confirmBox({ title: "Call the model", confirmLabel: "Ask the model", danger: true, body: `<p>This calls the real Claude API for <strong>${e(t.finding)}</strong> and spends usage against your plan. It is counted in AI usage.</p><p class="ui-muted">The prompt you read in the preview is what is sent.</p>` }))) return;
    t.state = "asking"; paintTurns();
    try { const r = await api.aiAssist({ finding_id: t.finding, action: t.action, confirm: true }); t.response = r.response; t.prompt = r.prompt || t.prompt; t.state = "done"; toast("AI response received.", { tone: "good" }); } catch (er) { t.error = er; t.state = "preview"; }
    paintTurns();
  });
  $("#aa-recent").addEventListener("click", (ev) => { const b = ev.target.closest("[data-r]"); if (!b) return; const r = recent()[Number(b.dataset.r)]; if (!r) return; S.action = r.action; form.finding.value = r.finding; form.finding.dispatchEvent(new Event("change", { bubbles: true })); form.querySelectorAll("[data-act]").forEach((x) => x.setAttribute("aria-checked", String(x.dataset.act === S.action))); $("#aa-hint").textContent = ACTIONS.find(([k]) => k === S.action)[2]; });
  pageActions([...ACTIONS.map(([id, l]) => ({ label: `AI assist: ${l}`, run: () => { S.action = id; form.querySelectorAll("[data-act]").forEach((x) => x.setAttribute("aria-checked", String(x.dataset.act === id))); form.requestSubmit(); } })), { label: "AI assist: clear the conversation", run: () => { S.turns = []; paintTurns(); } }]);
  pageKeys({ 1: () => form.querySelector('[data-act="explain"]').click(), 2: () => form.querySelector('[data-act="remediate"]').click(), 3: () => form.querySelector('[data-act="summarize"]').click() });
}
