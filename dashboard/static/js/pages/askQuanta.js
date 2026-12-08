// Ask Quanta as a conversational workbench. It is real, pattern-based search over this app's own live data: not a chatbot, not an LLM, no external call, no cost, and it can never
// invent an answer. The structured grammar runs first and shows the exact query it ran as parse chips; anything it cannot parse falls back to the keyword search, and a question
// neither recognises gets an honest "no confident match". Every answer can be copied or exported, and your questions are remembered in this browser only.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, toast, emptyState, onCleanup, tipAttr } from "../ui.js";
import { copyText, downloadText, relTime } from "../sxKit.js";
import { pageHead, pageActions, readJson, writeJson } from "../mxKit.js";
import { queryChips, pushHistory, suggestFollowUps, rowsToCsv } from "../intelLogic.js";
import { failState, confirmBox, pageKeys } from "../intelKit.js";

export const title = "Ask Quanta";

const e = escapeHtml;
const HIST_KEY = "quanta.ask.history";
const EXAMPLES = ["how many critical KEV findings are breached", "FIND-12", "CVE-2021-44228", "findings owned by team Platform", "WIN-DC01"];
const INTENT_LABELS = { finding_lookup: "Finding lookup", cve_lookup: "CVE lookup", count: "Count", list: "List", asset_lookup: "Asset lookup", faq: "Documentation match", no_match: "No match", empty: "Empty" };

function legacyTable(results) {
  if (!results || !results.length) return null;
  const asset = results[0].name !== undefined && results[0].id === undefined;
  const columns = asset ? ["Asset", "Highest severity", "Risk score"] : ["ID", "Title", "Severity"];
  const rows = results.map((r) => (asset ? { [columns[0]]: r.name, [columns[1]]: r.highest_severity || "", [columns[2]]: r.risk_score ?? "" } : { [columns[0]]: r.id, [columns[1]]: r.title || "", [columns[2]]: r.severity || "" }));
  return { columns, rows, asset };
}

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const S = { turns: [], history: readJson(HIST_KEY, []), busy: false, recall: -1 };
  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: "Ask Quanta", sub: "Real, pattern-based search over your own live data. Not a chatbot and not an LLM: no external call, no cost, and it cannot invent an answer. A question it does not recognise gets an honest \"no confident match\".", rightHtml: '<button type="button" class="ui-btn ui-btn-ghost" id="aq-export">Export conversation</button>' })}
    <div class="in-cols in-cols-2"><div class="in-page"><div id="aq-turns" class="in-chat" aria-live="polite" aria-label="Conversation"></div>
        <form id="aq-form" class="in-composer" aria-label="Ask a question"><div class="in-row"><input type="text" id="aq-input" class="sx-field" placeholder="Ask about a finding ID, CVE, asset, team or a count (press a to focus)" autocomplete="off" aria-label="Your question"><button type="submit" class="ui-btn" id="aq-go">Ask</button></div>
          <div class="in-suggest" id="aq-sug" aria-label="Suggestions">${EXAMPLES.map((x) => `<button type="button" data-ex="${e(x)}">${e(x)}</button>`).join("")}</div></form></div>
      <aside class="in-page"><div class="in-panel"><div class="in-row"><h3 style="margin:0">History</h3><span class="in-spacer"></span><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" id="aq-clear">Clear</button></div><ul class="in-history" id="aq-hist"></ul><p class="in-note">Kept in this browser only. Press the up arrow in the box to recall the last question.</p></div>
        <div class="in-panel"><h3>What it understands</h3><ul class="mx-list"><li>A finding id, such as FIND-12, or a CVE</li><li>An asset name</li><li>Counts and lists with filters: "how many critical KEV findings are breached"</li><li>Findings owned by a team</li><li>General questions, answered from the documentation</li></ul></div></aside></div></div>`;
  const $ = (s) => container.querySelector(s);
  const input = $("#aq-input");
  const paintHist = () => { $("#aq-hist").innerHTML = S.history.length ? S.history.map((h, i) => `<li><button type="button" data-h="${i}">${e(h.q)}<small>${e(h.kind || "")}${h.kind && h.at ? ", " : ""}${h.at ? e(relTime(h.at)) : ""}${h.summary ? `: ${e(h.summary)}` : ""}</small></button></li>`).join("") : '<li class="ui-muted">No questions yet.</li>'; };
  paintHist();

  function resultTable(cols, rows, link) {
    if (!rows || !rows.length || !cols.length) return "";
    return `<div class="ui-table-wrap"><table class="in-table"><caption class="in-sr-only">Result rows</caption><thead><tr>${cols.map((c) => `<th>${e(c)}</th>`).join("")}</tr></thead><tbody>${rows.map((row) => `<tr>${cols.map((c, i) => `<td>${i === 0 && link && row.page ? `<a href="${e(row.page)}" data-link>${e(row[c] ?? "")}</a>` : e(row[c] ?? "")}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  }
  function answerHtml(t, i) {
    if (t.error) return failState(t.error, "That question could not be answered");
    if (t.kind === "structured") {
      const s = t.data; const r = s.result; const cols = r.columns || []; const chips = queryChips(s.query); const follow = suggestFollowUps(s);
      return `<div class="in-row">${chip(`Structured: ${s.query.intent}`, { tone: "accent" })}</div><p class="in-lead">${e(r.summary)}</p>${r.note ? `<p class="in-note">${e(r.note)}</p>` : ""}
        <div class="in-parse" aria-label="How the question was read">${chips.map((c) => `<span class="in-pc"><span>${e(c.label)}</span><b>${e(c.value)}</b></span>`).join("")}</div>
        ${resultTable(cols, r.rows, true) || (r.rows && !r.rows.length ? (r.count ? `<p class="in-count"><strong>${e(Number(r.count).toLocaleString())}</strong> match. This was a count, so no rows were asked for.${r.page ? ` <a href="${e(r.page)}" data-link>Open the queue</a>.` : ""} Ask "list ..." to see them here.</p>` : '<p class="ui-muted">The query matched nothing.</p>') : "")}
        <details><summary class="ui-muted">The exact query that ran</summary><pre class="in-pre">${e(JSON.stringify(s.query, null, 2))}</pre></details>
        <div class="in-actions"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-copy-q="${i}">Copy the query</button>${r.rows && r.rows.length ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-csv="${i}">Download CSV</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-copy-a="${i}">Copy the answer</button>` : ""}</div>
        ${follow.length ? `<div class="in-suggest" aria-label="Follow-up suggestions">${follow.map((f) => `<button type="button" data-ex="${e(f)}">${e(f)}</button>`).join("")}</div>` : ""}`;
    }
    const r = t.data; const lt = legacyTable(r.results);
    return `<div class="in-row">${chip(INTENT_LABELS[r.intent] || r.intent, { tone: r.intent === "no_match" ? "warn" : "accent" })}</div><p class="in-lead">${e(r.answer)}</p>
      ${r.matched_faq ? `<p class="in-note">Closest matching FAQ entry: <a href="/faq" data-link>${e(r.matched_faq.question)}</a></p>` : ""}${r.link ? `<p><a href="${e(r.link)}" data-link>View in the app</a></p>` : ""}${lt ? resultTable(lt.columns, lt.rows, false) : ""}
      ${r.intent === "no_match" ? '<p class="in-note">Nothing here is a guess. Try a finding ID, a CVE, an asset name, or a count such as "how many critical findings".</p>' : ""}
      <div class="in-actions"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-copy-a="${i}">Copy the answer</button>${lt ? `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-csv="${i}">Download CSV</button>` : ""}</div>`;
  }
  function paint() {
    $("#aq-turns").innerHTML = S.turns.length ? S.turns.map((t, i) => `<div class="in-turn"><div class="in-q">${e(t.q)}</div><div class="in-a">${t.pending ? '<div class="ui-skel ui-skel-card"></div>' : answerHtml(t, i)}</div></div>`).join("")
      : emptyState({ title: "Ask a question about your data", body: "Try one of the suggestions below the box. The answer always shows how the question was read and what ran.", iconName: "search" });
    const last = $("#aq-turns").lastElementChild; if (last && S.turns.length) last.scrollIntoView({ block: "nearest" });
  }
  paint();

  function textOf(t) {
    if (t.kind === "structured") { const r = t.data.result; return `${r.summary}\n${(r.rows || []).map((row) => (r.columns || []).map((c) => row[c]).join("\t")).join("\n")}`; }
    return t.data.answer;
  }
  function csvOf(t) {
    if (t.kind === "structured") return rowsToCsv(t.data.result.columns || [], t.data.result.rows || []);
    const lt = legacyTable(t.data.results); return lt ? rowsToCsv(lt.columns, lt.rows) : "";
  }

  async function ask(q) {
    q = String(q || "").trim(); if (!q || S.busy) return;
    S.busy = true; input.value = ""; const turn = { q, pending: true }; S.turns.push(turn); paint();
    try {
      let structured = null; let adminOnly = null;
      try { structured = await api.askStructured(q); } catch (er) { if (/administrator/i.test(er.message)) adminOnly = er.message; }
      if (structured && structured.parsed && structured.result) { turn.kind = "structured"; turn.data = structured; }
      else { turn.kind = "search"; turn.data = await api.searchAsk(q); if (adminOnly) turn.data = { ...turn.data, answer: `${turn.data.answer}` }; }
      const summary = turn.kind === "structured" ? turn.data.result.summary : turn.data.answer;
      S.history = pushHistory(S.history, { q, at: new Date().toISOString(), kind: turn.kind === "structured" ? turn.data.query.intent : turn.data.intent, summary }); writeJson(HIST_KEY, S.history); paintHist();
    } catch (er) { turn.error = er; }
    turn.pending = false; S.busy = false; if (alive) paint(); input.focus();
  }

  $("#aq-form").addEventListener("submit", (ev) => { ev.preventDefault(); S.recall = -1; ask(input.value); });
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowUp" && S.history.length) { ev.preventDefault(); S.recall = Math.min(S.recall + 1, S.history.length - 1); input.value = S.history[S.recall].q; }
    if (ev.key === "ArrowDown" && S.recall >= 0) { ev.preventDefault(); S.recall -= 1; input.value = S.recall >= 0 ? S.history[S.recall].q : ""; }
  });
  $(".in-page").addEventListener("click", (ev) => {
    const ex = ev.target.closest("[data-ex]"); if (ex) { ask(ex.dataset.ex); return; }
    const h = ev.target.closest("[data-h]"); if (h) { ask(S.history[Number(h.dataset.h)].q); return; }
    const cq = ev.target.closest("[data-copy-q]"); if (cq) { copyText(JSON.stringify(S.turns[Number(cq.dataset.copyQ)].data.query, null, 2), "Query copied"); return; }
    const ca = ev.target.closest("[data-copy-a]"); if (ca) { copyText(textOf(S.turns[Number(ca.dataset.copyA)]), "Answer copied"); return; }
    const csv = ev.target.closest("[data-csv]"); if (csv) { downloadText("quanta-ask-result.csv", `﻿${csvOf(S.turns[Number(csv.dataset.csv)])}`, "text/csv"); }
  });
  $("#aq-clear").addEventListener("click", async () => { if (!S.history.length && !S.turns.length) return; if (!(await confirmBox({ title: "Clear the history", confirmLabel: "Clear", danger: true, body: "<p>This removes your remembered questions from this browser and empties the conversation on screen.</p>" }))) return; S.history = []; S.turns = []; writeJson(HIST_KEY, []); paintHist(); paint(); });
  const exportAll = () => { if (!S.turns.length) { toast("Nothing to export yet.", { tone: "warn" }); return; } downloadText("quanta-ask-conversation.md", S.turns.filter((t) => !t.pending && !t.error).map((t) => `## ${t.q}\n\n${textOf(t)}\n`).join("\n"), "text/markdown"); };
  $("#aq-export").addEventListener("click", exportAll);
  pageActions([{ label: "Ask Quanta: focus the question box", run: () => input.focus() }, { label: "Ask Quanta: export the conversation", run: exportAll }, ...EXAMPLES.slice(0, 3).map((x) => ({ label: `Ask Quanta: ${x}`, run: () => ask(x) }))]);
  pageKeys({ a: () => input.focus() });
  const pre = new URLSearchParams(window.location.search).get("q"); if (pre) ask(pre);
  input.focus();
}
