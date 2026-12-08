// Shared parts of the policy studios (priority rules, remediation policy, exploit criteria, report schedule): the sticky save bar, the review-and-save dialog that
// shows the validation result, the diff and the impact before anything is written, and the audit-trail panel. The server still validates and writes; nothing here
// changes how a save works, it only makes the person look at what will change first.
import { api } from "./api.js";
import { esc, diffBlock, problemList } from "./asKit.js";
import { modal } from "./sxKit.js";
import { toast, emptyState } from "./ui.js";
import { relTime } from "./sxKit.js";

export function savebarHtml(studio) {
  const s = studio.stats(); const v = studio.validation();
  return `<div class="as-savebar" role="region" aria-label="Unsaved changes"><span><strong>${s.added + s.removed}</strong> line${s.added + s.removed === 1 ? "" : "s"} changed <span class="ui-muted">(+${s.added} / -${s.removed})</span></span>
    ${v.ok ? "" : `<span class="as-inline-err" role="status">The document has ${v.problems.length} problem${v.problems.length === 1 ? "" : "s"}. Fix it to continue.</span>`}
    <span class="as-spacer"></span><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-studio="revert">Discard changes</button>
    <button type="button" class="ui-btn sx-btn-sm" data-studio="review"${v.ok ? "" : " disabled"}>Review and save</button></div>`;
}

// Resolves true when the file was saved. `impact` is an async function returning markup (or "") shown in the dialog; `save` writes through the existing API.
export async function reviewAndSave({ studio, title, noun, impact, save, admin, savedMessage }) {
  const v = studio.validation();
  if (!v.ok) { toast("Fix the problems in the document first.", { tone: "bad" }); return false; }
  if (!studio.dirty()) { toast("Nothing has changed.", { tone: "info" }); return false; }
  const s = studio.stats();
  const impactHtml = impact ? await impact().catch((e) => `<p class="as-inline-warn">The impact could not be worked out (${esc(e.message)}). You can still save.</p>`) : "";
  const ok = await modal({
    title, wide: true, confirmLabel: `Save ${noun}`, hideConfirm: !admin, cancelLabel: admin ? "Cancel" : "Close",
    description: admin ? `You are about to change ${noun}. The change takes effect for everyone as soon as you save, and it is recorded in the audit trail.` : "Only an administrator can save this. You can review the change and copy the text.",
    body: `${problemList(v)}<h3 class="mx-h3">What changes (+${s.added} / -${s.removed})</h3>${diffBlock(studio.diff())}${impactHtml ? `<h3 class="mx-h3">What it does to today's findings</h3>${impactHtml}` : ""}`,
    validate: () => (admin ? "" : "Sign in as an administrator to save."),
  });
  if (ok === null) return false;
  try {
    const r = await save(studio.draft);
    studio.markSaved(studio.draft);
    toast((r && r.message) || savedMessage || "Saved.", { tone: "good", ms: 7000 });
    return true;
  } catch (e) { toast(`Not saved: ${e.message}`, { tone: "bad", ms: 9000 }); return false; }
}

export async function historyHtml(action, { empty = "Nothing has been saved from this page yet." } = {}) {
  let entries = [];
  try { entries = ((await api.activityLog({ action, limit: 25 })).entries) || []; } catch (e) { return `<p class="as-inline-warn">The history could not be loaded (${esc(e.message)}).</p>`; }
  if (!entries.length) return emptyState({ title: "No saved changes yet", body: empty, iconName: "document" });
  return `<ol class="mx-timeline">${entries.map((e) => {
    const d = e.details || {};
    return `<li><span class="mx-when">${esc(relTime(e.timestamp) || String(e.timestamp || "").slice(0, 16))}</span> <strong>${esc(e.actor)}</strong> saved a change <span class="ui-muted">(+${d.added ?? 0} / -${d.removed ?? 0} lines)</span>${d.diff ? `<details><summary>Show the changed lines</summary><pre class="as-code">${esc(d.diff)}</pre></details>` : ""}</li>`;
  }).join("")}</ol>`;
}
