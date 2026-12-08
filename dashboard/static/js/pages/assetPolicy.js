// Asset Policy, rebuilt. Bulk, rule-based asset metadata (owner, team, environment, facing, remediation schedule): the rules are plain YAML in remediation/config/asset_policy_rules.yaml,
// validated before they are saved. The preview now follows the editor as you type (it only reads, it never writes), the editor says when it has unsaved changes, and Apply is a separate,
// confirmed step that only ever runs the SAVED rules, so what is applied is exactly what was reviewed and saved.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, emptyState, toast, onCleanup, debounce } from "../ui.js";
import { kpiStrip, pageActions } from "../mxKit.js";
import { head, ageAndLive, stampAge, loading, confirmDialog, callout } from "../infraKit.js";
import { policySummary, policyLineInfo } from "../infraLogic.js";

export const title = "Asset Policy";

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { saved: "", text: "", preview: null, error: "", applying: false, seq: 0, applied: null };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Asset policy", sub: "Match a group of real assets by hostname prefix or pattern, asset type, environment or facing, and set the owner, team, environment, facing or remediation schedule on all of them at once. An asset's type can never be set by a rule: it always reflects what the scan data reports.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="ap-body">${loading(4)}</div></div>`;

  let data;
  try { data = await api.getAssetPolicy(); } catch (e) { $("#ap-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); return; }
  if (!alive) return;
  S.saved = data.rules_text; S.text = data.rules_text;
  $("#ap-body").innerHTML = `<div id="ap-kpis" class="sx-kpis mx-kpis"></div>
    <div class="mx-split"><section class="mx-card" aria-label="Rules editor"><div class="if-editor-bar"><h3 class="mx-h3" style="margin:0">Rules (YAML)</h3><span id="ap-state" class="ui-muted mx-sub" role="status" aria-live="polite"></span></div>
      <label class="ui-sr" for="ap-editor">Asset policy rules, YAML</label><textarea id="ap-editor" class="if-editor" spellcheck="false" rows="16"></textarea>
      <div class="mx-drawer-actions"><button type="button" class="ui-btn" id="ap-save" disabled>Save rules</button><button type="button" class="ui-btn ui-btn-ghost" id="ap-revert" disabled>Revert to saved</button><button type="button" class="ui-btn ui-btn-ghost" id="ap-preview">Preview now</button><span class="ui-muted mx-sub">Ctrl+S saves.</span></div>
      ${callout("This is plain YAML, validated before it is saved. An invalid file is refused with an error instead of silently breaking every page that reads it.")}</section>
      <section aria-label="Live preview"><h3 class="mx-h3" style="margin-top:0">Live match preview</h3><p class="ui-muted mx-sub">Which real assets each rule would change, computed against the current inventory from the text in the editor. Writes nothing.</p><div id="ap-preview-out" aria-live="polite"></div></section></div>
    <section class="mx-card"><h3 class="mx-h3" style="margin:0">Apply</h3><p class="ui-muted">Applies the <strong>saved</strong> rules to the real asset inventory now, through the same setters the single-asset editor uses. Each change is recorded in the <a href="/activity-log" data-link>activity log</a>. Save first if you just edited the rules.</p>
      <div class="mx-drawer-actions"><button type="button" class="ui-btn" id="ap-apply">Apply saved rules now</button></div><div id="ap-result" role="status"></div></section>`;
  const ed = $("#ap-editor"); ed.value = S.text;

  const dirty = () => S.text !== S.saved;
  function paintState() {
    const info = policyLineInfo(S.text);
    $("#ap-state").innerHTML = `${dirty() ? '<span class="if-dirty">Unsaved changes</span> &middot; ' : "Saved &middot; "}${info.rules} rule${info.rules === 1 ? "" : "s"}, ${info.lines} lines`;
    $("#ap-save").disabled = !dirty() || !!S.error; $("#ap-revert").disabled = !dirty();
    $("#ap-apply").disabled = S.applying;
    $("#ap-apply").title = dirty() ? "You have unsaved edits. Apply runs the saved rules only." : "";
  }
  function paintPreview() {
    const out = $("#ap-preview-out");
    if (S.error) { out.innerHTML = `<div class="mx-callout mx-callout-warn" role="alert"><strong>The rules cannot be read</strong><p>${escapeHtml(S.error)}</p></div>`; kpiStrip($("#ap-kpis"), [], () => {}); return; }
    if (!S.preview) { out.innerHTML = '<p class="ui-muted">Checking against the asset inventory...</p>'; return; }
    const rules = S.preview.rules; const sum = policySummary(rules);
    kpiStrip($("#ap-kpis"), [
      { key: "rules", label: "Rules", value: sum.rules, filterable: false }, { key: "assets", label: "Assets matched", value: sum.distinctAssets, filterable: false, hint: "Distinct assets matched by at least one rule." },
      { key: "links", label: "Rule matches in total", value: sum.matches, filterable: false, hint: "An asset matched by two rules counts twice here." },
      { key: "empty", label: "Rules matching nothing", value: sum.empty.length, filterable: false, tone: sum.empty.length ? "warn" : "good", hint: sum.empty.length ? sum.empty.join(", ") : "" },
      { key: "overlap", label: "Assets set by 2+ rules", value: sum.overlap, filterable: false, tone: sum.overlap ? "warn" : "good", hint: "Later rules overwrite earlier ones for the same field." },
    ], () => {});
    out.innerHTML = rules.length ? rules.map((r) => `<article class="mx-card if-rule"><div class="mx-card-head"><strong>${escapeHtml(r.rule_name)}</strong>${chip(`${r.matched_assets.length} asset${r.matched_assets.length === 1 ? "" : "s"}`, { tone: r.matched_assets.length ? "good" : "warn" })}</div>
        <div class="if-chips-inline">${Object.entries(r.set).map(([k, v]) => `<code>${escapeHtml(k)}: ${escapeHtml(JSON.stringify(v))}</code>`).join("") || '<span class="ui-muted">sets nothing</span>'}</div>
        ${r.matched_assets.length ? `<details><summary class="ui-muted mx-sub">Show the first ${Math.min(12, r.matched_assets.length)} matched asset${r.matched_assets.length === 1 ? "" : "s"}</summary><ul class="mx-list">${r.matched_assets.slice(0, 12).map((a) => `<li><a href="/assets?q=${encodeURIComponent(a)}" data-link>${escapeHtml(a)}</a></li>`).join("")}${r.matched_assets.length > 12 ? `<li class="ui-muted">and ${r.matched_assets.length - 12} more</li>` : ""}</ul></details>` : '<p class="ui-muted mx-sub">Matches no asset right now. Check the pattern, or the rule is for assets that have not arrived yet.</p>'}</article>`).join("") : emptyState({ title: "No rules defined", body: "Add a rule in the editor to see which assets it would match.", iconName: "assets" });
  }
  async function runPreview() {
    const my = ++S.seq;
    S.preview = null; S.error = ""; paintState(); paintPreview();
    try { const r = await api.previewAssetPolicy(S.text); if (!alive || my !== S.seq) return; S.preview = r; S.error = ""; }
    catch (e) { if (!alive || my !== S.seq) return; S.error = e.message || "The rules could not be read."; }
    paintState(); paintPreview();
  }
  const later = debounce(runPreview, 700);
  ed.addEventListener("input", () => { S.text = ed.value; paintState(); later(); });
  async function save() {
    if (!dirty() || S.error) return;
    try { const r = await api.saveAssetPolicy(S.text); S.saved = S.text; toast(r.message || "Saved.", { tone: "good", ms: 3000 }); paintState(); await runPreview(); }
    catch (e) { toast(`Not saved: ${e.message}`, { tone: "bad", ms: 7000 }); }
  }
  async function apply() {
    if (dirty()) { toast("Save your edits first. Apply only runs the saved rules.", { tone: "warn" }); return; }
    let pre = null;
    try { pre = await api.previewAssetPolicy(S.saved); } catch { /* confirm without numbers */ }
    const sum = pre ? policySummary(pre.rules) : null;
    const ok = await confirmDialog({ title: "Apply the saved rules now?", confirmLabel: "Apply", body: `<p>${sum ? `${sum.rules} rule(s) match ${sum.distinctAssets} real asset(s). ` : ""}Each match changes that asset's metadata, and every change is recorded in the activity log.</p><p class="ui-muted">Rules are applied in order; a later rule overwrites an earlier one for the same field. There is no automatic undo, so edit the values and apply again to change them back.</p>` });
    if (!ok) return;
    S.applying = true; paintState(); $("#ap-result").innerHTML = '<p class="ui-muted">Applying...</p>';
    try {
      const r = await api.applyAssetPolicy();
      $("#ap-result").innerHTML = callout(`Applied ${r.rules_applied} rule(s): ${r.assets_changed} real asset(s) changed. <a href="/activity-log" data-link>See exactly what changed in the activity log.</a>`);
      toast(`Applied: ${r.assets_changed} asset(s) changed.`, { tone: "good" });
    } catch (e) { $("#ap-result").innerHTML = callout(escapeHtml(e.message), true); toast(e.message, { tone: "bad", ms: 7000 }); }
    finally { S.applying = false; paintState(); }
  }
  $("#ap-save").addEventListener("click", save);
  $("#ap-revert").addEventListener("click", () => { ed.value = S.saved; S.text = S.saved; paintState(); runPreview(); });
  $("#ap-preview").addEventListener("click", runPreview);
  $("#ap-apply").addEventListener("click", apply);
  const onKey = (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s" && container.contains(document.activeElement)) { e.preventDefault(); save(); } };
  document.addEventListener("keydown", onKey);
  onCleanup(() => document.removeEventListener("keydown", onKey));
  const warn = (e) => { if (dirty()) { e.preventDefault(); e.returnValue = ""; } };
  window.addEventListener("beforeunload", warn);
  onCleanup(() => window.removeEventListener("beforeunload", warn));
  pageActions([{ label: "Asset policy: save the rules", icon: "assets", run: save }, { label: "Asset policy: preview matches", icon: "assets", run: runPreview }, { label: "Asset policy: apply the saved rules", icon: "assets", run: apply }]);
  stampAge(container);
  paintState(); await runPreview();
}
