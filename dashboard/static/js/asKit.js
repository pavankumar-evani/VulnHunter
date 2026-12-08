// Small markup helpers shared by the rebuilt Application security, DevSecOps and Remediation pages. Every value passed in is escaped here; arguments named `html`
// are trusted markup. Sits on top of ui.js, sxKit.js and mxKit.js and adds nothing to the global kit.
import { escapeHtml as esc } from "./dom.js";
import { chip, tipAttr, onCleanup } from "./ui.js";
import { collapseDiff } from "./policyLogic.js";
import { SEVERITIES } from "./appsecLogic.js";
import { SEVERITY_COLORS } from "./charts.js";

export { esc };
export const TONE_CLASS = { critical: "critical", high: "high", warn: "warn", good: "good", neutral: "neutral", bad: "critical", medium: "warn", low: "neutral", info: "neutral" };
export const badge = (tone, text, title = "") => `<span class="as-badge ${TONE_CLASS[tone] || "neutral"}"${title ? ` ${tipAttr(title)}` : ""}>${esc(text)}</span>`;
export const sevTone = (s) => ({ Critical: "critical", High: "high", Medium: "warn", Low: "neutral" }[s] || "neutral");
export const sevBadge = (s) => badge(sevTone(s), s || "Unknown");
export const nf = (n) => (n === null || n === undefined ? "n/a" : Number(n).toLocaleString());
export const pctText = (r) => (r === null || r === undefined ? "n/a" : `${(r * 100).toFixed(1)}%`);

export function panel(title, body, { sub = "", actions = "", id = "", cls = "" } = {}) {
  return `<section class="as-panel ${cls}"${id ? ` id="${esc(id)}"` : ""}><div class="as-panel-head"><h3>${esc(title)}</h3>${actions ? `<span class="as-row">${actions}</span>` : ""}</div>${sub ? `<p class="as-note" style="margin:-2px 0 8px">${sub}</p>` : ""}${body}</section>`;
}
// Horizontal bars: rows [{label, value, max, tone, href, hint}]
export function barRows(rows, { empty = "Nothing to show." } = {}) {
  if (!rows.length) return `<p class="as-note">${esc(empty)}</p>`;
  const max = Math.max(1, ...rows.map((r) => r.max ?? r.value));
  return `<div class="as-bars">${rows.map((r) => `<div><span class="mx-clip">${r.href ? `<a href="${esc(r.href)}" data-link>${esc(r.label)}</a>` : esc(r.label)}</span><span class="as-bar ${r.tone || ""}" role="img" aria-label="${esc(r.label)}: ${r.value}"><i style="width:${Math.max(r.value ? 3 : 0, (r.value / max) * 100)}%"></i></span><b>${nf(r.value)}</b></div>`).join("")}</div>`;
}
export function sevStack(counts, label = "By severity") {
  const total = SEVERITIES.reduce((s, k) => s + (counts[k] || 0), 0) || 1;
  const text = SEVERITIES.map((k) => `${counts[k] || 0} ${k}`).join(", ");
  return `<div class="as-sevbar" role="img" aria-label="${esc(label)}: ${esc(text)}">${SEVERITIES.filter((k) => counts[k]).map((k) => `<i style="width:${(counts[k] / total) * 100}%;background:${SEVERITY_COLORS[k]}" ${tipAttr(`${counts[k]} ${k}`)}></i>`).join("")}</div>`;
}
export function pills(name, options, current) {
  return `<div class="as-chiprow" role="group" aria-label="${esc(name)}">${options.map((o) => `<button type="button" class="as-pill" data-pill="${esc(o.id)}" aria-pressed="${String(o.id === current)}">${esc(o.label)}${o.count !== undefined ? ` <b>${o.count}</b>` : ""}</button>`).join("")}</div>`;
}
export function wirePills(root, cb) { root.addEventListener("click", (e) => { const b = e.target.closest("[data-pill]"); if (b && root.contains(b)) cb(b.dataset.pill, b.closest("[role=group]")); }); }

// A diff in the page's own palette: only the changed lines and two lines of context.
export function diffBlock(diff, { context = 2, label = "Changes" } = {}) {
  const rows = collapseDiff(diff, context);
  if (!rows.some((r) => r.type === "add" || r.type === "del")) return `<p class="as-note">No changes.</p>`;
  return `<div class="as-diff" role="group" aria-label="${esc(label)}" tabindex="0">${rows.map((r) => r.type === "gap" ? `<div class="gap"><span class="ln"></span><span>${r.skipped} unchanged line${r.skipped === 1 ? "" : "s"}</span></div>` : `<div class="${r.type === "same" ? "" : r.type}"><span class="ln" aria-hidden="true">${r.type === "add" ? "+" : r.type === "del" ? "-" : ""}${r.type === "del" ? r.a : r.b ?? r.a}</span><span>${esc(r.text) || "&nbsp;"}</span></div>`).join("")}</div>`;
}
export function problemList(v) {
  if (!v) return "";
  const items = [...v.problems.map((p) => `<li class="err">${p.line ? `Line ${p.line}: ` : ""}${esc(p.message)}</li>`), ...v.warnings.map((p) => `<li class="warn">${p.line ? `Line ${p.line}: ` : ""}${esc(p.message)}</li>`)];
  return items.length ? `<ul class="as-problems" role="status">${items.join("")}</ul>` : `<p class="as-inline-ok" role="status">The document reads correctly.</p>`;
}
export function stepsHtml(steps) {
  return `<ol class="as-steps">${steps.map((s) => `<li class="as-step ${s.state}"><strong>${esc(s.label)}</strong>${esc(s.detail || "")}</li>`).join("")}</ol>`;
}
export function codeBlock(text, { copy = true, label = "Copy" } = {}) {
  return `<div class="as-code-wrap"><pre class="as-code">${esc(text)}</pre>${copy ? `<button type="button" class="mx-copy" data-copy="${esc(text)}" aria-label="${esc(label)}">${esc(label)}</button>` : ""}</div>`;
}
export function readFileText(input) {
  return new Promise((resolve, reject) => {
    const f = input && input.files && input.files[0];
    if (!f) { resolve(null); return; }
    const r = new FileReader();
    r.onload = () => resolve(String(r.result));
    r.onerror = () => reject(new Error("Could not read the file"));
    r.readAsText(f);
  });
}
export function field(label, control, hint = "") { return `<label>${esc(label)}${control}${hint ? `<span class="hint">${esc(hint)}</span>` : ""}</label>`; }
export function options(list, current, blank = null) {
  return (blank !== null ? `<option value="">${esc(blank)}</option>` : "") + list.map((o) => { const v = typeof o === "object" ? o.value : o; const l = typeof o === "object" ? o.label : o; return `<option value="${esc(v)}"${String(v) === String(current) ? " selected" : ""}>${esc(l)}</option>`; }).join("");
}
export { chip };

// The router reuses one container element for every page, so a listener added to it must be removed when the page goes. This does both.
export function listen(target, type, fn, opts) {
  target.addEventListener(type, fn, opts);
  onCleanup(() => target.removeEventListener(type, fn, opts));
}
