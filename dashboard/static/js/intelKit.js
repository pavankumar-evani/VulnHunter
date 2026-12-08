// Shared building blocks for the rebuilt threat-intelligence, SOAR and AI pages. Sits on ui.js, sxKit.js and mxKit.js and adds nothing to the global kit.
// Every value passed in is escaped here. Styles: intel.css (prefix in-). There is no window.confirm or window.prompt anywhere: confirmations are accessible dialogs.
import { escapeHtml } from "./dom.js";
import { icon } from "./icons.js";
import { chip, emptyState, onCleanup, tipAttr, dataAgeBadge, mountDataAge } from "./ui.js";
import { modal, downloadText, copyText } from "./sxKit.js";
import { healthSummary } from "./intelLogic.js";

export { escapeHtml };

// ---------------------------------------------------------------- dialogs
export async function confirmBox({ title, body = "", confirmLabel = "Confirm", danger = false, description = "" }) {
  const r = await modal({ title, body: `<div class="in-confirm">${body}</div>`, confirmLabel, danger, description });
  return r !== null;
}
// Resolves to the trimmed text, or null when cancelled. `minLength` keeps the dialog open with a message when the answer is too short.
export async function askText({ title, label, placeholder = "", description = "", minLength = 0, multiline = false, confirmLabel = "Save", initial = "" }) {
  const id = `in-ask-${Math.random().toString(36).slice(2, 8)}`;
  const field = multiline ? `<textarea id="${id}" class="sx-field" rows="4" placeholder="${escapeHtml(placeholder)}">${escapeHtml(initial)}</textarea>` : `<input id="${id}" class="sx-field" value="${escapeHtml(initial)}" placeholder="${escapeHtml(placeholder)}" autocomplete="off">`;
  return modal({ title, description, body: `<label class="in-field" for="${id}"><span>${escapeHtml(label)}</span>${field}</label>`, confirmLabel,
    validate: (root) => (root.querySelector(`#${id}`).value.trim().length < minLength ? `Please write at least ${minLength} characters.` : ""), collect: (root) => root.querySelector(`#${id}`).value.trim() });
}

// ---------------------------------------------------------------- small renderers
export const toneChip = (label, tone = "neutral", title = "") => chip(label, { tone, title });
export function healthDot(state, label) {
  return `<span class="in-health in-health-${escapeHtml(state)}" role="img" aria-label="${escapeHtml(label || state)}"><i aria-hidden="true"></i>${escapeHtml(label || state)}</span>`;
}
export function healthStrip(sources, now = Date.now()) {
  const h = healthSummary(sources, now);
  if (!h.total) return `<div class="in-strip" role="status"><span class="ui-muted">No sources configured yet</span></div>`;
  return `<div class="in-strip" role="status" aria-label="Source health"><span class="in-strip-n">${h.total}</span> source${h.total === 1 ? "" : "s"}
    ${h.ok ? healthDot("ok", `${h.ok} healthy`) : ""}${h.stale ? healthDot("stale", `${h.stale} stale`) : ""}${h.error ? healthDot("error", `${h.error} failing`) : ""}${h.never ? healthDot("never", `${h.never} never polled`) : ""}${h.off ? healthDot("off", `${h.off} off`) : ""}</div>`;
}
export function ageLine(ts, label = "Updated") {
  return `<span class="in-age">${dataAgeBadge(ts == null ? Date.now() : ts, { label })}</span>`;
}
export function mountAges(root) { mountDataAge(root); }

// Horizontal bar with a label and a number; ratio 0..1. Used for shares, coverage and heat.
export function barRow({ label, value, ratio, tone = "", sub = "", href = "" }) {
  const lab = href ? `<a href="${escapeHtml(href)}" data-link>${escapeHtml(label)}</a>` : escapeHtml(label);
  return `<div class="in-bar ${tone}"><span class="in-bar-l" title="${escapeHtml(label)}">${lab}${sub ? `<small>${escapeHtml(sub)}</small>` : ""}</span><span class="in-bar-t" aria-hidden="true"><i style="width:${Math.round(Math.max(0, Math.min(1, ratio)) * 100)}%"></i></span><b>${escapeHtml(String(value))}</b></div>`;
}

// Budget gauge: a bar to the limit, a tick at where the period is heading, and the words so colour is never the only signal.
export function gauge({ used, projected, tone, label }) {
  const cap = 120;
  const u = Math.min(used, cap); const p = Math.min(projected, cap);
  const heading = projected >= 150 ? "over 150%" : `${Math.round(projected)}%`;
  return `<div class="in-gauge in-tone-${escapeHtml(tone)}" role="img" aria-label="${escapeHtml(label)}: ${Math.round(used)}% used, heading for ${heading}">
    <div class="in-gauge-bar"><i style="width:${(u / cap) * 100}%"></i><s style="left:${(p / cap) * 100}%"></s><u style="left:${(100 / cap) * 100}%"></u></div>
    <div class="in-gauge-t"><b>${Math.round(used)}%</b> used <span class="ui-muted">on track for ${heading}</span></div></div>`;
}

// A line/area chart with an optional moving average and flagged points. points: [{label, value, flagged?, detail?}]
export function trendChart(points, { width = 640, height = 170, color = "var(--brand-accent)", avg = null, label = "Trend", fmt = (v) => String(v) } = {}) {
  const n = points.length;
  if (!n) return "";
  const padL = 40; const padR = 8; const padT = 10; const padB = 22;
  const max = Math.max(1e-9, ...points.map((p) => p.value), ...(avg || [0]));
  const x = (i) => padL + (n === 1 ? (width - padL - padR) / 2 : (i * (width - padL - padR)) / (n - 1));
  const y = (v) => padT + (1 - v / max) * (height - padT - padB);
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(p.value).toFixed(1)}`).join("");
  const area = `${line}L${x(n - 1).toFixed(1)},${y(0).toFixed(1)}L${x(0).toFixed(1)},${y(0).toFixed(1)}Z`;
  const avgLine = avg ? avg.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join("") : "";
  const ticks = [0, 0.5, 1].map((f) => `<g><line x1="${padL}" x2="${width - padR}" y1="${y(max * f).toFixed(1)}" y2="${y(max * f).toFixed(1)}" class="in-grid"/><text x="${padL - 6}" y="${(y(max * f) + 4).toFixed(1)}" text-anchor="end" class="in-axis">${escapeHtml(fmt(max * f))}</text></g>`).join("");
  const every = Math.max(1, Math.ceil(n / 8));
  const xl = points.map((p, i) => (i % every === 0 || i === n - 1 ? `<text x="${x(i).toFixed(1)}" y="${height - 6}" text-anchor="middle" class="in-axis">${escapeHtml(String(p.label).slice(-5))}</text>` : "")).join("");
  const dots = points.map((p, i) => `<circle cx="${x(i).toFixed(1)}" cy="${y(p.value).toFixed(1)}" r="${p.flagged ? 5 : 2.5}" class="${p.flagged ? "in-dot-flag" : "in-dot"}" ${tipAttr(p.detail || `${p.label}: ${fmt(p.value)}`)}><title>${escapeHtml(p.detail || `${p.label}: ${fmt(p.value)}`)}</title></circle>`).join("");
  const summary = `${label}: ${n} points, from ${fmt(points[0].value)} to ${fmt(points[n - 1].value)}, highest ${fmt(Math.max(...points.map((p) => p.value)))}${points.some((p) => p.flagged) ? `, ${points.filter((p) => p.flagged).length} flagged` : ""}`;
  return `<svg class="in-chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="${escapeHtml(summary)}" preserveAspectRatio="none" style="--c:${color}">${ticks}<path d="${area}" class="in-area"/><path d="${line}" class="in-line"/>${avgLine ? `<path d="${avgLine}" class="in-avg"/>` : ""}${dots}${xl}</svg>`;
}

export function heatStrip(rows, { href = (r) => `/hunting?technique=${encodeURIComponent(r.id)}` } = {}) {
  if (!rows.length) return "";
  return `<div class="in-heat" role="list" aria-label="Techniques named in reports, darker is more reports">${rows.map((r) => `<a class="in-heat-c in-heat-${r.level}" role="listitem" href="${escapeHtml(href(r))}" data-link ${tipAttr(`${r.id}: named in ${r.count} report${r.count === 1 ? "" : "s"}, highest relevance ${r.maxRelevance}`)} aria-label="${escapeHtml(r.id)}, ${r.count} reports">${escapeHtml(r.id)}<b>${r.count}</b></a>`).join("")}</div>`;
}

export function failState(e, fallback = "This could not be loaded") {
  const forbidden = e && (e.status === 401 || e.status === 403);
  return emptyState({ title: forbidden ? "This page is for administrators" : fallback, body: (e && e.message) || "Try again in a moment.", iconName: "risk" });
}
// Run a loader into a host element; show the failure in place and keep the shell alive. Returns the loader's value or undefined.
export async function guard(host, fn, fallback) {
  try { return await fn(); } catch (e) { if (host && host.isConnected) host.innerHTML = failState(e, fallback); return undefined; }
}

// Swap an element for an empty clone so every listener added to it by a previous paint is gone. Pages call this before wiring delegated handlers.
export function resetHost(el) { if (!el || !el.parentNode) return el; const f = el.cloneNode(false); el.replaceWith(f); return f; }

export function help(text) { return `<button type="button" class="ui-icon-btn in-help" ${tipAttr(text)} aria-label="${escapeHtml(text)}">${icon("faq", 14)}</button>`; }
export function csvDownload(name, text) { downloadText(name, text, "text/csv"); }
// A server preview message ends with an instruction for API callers ("Send confirm=true to proceed."). On a page the Confirm button is that step, so the sentence is dropped.
export function plainMessage(msg) { return String(msg == null ? "" : msg).replace(/\s*(Send|Pass|Set|Resend)\s+confirm=true[^.]*\.?/gi, "").trim(); }
export { copyText, onCleanup };

// An element-scoped keyboard handler that is removed when the page is left. keys: { "/": fn, "n": fn }. Ignored while typing in a field or a dialog is open.
export function pageKeys(map) {
  const h = (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const t = e.target;
    if (t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable)) return;
    if (document.querySelector(".sx-modal-root,.ui-drawer-root,.pal-backdrop")) return;
    const fn = map[e.key];
    if (fn) { e.preventDefault(); fn(e); }
  };
  document.addEventListener("keydown", h);
  onCleanup(() => document.removeEventListener("keydown", h));
}
