// Security Controls, rebuilt: which controls protect which assets. Quanta checks a finding's compensating-control advice against this list, so the more complete it is the more specific the advice.
// A control a connector observed is verified; one a person recorded is claimed. An asset can be a name or a pattern such as WEB-*. Coverage by kind of control is a clickable chart, adding a
// control is a drawer form with validation, a CSV can be imported with a per-line report, and a delete is confirmed and applied at once (put back if the server refuses).
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, emptyState, toast, onCleanup, openDrawer } from "../ui.js";
import { selectableTable, kpiStrip, pageActions, replaceSearch } from "../mxKit.js";
import { head, ageAndLive, stampAge, selectField, searchField, loading, barList, wireFacets, syncFacetControls, historyTiles, paintChips, refreshing, confirmDialog, callout, listen } from "../infraKit.js";
import { CTL_SPEC, parseFacets, facetsToSearch, filterControls, controlKpis, classCoverage, validateControl, removeControl, restoreControl, sortBy } from "../infraLogic.js";

export const title = "Security Controls";
const SORT = { asset: (c) => c.asset_name, kind: (c) => c.control_class, name: (c) => c.name, state: (c) => c.state, source: (c) => c.source, last_seen: (c) => c.last_seen };

export async function render(container) {
  let alive = true;
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { f: parseFacets(window.location.search, CTL_SPEC), controls: [], classes: {}, loadedAt: 0, loading: false, busy: 0, table: null, report: null };
  const labels = { q: "Search", cls: "Kind", state: "State" };
  container.innerHTML = `<div class="sx-page mx-page if-page">${head({ title: "Security controls", sub: "Which controls protect which assets. A finding's compensating-control advice is checked against this list, so the more complete it is, the more specific the advice. A control a connector observed is verified; one a person recorded is claimed.", rightHtml: `<span id="if-meta">${ageAndLive(Date.now())}</span>` })}<div id="ct-body">${loading(5)}</div></div>`;

  async function load() { const d = await api.controls(); if (!alive) return false; S.controls = d.controls; S.classes = d.classes; S.loadedAt = Date.now(); return true; }
  const rows = () => sortBy(filterControls(S.controls, S.f), SORT[S.f.sort] || SORT.last_seen, S.f.dir);
  function paintKpis() {
    const k = controlKpis(S.controls, S.classes);
    const t = historyTiles("quanta.controls.history", { total: k.total, verified: k.verified, claimed: k.claimed, assets: k.assets }, { goodWhen: "up" });
    kpiStrip($("#ct-kpis"), [
      t("total", "Recorded controls", k.total, { filterable: false }), t("verified", "Verified", k.verified, { tone: "good", pressed: S.f.state === "verified", hint: "Observed by a connector, not just recorded by a person." }),
      t("claimed", "Claimed only", k.claimed, { tone: k.claimed ? "warn" : "good", pressed: S.f.state === "claimed", goodWhen: "down", hint: "Recorded by a person; nothing has confirmed it." }),
      t("assets", "Assets or patterns covered", k.assets, { filterable: false }), { key: "kinds", label: "Kinds of control in use", value: `${k.classesUsed} of ${k.classesTotal}`, filterable: false },
    ], (key) => { if (key === "verified" || key === "claimed") { S.f.state = S.f.state === key ? "" : key; sync(); } });
  }
  function paintTools() {
    $("#ct-tools").innerHTML = `<div class="sx-toolbar if-bar-tools" role="search" aria-label="Filter controls">${searchField("q", S.f.q, "Asset, control, source")}
      ${selectField("cls", "Kind", [{ value: "", label: "All kinds" }, ...Object.entries(S.classes).map(([v, l]) => ({ value: v, label: l }))], S.f.cls)}${selectField("state", "State", [{ value: "", label: "Any" }, { value: "verified", label: "Verified" }, { value: "claimed", label: "Claimed" }], S.f.state)}
      <button type="button" class="ui-btn" id="ct-add">Add a control</button><button type="button" class="ui-btn ui-btn-ghost" id="ct-import">Import a CSV</button><input type="file" id="ct-csv" accept=".csv,text/csv" hidden></div><div id="ct-chips"></div><div id="ct-report"></div>`;
  }
  const columns = () => [
    { key: "a", label: "Asset or pattern", width: 200, sortKey: "asset", csv: (c) => c.asset_name, render: (c) => `<strong class="mx-clip" title="${escapeHtml(c.asset_name)}">${escapeHtml(c.asset_name)}</strong>` },
    { key: "k", label: "Kind", width: 210, sortKey: "kind", csv: (c) => S.classes[c.control_class] || c.control_class, render: (c) => chip(S.classes[c.control_class] || c.control_class, { tone: "neutral" }) },
    { key: "n", label: "Control", width: 300, sortKey: "name", csv: (c) => c.name, render: (c) => `<span class="mx-title" title="${escapeHtml(c.name)}">${escapeHtml(c.name)}</span>${c.detail ? `<div class="mx-sub">${escapeHtml(c.detail)}</div>` : ""}` },
    { key: "s", label: "State", width: 100, sortKey: "state", csv: (c) => c.state, render: (c) => chip(c.state, { tone: c.state === "verified" ? "good" : "neutral" }) },
    { key: "o", label: "Source", width: 150, sortKey: "source", csv: (c) => c.source, render: (c) => escapeHtml(c.source) },
    { key: "l", label: "Last seen", width: 130, sortKey: "last_seen", csv: (c) => c.last_seen, render: (c) => escapeHtml(String(c.last_seen || "").slice(0, 10)) },
    { key: "x", label: "", width: 90, render: (c) => `<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm if-danger" data-del="${c.id}" aria-label="Delete the control ${escapeHtml(c.name)} on ${escapeHtml(c.asset_name)}">Delete</button>` },
  ];
  function sync(urlToo = true) {
    if (urlToo) replaceSearch(facetsToSearch(S.f, CTL_SPEC));
    paintKpis(); syncFacetControls(container, S); paintChips($("#ct-chips"), S, CTL_SPEC, labels);
    const cov = classCoverage(S.controls, S.classes);
    $("#ct-cov").innerHTML = `<section class="mx-card"><h3 class="mx-h3" style="margin:0">Coverage by kind of control</h3>${barList(cov.map((c) => ({ value: c.key, label: c.label, count: c.count, sub: c.count ? `${c.verified} verified` : "none recorded" })), { facet: "cls", current: S.f.cls, label: "Controls by kind", max: Math.max(1, ...cov.map((c) => c.count)) })}<p class="ui-muted mx-sub">A kind with none recorded means advice that depends on it reads "unknown" for every asset, not "absent".</p></section>`;
    const list = rows();
    $("#ct-count").textContent = `${list.length.toLocaleString()} of ${S.controls.length.toLocaleString()} controls`;
    if (S.table) { S.table.setRows(list); S.table.setSort({ key: S.f.sort, dir: S.f.dir }); return; }
    S.table = selectableTable($("#ct-table"), { rows: list, rowKey: (c) => String(c.id), caption: "Recorded security controls", csvName: "quanta-security-controls", storageKey: "controls", rowHeight: 56, maxHeight: 560, virtualAt: 150, sort: { key: S.f.sort, dir: S.f.dir }, columns: columns(),
      onSort: (k) => { S.f.dir = S.f.sort === k && S.f.dir === "desc" ? "asc" : "desc"; S.f.sort = k; sync(false); },
      emptyHtml: emptyState({ title: S.controls.length ? "Nothing matches these filters" : "No controls recorded yet", body: S.controls.length ? "Loosen a filter or clear them all." : "Add the controls that protect your assets (a firewall, EDR, WAF, segmentation), or import a CSV. An EDR or firewall integration can also report what it observes through the API with a key that may report security controls; those are recorded as verified.", actionLabel: S.controls.length ? "" : "How the inbound API works", actionHref: S.controls.length ? "" : "/connections", iconName: "approved" }) });
  }
  function openAdd() {
    const dr = openDrawer({ title: "Add a control", width: 480, html: `<form id="ct-form" class="if-form" novalidate><label class="if-field if-wide"><span>Asset or pattern</span><input class="sx-field" name="asset_name" placeholder="WEB-* or WIN-DC01" autocomplete="off" required></label>
      <label class="if-field if-wide"><span>Kind of control</span><select class="sx-field" name="control_class">${Object.entries(S.classes).map(([k, v]) => `<option value="${escapeHtml(k)}">${escapeHtml(v)}</option>`).join("")}</select></label>
      <label class="if-field if-wide"><span>What it is</span><input class="sx-field" name="name" maxlength="160" placeholder="Palo Alto edge firewall, deny by default" autocomplete="off" required></label>
      <p class="ui-muted mx-sub if-wide">Recorded as claimed. It becomes verified when a connector observes it.</p><p class="sx-modal-error if-wide" id="ct-err" role="alert" hidden></p><div class="if-wide mx-drawer-actions"><button type="submit" class="ui-btn">Add control</button></div></form>` });
    dr.body.querySelector("#ct-form").addEventListener("submit", async (ev) => {
      ev.preventDefault(); const f = ev.target; const err = dr.body.querySelector("#ct-err");
      const bad = validateControl({ asset_name: f.asset_name.value, control_class: f.control_class.value, name: f.name.value }, S.classes);
      if (bad) { err.textContent = bad; err.hidden = false; return; }
      err.hidden = true; f.querySelector("button[type=submit]").disabled = true;
      try { await api.addControl({ asset_name: f.asset_name.value.trim(), control_class: f.control_class.value, name: f.name.value.trim(), state: "claimed" }); toast("Control recorded.", { tone: "good" }); dr.close(); await load(); sync(false); }
      catch (e) { err.textContent = e.message; err.hidden = false; f.querySelector("button[type=submit]").disabled = false; }
    });
  }
  async function importCsv(file) {
    if (!file) return;
    try {
      const r = await api.importControls(file);
      $("#ct-report").innerHTML = callout(`<strong>${r.imported} imported${r.errors.length ? `, ${r.errors.length} rejected` : ""}.</strong>${r.errors.length ? `<ul class="mx-list">${r.errors.slice(0, 10).map((x) => `<li>Line ${escapeHtml(String(x.line))}: ${escapeHtml(x.error)}</li>`).join("")}${r.errors.length > 10 ? `<li>and ${r.errors.length - 10} more</li>` : ""}</ul>` : ""}<p class="mx-sub">Expected columns: asset_name, control_class, name, state, detail.</p>`, !!r.errors.length);
      toast(`${r.imported} imported${r.errors.length ? `, ${r.errors.length} rejected` : ""}.`, { tone: r.errors.length ? "warn" : "good" });
      await load(); sync(false);
    } catch (e) { toast(e.message, { tone: "bad", ms: 7000 }); }
  }
  async function del(id) {
    const c = S.controls.find((x) => x.id === id); if (!c) return;
    if (!(await confirmDialog({ title: "Delete this control record?", confirmLabel: "Delete", danger: true, body: `<p><strong>${escapeHtml(c.name)}</strong> on ${escapeHtml(c.asset_name)}.</p><p class="ui-muted">Compensating-control advice for matching assets goes back to "unknown" for this kind of control unless another record covers it.</p>` }))) return;
    const { next, prev } = removeControl(S.controls, id); S.controls = next; S.busy += 1; sync(false);
    try { await api.deleteControl(id); toast("Control deleted.", { tone: "good", ms: 2500 }); }
    catch (e) { S.controls = restoreControl(S.controls, prev); sync(false); toast(`Not deleted: ${e.message}. It is back.`, { tone: "bad", ms: 7000 }); }
    finally { S.busy -= 1; }
  }
  listen(container, "click", (e) => { if (e.target.closest("#ct-add")) { openAdd(); return; } if (e.target.closest("#ct-import")) { $("#ct-csv").click(); return; } const d = e.target.closest("[data-del]"); if (d) { e.stopPropagation(); del(Number(d.dataset.del)); } }, true);
  listen(container, "change", (e) => { if (e.target.id === "ct-csv") { importCsv(e.target.files[0]); e.target.value = ""; } });
  wireFacets(container, S, CTL_SPEC, () => sync());
  pageActions([{ label: "Security controls: add a control", icon: "approved", run: () => { if (S.table) openAdd(); } }, { label: "Security controls: show claimed-only controls", icon: "approved", run: () => { S.f.state = "claimed"; if (S.table) sync(); } }]);
  try {
    await load();
    if (!alive) return;
    $("#ct-body").innerHTML = `<div id="ct-kpis" class="sx-kpis mx-kpis"></div><div id="ct-tools"></div><div class="mx-split"><div><p class="ui-muted mx-sub" id="ct-count" role="status" aria-live="polite"></p><div id="ct-table"></div></div><div id="ct-cov"></div></div>`;
    paintTools(); sync(false); stampAge(container, S.loadedAt);
  } catch (e) { if (alive) $("#ct-body").innerHTML = emptyState({ title: "This could not be loaded", body: e.message, iconName: "risk" }); }
  refreshing(container, S, async () => { if (!(await load()) || !S.table) return false; sync(false); return true; }, { guard: () => S.busy > 0 });
}
