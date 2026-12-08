// Connector gallery: every external system Quanta talks to (or has a researched API contract for), as status cards you can search and filter by type, vendor,
// category and status. Live status comes from the stored connections (administrators); a card opens the connector's own page, or, for a reference-only entry,
// its researched API facts. Adding a connection happens on the Connections page.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { icon } from "../icons.js";
import { chip, onCleanup, dataAgeBadge, mountDataAge, emptyState, debounce } from "../ui.js";
import { liveBadge, modal } from "../sxKit.js";
import { skeletonPage, replaceSearch, readJson, writeJson, autoRefresh, pageActions } from "../mxKit.js";
import { CONNECTORS } from "../adaptorCatalog.js";
import { SPECS } from "../connectorSpecs.js";
import * as L from "../connectorLogic.js";
import { dataAgeMs } from "../connectorLogic.js";
import { ageLabel } from "../tableMath.js";

export const title = "Connector gallery";

const TONE = { connected: "good", failing: "critical", stored: "warn", available: "info", reference: "neutral" };
const ITEMS = L.enrichCatalog(CONNECTORS, SPECS);

function factsHtml(c) {
  const row = (k, v) => (v ? `<tr><th scope="row">${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>` : "");
  return `<p class="cx-fine">${escapeHtml(c.blurb)}</p><table class="cx-table cx-facts-table"><tbody>${row("Category", c.category)}${row("Vendor", c.vendor)}${row("Auth model", c.authMethod)}${row("Integration shape", c.integrationShape)}${row("Data that would flow", c.dataFlow)}</tbody></table>
    <p class="cx-fine">${c.status === "live" ? "" : "A reference entry: the facts are researched, but there is no code in this repository talking to it yet."}</p>`;
}

export async function render(container) {
  let alive = true;
  const wantKey = new URLSearchParams(window.location.search).get("connector");
  onCleanup(() => { alive = false; });
  const $ = (s) => container.querySelector(s);
  const S = { conns: null, denied: false, loadedAt: 0, ...L.parseGalleryState(window.location.search), view: readJson("quanta.connectors.view", { mode: "grid" }).mode === "list" ? "list" : "grid" };
  container.innerHTML = `<div class="sx-page mx-page cx-page cx-gallery"><div class="sx-head"><div><h2>Connector gallery</h2><p>Every system Quanta connects to or has a researched contract for. Find one, check how it is doing, and open its guided connect page.</p></div>
      <div class="sx-row"><span id="cg-live"></span><span id="cg-age"></span><a class="ui-btn" href="/connections" data-link>${icon("adaptor", 14)} Manage connections</a></div></div>
    <div id="cg-kpis" class="cx-kpis" role="group" aria-label="Filter by status"></div>
    <div class="cx-toolbar" role="search"><label class="ui-sr" for="cg-q">Search connectors</label><input id="cg-q" type="search" class="cx-search cx-search-wide" placeholder="Search by name, vendor or category   ( / )" autocomplete="off" value="${escapeHtml(S.q)}">
      <div id="cg-selects" class="sx-row"></div><div class="cx-viewtoggle" role="group" aria-label="View"><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-v="grid" aria-pressed="${S.view === "grid"}">Cards</button><button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-v="list" aria-pressed="${S.view === "list"}">List</button></div></div>
    <div id="cg-chips" class="cx-chips"></div><div id="cg-grid" aria-live="polite">${skeletonPage(4)}</div></div>`;

  const statusOf = (i) => L.galleryStatus(i, S.conns || []);
  const mineOf = (i) => (i.connType ? L.connectionsOfType(S.conns || [], i.connType) : []);
  const url = () => replaceSearch(L.galleryStateToSearch(S));

  async function load() {
    try { S.conns = (await api.connections()).connections; S.denied = false; }
    catch (err) { S.conns = []; S.denied = err.status === 401 || err.status === 403; }
    if (!alive) return;
    S.loadedAt = Date.now();
    const age = $("#cg-age"); if (age) { age.innerHTML = dataAgeBadge(S.loadedAt, { label: "Status checked" }); mountDataAge(container); }
    paint();
  }

  function kpis() {
    const counts = L.galleryCounts(ITEMS, statusOf);
    const defs = [["connected", "Connected"], ["failing", "Failing"], ["stored", "Stored, idle"], ["available", "Ready to connect"], ["reference", "Reference only"]];
    $("#cg-kpis").innerHTML = defs.map(([id, label]) => `<button type="button" class="cx-kpi cx-kpi-${TONE[id]}" data-status="${id}" aria-pressed="${S.status === id}"><span class="cx-kpi-v">${counts[id]}</span><span class="cx-kpi-l">${escapeHtml(label)}</span></button>`).join("");
  }
  function selects() {
    const f = L.galleryFacets(ITEMS, statusOf);
    const sel = (key, label, opts, fmt = (x) => x) => `<div class="cx-field cx-field-inline"><label for="cg-${key}">${label}</label><select id="cg-${key}" class="cx-select" data-key="${key}"><option value="all">All</option>${opts.map(([v, n]) => `<option value="${escapeHtml(v)}"${S[key] === v ? " selected" : ""}>${escapeHtml(fmt(v))} (${n})</option>`).join("")}</select></div>`;
    $("#cg-selects").innerHTML = sel("kind", "Type", f.kind, (v) => L.KIND_LABEL[v] || v) + sel("category", "Category", f.category) + sel("vendor", "Vendor", f.vendor) + sel("status", "Status", f.status, (v) => L.GALLERY_STATUS[v] || v);
  }
  function cardHtml(i) {
    const st = statusOf(i), mine = mineOf(i), c = mine[0];
    const ms = c ? dataAgeMs(c) : null;
    const detail = c ? (c.last_status === "error" ? `Last sync failed: ${(c.last_message || "").slice(0, 90)}` : ms !== null ? `Synced ${ageLabel(ms)}${c.mode === "simulation" ? " (simulated)" : ""}` : "Stored, not run yet") : i.status === "live" ? (S.denied ? "Sign in as an administrator to see its status" : "No stored connection") : "Not built yet";
    const primary = i.path ? `<a class="ui-btn" href="${escapeHtml(i.path)}" data-link>${i.status === "live" ? (st === "available" ? "Connect" : "Open") : "Open guide"}</a>` : `<button type="button" class="ui-btn ui-btn-ghost" data-facts="${escapeHtml(i.key)}">View facts</button>`;
    const secondary = i.path && i.status !== "live" ? "" : i.status === "live" && i.connType ? (c ? `<a class="ui-btn ui-btn-ghost" href="/connections" data-link>Manage</a>` : `<button type="button" class="ui-btn ui-btn-ghost" data-add="${escapeHtml(i.key)}">Add connection</button>`) : "";
    return `<article class="cx-gcard cx-gcard-${st}" data-key="${escapeHtml(i.key)}" aria-label="${escapeHtml(i.label)}"><header><span class="cx-gicon" aria-hidden="true">${icon(i.iconName, 20)}</span>
      <div class="cx-gtitle"><h3>${escapeHtml(i.label)}</h3><span class="cx-fine">${escapeHtml(i.vendor)} &middot; ${escapeHtml(i.category)}</span></div></header>
      <div class="sx-row">${chip(L.GALLERY_STATUS[st], { tone: TONE[st] })}${chip(L.KIND_LABEL[i.kind] || i.kind, { tone: "neutral" })}${c && c.mode === "simulation" ? chip("Simulated", { tone: "info" }) : ""}</div>
      <p class="cx-gblurb">${escapeHtml(i.blurb)}</p><p class="cx-gdetail" ${st === "failing" ? 'role="status"' : ""}>${escapeHtml(detail)}</p><footer>${primary}${secondary}${i.path ? `<button type="button" class="ui-btn ui-btn-ghost" data-facts="${escapeHtml(i.key)}">Facts</button>` : ""}</footer></article>`;
  }
  function paint() {
    kpis(); selects();
    const list = L.filterGallery(ITEMS, S, statusOf).sort((a, b) => ["failing", "connected", "stored", "available", "reference"].indexOf(statusOf(a)) - ["failing", "connected", "stored", "available", "reference"].indexOf(statusOf(b)) || a.label.localeCompare(b.label));
    const active = ["category", "kind", "status", "vendor"].filter((k) => S[k] !== "all");
    $("#cg-chips").innerHTML = (S.q || active.length) ? `<span class="cx-fine">${list.length} of ${ITEMS.length} shown</span>${S.q ? `<button type="button" class="cx-pill" data-clear="q">Search: ${escapeHtml(S.q)} &times;</button>` : ""}${active.map((k) => `<button type="button" class="cx-pill" data-clear="${k}">${escapeHtml(k)}: ${escapeHtml(k === "status" ? L.GALLERY_STATUS[S[k]] : k === "kind" ? L.KIND_LABEL[S[k]] || S[k] : S[k])} &times;</button>`).join("")}<button type="button" class="ui-btn ui-btn-ghost sx-btn-sm" data-clear="all">Clear all</button>` : "";
    const g = $("#cg-grid");
    g.className = S.view === "list" ? "cx-glist" : "cx-ggrid";
    g.innerHTML = list.length ? list.map(cardHtml).join("") : emptyState({ title: "No connector matches", body: "Try a different word, or clear a filter. Anything not listed can usually be sent in through the inbound API or a file import.", actionLabel: "Open Connections", actionHref: "/connections", iconName: "search" });
    url();
  }

  $("#cg-kpis").addEventListener("click", (e) => { const b = e.target.closest("[data-status]"); if (!b) return; S.status = S.status === b.dataset.status ? "all" : b.dataset.status; paint(); });
  $("#cg-selects").addEventListener("change", (e) => { const k = e.target.dataset.key; if (k) { S[k] = e.target.value; paint(); } });
  const search = $("#cg-q");
  search.addEventListener("input", debounce(() => { S.q = search.value.trim(); paint(); }, 150));
  $("#cg-chips").addEventListener("click", (e) => {
    const b = e.target.closest("[data-clear]"); if (!b) return;
    if (b.dataset.clear === "all") { Object.assign(S, { q: "", category: "all", kind: "all", status: "all", vendor: "all" }); search.value = ""; } else { S[b.dataset.clear] = b.dataset.clear === "q" ? "" : "all"; if (b.dataset.clear === "q") search.value = ""; }
    paint();
  });
  container.querySelector(".cx-viewtoggle").addEventListener("click", (e) => {
    const b = e.target.closest("[data-v]"); if (!b) return;
    S.view = b.dataset.v; writeJson("quanta.connectors.view", { mode: S.view });
    container.querySelectorAll(".cx-viewtoggle [data-v]").forEach((x) => x.setAttribute("aria-pressed", String(x.dataset.v === S.view))); paint();
  });
  // The add-connection flow: what to have ready and what to grant (from the connector's own spec), the honest verification note, and the two ways forward.
  async function addFlow(item) {
    const spec = item.specKey ? SPECS[item.specKey] : null;
    const list = (arr) => `<ul class="cx-list">${(arr || []).map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>`;
    const body = `<p class="cx-fine">${escapeHtml(item.blurb)}</p>
      ${spec ? `<h4>Have ready</h4>${list(spec.needs)}<h4>${item.kind === "push" ? "Grant exactly (least privilege; this connector writes)" : "Grant exactly (read-only)"}</h4>${list(spec.grant)}` : ""}
      <p class="cx-fine"><strong>${escapeHtml(L.verificationText().badge)}.</strong> ${escapeHtml(L.verificationText().statement)}</p>
      <p class="cx-fine">Credentials are entered on the Connections page, stored encrypted on the server, and are never shown again or kept in this browser. Try the guided page first to test the details without saving anything.</p>
      <p class="sx-row"><a class="ui-btn" href="${escapeHtml(item.path || "/connections")}" data-link data-cancel>Test it on its guided page</a><a class="ui-btn ui-btn-ghost" href="/connections" data-link data-cancel>Open Connections to add it</a></p>`;
    modal({ title: `Add a ${item.label} connection`, body, hideConfirm: true, cancelLabel: "Close", wide: true });
  }
  container.addEventListener("click", (e) => {
    const a = e.target.closest("[data-add]");
    if (a) { const item = ITEMS.find((x) => x.key === a.dataset.add); if (item) addFlow(item); return; }
    const b = e.target.closest("[data-facts]"); if (!b) return;
    const item = ITEMS.find((x) => x.key === b.dataset.facts);
    if (item) modal({ title: item.label, body: factsHtml(item), hideConfirm: true, cancelLabel: "Close", wide: true });
  });
  const onKey = (e) => {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
    const t = e.target; if (t && (t.isContentEditable || /^(input|textarea|select)$/i.test(t.tagName))) return;
    e.preventDefault(); search.focus(); search.select();
  };
  document.addEventListener("keydown", onKey);
  onCleanup(() => document.removeEventListener("keydown", onKey));
  pageActions([
    { label: "Connector gallery: search connectors", icon: "search", run: () => { search.focus(); search.select(); } },
    { label: "Connector gallery: show failing connectors", icon: "exception", run: () => { S.status = "failing"; paint(); } },
    { label: "Connector gallery: clear filters", icon: "search", run: () => { Object.assign(S, { q: "", category: "all", kind: "all", status: "all", vendor: "all" }); search.value = ""; paint(); } },
    { label: "Connector gallery: switch between cards and list", icon: "dashboard", run: () => $(`.cx-viewtoggle [data-v="${S.view === "grid" ? "list" : "grid"}"]`).click() },
  ]);
  const setLive = (m) => { const el = $("#cg-live"); if (el) el.innerHTML = liveBadge(m); };
  autoRefresh(load, { every: 30000, onMode: setLive });
  await load();
  // Older links (/adaptors?connector=<key>) still work: a connector with its own page opens it, a reference entry shows its facts.
  const wanted = ITEMS.find((x) => x.key === wantKey);
  if (wanted && wanted.path) { window.history.replaceState({}, "", wanted.path); window.dispatchEvent(new PopStateEvent("popstate")); }
  else if (wanted) modal({ title: wanted.label, body: factsHtml(wanted), hideConfirm: true, cancelLabel: "Close", wide: true });
}
