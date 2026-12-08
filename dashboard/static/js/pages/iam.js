// Access Governance: who has access to what, and whether they should. An overview of the findings (leavers with access, dormant and unowned accounts, separation of
// duties, too many privileged systems), access-review campaigns shown as a board (pending, certified, to revoke) with the reviewer workload and a revocation list,
// the reviews assigned to the signed-in person, a separation-of-duties pre-check before granting access, and the imports that feed it all.
// Quanta records decisions; your identity team removes the access. Same API calls as before; the browser dialogs are replaced by accessible dialogs.
import { api } from "../api.js";
import { escapeHtml, flash } from "../dom.js";
import { onCleanup, kpiTile, mountCounters, emptyState, dataAgeBadge, mountDataAge, skeleton, severityChip } from "../ui.js";
import { modal, avatar, copyText, downloadText } from "../sxKit.js";
import { pageHead, tabBar, wireTabBar, meter, replaceSearch, pageActions } from "../mxKit.js";
import { campaignBoard, campaignProgress, reviewerLoad, severityRank, precheckTone } from "../adminLogic.js";

export const title = "Access Governance";

const NOTE = "Who has access to what, and whether they should. Quanta records the decisions; your identity team removes the access.";
const SEV_FILTERS = ["all", "Critical", "High", "Medium", "Low"];

export async function render(container) {
  let admin = false; let me = "";
  try { const u = (await api.authMe()).user || {}; admin = u.role === "admin"; me = u.email || ""; } catch { admin = false; }
  const TABS = admin
    ? [{ id: "overview", label: "Overview" }, { id: "campaigns", label: "Access reviews" }, { id: "mine", label: "My reviews" }, { id: "precheck", label: "Pre-check" }, { id: "import", label: "Import" }]
    : [{ id: "mine", label: "My reviews" }, { id: "precheck", label: "Pre-check" }];
  const params = new URLSearchParams(window.location.search);
  let tab = params.get("tab") || TABS[0].id;
  if (!TABS.find((t) => t.id === tab)) tab = TABS[0].id;
  let openCampaign = params.get("campaign") ? Number(params.get("campaign")) : null;
  let sevFilter = "all";
  let alive = true;
  onCleanup(() => { alive = false; });

  const shell = (inner, extra = {}) => {
    if (!alive) return;
    container.innerHTML = `${pageHead({ title: "Access Governance", sub: NOTE, rightHtml: dataAgeBadge(Date.now()) })}${tabBar("Access governance sections", TABS, tab)}<div id="iam-body" tabindex="-1">${inner}</div>`;
    wireTabBar(container.querySelector(".mx-tabs"), (id) => { tab = id; openCampaign = null; replaceSearch(id === TABS[0].id ? "" : `?tab=${id}`); show(); });
    mountDataAge(container);
    if (extra.after) extra.after();
  };
  const loading = () => { const b = container.querySelector("#iam-body"); if (b) b.innerHTML = skeleton("card", 2); };
  const ask = async (title, label, required = true) => modal({ title, confirmLabel: "Record", body: `<label class="ad-field">${escapeHtml(label)}<textarea name="note" rows="3" ${required ? "required" : ""}></textarea></label>`,
    validate: (d) => (required && !d.querySelector("[name=note]").value.trim() ? "A reason is required." : ""), collect: (d) => d.querySelector("[name=note]").value.trim() });

  // ------------------------------------------------------------ overview
  async function overview() {
    const o = await api.iamOverview(); const s = o.summary;
    const findings = o.findings.filter((f) => sevFilter === "all" || f.severity === sevFilter).sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
    shell(`<div class="ad-kpis">${kpiTile({ label: "People", value: s.people, hint: "Distinct people with at least one entitlement loaded." })}${kpiTile({ label: "Entitlements", value: s.entitlements })}
      ${kpiTile({ label: "Critical findings", value: s.by_severity.Critical, tone: s.by_severity.Critical ? "bad" : "good" })}${kpiTile({ label: "Privileged entitlements", value: s.privileged })}
      ${kpiTile({ label: "HR roster", value: s.roster_loaded ? "Loaded" : "Not loaded", tone: s.roster_loaded ? "good" : "warn", hint: "Needed to find leavers who still have access and accounts nobody owns." })}</div>
      ${s.entitlements ? "" : emptyState({ title: "Nothing imported yet", body: "Load an export from your identity provider, directory or ERP to see who has what.", actionLabel: admin ? "Go to Import" : "", actionHref: admin ? "/access-governance?tab=import" : "" })}
      ${s.roster_loaded || !s.entitlements ? "" : '<div class="ad-note ad-note-warn" role="note">Load an HR roster to find access that outlived the job and accounts nobody owns.</div>'}
      ${o.findings.length ? `<div class="ad-bar"><div class="sx-seg" role="group" aria-label="Severity">${SEV_FILTERS.map((x) => `<button type="button" data-sev="${x}" aria-pressed="${x === sevFilter}">${x === "all" ? "All" : x}<span class="sx-seg-n">${x === "all" ? o.findings.length : o.findings.filter((f) => f.severity === x).length}</span></button>`).join("")}</div></div>
        <div class="ad-tablewrap"><table class="ad-table"><caption class="ui-sr">Access findings</caption><thead><tr><th>Severity</th><th>Person</th><th>Finding</th><th>What to do</th></tr></thead><tbody>
        ${findings.map((f) => `<tr><td>${severityChip(f.severity)}<br><small class="ui-muted">${escapeHtml(f.id)}</small></td><td><span class="ad-person">${avatar(f.user, { size: 26 })}<span>${escapeHtml(f.user)}</span></span></td><td class="wrap-cell"><strong>${escapeHtml(f.title)}</strong><br><span class="ui-muted">${escapeHtml(f.detail)}</span></td><td class="wrap-cell">${escapeHtml(f.recommendation)}</td></tr>`).join("") || `<tr><td colspan="4" class="ui-muted">No ${escapeHtml(sevFilter)} findings.</td></tr>`}</tbody></table></div>` : (s.entitlements ? emptyState({ title: "No findings", body: "Nothing in the loaded access breaks the rules." }) : "")}`, {
      after: () => { mountCounters(container); container.querySelector(".sx-seg")?.addEventListener("click", (e) => { const b = e.target.closest("[data-sev]"); if (b) { sevFilter = b.dataset.sev; overview(); } }); },
    });
  }

  // ------------------------------------------------------------ campaigns: list, then the board
  async function campaigns() {
    if (openCampaign) return campaignDetail();
    const { campaigns: cs } = await api.iamCampaigns();
    shell(`<div class="ad-split ad-split-wide"><div class="ad-main">
      ${cs.length ? `<div class="ad-cards">${cs.map((c) => { const p = campaignProgress(c); return `<article class="ad-card ad-camp ad-camp-${p.state}"><header><h3>${escapeHtml(c.name)}</h3><span class="ad-pill ad-pill-${p.state === "overdue" ? "bad" : p.state === "closed" ? "" : "good"}">${p.state === "on-track" ? "On track" : p.state}</span></header>
        ${meter(p.pct / 100, { label: `${p.pct}% decided`, tone: p.state === "overdue" ? "bad" : "" })}<p class="ui-muted">${c.decided} of ${c.total} decided (${p.pct}%) &middot; ${c.revoke} to revoke &middot; due ${escapeHtml(c.due_date)}${c.unassigned ? ` &middot; <strong>${c.unassigned} have no reviewer</strong>` : ""}</p>
        <button type="button" class="ui-btn ui-btn-ghost" data-open="${c.id}">Open board</button></article>`; }).join("")}</div>` : emptyState({ title: "No access reviews yet", body: "Start a review so each manager certifies or revokes their people's access." })}</div>
      <aside class="ad-card"><h3>Start a review</h3><form id="cf" class="ad-form"><label class="ad-field">Name<input name="name" required placeholder="Q4 privileged access"></label><label class="ad-field">Due<input name="due" type="date" required></label>
        <label class="ad-field">Systems (comma separated, blank for all)<input name="systems" placeholder="SAP, AD"></label><label class="ad-check"><input type="checkbox" name="priv"> Privileged entitlements only</label>
        <div class="ad-actions"><button type="submit" class="ui-btn">Create review</button></div></form></aside></div>`, {
      after: () => {
        container.querySelectorAll("[data-open]").forEach((b) => b.addEventListener("click", () => { openCampaign = Number(b.dataset.open); replaceSearch(`?tab=campaigns&campaign=${openCampaign}`); show(); }));
        container.querySelector("#cf").addEventListener("submit", async (e) => {
          e.preventDefault(); const f = e.target;
          try { const c = await api.iamCampaignAdd({ name: f.name.value, due_date: f.due.value, privileged_only: f.priv.checked, systems: f.systems.value.split(",").map((x) => x.trim()).filter(Boolean) }); flash(`${c.total} entitlement(s) to review.`, "success"); openCampaign = c.id; show(); } catch (err) { flash(err.message, "error"); }
        });
      },
    });
  }

  const itemCard = (i, open, mine = false) => `<article class="ad-item${i.entitlement.privileged ? " ad-item-priv" : ""}" data-id="${i.id}">
    <div class="ad-item-h"><span class="ad-person">${avatar(i.entitlement.user, { size: 26 })}<strong>${escapeHtml(i.entitlement.user)}</strong></span>${i.entitlement.privileged ? '<span class="ad-pill ad-pill-bad">privileged</span>' : ""}</div>
    <div>${escapeHtml(i.entitlement.entitlement)} <span class="ui-muted">on ${escapeHtml(i.entitlement.system)}</span></div>
    <small class="ui-muted">Last used ${escapeHtml(i.entitlement.last_login || "never")}${mine ? "" : ` &middot; reviewer ${escapeHtml(i.reviewer || "none")}`}</small>
    ${i.decision && i.note ? `<small class="ad-item-note">${escapeHtml(i.note)}</small>` : ""}
    ${open && !i.decision ? `<div class="ad-item-actions"><button type="button" class="ui-btn ui-btn-ghost" data-ok="${i.id}">${mine ? "Still needed" : "Certify"}</button><button type="button" class="ui-btn ui-btn-ghost ad-danger" data-no="${i.id}">${mine ? "Remove" : "Revoke"}</button>${mine ? "" : `<button type="button" class="ui-btn ui-btn-ghost" data-re="${i.id}">Reassign</button>`}</div>` : ""}</article>`;

  function wireDecisions(after) {
    container.querySelectorAll("[data-ok]").forEach((b) => b.addEventListener("click", async () => { try { await api.iamDecide(Number(b.dataset.ok), { decision: "certify", note: "" }); flash("Recorded.", "success"); after(); } catch (e) { flash(e.message, "error"); } }));
    container.querySelectorAll("[data-no]").forEach((b) => b.addEventListener("click", async () => {
      const note = await ask("Remove this access?", "Why should this access be removed? (required)");
      if (!note) return;
      try { await api.iamDecide(Number(b.dataset.no), { decision: "revoke", note }); flash("Recorded. Your identity team removes the access.", "success"); after(); } catch (e) { flash(e.message, "error"); }
    }));
    container.querySelectorAll("[data-re]").forEach((b) => b.addEventListener("click", async () => {
      const r = await modal({ title: "Reassign this review", confirmLabel: "Reassign", body: '<label class="ad-field">Reviewer\'s email<input type="email" name="rev" required></label>', validate: (d) => (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(d.querySelector("[name=rev]").value.trim()) ? "" : "Enter a valid email."), collect: (d) => d.querySelector("[name=rev]").value.trim() });
      if (!r) return;
      try { await api.iamReassign(Number(b.dataset.re), { reviewer: r }); after(); } catch (e) { flash(e.message, "error"); }
    }));
  }

  async function campaignDetail() {
    const c = await api.iamCampaign(openCampaign);
    const board = campaignBoard(c.items); const load = reviewerLoad(c.items); const p = campaignProgress(c); const open = c.status === "open";
    shell(`<p><button type="button" class="ui-btn ui-btn-ghost" id="back">&larr; All reviews</button></p>
      <div class="ad-camp-head"><h3>${escapeHtml(c.name)} <span class="ad-pill">${escapeHtml(c.status)}</span></h3>${meter(p.pct / 100, { label: `${p.pct}% decided` })}
        <p class="ui-muted">${c.decided} of ${c.total} decided: ${c.certified} certified, ${c.revoke} to revoke. Due ${escapeHtml(c.due_date)}${p.state === "overdue" ? ' <strong class="ad-late">(overdue)</strong>' : ""}.</p>
        <div class="ad-actions">${open ? '<button type="button" class="ui-btn ui-btn-ghost" id="close">Close the review</button>' : ""}<button type="button" class="ui-btn ui-btn-ghost" id="rev">Revocation list</button></div></div>
      <div id="revbox" aria-live="polite"></div>
      <div class="ad-split ad-split-board"><div class="ad-board" role="list" aria-label="Review board">
        ${[["pending", "Pending", board.pending], ["certified", "Certified", board.certified], ["revoke", "To revoke", board.revoke]].map(([k, l, list]) => `<section class="ad-col ad-col-${k}" role="listitem" aria-label="${l}"><h4>${l} <span class="sx-seg-n">${list.length}</span></h4>${list.map((i) => itemCard(i, open)).join("") || `<p class="ui-muted ad-col-empty">${k === "pending" ? "Nothing waiting." : "None yet."}</p>`}</section>`).join("")}</div>
        <aside class="ad-card"><h4>Reviewer workload</h4><ul class="ad-load">${load.map((r) => `<li><span>${escapeHtml(r.reviewer)}</span><span>${r.pending} pending of ${r.total}</span></li>`).join("")}</ul></aside></div>`, {
      after: () => {
        container.querySelector("#back").addEventListener("click", () => { openCampaign = null; replaceSearch("?tab=campaigns"); show(); });
        const cl = container.querySelector("#close");
        if (cl) cl.addEventListener("click", async () => { if (await modal({ title: "Close this review?", confirmLabel: "Close review", body: "<p>Undecided items stay undecided. You cannot record more decisions after closing.</p>" })) { try { await api.iamClose(c.id); show(); } catch (e) { flash(e.message, "error"); } } });
        container.querySelector("#rev").addEventListener("click", async () => {
          const r = await api.iamRevocations(c.id); const box = container.querySelector("#revbox");
          const text = r.revocations.map((x) => `${x.user}: ${x.entitlement} on ${x.system} (decided by ${x.decided_by}: ${x.note})`).join("\n");
          box.innerHTML = r.revocations.length ? `<div class="ad-card"><h4>What to revoke (${r.revocations.length})</h4><ul class="ad-plan">${r.revocations.map((x) => `<li>${escapeHtml(x.user)}: ${escapeHtml(x.entitlement)} on ${escapeHtml(x.system)} <span class="ui-muted">(${escapeHtml(x.decided_by)}: ${escapeHtml(x.note)})</span></li>`).join("")}</ul><p class="ui-muted">${escapeHtml(r.note)}</p>
            <div class="ad-actions"><button type="button" class="ui-btn ui-btn-ghost" id="rcopy">Copy list</button><button type="button" class="ui-btn ui-btn-ghost" id="rdl">Download</button></div></div>` : '<p class="ui-muted">Nothing to revoke so far.</p>';
          const cp = box.querySelector("#rcopy"); if (cp) { cp.addEventListener("click", () => copyText(text, "Revocation list copied")); box.querySelector("#rdl").addEventListener("click", () => downloadText(`revocations-${c.id}.txt`, text, "text/plain")); }
        });
        wireDecisions(show);
      },
    });
  }

  // ------------------------------------------------------------ my reviews
  async function mine() {
    const { reviews } = await api.iamMyReviews();
    const waiting = reviews.reduce((n, r) => n + r.items.filter((i) => !i.decision).length, 0);
    shell(reviews.length ? `<p class="ui-muted" role="status">${waiting} item${waiting === 1 ? "" : "s"} waiting for you.</p>${reviews.map((r) => `<section class="ad-card"><h3>${escapeHtml(r.campaign.name)} <span class="ui-muted">due ${escapeHtml(r.campaign.due_date)}</span></h3><div class="ad-grid-items">${r.items.map((i) => itemCard(i, true, true)).join("")}</div></section>`).join("")}`
      : emptyState({ title: "Nothing is waiting for your review", body: "When a review names you as reviewer, the items appear here." }), { after: () => wireDecisions(show) });
  }

  // ------------------------------------------------------------ pre-check
  async function precheck() {
    shell(`<div class="ad-split ad-split-wide"><section class="ad-card"><h3>Check before granting access</h3><p class="ui-muted">Would this give someone a conflicting pair of duties, or add privilege? Quanta checks against the access it has loaded for that person.</p>
      <form id="pf" class="ad-form"><label class="ad-field">Person<input name="user" required placeholder="alice@company.com" autocomplete="off"></label><label class="ad-field">System<input name="system" required placeholder="SAP"></label>
        <label class="ad-field">Entitlement<input name="entitlement" required placeholder="Release Payment Run"></label><div class="ad-actions"><button type="submit" class="ui-btn">Check</button></div></form></section>
      <section id="pout" aria-live="polite"><div class="ad-card ui-muted">The result appears here.</div></section></div>`, {
      after: () => container.querySelector("#pf").addEventListener("submit", async (e) => {
        e.preventDefault(); const f = e.target; const out = container.querySelector("#pout");
        out.innerHTML = skeleton("card", 1);
        try {
          const r = await api.iamPrecheck({ user: f.user.value, system: f.system.value, entitlement: f.entitlement.value });
          const tone = r.conflicts.length ? "bad" : precheckTone(r.verdict);
          out.innerHTML = `<div class="ad-card ad-verdict ad-verdict-${tone}"><h3>${tone === "bad" ? "Conflict: blocked until an exception is approved" : tone === "warn" ? "Needs review" : "No conflict found"}</h3>${r.already_held ? "<p>They already hold this.</p>" : ""}${r.privileged ? "<p><strong>This looks like privileged access.</strong></p>" : ""}
            ${r.conflicts.length ? `<ul class="ad-plan">${r.conflicts.map((c) => `<li>${severityChip(c.severity)} ${escapeHtml(c.name)}: conflicts with ${escapeHtml(c.conflicts_with)}</li>`).join("")}</ul>` : "<p>No conflict found in the access Quanta has loaded for this person.</p>"}</div>`;
        } catch (err) { out.innerHTML = ""; flash(err.message, "error"); }
      }),
    });
  }

  // ------------------------------------------------------------ import
  async function importTab() {
    shell(`<div class="ad-split ad-split-wide"><section class="ad-card"><h3>Entitlements</h3><p class="ui-muted">User, system, role or group, last login, status, manager, as CSV or JSON from your identity provider, directory or ERP report. Importing again from the same source replaces what it sent before.</p>
      <form id="ef" class="ad-form"><label class="ad-field">Source name<input name="source" required placeholder="okta, sap, active-directory"></label><label class="ad-field">File<input type="file" name="file" required></label><div class="ad-actions"><button type="submit" class="ui-btn">Import</button></div></form></section>
      <section class="ad-card"><h3>HR roster</h3><p class="ui-muted">User, status, manager, department, end date (CSV). Used to find leavers who still have access.</p>
      <form id="rf" class="ad-form"><label class="ad-field">File<input type="file" name="file" required></label><div class="ad-actions"><button type="submit" class="ui-btn">Load roster</button></div></form></section></div>
      <section class="ad-card ad-card-danger"><h3>Remove loaded data</h3><p class="ui-muted">Removes every entitlement and the roster from Quanta. Reviews already created are kept.</p><button type="button" class="ui-btn ui-btn-ghost ad-danger" id="clear">Remove everything loaded</button></section>`, {
      after: () => {
        container.querySelector("#ef").addEventListener("submit", async (e) => { e.preventDefault(); const f = e.target; try { const r = await api.iamImport(f.source.value, await f.file.files[0].text()); flash(`${r.rows} entitlement(s) loaded (${r.replaced} replaced).`, "success"); tab = "overview"; show(); } catch (err) { flash(err.message, "error"); } });
        container.querySelector("#rf").addEventListener("submit", async (e) => { e.preventDefault(); try { const r = await api.iamRoster(await e.target.file.files[0].text()); flash(`${r.people} people in the roster.`, "success"); tab = "overview"; show(); } catch (err) { flash(err.message, "error"); } });
        container.querySelector("#clear").addEventListener("click", async () => { if (await modal({ title: "Remove everything loaded?", danger: true, confirmLabel: "Remove", body: "<p>All entitlements and the HR roster are deleted from Quanta. Reviews already created are kept.</p>" })) { try { await api.iamClear(); show(); } catch (e) { flash(e.message, "error"); } } });
      },
    });
  }

  async function show() {
    if (!alive) return;
    try { await { overview, campaigns, mine, precheck, import: importTab }[tab](); } catch (err) { shell(`<div class="ad-note ad-note-warn" role="alert">${escapeHtml(err.message)}</div>`); }
  }
  pageActions(TABS.map((t) => ({ label: `Access governance: ${t.label}`, icon: "rules", run: () => { tab = t.id; openCampaign = null; show(); } })));
  void me;
  container.innerHTML = skeleton("card", 2);
  await show();
}
