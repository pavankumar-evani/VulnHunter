// CMDB import: not a live sync but a real, working file import. Upload a CSV exported from your own CMDB, check how its columns were matched, preview which assets match,
// then confirm to apply owner and team. The upload is read in the browser and sent to the same preview and apply routes the Asset Inventory page uses.
import { api } from "../api.js";
import { escapeHtml, flash } from "../dom.js";
import { renderReference, } from "../connectorFlows.js";
import { confirmRun, miniTable, tileHtml, el } from "../connectorKit.js";
import { onCleanup } from "../ui.js";

export const title = "CMDB import";

const MAX_BYTES = 5 * 1024 * 1024;

async function importFlow(host, spec) {
  let csvText = "";
  let last = null;
  let alive = true;
  onCleanup(() => { alive = false; csvText = ""; last = null; });
  host.innerHTML = `<section class="cx-card" aria-labelledby="cmdb-h"><h3 id="cmdb-h">Upload, check, apply</h3>
    <div class="cx-field"><label for="cmdb-file">CSV file from your CMDB <span class="cx-req" aria-hidden="true">*</span></label>
      <input id="cmdb-file" type="file" accept=".csv,text/csv" aria-describedby="cmdb-file-h"><span class="cx-help" id="cmdb-file-h">Up to 5 MB. Excel files: save as CSV first. The file is read here and sent to this server only to be matched; nothing is stored until you apply.</span></div>
    <div id="cmdb-map"></div><div id="cmdb-out" aria-live="polite"></div></section><div id="cmdb-tables"></div>`;
  const fileInput = el(host, "#cmdb-file");
  const mapHost = el(host, "#cmdb-map");
  const out = el(host, "#cmdb-out");
  const tables = el(host, "#cmdb-tables");

  const select = (id, label, headers, current) => `<div class="cx-field"><label for="${id}">${escapeHtml(label)}</label><select id="${id}" class="cx-select"><option value="">(none)</option>${headers.map((h) => `<option${h === current ? " selected" : ""}>${escapeHtml(h)}</option>`).join("")}</select></div>`;
  const mapping = () => ({ asset_name: el(host, "#cm-asset").value || null, owner: el(host, "#cm-owner").value || null, team: el(host, "#cm-team").value || null });

  async function preview(withMapping) {
    out.innerHTML = `<p class="ui-muted" role="status">Matching against the asset list...</p>`;
    try {
      const r = await api.cmdbImportPreview(csvText, withMapping || null);
      if (!alive) return;
      last = r;
      drawPreview(r);
    } catch (err) { out.innerHTML = `<p class="cx-msg cx-msg-bad" role="alert">${escapeHtml(err.message)}</p>`; }
  }

  function drawPreview(r) {
    const m = r.column_mapping || {};
    mapHost.innerHTML = `<h4>How the columns were matched</h4><p class="cx-fine">A keyword guess: correct it if it is wrong. Matching is by asset name, ignoring case.</p>
      <div class="cx-rule-grid">${select("cm-asset", "Asset name column", r.headers, m.asset_name)}${select("cm-owner", "Owner column", r.headers, m.owner)}${select("cm-team", "Team column", r.headers, m.team)}</div>`;
    for (const id of ["#cm-asset", "#cm-owner", "#cm-team"]) el(host, id).addEventListener("change", () => preview(mapping()));
    const rows = [...r.matched, ...r.unmatched];
    out.innerHTML = `<div class="cx-tiles">${[{ label: "Rows", value: rows.length + r.invalid.length }, { label: "Match an asset", value: r.matched.length, tone: r.matched.length ? "good" : "warn" }, { label: "No findings yet", value: r.unmatched.length }, { label: "Invalid", value: r.invalid.length, tone: r.invalid.length ? "bad" : "" }].map(tileHtml).join("")}</div>
      ${r.matched.length ? "" : `<p class="cx-msg cx-msg-bad">No row matched an asset that has findings. Check the asset name column above.</p>`}
      <p class="cx-fine">Unmatched rows are still stored, so owner and team apply the moment a finding for that name appears.</p>
      <div class="sx-row"><button type="button" class="ui-btn" id="cmdb-apply"${rows.length ? "" : " disabled"}>Apply ${rows.length} to the asset list</button></div>`;
    tables.innerHTML = `<div data-t="m"></div><div data-t="u"></div><div data-t="i"></div>`;
    const cols = [{ key: "asset_name", label: "Asset" }, { key: "owner", label: "Owner" }, { key: "team", label: "Team" }];
    if (r.matched.length) miniTable(el(tables, '[data-t="m"]'), { title: "Match an existing asset", columns: cols, rows: r.matched, filename: "cmdb-matched" });
    if (r.unmatched.length) miniTable(el(tables, '[data-t="u"]'), { title: "No findings yet", columns: cols, rows: r.unmatched, filename: "cmdb-unmatched" });
    if (r.invalid.length) miniTable(el(tables, '[data-t="i"]'), { title: "Invalid rows", columns: [{ key: "row", label: "Row" }, { key: "reason", label: "Reason" }], rows: r.invalid, filename: "cmdb-invalid" });
    const apply = el(host, "#cmdb-apply");
    if (apply) apply.addEventListener("click", async () => {
      const entries = rows.map((x) => ({ asset_name: x.asset_name, owner: x.owner || "", team: x.team || "" }));
      const plan = { headline: `Set owner and team on ${entries.length} asset${entries.length === 1 ? "" : "s"}`, requests: [`${r.matched.length} existing asset(s) update now`, `${r.unmatched.length} stored for when a finding appears`], writes: spec.writes, writesWhat: spec.writesWhat, target: [], credentials: "No credentials are involved." };
      const ok = await confirmRun({ title: "Apply the CMDB import", plan, label: "Apply", ack: "I have checked the column matching and want to change owner and team on these assets." });
      if (!ok) return;
      apply.disabled = true;
      try { const res = await api.cmdbImportApply(entries); flash(`Applied owner and team for ${res.applied} asset(s).`, "success"); out.insertAdjacentHTML("beforeend", `<p class="cx-msg" role="status">Applied for ${escapeHtml(res.applied)} asset(s). <a href="/assets" data-link>Open Asset Inventory</a></p>`); }
      catch (err) { flash(err.message, "error"); apply.disabled = false; }
    });
  }

  fileInput.addEventListener("change", () => {
    const file = fileInput.files && fileInput.files[0];
    if (!file) return;
    if (file.size > MAX_BYTES) { out.innerHTML = `<p class="cx-msg cx-msg-bad" role="alert">That file is ${(file.size / 1048576).toFixed(1)} MB. The limit is 5 MB: split it and import in parts.</p>`; fileInput.value = ""; return; }
    if (!/\.csv$/i.test(file.name) && file.type !== "text/csv") { out.innerHTML = `<p class="cx-msg cx-msg-bad" role="alert">That is not a CSV file. In Excel use Save As, then CSV.</p>`; return; }
    const reader = new FileReader();
    reader.onload = () => { csvText = String(reader.result || ""); if (!csvText.trim()) { out.innerHTML = `<p class="cx-msg cx-msg-bad" role="alert">The file is empty.</p>`; return; } preview(null); };
    reader.onerror = () => { out.innerHTML = `<p class="cx-msg cx-msg-bad" role="alert">The file could not be read.</p>`; };
    reader.readAsText(file);
  });
}

export async function render(container) {
  return renderReference(container, "cmdbConnector", { extra: importFlow });
}
