// Detail view of one generated remediation playbook (remediation/output/*.yml). It is a reviewable artifact: nothing here runs it. The page shows the mechanical lint the
// approval step uses, the header facts and the tasks as an outline, then the file itself with line numbers. The SOAR studio (/soar) is the other kind of playbook.
import { api } from "../api.js";
import { escapeHtml } from "../dom.js";
import { chip, emptyState, onCleanup, toast } from "../ui.js";
import { copyText, downloadText } from "../sxKit.js";
import { pageHead, pageActions, tabBar, wireTabBar, replaceSearch } from "../mxKit.js";
import { playbookHeader, taskOutline, lintGroups } from "../intelLogic.js";
import { failState, pageKeys } from "../intelKit.js";

export function title(filenameParam) {
  return decodeURIComponent(filenameParam);
}

const e = escapeHtml;
const SECTION = { pre_tasks: "Before the change", tasks: "The change", post_tasks: "After the change", handlers: "Handlers" };
const TABS = [["review", "Review"], ["file", "The file"]];

export async function render(container, filenameParam) {
  const filename = decodeURIComponent(filenameParam);
  let playbook;
  try { playbook = await api.playbook(filename); } catch (err) {
    if (err.status === 404) { container.innerHTML = `<div class="sx-page mx-page in-page">${emptyState({ title: "Playbook not found", body: filename, actionLabel: "Back to the remediation plan", actionHref: "/remediate", iconName: "plan" })}</div>`; return; }
    container.innerHTML = `<div class="sx-page mx-page in-page">${failState(err, "The playbook could not be loaded")}</div>`; return;
  }
  const S = { tab: new URLSearchParams(window.location.search).get("tab") === "file" ? "file" : "review" };
  const hdr = playbookHeader(playbook.content); const tasks = taskOutline(playbook.content); const lint = lintGroups(playbook.lint);
  const lines = String(playbook.content || "").split("\n");

  container.innerHTML = `<div class="sx-page mx-page in-page">${pageHead({ title: filename, sub: "A generated, unreviewed draft. Do not run it against real infrastructure without human review and, where flagged, formal change-management approval. Quanta only writes this file; it never runs it.",
    rightHtml: `<a class="ui-btn ui-btn-ghost" href="/remediate" data-link>Back to the plan</a><button type="button" class="ui-btn ui-btn-ghost" id="pd-copy">Copy</button><button type="button" class="ui-btn" id="pd-dl">Download</button>` })}
    <div class="in-row">${playbook.finding_id ? `<a class="in-tok" href="/queue?highlight=${encodeURIComponent(playbook.finding_id)}" data-link>Finding ${e(playbook.finding_id)}</a>` : ""}
      ${playbook.needs_approval ? chip("Change approval required", { tone: "warn" }) : chip("Auto-approvable", { tone: "good" })}${lint.passed ? chip("Lint passed", { tone: "good" }) : chip(`Lint failed: ${lint.errors.length} error${lint.errors.length === 1 ? "" : "s"}`, { tone: "bad" })}${lint.warnings.length ? chip(`${lint.warnings.length} warning${lint.warnings.length === 1 ? "" : "s"}`, { tone: "warn" }) : ""}</div>
    <div id="pd-tabs" class="in-tabbar"></div><div id="pd-body"></div></div>`;
  const $ = (s) => container.querySelector(s);

  function review() {
    const groups = {};
    for (const t of tasks) (groups[t.section] || (groups[t.section] = [])).push(t);
    $("#pd-body").innerHTML = `<div class="in-cols in-cols-2"><div class="in-page">
      <div class="in-callout ${lint.passed ? "" : "bad"}" role="${lint.passed ? "status" : "alert"}"><strong>${lint.passed ? "The safety lint found no errors." : "The safety lint found errors, so approval is refused until they are fixed."}</strong> The lint checks structure and hygiene (header, rollback, approval gate, YAML shape, no literal credentials, no "all hosts"). It cannot tell whether the fix is technically right: only a reviewer and a re-scan can.</div>
      ${[...lint.errors, ...lint.warnings].length ? `<ul class="in-msgs" style="margin-left:0">${[...lint.errors, ...lint.warnings].map((i) => `<li class="in-msg in-msg-${i.severity === "error" ? "error" : "warn"}"><strong>${e(i.rule)}</strong> ${e(i.message)}</li>`).join("")}</ul>` : '<p class="ui-muted">No errors or warnings.</p>'}
      <h3>What the playbook does</h3>${tasks.length ? Object.entries(groups).map(([sec, list]) => `<div class="in-panel"><h4 style="margin:0 0 6px">${e(SECTION[sec] || sec)}</h4><ol class="mx-list">${list.map((t) => `<li>${e(t.name)}</li>`).join("")}</ol></div>`).join("") : '<p class="ui-muted">No named tasks were found in this file.</p>'}</div>
      <aside class="in-page"><div class="in-panel"><h3>Header</h3>${Object.keys(hdr.fields).length ? `<dl class="in-kv">${Object.entries(hdr.fields).map(([k, v]) => `<dt>${e(k)}</dt><dd>${e(v)}</dd>`).join("")}</dl>` : '<p class="ui-muted">The file has no header fields.</p>'}${hdr.notes.length ? `<p class="in-note">${hdr.notes.map(e).join("<br>")}</p>` : ""}</div>
        <div class="in-panel"><h3>Before it runs</h3><ul class="mx-list"><li>Read the rollback line above and confirm it is real.</li><li>Check the target is a parameter, not a host list.</li><li>Run it in a change window your change process approves.</li></ul></div></aside></div>`;
  }
  function file() {
    $("#pd-body").innerHTML = `<pre class="in-codepre in-lines" tabindex="0" aria-label="Playbook source, ${lines.length} lines">${lines.map((l) => `<span>${e(l) || " "}</span>`).join("")}</pre>`;
  }
  const show = () => { $("#pd-tabs").innerHTML = tabBar("Playbook views", TABS.map(([id, label]) => ({ id, label })), S.tab); replaceSearch(S.tab === "file" ? "?tab=file" : ""); (S.tab === "file" ? file : review)(); };
  wireTabBar($("#pd-tabs"), (id) => { S.tab = id; show(); });
  $("#pd-copy").addEventListener("click", () => copyText(playbook.content, "Playbook copied"));
  const dl = () => downloadText(filename, playbook.content, "text/yaml");
  $("#pd-dl").addEventListener("click", dl);
  pageActions([{ label: "Playbook: copy the file", run: () => copyText(playbook.content, "Playbook copied") }, { label: "Playbook: download the file", run: dl }, { label: "Playbook: show the file", run: () => { S.tab = "file"; show(); } }]);
  pageKeys({ 1: () => { S.tab = "review"; show(); }, 2: () => { S.tab = "file"; show(); } });
  onCleanup(() => {});
  show();
}
