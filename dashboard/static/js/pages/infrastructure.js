// Infrastructure Vulnerabilities hub, rebuilt on the shared findings hub (infraKit.js): clickable sub-category, severity and ageing bars that filter the table, KPI tiles with
// trends, the most widespread vulnerabilities and most exposed assets, a virtualised sortable findings table and the finding drawer. Every count comes from /api/queue
// (infra_category from remediation/enrichment/infra_classification.py); it is not a separate data source. OT/IoT has its own hub at /ot-vulnerabilities and is left out here.
import { findingsHub, barList } from "../infraKit.js";
import { INFRA_CATEGORIES, INFRA_CATEGORY_LABELS } from "../infraTypes.js";
import { countBy } from "../infraLogic.js";

export const title = "Infrastructure Vulnerabilities";

const HUB = INFRA_CATEGORIES.filter((c) => c !== "ot");
const NOTES = {
  os: "Windows and Unix server operating-system patching.",
  endpoint: "Laptops and desktops (patched through SCCM) and mobile devices (patched through MDM).",
  network: "Routers, switches and other core network hardware.",
  "network-security": "Firewalls, IDS/IPS and other security appliances.",
  virtualization: "Hypervisor and VM platform CVEs (ESXi, vCenter, Hyper-V, Proxmox, Citrix, KVM).",
  cloud: "Cloud asset and posture findings (AWS, Azure, GCP, OCI, Alibaba Cloud).",
  apps: "Browsers, PDF readers, developer tools, media software and drivers on workstations.",
  printer: "Networked printer and multi-function device firmware.",
  iac: "Infrastructure-as-code misconfigurations (Terraform, CloudFormation style).",
  runtime: "Runtime behavioural detections on a running container or host, not static file analysis.",
};

export async function render(container) {
  return findingsHub(container, {
    key: "infrastructure", title: "Infrastructure vulnerabilities", csvName: "quanta-infrastructure-vulnerabilities", subName: "Sub-category",
    sub: "Infrastructure vulnerability management findings, split by the asset groupings an infrastructure team works in. A rollup of the remediation queue, not a separate data source. Click any bar to filter the table.",
    subs: HUB.map((c) => ({ id: c, label: INFRA_CATEGORY_LABELS[c], note: NOTES[c] })), subOf: (f) => f.infra_category,
    select: (all) => all.filter((f) => f.infra_category && HUB.includes(f.infra_category)),
    extraCards: ({ view }) => {
      const cloud = view.filter((f) => f.infra_category === "cloud");
      if (!cloud.length) return "";
      const items = countBy(cloud, (f) => f.cloud_provider || "Not attributed").map((d) => ({ value: d.value, label: d.value, count: d.count }));
      return `<section class="mx-card"><h3 class="mx-h3">Cloud findings by provider</h3>${barList(items, { facet: "prov", current: "", label: "Cloud provider" })}<p class="ui-muted mx-sub">From each asset's own platform description. A self-managed cluster or a generic Docker host has no single provider and is grouped as Not attributed rather than guessed.</p></section>`;
    },
    noData: { title: "No infrastructure findings yet", body: "Connect a vulnerability scanner (Tenable, Qualys, OpenVAS) or a posture source and run a sync. Server, network, cloud and endpoint findings land here by asset type.", actionLabel: "Connect a scanner", actionHref: "/connections" },
    ai: { scope: "infrastructure", label: "Infrastructure Vulnerability Management", stats: ({ all, kpis }) => ({ "Total infrastructure findings": all.length, "CISA KEV-listed": kpis.kev, "SLA breached": kpis.breached, "Without an owner": kpis.unowned, "By sub-category": HUB.map((c) => `${INFRA_CATEGORY_LABELS[c]}=${all.filter((f) => f.infra_category === c).length}`).join(", ") }) },
    insights: ({ all, kpis, insightAlertHtml }) => {
      const a = [];
      if (kpis.kev) a.push(insightAlertHtml(`<strong>${kpis.kev}</strong> infrastructure finding(s) are on the CISA KEV list (confirmed exploited), the highest-priority tier whatever the severity.`, "danger"));
      if (kpis.unowned > all.length / 2) a.push(insightAlertHtml(`<strong>${kpis.unowned}</strong> of ${all.length} have no owner. Import ownership on <a href="/assets" data-link>Asset Inventory</a>.`, "warn"));
      return a;
    },
  });
}
