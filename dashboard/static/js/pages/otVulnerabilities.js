// OT Vulnerabilities hub, rebuilt on the shared findings hub. Operational technology and IoT devices (PLCs, SCADA/HMI, building automation, cameras, sensor gateways) are the
// findings whose infra_category is "ot"; Infrastructure Vulnerabilities leaves them out so they live in exactly one place. The device-type bars come from each asset's own OS string.
import { findingsHub, barList, callout } from "../infraKit.js";
import { countBy } from "../infraLogic.js";

export const title = "OT Vulnerabilities";

export async function render(container) {
  return findingsHub(container, {
    key: "ot", title: "OT and IoT vulnerabilities", csvName: "quanta-ot-vulnerabilities",
    sub: "Industrial control systems, building automation, cameras and sensor gateways. The one dedicated home for this data. A rollup of the remediation queue, not a separate data source.",
    callout: callout('<strong>No automated fixer exists for OT and IoT devices.</strong> They cannot be patched with Ansible or SCCM. Remediation normally means a vendor firmware update, out-of-band access, or a network control such as segmentation, and is routed to the owning team. See <a href="/compensating-controls" data-link>Compensating Controls</a> for the suggested compensating controls.', true),
    subs: null, select: (all) => all.filter((f) => f.infra_category === "ot"),
    extraCards: ({ view }) => {
      const items = countBy(view, (f) => (f.asset && f.asset.os) || "Unknown device").slice(0, 8).map((d) => ({ value: d.value, label: d.value, count: d.count }));
      return `<section class="mx-card"><h3 class="mx-h3">By device type</h3>${barList(items, { facet: "dev", current: "", label: "Device type", empty: "No OT or IoT findings." })}<p class="ui-muted mx-sub">From each asset's own OS field. A long tail of single devices is expected.</p></section>`;
    },
    noData: { title: "No OT or IoT findings yet", body: "OT and IoT findings arrive from an asset-discovery source such as Armis, or from scanner exports that name industrial devices. Connect one and run a sync.", actionLabel: "Connect a source", actionHref: "/connections" },
    ai: { scope: "OT/IoT", label: "OT / IoT Devices", stats: ({ all, kpis }) => ({ "Total OT/IoT findings": all.length, "SLA breached": kpis.breached, "CISA KEV-listed": kpis.kev, "Without an owner": kpis.unowned, "By device type (top 5)": countBy(all, (f) => (f.asset && f.asset.os) || "Unknown device").slice(0, 5).map((d) => `${d.value}=${d.count}`).join(", ") }) },
    insights: ({ kpis, insightAlertHtml }) => {
      const a = [];
      if (kpis.breached) a.push(insightAlertHtml(`<strong>${kpis.breached}</strong> OT/IoT finding(s) are past their SLA window.`, "danger"));
      if (kpis.kev) a.push(insightAlertHtml(`<strong>${kpis.kev}</strong> are on the CISA KEV list.`, "warn"));
      return a;
    },
  });
}
