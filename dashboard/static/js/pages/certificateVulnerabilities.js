// Certificate Vulnerabilities hub, rebuilt on the shared findings hub. Certificate and TLS lifecycle findings (scan type cert-mgmt) are grouped by what is wrong with the certificate,
// read from the finding's title with a disclosed keyword rule (certKind in infraLogic.js); a title that matches nothing is Other, never guessed.
import { findingsHub } from "../infraKit.js";
import { certKind } from "../infraLogic.js";

export const title = "Certificate Vulnerabilities";
const KINDS = ["Expired", "Expiring", "Weak protocol", "Weak crypto", "Trust or chain", "Other"];
const NOTES = { Expired: "The certificate's validity has ended.", Expiring: "The certificate is close to its end date and needs renewal.", "Weak protocol": "SSL 2/3 or TLS 1.0/1.1 and similar legacy protocol versions.", "Weak crypto": "Weak ciphers, hashes (MD5, SHA-1) or short keys.", "Trust or chain": "Self-signed, untrusted, mismatched hostname or incomplete chain.", Other: "Anything whose title matches none of the rules above." };

export async function render(container) {
  return findingsHub(container, {
    key: "certificates", title: "Certificate vulnerabilities", csvName: "quanta-certificate-vulnerabilities", subName: "What is wrong",
    sub: "Expiring and expired certificates, weak protocol versions and related TLS misconfigurations. The remediation queue filtered to certificate and TLS lifecycle findings.",
    subs: KINDS.map((k) => ({ id: k, label: k, note: NOTES[k] })), subOf: (f) => certKind(f.title), select: (all) => all.filter((f) => f.scan_type === "cert-mgmt"),
    noData: { title: "No certificate findings yet", body: "Certificate findings come from a scanner that checks TLS (Tenable, Qualys, OpenVAS plugins) or a certificate-lifecycle source. Connect one and run a sync.", actionLabel: "Connect a scanner", actionHref: "/connections" },
    ai: { scope: "certificate", label: "Certificate & TLS Lifecycle Management", stats: ({ all, kpis }) => ({ "Total certificate findings": all.length, "SLA breached": kpis.breached, "CISA KEV-listed": kpis.kev }) },
    insights: ({ all, kpis, insightAlertHtml }) => {
      const a = [];
      const expired = all.filter((f) => certKind(f.title) === "Expired").length;
      if (expired) a.push(insightAlertHtml(`<strong>${expired}</strong> certificate(s) have already expired.`, "danger"));
      if (kpis.breached) a.push(insightAlertHtml(`<strong>${kpis.breached}</strong> certificate finding(s) are past their SLA window.`, "warn"));
      return a;
    },
  });
}
