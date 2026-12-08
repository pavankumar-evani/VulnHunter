// CrowdStrike Falcon: a real Python connector with no dashboard form yet, so this is a guided reference page (what to create in Falcon, the read-only scope, a usage snippet).
import { renderReference } from "../connectorFlows.js";

export const title = "CrowdStrike Falcon";

const SNIPPET = `from remediation.connectors.crowdstrike_connector import CrowdStrikeConnector

conn = CrowdStrikeConnector(client_id="<client id>", client_secret="<client secret>")
findings = conn.fetch_and_normalize_alerts(filter_query="severity:>=70")
# findings: a list of normalized-finding-schema.md dicts, ready for the same
# ingest step Tenable and Armis output goes through.`;

export async function render(container) {
  return renderReference(container, "xdr", { snippet: SNIPPET });
}
