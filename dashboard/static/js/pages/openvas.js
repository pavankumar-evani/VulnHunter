// OpenVAS / Greenbone (GVM): the one scan engine in the catalog. A scan is a lifecycle (connect, launch, track, import), not one Fetch, so it has its own flow in connectorFlows.js.
import { renderScan } from "../connectorFlows.js";

export const title = "OpenVAS / Greenbone (GVM)";

export async function render(container) {
  return renderScan(container, "openvas");
}
