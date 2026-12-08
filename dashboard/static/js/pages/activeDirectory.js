// Active Directory: a read-only pull connector for computer objects. The page is assembled from the shared connector kit (connectorKit.js / connectorFlows.js); vendor specifics live in connectorSpecs.js.
import { renderPull } from "../connectorFlows.js";

export const title = "Active Directory";

export async function render(container) {
  return renderPull(container, "activeDirectory");
}
