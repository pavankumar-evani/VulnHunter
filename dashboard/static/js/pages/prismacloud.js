// Prisma Cloud: a pull connector. The page is assembled from the shared connector kit (connectorKit.js / connectorFlows.js); what is specific to this vendor lives in connectorSpecs.js.
import { renderPull } from "../connectorFlows.js";

export const title = "Prisma Cloud";

export async function render(container) {
  return renderPull(container, "prismacloud");
}
