// ServiceNow: a push connector. Rule editor, dry run and confirmed send, and the linked-ticket table come from the shared connector kit; vendor specifics live in connectorSpecs.js.
import { renderPush } from "../connectorFlows.js";

export const title = "ServiceNow";

export async function render(container) {
  return renderPush(container, "servicenow");
}
