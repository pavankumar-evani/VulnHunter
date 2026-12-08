// Client-side router for the Quanta dashboard SPA. Each page module lives in
// ./pages/*.js and exports `render(container, ...params)` plus a `title` (string
// or function taking the matched URL params). No framework, no build step -
// dynamic import() is a native browser feature, not a bundler trick.
import { api } from "./api.js";
import { getCurrentUser, initAccountChip } from "./auth.js";
import { renderSidebar, setLicense, setFeatures, findModule, isLicensed } from "./nav.js";
import { initNotificationBell } from "./notifications.js";
import { initGlobalSearch } from "./search.js";
import { initSidebarToggle } from "./sidebarToggle.js";
import { initTooltips } from "./tooltip.js";
import { initThreatTip } from "./threatTip.js";
import { initPageFooter } from "./pageFooter.js";
import { initEnvBanner } from "./envBanner.js";
import { initTopbarTenant } from "./topbarTenant.js";
import { initInsightsPanel, resetInsightsContent } from "./insightsPanel.js";
import { initIdleTimeout } from "./idleTimeout.js";
import { initCommandPalette, recordVisit } from "./commandPalette.js";
import { runCleanups, pageSkeleton, errorBoundaryHtml, initShortcuts } from "./ui.js";
import { live } from "./live.js";
import { initShell, shellAfterSidebar, shellAfterPage } from "./shell.js";

const routes = [
  { pattern: /^\/$/, load: () => import("./pages/overview.js") },
  { pattern: /^\/capabilities\/?$/, load: () => import("./pages/capabilities.js") },
  { pattern: /^\/design-system\/?$/, load: () => import("./pages/designSystem.js") },
  { pattern: /^\/quanta-scan\/?$/, load: () => import("./pages/quanta-scan.js") },
  { pattern: /^\/remediate\/?$/, load: () => import("./pages/remediate.js") },
  { pattern: /^\/queue\/?$/, load: () => import("./pages/queue.js") },
  { pattern: /^\/priority-rules\/?$/, load: () => import("./pages/priorityRules.js") },
  { pattern: /^\/exploit-criteria\/?$/, load: () => import("./pages/exploitCriteria.js") },
  { pattern: /^\/notification-settings\/?$/, load: () => import("./pages/notificationSettings.js") },
  { pattern: /^\/remediation-policy\/?$/, load: () => import("./pages/remediationPolicy.js") },
  { pattern: /^\/remediation-approvals\/?$/, load: () => import("./pages/remediationApprovals.js") },
  { pattern: /^\/servicenow\/?$/, load: () => import("./pages/servicenow.js") },
  { pattern: /^\/jira\/?$/, load: () => import("./pages/jira.js") },
  { pattern: /^\/splunk\/?$/, load: () => import("./pages/splunk.js") },
  { pattern: /^\/xdr\/?$/, load: () => import("./pages/xdr.js") },
  { pattern: /^\/tenable\/?$/, load: () => import("./pages/tenable.js") },
  { pattern: /^\/qualys\/?$/, load: () => import("./pages/qualys.js") },
  { pattern: /^\/prismacloud\/?$/, load: () => import("./pages/prismacloud.js") },
  { pattern: /^\/cortex-xsiam\/?$/, load: () => import("./pages/cortexXsiam.js") },
  { pattern: /^\/infoblox\/?$/, load: () => import("./pages/infoblox.js") },
  { pattern: /^\/axonius\/?$/, load: () => import("./pages/axonius.js") },
  { pattern: /^\/active-directory\/?$/, load: () => import("./pages/activeDirectory.js") },
  { pattern: /^\/openvas\/?$/, load: () => import("./pages/openvas.js") },
  { pattern: /^\/adaptors\/?$/, load: () => import("./pages/adaptors.js") },
  { pattern: /^\/cmdb-connector\/?$/, load: () => import("./pages/cmdbConnector.js") },
  { pattern: /^\/connections\/?$/, load: () => import("./pages/connections.js") },
  { pattern: /^\/controls\/?$/, load: () => import("./pages/controls.js") },
  { pattern: /^\/ai-usage\/?$/, load: () => import("./pages/aiUsage.js") },
  { pattern: /^\/threat-models\/?$/, load: () => import("./pages/threatModels.js") },
  { pattern: /^\/grc\/?$/, load: () => import("./pages/grc.js") },
  { pattern: /^\/hunting\/?$/, load: () => import("./pages/hunting.js") },
  { pattern: /^\/soar\/?$/, load: () => import("./pages/soar.js") },
  { pattern: /^\/dark-web-watch\/?$/, load: () => import("./pages/darkweb.js") },
  { pattern: /^\/soc\/?$/, load: () => import("./pages/soc.js") },
  { pattern: /^\/access-governance\/?$/, load: () => import("./pages/iam.js") },
  { pattern: /^\/ai-security\/?$/, load: () => import("./pages/aiSecurity.js") },
  { pattern: /^\/api-security\/?$/, load: () => import("./pages/apiSecurity.js") },
  { pattern: /^\/attack-surface\/?$/, load: () => import("./pages/attackSurface.js") },
  { pattern: /^\/firewall\/?$/, load: () => import("./pages/firewall.js") },
  { pattern: /^\/zero-day-watch\/?$/, load: () => import("./pages/zeroDay.js") },
  { pattern: /^\/devsecops\/?$/, load: () => import("./pages/devsecops.js") },
  { pattern: /^\/cyber-risk\/?$/, load: () => import("./pages/cyberRisk.js") },
  { pattern: /^\/run\/?$/, load: () => import("./pages/run.js") },
  { pattern: /^\/ai-assist\/?$/, load: () => import("./pages/aiAssist.js") },
  { pattern: /^\/ask\/?$/, load: () => import("./pages/askQuanta.js") },
  { pattern: /^\/reports\/?$/, load: () => import("./pages/reports.js") },
  { pattern: /^\/support\/?$/, load: () => import("./pages/support.js") },
  { pattern: /^\/faq\/?$/, load: () => import("./pages/faq.js") },
  { pattern: /^\/exceptions\/?$/, load: () => import("./pages/exceptions.js") },
  { pattern: /^\/assets\/?$/, load: () => import("./pages/assets.js") },
  { pattern: /^\/appsec\/?$/, load: () => import("./pages/appsec.js") },
  { pattern: /^\/infrastructure\/?$/, load: () => import("./pages/infrastructure.js") },
  { pattern: /^\/ot-vulnerabilities\/?$/, load: () => import("./pages/otVulnerabilities.js") },
  { pattern: /^\/inbox\/?$/, load: () => import("./pages/inbox.js") },
  { pattern: /^\/risk\/?$/, load: () => import("./pages/risk.js") },
  { pattern: /^\/risk\/blast-radius\/?$/, load: () => import("./pages/blastRadius.js") },
  { pattern: /^\/vulnerability-mapping\/?$/, load: () => import("./pages/vulnerabilityMapping.js") },
  { pattern: /^\/asset-mapping\/?$/, load: () => import("./pages/assetMapping.js") },
  { pattern: /^\/compensating-controls\/?$/, load: () => import("./pages/compensatingControls.js") },
  { pattern: /^\/attack-paths\/?$/, load: () => import("./pages/attackPaths.js") },
  { pattern: /^\/dependencies\/?$/, load: () => import("./pages/dependencies.js") },
  { pattern: /^\/graphs\/?$/, load: () => import("./pages/graphs.js") },
  { pattern: /^\/posture\/?$/, load: () => import("./pages/posture.js") },
  { pattern: /^\/applications\/?$/, load: () => import("./pages/applications.js") },
  { pattern: /^\/fix-prs\/?$/, load: () => import("./pages/fixPrs.js") },
  { pattern: /^\/pipeline-gates\/?$/, load: () => import("./pages/pipelineGates.js") },
  { pattern: /^\/secure-design\/?$/, load: () => import("./pages/secureDesign.js") },
  { pattern: /^\/ml-insights\/?$/, load: () => import("./pages/mlInsights.js") },
  { pattern: /^\/activity-log\/?$/, load: () => import("./pages/activityLog.js") },
  { pattern: /^\/asset-policy\/?$/, load: () => import("./pages/assetPolicy.js") },
  { pattern: /^\/threat-intel\/?$/, load: () => import("./pages/threatIntel.js") },
  { pattern: /^\/ai-vulnerabilities\/?$/, load: () => import("./pages/aiVulnerabilities.js") },
  { pattern: /^\/quantum-readiness\/?$/, load: () => import("./pages/quantumReadiness.js") },
  { pattern: /^\/certificate-vulnerabilities\/?$/, load: () => import("./pages/certificateVulnerabilities.js") },
  { pattern: /^\/login\/?$/, load: () => import("./pages/login.js") },
  { pattern: /^\/logout\/?$/, load: () => import("./pages/logout.js") },
  { pattern: /^\/profile\/?$/, load: () => import("./pages/profile.js") },
  { pattern: /^\/admin\/?$/, load: () => import("./pages/adminSettings.js") },
  { pattern: /^\/admin\/people\/?$/, load: () => import("./pages/usersTeams.js") },
  { pattern: /^\/assignments\/?$/, load: () => import("./pages/assignments.js") },
  { pattern: /^\/ownership\/?$/, load: () => import("./pages/ownership.js") },
  { pattern: /^\/playbooks\/([^/]+)$/, load: () => import("./pages/playbookDetail.js") },
];

const appEl = document.getElementById("app");
const titleEl = document.getElementById("page-title");
const topbarExtraEl = document.getElementById("topbar-extra");

// A page's render() may return a cleanup function (e.g. to clearInterval on an
// auto-refresh poller) - it's called right before navigating to the next page.
let currentCleanup = null;

function matchRoute(pathname) {
  for (const route of routes) {
    const m = pathname.match(route.pattern);
    if (m) return { route, params: m.slice(1) };
  }
  return null;
}

// The licence (which modules this deployment may use), fetched at most once every few minutes. If it cannot be read the app stays unrestricted: the server is what enforces it.
let licenseLoadedAt = 0;
async function loadLicense() {
  if (Date.now() - licenseLoadedAt < 5 * 60 * 1000) return;
  try { setLicense(await api.license()); } catch { setLicense(null); }
  try { setFeatures(await api.features()); } catch { setFeatures(null); }
  licenseLoadedAt = Date.now();
}

// Client-side login gate: every page except /login redirects to it when nobody is
// logged in. This is a UX gate, not the real security boundary - the real one is
// server-side (app.py's Depends(rbac.require_*) on sensitive mutation routes only).
// Every GET/read route stays reachable directly (e.g. curl /api/queue) regardless of
// this client-side check - see dashboard/README.md's "What this is NOT (yet)" section.
// Each navigation takes a number. A slow page that finishes after the person has already moved on must not install its cleanup or title over the page now showing
// (its own onCleanup() flag has already told it to stop painting).
let renderGen = 0;
async function renderRoute() {
  const gen = ++renderGen;
  if (currentCleanup) {
    currentCleanup();
    currentCleanup = null;
  }
  runCleanups(); // anything the outgoing page registered with ui.js onCleanup() (timers, live subscriptions, tables)
  topbarExtraEl.innerHTML = "";
  resetInsightsContent();

  let pathname = window.location.pathname;
  const isAuthPage = (p) => p === "/login" || p === "/logout";

  if (!isAuthPage(pathname)) {
    const user = await getCurrentUser();
    if (!user) {
      const redirect = encodeURIComponent(pathname + window.location.search);
      window.history.replaceState({}, "", `/login?redirect=${redirect}`);
      pathname = "/login";
    }
  }

  if (!isAuthPage(pathname)) live.retrySSE(); // signed in: (re)try the live stream, which is refused until then
  document.querySelector(".app-shell").classList.toggle("auth-page", isAuthPage(pathname));
  if (isAuthPage(pathname)) {
    document.getElementById("sidebar").innerHTML = "";
  } else {
    await loadLicense();
    renderSidebar(pathname, window.location.search);
    shellAfterSidebar();
    // A page of a module the licence does not cover is not opened; say so instead of showing a page whose data calls would all be refused.
    const owner = findModule(pathname, window.location.search);
    if (owner && !isLicensed(owner.id)) {
      titleEl.textContent = owner.group;
      document.title = `${owner.group} · Quanta`;
      appEl.innerHTML = `<div class="callout callout-warn"><strong>${owner.group} is not part of your licence.</strong><p>Your administrator can add it. <a href="/capabilities" data-link>See all modules</a>.</p></div>`;
      return;
    }
  }

  const matched = matchRoute(pathname);
  if (!matched) {
    titleEl.textContent = "Not Found";
    document.title = "Not Found · Quanta";
    appEl.innerHTML = `<p class="empty-state">Page not found.</p>`;
    return;
  }

  appEl.classList.remove("ui-page-enter");
  appEl.innerHTML = pageSkeleton(); // skeleton in the shape of a page, so nothing jumps when the real content arrives
  try {
    const mod = await matched.route.load();
    if (gen !== renderGen) return; // navigated elsewhere while the module loaded
    const heading = typeof mod.title === "function" ? mod.title(...matched.params) : mod.title;
    titleEl.textContent = heading;
    shellAfterPage(pathname, window.location.search, heading);
    document.title = `${heading} · Quanta`;
    appEl.innerHTML = "";
    const cleanup = (await mod.render(appEl, ...matched.params)) || null;
    if (gen !== renderGen) { if (typeof cleanup === "function") { try { cleanup(); } catch { /* the page is gone */ } } return; }
    currentCleanup = cleanup;
    void appEl.offsetWidth; // restart the enter animation (ui.css; skipped under prefers-reduced-motion)
    appEl.classList.add("ui-page-enter");
    recordVisit(window.location.pathname + window.location.search, heading);
  } catch (err) {
    if (gen !== renderGen) return; // an error from a page the person has already left is not worth showing over the new one
    // Error boundary: one page failing never takes the shell down.
    console.error(err);
    runCleanups();
    appEl.innerHTML = errorBoundaryHtml(err, { title: "This page failed to load" });
    const retry = appEl.querySelector("[data-retry]");
    if (retry) retry.addEventListener("click", () => renderRoute());
  }
}

// Intercept clicks on any in-app link (marked with data-link) for real client-side
// navigation - no full page reload, browser back/forward still works via popstate.
document.addEventListener("click", (event) => {
  const link = event.target.closest("[data-link]");
  if (!link) return;
  const url = new URL(link.href, window.location.origin);
  if (url.origin !== window.location.origin) return;
  event.preventDefault();
  if (url.pathname + url.search === window.location.pathname + window.location.search) return;
  window.history.pushState({}, "", url.pathname + url.search);
  renderRoute();
});

window.addEventListener("popstate", renderRoute);

initGlobalSearch();
initNotificationBell();
initAccountChip();
initTopbarTenant();
initSidebarToggle();
initInsightsPanel();
initTooltips();
initThreatTip();
initPageFooter();
initEnvBanner();
initIdleTimeout();
initCommandPalette();
initShortcuts();
initShell();
renderRoute();
