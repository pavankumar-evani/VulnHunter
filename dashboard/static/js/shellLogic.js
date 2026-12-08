// Pure logic behind the application shell (shell.js, notifications.js, auth.js account menu, the Inbox): breadcrumbs, pinned favourites, module accents,
// notification filtering and grouping, preference normalising and the first-run checklist summary. No DOM and no network; tested under Node.

// One accent colour per module, used for the sidebar's active-module stripe, the breadcrumb dot and the picker tiles. Chosen to stay legible on the
// navy chrome; colour is never the only signal (the module number and name are always shown too).
export const MODULE_ACCENTS = {
  soc: "#f06a6a", appsec: "#7aa2ff", devsecops: "#4fd1c5", infra: "#f2b84b",
  ai: "#c08bff", remediation: "#5dd39e", grc: "#ff8fb8", admin: "#9db4cf",
};
export const accentFor = (id) => MODULE_ACCENTS[id] || "#7aa2ff";

export const THEMES = ["auto", "dark", "light"];
export const DENSITIES = ["comfortable", "compact"];
export const normTheme = (v) => (THEMES.includes(v) ? v : "auto");
export const normDensity = (v) => (DENSITIES.includes(v) ? v : "comfortable");

// ---------------------------------------------------------------- breadcrumbs
// nav: the NAV array from nav.js. Returns [{label, href?, accent?}] ending with the current page (no href).
export function buildCrumbs(nav, pathname, search, pageTitle) {
  const crumbs = [];
  if (pathname === "/" || pathname === "/login" || pathname === "/logout") return [];
  const flat = [];
  for (const g of nav) for (const it of [...g.items, ...(g.connectors || [])]) flat.push({ g, it });
  const split = (p) => { const i = p.indexOf("?"); return i < 0 ? [p, ""] : [p.slice(0, i), p.slice(i)]; };
  const exact = flat.find(({ it }) => { const [pp, ps] = split(it.path); return pp === pathname && ps === (search || ""); });
  const loose = exact || flat.find(({ it }) => { const [pp] = split(it.path); return pp === pathname && !it.path.startsWith("/capabilities"); });
  const group = loose && loose.g;
  if (group && group.id !== "home" && group.id !== "help") {
    crumbs.push({ label: group.group, href: `/capabilities?area=${group.id}`, accent: accentFor(group.id), number: group.number });
  } else if (group && group.id === "help") {
    crumbs.push({ label: "Help", href: "/support" });
  } else if (pathname.startsWith("/admin") || pathname === "/profile" || pathname === "/inbox" || pathname === "/notification-settings") {
    crumbs.push(pathname === "/profile" || pathname === "/inbox" ? { label: "Account", href: "/profile" } : { label: "Administration", href: "/capabilities?area=admin", accent: accentFor("admin"), number: "8" });
  }
  const last = (loose && loose.it.label) || pageTitle || "";
  if (last && !(crumbs.length && crumbs[crumbs.length - 1].label === last)) crumbs.push({ label: last });
  if (!crumbs.length && pageTitle) crumbs.push({ label: pageTitle });
  return crumbs;
}

// ---------------------------------------------------------------- pinned favourites
export const MAX_FAVOURITES = 8;
export function parseFavourites(raw) {
  try {
    const v = JSON.parse(raw || "[]");
    return Array.isArray(v) ? v.filter((x) => typeof x === "string" && x.startsWith("/")).slice(0, MAX_FAVOURITES) : [];
  } catch { return []; }
}
export function toggleFavourite(list, path) {
  if (list.includes(path)) return list.filter((p) => p !== path);
  if (list.length >= MAX_FAVOURITES) return [...list.slice(1), path]; // the oldest pin makes room
  return [...list, path];
}
// Only pins that still exist in the (licensed, feature-flagged) navigation are shown.
export function resolveFavourites(list, nav, allow = () => true) {
  const byPath = new Map();
  for (const g of nav) for (const it of [...g.items, ...(g.connectors || [])]) if (!byPath.has(it.path) && allow(it, g)) byPath.set(it.path, { ...it, moduleId: g.id });
  return list.map((p) => byPath.get(p)).filter(Boolean);
}

// ---------------------------------------------------------------- notifications
export const SEVERITY_ORDER = { danger: 0, warning: 1, warn: 1, info: 2 };
export function filterNotifications(list, { filter = "all", category = "", q = "" } = {}, isRead = () => false) {
  const needle = String(q).trim().toLowerCase();
  return (list || []).filter((n) => {
    if (filter === "unread" && isRead(n.id)) return false;
    if (filter === "critical" && n.severity !== "danger") return false;
    if (category && n.category !== category) return false;
    if (needle && !`${n.message} ${n.category}`.toLowerCase().includes(needle)) return false;
    return true;
  });
}
export function groupNotifications(list, isRead = () => false) {
  const groups = new Map();
  for (const n of list) {
    if (!groups.has(n.category)) groups.set(n.category, []);
    groups.get(n.category).push(n);
  }
  return [...groups.entries()].map(([category, items]) => ({
    category,
    items: [...items].sort((a, b) => Number(isRead(a.id)) - Number(isRead(b.id)) || (SEVERITY_ORDER[a.severity] ?? 3) - (SEVERITY_ORDER[b.severity] ?? 3)),
    unread: items.filter((n) => !isRead(n.id)).length,
  })).sort((a, b) => b.unread - a.unread || a.category.localeCompare(b.category));
}
export function notificationCounts(list, isRead = () => false) {
  return { all: list.length, unread: list.filter((n) => !isRead(n.id)).length, critical: list.filter((n) => n.severity === "danger").length };
}
export function badgeText(count) { return count > 9 ? "9+" : String(count); }

// ---------------------------------------------------------------- first-run checklist
export function checklistSummary(data) {
  const steps = (data && data.steps) || [];
  const required = steps.filter((s) => !s.optional);
  const done = required.filter((s) => s.done).length;
  const pct = required.length ? Math.round((done / required.length) * 100) : 100;
  const next = steps.find((s) => !s.done && !s.optional) || null;
  return { done, total: required.length, pct, complete: required.length > 0 && done === required.length, next };
}
export function checklistDismissKey(user) { return `quanta.onboarding.dismissed.${String(user || "anon").toLowerCase()}`; }

// ---------------------------------------------------------------- keyboard shortcuts shown on the sheet (the handlers are in ui.js and shell.js)
export const SHELL_SHORTCUTS = [
  { keys: ["["], text: "Collapse or expand the sidebar" },
  { keys: ["g", "i"], text: "Go to the inbox" },
  { keys: ["g", "p"], text: "Go to your profile" },
  { keys: ["g", "s"], text: "Go to support" },
  { keys: ["d"], text: "Switch between comfortable and compact density" },
  { keys: ["t"], text: "Cycle the theme (system, dark, light)" },
];
// What the second key of a "g" chord opens, for the keys the shell adds.
export const G_CHORDS = { i: "/inbox", p: "/profile", s: "/support" };
