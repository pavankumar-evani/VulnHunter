// Per-browser display preferences: theme (the same `quanta.theme` key the command palette uses) and density. No imports from the rest of the shell, so the
// account menu, the palette and shell.js can all use it without a circular import. Storage can throw (private windows): everything degrades to the defaults.
import { normTheme, normDensity } from "./shellLogic.js";

const THEME_KEY = "quanta.theme";
const DENSITY_KEY = "quanta.density";
const read = (k) => { try { return window.localStorage.getItem(k); } catch { return null; } };
const write = (k, v) => { try { if (v === null) window.localStorage.removeItem(k); else window.localStorage.setItem(k, v); } catch { /* the choice is just not remembered */ } };

export const getTheme = () => normTheme(read(THEME_KEY));
export function setTheme(mode) {
  const m = normTheme(mode);
  const root = document.documentElement;
  if (m === "auto") root.removeAttribute("data-theme"); else root.setAttribute("data-theme", m);
  write(THEME_KEY, m === "auto" ? null : m);
  window.dispatchEvent(new CustomEvent("quanta-prefs-changed"));
  return m;
}
export const getDensity = () => normDensity(read(DENSITY_KEY));
export function setDensity(mode) {
  const m = normDensity(mode);
  if (m === "compact") document.documentElement.setAttribute("data-density", "compact"); else document.documentElement.removeAttribute("data-density");
  write(DENSITY_KEY, m === "comfortable" ? null : m);
  window.dispatchEvent(new CustomEvent("quanta-prefs-changed"));
  return m;
}
export function initPrefs() {
  if (getDensity() === "compact") document.documentElement.setAttribute("data-density", "compact");
}
export const prefersReducedMotion = () => !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
