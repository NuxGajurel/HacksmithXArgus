"use client";
import { useSyncExternalStore } from "react";

const listen = f => { addEventListener("themechange", f); return () => removeEventListener("themechange", f); };
export const useDark = () => useSyncExternalStore(listen, () => document.documentElement.dataset.theme === "dark", () => false);

export function ThemeButton() {
  const dark = useDark();
  const flip = () => {
    const go = () => { try { localStorage.setItem("argus-theme", dark ? "light" : "dark"); } catch { /* private window */ } window.siteTheme(); };
    if (document.startViewTransition && !matchMedia("(prefers-reduced-motion: reduce)").matches) document.startViewTransition(go); else go();
  };
  return <button type="button" className="theme" onClick={flip} aria-label="Dark theme" aria-pressed={dark} title="Change theme">
    <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <g className="sun"><circle cx="12" cy="12" r="4.2" /><path d="M12 2.8v2M12 19.2v2M2.8 12h2M19.2 12h2M5.5 5.5l1.4 1.4M17.1 17.1l1.4 1.4M5.5 18.5l1.4-1.4M17.1 6.9l1.4-1.4" /></g>
      <path className="moon" d="M20 14.2A8.3 8.3 0 0 1 9.8 4a8.3 8.3 0 1 0 10.2 10.2Z" />
    </svg>
  </button>;
}
