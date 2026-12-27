// Runs before the page is drawn, so it never flashes in the wrong colours. The demo inside the homepage keeps its choice in the same place.
import { createHash } from "node:crypto";
export const THEME = `{const m=matchMedia("(prefers-color-scheme: dark)"),r=document.documentElement;let was;window.siteTheme=()=>{let s;try{s=localStorage.getItem("argus-theme")}catch{}const t=s==="dark"||s==="light"?s:m.matches?"dark":"light";if(t===was)return;was=r.dataset.theme=t;dispatchEvent(new Event("themechange"))};siteTheme();m.addEventListener("change",siteTheme);addEventListener("storage",siteTheme)}`;
export const THEME_HASH = `'sha256-${createHash("sha256").update(THEME).digest("base64")}'`;
