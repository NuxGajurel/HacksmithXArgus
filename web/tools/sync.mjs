// Copies the real HACKSMITH interface into public/, so the website and the app are always the same screens.
// Run it after changing dashboard.html or stage.js, and commit the result: Vercel only sees this folder.
import { cpSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
const root = new URL("../../", import.meta.url), out = new URL("../public/", import.meta.url), files = [];
export function split(html) {
  // Scripts go into files of their own, so the page's security policy can forbid every inline script.
  const parts = {};
  let page = html.replace(/<script( type="module")?>([\s\S]*?)<\/script>/g, (_, module, code) => {
    const name = module ? "argus-app.js" : "argus-theme.js"; parts[name] = code.trim() + "\n";
    return `<script${module || ""} src="/${name}"></script>`;
  });
  page = page.replace("<title>HACKSMITH investigation</title>", `<title>HACKSMITH</title>\n<meta name="description" content="Checks your Windows PC for break-ins and viruses, explains what it finds in plain words, and fixes it when you say yes.">\n<script src="/argus-web.js"></script>`);
  return { "argus.html": page, ...parts };
}
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replaceAll("\\", "/").split("/").pop())) {
  mkdirSync(new URL("vendor/", out), { recursive: true });
  for (const [name, text] of Object.entries(split(readFileSync(new URL("dashboard.html", root), "utf8")))) { writeFileSync(new URL(name, out), text); files.push(name); }
  for (const name of ["stage.js", "vendor/three.module.js", "vendor/three.core.js", "vendor/three-LICENSE.txt", "vendor/Geist.woff2", "vendor/Geist-LICENSE.txt"]) { cpSync(new URL(name, root), new URL(name, out)); files.push(name); }
  cpSync(new URL("desktop/src/auth.jsx", root), new URL("../lib/auth.jsx", import.meta.url)); files.push("auth.jsx");
  console.log("Copied", files.join(", "));
}
