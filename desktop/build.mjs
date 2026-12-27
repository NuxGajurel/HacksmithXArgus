import { cpSync, mkdirSync } from "node:fs";
import { build } from "esbuild";
mkdirSync("dist", { recursive: true });
const common = { bundle: true, minify: true, legalComments: "linked", logLevel: "warning" };
await Promise.all([
  build({ ...common, entryPoints: ["src/main.js"], outfile: "dist/main.cjs", platform: "node", target: "node22", format: "cjs", external: ["electron", "@clerk/electron-passkeys"] }),
  build({ ...common, entryPoints: ["src/preload.js"], outfile: "dist/preload.cjs", platform: "node", format: "cjs", external: ["electron"] }),
  build({ ...common, entryPoints: ["src/account.jsx"], outfile: "dist/account.js", platform: "browser", target: "chrome140", format: "esm", jsx: "automatic", external: ["/stage.js"], define: { "process.env.NODE_ENV": '"production"' } }),
]);
cpSync("icon.png", "dist/icon.png");
