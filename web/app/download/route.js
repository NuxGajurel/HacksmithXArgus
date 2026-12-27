import { createReadStream, statSync } from "node:fs";
import { Readable } from "node:stream";
import { downloadLink, localFile } from "../../lib/download.mjs";
export const dynamic = "force-dynamic";
// On this computer it sends the installer file. In public it forwards to DOWNLOAD_URL, so the app's updates find it too.
export function GET(request) {
  const file = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(request.headers.get("host") || "") ? localFile(process.env) : "";
  const link = downloadLink(process.env);
  if (!file) return link.startsWith("https://") ? Response.redirect(link, 302) : new Response("Not found.", { status: 404 });
  return new Response(Readable.toWeb(createReadStream(/* turbopackIgnore: true */ file)), { headers: { "Content-Type": "application/octet-stream", "Content-Length": String(statSync(/* turbopackIgnore: true */ file).size), "Content-Disposition": 'attachment; filename="HACKSMITH-Setup.exe"', "Cache-Control": "no-store" } });
}
