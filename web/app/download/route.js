import { createReadStream, statSync } from "node:fs";
import { Readable } from "node:stream";
import { localFile } from "../../lib/download.mjs";
export const dynamic = "force-dynamic";
// Only for showing HACKSMITH on this computer. In public the button points at DOWNLOAD_URL instead.
export function GET(request) {
  const file = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(request.headers.get("host") || "") ? localFile(process.env) : "";
  if (!file) return new Response("Not found.", { status: 404 });
  return new Response(Readable.toWeb(createReadStream(/* turbopackIgnore: true */ file)), { headers: { "Content-Type": "application/octet-stream", "Content-Length": String(statSync(/* turbopackIgnore: true */ file).size), "Content-Disposition": 'attachment; filename="HACKSMITH-Setup.exe"', "Cache-Control": "no-store" } });
}
