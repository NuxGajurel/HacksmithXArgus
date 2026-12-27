import { engine } from "../../../lib/engine.mjs";
export const dynamic = "force-dynamic";
const json = (body, status = 200) => Response.json(body, { status, headers: { "Cache-Control": "no-store" } });

async function handle(request, { params }) {
  const path = (await params).path.join("/"), base = engine(process.env, request.headers.get("host"));
  if (path === "mode") return json({ local: !!base });
  if (!base) return json({ error: "Not found." }, 404);
  if (!/^[a-z]+$/.test(path)) return json({}, 404);
  const headers = {}, mark = request.headers.get("x-argus"); if (mark) headers["X-Argus"] = mark;
  try {
    const r = await fetch(`${base}/api/${path}${new URL(request.url).search}`, { method: request.method, headers, cache: "no-store", body: request.method === "POST" ? await request.arrayBuffer() : undefined });
    return new Response(r.body, { status: r.status, headers: { "Content-Type": r.headers.get("content-type") || "application/json", "Cache-Control": "no-store" } });
  } catch { return json({ error: "HACKSMITH isn't running on this computer." }, 502); }
}
export { handle as GET, handle as POST };
