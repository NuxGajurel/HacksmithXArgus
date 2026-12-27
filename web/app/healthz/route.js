import { missing, ready } from "../../lib/license.mjs";
export const dynamic = "force-dynamic";
export const GET = () => Response.json({ ok: true, accounts: ready(process.env), missing: missing(process.env) });
