import { createIssuer } from "../../../lib/license.mjs";
let issue;
export const POST = request => (issue ??= createIssuer(process.env))(request);
