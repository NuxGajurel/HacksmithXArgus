import { frontendHost } from "../../../lib/keys.mjs";
import { Entry } from "../entry.jsx";

export const metadata = { title: "Sign in to HACKSMITH" };
export default function Page() { return <Entry key="in" mode="in" ready={!!frontendHost(process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY)} />; }
