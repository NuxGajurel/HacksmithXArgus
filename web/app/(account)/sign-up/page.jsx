import { frontendHost } from "../../../lib/keys.mjs";
import { Entry } from "../entry.jsx";

export const metadata = { title: "Sign up for HACKSMITH" };
export default function Page() { return <Entry key="up" mode="up" ready={!!frontendHost(process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY)} />; }
