import { headers } from "next/headers";
import { ClerkProvider } from "@clerk/nextjs";
import { frontendHost } from "../../lib/keys.mjs";
import { Header } from "../header.jsx";
import { Plans } from "./plans.jsx";

export const metadata = { title: "HACKSMITH Pro" };

export default async function Upgrade() {
  const nonce = (await headers()).get("x-nonce") || undefined, key = process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY;
  return <>
    <Header />
    <main className="upgrade">
      <h1>HACKSMITH Pro</h1>
      {frontendHost(key)
        ? <ClerkProvider publishableKey={key} nonce={nonce}><Plans /></ClerkProvider>
        : <p>Pro isn&apos;t on sale yet. Everything in the free version works without an account.</p>}
    </main>
  </>;
}
