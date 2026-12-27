"use client";
import { useSyncExternalStore } from "react";
// Only remembers which buttons to show in the top bar. It grants nothing: Clerk decides who is signed in.
const KEY = "hacksmith-signed-in", listen = f => { addEventListener("storage", f); addEventListener("signed", f); return () => { removeEventListener("storage", f); removeEventListener("signed", f); }; };
export const mark = on => { try { on ? localStorage.setItem(KEY, "1") : localStorage.removeItem(KEY); } catch { /* private window */ } dispatchEvent(new Event("signed")); };
export function EntryButtons() {
  const on = useSyncExternalStore(listen, () => { try { return localStorage.getItem(KEY) === "1"; } catch { return false; } }, () => false);
  return <div className="entry">{on ? <a className="btn" href="/account">Account</a> : <><a className="btn roomy" href="/sign-in">Sign in</a><a className="btn main" href="/sign-up">Sign up</a></>}</div>;
}
