// The app's sign-in and account page. Clerk checks who it is; the licence itself is checked in the main process, never here.
import { ClerkFailed, ClerkLoaded, ClerkLoading, ClerkProvider, useAuth, useClerk, useUser } from "@clerk/electron/react";
import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { AuthForm, Profile, Robot } from "./auth.jsx";

function Session({ api }) {
  const { isLoaded, isSignedIn, sessionId, getToken } = useAuth(), { user } = useUser(), clerk = useClerk(), [mode, setMode] = useState("in"), [at, setAt] = useState({ open: api.open(), plan: api.plan() });
  useEffect(() => { const f = () => setAt({ open: api.open(), plan: api.plan() }); addEventListener("argus-view", f); return () => removeEventListener("argus-view", f); }, []);
  useEffect(() => {
    if (!isLoaded) return;
    dispatchEvent(new CustomEvent("argus-account", { detail: !!isSignedIn }));
    if (!isSignedIn) { api.signOut(); return; }
    let live = true;
    const renew = async fresh => { const t = await getToken(fresh ? { skipCache: true } : undefined).catch(() => null); if (live && t) return api.signIn(t); };
    renew(false);
    const again = () => renew(true), timer = setInterval(again, 6 * 3600_000);
    addEventListener("argus-refresh", again);
    return () => { live = false; clearInterval(timer); removeEventListener("argus-refresh", again); };
  }, [isLoaded, isSignedIn, sessionId]);
  if (isSignedIn && user) return <Profile clerk={clerk} user={user} plan={at.plan} onPlan={api.plans} />;
  return <div className="account">{at.open && <Robot say={mode === "in" ? "Good to see you again." : "Hi, I'm Hacksmith. Let's get you set up."} />}<div className="entry-form"><AuthForm key={mode} clerk={clerk} mode={mode} onMode={setMode} onDone={() => {}} /></div></div>;
}

function Waiting() {
  const [late, set] = useState(false);
  useEffect(() => { const t = setTimeout(() => set(true), 12_000); return () => clearTimeout(t); }, []);
  return late ? <Unreachable /> : <p className="dim">Connecting to the sign-in service.</p>;
}
const Unreachable = () => <div className="cut"><p>The sign-in service can't be reached. Check your internet connection. Everything in the free version still works, and Pro keeps working offline until its date.</p><button onClick={() => location.reload()}>Try again</button></div>;

// The page itself shows what comes next, so Clerk is never allowed to move the window anywhere.
const stay = () => {};
export const mount = (node, api) => createRoot(node).render(<ClerkProvider publishableKey={api.key} telemetry={false} routerPush={stay} routerReplace={stay}>
  <ClerkLoading><Waiting /></ClerkLoading>
  <ClerkFailed><Unreachable /></ClerkFailed>
  <ClerkLoaded><Session api={api} /></ClerkLoaded>
</ClerkProvider>);
