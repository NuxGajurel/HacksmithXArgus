// Clerk's sign-in and account button. The licence itself is checked in the main process, never here.
import { ClerkFailed, ClerkLoaded, ClerkLoading, ClerkProvider, SignIn, UserButton, useAuth } from "@clerk/electron/react";
import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";

function Session({ api }) {
  const { isLoaded, isSignedIn, sessionId, getToken } = useAuth();
  useEffect(() => {
    if (!isLoaded) return;
    if (!isSignedIn) { api.signOut(); return; }
    let live = true;
    const renew = async fresh => { const t = await getToken(fresh ? { skipCache: true } : undefined).catch(() => null); if (live && t) return api.signIn(t); };
    renew(false);
    const again = () => renew(true), timer = setInterval(again, 6 * 3600_000);
    addEventListener("argus-refresh", again);
    return () => { live = false; clearInterval(timer); removeEventListener("argus-refresh", again); };
  }, [isLoaded, isSignedIn, sessionId]);
  return isSignedIn ? <UserButton showName /> : <SignIn routing="virtual" />;
}

function Waiting() {
  const [late, set] = useState(false);
  useEffect(() => { const t = setTimeout(() => set(true), 12_000); return () => clearTimeout(t); }, []);
  return late ? <Unreachable /> : <p className="dim">Connecting to the sign-in service.</p>;
}
const Unreachable = () => <><p>The sign-in service can't be reached. Check your internet connection. Everything in the free version still works, and Pro keeps working offline until its date.</p><button onClick={() => location.reload()}>Try again</button></>;

function Account({ api, dark }) {
  const [on, set] = useState(dark());
  useEffect(() => { const f = () => set(dark()); addEventListener("themechange", f); return () => removeEventListener("themechange", f); }, []);
  const variables = { colorPrimary: on ? "#f4f4f3" : "#121212", colorPrimaryForeground: on ? "#0f0f10" : "#ffffff", colorBackground: on ? "#161618" : "#ffffff", colorForeground: on ? "#f4f4f3" : "#121212",
    colorMutedForeground: on ? "#a3a5ab" : "#62646a", colorInput: on ? "#0f0f10" : "#ffffff", colorInputForeground: on ? "#f4f4f3" : "#121212", colorNeutral: on ? "#f4f4f3" : "#121212", borderRadius: "10px", fontFamily: 'Geist,"Segoe UI Variable Text","Segoe UI",system-ui,sans-serif' };
  return <ClerkProvider publishableKey={api.key} appearance={{ variables }} telemetry={false}>
    <ClerkLoading><Waiting /></ClerkLoading>
    <ClerkFailed><Unreachable /></ClerkFailed>
    <ClerkLoaded><Session api={api} /></ClerkLoaded>
  </ClerkProvider>;
}

export const mount = (node, api, dark) => createRoot(node).render(<Account api={api} dark={dark} />);
