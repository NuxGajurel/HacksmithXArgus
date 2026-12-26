"use client";
import { useEffect, useState } from "react";
import { PricingTable, SignIn, useAuth } from "@clerk/nextjs";

export function Plans() {
  const { isLoaded, isSignedIn } = useAuth(), [late, setLate] = useState(false);
  useEffect(() => { if (isLoaded) return; const t = setTimeout(() => setLate(true), 12_000); return () => clearTimeout(t); }, [isLoaded]);
  if (!isLoaded) return <p role="status">{late ? "The plans couldn't be loaded. Check your connection and reload the page." : "Loading the plans."}</p>;
  if (!isSignedIn) return <><p>Sign in with the same account you use in ARGUS.</p><SignIn routing="hash" forceRedirectUrl="/upgrade" signUpForceRedirectUrl="/upgrade" /></>;
  return <><p>After you pay, go back to ARGUS and press Refresh my plan.</p><PricingTable /></>;
}
