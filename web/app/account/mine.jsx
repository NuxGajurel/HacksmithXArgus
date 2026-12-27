"use client";
import { useEffect, useState } from "react";
import { useClerk, useUser } from "@clerk/nextjs";
import { Profile } from "../../lib/auth.jsx";
import { mark } from "../signed.jsx";

export function Mine() {
  const { isLoaded, isSignedIn, user } = useUser(), clerk = useClerk(), [late, setLate] = useState(false);
  useEffect(() => { if (isLoaded) { mark(isSignedIn); if (!isSignedIn) location.replace("/sign-in"); return; } const t = setTimeout(() => setLate(true), 12_000); return () => clearTimeout(t); }, [isLoaded, isSignedIn]);
  if (!user) return <p role="status">{late ? "Your account couldn't be loaded. Check your connection and reload the page." : "Loading your account."}</p>;
  return <Profile clerk={clerk} user={user} outTo="/sign-in" onPlan={() => location.assign("/upgrade")} />;
}
