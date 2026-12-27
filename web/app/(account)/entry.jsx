"use client";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { useAuth, useClerk } from "@clerk/nextjs";
import { AuthForm } from "../../lib/auth.jsx";
import { mark } from "../signed.jsx";

export function Entry({ mode, ready }) { return ready ? <Live mode={mode} /> : <Form clerk={null} mode={mode} />; }

function Form({ clerk, mode }) {
  const router = useRouter();
  return <AuthForm clerk={clerk} web mode={mode} onMode={m => router.push(m === "up" ? "/sign-up" : "/sign-in")} onDone={() => { mark(true); location.assign("/account"); }} />;
}
function Live({ mode }) {
  const { isLoaded, isSignedIn } = useAuth(), clerk = useClerk(), [late, setLate] = useState(false), [was] = useState(() => ({ checked: false }));
  useEffect(() => { if (isLoaded) return; const t = setTimeout(() => setLate(true), 12_000); return () => clearTimeout(t); }, [isLoaded]);
  // Someone who is already signed in has nothing to do here.
  useEffect(() => { if (!isLoaded || was.checked) return; was.checked = true; mark(isSignedIn); if (isSignedIn) location.replace("/account"); }, [isLoaded, isSignedIn, was]);
  if (!isLoaded) return <p role="status">{late ? "The sign-in service can't be reached. Check your connection and reload the page." : "Loading the form."}</p>;
  return <Form clerk={clerk} mode={mode} />;
}
