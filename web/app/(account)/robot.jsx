"use client";
import { usePathname } from "next/navigation";
import { Robot } from "../../lib/auth.jsx";
export function Guide() { return <Robot say={usePathname().startsWith("/sign-up") ? "Hi, I'm Hacksmith. Let's get you set up." : "Good to see you again."} />; }
