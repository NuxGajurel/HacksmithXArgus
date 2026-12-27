import "./globals.css";
import { THEME } from "../lib/theme.mjs";
export const metadata = {
  title: "HACKSMITH for Windows",
  description: "Checks your Windows PC for break-ins and viruses, explains what it finds in plain words, and fixes it when you say yes.",
};
export const viewport = { themeColor: [{ media: "(prefers-color-scheme: light)", color: "#ffffff" }, { media: "(prefers-color-scheme: dark)", color: "#0f0f10" }] };
export default function Layout({ children }) { return <html lang="en" suppressHydrationWarning><head><script dangerouslySetInnerHTML={{ __html: THEME }} /></head><body>{children}</body></html>; }
