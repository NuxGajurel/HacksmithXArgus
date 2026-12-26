import "./globals.css";
export const metadata = {
  title: "ARGUS for Windows",
  description: "Checks your Windows PC for break-ins and viruses, explains what it finds in plain words, and fixes it when you say yes.",
};
export const viewport = { themeColor: [{ media: "(prefers-color-scheme: light)", color: "#ffffff" }, { media: "(prefers-color-scheme: dark)", color: "#0f0f10" }] };
export default function Layout({ children }) { return <html lang="en"><body>{children}</body></html>; }
