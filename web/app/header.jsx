export const contact = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(process.env.CONTACT_EMAIL || "") ? process.env.CONTACT_EMAIL : "";
export function Header() {
  return <header><nav aria-label="Main">
    {/* eslint-disable-next-line @next/next/no-img-element */}
    <a className="logo" href="/" aria-label="ARGUS"><img src="/logo.svg" alt="" width="30" height="30" /></a>
    <a href="/">Home</a><a href="/#features">Features</a><a href="/#pricing">Pricing</a><a href="/#how">How it works</a>{contact && <a href="/#contact">Contact us</a>}
  </nav></header>;
}
