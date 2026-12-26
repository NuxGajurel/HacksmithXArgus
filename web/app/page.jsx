import { downloadLink } from "../lib/download.mjs";
import { frontendHost } from "../lib/keys.mjs";
import { Header, contact } from "./header.jsx";

const link = downloadLink(process.env), selling = !!frontendHost(process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY);
const FEATURES = [
  ["Checks for break-ins", "Startup programs, remote control, failed sign-ins and unknown programs using the internet."],
  ["Blocks viruses", "A confirmed virus is stopped straight away. ARGUS asks you before deleting it."],
  ["Fixes things for you", "Tick what you want fixed and ARGUS does it. Most changes can be undone."],
  ["Explains itself", "A guide that talks you through what happened, step by step, and shows how sure it is."],
  ["Takes your own words", "Describe what you saw in English, Nepali, Hindi or Finnish."],
  ["Keeps files private", "Scans run on your computer, and your cases stay there."],
];
const STEPS = [["Check", "Press one button. It takes about 20 seconds and only looks."], ["Understand", "ARGUS tells you what it found and what it means."], ["Fix", "Say yes, and ARGUS makes the change and checks again."]];
const CHROME = [["Download it", "Then right-click the file and choose Extract all."], ["Open Extensions", "Type chrome://extensions in Chrome and turn on Developer mode, top right."], ["Add it", "Press Load unpacked and choose the folder you extracted. Keep that folder."]];
const FREE = ["Computer check and quick virus scan", "Block, remove and undo", "Cases and investigations", "Voice commands", "Scam protection for Chrome"];
const PRO = ["Everything in Free", "Full, folder and USB scans", "Automatic scans with alerts", "PDF reports and check history"];
const List = ({ items }) => <ul>{items.map(x => <li key={x}>{x}</li>)}</ul>;
const Download = () => link && <a className="btn main" href={link}>Download for Windows</a>;

export default function Home() {
  return <>
    <Header />
    <main>
      <section className="hero">
        <h1>Find out if someone got into your computer</h1>
        <p>ARGUS checks your Windows PC for break-ins and viruses, tells you what happened in plain words, and fixes it when you say yes.</p>
        <div className="actions"><Download /><a className={link ? "btn" : "btn main"} href="/demo">Open the demo</a></div>
      </section>
      <figure>
        <iframe src="/demo" title="ARGUS, showing the demo case" />
        <figcaption>This is ARGUS running a made-up demo case. Click the robot, or any piece of the story.</figcaption>
      </figure>
      <section id="features">
        <h2>Features</h2>
        <dl>{FEATURES.map(([t, d]) => <div key={t}><dt>{t}</dt><dd>{d}</dd></div>)}</dl>
      </section>
      <section id="how">
        <h2>How it works</h2>
        <ol>{STEPS.map(([t, d]) => <li key={t}><h3>{t}</h3><p>{d}</p></li>)}</ol>
      </section>
      <section id="chrome">
        <h2>Protect Chrome too</h2>
        <div>
          <p className="lead">HACKSMITH is a free extension that runs in the background while you browse. It warns you about scam sites, fake logins, fake human checks, risky wallet requests and fake virus alerts. Pages are checked on your computer.</p>
          <p className="actions"><a className="btn main" href="/hacksmith-chrome.zip" download="HACKSMITH.zip">Download for Chrome</a></p>
          <ol>{CHROME.map(([t, d]) => <li key={t}><h3>{t}</h3><p>{d}</p></li>)}</ol>
        </div>
      </section>
      <section id="pricing">
        <h2>Pricing</h2>
        <div className="plans">
          <div><h3>Free</h3><p>No account needed.</p><List items={FREE} /><Download /></div>
          <div><h3>Pro</h3><p>{selling ? "For automatic protection." : "Coming soon."}</p><List items={PRO} />{selling && <a className="btn" href="/upgrade">See Pro prices</a>}</div>
        </div>
      </section>
      {contact && <section id="contact"><h2>Contact us</h2><p>Questions, or something ARGUS got wrong? <a href={`mailto:${contact}`}>{contact}</a></p></section>}
    </main>
    <footer>ARGUS uses Windows Defender to scan for viruses, so keep Defender on.{link && " The app isn\u2019t signed yet, so Windows may say it comes from an unknown publisher."}</footer>
  </>;
}
