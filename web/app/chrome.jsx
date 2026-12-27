"use client";
import { useEffect, useState } from "react";

// Set NEXT_PUBLIC_CHROME_STORE_URL once the extension is in the Chrome Web Store. Until then the button downloads the zip.
const STORE = process.env.NEXT_PUBLIC_CHROME_STORE_URL;

export function AddToChrome() {
  const [supported, setSupported] = useState(true), [started, setStarted] = useState(false), [copied, setCopied] = useState(false);
  useEffect(() => setSupported(/Chrome\//.test(navigator.userAgent) && !/Android|Mobile/.test(navigator.userAgent)), []);
  const copy = () => navigator.clipboard.writeText("chrome://extensions").then(() => setCopied(true), () => {});

  if (!supported) return <p className="chrome-note"><strong>To add it, open this page in Chrome on a computer.</strong></p>;
  if (STORE) return <p className="actions"><a className="btn main" href={STORE}>Add to Chrome</a></p>;
  return <>
    <p className="actions"><a className="btn main" href="/hacksmith-chrome.zip" download="HACKSMITH-Chrome.zip" onClick={() => setStarted(true)}>Add to Chrome</a></p>
    <p className="chrome-note" role="status">{started ? "Downloading HACKSMITH-Chrome.zip. Now follow these three steps." : "Downloads a 4 MB zip, then three short steps."}</p>
    <ol>
      <li><h3>Extract it</h3><p>Right-click HACKSMITH-Chrome.zip in your downloads and choose Extract all. Keep that folder.</p></li>
      <li><h3>Open Extensions</h3><p>Paste chrome://extensions into a new tab and turn on Developer mode, top right.</p><button type="button" className="btn small" onClick={copy}>{copied ? "Copied" : "Copy address"}</button></li>
      <li><h3>Add it</h3><p>Press Load unpacked and choose the folder you extracted.</p></li>
    </ol>
  </>;
}
