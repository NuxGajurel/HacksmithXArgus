// The printable report. Case text can come from a hostile computer, so every value is escaped and the page runs no scripts.
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const time = s => s ? esc(String(s).slice(0, 16).replace("T", " ")) + " UTC" : "Time not recorded";
const STATE = { alert: "Needs attention", look: "Worth a look", unknown: "Couldn't check", ok: "Clear" };
const word = f => f.sign ? "Reported, not confirmed" : esc(f.verdict[0] + f.verdict.slice(1).toLowerCase());

export function reportHtml(name, trace, acts, now = new Date()) {
  const F = (trace.findings || []).filter(f => f.verdict !== "REJECTED"), no = (trace.findings || []).length - F.length, K = acts.check?.items || [], S = [];
  const bad = K.filter(k => k.state === "alert" || k.state === "look").length;
  if (trace.statement) S.push(`<h2>What was reported</h2><p class="said" dir="auto">${esc(trace.statement)}</p>`);
  if (K.length) S.push(`<h2>Check of the computer</h2><p>${bad ? `${bad} of ${K.length} results need a look.` : "Nothing suspicious was found in what could be checked."} Checked ${time(acts.check.at)}.</p><table><tr><th>Checked</th><th>Result</th><th>Detail</th></tr>${K.map(k => `<tr><td>${esc(k.label)}</td><td>${STATE[k.state] || ""}</td><td>${esc(k.detail)}</td></tr>`).join("")}</table>`);
  if (trace.status === "complete" && !trace.scan) {
    S.push("<h2>Findings</h2>", `<p class="dim">Reviewed by: ${esc(trace.backends?.reviewer || "not recorded")}. Evidence unchanged during the run: ${trace.integrity ? "yes" : "no"}.</p>`, F.length ? F.map(f => `<section><h3>${esc(f.title)}</h3><p class="dim">${word(f)}. ATT&amp;CK ${esc(f.technique)}. ${time(f.when)}</p><p>${esc(f.detail)}</p><p class="dim">Other explanation considered: ${esc(f.alternative)}</p></section>`).join("") : "<p>Nothing suspicious was accepted in the evidence supplied.</p>");
    if (no) S.push(`<p>${no} other ${no === 1 ? "claim was" : "claims were"} rejected because the evidence didn't support ${no === 1 ? "it" : "them"}.</p>`);
  }
  if (trace.not_checked?.length) S.push(`<h2>Not checked</h2><ul>${trace.not_checked.map(x => `<li>${esc(x)}</li>`).join("")}</ul>`);
  if (acts.log?.length) S.push(`<h2>What HACKSMITH did</h2><table>${acts.log.slice(-60).map(e => `<tr><td class="t">${time(e.at)}</td><td>${esc(e.text)}</td></tr>`).join("")}</table>`);
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>${esc(name)}</title><style>
body{font:10.5pt/1.5 "Segoe UI",sans-serif;color:#181715;margin:0}header{border-bottom:3pt solid #f6c500;padding-bottom:10pt}h1{font-size:21pt;margin:0}h2{font-size:13pt;margin:20pt 0 5pt;break-after:avoid}h3{font-size:11pt;margin:10pt 0 0;break-after:avoid}
p{margin:4pt 0}.dim{color:#5c5852}.said{white-space:pre-wrap;background:#f1efeb;padding:8pt 10pt}section{break-inside:avoid}table{border-collapse:collapse;width:100%;margin-top:6pt}th,td{text-align:left;vertical-align:top;padding:5pt 8pt 5pt 0;border-bottom:.5pt solid #c6c2ba;overflow-wrap:anywhere}tr{break-inside:avoid}.t{white-space:nowrap}</style></head>
<body><header><h1>${name === "MY-COMPUTER" ? "Computer check" : "Case " + esc(name)}</h1><p class="dim">Prepared by HACKSMITH, ${time(now.toISOString())}</p></header>${S.join("")}</body></html>`;
}
