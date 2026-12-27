const $=i=>document.getElementById(i),P=["Triage","Collect","Analyze","Scan","Report"],ORDER=["CONFIRMED","LIKELY","UNCERTAIN","REJECTED"];
const HOME="MY-COMPUTER",desk=window.argusDesktop||null;let view="home",me=desk?await desk.state():{plan:"",features:["deep-scan","pdf-report","history","auto-protect"],settings:{}};
// The case the page is showing: this computer on the first screen, the chosen case everywhere else.
const cur=()=>view==="home"?HOME:$("case").value,owns=f=>me.features.includes(f);
// On the website this page either talks to the HACKSMITH on this computer or, for visitors, plays the recorded demo case.
const web=window.argusWeb?await window.argusWeb:null,demo=!!web?.demo;
let ear=null,told=false,acts={},lastAct="",more=false,seen=null,up=!desk;   // up: the scanner has answered
let sel=null,last="",data={},stage=null,ran=false,talk=null,idle="";
// Evidence is untrusted, so everything is inserted as text, never as HTML.
const el=(t,c,x)=>{const n=document.createElement(t);if(c)n.className=c;if(x!=null)n.textContent=x;return n};
const pick=id=>{sel=sel===id?null:id;stage?.focus(sel);draw();if(sel)document.querySelector(".f[aria-expanded=true]")?.scrollIntoView({block:"nearest"})};
// The 3D part loads on its own, so the buttons never wait for it.
import("/stage.js").then(m=>{stage=m.createStage($("stage"),$("labels"),id=>tell(id),how=>poked(how));draw()}).catch(e=>{console.error(e);$("stage").style.display="none"});

// ---- the guide's script, built from the reviewed findings ----
const file=p=>String(p).split("\\").pop();
const SAY={"T1110":s=>`Someone guessed the password for ${s} and got in.`,"T1059.001":()=>"A disguised script ran through PowerShell.","T1071":s=>`The computer contacted a suspicious address, ${s}.`,
 "T1543.003":s=>`A service called ${s} was installed, so the suspicious program can restart by itself.`,"T1053.005":s=>`A scheduled task called ${s} was added, so the suspicious program can restart by itself.`,
 "T1070.001":()=>"A Windows log was cleared, which hides earlier activity.","T1070.006":s=>`The dates on ${file(s)} were changed to make it look old.`};
const chain=()=>{const F=data.findings||[],kept=F.filter(f=>["CONFIRMED","LIKELY"].includes(f.verdict)).sort((a,b)=>!a.when-!b.when||(a.when||"").localeCompare(b.when||""));
 return[...kept,...F.filter(f=>f.verdict==="UNCERTAIN")].slice(0,8)};
// The computer checks as things standing around the robot.
const THINGS=[["Virus protection","shield","Virus protection"],["Recent viruses","bug","Viruses"],["Remote control","remote","Remote control"],["Failed sign-ins to this computer","key","Sign-ins"],["Programs that start by themselves","gear","Startup"],["Unknown programs using the internet","globe","Internet"],["Website redirects","sign","Redirects"]];
const around=()=>THINGS.map(([label,model,name])=>{const k=acts.check?.items.find(k=>k.label===label);return{id:"check:"+label,model,name,state:k?.state||"idle",said:MARK[k?.state]||""}});
const lit=id=>document.querySelectorAll(".chk").forEach(c=>c.classList.toggle("lit",!!id&&c.dataset.k===id));
const plain=()=>data.scan||data.findings?.length&&data.findings.every(f=>f.sign);
function script(){const F=data.findings||[],n=v=>F.filter(f=>f.verdict===v).length,L=[];
 if(plain()){const K=acts.check?.items;
  if(acts.busy?.includes("check"))return[["I'm checking this computer now."]];
  if(!K)return[["Press Check this computer and I'll look for signs of a break-in."]];
  return checked()}
 L.push([F.length?`I checked ${F.length} possible ${F.length===1?"finding":"findings"} in ${data.case}. ${n("CONFIRMED")} confirmed, ${n("LIKELY")} likely.`:`I found nothing suspicious in the evidence supplied for ${data.case}.`]);
 for(const f of chain()){const base=(SAY[f.technique]||(()=>f.title+"."))(f.subject||"");
  L.push([f.sign?`You reported this: ${f.title.toLowerCase()}. ${f.detail}`:f.verdict==="UNCERTAIN"?(f.technique==="T1041"?"I can't prove that data was stolen. The evidence doesn't show how much was sent.":`I couldn't settle this one: ${f.title}.`):f.verdict==="LIKELY"?base+" That is likely, not certain.":base,f.id])}
 if(n("REJECTED"))L.push([`I rejected ${n("REJECTED")} ${n("REJECTED")===1?"claim":"claims"} that the evidence didn't support.`]);
 if(data.not_checked?.length)L.push([`${data.not_checked.length} checks had no input, so they are still open.`]);
 if(data.plan?.length)L.push([`There are ${data.plan.length} steps to fix this. Select Explain the fix and I'll take you through them.`]);
 return L}
function checked(){const K=acts.check.items,bad=K.filter(k=>["alert","look"].includes(k.state)),un=K.filter(k=>k.state==="unknown").length,L=[[`I checked this computer. ${bad.length?`${bad.length} of ${K.length} results need a look.`:"I found nothing suspicious in what I could check."}`]];
 for(const k of bad)L.push([`${k.label}. ${k.detail}`,"check:"+k.label]);if(un)L.push([`I couldn't check ${un} ${un===1?"thing":"things"}.`]);const n=offers().length;L.push([n?`I can fix ${n===1?"this":"these"} for you. Press Fix it for me, and choose what to change.`:acts.busy?.includes("scan")?"The virus scan is still running. I'll tell you when it finishes.":"I can scan for viruses now, or keep watching this computer. Just press the button."]);return L}
const fixScript=()=>(data.plan||[]).map((p,i)=>[`Step ${i+1}, ${p.stage.toLowerCase()}. ${p.action}`,null,i]);
const synth=window.speechSynthesis;let voice=localStorage.getItem("argus-voice")!=="off";
const spoken=t=>t.replace(/\bHACKSMITH\b/g,"Hacksmith").replace(/\d+(\.\d+){3}/g,m=>m.replace(/\./g," dot ")).replace(/\.exe\b/gi," dot E X E").replace(/_/g," ").replace(/\\/g," ");
const wait=ms=>new Promise(r=>{const id=setTimeout(r,ms);if(talk)talk.skip=()=>{clearTimeout(id);r()}});
// The caption, the pointing and the mouth all wait for the voice to really start, then follow it word by word.
function utter(t,begin){const words=t.split(/\s+/),spans=words.map(w=>el("span","w said",w));
 const show=()=>{$("cap").replaceChildren(el("span"));$("cap").firstChild.append(...spans.flatMap(s=>[s," "]));begin()};
 const silent=()=>{show();return wait(Math.max(2400,t.length*62))};
 if(!voice||!synth||!synth.getVoices().length)return silent();
 return new Promise(done=>{let state=0,at=[],said="";for(const w of words){at.push(said.length);said+=spoken(w).trim()+" "}
  const u=new SpeechSynthesisUtterance(said),vs=synth.getVoices().filter(v=>/^en/i.test(v.lang)),local=vs.filter(v=>v.localService),pool=local.length?local:vs;
  u.voice=pool.find(v=>/natural|aria|jenny|zira|samantha/i.test(v.name))||pool[0]||null;u.lang=u.voice?.lang||"en-US";
  const end=()=>{if(state<2){state=2;clearTimeout(late);clearTimeout(guard);spans.forEach(s=>{s.className="w said"});done()}};
  const giveUp=()=>{if(state===0){state=1;clearTimeout(late);silent().then(end)}else end()};
  const late=setTimeout(()=>{synth.cancel();giveUp()},6000);let guard;
  u.onstart=()=>{if(state)return;state=1;clearTimeout(late);guard=setTimeout(()=>{synth.cancel();end()},said.length*130+4000);show()};
  u.onboundary=e=>{if(state!==1||e.name==="sentence")return;let k=at.findLastIndex(a=>a<=e.charIndex);spans.forEach((s,i)=>{s.className="w"+(i<=k?" said":"")+(i===k?" cur":"")})};
  u.onend=end;u.onerror=()=>{if(talk)giveUp();else end()};
  if(talk){talk.skip=end;talk.u=u}synth.speak(u)})}
function stop(){if(!talk)return;const k=talk;talk=null;synth?.cancel();k.skip?.();stage?.talk(false);stage?.focus(sel);lit(null);now=null;mark();buttons();$("cap").textContent=idle}
async function play(lines){stop();const me=talk={};buttons();
 for(const[t,id,step]of lines){await utter(t,()=>{if(talk!==me)return;stage?.focus(id||null);lit(id);stage?.talk(true);now=step??null;mark()});if(talk!==me)return;stage?.talk(false);await wait(300);if(talk!==me)return}
 stop()}
const explain=()=>play(script());
// Clicking a model or its label: the robot points at it and says what it means.
function tell(id){if(id.startsWith("check:")){const l=id.slice(6),k=acts.check?.items.find(k=>k.label===l);return play([[k?`${l}. ${k.detail}${k.fixes.length?" I can fix this for you.":""}`:demo?GET:`${l}. I haven't looked at this yet. Press Check this computer.`,id]])}
 stop();sel=sel===id?null:id;draw();stage?.focus(sel);const l=sel&&script().find(x=>x[1]===id);if(l)play([l])}
let hellos=0;function poked(how){if(ear||talk&&how!=="dizzy")return;const K=acts.check?.items,n=offers().length,B=acts.busy||[],L=[];
 if(how==="dizzy")return play([["Whoa. Give me a second, I'm dizzy."]]);
 if(how==="woke")return play([["I'm awake. What do you need?"]]);
 if(["scan","fullscan","folder"].some(k=>B.includes(k)))L.push("I'm still scanning for viruses. I'll tell you when it's done.");
 else if(view==="home"&&!demo)L.push(!K?"Hi, I'm HACKSMITH. Press Check this computer and I'll take a look.":n?`Hi. I can fix ${n===1?"one thing":n+" things"} here. Press Fix it for me and choose.`:"Hi. There is nothing for me to fix from the last check.");
 else if(data.status==="complete"&&chain().length)L.push("Hi. Click any piece of the story and I'll tell you what it means.");
 else L.push("Hi, I'm HACKSMITH. I look into break-ins.");
 L.push("You can talk to me. Press Speak a command, then say help.","If I'm in the way, say stop. If you want a show, say dance.");play([[L[hellos++%L.length]]])}
$("hi").onclick=()=>stage?.poke();
const feel=()=>{const B=acts.busy||[],K=acts.check?.items||[];return ear?"listen":B.length||data.status==="running"?"scan":view!=="home"||!K.length?"":K.some(k=>k.state==="alert")?"alert":K.some(k=>k.state==="look")?"":"happy"};
setInterval(()=>stage?.mood(feel()),200);
let now=null;const mark=()=>document.querySelectorAll(".step").forEach((s,i)=>{s.classList.toggle("cur",i===now);if(i===now)s.scrollIntoView({block:"nearest"})});
function buttons(){$("say").textContent=talk?"Stop":view==="home"?"Explain the results":"Explain this case";$("say").hidden=view==="home"&&!talk&&!acts.check;$("say").disabled=!talk&&data.status!=="complete"}
$("say").onclick=()=>talk?stop():explain();
const showVoice=()=>{$("voice").textContent=voice?"Voice on":"Voice off";$("voice").setAttribute("aria-pressed",voice)};showVoice();synth?.getVoices();
$("voice").onclick=()=>{voice=!voice;localStorage.setItem("argus-voice",voice?"on":"off");showVoice();if(!voice)synth?.cancel()};
addEventListener("pagehide",()=>synth?.cancel());

function entry(e){const d=el("div");d.append(el("div","dim mono",`${e.id}  ${e.ts.slice(11,19)} UTC  ${e.kind}.${e.name}`),el("div","",e.summary));
 if(e.work_order?.length)d.append(el("div","dim","Work order: "+e.work_order.join(", ")));
 if(e.records?.length){const x=el("details");x.append(el("summary","",`Show ${e.records.length} ${e.records.length===1?"record":"records"}`),el("pre","",JSON.stringify(e.records,null,2)));d.append(x)}return d}
function draw(){const E=data.entries||[],F=data.findings||[],busy=data.status==="running",done=data.status==="complete",at=P.indexOf(data.phase),B=data.backends;
 $("phases").replaceChildren(...P.map((p,i)=>el("li",done||i<at?"done":i===at?"now":"",p)));
 $("run").disabled=busy;$("rep").disabled=!done;$("copy").disabled=!done;$("pdf").disabled=!done&&owns("pdf-report");buttons();
 $("status").textContent=!E.length?"Not run yet":busy?"Investigating: "+data.phase:done?`Complete, ${E.length} steps, evidence unchanged`:"Run failed: see the audit trail";
 $("brain").textContent=B?.director?`${demo?"This is a recorded run of the demo case. ":""}Director: ${B.director}. Reviewer: ${B.reviewer}.`:"";
 idle=!E.length&&view!=="home"?"I'm HACKSMITH. Run the investigation and I'll explain what I find.":acts.busy?.includes("check")?"I'm checking this computer now.":busy?E.at(-1).summary:view==="home"?acts.check?"Click anything around me and I'll tell you about it. Drag to spin.":"I'm HACKSMITH. I can check this computer for break-ins and viruses, and fix what I find.":done?"The investigation is finished. I can walk you through it.":"The run stopped early. The audit trail shows why.";
 if(!talk&&!ear)$("cap").textContent=idle;
 const F3=chain();if(view==='home'||!F3.length&&acts.check)stage?.show(around(),true);else stage?.show(F3);$("act").style.order=view==="cases"&&!plain()?1:0;
 const S=[],list=(title,note,items)=>{if(!items?.length)return;const o=el("ol");o.append(...items);S.push(el("h2","",title));if(note)S.push(el("p","dim",note));S.push(o)};
 if(done){if(data.statement||data.reply){S.push(el("h2","","What you told me"));if(data.statement){const q=el("p","said-by",data.statement);q.dir="auto";S.push(q)}if(data.reply){const r=el("p","",data.reply);r.dir="auto";S.push(r)}}
  const only=!data.scan&&plain(),top=S.length;list(only?"What it can mean":"What happened","",data.story?.map(s=>{const l=el("li","",s.what),f=data.findings.find(f=>f.id===s.finding);if(f?.sign)l.append(el("div","",f.detail));l.append(el("div","dim",`${s.when?s.when.replace("T"," ").replace("Z"," UTC"):"Time not recorded"}, ${s.verdict==="REPORTED"?"reported by you":s.verdict.toLowerCase()}`));return l}));
  if(data.plan?.length)S.push(...fix(data.plan));
  if(only){const d=el("details"),s=el("summary","","What only you can do, and why");d.open=more;d.ontoggle=()=>{more=d.open};d.append(s,...S.splice(top));S.push(d)}
  list("Not checked","These checks had no input, so they say nothing either way.",data.not_checked?.map(x=>el("li","",x)))}
 if(!S.length)S.push(el("h2","","What happened"),el("p","dim",busy?"The answer appears here when the review is finished.":data.scan?"This case is a scan of this computer. The results are above.":done?"Nothing suspicious was accepted in the evidence supplied.":"Run the investigation to get the answer."));
 $("solve").replaceChildren(...S);
 $("findings").replaceChildren(...(F.length?[...F].sort((a,b)=>ORDER.indexOf(a.verdict)-ORDER.indexOf(b.verdict)||b.confidence-a.confidence).map(f=>{const w=el("div","fw"),b=el("button","f"),open=f.id===sel;b.setAttribute("aria-expanded",open);
  const v=el("span","v",f.sign?"Reported by you, not confirmed":`${f.verdict[0]+f.verdict.slice(1).toLowerCase()}, score ${f.confidence}`);v.style.color=`var(--${f.verdict})`;b.append(v,el("span","dim",`  ${f.id}`),el("b","",f.title),el("div","",f.detail));b.onclick=()=>{stop();pick(f.id)};w.append(b);
  if(open){const x=el("div","ev");x.append(el("div","","Reviewer: "+f.reason),el("div","dim","Innocent explanation considered: "+f.alternative),el("div","dim","ATT&CK technique "+f.technique),...f.cites.map(c=>E.find(e=>e.id===c)).filter(Boolean).map(entry));w.append(x)}return w}):[el("p","dim",busy?"Findings appear here once the reviewer has challenged them.":"No findings yet.")]));
 const opened=new Set([...$("trace").querySelectorAll("details[open]")].map(d=>d.dataset.id));
 $("trace").replaceChildren(...E.map(e=>{const d=entry(e);d.className="e";const x=d.querySelector("details");if(x){x.dataset.id=e.id;x.open=opened.has(e.id)}return d}))}
function command(label,text){const w=el("div"),r=el("div","cmd"),b=el("button","","Copy");b.setAttribute("aria-label",`Copy: ${label}`);
 b.onclick=async()=>{try{await navigator.clipboard.writeText(text);b.textContent="Copied"}catch{b.textContent="Select and copy"}setTimeout(()=>{b.textContent="Copy"},1600)};
 r.append(el("pre","",text),b);w.append(el("div","dim",label),r);return w}
function fix(plan){const n=plan.filter(p=>p.done).length,opened=new Set([...document.querySelectorAll(".step details[open]")].map(d=>d.dataset.a)),head=el("div","head"),b=el("button","","Explain the fix"),o=el("ol","steps");
 b.onclick=()=>play(fixScript());head.append(el("h2","","How to fix it"),b);
 o.append(...plan.map((p,i)=>{const l=el("li","step"+(p.done?" done":"")+(i===now?" cur":"")),lab=el("label"),c=el("input"),t=el("span");c.type="checkbox";c.checked=!!p.done;
  c.onchange=async()=>{c.disabled=true;const r=await fetch("/api/step?case="+encodeURIComponent(cur()),{method:"POST",headers:{"X-Argus":"1"},body:JSON.stringify({action:p.action,done:c.checked})}).catch(()=>null);if(!r?.ok){c.checked=!c.checked;c.disabled=false;$("status").textContent="That step could not be saved. Try again."}else poll()};
  t.append(el("b","",`${i+1}. ${p.stage}: `),p.action);lab.append(c,t);l.append(lab,el("div","dim",`Because of ${p.findings.join(", ")}${p.done?`. Marked done ${p.done.slice(0,16).replace("T"," ")} UTC`:""}`));
  if(p.how||p.check||p.note){const d=el("details");d.dataset.a=p.action;d.open=opened.has(p.action);d.append(el("summary","","How to do it"));if(p.note)d.append(el("p","dim",p.note));if(p.how)d.append(command("Run in PowerShell as administrator on the affected computer",p.how));if(p.check)d.append(command("Check that it worked",p.check));l.append(d)}
  return l}));
 return[head,el("p","dim",n===plan.length?"Every step is marked done. Investigate fresh evidence to confirm the fix worked.":`${n} of ${plan.length} steps marked done. ${plan.some(p=>p.how)?"Get approval first: HACKSMITH advises but doesn't run these commands.":"Do them in order, and tick each one off."}`),o]}
// ---- what HACKSMITH does itself ----
const GET="I can't see inside your computer from a website. Get HACKSMITH for Windows and I'll check it there.";
const act=(kind,ids)=>demo?(play([[GET]]),setTimeout(drawAct),new Promise(()=>{})):fetch("/api/act?case="+encodeURIComponent(cur()),{method:"POST",headers:{"X-Argus":"1"},body:JSON.stringify({kind,ids})}).then(r=>r.ok,()=>false).then(ok=>{lastAct="";if(!ok)$("status").textContent="That couldn't be started. Try again.";return pollAct()});
const offers=()=>(acts.check?.items||[]).flatMap(k=>k.fixes.map(f=>({...f,state:k.state})));
function askFix(only){const L=offers().filter(f=>!only||only.includes(f.id));$("fixl").replaceChildren(...L.map(f=>{const l=el("label"),c=el("input"),t=el("span","",f.label);c.type="checkbox";c.value=f.id;c.checked=!!only||f.state==="alert";t.append(el("div","dim",[f.state==="look"?"Only fix this if you don't recognise it":"",f.undo?"Can be undone":"Can't be undone",f.admin?"Windows asks for permission":""].filter(Boolean).join(". ")+"."));l.append(c,t);return l}));
 const count=()=>{const on=L.filter(f=>[...$("fixl").querySelectorAll(":checked")].some(c=>c.value===f.id));$("fixgo").disabled=!on.length;$("fixn").textContent=on.some(f=>f.admin)?"Windows will show a permission window for PowerShell. Choose Yes to let HACKSMITH make the change.":""};$("fixl").onchange=count;count();$("fixd").showModal()}
$("fixc").onclick=()=>$("fixd").close();$("fixf").onsubmit=e=>{e.preventDefault();const ids=[...$("fixl").querySelectorAll(":checked")].map(c=>c.value);$("fixd").close();stop();act("fix",ids)};
let dels=[];function askDelete(L){if(!L.length||document.querySelector("dialog[open]"))return;dels=L.map(f=>f.id);$("dell").replaceChildren(...L.map(f=>{const p=el("p","said-by",f.args.path);p.style.margin="0 0 8px";return p}));$("deld").showModal()}
$("delc").onclick=()=>$("deld").close();$("delf").onsubmit=e=>{e.preventDefault();$("deld").close();stop();act("delete",dels)};
const locked=A=>(A.fixed||[]).filter(f=>f.kind==="quarantine");
const MARK={alert:"Needs attention",look:"Worth a look",unknown:"Couldn't check",ok:"Clear"};
function drawAct(){const A=acts,B=A.busy||[],home=view==="home",R=home?[]:[el("h2","","This computer")],row=home?$("do"):el("div","row"),tools=el("div","card"),tool=(t,d,label,f,off)=>{const w=el("div","set"),x=el("div"),b=el("button","",label);b.disabled=!!off||!up;b.onclick=()=>{b.disabled=true;f()};x.append(el("b","",t),el("p","dim",d));w.append(x,b);tools.append(w)},btn=(t,k,off,c)=>{const b=el("button",c||"",t);b.disabled=!!off||!up;b.onclick=()=>{b.disabled=true;act(k)};row.append(b)};if(home)row.replaceChildren();
 const O=offers(),working=["fix","undo","delete"].some(k=>B.includes(k));if(O.length||working){const b=el("button","main",working?"Fixing…":`Fix it for me (${O.length})`);b.disabled=working;b.onclick=()=>askFix();row.append(b)}
 btn(B.includes("check")?"Checking this computer…":A.check?"Check again":"Check this computer","check",B.includes("check"),A.check?"":"main");
 const scan=["scan","fullscan","folder"].some(k=>B.includes(k));btn(scan?"Scanning for viruses…":"Scan for viruses","scan",scan,A.check&&!O.length&&!working?"main":"");if(!home)btn(A.watching?"Stop watching":"Keep watching","watch");
 if(home){tool("Keep watching",A.watching?"I'm watching every minute for new accounts, startup programs, scheduled tasks and remote control.":"Checks every minute for new accounts, startup programs and remote control.",A.watching?"Stop":"Start",()=>act("watch"));
  if(desk){const pro=(t,d,label,f)=>{const mine=owns("deep-scan");tool(t,d+(mine?"":" Part of Pro."),mine?label:"See Pro",mine?f:()=>go("plan"),mine&&scan)};
   pro("Full scan","Every file on this computer. It can take hours.","Start",()=>act("fullscan"));pro("Scan a folder","Or a USB drive you just plugged in.","Choose",async()=>{const r=await desk.folderScan(cur());if(r==="busy")play([["Another scan is running. Wait for it to finish."]]);lastAct="";pollAct()})}}
 if(home&&(desk||web))tool("Protect Chrome","A free extension that runs in the background and warns you about scam sites, fake logins and fake virus alerts.","Get it",()=>{if(desk)desk.extension();else open("/#chrome","_top");setTimeout(drawAct)});
 if(view!=="home"&&!demo){const p=el("a","btn","Download case file");p.href="/api/pack?case="+encodeURIComponent(cur());p.download=cur()+"-case-file.zip";row.append(p)}
 if(!home)R.push(el("p","dim",A.watching?"I'm watching every minute for new accounts, startup programs, scheduled tasks and remote control.":"Checking only looks. Nothing changes until you say so, except that confirmed viruses are blocked."),row);
 if(A.check){const g=el("div","card"),line=k=>{const c=el("div","chk "+k.state),d=el("div");c.dataset.k="check:"+k.label;c.onpointerenter=()=>stage?.hold(c.dataset.k);c.onpointerleave=()=>stage?.hold(null);d.append(el("b","",k.label),k.detail);c.append(el("span","",MARK[k.state]),d);
   if(k.fixes.length){const b=el("button","","Fix this");b.disabled=working;b.onclick=()=>askFix(k.fixes.map(f=>f.id));c.append(b)}
   if(k.label==="Recent viruses"&&["alert","look"].includes(k.state)){const a=el("a","","See them in Windows Security");a.href="windowsdefender://threat";a.style.display="block";d.append(a)}return c},fine=A.check.items.filter(k=>k.state==="ok"&&!k.fixes.length);
  g.append(...A.check.items.filter(k=>!fine.includes(k)).map(line));
  if(fine.length){const d=el("details","fine"),u=el("summary","",`${fine.length} ${fine.length===1?"check is":"checks are"} clear. `);u.append(el("span","",fine.map(k=>k.label).join(", ")));d.open=clear;d.ontoggle=()=>{clear=d.open};d.append(u,...fine.map(line));g.append(d)}
  if(home)R.push(el("h2","","Results"));R.push(g)}
 if(home&&tale?.status==="complete"&&tale.case===A.story)R.push(...telling());
 if(home)R.push(el("h2","","More protection"),tools);
 if((data.findings||[]).some(f=>["login","code","shared","locked","sent"].includes(f.sign))){const r=el("div","row");R.push(el("h2","","Secure your account"));
  const pw=el("button","","Copy a strong new password");pw.onclick=async()=>{const A="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789",r=crypto.getRandomValues(new Uint32Array(20)),p=[...r].map((x,i)=>(i&&i%5===0?"-":"")+A[x%A.length]).join("");try{await navigator.clipboard.writeText(p);pw.textContent="Copied. Paste it on the account page"}catch{pw.textContent="Couldn't copy"}setTimeout(()=>{pw.textContent="Copy a strong new password"},4000)};
  for(const[n,h]of[["Google","https://myaccount.google.com/device-activity"],["Microsoft","https://account.live.com/Activity"],["Facebook","https://accountscenter.facebook.com/password_and_security"],["Apple","https://account.apple.com"]]){const a=el("a","btn",n);a.href=h;a.target="_blank";a.rel="noopener noreferrer";r.append(a)}r.prepend(pw);R.push(el("p","dim","HACKSMITH can't sign in to your account, so this part needs you: copy a password, open your account, change it and sign out other devices."),r)}
 if(A.fixed?.length){const g=el("div","card");R.push(el("h2","","Fixed by HACKSMITH"),g);for(const f of A.fixed){const w=el("div","undo");w.append(el("span","",f.label));if(f.kind==="quarantine"){const x=el("button","","Delete");x.style.marginLeft="auto";x.disabled=working;x.onclick=()=>askDelete([f]);w.append(x)}if(f.undo){const b=el("button","",f.kind==="quarantine"?"Put back":"Undo");b.disabled=working;b.onclick=()=>{b.disabled=true;act("undo",[f.id])};w.append(b)}g.append(w)}}
 if(A.log?.length){const u=el("ul");u.append(...A.log.slice(-6).reverse().map(e=>el("li",e.alert?"alert":"",`${new Date(e.at).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})}  ${e.text}`)));R.push(el("h2","","What HACKSMITH has done"),u)}
 $("act").replaceChildren(...R);hero()}
let clear=false,tale=null;
// The investigation of this computer's own records, told on the first screen. The full evidence is one click away.
async function loadTale(){const c=acts.story;if(view!=="home"||tale?.case===c||!c&&!tale)return;tale=c?await fetch("/api/trace?case="+encodeURIComponent(c)).then(r=>r.ok?r.json():null).catch(()=>null):null;drawAct()}
function openCase(c){if(![...$("case").options].some(o=>o.value===c))$("case").append(el("option","",c));go("cases",true);$("case").value=c;$("case").onchange()}
function telling(){const F=tale.findings||[],N=tale.live?.seen||{},g=el("div","card tale"),told=(tale.story||[]).map(s=>({s,f:F.find(f=>f.id===s.finding)})),un=F.filter(f=>f.verdict==="UNCERTAIN"),row=(when,title,text,v,name)=>{const c=el("div","chk "+v),d=el("div");d.append(el("b","",title));if(text)d.append(text);if(when)d.append(el("div","dim",when));c.append(el("span","",name),d);return c};
 const time=w=>w?new Date(w).toLocaleString([],{day:"numeric",month:"short",hour:"2-digit",minute:"2-digit"}):"";
 g.append(...told.map(({s,f})=>row(time(s.when),s.what,f.detail,f.technique?"alert":"look",f.technique?"Likely":"Caught")),...un.map(f=>row(time(f.when),f.title,f.reason,"unknown","Not proven")));
 const miss=tale.not_checked||[];if(miss.length){const d=el("details","fine"),u=el("ul");u.append(...miss.map(x=>el("li","",x)));d.append(el("summary","",`What I couldn't see (${miss.length})`),u);g.append(d)}
 const b=el("button","","See the evidence"),r=el("div","row");b.onclick=()=>openCase(tale.case);r.append(b);
 return[el("h2","","What happened on this computer"),el("p","dim",`${told.some(x=>x.f.technique)?"I found signs of a break-in.":"I found no signs of a break-in, but that doesn't prove nothing happened."} I looked at ${N.programs} running programs, ${N.connections} connections, ${N.autostart} ${N.autostart===1?"thing that starts by itself":"things that start by themselves"}, and ${N.days} days of Windows records.`),g,r]}
async function pollAct(){const c=cur();try{const r=await fetch("/api/act?case="+encodeURIComponent(c));if(!r.ok)return;up=true;const t=await r.text(),key=c+t+(data.findings||[]).length;if(c!==cur()||key===lastAct)return;
 if(view!=="home"&&view!=="cases")return;const old=acts,same=seen===c;lastAct=key;seen=c;acts=JSON.parse(t);drawAct();draw();loadTale();if(!same)return;
 {const had=new Set(locked(old).map(f=>f.id));askDelete(locked(acts).filter(f=>!had.has(f.id)))}
 const news=acts.log.slice(old.log?.length||0).filter(e=>e.alert||e.say);
 if(news.length)play(news.map(e=>[e.text]));else if(acts.check&&acts.check.at!==old.check?.at){told=true;play(checked())}}catch{}}
async function poll(){if(view!=="home"&&view!=="cases")return;const c=cur();if(c===HOME){if(data.case!==HOME){data={case:HOME,scan:true,status:"complete",findings:[]};last="";draw()}return}try{const t=await(await fetch("/api/trace?case="+encodeURIComponent(c))).text();if(c!==cur()||t===last)return;last=t;data=JSON.parse(t);draw();
 if(data.status==="running")ran=true;else if(ran){ran=false;if(data.status==="complete"&&!(plain()&&(told||acts.busy?.includes("check"))))explain()}}catch(e){last="";$("status").textContent="Cannot reach the HACKSMITH server"}}
const reset=()=>{stop();told=false;acts={};lastAct="";seen=null;drawAct();sel=null;ran=false;last="";stage?.focus(null)};
async function run(){reset();$("run").disabled=true;await fetch("/api/run?case="+encodeURIComponent(cur()),{method:"POST",headers:{"X-Argus":"1"}}).catch(()=>{});last="";setTimeout(poll,250)}
$("run").onclick=run;$("case").onchange=()=>{reset();poll()};
$("rep").onclick=async()=>{$("md").textContent=await(await fetch("/api/report?case="+encodeURIComponent(cur()))).text();$("dlg").showModal()};
$("copy").onclick=async()=>{const F=data.findings||[],lines=[`HACKSMITH case: ${cur()}`,`Status: ${data.status==="complete"?"Complete":"Not complete"}`, "", "Findings"];
 if(!F.length)lines.push("No findings.");
 else for(const f of F)lines.push(`- ${f.verdict}: ${f.title}${f.detail?` — ${f.detail}`:""}`);
 if(data.not_checked?.length){lines.push("", "Not checked");for(const x of data.not_checked)lines.push(`- ${x}`)}
 if(data.plan?.length){lines.push("", "Fix steps");for(const p of data.plan)lines.push(`- ${p.stage}: ${p.action}${p.done?" (done)":""}`)}
 try{await navigator.clipboard.writeText(lines.join("\n"));$("copy").textContent="Copied";setTimeout(()=>{$("copy").textContent="Copy summary"},1600)}catch{$("status").textContent="Clipboard access was blocked. Open report to select the text."}};
$("close").onclick=()=>$("dlg").close();// ---- describe it in your own words: suggestions are ticked while typing, the person has the last say ----
let LANG={};const touched=new Set();
const ticked=()=>[...$("signs").querySelectorAll(":checked")].map(c=>c.value);
function speak(){const L=LANG[$("lang").value];if(!L)return;const on=ticked();
 for(const k of["ask","secret","tick","none","when"])$("l-"+k).textContent=L[k];$("tell").placeholder=L.hint;$("go").textContent=L.go;$("upf").lang=$("lang").value;
 $("signs").replaceChildren(...Object.entries(L.signs).map(([k,t])=>{const l=el("label"),c=el("input");c.type="checkbox";c.value=k;c.checked=on.includes(k)&&(touched.size>0||!!$("tell").value);c.onchange=()=>{touched.add(k);$("l-none").hidden=true};l.append(c,el("span","",t));return l}))}
fetch("/api/signs").then(r=>r.ok?r.json():{}).catch(()=>({})).then(d=>{LANG=d;$("lang").append(...Object.entries(LANG).map(([k,L])=>{const o=el("option","",L.name);o.value=k;return o}));
{const want=localStorage.getItem("argus-lang")||(navigator.languages||[]).map(l=>l.slice(0,2)).find(l=>LANG[l]);if(LANG[want])$("lang").value=want}
speak()});$("lang").onchange=()=>{localStorage.setItem("argus-lang",$("lang").value);speak()};
let typing;$("tell").oninput=()=>{clearTimeout(typing);typing=setTimeout(async()=>{const text=$("tell").value;
 const found=text.trim()?await fetch("/api/spot",{method:"POST",headers:{"X-Argus":"1"},body:text}).then(r=>r.json()).catch(()=>[]):[];if(text!==$("tell").value)return;
 $("signs").querySelectorAll("input").forEach(c=>{if(!touched.has(c.value))c.checked=found.includes(c.value)});$("l-none").hidden=!(text.trim().length>14&&!ticked().length)},350)};
// ---- voice commands: press, speak one command, and it runs. Changes to the computer still need a click. ----
const say=t=>play([[t]]);
const DO=[
 [/\b(don'?t|do not|never ?mind|cancel)\b|रद्द|peruuta|älä/,()=>say("Okay, I won't do anything.")],
 [/^(hello|hi|hey|good (morning|evening))\b|नमस्ते|^(moi|hei|terve)\b/,()=>{stage?.act("wave");say("Hello. What should I look at?")}],[/\bdance\b|नाच|tanssi/,()=>{stage?.act("dance");say("This is my best move.")}],
 [/\b(help|commands?|what can (i|you))\b|मद्दत|मदद|सहायता|\bapua\b|\bohje/,()=>say("You can say: check this computer, scan for viruses, fix it, delete it, keep watching, stop watching, explain, explain the fix, new case, open case, run investigation, open report, copy summary, download case file, or dark theme.")],
 [/stop (watch|monitor)|निगरानी (रोक|बन्द|बंद)|lopeta (seuranta|valvonta)/,()=>acts.watching?act("watch").then(()=>say("I stopped watching.")):say("I'm not watching at the moment.")],
 [/watch|monitor|निगरानी|seuraa|valvo/,()=>acts.watching?say("I'm already watching this computer."):act("watch").then(()=>say("I'm watching this computer now."))],
 [/(new|add|create|file|report|start)( a| another)?( new)? (case|incident|attack)|नयाँ केस|नया केस|uusi tapaus/,()=>$("new").click()],
 [/delete|remove|erase|मेटाउ|हटाउ|हटाओ|मिटा|डिलीट|poista/,()=>{const L=locked(acts);L.length?askDelete(L):offers().length?askFix():say("There is no blocked file to delete.")}],
 [/\b(block|quarantine)\b|ब्लक|ब्लॉक|\bestä\b/,()=>offers().length?askFix():say(acts.check?"I have nothing to block right now.":"I need to look first. Say: check this computer.")],
 [/undo|put.*back|restore/,()=>{const u=document.querySelector(".undo");u?.scrollIntoView({block:"center"});say(u?"Here are the changes I made. Press Undo next to the one you want back.":"There is nothing to undo.")}],
 [/(explain|tell|how).*(fix|steps|repair)/,()=>data.plan?.length?play(fixScript()):say("There are no steps for this case yet.")],
 [/\b(fix|repair|solve|clean)\b|ठीक|मर्मत|korjaa/,()=>offers().length?askFix():say(acts.check?"I have nothing to fix right now.":"I need to look first. Say: check this computer.")],
 [/virus|scan|भाइरस|वायरस|स्क्यान|स्कैन|skannaa/,()=>act("scan").then(()=>say("I'm scanning for viruses. This can take a few minutes."))],
 [/(check|inspect|test|look at).*(computer|pc|laptop|machine|again|it)|^check$|कम्प्युटर|कंप्यूटर|कम्प्यूटर|जाँच|जांच|tarkista/,()=>act("check").then(()=>say("I'm checking this computer now."))],
 [/download|save|डाउनलोड|lataa/,()=>{$("act").querySelector("a[download]")?.click();say("Here is the case file.")}],
 [/report|रिपोर्ट|raportti/,()=>view==="home"?say("Open a case first. Say: open case, and its number."):$("rep").disabled?say("The report isn't ready yet."):$("rep").click()],
 [/copy.*(summary|findings)|copy.*case/,()=>view==="home"?say("Open a case first. Say: open case, and its number."):$("copy").disabled?say("The case hasn't finished yet."):$("copy").click()],
 [/(run|start|begin).*investigat|^investigate|tutki/,()=>view==="home"?say("Open a case first. Say: open case, and its number."):$("run").disabled?say("An investigation is already running."):run()],
 [/dark|अँध्यारो|अंधेरा|डार्क|tumma/,()=>setTheme("dark")],[/light|bright|उज्यालो|लाइट|vaalea/,()=>setTheme("light")],
 [/\b(mute|quiet|silent|silence)\b|voice off/,()=>{if(voice)$("voice").click();$("cap").textContent="Voice is off."}],[/voice on|unmute/,()=>{if(!voice)$("voice").click();say("Voice is on.")}],
 [/explain|tell me|what happened|walk me|read|बताउ|बताओ|समझा|के भयो|क्या हुआ|selitä|kerro/,()=>$("say").disabled?say("There is nothing to explain yet. Run the investigation first."):explain()],
 [/\bstop\b|रोक|\bseis\b|lopeta/,()=>stop()]];
function setTheme(t){localStorage.setItem("argus-theme",t);theme();say(t==="dark"?"Dark theme.":"Light theme.")}
function obey(raw){const t=raw.toLowerCase().normalize("NFC").replace(/\u093c/g,"").replace(/[\u2019]/g,"'").replace(/[.,!?।]/g,"").trim();
 const flat=x=>x.toLowerCase().replace(/[^a-z0-9]/g,""),opts=[...$("case").options].map(o=>o.value),num=t.match(/\b(\d+)$/)?.[1];
 if(/^(open|show|go to|switch to|select)\b/.test(t)&&!/report/.test(t)){const want=flat(t.replace(/^(open|show|go to|switch to|select)( the)?( case)?/,"")),demo=/demo/.test(t);
  const hit=opts.filter(o=>flat(o)===want||flat(o)==="case"+want||num&&Number(o.match(/(\d+)$/)?.[1])===Number(num)&&demo===/demo/i.test(o)||demo&&!num&&/^demo/i.test(o));
  if(hit.length===1){if(view!=="cases")go("cases",true);$("case").value=hit[0];$("case").onchange();return say(`Opened ${hit[0]}.`)}return say(hit.length?"More than one case matches. Say its full name.":"I couldn't find that case.")}
 const d=DO.find(([r])=>r.test(t));return d?d[1]():say(`I heard "${raw.trim()}", but I don't know that command. Say help to hear what I can do.`)}
const SR=()=>window.SpeechRecognition||window.webkitSpeechRecognition,TAG={en:"en-US",ne:"ne-NP",hi:"hi-IN",fi:"fi-FI"};
const WHY={"not-allowed":"This window blocks the microphone. Open HACKSMITH in Chrome or Edge and allow it there.","service-not-allowed":"Speech isn't available in this browser. Open HACKSMITH in Chrome or Edge.","network":"This browser couldn't reach its speech service. Open HACKSMITH in Chrome or Edge, and check the internet connection.",
 "audio-capture":"I can't find a microphone.","no-speech":"I didn't hear anything. Try again.","language-not-supported":"This browser can't listen in that language."};
// Listens once. Pressing the same button again ends it. The guide is silenced first, so it never hears itself.
function listen(btn,lang,live,done,fail){if(ear){const same=ear.btn===btn;ear.stop();if(same)return}
 stop();const label=btn.textContent;let heard="",err="",r;
 try{r=new(SR())()}catch{return fail(WHY["service-not-allowed"],"service-not-allowed")}
 ear=r;r.btn=btn;r.lang=TAG[lang]||"en-US";r.interimResults=true;r.continuous=false;r.maxAlternatives=1;
 btn.textContent="Listening… press to stop";btn.setAttribute("aria-pressed",true);live("");
 r.onresult=e=>{heard=[...e.results].map(x=>x[0].transcript).join(" ");live(heard)};
 r.onerror=e=>{err=e.error};
 r.onend=()=>{if(ear===r)ear=null;btn.textContent=label;btn.setAttribute("aria-pressed",false);if(heard.trim())done(heard);else if(err==="aborted")done("");else fail(WHY[err]||WHY["no-speech"],err)};
 try{r.start()}catch{r.onend()}}
// English is recognised by Windows on this computer, which works in every browser and keeps the voice private.
function listenHere(btn,dictate,live,done,fail){if(ear){const same=ear.btn===btn;ear.stop();if(same)return}
 stop();const label=btn.textContent,call=(m,q="")=>fetch("/api/listen"+q,{method:m,headers:{"X-Argus":"1"}}).then(r=>{if(!r.ok)throw 0;return r.json()});let off=false;
 const me=ear={btn,stop(){if(off)return;off=true;call("POST","?do=stop").catch(()=>{});finish();done("")},abort(){this.stop()}};
 const finish=()=>{if(ear===me)ear=null;btn.textContent=label;btn.setAttribute("aria-pressed",false)};
 btn.textContent="Getting ready…";btn.setAttribute("aria-pressed",true);live(null);
 (async()=>{let shown=false;try{await call("POST",dictate?"?do=dictate":"?do=command");
  for(;;){if(off)return;const s=await call("GET");if(off)return;
   if(s.state==="listening"&&!shown){shown=true;btn.textContent="Listening… press to stop";live("")}
   if(s.state==="done"){off=true;finish();return s.text?done(s.text):s.error?fail(s.error==="nomic"?WHY["audio-capture"]:"Windows speech recognition isn't available here.",s.error):fail(dictate?WHY["no-speech"]:"I didn't catch a command. Try again, or say help.","no-speech")}
   await new Promise(r=>setTimeout(r,120))}}
  catch{if(off)return;off=true;finish();fail("Cannot reach the HACKSMITH server.","server")}})()}
const NOWEB=["not-allowed","service-not-allowed","network","language-not-supported"];
$("mic").onclick=()=>{const L=localStorage.getItem("argus-lang")||"en",live=t=>{$("cap").textContent=t===null?"Getting the microphone ready.":t?`"${t}"`:'I\'m listening. Try "check this computer", "fix it" or "help".'},done=t=>{if(t){$("cap").textContent=`"${t}"`;obey(t)}else $("cap").textContent=idle},fail=m=>{$("cap").textContent=m};
 const here=no=>listenHere($("mic"),false,live,done,no);
 if(demo)listen($("mic"),L,live,done,fail);else if(L==="en"||ear)here((m,e)=>e==="unavailable"?listen($("mic"),"en",live,done,fail):fail(m));
 else listen($("mic"),L,live,done,(m,e)=>NOWEB.includes(e)?here(fail):fail(m))};
$("dict").onclick=()=>{const before=$("tell").value.trimEnd(),L=$("lang").value,join=t=>((before?before+" ":"")+t.trim()).slice(0,4000);$("err").textContent="";
 const live=t=>{if(t)$("tell").value=join(t)},done=t=>{if(t){$("tell").value=join(t);$("tell").oninput()}},fail=m=>{$("err").textContent=m};
 if(ear)return ear.btn===$("dict")?ear.stop():(ear.stop(),$("dict").onclick());
 listen($("dict"),L,live,done,(m,e)=>L==="en"&&NOWEB.includes(e)?listenHere($("dict"),true,live,done,fail):fail(m))};
$("up").addEventListener("close",()=>{if(ear?.btn===$("dict"))ear.abort()});
const names=()=>[HOME,...[...$("case").options].map(o=>o.value)].map(v=>v.toLowerCase());
const suggest=()=>{let n=2;while(names().includes(`case-${String(n).padStart(3,"0")}`))n++;return`CASE-${String(n).padStart(3,"0")}`};
$("new").onclick=()=>{if(demo)return play([["Your own cases stay on your computer, so they need HACKSMITH for Windows. Here you can explore the demo case."]]);stop();$("err").textContent="";if(!$("cn").value)$("cn").value=suggest();$("up").showModal();$("tell").focus()};$("cancel").onclick=()=>$("up").close();
const b64=f=>new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok({name:f.name,data:r.result.split(",")[1]||""});r.onerror=()=>no(r.error);r.readAsDataURL(f)});
async function create(getFiles){$("go").disabled=$("demo").disabled=$("scanme").disabled=true;$("err").textContent="";
 try{const c=$("cn").value.trim().replace(/[^A-Za-z0-9_-]+/g,"-").replace(/^[-_]+|-+$/g,"").slice(0,40);$("cn").value=c;
  if(!c)throw Error("Give the case a name with letters or numbers.");
  if(names().includes(c.toLowerCase()))throw Error(`Case ${c} already exists. Choose another name.`);
  const fs=await getFiles(),told=getFiles.scan?{scan:true}:getFiles.sample?null:{text:$("tell").value,signs:ticked(),when:$("wh").value};
  if(!fs.length&&!told?.scan&&!told?.text?.trim()&&!told?.signs?.length)throw Error("Describe what you noticed, or tick something from the list.");if(fs.reduce((n,f)=>n+f.size,0)>2e7)throw Error("Uploads are limited to 20 MB in total.");
  const r=await fetch("/api/upload?case="+encodeURIComponent(c),{method:"POST",headers:{"X-Argus":"1"},body:JSON.stringify({files:await Promise.all(fs.map(b64)),statement:told})}).catch(()=>{throw Error("Cannot reach the HACKSMITH server. Check that it is still running.")});
  if(r.status===404)throw Error("This copy of HACKSMITH is out of date. Stop it, start it again and reload the page.");
  const j=await r.json();
  if(!r.ok)throw Error(j.error||"Upload failed.");
  const look=told&&(told.scan||$("chk").checked);if(view!=="cases")go("cases",true);$("case").append(el("option","",c));$("case").value=c;$("upf").reset();touched.clear();speak();$("up").close();await run();if(look)await act("check");if(told?.scan)act("scan")}
 catch(e){$("err").textContent=e.message}finally{$("go").disabled=$("demo").disabled=$("scanme").disabled=false}}
$("upf").onsubmit=ev=>{ev.preventDefault();create(async()=>[...$("fs").files])};
$("scanme").onclick=()=>create(Object.assign(async()=>[],{scan:true}));
$("demo").onclick=()=>create(Object.assign(async()=>{const r=await fetch("/api/sample");if(!r.ok)throw Error("This copy of HACKSMITH is out of date. Stop it, start it again and reload the page.");return[new File([await r.blob()],"sample.zip")]},{sample:true}));
// An older copy still running from before an update serves this page but cannot take uploads: move to the current one.
const OLD="This copy of HACKSMITH is out of date. Stop it, start it again and reload the page.";
if(!desk&&(await fetch("/api/sample").catch(()=>({}))).status===404){
 const live=`http://localhost:8766/`;
 if(location.port!=="8766"&&await fetch(live,{mode:"no-cors"}).then(()=>true,()=>false)){location.replace(live);await new Promise(()=>{})}
 $("new").disabled=true;$("new").title=OLD;$("err").textContent=OLD;idle=OLD}
// ---- screens ----
const fmt=s=>new Date(s).toLocaleString([],{dateStyle:"medium",timeStyle:"short"});
function hero(){const K=acts.check?.items||[],bad=K.filter(k=>k.state==="alert"),look=K.filter(k=>k.state==="look"),B=acts.busy||[],n=bad.length+look.length;
 $("verdict").textContent=!up?"Getting ready":B.includes("check")&&!K.length?"Checking this computer":!K.length?"This computer hasn't been checked yet":bad.length?`${bad.length} ${bad.length===1?"thing needs":"things need"} your attention`:n?`Nothing urgent. ${n} ${n===1?"thing is":"things are"} worth a look`:K.some(k=>k.state==="unknown")?"Nothing suspicious in what I could check":"Nothing suspicious found";
 $("when").textContent=!up?"I'm starting the scanner. This only takes a moment.":K.length?`Last checked ${fmt(acts.check.at)}`:demo?"A website can't look inside your computer. HACKSMITH for Windows can.":"Checking takes about 20 seconds. Nothing changes until you say so, except that confirmed viruses are blocked."}
const table=(heads,rows)=>{const t=el("table"),h=el("tr");h.append(...heads.map(x=>el("th","",x)));t.append(h,...rows.map(r=>{const e=el("tr");e.append(...r.map((x,i)=>el("td",i?"":"t",x)));return e}));const w=el("div","card tab");w.append(t);return w};
const upsell=t=>{const d=el("div","row"),b=el("button","","See Pro");b.onclick=()=>go("plan");d.style.cssText="align-items:center;margin-top:10px";d.append(el("p","dim",t),b);return d};
async function drawActivity(){const d=await fetch("/api/overview").then(r=>r.json()).catch(()=>null);if(!d)return;const name=c=>c===HOME?"This computer":c;
 $("acts").replaceChildren(el("h2","","Check history"),d.locked?upsell(`${d.locked} past ${d.locked===1?"check is":"checks are"} saved. Pro shows how they changed over time.`):d.history.length?table(["Checked","Result","What needed a look"],d.history.slice(0,30).map(h=>[fmt(h.at),h.look?`${h.look} of ${h.total}`:"Clear",h.what.join(", ")||"Nothing"])):el("p","dim","No checks yet. They appear here from now on."),
  el("h2","","Everything done"),d.events.length?table(["Time","Where","What happened"],d.events.map(e=>[fmt(e.at),name(e.case),e.text])):el("p","dim","Nothing yet."))}
const OFFER=[["Check the computer, quick virus scan and watching","Yes","Yes"],["Block, remove and undo","Yes","Yes"],["Cases, investigation and voice commands","Yes","Yes"],["Scam protection for Chrome","Yes","Yes"],["Full scan, and scanning a chosen folder or USB drive","No","Yes"],["Automatic scans in the background, with alerts","No","Yes"],["Reports as PDF","No","Yes"],["Check history","No","Yes"]];
let mounted=false,entered=false;const viewed=()=>dispatchEvent(new Event("argus-view"));addEventListener("argus-account",e=>{entered=e.detail;mine()});
function drawPlan(){const pro=me.plan==="pro",t=table(["What you get","Free","Pro"],OFFER);t.querySelectorAll("td.t").forEach(d=>d.className="");t.querySelectorAll("th")[pro?2:1].className="mine";
 $("planp").textContent=pro?`You have Pro. It works offline until ${new Date(me.until).toLocaleDateString([],{dateStyle:"medium"})}, and renews itself whenever you're online.`:"You have the free version. Finding and removing viruses is always free.";
 const r=el("div","row");r.style.marginTop="16px";if(me.signedIn){const u=el("button",pro?"":"main",pro?"Manage my plan":"Upgrade to Pro"),f=el("button","","Refresh my plan");u.onclick=()=>desk.upgrade();f.onclick=()=>{dispatchEvent(new Event("argus-refresh"));f.textContent="Refreshing";setTimeout(()=>{f.textContent="Refresh my plan"},2500)};r.append(u,f)}
 else if(me.accounts){const b=el("button","main","Sign in to get Pro");b.onclick=()=>go("account");r.append(b)}
 if(!me.accounts)r.append(el("p","dim","Accounts aren't connected in this copy of HACKSMITH yet, so Pro can't be bought here. Everything in the free version works without one."));
 $("plans").replaceChildren(t,r)}
const inside=()=>!!me.signedIn||entered;
function drawAccount(){if(!mounted){mounted=true;import("/account.js").then(m=>m.mount($("acct"),{key:me.clerkKey,signIn:t=>desk.signIn(t),signOut:()=>desk.signOut(),open:()=>view==="account",plan:()=>me.plan,plans:()=>go("plan")})).catch(()=>{mounted=false;$("acct").textContent="The sign-in screen couldn't be opened. Restart HACKSMITH."})}}
function drawSettings(){const R=[],row=(t,d,c)=>{const w=el("div","set"),x=el("div");x.append(el("b","",t),el("p","dim",d));w.append(x,c);R.push(w)},pick=(o,v,f,l)=>{const s=el("select");s.setAttribute("aria-label",l);s.append(...o.map(([k,t])=>{const e=el("option","",t);e.value=k;return e}));s.value=v;s.onchange=()=>f(s.value);return s};
 row("Theme","Light, dark, or the same as Windows.",pick([["","Same as Windows"],["light","Light"],["dark","Dark"]],localStorage.getItem("argus-theme")||"",v=>{v?localStorage.setItem("argus-theme",v):localStorage.removeItem("argus-theme");theme()},"Theme"));
 if(desk){const S=me.settings,on=[["","Off"],["daily","Every day"],["weekly","Every week"]];
  if(owns("auto-protect")||S.auto)row("Automatic scans","Scans for viruses in the background and tells you if something is found. HACKSMITH stays next to the clock when you close it.",pick(on,S.auto?S.every:"",v=>desk.settings(v?{auto:true,every:v}:{auto:false}),"Automatic scans"));
  else{const b=el("button","","See Pro");b.onclick=()=>go("plan");row("Automatic scans","Scans for viruses in the background and tells you if something is found. Part of Pro.",b)}
  row("Start with Windows","HACKSMITH opens when you sign in to this computer.",pick([["","Off"],["on","On"]],S.startWithWindows?"on":"",v=>desk.settings({startWithWindows:!!v}),"Start with Windows"));
  const o=el("button","","Open folder");o.onclick=()=>desk.openData();row("Your data","Cases and results are stored only on this computer.",o);
  const U=me.update,b=el("button",U.version?"main":"",U.version?"Update now":"Check for updates");b.disabled=["checking","downloading","installing"].includes(U.status);b.onclick=()=>U.version?install():desk.updateCheck();
  row("Updates",`You have HACKSMITH ${me.version}. `+({checking:"Looking for a newer one.",current:"That is the newest one.",unreachable:"The update service can't be reached right now.",refused:"An update was offered, but it wasn't signed by HACKSMITH, so I ignored it."}[U.status]||(U.version?`Version ${U.version} is ready.`:"")),b)}

 const g=el("div","card");g.append(...R);$("sets").replaceChildren(g)}
function go(v,quiet){view=v;document.body.className=`v-${v}${desk?" desk":""}`;document.querySelectorAll("nav [data-go]").forEach(b=>b.dataset.go===v?b.setAttribute("aria-current","page"):b.removeAttribute("aria-current"));$("body").scrollTop=0;
 if(v==="activity")drawActivity();if(v==="plan")drawPlan();if(v==="account")drawAccount();viewed();if(v==="settings")drawSettings();if(quiet)return;reset();if(v==="home"||v==="cases"){data={};poll();pollAct()}}
document.querySelectorAll("nav [data-go]").forEach(b=>{b.onclick=()=>go(b.dataset.go)});
// ---- updates: the main process checks the signature, the person decides when ----
let later="";const install=async()=>{later="";const r=await desk.updateInstall();if(r==="busy")play([["I'm still working on something. Update me when it's finished."]])};
function drawUpdate(){const U=me.update,b=$("update");if(!U||!U.version&&!U.updated||later===(U.version||"done")){b.hidden=true;return}
 const d=el("div"),moving=["downloading","installing"].includes(U.status);d.append(el("b","",!U.version?`HACKSMITH was updated to ${me.version}`:U.status==="installing"?"Installing. HACKSMITH will open again by itself":moving?`Downloading HACKSMITH ${U.version}`:U.status==="broken"?"The update couldn't be downloaded. Nothing was changed":`HACKSMITH ${U.version} is ready`));
 if(moving){const p=el("progress");p.max=1;if(U.status==="downloading")p.value=U.part||0;p.setAttribute("aria-label","Download");d.append(p)}else if(U.notes?.length){const u=el("ul");u.append(...U.notes.map(n=>el("li","",n)));d.append(u)}
 b.replaceChildren(d);if(!moving){const x=el("button","",U.version?"Later":"OK");x.onclick=()=>{later=U.version||"done";drawUpdate()};if(U.version){const y=el("button","main",U.status==="broken"?"Try again":"Update now");y.onclick=install;b.append(y)}b.append(x)}b.hidden=false}
const mine=()=>{drawUpdate();const b=$("signin");b.hidden=!me.accounts;b.textContent=inside()?"Account":"Sign in";b.classList.toggle("main",!inside());$("pdf").textContent=owns("pdf-report")?"Save as PDF":"Save as PDF (Pro)"};
if(desk){document.querySelectorAll(".desk-only").forEach(e=>{e.hidden=false});desk.onChange(s=>{me=s;mine();viewed();if(view==="plan")drawPlan();if(view==="settings")drawSettings();lastAct=""});const paint=()=>desk.theme(document.documentElement.dataset.theme==="dark");paint();addEventListener("themechange",paint);
 $("pdf").onclick=async()=>{if(!owns("pdf-report"))return go("plan");const r=await desk.pdf(cur());$("status").textContent=r==="saved"?"The PDF is saved.":""}}
mine();
$("about").hidden=!web||top!==window;if(desk)go("home");
for(const c of await(await fetch("/api/cases")).json())if(c!==HOME)$("case").append(el("option","",c));if(!desk)go(demo?"cases":"home");await poll();setInterval(poll,500);await pollAct();setInterval(pollAct,1000);
