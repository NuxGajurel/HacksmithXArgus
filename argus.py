"""HACKSMITH - autonomous DFIR investigation agent (first draft).

Director picks the phase and work order -> tools read evidence -> reviewer
challenges every claim -> only reviewed claims reach the report.
Run:  py argus.py   (dashboard)
                              py argus.py run DEMO-001   (headless)
"""
import base64, csv, hashlib, hmac, io, ipaddress, json, os, re, sys, threading, time, zipfile
from collections import Counter
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import yara

import act
import hear
import intake
import live
import reasoning
import signs

ROOT = Path(__file__).resolve().parent
CASES = (Path(os.environ["ARGUS_DATA"]) if os.getenv("ARGUS_DATA") else ROOT) / "cases"
PORT = int(os.getenv("PORT") or 8765)
KEY = os.getenv("ARGUS_KEY", "")  # set by the desktop app: only that app may then talk to this server
HOME = "MY-COMPUTER"  # the case behind the "This computer" screen


# ---------- guarded writes: nothing may be written inside evidence/ ----------
def safe_write(path, text):
    path = Path(path).resolve()
    if any(p.lower() == "evidence" for p in path.parts) or CASES.resolve() not in path.parents:
        raise PermissionError(f"write blocked: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class Trace:
    """Audit log, rewritten after every entry so the dashboard can follow live."""

    def __init__(self, case_dir, pace):
        self.path, self.pace, self.lock = case_dir / "reports" / "trace.json", pace, threading.Lock()
        self.data = {"case": case_dir.name, "status": "running", "phase": "Triage", "backends": {}, "entries": [], "findings": []}
        self.save()

    def save(self):
        with self.lock:
            safe_write(self.path, json.dumps(self.data, indent=1))

    def add(self, kind, name, summary, **extra):
        e = {"id": f"C{len(self.data['entries']) + 1:03d}", "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "phase": self.data["phase"], "kind": kind, "name": name, "summary": summary, **extra}
        self.data["entries"].append(e)
        self.save()
        time.sleep(self.pace)
        return e["id"]


# ---------- read-only forensic tools: each returns (summary, records) ----------
def rows(ev, name):
    p = ev / name
    if not p.exists():
        return []
    with p.open(encoding="utf-8-sig", newline="") as f:
        return [json.loads(l) for l in f if l.strip()] if name.endswith("jsonl") else list(csv.DictReader(f))


def hash_evidence(ev):
    out = [{"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(ev.iterdir()) if p.is_file()]
    return f"{len(out)} evidence files hashed (SHA-256)", out


def logons(ev):
    evs = rows(ev, "events.jsonl")
    fails = Counter((e["ip"], e["user"]) for e in evs if e["id"] == 4625)
    out = []
    for (ip, user), n in fails.items():
        times = [e["ts"] for e in evs if e["id"] == 4625 and e["ip"] == ip and e["user"] == user]
        hit = next((e for e in evs if e["id"] == 4624 and e["ip"] == ip and e["user"] == user and e["ts"] > max(times)), None)
        if n >= 5 and hit:
            out.append({"ip": ip, "user": user, "failures": n, "success_at": hit["ts"]})
    return f"{sum(fails.values())} failed logons; {len(out)} brute-force pattern(s) ending in success", out


OFFICE = {"winword.exe", "excel.exe", "outlook.exe", "services.exe"}
SHELLS = {"powershell.exe", "cmd.exe", "wscript.exe", "rundll32.exe"}


def process_tree(ev):
    ps = rows(ev, "processes.csv")
    by = {p["pid"]: p for p in ps}
    out = []
    for p in ps:
        parent = by.get(p["ppid"], {}).get("name", "?")
        why = []
        if p["name"].lower() in SHELLS and parent.lower() in OFFICE:
            why.append(f"shell spawned by {parent}")
        if re.search(r"\s-e(nc|ncodedcommand)?\s", p["cmdline"], re.I):
            why.append("encoded command line")
        if re.search(r"\\(temp|programdata|public)\\", p["path"], re.I) and not p["signer"]:
            why.append("unsigned binary in a writable path")
        if why:
            out.append({**p, "parent": parent, "why": "; ".join(why)})
    return f"{len(ps)} processes; {len(out)} suspicious", out


def netscan(ev):
    ps = {p["pid"]: p for p in rows(ev, "processes.csv")}
    conns = rows(ev, "netconns.csv")
    out = []
    for c in conns:
        ip = ipaddress.ip_address(c["raddr"])
        internal = any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))
        internal = internal or ip.is_unspecified or (ip.version == 6 and (ip.is_private or ip.is_link_local))
        if not internal:
            p = ps.get(c["pid"], {})
            out.append({**c, "process": p.get("name", "Unknown process"), "path": p.get("path", ""), "signer": p.get("signer", "")})
    return f"{len(conns)} connections; {len(out)} to external addresses", out


def persistence(ev):
    out = [{"ts": e["ts"], "type": "service" if e["id"] == 7045 else "scheduled task", "name": e["name"], "target": e["target"], **({"signer": e["signer"]} if "signer" in e else {})}
           for e in rows(ev, "events.jsonl") if e["id"] in (7045, 4698)]
    return f"{len(out)} service/task installation event(s)", out


def decode_powershell(ev):
    out = []
    for p in rows(ev, "processes.csv"):
        m = re.search(r"\s-e(?:nc|ncodedcommand)?\s+([A-Za-z0-9+/=]+)", p["cmdline"], re.I)
        if m:
            try:
                out.append({"pid": p["pid"], "decoded": base64.b64decode(m[1]).decode("utf-16le")})
            except ValueError:
                out.append({"pid": p["pid"], "decoded": "<undecodable>"})
    return f"{len(out)} encoded command(s) decoded", out


def log_clear(ev):
    out = [{"ts": e["ts"], "user": e.get("user", ""), **({"log": e.get("log", "")} if e["id"] == 104 else {})} for e in rows(ev, "events.jsonl") if e["id"] in (1102, 104)]
    return f"{len(out)} audit-log clear event(s)", out


def timestomp(ev):
    fs = rows(ev, "files.csv")
    out = [f for f in fs if f["si_created"] < f["fn_created"]]
    return f"{len(fs)} MFT records; {len(out)} with $SI earlier than $FN", out


def ioc_scan(ev):
    iocs = {r["value"]: r["label"] for r in rows(ev, "iocs.csv")}
    vals = [("file", f["path"], f["sha256"]) for f in rows(ev, "files.csv")] + \
           [("connection", c["pid"], c["raddr"]) for c in rows(ev, "netconns.csv")]
    out = [{"where": w, "item": i, "ioc": v, "label": iocs[v]} for w, i, v in vals if v in iocs]
    return f"{len(iocs)} IOCs checked; {len(out)} match(es)", out


def yara_scan(ev):
    rules = yara.compile(str(ROOT / "rules" / "suspicious.yar"))
    out = [{"file": p.name, "rule": m.rule, "description": m.meta.get("description", "")}
           for p in sorted(ev.iterdir()) if p.is_file() for m in rules.match(data=p.read_bytes())]
    return f"{len(out)} YARA match(es) in the evidence files", out


def user_report(ev):
    p = ev / "statement.json"
    s = json.loads(p.read_text(encoding="utf-8"))
    out = [{"sign": k, "title": signs.SIGNS[k][1], "when": s["when"], "text": s["text"]} for k in s["signs"]]
    return f"{len(out)} warning sign(s) described by a person", out


def defender(ev):
    """What Windows Defender's own log says it caught, one line per virus name."""
    out = {}
    for e in rows(ev, "events.jsonl"):
        if e["id"] == 1116:
            out.setdefault(e["name"], {"name": e["name"], "ts": e["ts"], "target": e.get("target") or "", "times": 0})["times"] += 1
    return f"{sum(x['times'] for x in out.values())} detection(s) in Windows Defender's log", list(out.values())


def autostart(ev):
    """Things that start by themselves and use a hiding trick, or are unsigned in an unusual place."""
    rs, out = rows(ev, "autostart.csv"), []
    for r in rs:
        why = []
        if live.HIDING.search(r["target"]):
            why.append("hides what it runs")
        if not r["signer"] and live.WRITABLE.search(r["target"]):
            why.append("unsigned program in a folder anything can write to")
        if why or not r["signer"]:
            out.append({**r, "why": "; ".join(why)})
    return f"{len(rs)} things start by themselves; {sum(bool(r['why']) for r in out)} suspicious", out


LIVE_TOOLS = {"defender": defender, "autostart": autostart}  # only for HACKSMITH's own look at this computer


def live_notes(ev):
    p = ev / "statement.json"
    return (json.loads(p.read_text(encoding="utf-8")).get("live") if p.exists() else None) or {}


TOOLS = {f.__name__: f for f in (hash_evidence, logons, process_tree, netscan, persistence, decode_powershell, log_clear, timestomp, ioc_scan, yara_scan, user_report)}
NEEDS = {"user_report": "statement.json", "logons": "events.jsonl", "persistence": "events.jsonl", "log_clear": "events.jsonl", "process_tree": "processes.csv",
         "decode_powershell": "processes.csv", "netscan": "netconns.csv", "timestomp": "files.csv", "ioc_scan": "iocs.csv"}


def run_tool(name, ev):
    """A check whose input is missing must say so, not look like a clean result."""
    gone = live_notes(ev).get("missing", {}).get(name)
    if gone:
        return f"NOT CHECKED: {gone}", []
    need = NEEDS.get(name)
    if need and not (ev / need).exists():
        return f"NOT CHECKED: {need} was not supplied", []
    return {**TOOLS, **LIVE_TOOLS}[name](ev)


# ---------- director: next phase + bound work order, from what is known ----------
def director(res):
    got = lambda t: bool(res.get(t, ("", [], ""))[1])
    if "hash_evidence" not in res:
        return "Triage", ["hash_evidence", "user_report", "logons", "process_tree"], "Fix the evidence baseline, read what the person saw, then look at access and execution."
    if "netscan" not in res:
        why = "Suspicious execution found: check who it talks to and how it survives a reboot." if got("process_tree") else "No execution lead yet: widen to network and persistence."
        return "Collect", ["netscan", "persistence"], why
    if got("process_tree") and "decode_powershell" not in res:
        return "Analyze", ["decode_powershell", "log_clear", "timestomp"], "Decode the payload and test whether the actor tried to hide."
    if "log_clear" not in res:
        return "Analyze", ["log_clear", "timestomp"], "Test for anti-forensics before trusting an absence of evidence."
    if "ioc_scan" not in res:
        return "Scan", ["ioc_scan", "yara_scan"], "Match hashes, addresses and patterns against intelligence and YARA rules."
    return "Report", [], "Work orders complete: send claims to the reviewer."


# ---------- claims: proposed deliberately broadly, the reviewer prunes ----------
def propose(res):
    r = {k: v[1] for k, v in res.items()}
    C = []
    add = lambda title, tech, detail, tools, alt, veto="", gap="", subj="", when="": C.append(
        dict(title=title, technique=tech, detail=detail, tools=tools, alternative=alt, veto=veto, gap=gap, subject=subj, when=when))
    bad = {p["pid"]: p for p in r.get("process_tree", [])}
    ioc = {i["ioc"] for i in r.get("ioc_scan", [])}
    for s in r.get("user_report", []):
        tech, title, meaning, alt = signs.SIGNS[s["sign"]][:4]
        add(title, tech, meaning, ["user_report"], alt, gap="This is what you told me. I can't confirm it from a description alone.", when=s["when"])
        C[-1]["sign"] = s["sign"]
    for l in r.get("logons", []):
        add(f"Brute force led to a valid logon as {l['user']}", "T1110", f"{l['failures']} failures from {l['ip']}, then success at {l['success_at']}.",
            ["logons"] + (["ioc_scan"] if l["ip"] in ioc else []), "User mistyped a password, or a stale saved credential.", subj=l["user"], when=l["success_at"])
    for p in bad.values():
        if "encoded" in p["why"]:
            dec = next((d["decoded"] for d in r.get("decode_powershell", []) if d["pid"] == p["pid"]), "")
            add(f"Encoded {p['name']} launched by {p['parent']}", "T1059.001", f"PID {p['pid']}. Decoded: {dec}", ["process_tree", "decode_powershell"], "Admin tooling also uses encoded commands.", subj=f"{p['name']} (PID {p['pid']})")
    for c in r.get("netscan", []):
        sus = c["pid"] in bad
        add(f"{c['process']} contacted {c['raddr']}:{c['rport']}", "T1071", f"PID {c['pid']}, {c['path']}, signer: {c['signer'] or 'none'}." if c["path"] else f"PID {c['pid']}. No process details were supplied.",
            ["netscan"] + (["process_tree"] if sus else []) + (["ioc_scan"] if c["raddr"] in ioc else []), "Legitimate software reaching its vendor.",
            veto="" if sus or c["raddr"] in ioc or not c["signer"] else "Signed binary, normal parent, no IOC match: the benign explanation fits better.",
            gap="" if sus or c["path"] or c["raddr"] in ioc else "No program details were supplied, so I can't tell what made this connection.", subj=c["raddr"])
        if sus:
            add(f"Data was exfiltrated to {c['raddr']}", "T1041", "Inferred from the outbound session.", ["netscan"], "The session may carry only command traffic.",
                gap="A connection exists, but no byte counts or packet capture show data leaving.", subj=c["raddr"])
    for p in r.get("persistence", []):
        hit = any(b["path"].lower() in p["target"].lower() for b in bad.values())
        add(f"Persistence through {p['type']} '{p['name']}'", "T1543.003" if p["type"] == "service" else "T1053.005", f"Runs {p['target']}, installed {p['ts']}.",
            ["persistence"] + (["process_tree"] if hit else []), "Routine software installation.",
            veto="" if hit else "The target is not linked to any suspicious process.", subj=p["name"], when=p["ts"])
    for l in r.get("log_clear", []):
        add(f"{l.get('log') or 'Security'} event log was cleared", "T1070.001", f"By {l['user']} at {l['ts']}.", ["log_clear"], "Scheduled maintenance by an administrator.", subj=l["user"], when=l["ts"])
    for f in r.get("timestomp", []):
        add(f"Timestamps altered on {f['path'].split(chr(92))[-1]}", "T1070.006", f"$SI {f['si_created']} is earlier than $FN {f['fn_created']}.",
            ["timestomp"] + (["ioc_scan"] if f["sha256"] in ioc else []), "Archive extraction can preserve old dates.", subj=f["path"], when=f["fn_created"])
    return C


def found_in(place):
    """Where Defender found something. A whole command line is not repeated: it can be long and private."""
    m = re.match(r"(file|CmdLine):_(.*)", place.split("; ")[0], re.S)
    if not m:
        return ""
    return f"In {m[2][:260]}." if m[1] == "file" else f"In a command run by {live.program_name(m[2])}."


def propose_live(res):
    """Claims about this real computer. Stricter than for a case someone files: hundreds of ordinary programs run here,
    so being unsigned is not enough, and nothing is ever CONFIRMED without a person or a threat list behind it."""
    r = {k: v[1] for k, v in res.items()}
    C, bad = [], {p["pid"]: p for p in r.get("process_tree", [])}

    def add(title, tech, detail, tools, alt, gap="", subj="", when=""):
        C.append(dict(title=title, technique=tech, detail=detail, tools=tools, alternative=alt, veto="", gap=gap, subject=subj, when=when, live=True))
    for d in r.get("defender", []):
        add(f"Windows Defender caught {d['name']}", "", f"Detected {d['times']} time{'s' if d['times'] > 1 else ''}. {found_in(d['target'])}".strip(), ["defender"],
            "Defender can be wrong, and a file it caught may never have run.", when=d["ts"])
    seen = set()
    for p in bad.values():
        if "encoded" in p["why"] or "shell spawned" in p["why"]:
            dec = next((d["decoded"] for d in r.get("decode_powershell", []) if d["pid"] == p["pid"]), "")
            key = (p["name"], p["parent"], dec)
            if key not in seen:
                seen.add(key)
                add(f"{'Hidden' if 'encoded' in p['why'] else 'Unexpected'} {p['name']} started by {p['parent']}", "T1059.001", f"PID {p['pid']}." + (f" Decoded: {live.hide(dec)[:300]}" if dec else ""), ["process_tree"] + (["decode_powershell"] if dec else []),
                    "Developer tools and IT software also start scripts this way.", when=p.get("started", ""), subj=f"{p['name']} (PID {p['pid']})",
                    gap="" if "shell spawned" in p["why"] else "A hidden command alone isn't proof. Nothing suspicious started it.")
    online = {c["path"] for c in r.get("netscan", [])}
    for path, p in {p["path"]: p for p in bad.values() if "writable" in p["why"]}.items():
        if path not in online:
            add(f"{p['name']} runs from an unusual folder", "", f"{path}. It has no signature.", ["process_tree"], "Installers and small tools often run from there.",
                gap="It isn't connected to the internet, and nothing else points to it.", subj=path, when=p.get("started", ""))
    talks = {}
    for c in r.get("netscan", []):
        if c["path"] and not c["signer"]:
            talks.setdefault(c["path"], []).append(c)
    for path, cs in talks.items():
        c, sus = cs[0], cs[0]["pid"] in bad
        where = ", ".join(sorted({x["raddr"] for x in cs})[:4])
        add(f"{c['process']} is unsigned and online", "T1071", f"{path}, connected to {where}.", ["netscan"] + (["process_tree"] if sus else []), "Small and home-made programs often have no signature.",
            gap="" if sus else "It has no signature, but that alone isn't a sign of a break-in.", subj=c["raddr"], when=bad[c["pid"]].get("started", "") if sus else "")
    for p in r.get("persistence", []):
        hit = any(b["path"] and b["path"].lower() in p["target"].lower() for b in bad.values())
        if hit or p.get("signer") == "" and live.WRITABLE.search(p["target"]) or live.HIDING.search(p["target"]):
            add(f"Suspicious {p['type']} '{p['name']}' was installed", "T1543.003", f"Runs {p['target']}.", ["persistence"] + (["process_tree"] if hit else []), "Some small programs install themselves this way.", subj=p["name"], when=p["ts"])
    for a in r.get("autostart", []):
        add(f"{a['name']} starts by itself", "T1053.005" if a["kind"] == "scheduled task" else "T1547.001", f"{a['kind'].capitalize()}: {a['target'][:300]}." + (f" It {a['why']}." if a["why"].startswith("hides") else f" {a['why'].capitalize()}." if a["why"] else ""), ["autostart"],
            "Many ordinary programs start with Windows.", gap="" if a["why"] else "It has no signature, but nothing else about it is unusual.", subj=a["name"], when=a["created"])
    for l in r.get("log_clear", []):
        add(f"{l.get('log') or 'Security'} event log was cleared", "T1070.001", f"By {l['user'] or 'an unknown account'}.", ["log_clear"], "Clean-up tools and administrators also clear logs.", subj=l["user"], when=l["ts"])
    for l in r.get("logons", []):
        if l["ip"] not in ("", "-", "127.0.0.1", "::1"):
            add(f"Someone guessed the password of {l['user']}", "T1110", f"{l['failures']} failed tries from {l['ip']}, then success at {l['success_at']}.", ["logons"], "You mistyped it, or an old saved password was used.", subj=l["user"], when=l["success_at"])
    return C


# ---------- rule reviewer: the fallback, and the floor Claude's verdicts must respect ----------
def review(claim, res):
    missing = [t for t in claim["tools"] if not res.get(t, ("", [], ""))[1]]
    if missing:
        return "REJECTED", 0, f"Cited tool output is empty: {', '.join(missing)}."
    if claim["veto"]:
        return "REJECTED", 15, claim["veto"]
    if claim["gap"]:
        return "UNCERTAIN", 35, claim["gap"]
    n = len(set(claim["tools"]))
    if claim.get("live"):  # this computer's own records, with no threat list and no person behind the claim
        return "LIKELY", 75 if n >= 2 else 65, ("Two checks point to it" if n >= 2 else "One check points to it") + ", but there may be an ordinary reason."
    if n >= 2:
        return "CONFIRMED", min(95, 65 + 10 * n), f"{n} separate checks agree; the alternative does not explain all of them."
    return "LIKELY", 65, "Consistent, but it rests on a single check."


# ---------- resolution: what an analyst should do about accepted findings ----------
STAGES = ["Do now", "Preserve", "Contain", "Remove", "Recover", "Settle open questions", "Confirm"]
# technique: (stage, step, PowerShell to do it, PowerShell to check it, note). {s} = subject, {q} = subject quoted for PowerShell
PLAYBOOK = {
    "T1110": [("Contain", "Disable {s}, reset its password and end its active sessions.",
               "Disable-LocalUser -Name {q}\nSet-LocalUser -Name {q} -Password (Read-Host 'New password' -AsSecureString)\nquser",
               "Get-LocalUser -Name {q} | Select-Object Name, Enabled, PasswordLastSet",
               "For a domain account, use Disable-ADAccount and Set-ADAccountPassword on a domain controller. quser lists open sessions; end one with: logoff <ID>."),
              ("Recover", "Require multi-factor sign-in and lockout for {s} and similar accounts.",
               "net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30", "net accounts", "Turn on multi-factor sign-in in your identity provider.")],
    "T1059.001": [("Preserve", "Capture memory from the host before stopping {s}.", "", "",
                   "Use a memory capture tool such as WinPmem or FTK Imager, and save to an external drive. Don't restart the computer first, because that erases memory.")],
    "T1071": [("Contain", "Isolate the host from the network and block {s} at the firewall.",
               "New-NetFirewallRule -DisplayName 'HACKSMITH block {s}' -Direction Outbound -RemoteAddress {q} -Action Block",
               "Get-NetTCPConnection -RemoteAddress {q} -ErrorAction SilentlyContinue", "Unplug the network or isolate the host in your security tool. The check should return nothing."),
              ("Contain", "Search other machines for connections to {s}.", "Get-NetTCPConnection -RemoteAddress {q} -ErrorAction SilentlyContinue", "",
               "Run this on each machine, and search firewall logs for older connections.")],
    "T1543.003": [("Remove", "After imaging the disk, disable and delete the service {s}.",
                   "Stop-Service -Name {q} -Force\nSet-Service -Name {q} -StartupType Disabled\nsc.exe delete {q}",
                   "Get-Service -Name {q} -ErrorAction SilentlyContinue", "The check should return nothing. If it still appears, restart the computer and check again.")],
    "T1547.001": [("Remove", "Stop {s} from starting by itself, if you don't recognise it.", "", "", "Open Task Manager, then Startup apps, and disable it there.")],
    "T1053.005": [("Remove", "After imaging the disk, disable and delete the scheduled task {s}.",
                   "Disable-ScheduledTask -TaskName {q}\nUnregister-ScheduledTask -TaskName {q}",
                   "Get-ScheduledTask -TaskName {q} -ErrorAction SilentlyContinue", "The check should return nothing.")],
    "T1070.001": [("Preserve", "Collect forwarded or backed-up copies of the logs cleared by {s}.",
                   "Get-WinEvent -ListLog Security | Select-Object LogName, RecordCount, LastWriteTime", "", "Cleared events can't be restored on the host. Look in your log server, SIEM or backups.")],
    "T1070.006": [("Preserve", "Take a disk image, then keep a copy of {s} for analysis.", "Get-FileHash -LiteralPath {q} -Algorithm SHA256", "",
                   "Image the disk with a tool such as FTK Imager. Record the hash so the copy can be proven identical."),
                  ("Remove", "Rebuild the host from a trusted image instead of only deleting {s}.", "", "", "Restore data from a backup made before the first event in this case.")]}


def quote(subject):
    """Subject as a PowerShell literal, or None when it is unsafe to put in a command.
    Evidence is attacker-controlled: a service named '*' must never become 'stop every service'."""
    if not subject or len(subject) > 260 or not subject.isprintable() or re.search(r"[*?\[\]\"`$;|&<>{}]", subject):
        return None
    return "'" + re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", subject) + "'"


def resolve(findings, home=False):
    steps = {}

    def step(stage, action, fid, how="", check="", note=""):
        steps.setdefault((stage, action), {"stage": stage, "action": action, "how": how, "check": check, "note": note, "findings": []})["findings"].append(fid)

    accepted = [f for f in findings if f["verdict"] in ("CONFIRMED", "LIKELY")]
    for f in findings:
        subj = f.get("subject") or ""
        if f.get("sign"):  # safe basics are worth doing even though a description proves nothing
            for k in signs.SIGNS[f["sign"]][4]:
                stage, text, note = signs.STEPS[k]
                step(stage, text, f["id"], note=note)
        elif f in accepted:
            q = quote(subj)
            for stage, text, how, check, note in PLAYBOOK.get(f["technique"], []):
                if q is None and "{q}" in how + check:
                    how = check = ""
                    note = "No command is offered because this name contains unusual characters. Handle it by hand. " + note
                fill = lambda x: x.replace("{q}", q or "").replace("{s}", subj or "the affected item")
                step(stage, fill(text), f["id"], fill(how), fill(check), note)
        elif f["verdict"] == "UNCERTAIN":
            step(STAGES[5], f"Get firewall, proxy or packet records for {subj} to measure data sent." if f["technique"] == "T1041" else f"Collect more evidence on: {f['title']}.", f["id"])
    for f in accepted:
        step(STAGES[6], "Open This computer and press Check again." if home else "Collect fresh evidence from the host and upload it as a new case.", f["id"], note="The fix worked if HACKSMITH no longer reports these findings in the new evidence.")
    return sorted(steps.values(), key=lambda s: STAGES.index(s["stage"]))


def story(findings):
    kept = [f for f in findings if f["verdict"] in ("CONFIRMED", "LIKELY") or f.get("sign")]
    return [{"when": f["when"], "what": f["title"], "finding": f["id"], "verdict": "REPORTED" if f.get("sign") else f["verdict"]} for f in sorted(kept, key=lambda f: (not f["when"], f["when"]))]


class Brain:
    """Routes decisions to Claude or the rules, and records which one answered."""

    def __init__(self, trace):
        self.t = trace
        self.claude = {"director": os.getenv("DAIR_BACKEND", "claude") == "claude", "reviewer": os.getenv("REASON_BACKEND", "claude") == "claude"}
        trace.data["backends"] = {k: "Claude" if v else "Rules" for k, v in self.claude.items()}

    def call(self, role, fn, *args):
        if not self.claude[role]:
            return None
        try:
            out, model = fn(*args)
        except reasoning.Unavailable as e:
            self.claude[role] = False
            self.t.data["backends"][role] = "Rules"
            self.t.add("gate", "fallback", f"{role.title()} switched to built-in rules: {e}.")
            return None
        self.t.data["backends"][role] = f"Claude ({model})"
        return out

    @staticmethod
    def results(res):
        return {k: {"summary": v[0], "records": v[1][:50]} for k, v in res.items()}

    def direct(self, res):
        left = [t for t in TOOLS if t not in res]
        if "hash_evidence" not in res or not left:
            return director(res)  # the evidence baseline always comes first
        a = self.call("director", reasoning.assess, self.results(res), left)
        if a is None:
            phase, order, why = director(res)
            order = [t for t in order if t in left]
            return (phase, order, why) if order else ("Scan", left, "Run the checks that are still outstanding.")
        order = [t for t in dict.fromkeys(a.priority_tools) if t in left]
        if a.next_phase == "Report" or not order:
            self.t.add("gate", "coverage", "Report held until every check has run: " + ", ".join(left))
            return "Scan", left, a.reasoning
        return a.next_phase, order, a.reasoning

    def understand(self, res):
        """With Claude, read the description in any language and answer in that language."""
        recs = res.get("user_report", ("", []))[1]
        if not recs or not recs[0]["text"]:
            return
        out = self.call("reviewer", reasoning.understand, recs[0]["text"], {k: v[1] for k, v in signs.SIGNS.items()})
        if out:
            for k in dict.fromkeys(out.signs):
                if k in signs.SIGNS and k != "other" and k not in [r["sign"] for r in recs]:
                    recs.append({**recs[0], "sign": k, "title": signs.SIGNS[k][1]})
            self.t.data["reply"] = out.reply
            self.t.add("reason", "understand", out.reply)

    def review_all(self, claims, res):
        floor = [review(c, res) for c in claims]
        sent = [{"claim_number": i, **{k: c[k] for k in ("title", "detail", "alternative")}, "cited_tools": c["tools"]} for i, c in enumerate(claims)]
        out = self.call("reviewer", reasoning.evaluate, sent, self.results(res)) if claims else None
        got = {r.claim_number: r for r in out.reviews} if out else {}
        final = []
        for i, (c, rule) in enumerate(zip(claims, floor)):
            r = got.get(i)
            if r is None:
                final.append((*rule[:2], ("Not reviewed by Claude, rule verdict used. " if out else "") + rule[2]))
            elif c.get("sign"):
                final.append(rule)  # a person's description is never upgraded to proof
            elif any(not res.get(x, ("", [], ""))[1] for x in c["tools"]):
                final.append(rule)  # a claim without evidence is never kept
            elif r.verdict == "CONFIRMED" and len(set(c["tools"])) < 2:
                final.append(("LIKELY", min(65, max(0, r.confidence)), "Capped at LIKELY because only one source is cited. " + r.reasoning))
            else:
                final.append((r.verdict, min(100, max(0, r.confidence)), r.reasoning))
        return final


def investigate(case, pace=0.0):
    cdir = CASES / case
    ev, t, res = cdir / "evidence", Trace(cdir, pace), {}
    try:
        (cdir / "reports" / "report.md").unlink(missing_ok=True)  # never leave a stale report beside a new run
        brain, notes = Brain(t), live_notes(ev)
        if notes:  # records of this computer are never sent anywhere, so Claude is not asked
            brain.claude = dict.fromkeys(brain.claude, False)
            t.data["backends"], t.data["live"] = dict.fromkeys(brain.claude, "Rules"), notes
        t.add("reason", "hypothesize", "H1 external intruder using stolen credentials. H2 malicious insider. H3 benign admin activity.")
        while True:
            phase, order, why = brain.direct(res)
            t.data["phase"] = phase
            t.add("director", "assess", why, work_order=order)
            if phase == "Report":
                break
            for name in order:
                summary, recs = run_tool(name, ev)
                res[name] = (summary, recs, t.add("tool", name, summary, records=recs[:50]))
        for name in LIVE_TOOLS if notes else ():
            summary, recs = run_tool(name, ev)
            res[name] = (summary, recs, t.add("tool", name, summary, records=recs[:50]))
        brain.understand(res)
        claims = propose_live(res) if notes else propose(res)
        for c, (verdict, conf, reason) in zip(claims, brain.review_all(claims, res)):
            cites = [res[x][2] for x in c["tools"] if x in res]
            rid = t.add("review", "challenge", f"{verdict}: {c['title']}. {reason}", cites=cites, verdict=verdict)
            t.data["findings"].append({"id": f"F{len(t.data['findings']) + 1:02d}", "title": c["title"], "technique": c["technique"], "detail": c["detail"], "subject": c["subject"], "when": c["when"], "sign": c.get("sign"),
                                       "alternative": c["alternative"], "verdict": verdict, "confidence": conf, "reason": reason, "cites": cites, "review": rid})
            t.save()
        t.data["story"], t.data["plan"] = story(t.data["findings"]), resolve(t.data["findings"], bool(notes))
        told = res.get("user_report", ("", []))[1]
        said = ev / "statement.json"
        t.data["scan"] = said.exists() and json.loads(said.read_text(encoding="utf-8")).get("scan") is True
        t.data["statement"] = told[0]["text"] if told else ""
        t.data["not_checked"] = list(notes["missing"].values()) if notes else [] if t.data["scan"] else ["Nothing here is confirmed, because no computer records were added."] if said.exists() and sum(1 for p in ev.iterdir()) == 1 else [f"{k}: {v[0].split(': ', 1)[1]}" for k, v in res.items() if v[0].startswith("NOT CHECKED") and k != "user_report"]
        same = hash_evidence(ev)[1] == res["hash_evidence"][1]
        t.data["integrity"] = same
        t.add("gate", "evidence_integrity", "Evidence hashes unchanged since the start" if same else "EVIDENCE CHANGED during the run")
        if not same:
            raise RuntimeError("evidence changed during the run, report withheld")
        safe_write(cdir / "reports" / "report.md", report(t.data))
        t.add("gate", "write_report", "Report written; rejected claims listed separately")
        t.data["status"] = "complete"
    except Exception as e:
        t.data["status"] = "failed"
        t.add("gate", "error", f"{type(e).__name__}: {e}")
    t.save()
    return t.data


def report(d):
    F = d["findings"]
    n = Counter(f["verdict"] for f in F)
    L = [f"# Investigation report: {d['case']}", "",
         f"{n['CONFIRMED']} confirmed, {n['LIKELY']} likely, {n['UNCERTAIN']} uncertain, {n['REJECTED']} rejected in review.", "",
         f"Director: {d['backends'].get('director')}. Reviewer: {d['backends'].get('reviewer')}. Confidence is the reviewer's score, not a measured probability."]
    if d["story"]:
        L += ["", "## What happened", ""] + [f"- {s['when'] or 'Time not recorded'}: {s['what']} ({s['finding']}, {s['verdict'].lower()})" for s in d["story"]]
    if d["plan"]:
        L += ["", "## How to fix it", "", "Standard response steps for the findings. These commands are for a person to run after approving each one. The fixes HACKSMITH can make itself are offered on the This computer screen.", ""]
        for i, p in enumerate(d["plan"], 1):
            L += [f"{i}. {p['stage']}: {p['action']} ({', '.join(p['findings'])})"]
            for label, cmd in (("Do", p["how"]), ("Check", p["check"])):
                if cmd:
                    L += ["", f"   {label}:", ""] + ["       " + x for x in cmd.split("\n")] + [""]
            if p["note"]:
                L += ["", "   " + p["note"], ""]
    if d["not_checked"]:
        L += ["", "## Not checked", ""] + [f"- {x}" for x in d["not_checked"]]
    for v in ("CONFIRMED", "LIKELY", "UNCERTAIN", "REJECTED"):
        if n[v]:
            L += ["", f"## {v.title()}"]
        for f in (f for f in F if f["verdict"] == v):
            L += ["", f"### {f['id']} {f['title']}", "", f"- ATT&CK: {f['technique'] or 'none'}", f"- Detail: {f['detail']}", f"- Confidence score: {f['confidence']}",
                  f"- Reviewer: {f['reason']}", f"- Alternative considered: {f['alternative']}", f"- Evidence: {', '.join(f['cites'])}"]
    return "\n".join(L) + "\n"


# ---------- synthetic demo case ----------
def make_demo():
    ev = CASES / "DEMO-001" / "evidence"
    if ev.exists():
        return
    ev.mkdir(parents=True)
    enc = base64.b64encode("Write-Output 'simulated beacon 203.0.113.77'".encode("utf-16le")).decode()
    D, bad = "2026-12-20T", "C:\\ProgramData\\upd\\svchelper.exe"
    h = lambda s: hashlib.sha256(s.encode()).hexdigest()
    E = [{"ts": f"{D}02:{10 + i}:05Z", "id": 4625, "user": "svc_backup", "ip": "203.0.113.77"} for i in range(14)]
    E += [{"ts": D + "08:01:10Z", "id": 4625, "user": "m.lee", "ip": "10.0.4.21"}, {"ts": D + "08:01:30Z", "id": 4624, "user": "m.lee", "ip": "10.0.4.21"},
          {"ts": D + "02:25:41Z", "id": 4624, "user": "svc_backup", "ip": "203.0.113.77"},
          {"ts": D + "02:31:02Z", "id": 7045, "name": "UpdHelper", "target": bad},
          {"ts": D + "01:00:00Z", "id": 4698, "name": "NightlyBackup", "target": "C:\\Program Files\\Northwind\\backup.exe"},
          {"ts": D + "02:58:19Z", "id": 1102, "user": "svc_backup"}]
    (ev / "events.jsonl").write_text("\n".join(json.dumps(e) for e in sorted(E, key=lambda e: e["ts"])), encoding="utf-8")

    def table(name, head, data):
        with (ev / name).open("w", encoding="utf-8", newline="") as f:
            csv.writer(f).writerows([head.split(",")] + data)
    ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    table("processes.csv", "pid,ppid,name,path,cmdline,signer", [
        ["612", "500", "services.exe", "C:\\Windows\\System32\\services.exe", "services.exe", "Microsoft"],
        ["2044", "612", "svchelper.exe", bad, bad, ""],
        ["3120", "612", "powershell.exe", ps, f"powershell.exe -nop -enc {enc}", "Microsoft"],
        ["4012", "612", "backup.exe", "C:\\Program Files\\Northwind\\backup.exe", "backup.exe --nightly", "Northwind"],
        ["5100", "4900", "explorer.exe", "C:\\Windows\\explorer.exe", "explorer.exe", "Microsoft"]])
    table("netconns.csv", "pid,laddr,raddr,rport,state", [["2044", "10.0.4.8", "203.0.113.77", "443", "ESTABLISHED"],
        ["4012", "10.0.4.8", "198.51.100.20", "443", "ESTABLISHED"], ["5100", "10.0.4.8", "10.0.4.2", "445", "ESTABLISHED"]])
    table("files.csv", "path,sha256,si_created,fn_created", [[bad, h("demo-bad"), "2019-03-18T21:44:00Z", D + "02:29:50Z"],
        ["C:\\Program Files\\Northwind\\backup.exe", h("demo-backup"), "2026-05-02T09:00:00Z", "2026-05-02T09:00:00Z"]])
    table("iocs.csv", "value,label", [["203.0.113.77", "Demo intel: C2 address"], [h("demo-bad"), "Demo intel: dropper hash"]])


# ---------- dashboard server (localhost only) ----------
STATIC = {"/stage.js": "stage.js", "/vendor/three.module.js": "vendor/three.module.js", "/vendor/three.core.js": "vendor/three.core.js", "/vendor/Geist.woff2": "vendor/Geist.woff2"}
def make_home():
    p = CASES / HOME / "evidence" / "statement.json"
    if not p.exists():
        intake.create_case(CASES, HOME, [], {"scan": True})


def overview():
    """What HACKSMITH did across every case, newest first, and how the checks of this computer went over time."""
    logs = {c: ACT.load(c) for c in case_names()}
    events = sorted(({**e, "case": c} for c, d in logs.items() for e in d["log"]), key=lambda e: e["at"], reverse=True)
    checks = sorted((h for d in logs.values() for h in d.get("history", [])), key=lambda h: h["at"], reverse=True)
    return {"events": events[:200], "history": checks[:365]}


def exit_with_parent():
    """The desktop app holds our input open. When it closes, even by a crash, this server stops too."""
    sys.stdin.buffer.read()
    os._exit(0)


RUNNING = set()
RLOCK = threading.Lock()


def case_names():
    return sorted(p.name for p in CASES.iterdir() if (p / "evidence").is_dir())


def claim_run(case):
    with RLOCK:
        if case in RUNNING:
            return False
        RUNNING.add(case)
        return True


def release_run(case):
    with RLOCK:
        RUNNING.discard(case)


def background(case):
    try:
        investigate(case, pace=0.7)
    finally:
        release_run(case)


def progress(case):
    p = CASES / case / "reports" / "progress.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def trace_view(case):
    """The stored trace plus the current fix steps and which of them the analyst has ticked off."""
    p = CASES / case / "reports" / "trace.json"
    if not p.exists():
        return {}
    for attempt in range(5):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            break
        except ValueError:  # caught mid-write by a running investigation
            if attempt == 4:
                raise
            time.sleep(0.05)
    if d["status"] == "complete":
        done = progress(case)
        d["plan"] = [{**s, "done": done.get(s["action"])} for s in resolve(d["findings"], bool(d.get("live")))]
    return d


def mark_step(case, action, done):
    if action not in [s["action"] for s in trace_view(case).get("plan", [])]:
        raise ValueError("unknown step")
    with RLOCK:
        p = progress(case)
        p.pop(action, None)
        if done:
            p[action] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        safe_write(CASES / case / "reports" / "progress.json", json.dumps(p, indent=1))


def look_at_home(case):
    """Save what this computer looks like now as a new case, investigate it, and return the case name."""
    if case != HOME:
        return None
    files, notes = live.build(json.loads(act.ps(live.COLLECT, 120, ARGUS_PID=str(os.getpid()))))
    name = datetime.now().strftime("PC-%Y-%m-%d-%H%M%S")
    intake.create_case(CASES, name, [{"name": k, "data": base64.b64encode(v).decode()} for k, v in files.items()], live=notes)
    if not claim_run(name):
        raise RuntimeError("already running")
    try:
        if investigate(name)["status"] != "complete":
            raise RuntimeError("the investigation failed")
    finally:
        release_run(name)
    return name


ACT = act.Actions(CASES, safe_write, look_at_home)
EAR = hear.Ear()


class Server(ThreadingHTTPServer):
    allow_reuse_address = False  # on Windows, reuse lets two copies silently share a port


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body, ctype="application/json"):
        body = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")  # no other website may put HACKSMITH in a hidden frame and steal clicks
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(body)

    def body(self, limit):
        size = self.headers.get("Content-Length", "0")
        return self.rfile.read(min(int(size), limit)) if size.isdigit() else b""

    def upload(self, case):
        size = self.headers.get("Content-Length", "")
        if not size.isdigit() or int(size) > intake.MAX_BYTES * 4 // 3 + 10_000:
            self.close_connection = True
            return self.reply(413, json.dumps({"error": "Uploads are limited to 20 MB in total."}))
        try:
            body = json.loads(self.rfile.read(int(size)))
            saved = intake.create_case(CASES, case, body["files"], body.get("statement"))
        except intake.Rejected as e:
            return self.reply(400, json.dumps({"error": str(e)}))
        except (ValueError, KeyError, TypeError):
            return self.reply(400, json.dumps({"error": "The upload was malformed."}))
        return self.reply(201, json.dumps({"case": case, "files": saved}))

    def handle_any(self, post):
        if self.headers.get("Host") not in (f"localhost:{PORT}", f"127.0.0.1:{PORT}"):
            return self.reply(403, "{}")
        if KEY and not hmac.compare_digest(self.headers.get("X-Argus-Key", "").encode(), KEY.encode()):
            return self.reply(403, "{}")
        u = urlparse(self.path)
        case = parse_qs(u.query).get("case", [""])[0]
        if not post and u.path == "/":
            return self.reply(200, (ROOT / "dashboard.html").read_bytes(), "text/html")
        if not post and u.path in STATIC:
            return self.reply(200, (ROOT / STATIC[u.path]).read_bytes(), "font/woff2" if u.path.endswith(".woff2") else "text/javascript")
        if not post and u.path == "/api/signs":
            return self.reply(200, json.dumps(signs.LANGUAGES))
        if post and u.path == "/api/spot" and self.headers.get("X-Argus"):
            raw = self.body(40_000)
            return self.reply(200, json.dumps(signs.spot(raw.decode("utf-8", "replace")[:4000])))
        if u.path == "/api/listen" and self.headers.get("X-Argus"):
            if post:
                kind = parse_qs(u.query).get("do", [""])[0]
                EAR.stop() if kind == "stop" else EAR.start(dictate=kind == "dictate")
            return self.reply(200, json.dumps(EAR.now))
        if not post and u.path == "/api/cases":
            return self.reply(200, json.dumps(case_names()))
        if not post and u.path == "/api/overview":
            return self.reply(200, json.dumps(overview()))
        if not post and u.path == "/api/sample":
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                for p in sorted((CASES / "DEMO-001" / "evidence").iterdir()):
                    z.write(p, p.name)
            return self.reply(200, buf.getvalue(), "application/zip")
        if post and u.path == "/api/upload" and self.headers.get("X-Argus"):
            return self.upload(case)
        if case not in case_names():
            return self.reply(404, "{}")
        if post and u.path == "/api/run" and self.headers.get("X-Argus"):
            if not claim_run(case):
                return self.reply(409, "{}")
            threading.Thread(target=background, args=(case,), daemon=True).start()
            return self.reply(202, "{}")
        if post and u.path == "/api/step" and self.headers.get("X-Argus"):
            try:
                body = json.loads(self.body(10_000))
                mark_step(case, body["action"], body["done"] is True)
            except (ValueError, KeyError, TypeError):
                return self.reply(400, "{}")
            return self.reply(200, "{}")
        if post and u.path == "/api/act" and self.headers.get("X-Argus"):
            try:
                body = json.loads(self.body(1000))
                ok = ACT.start(case, body["kind"], body.get("ids"))
            except (ValueError, KeyError, TypeError, AttributeError):
                return self.reply(400, "{}")
            return self.reply(202 if ok else 409, "{}")
        if not post and u.path == "/api/act":
            return self.reply(200, json.dumps(ACT.view(case)))
        if not post and u.path == "/api/pack":
            return self.reply(200, ACT.pack(case, trace_view(case)), "application/zip")
        if not post and u.path == "/api/trace":
            return self.reply(200, json.dumps(trace_view(case)))
        name = {"/api/report": "report.md"}.get(u.path)
        if post or not name:
            return self.reply(404, "{}")
        p = CASES / case / "reports" / name
        return self.reply(200, p.read_bytes() if p.exists() else "{}", "application/json" if name.endswith("json") else "text/plain")

    def do_GET(self):
        self.handle_any(False)

    def do_POST(self):
        self.handle_any(True)


if __name__ == "__main__":
    make_demo()
    if sys.argv[1:2] == ["run"]:
        name = sys.argv[2] if len(sys.argv) > 2 else "DEMO-001"
        if name not in case_names():
            sys.exit(f"unknown case: {name}")
        d = investigate(name)
        for f in d["findings"]:
            print(f"{f['verdict']:<10} {f['confidence']:>3}  {f['title']}")
        print(f"status: {d['status']}  evidence unchanged: {d.get('integrity')}")
    else:
        make_home()
        if KEY:
            threading.Thread(target=exit_with_parent, daemon=True).start()
        try:
            httpd = Server(("127.0.0.1", PORT), Handler)
        except OSError:
            sys.exit(f"Port {PORT} is in use. Stop the other copy, or set PORT to another number.")
        print(f"HACKSMITH dashboard: http://localhost:{PORT}", flush=True)
        httpd.serve_forever()
