"""What HACKSMITH does after a case is filed, on the computer it runs on.
The check and the watch only read. A scan or a fix happens only when the person approves it.
Commands are fixed text: anything variable is passed through environment variables, never pasted into a command."""
import hashlib
import io
import json
import os
import re
import subprocess
import threading
import time
import zipfile
from datetime import datetime, timezone

import fixes

LOCK = threading.RLock()
CHANGE = threading.Lock()  # one change to the computer at a time
BUSY, WATCH = set(), {}  # work in progress lives in memory, so a restart never leaves a stuck "running"
WATCH_SECONDS = 60

SNAPSHOT = r"""
$ErrorActionPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$remote='^(anydesk|teamviewer|rustdesk|screenconnect.*|ultraviewer.*|supremo.*|remotepc.*|logmein.*|ateraagent|srserver|tvnserver|winvnc.*|quickassist|ammyy.*|aa_v3|client32|remoting_host)$'
$procs=@(Get-Process)
$o=@{}
$m=Get-MpComputerStatus
$o.defender=if($m){@{on=[bool]($m.AntivirusEnabled -and $m.RealTimeProtectionEnabled);age=[int]$m.AntivirusSignatureAge}}else{$null}
$o.accounts=@(Get-LocalUser | Where-Object Enabled | ForEach-Object {[string]$_.Name})
$o.startup=@(Get-CimInstance Win32_StartupCommand | ForEach-Object {@{name=[string]$_.Name;command=[string]$_.Command;where=[string]$_.Location}})
$o.tasks=@(Get-ScheduledTask | Where-Object {$_.TaskPath -eq '\' -and $_.State -ne 'Disabled'} | ForEach-Object {[string]$_.TaskName})
$o.me=[string]$env:USERNAME
$o.remote=@($procs | Where-Object {$_.ProcessName -match $remote} | ForEach-Object {@{pid=$_.Id;name=[string]$_.ProcessName;path=[string]$_.Path}})
if(-not $env:ARGUS_LIGHT){
 $o.threats=$null
 if($m){$o.threats=@(Get-MpThreatDetection | Where-Object {$_.InitialDetectionTime -gt (Get-Date).AddDays(-30)} | ForEach-Object {@{name=[string](Get-MpThreat -ThreatID $_.ThreatID).ThreatName;handled=[bool]$_.ActionSuccess;at=$_.InitialDetectionTime.ToUniversalTime().ToString('s');files=@($_.Resources | Where-Object {$_ -like 'file:_*'} | ForEach-Object {[string]$_.Substring(6)})}})}
 $o.hosts=@(Get-Content (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') | Where-Object {$_ -match '^\s*[0-9a-fA-F:.]+\s+\S' -and $_ -notmatch 'localhost|docker\.internal'} | ForEach-Object {[string]$_.Trim()})
 $o.services=@(Get-CimInstance Win32_Service | Where-Object {$_.StartMode -ne 'Disabled' -and $_.PathName -and $_.PathName -notmatch '(?i)^\W*C:\\(Windows|Program Files( \(x86\))?|ProgramData\\Microsoft)\\'} | ForEach-Object {@{name=[string]$_.Name;mode=[string]$_.StartMode}})
 # Without permission Windows answers a filtered question with "nothing found", so read one event first.
 try{Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop | Out-Null; $o.failed=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 500 -ErrorAction Stop).Count}
 catch{$o.failed=if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){0}else{$null}}
 $net=@(Get-NetTCPConnection -State Established | Where-Object {$_.RemoteAddress -notmatch '^(127\.|::1|0\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80)'} | Select-Object -ExpandProperty OwningProcess -Unique)
 $roots=@($env:USERPROFILE,$env:PUBLIC,$env:TEMP,$env:ProgramData)
 $mine=@($procs | Where-Object {$q=$_.Path; $net -contains $_.Id -and $q -and @($roots | Where-Object {$q.StartsWith($_,'OrdinalIgnoreCase')}).Count} | Select-Object -ExpandProperty Path -Unique | Select-Object -First 25)
 $o.online=$mine.Count
 $o.unsigned=@($mine | Where-Object {(Get-AuthenticodeSignature -LiteralPath $_).Status -ne 'Valid'} | ForEach-Object {[string]$_})
}
ConvertTo-Json -InputObject $o -Depth 4 -Compress
"""
SCAN = "$ErrorActionPreference='Stop'; Start-MpScan -ScanType QuickScan"
FULL = "$ErrorActionPreference='Stop'; Start-MpScan -ScanType FullScan"
FOLDER = "$ErrorActionPreference='Stop'; Start-MpScan -ScanType CustomScan -ScanPath $env:ARGUS_PATH"
SCANS = ("scan", "fullscan", "folder")


def ps(script, timeout, **env):
    r = subprocess.run([fixes.POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, timeout=timeout,
                       env={**os.environ, **env}, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode:
        raise RuntimeError("the Windows command failed")
    return r.stdout.decode("utf-8", "replace")


def judge(s, claims=(), fixed=(), source="your evidence", signs=None):
    """Turn a snapshot into results. 'look' means unusual, not proven bad; 'unknown' means it could not be checked."""
    out, active = [], {f["id"] for f in fixed}

    def add(label, state, detail, *offers):
        out.append({"label": label, "state": state, "detail": detail, "fixes": [f for f in offers if f and f["id"] not in active]})

    d = s.get("defender")
    if not d:
        add("Virus protection", "unknown", "Windows Defender didn't answer. Another antivirus may be in charge.")
    elif not d["on"]:
        add("Virus protection", "alert", "Windows Defender is switched off.", fixes.make("defender", "Switch Windows Defender back on"))
    elif d["age"] > 7:
        add("Virus protection", "look", f"Defender is on, but its virus list is {d['age']} days old.", fixes.make("update", "Update the virus list"))
    else:
        add("Virus protection", "ok", "Windows Defender is on and up to date.")
    t = s.get("threats")
    if t is None:
        add("Recent viruses", "unknown", "Windows Defender's history couldn't be read.")
    else:
        names, left = ", ".join(sorted({x["name"] for x in t if x["name"]})[:3]), sum(not x["handled"] for x in t)
        add("Recent viruses", "alert" if left else "look" if t else "ok",
            f"Defender detected {len(t)} in the last 30 days{': ' + names if names else ''}. " + (f"{left} not dealt with yet." if left else "It blocked all of them.") if t else "None detected in the last 30 days.", *[fixes.quarantine(p, virus=True) for x in t if not x["handled"] for p in x.get("files") or []],
            fixes.make("threats", "Let Defender remove the viruses it found") if left else None)
    r = s.get("remote") or []
    for p in r:
        add("Remote control", "alert", f"{p['name']} is running. It can let someone else use this computer.", fixes.make("stop", f"Stop {p['name']} now", pid=p["pid"], name=p["name"]))
    if not r:
        add("Remote control", "ok", "No known remote-control app is running.")
    n = s.get("failed")
    add("Failed sign-ins to this computer", "unknown" if n is None else "alert" if n >= 10 else "ok",
        "Windows only shows this to an administrator." if n is None else f"{n} in the last 24 hours.")
    bad = [x["name"] for x in s.get("startup") or [] if re.search(r"mshta|wscript|cscript|-e(nc\w*)?\s+[A-Za-z0-9+/=]{30}", x["command"], re.I)]
    temp = [x["name"] for x in s.get("startup") or [] if "\\temp\\" in x["command"].lower() and x["name"] not in bad]
    add("Programs that start by themselves", "alert" if bad else "look" if temp else "ok", f"Uses a common hiding trick: {', '.join(bad)}." if bad else
        f"Runs from a temporary folder: {', '.join(temp)}. Fine if you know the program." if temp else f"{len(s.get('startup') or [])} found, none using common hiding tricks.", *[f for x in s.get("startup") or [] if x["name"] in bad + temp for f in (fixes.startup(x), fixes.quarantine(fixes.program_file(x["command"])))])
    paths = [p for p in s.get("unsigned") or [] if fixes.program(p)["id"] not in active]
    u = [p.replace("/", "\\").split("\\")[-1] for p in paths]
    add("Unknown programs using the internet", "look" if u else "ok", f"No valid signature: {', '.join(u[:5])}. Fine if you installed them." if u else "None found in the usual hiding places.", *[f for p in paths[:5] for f in (fixes.program(p), fixes.quarantine(p))])
    h = s.get("hosts") or []
    add("Website redirects", "look" if h else "ok", f"{len(h)} custom entries can redirect websites on this computer." if h else "No websites are being redirected.", fixes.make("hosts", "Remove the website redirects", lines=h) if h else None)
    if signs is not None:  # what the investigation of this computer's own records found
        done = {str(v).lower() for f in fixed for v in f["args"].values()}
        left = [x["title"] for x in signs if x["verdict"] == "LIKELY" and x["technique"] and str(x["subject"]).lower() not in done]
        unsure = sum(x["verdict"] == "UNCERTAIN" for x in signs)
        add("Signs of a break-in", "alert" if left else "ok", f"{'; '.join(left[:3])}{f', and {len(left) - 3} more' if len(left) > 3 else ''}. This is likely, not certain." if left else
            "None found in the records I could read." + (f" {unsure} small {'thing' if unsure == 1 else 'things'} couldn't be settled." if unsure else ""))
    for kind, subject in claims:
        fold = lambda names: next((x for x in names if x.lower() == subject.lower()), None)
        if kind == "T1070.006":
            f = fixes.quarantine(subject)
            if f:
                add(f"File from {source}", "alert", f"{subject} is on this computer.", f)
        elif kind == "T1071":
            f = fixes.address(subject)
            if f:
                off = f["id"] in active
                add(f"Address from {source}", "ok" if off else "alert", f"{subject} is blocked on this computer." if off else f"{subject} looks suspicious and isn't blocked by HACKSMITH yet.", f)
        else:
            word, kindof, here = {"T1543.003": ("service", "service", fold([x["name"] for x in s.get("services") or []])),
                                  "T1053.005": ("scheduled task", "task", fold(s.get("tasks") or [])),
                                  "T1110": ("account", "account", fold(s.get("accounts") or []))}[kind]
            if here and here.lower() == (s.get("me") or "").lower():
                add(f"Account from {source}", "alert", f"{here} is the account you are using, so I won't switch it off. Change its password.")
            elif here:
                mode = {"mode": "Automatic" if any(x["name"] == here and x["mode"] == "Auto" for x in s["services"]) else "Manual"} if kindof == "service" else {}
                add(f"{word.capitalize()} from {source}", "alert", f"{here} is active on this computer.", fixes.make(kindof, f"Switch off the {word} {here}", name=here, **mode))
            else:
                add(f"{word.capitalize()} from {source}", "ok", f"{subject} isn't active on this computer.")
    return sorted(out, key=lambda x: ["alert", "look", "unknown", "ok"].index(x["state"]))


def changes(old, new):
    """What appeared since the last look."""
    names = lambda s, k: {x if isinstance(x, str) else x["name"] for x in s.get(k) or []}
    out = [f"{text}: {n}" for k, text in (("accounts", "New user account"), ("startup", "New program that starts by itself"), ("tasks", "New scheduled task"), ("remote", "Remote-control app started"))
           for n in sorted(names(new, k) - names(old, k))]
    if (old.get("defender") or {}).get("on") and new.get("defender") and not new["defender"]["on"]:
        out.append("Virus protection was switched off")
    return out


class Actions:
    def __init__(self, cases, write, investigate=None):
        self.cases, self.write, self.investigate = cases, write, investigate

    def load(self, case):
        p = self.cases / case / "reports" / "actions.json"
        with LOCK:
            return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"check": None, "log": []}

    def save(self, case, text, alert=False, say=False, **parts):
        with LOCK:
            d = {**self.load(case), **parts}
            d["log"].append({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "text": text, "alert": alert, "say": say})
            self.write(self.cases / case / "reports" / "actions.json", json.dumps(d, indent=1, ensure_ascii=False))

    def view(self, case):
        d = self.load(case)
        d["busy"] = [k for k, c in list(BUSY) if c == case]
        d["watching"] = case in WATCH
        return d

    def start(self, case, kind, ids=None):
        """Start one action. Returns False when it isn't allowed or is already running."""
        if kind == "watch":
            with LOCK:
                if case in WATCH:
                    WATCH.pop(case).set()
                    self.save(case, "Stopped watching.")
                    return True
                WATCH[case] = quit = threading.Event()
            self.save(case, "Started watching this computer.")
            threading.Thread(target=self.watch, args=(case, quit), daemon=True).start()
            return True
        job = {"check": self.look, "scan": self.scan, "fullscan": self.fullscan, "folder": self.folder, "fix": self.fix, "undo": self.undo, "delete": self.delete}.get(kind)
        with LOCK:
            if not job or (kind, case) in BUSY or kind in SCANS and any(k in SCANS for k, _ in BUSY) or kind in ("fix", "undo", "delete") and BUSY & {(k, case) for k in ("fix", "undo", "delete")}:
                return False
            BUSY.add((kind, case))
        threading.Thread(target=self.guarded, args=(job, kind, case, ids), daemon=True).start()
        return True

    def guarded(self, job, kind, case, ids):
        try:
            job(case, ids)
        except Exception:
            self.save(case, "The virus scan couldn't run. Another antivirus may be in charge, or the folder is gone." if kind in ("fullscan", "folder") else {"check": "The check of this computer didn't finish.", "scan": "The virus scan couldn't run. Another antivirus may be in charge.",
                             "fix": "That fix couldn't be made. Check again and retry.", "undo": "That couldn't be undone.", "delete": "That file couldn't be deleted. It is still blocked."}[kind], True)
        finally:
            with LOCK:
                BUSY.discard((kind, case))

    def look(self, case, _=None):
        """The check, and at the same time an investigation of this computer's own records."""
        def investigate():
            try:
                name = self.investigate and self.investigate(case)
                if name:
                    self.save(case, f"Investigated this computer's records. The evidence is in case {name}.", story=name)
            except Exception:
                self.save(case, "I couldn't investigate this computer's records. The other checks still ran.", True, story=None)
        t = threading.Thread(target=investigate, daemon=True)
        t.start()
        return self.check(case, first=t.join)

    def check(self, case, _=None, first=None):
        snap = json.loads(ps(SNAPSHOT, 90))
        if first:
            first()
        told = self.load(case).get("story")
        p, claims, signs = self.cases / (told or case) / "reports" / "trace.json", [], None
        if p.exists():
            signs = json.loads(p.read_text(encoding="utf-8")).get("findings", []) if told else None
            claims = list(dict.fromkeys((f["technique"], f["subject"]) for f in json.loads(p.read_text(encoding="utf-8")).get("findings", [])
                                        if f["verdict"] in ("CONFIRMED", "LIKELY") and f.get("subject") and f["technique"] in ("T1071", "T1543.003", "T1053.005", "T1110", "T1070.006")))
        items = judge(snap, claims, self.load(case).get("fixed", []), "this computer's records" if told else "your evidence", signs)
        n = sum(i["state"] in ("alert", "look") for i in items)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.save(case, f"Checked this computer: {n} of {len(items)} results need a look." if n else "Checked this computer: nothing suspicious found.", check={"at": now, "items": items},
                  history=(self.load(case).get("history", []) + [{"at": now, "look": n, "total": len(items), "what": [i["label"] for i in items if i["state"] in ("alert", "look")]}])[-365:])
        return snap

    def fullscan(self, case, _=None):
        self.scan(case, began="Started a full Windows Defender scan. This can take hours, and you can keep working.", script=FULL, limit=12 * 3600)

    def folder(self, case, ids=None):
        path = os.path.abspath((ids or [""])[0])
        if not (ids and os.path.isdir(path)):
            raise ValueError("no such folder")
        self.scan(case, began=f"Started a virus scan of {path}.", script=FOLDER, ARGUS_PATH=path)

    def scan(self, case, _=None, began="Started a Windows Defender quick scan.", script=SCAN, limit=3600, **env):
        self.save(case, began)
        began = datetime.now(timezone.utc).isoformat(timespec="seconds")[:19]
        ps(script, limit, **env)
        snap = self.check(case)
        new = [t for t in snap.get("threats") or [] if t["at"] >= began]
        self.save(case, f"The virus scan finished and found {len(new)}: {', '.join(sorted({t['name'] for t in new}))}." if new else "The virus scan finished. It found no viruses." if snap.get("threats") is not None else "The virus scan finished, but I couldn't read the result.", say=True)
        # Files Defender calls a virus but hasn't dealt with are blocked at once. Deleting them waits for a yes.
        ids = [f["id"] for i in self.load(case)["check"]["items"] if i["label"] == "Recent viruses" for f in i["fixes"] if f["kind"] == "quarantine"]
        if ids:
            self.fix(case, ids)

    def fix(self, case, ids):
        """Repair what the check found, then check again so the result is proven rather than assumed."""
        offered = {f["id"]: f for i in (self.load(case)["check"] or {"items": []})["items"] for f in i.get("fixes", [])}
        picked = [offered[i] for i in dict.fromkeys(ids or []) if i in offered]
        if not picked or len(picked) != len(set(ids)):
            raise ValueError("only fixes offered by the last check can be used")
        with CHANGE:
            done, failed = fixes.apply(ps, picked)
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with LOCK:
            kept = [f for f in self.load(case).get("fixed", []) if f["id"] not in {d["id"] for d in done}]
            if done:
                self.save(case, f"Fixed: {'; '.join(f['label'] for f in done)}.", say=True, fixed=kept + [{**f, "at": now} for f in done])
            if failed:
                self.save(case, f"Not fixed: {'; '.join(f['label'] for f in failed)}. Windows refused, or permission wasn't given.", True)
        self.look(case)

    def undo(self, case, ids):
        picked = [f for f in self.load(case).get("fixed", []) if f["id"] in (ids or []) and f["undo"]]
        if not picked:
            raise ValueError("nothing to undo")
        with CHANGE:
            done, failed = fixes.apply(ps, picked, undo=True)
        with LOCK:
            gone = {f["id"] for f in done}
            if done:
                self.save(case, f"Undone: {'; '.join(f['label'] for f in done)}.", say=True, fixed=[f for f in self.load(case)["fixed"] if f["id"] not in gone])
            if failed:
                self.save(case, f"Not undone: {'; '.join(f['label'] for f in failed)}. Windows refused, or permission wasn't given.", True)
        self.check(case)

    def delete(self, case, ids):
        """Delete blocked files for good. Runs only after the person answered yes to that question."""
        picked = [f for f in self.load(case).get("fixed", []) if f["id"] in (ids or []) and f["kind"] == "quarantine"]
        if not picked:
            raise ValueError("only blocked files can be deleted")
        for f in picked:
            with CHANGE:
                fixes.delete_file(f)
            with LOCK:
                self.save(case, f"Deleted for good: {f['args']['path']}.", say=True, fixed=[x for x in self.load(case)["fixed"] if x["id"] != f["id"]])

    def watch(self, case, quit):
        old = None
        while not quit.is_set():
            try:
                new = json.loads(ps(SNAPSHOT, 90, ARGUS_LIGHT="1"))
                for text in changes(old, new) if old and not quit.is_set() else []:
                    self.save(case, text, True)
                old = new
            except Exception:
                pass  # one failed look is retried on the next round
            quit.wait(WATCH_SECONDS)

    def pack(self, case, trace):
        """Everything about the case in one ZIP, with a summary a bank, the police or an IT team can read."""
        d, root = self.load(case), self.cases / case
        L = [f"INCIDENT SUMMARY: {case}", f"Prepared by HACKSMITH on {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC", ""]
        if trace.get("statement"):
            L += ["WHAT THE PERSON REPORTED (in their own words)", trace["statement"], ""]
        L += ["FINDINGS"] + [f"- {f['title']} ({'reported, not confirmed' if f.get('sign') else f['verdict'].lower()})" for f in trace.get("findings", []) if f["verdict"] != "REJECTED"] + [""]
        if d["check"]:
            L += [f"CHECK OF THE COMPUTER RUNNING HACKSMITH ({d['check']['at']})"] + [f"- {i['label']}: {i['detail']}" for i in d["check"]["items"]] + [""]
        L += ["WHAT HACKSMITH DID"] + [f"- {e['at']}  {e['text']}" for e in d["log"]] + ["", "FILE FINGERPRINTS (SHA-256)"]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for p in sorted(x for x in root.rglob("*") if x.is_file()):
                raw = p.read_bytes()
                z.writestr(p.relative_to(root).as_posix(), raw)
                L.append(f"{hashlib.sha256(raw).hexdigest()}  {p.relative_to(root).as_posix()}")
            z.writestr("SUMMARY.txt", "\ufeff" + "\r\n".join(L))
        return buf.getvalue()
