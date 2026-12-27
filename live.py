"""Turns the real state of this computer into evidence files, so the investigation can run on them.
It only reads. What Windows refuses to show is written down as missing, never as clean."""
import csv
import io
import json
import re

DAYS = 30
# Folders any program can write to without asking. Software normally installs somewhere else.
WRITABLE = re.compile(r"\\(temp|programdata|public|downloads)\\", re.I)
SCRIPT_HOST = re.compile(r"^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe$", re.I)
HIDING = re.compile(r"\bmshta\b|\s[-/]e(c|n\w*)?\s+[A-Za-z0-9+/=]{30}|\b(wscript|cscript)\b.*\\(temp|appdata|public|downloads)\\", re.I)
SECRET = re.compile(r"(?i)([-/\w]*(?:password|passwd|pwd|token|secret|api[-_]?key)\w*)(\s*[=:]\s*|\s+)(\"[^\"]*\"|\S+)")

COLLECT = r"""
$ErrorActionPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
$since=(Get-Date).AddDays(-%d); $utc={param($d) if($d){([datetime]$d).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')}else{''}}
$exe={param($c) $c=[Environment]::ExpandEnvironmentVariables([string]$c) -replace '^\\SystemRoot',$env:SystemRoot; if($c -match '^\s*"([^"]+)"'){$matches[1]}elseif($c -match '(?i)^\s*(.+?\.(exe|com|scr|bat|cmd|ps1|vbs|js|hta|dll|sys))(?=[\s,]|$)'){$matches[1]}else{''}}
$o=@{missing=@()}
$all=@(Get-CimInstance Win32_Process)
$o.processes=@($all | Where-Object {$_.ProcessId -ne $PID} | ForEach-Object {@{pid=[string]$_.ProcessId;ppid=[string]$_.ParentProcessId;name=[string]$_.Name;path=[string]$_.ExecutablePath;cmdline=[string]$_.CommandLine;started=(& $utc $_.CreationDate)}})
$o.connections=@(Get-NetTCPConnection -State Established | ForEach-Object {@{pid=[string]$_.OwningProcess;laddr=[string]$_.LocalAddress;raddr=[string]$_.RemoteAddress;rport=[string]$_.RemotePort;state='ESTABLISHED'}})
$ev=@()
try{Get-WinEvent -LogName System -MaxEvents 1 -ErrorAction Stop | Out-Null
 $ev+=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';Id=7045;StartTime=$since} -MaxEvents 300 | ForEach-Object {@{ts=(& $utc $_.TimeCreated);id=7045;name=[string]$_.Properties[0].Value;target=[string]$_.Properties[1].Value;exe=(& $exe $_.Properties[1].Value)}})
 $ev+=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Eventlog';Id=104;StartTime=$since} -MaxEvents 50 | ForEach-Object {$x=([xml]$_.ToXml()).Event.UserData.LogFileCleared; @{ts=(& $utc $_.TimeCreated);id=104;user=[string]$x.SubjectUserName;log=[string]$x.Channel}})
}catch{$o.missing+='system'}
# Without permission Windows answers a filtered question with "nothing found". Reading one event first tells the two apart.
try{Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop | Out-Null
 $ev+=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625;StartTime=$since} -MaxEvents 2000 | ForEach-Object {@{ts=(& $utc $_.TimeCreated);id=4625;user=[string]$_.Properties[5].Value;ip=[string]$_.Properties[19].Value}})
 if($ev | Where-Object {$_.id -eq 4625}){$ev+=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624;StartTime=$since} -MaxEvents 5000 | Where-Object {$_.Properties[8].Value -in 3,10} | ForEach-Object {@{ts=(& $utc $_.TimeCreated);id=4624;user=[string]$_.Properties[5].Value;ip=[string]$_.Properties[18].Value}})}
 $ev+=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102;StartTime=$since} -MaxEvents 50 | ForEach-Object {@{ts=(& $utc $_.TimeCreated);id=1102;user=[string]$_.Properties[1].Value}})
}catch{$o.missing+='security'}
try{Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 1 -ErrorAction Stop | Out-Null
 $ev+=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116;StartTime=$since} -MaxEvents 200 | ForEach-Object {$d=@{}; foreach($n in ([xml]$_.ToXml()).Event.EventData.Data){$d[$n.Name]=[string]$n.'#text'}; @{ts=(& $utc $_.TimeCreated);id=1116;name=$d['Threat Name'];target=$d['Path']}})
}catch{$o.missing+='defender'}
$o.events=$ev
$auto=@(Get-CimInstance Win32_StartupCommand | ForEach-Object {@{kind='startup entry';name=[string]$_.Name;target=[string]$_.Command;exe=(& $exe $_.Command);created=''}})
$auto+=@(Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled'} | ForEach-Object {$t=$_; foreach($a in @($t.Actions | Where-Object {$_.Execute})){$c=([string]$a.Execute+' '+[string]$a.Arguments).Trim(); @{kind='scheduled task';name=[string]$t.TaskName;target=$c;exe=[Environment]::ExpandEnvironmentVariables(([string]$a.Execute).Trim('"'));created=$(if($t.Date){& $utc $t.Date}else{''})}}})
$o.autostart=$auto
# Signatures are slow to read, so only for what matters: programs online, outside protected folders, or starting by themselves.
$online=@{}; $o.connections | Where-Object {$_.raddr -notmatch '^(127\.|::1|0\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80)'} | ForEach-Object {$online[$_.pid]=1}
$want=@($o.processes | Where-Object {$_.path -and ($online[$_.pid] -or $_.path -notmatch '(?i)^C:\\(Windows|Program Files( \(x86\))?)\\')} | ForEach-Object {$_.path})+@($auto | ForEach-Object {$_.exe})+@($ev | Where-Object {$_.exe} | ForEach-Object {$_.exe})
$o.signers=@{}
foreach($p in ($want | Where-Object {$_} | Sort-Object -Unique)){
 $o.signers[$p]=if($p -match '(?i)^C:\\Program Files\\WindowsApps\\'){'Windows app package'}elseif(-not (Test-Path -LiteralPath $p)){'file not found'}else{
  $s=Get-AuthenticodeSignature -LiteralPath $p; if($s.Status -eq 'Valid'){[string]$s.SignerCertificate.GetNameInfo('SimpleName',$false)}elseif($s.Status -in 'NotSigned','HashMismatch','NotTrusted','UnknownError'){''}else{'could not be read'}}}
$me=$all | Where-Object {$_.ProcessId -eq [int]$env:ARGUS_PID}; $o.own=@($me.ExecutablePath,($all | Where-Object {$_.ProcessId -eq $me.ParentProcessId}).ExecutablePath)
ConvertTo-Json -InputObject $o -Depth 5 -Compress
""" % DAYS


def hide(text):
    """Passwords and keys typed on a command line are not evidence and must not be stored."""
    return SECRET.sub(lambda m: f"{m[1]}{m[2]}[hidden]", text)


def program_name(command):
    m = re.match(r'\s*"?(.+?\.exe)\b', command, re.I)
    return re.split(r"[\\/]", m[1])[-1] if m else "a program"


def table(head, records):
    out = io.StringIO(newline="")
    w = csv.DictWriter(out, head, extrasaction="ignore")
    w.writeheader()
    w.writerows(records)
    return out.getvalue().encode()


def build(s):
    """Evidence files, and a note of what was looked at and what could not be, from one collection."""
    signers = {k.lower(): v for k, v in (s.get("signers") or {}).items()}
    own = {p.lower() for p in s.get("own") or [] if p and re.search(r"argus-engine\.exe$|HACKSMITH\.exe$", p, re.I)}

    def signer(path):
        return "HACKSMITH, this app" if path.lower() in own else signers.get(path.lower(), "not checked") if path else "not visible"
    procs = [{**p, "signer": signer(p["path"]), "cmdline": hide(p["cmdline"]) if SCRIPT_HOST.match(p["name"]) else ""} for p in s.get("processes") or []]
    auto = [{**a, "target": hide(a["target"]), "signer": signer(a["exe"]) if a["exe"] else "not checked"} for a in s.get("autostart") or []]
    events = [{**{k: v for k, v in e.items() if k != "exe"}, **({"target": hide(e["target"] or "")} if "target" in e else {}), **({"signer": signer(e["exe"]) if e["exe"] else "not checked"} if "exe" in e else {})}
              for e in sorted(s.get("events") or [], key=lambda e: e["ts"])]
    # One harmless line, so an event log with nothing of interest is still evidence that the log was read.
    lines = [json.dumps({"ts": e.pop("ts"), "id": e.pop("id"), **e}, ensure_ascii=False) for e in events] or ['{"ts": "", "id": 0}']
    files = {"processes.csv": table(["pid", "ppid", "name", "path", "cmdline", "signer", "started"], procs),
             "netconns.csv": table(["pid", "laddr", "raddr", "rport", "state"], s.get("connections") or []),
             "autostart.csv": table(["kind", "name", "target", "signer", "created"], auto),
             "events.jsonl": "\n".join(lines).encode()}
    lost, missing = s.get("missing") or [], {}
    if "security" in lost:
        missing["logons"] = "Sign-ins and password guessing, and whether the security log was wiped: Windows only shows these to an administrator."
    if "system" in lost:
        missing["services"] = "Installed services and wiped logs: Windows didn't let me read its system log."
    if "defender" in lost:
        missing["defender"] = "Viruses found earlier: Windows Defender's log couldn't be read."
    hidden = sum(not p["path"] for p in procs)
    if hidden:
        missing["programs"] = f"{hidden} programs that belong to Windows or another user: I can see their names, but not their files."
    missing["timestomp"] = "Faked file dates: that needs a copy of the whole disk."
    missing["ioc_scan"] = "Known attacker addresses: I have no threat list to compare with."
    return files, {"missing": missing, "seen": {"programs": len(procs), "connections": len(s.get("connections") or []), "autostart": len(auto), "days": DAYS}}
