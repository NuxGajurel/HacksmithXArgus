"""Repairs HACKSMITH can make on this computer after the person approves them.
Each fix is fixed text. Its details travel as base64 JSON, so a hostile name can never become part of a command.
Every script throws unless it can see that the change really happened. Those with an "undo" can be reversed."""
import base64
import hashlib
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

# Always Windows' own PowerShell, by full path: a planted powershell.exe in the current folder must never run, least of all as administrator.
POWERSHELL = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")
REG = "Invoke-CimMethod -Namespace root/default -ClassName StdRegProv -MethodName "
# The registry is changed through Windows' own management service, so it works the same however HACKSMITH was started.
READ_STARTUP = """$k=[Microsoft.Win32.RegistryKey]::OpenBaseKey($(if($a.hklm){'LocalMachine'}else{'Users'}),'Registry64').OpenSubKey($a.key)
$v=$k.GetValue($a.name,$null,'DoNotExpandEnvironmentNames'); if($null -eq $v){throw 'missing'}
@{value=[string]$v;kind=[string]$k.GetValueKind($a.name)} | ConvertTo-Json -Compress"""
HIVE = "$h=[uint32]$(if($a.hklm){2147483650}else{2147483651}); "
RULE = """$x=@{Name=$a.rule;DisplayName=$a.rule;Direction='Outbound';Action='Block'}; if($a.program){$x.Program=$a.program}else{$x.RemoteAddress=$a.address}
Get-NetFirewallRule -Name $a.rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule; New-NetFirewallRule @x | Out-Null"""
HOSTS = "$f=Join-Path $env:SystemRoot 'System32\\drivers\\etc\\hosts'; "

# kind: needs administrator, what to do, how to undo it (None when there is nothing sensible to put back)
KINDS = {
    "stop": (False, """$p=Get-Process -Id ([int]$a.pid); if([string]$p.ProcessName -cne $a.name){throw 'changed'}
Stop-Process -InputObject $p -Force; if(-not $p.WaitForExit(5000)){throw 'still running'}""", None),
    "startup": (False, HIVE + "$r=" + REG + "DeleteValue -Arguments @{hDefKey=$h;sSubKeyName=$a.key;sValueName=$a.name}; if($r.ReturnValue){throw 'refused'}",
                HIVE + "$m=if($a.kind -eq 'ExpandString'){'SetExpandedStringValue'}else{'SetStringValue'}; $r=" + REG
                + "$m -Arguments @{hDefKey=$h;sSubKeyName=$a.key;sValueName=$a.name;sValue=$a.value}; if($r.ReturnValue){throw 'refused'}"),
    "block": (True, RULE, "Remove-NetFirewallRule -Name $a.rule"),
    "hosts": (True, HOSTS + "$l=@(Get-Content -LiteralPath $f); Set-Content -LiteralPath $f -Encoding ASCII -Value @($l | Where-Object {$a.lines -cnotcontains $_.Trim()})",
              HOSTS + "Add-Content -LiteralPath $f -Encoding ASCII -Value @('')+@($a.lines)"),
    "defender": (True, "Set-MpPreference -DisableRealtimeMonitoring $false; Start-Sleep 3; if(-not (Get-MpComputerStatus).RealTimeProtectionEnabled){throw 'still off'}", None),
    "update": (True, "Update-MpSignature", None),
    "threats": (True, "Remove-MpThreat", None),
    "task": (True, "Disable-ScheduledTask -TaskPath '\\' -TaskName $a.name | Out-Null", "Enable-ScheduledTask -TaskPath '\\' -TaskName $a.name | Out-Null"),
    "service": (True, """$s=@(Get-Service | Where-Object {$_.Name -eq $a.name}); if($s.Count -ne 1){throw 'missing'}
Set-Service -Name $s[0].Name -StartupType Disabled; Stop-Service -InputObject $s[0] -Force""",
                "$s=@(Get-Service | Where-Object {$_.Name -eq $a.name}); if($s.Count -ne 1){throw 'missing'}; Set-Service -Name $s[0].Name -StartupType $a.mode"),
    "account": (True, "Get-LocalUser | Where-Object {$_.Name -eq $a.name} | Disable-LocalUser; if(@(Get-LocalUser | Where-Object {$_.Name -eq $a.name -and $_.Enabled}).Count){throw 'still on'}",
                "Get-LocalUser | Where-Object {$_.Name -eq $a.name} | Enable-LocalUser"),
    "quarantine": (False, "done in Python", "done in Python")}

LAUNCH = """$ErrorActionPreference='Stop'
$p=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -Wait -PassThru -ArgumentList ('-NoProfile -NonInteractive -Command ' + [char]34 + $env:ARGUS_ADMIN + [char]34)
[string]$p.ExitCode"""


def make(kind, label, **args):
    raw = json.dumps([kind, args], sort_keys=True)
    return {"id": hashlib.sha256(raw.encode()).hexdigest()[:12], "kind": kind, "label": label, "args": args,
            "admin": KINDS[kind][0] or bool(args.get("hklm")), "undo": KINDS[kind][2] is not None}


def startup(item):
    """Fix for a startup entry, or None when it isn't in a registry Run key."""
    m = re.fullmatch(r"(HKU|HKLM)\\(.+\\Run(?:Once)?)", item.get("where") or "", re.I)
    if not m:
        return None
    return make("startup", f"Stop {item['name']} from starting by itself", hklm=m[1].upper() == "HKLM", key=m[2], name=item["name"])


def address(ip):
    """Fix that blocks an internet address. Local and special addresses are refused, so evidence can't cut off the home network."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    local = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"]
    if a.is_loopback or a.is_multicast or a.is_link_local or a.is_unspecified or str(a) == "255.255.255.255" or any(a in ipaddress.ip_network(n) for n in local):
        return None
    return make("block", f"Block {a} on this computer", rule=f"ARGUS block {a}", address=str(a))


def program(path):
    name = path.replace("/", "\\").split("\\")[-1]
    return make("block", f"Cut {name} off from the internet", rule="ARGUS block " + hashlib.sha256(path.lower().encode()).hexdigest()[:12], program=path)


# Blocked files are scrambled and kept outside the project, so they can't run and aren't copied to a cloud folder.
VAULT = Path.home() / ".argus" / "quarantine"
RUNNABLE = {".exe", ".dll", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".msi", ".jar", ".lnk", ".pif"}
SCRAMBLE = bytes(b ^ 0xA5 for b in range(256))
MAX_FILE = 500_000_000
END_PROGRAM = """$p=@(Get-Process | Where-Object {$_.Path -eq $a.path}); $p | Stop-Process -Force
foreach($x in $p){if(-not $x.WaitForExit(5000)){throw 'still running'}}"""


def quarantine(path, virus=False):
    """Fix that locks a file away, or None when the path is missing or belongs to Windows, installed programs or HACKSMITH."""
    try:
        p = Path(path)
        if not p.is_absolute() or str(p).startswith("\\\\") or not p.is_file() or os.path.normcase(os.path.realpath(p)) != os.path.normcase(p):
            return None
        off = [os.environ.get(k) for k in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")] + [sys.base_prefix, sys.prefix, Path(__file__).parent, VAULT]
        if any(p.is_relative_to(Path(x)) for x in off if x) or p.stat().st_size > MAX_FILE or not virus and p.suffix.lower() not in RUNNABLE:
            return None
    except (OSError, ValueError):
        return None
    return make("quarantine", f"Block {p.name} so it can't run", path=str(p))


def program_file(command):
    m = re.match(r'\s*(?:"([^"]+)"|(.+?\.(?:exe|com|scr|bat|cmd|ps1|vbs|js|hta))(?=\s|$))', command, re.I)
    return os.path.expandvars(m[1] or m[2]) if m else ""


def lock_file(ps, f):
    if not quarantine(f["args"]["path"], virus=True):  # look again: things may have changed since the check
        raise ValueError("this file can't be blocked")
    p, box = Path(f["args"]["path"]), VAULT / (f["id"] + ".blocked")
    ps(script(END_PROGRAM, {"path": str(p)}), 40)
    raw = p.read_bytes()
    VAULT.mkdir(parents=True, exist_ok=True)
    box.write_bytes(raw.translate(SCRAMBLE))
    try:
        if box.read_bytes().translate(SCRAMBLE) != raw:
            raise OSError("copy differs")
        p.unlink()
    except OSError:
        box.unlink()
        raise
    return {**f, "args": {**f["args"], "sha256": hashlib.sha256(raw).hexdigest()}}


def unlock_file(ps, f):
    p, box = Path(f["args"]["path"]), VAULT / (f["id"] + ".blocked")
    raw = box.read_bytes().translate(SCRAMBLE)
    if hashlib.sha256(raw).hexdigest() != f["args"]["sha256"]:
        raise ValueError("the blocked copy changed")
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "xb") as out:  # never overwrites a newer file
        out.write(raw)
    box.unlink()
    return f


def delete_file(f):
    """Permanent. Only ever touches HACKSMITH's own locked copy."""
    if f["kind"] != "quarantine" or not re.fullmatch(r"[0-9a-f]{12}", f["id"]):
        raise ValueError("not a blocked file")
    (VAULT / (f["id"] + ".blocked")).unlink()


def script(body, args):
    data = base64.b64encode(json.dumps(args).encode()).decode()
    return f"$ErrorActionPreference='Stop'; $a=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{data}')) | ConvertFrom-Json; {body}"


def admin_batch(jobs):
    """One script for one permission prompt. The exit code says which jobs worked: 1048576 plus a bit for each."""
    parts = [f"try{{& {{{script(body, args)}}}; $ok+={1 << i}}}catch{{}}" for i, (body, args) in enumerate(jobs)]
    return "$ok=1048576; " + "\n".join(parts) + "\nexit $ok"


def apply(ps, items, undo=False):
    """Carry out approved fixes. Returns the ones that worked and those that didn't."""
    done, failed, admin = [], [], []
    for f in items:
        body = KINDS[f["kind"]][2 if undo else 1]
        try:
            if f["kind"] == "quarantine":
                done.append((unlock_file if undo else lock_file)(ps, f))
                continue
            if f["kind"] == "startup" and not undo:  # keep the exact entry, so it can be put back
                f = {**f, "args": {**f["args"], **json.loads(ps(script(READ_STARTUP, f["args"]), 30))}}
            if f["admin"]:
                admin.append((f, body))
                continue
            ps(script(body, f["args"]), 40)
            done.append(f)
        except Exception:
            failed.append(f)
    for i in range(0, len(admin), 15):
        part = admin[i:i + 15]
        try:
            code = int(ps(LAUNCH, 300, ARGUS_ADMIN=admin_batch([(b, f["args"]) for f, b in part])).strip())
        except Exception:  # permission refused, or no answer
            code = 0
        for n, (f, _) in enumerate(part):
            (done if code >= 1 << 20 and code >> n & 1 else failed).append(f)
    return done, failed
