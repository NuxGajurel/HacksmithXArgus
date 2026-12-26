"""Listens once, when the person presses the button, using Windows' own offline speech recognition (English).
Nothing is recorded to disk or sent anywhere."""
import json
import os
import subprocess
import threading

from fixes import POWERSHELL

PHRASES = ["check this computer", "check my computer", "check again", "scan for viruses", "scan this computer", "scan my computer", "fix it", "fix it for me", "block it",
           "delete it", "undo", "keep watching", "stop watching", "explain", "explain this case", "explain the fix", "new case", "run investigation", "open report",
           "download case file", "dark theme", "light theme", "voice on", "voice off", "help", "cancel", "stop", "open demo"] + [f"open case {n}" for n in range(1, 31)]
INPUT = "$r.SetInputToDefaultAudioDevice()"
LISTEN = """$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
Add-Type -AssemblyName System.Speech
$n='System.Speech.Recognition'; $r=New-Object "$n.SpeechRecognitionEngine" ([Globalization.CultureInfo]'en-US')
if($env:ARGUS_PHRASES){
 $c=New-Object "$n.Choices"; $c.Add([string[]](ConvertFrom-Json $env:ARGUS_PHRASES)); $b=New-Object "$n.GrammarBuilder"; $b.Culture=[Globalization.CultureInfo]'en-US'; $b.Append($c)
 $r.LoadGrammar((New-Object "$n.Grammar" $b)); $limit=8; $need=0.6; $r.EndSilenceTimeout=[TimeSpan]::FromSeconds(0.5)
}else{ $r.LoadGrammar((New-Object "$n.DictationGrammar")); $limit=15; $need=0.2; $r.EndSilenceTimeout=[TimeSpan]::FromSeconds(1.5) }
try{""" + INPUT + """}catch{'NOMIC'; exit 0}
'READY'; $end=(Get-Date).AddSeconds($limit); $said=''
while(-not $said -and (Get-Date) -lt $end){ $x=$r.Recognize($end-(Get-Date)); if($x -and $x.Confidence -ge $need){$said=$x.Text}elseif(-not $x -and $env:ARGUS_ONCE){break} }
'TEXT '+$said"""


class Ear:
    def __init__(self):
        self.lock, self.proc, self.now = threading.Lock(), None, {"state": "idle"}

    def start(self, dictate=False):
        self.stop()
        with self.lock:
            env = {**os.environ, "ARGUS_PHRASES": "" if dictate else json.dumps(PHRASES)}
            self.now = now = {"state": "starting"}
            self.proc = p = subprocess.Popen([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", LISTEN], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                             stdin=subprocess.DEVNULL, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        threading.Thread(target=self.follow, args=(p, now), daemon=True).start()

    def follow(self, p, now):
        guard = threading.Timer(40, p.kill)
        guard.start()
        text, problem = "", "unavailable"
        for raw in p.stdout:
            line = raw.decode("utf-8", "replace").strip()
            if line == "READY":
                now["state"], problem = "listening", ""
            elif line == "NOMIC":
                problem = "nomic"
            elif line.startswith("TEXT"):
                text = line[5:]
        p.wait()
        guard.cancel()
        now.update(text=text, error=problem)
        now["state"] = "done"

    def stop(self):
        with self.lock:
            if self.proc and self.proc.poll() is None:
                self.proc.kill()
