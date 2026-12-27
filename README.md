# HACKSMITH

Checks a Windows PC for break-ins and viruses, explains what it finds in plain words, and fixes it when you say yes. Claude directs and reviews the investigations. Inspired by [TRUDI](https://github.com/nebulae/trudi), on the same kind of stack. No TRUDI code is used.

| Layer | Technology |
|---|---|
| Analyst | Claude Code, through `.mcp.json` and `CLAUDE.md` |
| Tools | FastMCP server (`server.py`), namespaced read-only tools, YARA |
| Director and reviewer | Claude through the Anthropic SDK (`reasoning.py`), with a rule-based fallback |
| Dashboard | Python HTTP server, `dashboard.html`, and a 3D scene in `stage.js` (Three.js, bundled in `vendor/`) with browser speech |
| Tests | pytest |


## Desktop app and accounts

| Folder | What it is |
|---|---|
| this folder | The engine and the interface. `py argus.py` still opens it in a browser |
| [`desktop/`](desktop/README.md) | The Windows app (Electron). It runs the engine on the user's own computer, so that is what gets scanned |
| [`web/`](web/README.md) | The Next.js website for Vercel: homepage, Clerk sign-in, plans and signed licences. It never scans and never receives evidence |

## Scam protection for Chrome

The free HACKSMITH extension runs in the background and warns about scam sites, fake logins, fake human checks, risky wallet requests and fake virus alerts. The website's **Protect Chrome too** section has the download and the three steps to add it. In the app, use **Protect Chrome** on the first screen.

## Run

    py -m pip install -r requirements.txt
    copy .env.example .env
    ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
    py argus.py      # dashboard at http://localhost:8765
    claude           # optional: run Claude Code here and ask it to investigate DEMO-001

In the installed Windows app, open **Settings**, then **Your data**, **Open folder**, put a file named `.env` there with your `ANTHROPIC_API_KEY=` line, and restart HACKSMITH.

Without credentials it still runs, on built-in rules. The dashboard, trace and report always name the backend used.
With Claude on, parsed evidence is sent to the Anthropic API. Set both backends to `rules` to keep it on this machine.

## Report something without technical files

Select **New case** and describe what you saw in your own words. HACKSMITH suggests matching warning signs as you type; tick or untick them.
Suggestions work in English, Nepali, Hindi and Finnish. In other languages, tick the list, or connect Claude, which reads any language and replies in it.
A description is shown as *reported*, never as confirmed, and always comes with safe steps to take. The meanings and steps are in English unless Claude is connected.

## What HACKSMITH does after a case is filed

These act on the computer running HACKSMITH, so run it on the affected one.

- **Check this computer** (read-only): virus protection, recent detections, remote-control apps, failed sign-ins, startup programs, unsigned programs using the internet, website redirects.
- **Scan for viruses:** starts a Windows Defender quick scan.
- **Fix it for me:** repairs what the check found, then checks again. You choose which fixes to make.
  - Stops remote-control apps, removes suspicious startup entries and website redirects, cuts unknown programs off from the internet.
  - Switches Defender back on, updates it, removes the viruses it found.
  - With computer evidence: blocks the attacker's address, and switches off the attacker's service, task or account if it exists here.
  - Blocks suspicious files: ends the program and locks the file away scrambled in `.argus/quarantine` in your user folder. HACKSMITH then asks whether to delete it for good. Until you say yes, you can put it back. Files of Windows, installed programs and HACKSMITH itself are never blocked.
  - After a scan, files Defender calls a virus but hasn't dealt with are blocked straight away. Defender keeps the ones it blocked itself in its own quarantine, which you manage in Windows Security.
  - Windows asks for permission when a fix needs an administrator. Most fixes have an **Undo** button.
- **Keep watching:** looks every minute while HACKSMITH is running and speaks up if something new appears.
- **Download case file:** evidence, results, file fingerprints and a summary in one ZIP.

**Check this computer** also investigates it. HACKSMITH copies what Windows shows it (running programs, connections, things that start by themselves, and 30 days of service, log-clearing and virus records) into a new case named `PC-<date>-<time>`, runs the same tools as for any other case, and tells the story on the first screen.

- Findings about this computer are *likely* or *not proven*, never *confirmed*, because no threat list or person backs them up.
- Without administrator rights Windows hides sign-ins, the security log and the files of some programs. These are listed under **What I couldn't see**, never as clear.
- Passwords and keys on command lines are hidden where they can be recognised, before anything is saved.

Results and these cases stay on this computer: they are always investigated by the built-in rules, not by Claude. Opening one through Claude Code (`argus` tools) does show it to Claude. A clear check doesn't prove the computer is safe.

## Scan this computer

Select **New case**, then **Scan this computer**. No description or files are needed.

## Voice commands

Select **Speak a command** and say one, such as "check this computer", "fix it", "explain", "open case 2" or "help". In **New case**, **Speak instead of typing** takes the description in the chosen language.
English commands are recognised offline by Windows on this computer, so they work in any browser. Dictation and other languages use the browser's speech feature (Chrome or Edge), which may send the recording to its own service. "Fix it" opens the list of fixes; approving them still takes a click.

## Investigate your own evidence

Select **New case** in the dashboard, name it and add your files. HACKSMITH then investigates it straight away.
File names don't matter; the columns do. A ZIP of the files works too, and **Use sample evidence** creates a case in one click. **Download sample evidence** gives a working set to copy.

| Evidence | Format | Required fields |
|---|---|---|
| Event log | JSON, one event per line | `ts`, `id`; plus `user`, `ip` (4624, 4625) or `name`, `target` (7045, 4698) |
| Processes | CSV | `pid, ppid, name, path, cmdline, signer` |
| Network connections | CSV | `pid, laddr, raddr, rport, state` |
| File records | CSV | `path, sha256, si_created, fn_created` |
| Threat list | CSV | `value, label` |

The result shows what happened, how to fix it, and which checks had no input. Each fix step has PowerShell commands to copy, a check, and a tick box saved with the case. These commands are for a person to run; HACKSMITH's own fixes are listed below under what it does after a case is filed.

## Safeguards

- Uploaded evidence is stored unmodified in a new case and is never overwritten.

- No other website can call HACKSMITH or show it in a frame, and Windows commands always use Windows' own PowerShell.
- Evidence is hashed before and after; a change withholds the report.
- Report and trace writes into `evidence/` are refused.
- Claude can only pick known tools, and every check must run before the report.
- A claim with one source can never be CONFIRMED, whatever the reviewer says.

## Not built yet

SIFT tools (Volatility, EZ Tools, Sleuth Kit, Plaso), disk images, memory dumps, raw EVTX, local models, live endpoints.
Candidate claims come from detection rules; Claude directs and reviews. DEMO-001 evidence is synthetic.
