import asyncio, json, os, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

import argus, reasoning


@pytest.fixture(autouse=True)
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(argus, "CASES", tmp_path / "cases")
    monkeypatch.setenv("DAIR_BACKEND", "rules")
    monkeypatch.setenv("REASON_BACKEND", "rules")
    argus.make_demo()


def verdicts(d):
    return {f["title"]: f["verdict"] for f in d["findings"]}


def test_rules_run():
    d = argus.investigate("DEMO-001")
    v = verdicts(d)
    assert d["status"] == "complete" and d["integrity"]
    assert v["Data was exfiltrated to 203.0.113.77"] == "UNCERTAIN"
    assert v["backup.exe contacted 198.51.100.20:443"] == "REJECTED"
    ids = {e["id"] for e in d["entries"]}
    assert all(f["cites"] and set(f["cites"]) <= ids for f in d["findings"])


def test_missing_evidence_never_accuses_the_innocent_program():
    """Every combination of the five evidence files: a gap in the records is not a sign of guilt."""
    src = argus.CASES / "DEMO-001/evidence"
    files = sorted(p.name for p in src.iterdir())
    assert len(files) == 5
    for mask in range(1, 2 ** len(files)):
        kept = [f for i, f in enumerate(files) if mask >> i & 1]
        ev = argus.CASES / f"PART-{mask:02d}/evidence"
        ev.mkdir(parents=True)
        for f in kept:
            (ev / f).write_bytes((src / f).read_bytes())
        d = argus.investigate(f"PART-{mask:02d}")
        assert d["status"] == "complete"
        for f in d["findings"]:
            if "198.51.100.20" in f["title"] or "NightlyBackup" in f["title"]:
                assert f["verdict"] in ("REJECTED", "UNCERTAIN"), (kept, f["title"], f["verdict"])


def test_unknown_program_is_uncertain_unless_the_address_is_a_known_threat():
    (argus.CASES / "DEMO-001/evidence/processes.csv").unlink()
    v = verdicts(argus.investigate("DEMO-001"))
    assert v["Unknown process contacted 198.51.100.20:443"] == "UNCERTAIN"
    assert v["Unknown process contacted 203.0.113.77:443"] == "CONFIRMED"


def test_unsigned_program_is_still_suspicious():
    p = argus.CASES / "DEMO-001/evidence/processes.csv"
    p.write_text(p.read_text(encoding="utf-8").replace("--nightly,Northwind", "--nightly,"), encoding="utf-8")
    assert verdicts(argus.investigate("DEMO-001"))["backup.exe contacted 198.51.100.20:443"] == "LIKELY"


def test_write_guard():
    for p in (argus.CASES / "DEMO-001/evidence/x", argus.CASES / "../x"):
        with pytest.raises(PermissionError):
            argus.safe_write(p, "x")


def test_changed_evidence_withholds_report(monkeypatch):
    real = argus.propose
    def tamper(res):
        with (argus.CASES / "DEMO-001/evidence/files.csv").open("a") as f:
            f.write("x")
        return real(res)
    monkeypatch.setattr(argus, "propose", tamper)
    d = argus.investigate("DEMO-001")
    assert d["status"] == "failed" and not (argus.CASES / "DEMO-001/reports/report.md").exists()


def test_claude_is_bounded_by_gates(monkeypatch):
    monkeypatch.setenv("DAIR_BACKEND", "claude")
    monkeypatch.setenv("REASON_BACKEND", "claude")
    monkeypatch.setattr(reasoning, "assess", lambda r, a: (reasoning.Assessment(next_phase="Report", priority_tools=["rm_rf"], reasoning="done"), "m"))
    monkeypatch.setattr(reasoning, "evaluate", lambda c, r: (reasoning.Reviews(reviews=[
        reasoning.ClaimReview(claim_number=x["claim_number"], verdict="CONFIRMED", confidence=500, reasoning="yes") for x in c]), "m"))
    d = argus.investigate("DEMO-001")
    assert {e["name"] for e in d["entries"] if e["kind"] == "tool"} == set(argus.TOOLS)  # coverage gate, unknown tool dropped
    assert verdicts(d)["Security event log was cleared"] == "LIKELY"  # one source can never be CONFIRMED
    assert max(f["confidence"] for f in d["findings"]) <= 100
    assert d["backends"] == {"director": "Claude (m)", "reviewer": "Claude (m)"}


def test_failure_is_labelled(monkeypatch):
    monkeypatch.setenv("DAIR_BACKEND", "claude")
    monkeypatch.setenv("REASON_BACKEND", "claude")
    def down(*a):
        raise reasoning.Unavailable("offline")
    monkeypatch.setattr(reasoning, "assess", down)
    monkeypatch.setattr(reasoning, "evaluate", down)
    d = argus.investigate("DEMO-001")
    assert d["status"] == "complete" and d["backends"] == {"director": "Rules", "reviewer": "Rules"}
    assert sum(e["name"] == "fallback" for e in d["entries"]) == 2


@pytest.mark.parametrize("stop,ok", [("end_turn", True), ("refusal", False)])
def test_real_sdk_request(monkeypatch, stop, ok):
    seen = {}
    class Fake(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            seen.update(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            text = json.dumps({"next_phase": "Collect", "priority_tools": ["netscan"], "reasoning": "r"})
            b = json.dumps({"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "stop_reason": stop,
                            "stop_sequence": None, "content": [{"type": "text", "text": text}], "usage": {"input_tokens": 1, "output_tokens": 1}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
    s = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{s.server_port}")
    try:
        if ok:
            assert reasoning.assess({}, ["netscan"])[0].priority_tools == ["netscan"]
        else:
            with pytest.raises(reasoning.Unavailable):
                reasoning.assess({}, ["netscan"])
    finally:
        s.shutdown()
        s.server_close()
    assert seen["model"] == "claude-opus-5-6" and seen["output_config"]["format"]["type"] == "json_schema"


def test_mcp_server():
    from fastmcp import Client
    import server
    async def go():
        async with Client(server.mcp) as c:
            names = {t.name for t in await c.list_tools()}
            r = await c.call_tool("vol_netscan", {"case": "DEMO-001"})
            with pytest.raises(Exception):
                await c.call_tool("vol_netscan", {"case": "../.."})
            return names, r.data
    names, data = asyncio.run(go())
    assert set(server.NAMESPACED) <= names and set(server.NAMESPACED.values()) == set(argus.TOOLS)
    assert len(data["records"]) == 2


def pack(**files):
    import base64
    return [{"name": k, "data": base64.b64encode(v if isinstance(v, bytes) else v.encode()).decode()} for k, v in files.items()]


NET = "pid,laddr,raddr,rport,state\n9,10.0.0.1,%s,443,ESTABLISHED\n"


@pytest.mark.parametrize("name,files,msg", [
    ("../x", pack(a=NET % "1.1.1.1"), "case name"), ("DEMO-001", pack(a=NET % "1.1.1.1"), "already exists"),
    ("N", pack(a=NET % "nope"), "not an IP"), ("N", pack(a="x,y\n1,2\n"), "not recognised"), ("N", pack(a=b"\xff\xfe\x00"), "not a UTF-8"),
    ("N", pack(a='{"ts":"t","id":4625}'), "needs 'user'"), ("N", pack(a="value,label\n1,2\n"), "at least one"), ("N", [], "at least one")])
def test_bad_uploads_rejected(name, files, msg):
    import intake
    before = argus.case_names()
    with pytest.raises(intake.Rejected, match=msg):
        intake.create_case(argus.CASES, name, files)
    assert argus.case_names() == before and not (argus.CASES / "N").exists()


def test_missing_input_is_not_a_clean_result():
    import intake
    intake.create_case(argus.CASES, "PART", pack(any_name=NET % "::1"))
    d = argus.investigate("PART")
    assert d["status"] == "complete" and not d["findings"] and any("logons" in x for x in d["not_checked"])
    assert "## Not checked" in (argus.CASES / "PART/reports/report.md").read_text()


def test_resolution_uses_only_accepted_findings():
    d = argus.investigate("DEMO-001")
    text = json.dumps(d["plan"])
    assert "UpdHelper" in text and "NightlyBackup" not in text and "198.51.100.20" not in text
    dated = [s["when"] for s in d["story"] if s["when"]]
    assert dated == sorted(dated) and d["plan"][0]["stage"] == "Preserve"


def test_upload_over_http(monkeypatch):
    import urllib.error, urllib.request
    s = argus.Server(("127.0.0.1", 0), argus.Handler)
    monkeypatch.setattr(argus, "PORT", s.server_port)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    def post(headers):
        r = urllib.request.Request(f"http://127.0.0.1:{s.server_port}/api/upload?case=WEB", json.dumps({"files": pack(z=NET % "1.1.1.1")}).encode(), headers)
        return urllib.request.urlopen(r).status
    try:
        with pytest.raises(urllib.error.HTTPError):
            post({})  # cross-site requests cannot set the header
        assert post({"X-Argus": "1"}) == 201 and "WEB" in argus.case_names()
        assert (argus.CASES / "WEB/evidence/netconns.csv").read_bytes() == (NET % "1.1.1.1").encode()
    finally:
        s.shutdown()
        s.server_close()


def test_other_websites_cannot_frame_or_stall_argus(monkeypatch):
    import http.client
    s = argus.Server(("127.0.0.1", 0), argus.Handler)
    monkeypatch.setattr(argus, "PORT", s.server_port)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    def go(method, path, **headers):
        c = http.client.HTTPConnection("127.0.0.1", s.server_port, timeout=5)
        c.request(method, path, headers=headers)
        return c.getresponse()
    try:
        r = go("GET", "/")
        assert r.status == 200 and r.getheader("X-Frame-Options") == "DENY" and "frame-ancestors 'none'" in r.getheader("Content-Security-Policy")
        for path in ("/api/act?case=DEMO-001", "/api/step?case=DEMO-001"):  # a negative length must not wait for ever
            assert go("POST", path, **{"X-Argus": "1", "Content-Length": "-1"}).status == 400
        assert go("GET", "/", Host="evil.example").status == 403
    finally:
        s.shutdown()
        s.server_close()


def test_powershell_is_always_windows_own():
    import fixes
    p = Path(fixes.POWERSHELL)
    assert p.is_absolute() and p.is_relative_to(os.environ.get("SystemRoot", r"C:\Windows")) and p.is_file()
    for name in ("act.py", "hear.py", "fixes.py"):
        text = (argus.ROOT / name).read_text(encoding="utf-8")
        assert '["powershell' not in text and "Start-Process powershell" not in text


def zipped(**files):
    import io, zipfile
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in files.items():
            z.writestr(k.replace("__", "/"), v)
    return b.getvalue()


def test_zip_upload(monkeypatch):
    import intake
    assert intake.create_case(argus.CASES, "ZIP", pack(s=zipped(evidence__net=NET % "1.1.1.1"))) == ["netconns.csv"]
    for bad, msg in [(zipped(**{"[Content_Types].xml": "x"}), "Office file"), (zipped(a=NET % "1.1.1.1")[:60], "damaged")]:
        with pytest.raises(intake.Rejected, match=msg):
            intake.create_case(argus.CASES, "ZIP2", pack(s=bad))
    monkeypatch.setattr(intake, "MAX_BYTES", 1000)
    with pytest.raises(intake.Rejected, match="once unpacked"):
        intake.create_case(argus.CASES, "ZIP2", pack(s=zipped(bomb="a" * 100000)))


def finding(technique, subject):
    return [{"id": "F01", "technique": technique, "subject": subject, "verdict": "CONFIRMED", "title": "t"}]


@pytest.mark.parametrize("name", ["*", "a?", "[a]", "x$(calc)", "a;b", "a\nb", "a`b", ""])
def test_hostile_names_never_reach_commands(name):
    step = argus.resolve(finding("T1543.003", name))[0]
    assert not step["how"] and not step["check"] and "by hand" in step["note"]


def test_quotes_are_escaped():
    assert "-Name 'a''b'" in argus.resolve(finding("T1543.003", "a'b"))[0]["how"]
    assert argus.quote("a\u2019b") == "'a\u2019\u2019b'"


def test_fix_progress_is_saved():
    argus.investigate("DEMO-001")
    first = argus.trace_view("DEMO-001")["plan"][0]
    assert first["done"] is None
    argus.mark_step("DEMO-001", first["action"], True)
    argus.investigate("DEMO-001")
    assert argus.trace_view("DEMO-001")["plan"][0]["done"]
    argus.mark_step("DEMO-001", first["action"], False)
    assert argus.trace_view("DEMO-001")["plan"][0]["done"] is None
    with pytest.raises(ValueError):
        argus.mark_step("DEMO-001", "made up", True)


@pytest.mark.parametrize("text,want", [
    ("i saw a new login a verification code appear", {"login", "code"}), ("I can't log in to my facebook", {"locked"}),
    ("मेरो इमेलमा नयाँ लगइन देखियो र फोनमा कोड आयो", {"login", "code"}), ("मेरे ईमेल में नया लॉगिन दिखा और फ़ोन पर कोड आया", {"login", "code"}),
    ("Näin uuden kirjautumisen ja puhelimeeni tuli vahvistuskoodi", {"login", "code"}), ("naya login bhayo ani code aayo", {"login", "code"}),
    ("I clicked a link and money is gone from my bank", {"link", "money"}), ("my mouse moves by itself", {"remote"}), ("the weather is nice", set())])
def test_everyday_words_are_understood(text, want):
    import signs
    assert set(signs.spot(text)) == want


def test_description_only_case(monkeypatch):
    import intake, signs
    intake.create_case(argus.CASES, "ME", [], {"text": "new login \u0915\u094b\u0921", "signs": ["login", "code"], "when": "2026-12-26T18:00"})
    monkeypatch.setenv("REASON_BACKEND", "claude")
    monkeypatch.setattr(reasoning, "understand", lambda t, k: (reasoning.Understanding(signs=["money", "bogus"], reply="hei"), "m"))
    monkeypatch.setattr(reasoning, "evaluate", lambda c, r: (reasoning.Reviews(reviews=[
        reasoning.ClaimReview(claim_number=x["claim_number"], verdict="CONFIRMED", confidence=99, reasoning="yes") for x in c]), "m"))
    d = argus.investigate("ME")
    assert d["status"] == "complete" and d["reply"] == "hei"
    assert [f["sign"] for f in d["findings"]] == ["login", "code", "money"]
    assert {f["verdict"] for f in d["findings"]} == {"UNCERTAIN"}  # words alone never confirm anything
    assert d["plan"][0]["stage"] == "Do now" and len(d["not_checked"]) == 1
    for lang in signs.LANGUAGES.values():
        assert set(lang["signs"]) == set(signs.SIGNS)


def test_unknown_description_still_gets_help():
    import intake
    intake.create_case(argus.CASES, "ODD", [], {"text": "zzz", "signs": [], "when": ""})
    d = argus.investigate("ODD")
    assert d["findings"][0]["sign"] == "other" and d["plan"]
    with pytest.raises(intake.Rejected):
        intake.create_case(argus.CASES, "E", [], {"text": " ", "signs": []})


CLEAN = {"defender": {"on": True, "age": 0}, "threats": [], "accounts": ["me"], "startup": [], "tasks": [], "remote": [], "failed": 0, "unsigned": [], "hosts": []}


def test_check_results():
    import act
    assert {i["state"] for i in act.judge(CLEAN)} == {"ok"}
    bad = act.judge({**CLEAN, "defender": None, "threats": None, "failed": None, "remote": [{"pid": 7, "name": "AnyDesk", "path": ""}],
                     "startup": [{"name": "x", "command": "mshta http://a"}]})
    assert [i["state"] for i in bad].count("unknown") == 3  # not checked is never shown as clear
    state = lambda **k: act.judge({**CLEAN, **k})[0]["state"]
    assert state(threats=[{"name": "T", "handled": True}]) == "look" and state(threats=[{"name": "T", "handled": False}]) == "alert"
    assert state(startup=[{"name": "x", "command": "C:\\Users\\a\\Temp\\x.exe"}]) == "look"
    assert bad[0]["state"] == "alert" and any(f["args"].get("pid") == 7 for i in bad for f in i["fixes"])


def test_watch_reports_only_new_things():
    import act
    assert act.changes(CLEAN, CLEAN) == []
    new = {**CLEAN, "accounts": ["me", "evil"], "defender": {"on": False, "age": 0}, "remote": [{"pid": 1, "name": "AnyDesk"}]}
    assert len(act.changes(CLEAN, new)) == 3


def offered(items):
    return {f["kind"]: f for i in items for f in i["fixes"]}


RUN = "HKU\\S-1-5-21-1\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"


def test_every_problem_offers_its_fix():
    import act
    got = offered(act.judge({**CLEAN, "me": "me", "defender": {"on": False, "age": 0}, "threats": [{"name": "T", "handled": False}], "hosts": ["1.2.3.4 bank.com"],
                             "remote": [{"pid": 7, "name": "AnyDesk"}], "unsigned": ["C:\\Users\\a\\x.exe"], "startup": [{"name": "x", "command": "C:\\Temp\\x.exe", "where": RUN}],
                             "accounts": ["me", "svc"], "tasks": ["Upd"], "services": [{"name": "UpdHelper", "mode": "Auto"}]},
                            [("T1071", "203.0.113.77"), ("T1110", "SVC"), ("T1053.005", "upd"), ("T1543.003", "updhelper")]))
    assert set(got) == {"defender", "threats", "hosts", "stop", "block", "startup", "account", "task", "service"}
    assert got["service"]["args"] == {"name": "UpdHelper", "mode": "Automatic"} and not got["startup"]["admin"]
    assert "account" not in offered(act.judge({**CLEAN, "me": "me"}, [("T1110", "ME")]))  # never locks the person out


def test_evidence_cannot_block_the_home_network():
    import fixes
    for ip in ("192.168.1.1", "10.0.0.1", "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "*", "Any", "1.2.3.0/24", "fe80::1"):
        assert fixes.address(ip) is None


def test_block_ask_delete(monkeypatch, tmp_path):
    import act, fixes, json, os
    monkeypatch.setattr(fixes, "VAULT", tmp_path / "vault")
    bad = tmp_path / "evil.exe"
    bad.write_bytes(b"MZ harmless")
    status, scanned = [False], []

    def fake(script, timeout, **env):
        if script == act.SCAN:
            scanned.append(1)
        if script == act.SNAPSHOT:
            return json.dumps({**CLEAN, "threats": [{"name": "T", "handled": status[0], "at": "2999-01-01T00:00:00", "files": [str(bad)]}] if scanned else []})
        return ""
    monkeypatch.setattr(act, "ps", fake)
    A = act.Actions(argus.CASES, argus.safe_write)
    A.scan("DEMO-001")
    [f] = A.load("DEMO-001")["fixed"]
    box = fixes.VAULT / (f["id"] + ".blocked")
    assert not bad.exists() and box.exists() and b"harmless" not in box.read_bytes()  # blocked, scrambled, not deleted
    A.undo("DEMO-001", [f["id"]])
    assert bad.read_bytes() == b"MZ harmless" and not box.exists()
    A.fix("DEMO-001", [f["id"]])
    bad.write_bytes(b"newer")  # putting back never overwrites
    A.undo("DEMO-001", [f["id"]])
    assert bad.read_bytes() == b"newer" and box.exists()
    for ids in (None, [], ["x"]):
        with pytest.raises(ValueError):
            A.delete("DEMO-001", ids)
    assert box.exists()
    A.delete("DEMO-001", [f["id"]])
    assert not box.exists() and not A.load("DEMO-001")["fixed"] and bad.exists()


def test_important_files_are_never_blocked(tmp_path):
    import fixes, os, sys
    doc = tmp_path / "thesis.docx"
    doc.write_text("x")
    for p in (os.path.join(os.environ["SystemRoot"], "explorer.exe"), sys.executable, str(argus.ROOT / "argus.py"), str(doc), str(tmp_path), "evil.exe", "", "\\\\host\\a.exe", "a\0b"):
        assert fixes.quarantine(p) is None, p
    assert fixes.program_file('"C:\\a b\\x.exe" -q') == "C:\\a b\\x.exe" and fixes.program_file("C:\\a b\\x.exe /s") == "C:\\a b\\x.exe"


def test_scan_only_case():
    import intake
    intake.create_case(argus.CASES, "SCAN", [], {"scan": True})
    d = argus.investigate("SCAN")
    assert d["status"] == "complete" and d["scan"] and not d["findings"] and not d["not_checked"]
    assert not argus.investigate("DEMO-001")["scan"]


def test_hostile_names_stay_data():
    import fixes
    nasty = "x'; Remove-Item C:\\ -Recurse; '\u2019\""
    s = fixes.script(fixes.KINDS["task"][1], {"name": nasty})
    assert "Remove-Item" not in s and '"' not in s
    assert not any('"' in p for k in fixes.KINDS.values() for p in k[1:] if p)  # would break the permission launch


def test_fix_check_undo(monkeypatch):
    import act, fixes, io, json, zipfile
    calls, here = [], [True]

    def fake(script, timeout, **env):
        calls.append((script, env))
        if script == act.SNAPSHOT:
            return json.dumps({**CLEAN, "startup": [{"name": "x", "command": "C:\\Temp\\x.exe", "where": RUN}] if here[0] else [], "hosts": ["1.2.3.4 bank.com"]})
        if script == fixes.LAUNCH:
            return "1048576"  # permission given, but the change didn't work
        if "ConvertTo-Json" in script:
            return json.dumps({"value": "C:\\Temp\\x.exe", "kind": "String"})
        here[0] = "DeleteValue" not in script
        return ""
    monkeypatch.setattr(act, "ps", fake)
    A = act.Actions(argus.CASES, argus.safe_write)
    A.check("DEMO-001")
    got = offered(A.load("DEMO-001")["check"]["items"])
    for ids in ([], None, ["nope"], [got["startup"]["id"], "nope"]):
        with pytest.raises(ValueError):
            A.fix("DEMO-001", ids)
    A.fix("DEMO-001", [got["startup"]["id"], got["hosts"]["id"]])
    d = A.load("DEMO-001")
    assert [f["kind"] for f in d["fixed"]] == ["startup"] and d["fixed"][0]["args"]["value"] == "C:\\Temp\\x.exe"
    assert set(offered(d["check"]["items"])) >= {"hosts"} and "startup" not in offered(d["check"]["items"])
    assert any(e["text"].startswith("Not fixed: Remove the website") for e in d["log"])
    z = zipfile.ZipFile(io.BytesIO(A.pack("DEMO-001", {"statement": "hello", "findings": []})))
    assert b"Fixed: Stop x" in z.read("SUMMARY.txt") and b"hello" in z.read("SUMMARY.txt")
    A.undo("DEMO-001", [d["fixed"][0]["id"]])
    assert here[0] and not A.load("DEMO-001")["fixed"] and not A.start("DEMO-001", "format")


def serve(monkeypatch, key):
    monkeypatch.setattr(argus, "KEY", key)
    httpd = argus.Server(("127.0.0.1", 0), argus.Handler)
    monkeypatch.setattr(argus, "PORT", httpd.server_port)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def test_desktop_key_is_required(monkeypatch):
    import http.client
    httpd = serve(monkeypatch, "secret")
    def get(**h):
        c = http.client.HTTPConnection("127.0.0.1", httpd.server_port, timeout=5)
        c.request("GET", "/api/cases", headers=h)
        return c.getresponse().status
    try:
        assert [get(), get(**{"X-Argus-Key": "wrong"}), get(**{"X-Argus-Key": "secret"})] == [403, 403, 200]
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_overview_joins_cases_and_keeps_history(monkeypatch):
    import act
    argus.make_home()
    argus.make_home()
    a = act.Actions(argus.CASES, argus.safe_write)
    monkeypatch.setattr(argus, "ACT", a)
    monkeypatch.setattr(act, "ps", lambda *x, **k: json.dumps({"defender": {"on": False, "age": 0}, "threats": [], "failed": 0}))
    a.check(argus.HOME)
    a.check("DEMO-001")
    o = argus.overview()
    assert {e["case"] for e in o["events"]} == {argus.HOME, "DEMO-001"} and len(o["history"]) == 2
    assert o["history"][0]["look"] == 1 and o["history"][0]["what"] == ["Virus protection"]


def test_folder_scan_passes_the_path_safely_and_scans_never_overlap(monkeypatch, tmp_path):
    import act
    a, calls = act.Actions(argus.CASES, argus.safe_write), []
    monkeypatch.setattr(act, "ps", lambda s, t, **e: calls.append((s, e)) or json.dumps({"threats": []}))
    odd = tmp_path / "a'; b $(c)"
    odd.mkdir()
    a.folder("DEMO-001", [str(odd)])
    assert calls[0] == (act.FOLDER, {"ARGUS_PATH": str(odd)}) and "b $(c)" not in act.FOLDER
    with pytest.raises(ValueError):
        a.folder("DEMO-001", [str(tmp_path / "missing")])
    monkeypatch.setattr(act, "BUSY", {("scan", "OTHER")})
    assert not a.start("DEMO-001", "fullscan")


def pc(**more):
    """What the collector returns on an ordinary computer."""
    p = lambda pid, ppid, name, path, cmd="": {"pid": pid, "ppid": ppid, "name": name, "path": path, "cmdline": cmd, "started": "2026-12-20T10:00:00Z"}
    base = {"missing": ["security"], "own": ["C:\\App\\HACKSMITH.exe"],
            "processes": [p("4", "0", "System", ""), p("600", "4", "services.exe", "C:\\Windows\\System32\\services.exe"), p("900", "1", "chrome.exe", "C:\\Program Files\\Google\\chrome.exe"),
                          p("950", "1", "HACKSMITH.exe", "C:\\App\\HACKSMITH.exe"), p("960", "1", "homemade.exe", "D:\\tools\\homemade.exe")],
            "connections": [{"pid": i, "laddr": "10.0.0.2", "raddr": ip, "rport": "443", "state": "ESTABLISHED"} for i, ip in (("900", "8.8.8.8"), ("950", "8.8.4.4"), ("960", "9.9.9.9"), ("4", "1.1.1.1"))],
            "events": [{"ts": "2026-12-19T10:00:00Z", "id": 7045, "name": "Updater", "target": "C:\\Program Files\\U\\u.exe", "exe": "C:\\Program Files\\U\\u.exe"}],
            "autostart": [{"kind": "startup entry", "name": "Chat", "target": "C:\\Program Files\\Chat\\c.exe --token abc123", "exe": "C:\\Program Files\\Chat\\c.exe", "created": ""}],
            "signers": {"C:\\Program Files\\Google\\chrome.exe": "Google LLC", "C:\\Program Files\\U\\u.exe": "U Inc", "C:\\Program Files\\Chat\\c.exe": "Chat Inc", "C:\\App\\HACKSMITH.exe": "", "D:\\tools\\homemade.exe": ""}}
    for k, v in more.items():
        base[k] = {**base[k], **v} if isinstance(v, dict) else base[k] + v
    return base


def look(monkeypatch, state):
    import act
    monkeypatch.setattr(act, "ps", lambda script, timeout, **env: json.dumps(CLEAN if script == act.SNAPSHOT else state))
    monkeypatch.setattr(reasoning, "ask", lambda *a: pytest.fail("records of this computer must never be sent to Claude"))
    monkeypatch.setenv("DAIR_BACKEND", "claude")
    monkeypatch.setenv("REASON_BACKEND", "claude")
    A = act.Actions(argus.CASES, argus.safe_write, argus.look_at_home)
    argus.make_home()
    A.look(argus.HOME)
    d = A.load(argus.HOME)
    return A, d, argus.trace_view(d["story"]), {i["label"]: i for i in d["check"]["items"]}


def test_an_ordinary_computer_is_not_accused(monkeypatch):
    A, d, t, items = look(monkeypatch, pc())
    assert t["status"] == "complete" and t["integrity"] and items["Signs of a break-in"]["state"] == "ok"
    assert [(f["title"], f["verdict"]) for f in t["findings"]] == [("homemade.exe is unsigned and online", "UNCERTAIN")]
    assert any("administrator" in x for x in t["not_checked"]) and any("1 program" in x for x in t["not_checked"])
    saved = "".join(p.read_text(encoding="utf-8") for p in (argus.CASES / d["story"] / "evidence").iterdir())
    assert "abc123" not in saved  # keys on a command line are never stored


def test_a_break_in_on_this_computer_is_found_and_can_be_fixed(monkeypatch):
    import base64
    bad, enc = "C:\\ProgramData\\upd\\svchelper.exe", base64.b64encode("Write-Output hello-from-a-test".encode("utf-16le")).decode()
    P = lambda pid, name, path, cmd: {"pid": pid, "ppid": "600", "name": name, "path": path, "cmdline": cmd, "started": "2026-12-20T02:31:05Z"}
    A, d, t, items = look(monkeypatch, pc(
        processes=[P("2044", "svchelper.exe", bad, bad), P("3120", "powershell.exe", "C:\\Windows\\powershell.exe", f"powershell.exe -enc {enc}")],
        connections=[{"pid": "2044", "laddr": "10.0.0.2", "raddr": "203.0.113.77", "rport": "443", "state": "ESTABLISHED"}],
        events=[{"ts": "2026-12-20T02:31:02Z", "id": 7045, "name": "UpdHelper", "target": bad, "exe": bad}, {"ts": "2026-12-20T02:58:00Z", "id": 104, "user": "x", "log": "System"}], signers={bad: ""}))
    v = verdicts(t)
    for title in ("svchelper.exe is unsigned and online", "Suspicious service 'UpdHelper' was installed", "Hidden powershell.exe started by services.exe", "System event log was cleared"):
        assert v[title] == "LIKELY"
    assert "CONFIRMED" not in v.values() and items["Signs of a break-in"]["state"] == "alert"
    assert [s["what"] for s in t["story"]][0] == "Suspicious service 'UpdHelper' was installed"  # told in the order it happened
    assert any(f["args"].get("address") == "203.0.113.77" for i in items.values() for f in i["fixes"])
    assert t["plan"][-1]["action"] == "Open This computer and press Check again."
    assert "confirmed" not in json.dumps(d["check"]).lower()


def test_an_unreadable_sign_in_log_is_not_a_clean_one():
    import act, live
    for script in (act.SNAPSHOT, live.COLLECT):
        assert script.index("-LogName Security -MaxEvents 1") < script.index("Id=4625")


def test_a_failed_investigation_still_shows_the_check(monkeypatch):
    import act
    monkeypatch.setattr(act, "ps", lambda script, timeout, **env: json.dumps(CLEAN) if script == act.SNAPSHOT else 1 / 0)
    A = act.Actions(argus.CASES, argus.safe_write, argus.look_at_home)
    argus.make_home()
    A.look(argus.HOME)
    d = A.load(argus.HOME)
    assert d["check"]["items"] and d["story"] is None and any("couldn't investigate" in e["text"] for e in d["log"])
    assert "Signs of a break-in" not in {i["label"] for i in d["check"]["items"]}
