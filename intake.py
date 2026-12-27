"""Evidence intake: the only code that writes evidence, and only into a brand-new case.
Files are recognised by their columns, so any file name works. Bytes are stored unmodified."""
import base64
import csv
import io
import ipaddress
import json
import re
import shutil
import zipfile
import zlib

from signs import SIGNS

COLUMNS = {
    "processes.csv": {"pid", "ppid", "name", "path", "cmdline", "signer"},
    "netconns.csv": {"pid", "laddr", "raddr", "rport", "state"},
    "files.csv": {"path", "sha256", "si_created", "fn_created"},
    "iocs.csv": {"value", "label"},
    "autostart.csv": {"kind", "name", "target", "signer", "created"}}
EVENT_FIELDS = {4624: ("user", "ip"), 4625: ("user", "ip"), 7045: ("name", "target"), 4698: ("name", "target"), 1102: ()}
MAX_BYTES = 20_000_000


def statement_bytes(s):
    """A person's own description, checked and stored as evidence."""
    text, picked, when = str(s.get("text", "")).strip(), s.get("signs", []), str(s.get("when", ""))
    if len(text) > 4000:
        raise Rejected("Please keep the description under 4,000 characters.")
    if not isinstance(picked, list) or any(k not in SIGNS for k in picked) or not re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d)?", when):
        raise Rejected("The description was malformed.")
    if s.get("scan") is True:
        return json.dumps({"text": "", "signs": [], "when": "", "scan": True}, indent=1).encode()
    if not text and not picked:
        return None
    return json.dumps({"text": text, "signs": list(dict.fromkeys(picked)) or ["other"], "when": when}, ensure_ascii=False, indent=1).encode()


class Rejected(ValueError):
    """Upload refused; the message is shown to the user."""


def recognise(name, raw):
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Rejected(f"{name}: not a UTF-8 text file. Disk images, memory dumps and .evtx files are not supported yet.")
    if text.lstrip().startswith("{"):
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except ValueError:
                raise Rejected(f"{name}, line {n}: not valid JSON. Put one event on each line.")
            if not isinstance(e, dict) or not isinstance(e.get("ts"), str) or type(e.get("id")) is not int:
                raise Rejected(f"{name}, line {n}: every event needs a text 'ts' and a numeric 'id'.")
            for f in EVENT_FIELDS.get(e["id"], ()):
                if not isinstance(e.get(f), str):
                    raise Rejected(f"{name}, line {n}: event {e['id']} needs '{f}'.")
        return "events.jsonl"
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        head = set(reader.fieldnames or [])
        kind = next((k for k, cols in COLUMNS.items() if cols <= head), None)
        if not kind:
            raise Rejected(f"{name}: columns not recognised. Download the sample evidence to see the expected format.")
        for n, row in enumerate(reader, 2):
            if None in row or None in row.values():
                raise Rejected(f"{name}, row {n}: wrong number of columns.")
            if kind == "netconns.csv":
                try:
                    ipaddress.ip_address(row["raddr"])
                except ValueError:
                    raise Rejected(f"{name}, row {n}: '{row['raddr'][:60]}' is not an IP address.")
    except csv.Error as e:
        raise Rejected(f"{name}: unreadable CSV ({e}).")
    return kind


def unpack(name, raw):
    """Yield (name, bytes) for a plain file, or for each file in a ZIP. Nothing is extracted to disk."""
    if not raw.startswith(b"PK\x03\x04"):
        yield name, raw
        return
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            items = [i for i in z.infolist() if not i.is_dir() and not i.filename.startswith("__MACOSX/")]
            if any(i.filename == "[Content_Types].xml" for i in items):
                raise Rejected(f"{name}: this is an Office file. In Excel, save each sheet as CSV UTF-8 and upload those.")
            if len(items) > 20:
                raise Rejected(f"{name}: too many files in the ZIP (20 at most).")
            left = MAX_BYTES
            for i in items:
                with z.open(i) as f:
                    data = f.read(left + 1)  # the size in the ZIP header is not trusted
                left -= len(data)
                if left < 0:
                    raise Rejected(f"{name}: over 20 MB once unpacked.")
                yield i.filename.rsplit("/", 1)[-1][:100], data
    except (zipfile.BadZipFile, zlib.error, EOFError):
        raise Rejected(f"{name}: the ZIP file is damaged.")
    except (RuntimeError, NotImplementedError):
        raise Rejected(f"{name}: password-protected or unusual ZIP files cannot be read.")


def create_case(cases, case, files, statement=None, live=None):
    """live: notes from HACKSMITH's own look at this computer. Uploads can't set it."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,39}", case):
        raise Rejected("Use 1 to 40 letters, numbers, hyphens or underscores for the case name.")
    if (cases / case).exists():
        raise Rejected(f"Case {case} already exists. Evidence is never overwritten, so choose another name.")
    found = {}
    for f in files:
        for name, raw in unpack(str(f["name"])[:100], base64.b64decode(f["data"], validate=True)):
            kind = recognise(name, raw)
            if kind in found:
                raise Rejected(f"{name}: a second file of type {kind}. Upload one of each.")
            found[kind] = raw
    told = statement_bytes(statement) if statement else None
    if live:
        told = json.dumps({"text": "", "signs": [], "when": "", "live": live}, indent=1).encode()
    if told:
        found["statement.json"] = told
    if not set(found) - {"iocs.csv"}:
        raise Rejected("Describe what you noticed, or add at least one evidence file. A threat list alone is not evidence.")
    try:
        (cases / case).mkdir(parents=True)
    except OSError:
        raise Rejected("That case name cannot be used. Choose another.")
    try:
        (cases / case / "evidence").mkdir()
        for kind, raw in found.items():
            (cases / case / "evidence" / kind).write_bytes(raw)
    except OSError:
        shutil.rmtree(cases / case, ignore_errors=True)  # the folder was created just above
        raise Rejected("The evidence could not be saved.")
    return sorted(found)
