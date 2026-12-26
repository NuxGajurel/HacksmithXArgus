"""Records one real, rule-based run of the made-up demo case for the website. Run it after changing the investigation rules."""
import json, os, sys, tempfile
from pathlib import Path
here = Path(__file__).resolve().parents[1]
os.environ.update(ARGUS_DATA=tempfile.mkdtemp(), DAIR_BACKEND="rules", REASON_BACKEND="rules")
sys.path.insert(0, str(here.parent))
import argus
argus.make_demo()
phases, add = [], argus.Trace.add
def record(self, *a, **k):
    r = add(self, *a, **k); phases.append(self.data["phase"]); return r
argus.Trace.add = record
argus.investigate("DEMO-001")
trace = argus.trace_view("DEMO-001")
assert trace["status"] == "complete" and len(phases) == len(trace["entries"]), (trace["status"], len(phases), len(trace["entries"]))
report = (argus.CASES / "DEMO-001" / "reports" / "report.md").read_text(encoding="utf-8")
text = json.dumps({"trace": trace, "phases": phases, "report": report, "signs": argus.signs.LANGUAGES}, ensure_ascii=False)
assert str(Path.home()) not in text and Path.home().name.lower() not in text.lower()
(here / "public" / "demo.json").write_text(text, encoding="utf-8", newline="\n")
print(len(phases), "steps,", trace["backends"])
