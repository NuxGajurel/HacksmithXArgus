"""HACKSMITH MCP server (FastMCP). Lets Claude Code drive the investigation.
Tool names are namespaced the way TRUDI does it: hash_*, ez_*, vol_*, net_*, ..."""
from fastmcp import FastMCP

import argus

mcp = FastMCP("argus-dfir")

NAMESPACED = {
    "hash_verify_evidence": "hash_evidence", "ez_logons": "logons", "vol_process_tree": "process_tree",
    "vol_netscan": "netscan", "misc_persistence": "persistence", "strings_decode_powershell": "decode_powershell",
    "af_log_clear": "log_clear", "af_timestomp": "timestomp", "enrich_ioc_scan": "ioc_scan", "yara_scan": "yara_scan",
    "misc_user_report": "user_report"}


def evidence(case):
    if case not in argus.case_names():
        raise ValueError(f"unknown case: {case}")
    return argus.CASES / case / "evidence"


def register(public, internal):
    def tool(case: str) -> dict:
        summary, records = argus.run_tool(internal, evidence(case))
        return {"summary": summary, "records": records[:50], "truncated": len(records) > 50}
    mcp.tool(tool, name=public, description=f"Read-only forensic check '{internal}' on a case's evidence.")


for pair in NAMESPACED.items():
    register(*pair)


@mcp.tool
def misc_list_cases() -> list[str]:
    """List the cases that can be investigated."""
    return argus.case_names()


@mcp.tool
def dair_run_investigation(case: str) -> dict:
    """Run the full directed and reviewed investigation. Writes the trace and the report."""
    evidence(case)
    if not argus.claim_run(case):
        raise ValueError(f"{case} is already being investigated")
    try:
        d = argus.investigate(case)
    finally:
        argus.release_run(case)
    return {k: d.get(k) for k in ("status", "backends", "integrity", "story", "plan", "not_checked", "findings")}


@mcp.tool
def misc_read_report(case: str) -> str:
    """Read the latest report for a case."""
    evidence(case)
    p = argus.CASES / case / "reports" / "report.md"
    return p.read_text(encoding="utf-8") if p.exists() else "No report yet."


if __name__ == "__main__":
    argus.make_demo()
    mcp.run()
