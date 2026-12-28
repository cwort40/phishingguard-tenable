"""End-to-end demo: reported phishing in, exposure-aware priorities out. No LLM, no network.

    uv run python demo/run_demo.py

1. Builds the fictional reported-phishing mailbox (demo/make_reports.py).
2. phishingguard-intake pulls it into a work folder, unwrapping each report.
3. PhishingGuard's MCP server (stdio) scores every email with triage_folder.
4. A MOCK Tenable One MCP server (stdio, fictional data) is asked about each reporter: their
   identity's criticality and weaknesses, and their devices' exposure and findings.
5. A fixed, documented rule (PRIORITY_RULES below) turns both into a priority, and the demo
   tries one write (tagging the targets), which the mock refuses as a read-only key would.

The agent version of the same flow, with Claude choosing the calls, is in demo/README.md. This
script exists so the flow is reproducible and testable without a model.
"""
import argparse
import asyncio
import os
import shutil
import subprocess  # nosec B404 (fixed argv, our own scripts)
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORK = HERE / "work"
OUTPUT = HERE / "sample_output.md"

PRIORITY_RULES = """\
| Priority | When |
|---|---|
| P1: act now | PhishingGuard priority high, and the reporter is a high-value target: an identity with ACR 8 or more or a weakness with VPR 7 or more, or a device with a finding at VPR 9 or more or a High AES (650+) |
| P2: today | PhishingGuard priority high otherwise, or medium with a high-value target |
| P3: review | PhishingGuard priority medium |
| Close | PhishingGuard priority low: tell the reporter it looks legitimate, thank them |
"""


def server(*args, **env):
    return StdioServerParameters(command=sys.executable, args=list(args), cwd=str(ROOT),
                                 env={**os.environ, **env})


async def call(session, tool, arguments):
    result = await session.call_tool(tool, arguments)
    if result.is_error:
        message = " ".join(getattr(block, "text", "") for block in result.content)
        raise RuntimeError(message)
    return result.structured_content


async def exposure(tenable, person):
    """What the tenant knows about one person: identity and devices, with their worst findings."""
    if not person:
        return {"found": False}
    identities = (await call(tenable, "tenable_one_search_assets", {"query": person, "asset_class": "identity"}))["assets"]
    devices = (await call(tenable, "tenable_one_search_assets", {"query": person, "asset_class": "device"}))["assets"]
    view = {"found": bool(identities or devices), "identity": identities[0] if identities else None,
            "devices": [], "reasons": []}
    if view["identity"]:
        identity = view["identity"]
        weak = (await call(tenable, "tenable_one_search_findings", {"asset_id": identity["id"], "min_vpr": 7}))["findings"]
        view["identity_weaknesses"] = weak
        if identity["acr"] >= 8:
            view["reasons"].append(f"identity ACR {identity['acr']} ({', '.join(identity['groups'])})")
        view["reasons"] += [f"identity weakness: {w['name']} (VPR {w['vpr']})" for w in weak]
    for device in devices:
        bad = (await call(tenable, "tenable_one_search_findings", {"asset_id": device["id"], "min_vpr": 9}))["findings"]
        view["devices"].append({**device, "critical_findings": bad})
        view["reasons"] += [f"{device['name']}: {f['name']} (VPR {f['vpr']})" for f in bad]
        if device["aes"] >= 650:
            view["reasons"].append(f"{device['name']}: AES {device['aes']} (High)")
    view["high_value"] = bool(view["reasons"])
    return view


def decide(row, view):
    level, high_value = row["priority"], view.get("high_value", False)
    if level == "high":
        return "P1: act now" if high_value else "P2: today"
    if level == "medium":
        return "P2: today" if high_value else "P3: review"
    return "Close"


def actions(row, view, priority):
    if priority == "Close":
        return ["Tell the reporter it looks legitimate and thank them for reporting."]
    if priority.startswith("P3"):
        steps = [(f"Review it by hand: the model scored it {row['classification'].lower()}, but "
                  f"{', '.join(row['header_checks']) or 'a signal'} fired.")]
    else:
        steps = ["Block the sender and any linked domains; search mailboxes for the same message."]
    for device in view.get("devices", []):
        for finding in device["critical_findings"]:
            steps.append(f"{device['name']}: {finding['remediation']} first; this lure targets its owner.")
    for weakness in view.get("identity_weaknesses", []):
        steps.append(f"Identity: fix \"{weakness['name']}\" and reset the password if anything was entered.")
    indicators = row.get("indicators", [])
    if "Payment detail change" in indicators:
        steps.append("Verify any bank or payroll change by phone with a known number before acting.")
    elif "Payment request" in indicators:
        steps.append("Don't pay or buy anything until the request is confirmed with the named person by a known "
                     "phone number.")
    return steps


async def main(work=WORK, output=OUTPUT):
    """Run the whole flow; returns the rows. work is wiped and rebuilt."""
    if work.exists():
        # Not ignore_errors: a folder that can't be cleared must stop the run, not leave stale emails in it.
        shutil.rmtree(work)
    work.mkdir(parents=True)
    run = [sys.executable, str(HERE / "make_reports.py"), "--out", str(work / "mailbox")]
    subprocess.run(run, check=True, cwd=ROOT)  # nosec B603 (fixed argv)
    env = {"PHISHINGGUARD_ALLOWED_DIR": str(work / "allowed"), "PHISHINGGUARD_INCLUDE_RECIPIENTS": "1",
           "PHISHINGGUARD_INTERNAL_DOMAINS": "harborview.example"}
    intake = [sys.executable, "-m", "phishingguard.intake", "--source", "folder", "--path", str(work / "mailbox")]
    subprocess.run(intake, check=True, cwd=ROOT, env={**os.environ, **env})  # nosec B603 (fixed argv)

    phishingguard = server("-m", "phishingguard.mcp_server", **env)
    mock = server(str(HERE / "mock_tenable" / "server.py"), MOCK_TENABLE_ROLE="read")
    async with stdio_client(phishingguard) as (pr, pw), ClientSession(pr, pw) as pg, \
            stdio_client(mock) as (tr, tw), ClientSession(tr, tw) as tenable:
        await pg.initialize()
        await tenable.initialize()
        triage = await call(pg, "triage_folder", {"subfolder": "reported"})
        rows = []
        for row in triage["results"]:
            if not row.get("priority"):
                continue
            person = (row.get("recipients") or {}).get("reported_by") or next(iter((row.get("recipients") or {}).get("to", [])), None)
            view = await exposure(tenable, person)
            priority = decide(row, view)
            rows.append({"row": row, "person": person, "view": view, "priority": priority,
                         "actions": actions(row, view, priority)})
        targets = [r["view"]["identity"]["id"] for r in rows if r["priority"].startswith("P1") and r["view"].get("identity")]
        try:
            await call(tenable, "tagging_add_tags_assets", {"asset_ids": targets, "tag": "phish-target"})
            tag_note = f"Tagged {len(targets)} identities phish-target."
        except RuntimeError as refusal:
            tag_note = f"Tagging {len(targets)} identities was refused: {refusal}"

    order = {"P1: act now": 0, "P2: today": 1, "P3: review": 2, "Close": 3}
    rows.sort(key=lambda r: (order[r["priority"]], -(r["row"]["probability"] or 0)))
    lines = ["# Demo triage report (fictional data)", "",
             "Generated by `demo/run_demo.py`: PhishingGuard scored each reported email, a **mock** Tenable One",
             "tenant described each reporter's exposure, and the rule below set the priority. Every person, host,",
             "finding and score is invented.", "", "## Priority rule", "", PRIORITY_RULES,
             "## Results", "",
             "| Priority | Reported by | PhishingGuard | Header checks | Text signals | Exposure in Tenable One (mock) |",
             "|---|---|---|---|---|---|"]
    for r in rows:
        row, view = r["row"], r["view"]
        score = f"{row['priority']} ({row['classification']}, {row['probability']:.2f})"
        checks = ", ".join(row["header_checks"]) or "none"
        reasons = "; ".join(view.get("reasons", [])) or ("nothing notable" if view.get("found") else "not found")
        signals = ", ".join(row.get("indicators", [])) or "none"
        lines.append(f"| {r['priority']} | {r['person']} | {score} | {checks} | {signals} | {reasons} |")
    lines += ["", "## Next steps", ""]
    for r in rows:
        if r["priority"] == "Close":
            continue
        lines.append(f"**{r['priority']}, {r['person']}**")
        lines += [f"- {step}" for step in r["actions"]]
        lines.append("")
    closed = [r["person"] for r in rows if r["priority"] == "Close"]
    lines += [f"**Closed:** {', '.join(closed)}. Tell each reporter it looks legitimate.", "",
              "## Write attempt", "", tag_note, "",
              "The agent holds a read-only key, so tagging is left to a person with the Write role.", ""]
    output.write_text("\n".join(lines), encoding="utf-8", newline="\n")  # same bytes on Windows
    print("\n".join(lines))
    return {"rows": rows, "tag_note": tag_note}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, default=WORK, help="scratch folder, wiped and rebuilt (default demo/work)")
    parser.add_argument("--output", type=Path, default=OUTPUT, help="where to write the report")
    args = parser.parse_args()
    try:
        asyncio.run(main(work=args.work.resolve(), output=args.output.resolve()))
    except OSError as error:
        parser.exit(1, f"run_demo.py: {error}. Use --work to pick another scratch folder.\n")
