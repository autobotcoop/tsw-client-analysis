# @runtime PyGhidra
r"""SOP-REV-001 Phase 6 committer: take wrong members out of structures of /SOP_Phase6.

Runtime:
    Python: >=3.13
    Environments: pyghidra
    Compatibility: Does not require Python features newer than 3.13.

HISTORY.md line 2692, item 412, part 2. Rehearsal by default, nothing saved; --commit only
after the user typed COMMIT for this script. Works on a plan of plan_struct_repair.py.

    repair_structs.py --plan <struct_repair_plan_UTC.json> --plan-sha256 <hex>
        --baseline-sha256 <hex> --snapshot <name> --only "ClassA,ClassB"
        [--commit --run-id <id>] [--repo <git repository>]

Refused before the project is opened: a plan with another SHA-256 or not from the READ_ONLY
planner; another baseline; a snapshot unlike the project; a class not in the plan; with
--commit, no snapshot record at HEAD that agrees (snapshot_record.check_record).
Per class: the structure stands as in the plan's before state (length, components, the count
and the size in its description), else FAILED `before state differs`; each removal is a
component of the planned size, starting there, without a name, and is cleared in place; the
length falls to the plan's length after, never rises; the description gets the new count and
size and one sentence on the repair; then all is read again and compared. One FAILED class, or
no --commit: rolled back, nothing saved. No other data type, function, symbol or comment is
touched. Log: Ledger\struct_repair_log_<UTC>_<READ_ONLY|COMMIT>.json with the state before and
after, from which the change can be reverted; it says ROLLED_BACK and counts 0 when a --commit
run was not saved, and SAVE_FAILED when the save failed (snapshot_record.Saving).
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import snapshot_record as SR
import sop_gates as S

GHIDRA = Path(os.environ["USERPROFILE"]) / "scoop" / "apps" / "ghidra" / "current"
SCRIPT = "tools/ghidra/repair_structs.py"
PLANNER = "tools/ghidra/plan_struct_repair.py"
CATEGORY = "/SOP_Phase6"
DESCRIPTION = re.compile(
    r"(SOP Phase 6 from .+ \(sha256 [0-9a-f]{16}\.\.\.\): )(\d+)( members from this\+offset "
    r"accesses in \d+ functions; size )(0x[0-9a-f]+)( is a lower bound; member types by size "
    r"only\.)")


def state(kind: Any) -> dict:
    """What stands: length, description, defined components."""
    members = []
    for one in kind.getDefinedComponents():
        name, note = one.getFieldName(), one.getComment()
        members.append({"offset": hex(int(one.getOffset())), "size": int(one.getLength()),
                        "type": str(one.getDataType().getName()),
                        "name": None if name is None else str(name),
                        "comment": None if note is None else str(note)})
    return {"length": int(kind.getLength()), "description": str(kind.getDescription()),
            "members": members}


def repair(kind: Any, item: dict, plan_name: str, plan_sha: str) -> tuple[str | None, dict]:
    """Repair one structure; the problem, or None, and what the log keeps."""
    before, kept = state(kind), {}
    kept["before"] = before
    wanted = [{"offset": one["offset"], "size": one["size"],
               "type": f"undefined{one['size']}", "name": one["name"],
               "comment": one["comment"]} for one in item["before"]["members"]]
    text = DESCRIPTION.fullmatch(before["description"])
    if (before["length"] != item["before"]["length"] or before["members"] != wanted
            or text is None or int(text[2]) != len(wanted)
            or int(text[4], 16) != item["before"]["length"]):
        return "before state differs", kept
    standing = {one["offset"]: one for one in before["members"]}
    kept["removed"] = []
    for one in item["remove"]:
        there = standing.get(one["offset"])
        if there is None or there["size"] != one["size"]:
            return f"no component of size {one['size']} at {one['offset']}", kept
        if there["name"] is not None:
            return f"the component at {one['offset']} has a name", kept
        kept["removed"].append({**there, "ground": one["ground"]})
    for one in item["remove"]:
        kind.clearAtOffset(int(one["offset"], 16))
    if item["after"]["length"] < before["length"]:
        kind.setLength(item["after"]["length"])
    gone = {one["offset"] for one in item["remove"]}
    rest = [one for one in before["members"] if one["offset"] not in gone]
    grounds = ", ".join(f"{one['offset']} ({one['ground']})" for one in item["remove"])
    description = (
        f"{text[1]}{len(rest)}{text[3]}{item['after']['length']:#x}{text[5]} Repaired by "
        f"{plan_name} (sha256 {plan_sha[:16]}...): {grounds} taken out, the evidence was no "
        f"access through this; before: {len(wanted)} members, size {before['length']:#x}.")
    kind.setDescription(description)
    after = kept["after"] = state(kind)
    if after != {"length": item["after"]["length"], "description": description,
                 "members": rest} or len(rest) != item["after"]["member_count"]:
        return "after state differs", kept
    return None, kept


def read_plan(args: argparse.Namespace) -> tuple[dict, str]:
    """The plan, after the refusals that need no project; and its SHA-256."""
    sha = S.sha256_file(args.plan)
    if sha != args.plan_sha256.lower():
        raise SystemExit("refused: plan SHA-256 differs from --plan-sha256")
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    made = plan.get("provenance", {})
    if (plan.get("artifact_type"), made.get("run_mode"), made.get("script_name")) != (
            "struct_repair_plan", "READ_ONLY", PLANNER):
        raise SystemExit(f"[SCHEMA_MISMATCH] not a READ_ONLY struct_repair_plan of {PLANNER}")
    baseline = args.baseline_sha256.lower()
    if made.get("program_sha256") != baseline:
        raise SystemExit("refused: baseline differs from the plan")
    if S.sha256_file(S.P("TheSecretWorldDX11.exe")) != baseline:
        raise SystemExit("refused: exe differs from baseline")
    return plan, sha


def main() -> None:
    """Check, repair, keep or roll back, log."""
    parser = argparse.ArgumentParser()
    for name in ("--plan", "--plan-sha256", "--baseline-sha256", "--snapshot", "--only"):
        parser.add_argument(name, required=True)
    parser.add_argument("--commit", action="store_true")
    parser.add_argument("--run-id")
    parser.add_argument("--repo", default=S.PROJ)
    args = parser.parse_args()
    mode = "COMMIT" if args.commit else "READ_ONLY"
    plan, sha = read_plan(args)
    baseline = args.baseline_sha256.lower()
    snapshot, signature = S.verify_snapshot(args.snapshot)
    items = {item["class"]: item for item in plan["structures"]}
    only = list(dict.fromkeys(name for name in args.only.split(",") if name))
    if not only or (missing := [name for name in only if name not in items]):
        raise SystemExit(f"refused: classes not in the plan: {missing if only else 'none'}")
    record = {}
    if args.commit:
        record = SR.check_record(args.run_id, args.repo, snapshot, S.LIVE, baseline, args.plan,
                                 sha, SCRIPT, os.path.abspath(__file__))

    import pyghidra

    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.data import CategoryPath, Structure

    stamp, log, keep = S.utc_stamp(), [], False
    saving = SR.Saving(S.LIVE, S.LEDGER)
    project = GhidraProject.openProject(S.LIVE, "TSW", False)
    try:
        name = str(next(iter(project.getRootFolder().getFiles())).getName())
        program = project.openProgram("/", name, False)
        if (str(program.getExecutableSHA256() or "")).lower() != baseline or (
                name != plan["provenance"]["program_name"]):
            project.close(program)
            raise SystemExit("refused: the project's program is not the plan's")
        if args.commit:
            SR.check_name(record["program_name"], name)
        manager = program.getDataTypeManager()
        project.checkPoint(program)
        try:
            for owner in only:
                item = items[owner]
                kind = manager.getDataType(CategoryPath(CATEGORY), owner.replace("::", "__"))
                problem, kept = ("no structure of this name", {}) if not isinstance(
                    kind, Structure) else repair(kind, item, os.path.basename(args.plan), sha)
                result = "FAILED" if problem else "REPAIRED" if args.commit else "WOULD_REPAIR"
                log.append({"class": owner, "structure": item["structure"], "result": result,
                            **({"problem": problem} if problem else {}), **kept})
            keep = args.commit and all(entry["result"] != "FAILED" for entry in log)
        finally:
            if not keep:
                project.rollback(program)
        if keep:
            saving.save(project, program)
        project.close(program)
    finally:
        project.close()
    saving.close()
    failed = sum(entry["result"] == "FAILED" for entry in log)
    removed = sum(len(e.get("removed", [])) for e in log if e["result"] != "FAILED")
    log = saving.settled(mode, log, ("REPAIRED",))
    out = Path(S.LEDGER) / f"struct_repair_log_{stamp}_{mode}.json"
    with out.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump({
            "artifact_type": "struct_repair_log",
            "provenance": {
                "program_name": name, "program_sha256": baseline, "script_name": SCRIPT,
                "run_mode": mode, "plan": args.plan, "plan_sha256": sha, "snapshot": snapshot,
                "snapshot_signature_files_bytes": list(signature), "generated_utc": stamp,
                **SR.log_fields(record)},
            "count_verification": {
                "structures": len(only), "failed": failed, "saved": saving.done,
                "members_removed": saving.count(mode, removed), **saving.told()},
            "entries": log}, handle, indent=1)
    for entry in log:
        after = entry.get("after", {})
        print(f"   {entry['class']}: {entry['result']}"
              + (f" ({entry['problem']})" if "problem" in entry else
                 f"; size {entry['before']['length']:#x} -> {after['length']:#x}; out "
                 + ", ".join(one["offset"] for one in entry["removed"])))
    print(f"run_mode {mode}; {saving.state(snapshot)}; log: {out}")
    if failed or saving.failure:
        sys.exit(1)


if __name__ == "__main__":
    main()
