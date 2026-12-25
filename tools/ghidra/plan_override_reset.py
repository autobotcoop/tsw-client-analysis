r"""Planner for the reset of committed Override names (r435 (iii); HISTORY.md 2203, 2209).

Runtime:
    Python: >=3.13
    Environments: pyghidra (tools\.venv313)
    Compatibility: Not supported in the analysis and angr environments.

READ_ONLY; a planner never mutates (SOP line 349). The list is one COMMIT log, given by path
and SHA-256. All or nothing: if any entry fails a check, no plan file is written and every
failing address is printed with its reason. Checks per entry: PROMOTED, kind override, a name
ending in a deleting-destructor form; the function's present name equals the entry's
after_name as a USER_DEFINED name; its plate comment equals the entry's after_plate_comment
byte for byte. The dependents file (entries, names) must cover exactly the log's
addresses; a name in it that rests on one of them stops the plan (r697). Writes
C:\TSW_Analysis\Ledger\override_reset_plan_<UTC>.json (or --out-dir).

Usage (-I, Ghidra GUI closed):
    tools\.venv313\Scripts\python.exe -I tools\ghidra\plan_override_reset.py --log <log.json>
        --log-sha256 <hex> --dependents <json> <SHA-256>
        [--project <folder>] [--out-dir <folder>]
"""
import argparse
import datetime
import hashlib
import json
import os
import sys

PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
LEDGER = r"C:\TSW_Analysis\Ledger"
LIVE = os.path.join(PROJ, "ghidra_project")
SCRIPT = "tools/ghidra/plan_override_reset.py"
FORMS = ("`scalar_deleting_destructor'", "`vector_deleting_destructor'")
REASON = "Reason: Rev 1.19 Anchor 2 is missing; prior Override name withdrawn under r435."


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check_entry(entry: dict) -> str | None:
    """The reason an entry lies outside the reset's ground, or None."""
    if str(entry.get("result", "")).upper() != "PROMOTED":
        return "not PROMOTED"
    if entry.get("kind") != "override":
        return f"kind {entry.get('kind')} is not override: outside the reset's ground"
    if not str(entry.get("after_name", "")).endswith(FORMS):
        return "name does not end in a deleting-destructor form: outside the reset's ground"
    return None


def check_dependents(path: str, sha256: str, addresses: set[int]) -> str | None:
    """The reason the search for names resting on the log's names stops the plan, or None."""
    with open(path, "rb") as handle:
        raw = handle.read()
    if hashlib.sha256(raw).hexdigest() != sha256.lower():
        return "the dependents file does not have the SHA-256 given"
    found = json.loads(raw.decode("utf-8-sig"))
    if {int(a, 16) for a in found["entries"]} != addresses:
        return "the dependents file does not cover exactly the log's addresses"
    if found["names"]:
        return f"names rest on the names to be reset: {found['names']}"
    return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", required=True)
    parser.add_argument("--log-sha256", required=True)
    parser.add_argument("--dependents", nargs=2, required=True)
    parser.add_argument("--project", default=LIVE)
    parser.add_argument("--out-dir", default=LEDGER)
    args = parser.parse_args()
    with open(args.log, "rb") as handle:
        raw = handle.read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != args.log_sha256.lower():
        print(f"refused: log SHA-256 {digest} != --log-sha256; no plan written")
        sys.exit(2)
    entries = [e for e in json.loads(raw.decode("utf-8-sig"))["entries"]
               if e.get("function_entry")]
    stop = check_dependents(*args.dependents, {int(e["function_entry"], 16) for e in entries})
    if stop:
        print(f"refused: {stop}; no plan written")
        sys.exit(2)
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType
    proj = GhidraProject.openProject(args.project, "TSW", True)
    failures, records = [], []
    try:
        name = next(iter(proj.getRootFolder().getFiles())).getName()
        prog = proj.openProgram("/", name, True)
        sha = (prog.getExecutableSHA256() or "").lower()
        space = prog.getAddressFactory().getDefaultAddressSpace()
        fm = prog.getFunctionManager()
        for entry in entries:
            address = entry["function_entry"]
            reason = check_entry(entry)
            func = fm.getFunctionAt(space.getAddress(int(address, 16)))
            if reason is None and func is None:
                reason = "no function at this address"
            if reason is None and (str(func.getName(True)) != entry["after_name"]
                                   or func.getSymbol().getSource() != SourceType.USER_DEFINED):
                reason = f"the name differs: now {func.getName(True)}"
            if reason is None and func.getComment() != entry.get("after_plate_comment"):
                reason = "the plate comment differs from the recorded promotion comment"
            if reason:
                failures.append((address, reason))
                continue
            records.append({"function_entry": address, "current_name": entry["after_name"],
                            "log": os.path.basename(args.log), "log_sha256": digest,
                            "comment_sha256": sha256_text(entry["after_plate_comment"]),
                            "action": "RESET_TO_DEFAULT", "status_after": "[UNRESOLVED]",
                            "reason": REASON, "names_resting_on_it": []})
        proj.close(prog)
    finally:
        proj.close()
    if failures:
        for address, reason in failures:
            print(f"refused at {address}: {reason}")
        print(f"no plan written: {len(failures)} of {len(entries)} entries fail")
        sys.exit(2)
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    out = os.path.join(args.out_dir, f"override_reset_plan_{stamp}.json")
    plan = {"artifact_type": "override_reset_plan",
            "provenance": {"program_name": name, "program_sha256": sha, "script_name": SCRIPT,
                           "run_mode": "READ_ONLY", "project": args.project,
                           "generated_utc": stamp, "log": args.log, "log_sha256": digest,
                           "dependents": args.dependents},
            "count_verification": {"log_entries": len(entries), "records": len(records),
                                   "matches": len(entries) == len(records)},
            "records": records}
    with open(out, "x", encoding="utf-8") as handle:
        json.dump(plan, handle, indent=1)
    with open(out, "rb") as handle:
        plan_sha = hashlib.sha256(handle.read()).hexdigest()
    print(f"plan {out} sha256 {plan_sha}; records {len(records)} of {len(entries)}; "
          f"program sha256 {sha}")


if __name__ == "__main__":
    main()
