r"""Planner for the withdrawal of two library names given by a tool error (r684, r695).

Runtime:
    Python: >=3.13
    Environments: pyghidra (tools\.venv313)
    Compatibility: Not supported in the analysis and angr environments.

READ_ONLY; a planner never mutates. SOP "Withdrawal under a later rule (Rev 1.40)", read by the
user on 2026-12-24 to cover an error of our own tool (HISTORY.md line 2811). One run has one
ground, all or nothing: at the first check that fails it prints the address and the reason and
writes no plan.
The two entries of NAMES. Checked before Ghidra starts: the commit log of each name, the
promotion comment made again from the plan that log names, the corrected gate's result (no
route), the callee facts, and that no name rests on the two. Checked in the project: the
function's name and source, and its plate comment, byte for byte.
Entries that a plan of plan_library_quarantine.py withdraws (r695; --from-quarantine-plan).
Checked: the commit log, that plan's record, that no name rests on them (r697), the function's
name and source, and that its plate comment is that library match's; the comment is pinned.

Usage (-I, Ghidra GUI closed):
    tools\.venv313\Scripts\python.exe -I tools\ghidra\plan_library_withdrawal.py
        --entry <address> <commit log> <SHA-256> (once for each entry)
        --gate-run <json> <SHA-256> --callee-facts <json> <SHA-256>
        --dependents <json> <SHA-256> [--project <folder>] [--out-dir <folder>]
    or, in place of --gate-run and --callee-facts: --from-quarantine-plan <json> <SHA-256>
Output: library_withdrawal_plan_<UTC>.json in the out-dir, its SHA-256 printed.
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import libgates

GHIDRA = Path(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
LEDGER = Path(r"C:\TSW_Analysis\Ledger")
LIVE = Path(libgates.S.LIVE)
SCRIPT = "tools/ghidra/plan_library_withdrawal.py"
ARTIFACT, ACTION, STATUS = "library_withdrawal_plan", "WITHDRAW_TO_DEFAULT", "[UNRESOLVED]"
NAMES = {0x11AE510: "CDXUTResourceCache::CreateTextureFromFile",
         0x157C8F0: "TiXmlAttribute::Print"}
FIXED = {
    "rule": ("Withdrawal under a later rule (Rev 1.40), read by the owner on 2026-12-24 to "
             "cover a missing anchor exposed by correcting the tool"),
    "reason_cross_check": ("Library-match evidence (Rev 1.7), Anchor 3: the cross-check is "
                           "missing; the only vote for the target was the match's own "
                           "(r683 (b))"),
    "reason_callee": ("Library-match evidence (Rev 1.7), Anchor 3: the target of the masked "
                      "call is not the library's function, by the reading of the machine code "
                      "(r684)"),
    "cause": ("tool error: the library gate counted the match's own vote; no change of the "
              "SOP"),
    "action": ACTION, "status": STATUS}
RECORD = {"function_entry", "current_name", "symbol", "log", "log_sha256", "logged_plan",
          "logged_plan_sha256", "names_resting_on_it", "plate_comment", "comment_sha256",
          *FIXED}
# the second ground: a WITHDRAW_RESET record of plan_library_quarantine.py
GROUND = {
    "rule": ("Withdrawal under a later rule (Rev 1.40), held by the owner on 2026-12-25 "
             "(r695) to cover a failed check exposed by correcting the tool"),
    "anchor_missing": ("a check of the tool, not named in the SOP: a vtable the compiled code "
                       "references lands on another class's vtable (see vtable_mismatch)"),
    "action": ACTION, "status": STATUS}
GROUND_RECORD = (RECORD - set(FIXED)) | {
    *GROUND, "reason", "vtable_mismatch", "quarantine_plan", "quarantine_plan_sha256"}


def refuse(message: str) -> None:
    """Print the reason and leave; no plan is written."""
    print(f"refused: {message}; no plan written")
    sys.exit(2)


def digest(data: bytes) -> str:
    """SHA-256 of bytes."""
    return hashlib.sha256(data).hexdigest()


def load(path: str, sha256: str, what: str) -> dict:
    """Read a JSON file that has the SHA-256 given."""
    if not Path(path).is_file():
        refuse(f"{what} {path} is missing")
    raw = Path(path).read_bytes()
    if digest(raw) != sha256.lower():
        refuse(f"{what} {path} has SHA-256 {digest(raw)}, not the one given")
    return json.loads(raw.decode("utf-8-sig"))


def at(rows: list, address: int) -> list:
    """Return the rows whose function entry is the address."""
    return [r for r in rows if r.get("function_entry")
            and int(r["function_entry"], 16) == address]


def committed(address: int, path: str, sha256: str, name: str) -> dict:
    """Check the log that gave the name; make its promotion comment again."""
    log = load(path, sha256, "the commit log")
    if log.get("artifact_type") != "library_name_log":
        refuse(f"{address:08X}: the log is a {log.get('artifact_type')}, no library name log")
    rows = at(log["entries"], address)
    if len(rows) != 1:
        refuse(f"{address:08X}: the log holds {len(rows)} entries for this address")
    for field, want in (("result", "PROMOTED"), ("after_name", name),
                        ("after_source", "USER_DEFINED")):
        if rows[0].get(field) != want:
            refuse(f"{address:08X}: the log's {field} is {rows[0].get(field)}, not {want}")
    source = log["provenance"]
    plan = load(source["plan"], source["plan_sha256"], f"{address:08X}: the logged plan")
    records = at(plan["records"], address)
    if len(records) != 1:
        refuse(f"{address:08X}: the logged plan holds {len(records)} records for this address")
    comment = libgates.gold_comment(
        records[0], Path(source["snapshot"]).name, Path(source["plan"]).name,
        source["plan_sha256"], source["generated_utc"], source["script_name"])
    return {"function_entry": f"{address:08X}", "current_name": name,
            "symbol": records[0]["symbol"],
            "log": path, "log_sha256": sha256.lower(), "logged_plan": source["plan"],
            "logged_plan_sha256": source["plan_sha256"], **FIXED, "names_resting_on_it": [],
            "plate_comment": comment, "comment_sha256": digest(comment.encode("utf-8"))}


def withdrawals(path: str, sha256: str) -> dict[int, dict]:
    """The WITHDRAW_RESET records of a quarantine plan."""
    plan = load(path, sha256, "the quarantine plan")
    if (plan.get("artifact_type") != "library_quarantine_plan"
            or plan.get("script_name") != "tools/ghidra/plan_library_quarantine.py"
            or plan.get("run_mode") != "READ_ONLY"):
        refuse(f"{path} is no READ_ONLY plan of plan_library_quarantine.py")
    return {int(r["function_entry"], 16): r for r in plan["records"]
            if r.get("action") == "WITHDRAW_RESET"}


def on_the_ground(asked: list, plan: str, sha256: str) -> list:
    """The records of entries that a quarantine plan withdraws; the comment comes later."""
    found, records = withdrawals(plan, sha256), []
    if len({int(address, 16) for address, _, _ in asked}) != len(asked):
        refuse("an entry is asked twice")
    for text, path, sha in asked:
        address = int(text, 16)
        if address in NAMES:
            refuse(f"{address:08X} is one of the two fixed entries; one run has one ground")
        if address not in found:
            refuse(f"{address:08X}: the quarantine plan does not withdraw it")
        record = committed(address, path, sha, found[address]["current_name"])
        records.append({k: v for k, v in record.items() if k not in FIXED} | GROUND | {
            "reason": found[address]["reason"], "plate_comment": None,
            "vtable_mismatch": found[address]["vtable_mismatch"],
            "quarantine_plan": plan, "quarantine_plan_sha256": sha256.lower()})
    return records


def check_gate(run: dict) -> None:
    """Refuse unless the gate as it stands gives neither entry a route."""
    if run.get("libgates_sha256") != digest(Path(libgates.__file__).read_bytes()):
        refuse("the gate run was not made with libgates.py as it stands")
    for address in NAMES:
        rows = at(run["records"], address)
        if len(rows) != 1 or not (
                rows[0]["status"] == STATUS
                and rows[0]["reason"].startswith("below the strict cut")
                and not rows[0]["reloc_agree"] and not rows[0]["incoming_confirmations"]):
            refuse(f"{address:08X}: the gate run does not show that no route is left")


def check_facts(facts: dict) -> None:
    """Refuse unless the masked call and its target are on record for each entry."""
    for address in NAMES:
        if not any(int(o["entry"], 16) == address and o["byte_before"] == "0xe8"
                   and o["other_bytes_same"] and o.get("place") and o.get("target")
                   and o.get("library_symbol") for o in facts["operands"]):
            refuse(f"{address:08X}: the callee facts do not name its masked call and target")


def check_dependents(found: dict, asked: list) -> None:
    """Refuse if the search left an entry out or found a name that rests on one."""
    if {int(a, 16) for a in found["entries"]} != set(asked):
        refuse("the dependents result does not cover exactly the entries")
    if found["names"]:
        refuse(f"names rest on the entries: {found['names']}")


def check_functions(project: str, records: list) -> tuple[str, str]:
    """Compare the functions with the records; return the program's name and SHA-256."""
    import pyghidra
    if not pyghidra.started():
        pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType
    opened = GhidraProject.openProject(project, "TSW", True)
    try:
        name = next(iter(opened.getRootFolder().getFiles())).getName()
        program = opened.openProgram("/", name, True)
        sha = (program.getExecutableSHA256() or "").lower()
        space = program.getAddressFactory().getDefaultAddressSpace()
        reason = None
        for record in records:
            entry = record["function_entry"]
            function = program.getFunctionManager().getFunctionAt(
                space.getAddress(int(entry, 16)))
            if function is None:
                reason = f"{entry}: no function at this address"
            elif (str(function.getName(True)) != record["current_name"]
                  or function.getSymbol().getSource() != SourceType.USER_DEFINED):
                reason = f"{entry}: the name differs: now {function.getName(True)}"
            elif record["plate_comment"] is None:       # the second ground: pinned as it is
                comment = str(function.getComment() or "")
                if (comment.split("\n")[1:2] != [f"[Library Match] {record['current_name']}"]
                        or f"  - Symbol:         {record['symbol']}"
                        not in comment.split("\n")):
                    reason = f"{entry}: the plate comment is not that of this library match"
                record.update(plate_comment=comment,
                              comment_sha256=digest(comment.encode("utf-8")))
            elif function.getComment() != record["plate_comment"]:
                reason = f"{entry}: the plate comment differs from the promotion comment"
            if reason:
                break
        opened.close(program)
    finally:
        opened.close()
    if reason:
        refuse(reason)
    return name, sha


def main(arguments: list[str] | None = None) -> None:
    """Check everything and write the plan."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--entry", nargs=3, action="append", required=True)
    for option in ("--gate-run", "--callee-facts", "--from-quarantine-plan"):
        parser.add_argument(option, nargs=2)
    parser.add_argument("--dependents", nargs=2, required=True)
    parser.add_argument("--project", default=str(LIVE))
    parser.add_argument("--out-dir", default=str(LEDGER))
    args = parser.parse_args(arguments)
    asked = [int(address, 16) for address, _, _ in args.entry]
    if args.from_quarantine_plan:
        records = on_the_ground(args.entry, *args.from_quarantine_plan)
    else:
        if sorted(asked) != sorted(NAMES):
            refuse(f"without a quarantine plan the plan is limited to "
                   f"{[f'{a:08X}' for a in NAMES]}, asked: {[f'{a:08X}' for a in asked]}")
        if not (args.gate_run and args.callee_facts):
            refuse("the two fixed entries need --gate-run and --callee-facts")
        records = [committed(int(address, 16), path, sha, NAMES[int(address, 16)])
                   for address, path, sha in args.entry]
        check_gate(load(*args.gate_run, "the gate run"))
        check_facts(load(*args.callee_facts, "the callee facts"))
    check_dependents(load(*args.dependents, "the dependents result"), asked)
    name, sha = check_functions(args.project, records)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    plan = {"artifact_type": ARTIFACT, "provenance": {
        "program_name": name, "program_sha256": sha, "script_name": SCRIPT,
        "run_mode": "READ_ONLY", "project": args.project, "generated_utc": stamp,
        "gate_run": args.gate_run, "callee_facts": args.callee_facts,
        "dependents": args.dependents,
        **({"quarantine_plan": args.from_quarantine_plan}
           if args.from_quarantine_plan else {})},
        "count_verification": {"asked": len(asked), "records": len(records)},
        "records": records}
    out = Path(args.out_dir, f"library_withdrawal_plan_{stamp}.json")
    with out.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(plan, handle, indent=1)
    print(f"plan {out} sha256 {digest(out.read_bytes())}; records {len(records)}; "
          f"program sha256 {sha}")


if __name__ == "__main__":
    main()
