r"""Committer for the withdrawal of two library names given by a tool error (r684, r695).

Runtime:
    Python: >=3.13
    Environments: pyghidra (tools\.venv313)
    Compatibility: Not supported in the analysis and angr environments.

Consumes only a plan of plan_library_withdrawal.py. Dry run by default (READ_ONLY, nothing
changed); --commit only after the user typed COMMIT for this script. Checked before Ghidra
starts: the plan's SHA-256, its origin, that its records are exactly the two entries with the
planner's fixed texts and no other field, or all of the second ground and as their
quarantine plan, read again, has them; the baseline, the snapshot (files, bytes, content)
and, with --commit, the snapshot record at git HEAD (snapshot_record.check_record). All or
nothing: each function must still carry the plan's name as USER_DEFINED and the plan's plate
comment; any difference stops the run (with --commit: the whole transaction rolled back,
nothing saved). Withdrawal: global namespace, Ghidra's default name (source DEFAULT), plate
comment removed, no comment written in its place; the signature cleared (r696,
signature_removal.py); other comment kinds untouched. The status
[UNRESOLVED], the rule, the two reasons and the cause stand in the log.

Usage (-I, Ghidra GUI closed):
    tools\.venv313\Scripts\python.exe -I tools\ghidra\commit_library_withdrawal.py
        --plan <plan> --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <folder>
        [--project <folder>] [--log-dir <folder>] [--commit --run-id <id> [--repo <git>]]
Output: library_withdrawal_log_<UTC>_<READ_ONLY|COMMIT>.json with the whole before state.
"""
import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_library_withdrawal as planner
import signature_removal
import snapshot_record

ROOT = Path(r"C:\TSW_Analysis")
REPO = ROOT / "ghidra_work"
SCRIPT = "tools/ghidra/commit_library_withdrawal.py"


def refuse(message: str) -> None:
    """Print the reason and leave; nothing is changed."""
    print(f"refused: {message}; nothing changed")
    sys.exit(2)


def check_ground(records: list) -> None:
    """Refuse a record of the second ground that is not as its quarantine plan has it."""
    for record in records:
        entry = record["function_entry"]
        if set(record) != planner.GROUND_RECORD:
            refuse(f"{entry}: the record's fields differ: "
                   f"{sorted(set(record) ^ planner.GROUND_RECORD)}")
        for field, text in planner.GROUND.items():
            if record[field] != text:
                refuse(f"{entry}: {field} differs from the fixed text")
        source = planner.withdrawals(record["quarantine_plan"],
                                     record["quarantine_plan_sha256"]).get(int(entry, 16))
        if source is None:
            refuse(f"{entry}: the quarantine plan does not withdraw it")
        if any(record[field] != source[field]
               for field in ("current_name", "reason", "vtable_mismatch")):
            refuse(f"{entry}: the name, reason or mismatch is not the quarantine plan's")
        if (int(entry, 16) in planner.NAMES or record["names_resting_on_it"]
                or planner.digest(record["plate_comment"].encode("utf-8"))
                != record["comment_sha256"]):
            refuse(f"{entry}: a fixed entry, or the comment or the names resting on it differ")


def check_fixed(records: list) -> None:
    """Refuse records that are not exactly the two entries with the planner's texts."""
    if [int(r["function_entry"], 16) for r in sorted(
            records, key=lambda r: r["function_entry"])] != sorted(planner.NAMES):
        refuse("the plan's records are not exactly the two entries")
    for record in records:
        entry = record["function_entry"]
        if set(record) != planner.RECORD:
            refuse(f"{entry}: the record's fields differ: "
                   f"{sorted(set(record) ^ planner.RECORD)}")
        for field, text in planner.FIXED.items():
            if record[field] != text:
                refuse(f"{entry}: {field} differs from the fixed text")
        if (record["current_name"] != planner.NAMES[int(entry, 16)]
                or record["names_resting_on_it"]
                or planner.digest(record["plate_comment"].encode("utf-8"))
                != record["comment_sha256"]):
            refuse(f"{entry}: the name, the comment or the names resting on it differ")


def check_plan(args: argparse.Namespace) -> dict:
    """Return the plan if it is one of the planner, of one ground."""
    raw = Path(args.plan).read_bytes()
    if planner.digest(raw) != args.plan_sha256.lower():
        refuse("the plan's SHA-256 differs from --plan-sha256")
    plan = json.loads(raw.decode("utf-8-sig"))
    source = plan.get("provenance", {})
    if (plan.get("artifact_type") != planner.ARTIFACT
            or source.get("script_name") != planner.SCRIPT
            or source.get("run_mode") != "READ_ONLY"):
        refuse("the plan was not written READ_ONLY by the withdrawal planner")
    second = ["quarantine_plan" in record for record in plan["records"]]
    if any(second) and not all(second):
        refuse("the plan's records are of two grounds")
    (check_ground if any(second) else check_fixed)(plan["records"])
    if source.get("program_sha256", "").lower() != args.baseline_sha256.lower():
        refuse("--baseline-sha256 differs from the plan's program_sha256")
    return plan


def check_snapshot(args: argparse.Namespace) -> tuple[str, tuple[int, int]]:
    """Return the snapshot's folder and signature if it equals the project."""
    snapshot = ROOT / args.snapshot
    if not ((snapshot / "TSW.gpr").is_file() and (snapshot / "TSW.rep").is_dir()):
        refuse(f"the snapshot {snapshot} does not hold TSW.gpr and TSW.rep")
    signature = snapshot_record.tree_signature(str(snapshot))
    if signature != snapshot_record.tree_signature(args.project):
        refuse(f"the snapshot {signature} differs from the project in files or bytes")
    if (snapshot_record.tree_digest(str(snapshot))
            != snapshot_record.tree_digest(args.project)):
        refuse("the snapshot's content differs from the project's")
    return str(snapshot), signature


def withdraw(program: object, records: list, commit: bool) -> list:
    """Take the names off, or say what would be done; any difference raises."""
    from ghidra.program.model.symbol import SourceType, SymbolUtilities
    space = program.getAddressFactory().getDefaultAddressSpace()
    everywhere, log = program.getGlobalNamespace(), []
    signed = signature_removal.applied(planner.LEDGER)
    for record in records:
        entry = record["function_entry"]
        address = space.getAddress(int(entry, 16))
        function = program.getFunctionManager().getFunctionAt(address)
        if function is None:
            raise RuntimeError(f"no function at {entry}")
        source = function.getSymbol().getSource()
        before = {"before_name": str(function.getName(True)), "before_source": str(source),
                  "before_namespace": str(function.getParentNamespace().getName(True)),
                  "before_plate_comment": function.getComment()}
        if (before["before_name"] != record["current_name"]
                or source != SourceType.USER_DEFINED):
            raise RuntimeError(f"state changed at {entry}: the name is "
                               f"{before['before_name']} ({source})")
        if before["before_plate_comment"] != record["plate_comment"]:
            raise RuntimeError(f"state changed at {entry}: the plate comment differs")
        signature, problem = signature_removal.planned(function, signed)
        if problem:
            raise RuntimeError(f"{entry}: {problem}")
        after = SymbolUtilities.getDefaultFunctionName(address)
        if commit:
            function.setParentNamespace(everywhere)
            function.setName(after, SourceType.DEFAULT)
            function.setComment(None)
            if (function.getSymbol().getSource() != SourceType.DEFAULT
                    or not function.getParentNamespace().isGlobal()
                    or function.getComment() is not None):
                raise RuntimeError(f"the withdrawal is not verified at {entry}")
        log.append({"function_entry": entry, "symbol": record["symbol"], **before,
                    "after_name": str(after),
                    "result": "RESET" if commit else "WOULD_RESET",
                    **{field: record[field] for field in (
                        planner.GROUND_RECORD - planner.RECORD | set(planner.GROUND)
                        if "quarantine_plan" in record else planner.FIXED)}})
        if signature:
            log[-1].update(signature, signature_after=signature_removal.clear(function)
                           if commit else signature_removal.after(str(after)))
    return log


def run(args: argparse.Namespace, plan: dict, program_name: str | None) -> dict:
    """Open the project, do the run in one transaction, and return what happened."""
    import pyghidra
    if not pyghidra.started():
        pyghidra.start(install_dir=planner.GHIDRA)
    from ghidra.base.project import GhidraProject
    saving = snapshot_record.Saving(args.project, args.log_dir)
    try:
        project = GhidraProject.openProject(args.project, "TSW", not args.commit)
    except Exception as error:  # noqa: BLE001 - the project is held elsewhere, or not there
        refuse(f"the project cannot be opened ({type(error).__name__}); is Ghidra open?")
    done = {"entries": [], "failure": None}
    try:
        done["program_name"] = next(iter(project.getRootFolder().getFiles())).getName()
        if program_name is not None:
            snapshot_record.check_name(program_name, done["program_name"])
        program = project.openProgram("/", done["program_name"], not args.commit)
        done["program_sha256"] = (program.getExecutableSHA256() or "").lower()
        if done["program_sha256"] != args.baseline_sha256.lower():
            project.close(program)
            refuse("the program's SHA-256 differs from --baseline-sha256")
        change = program.startTransaction("Library withdrawal") if args.commit else None
        good = False
        try:
            done["entries"] = withdraw(program, plan["records"], args.commit)
            good = True
        except Exception as error:  # noqa: BLE001 - any failure rolls the whole run back
            done["failure"] = f"{type(error).__name__}: {error}"
        finally:
            if args.commit:
                program.endTransaction(change, good)
        if args.commit and good:
            saving.save(project, program)
        project.close(program)
    finally:
        project.close()
    saving.close()
    done["failure"] = done["failure"] or saving.failure
    done["saved"] = saving.done
    done["state"] = saving.state(args.snapshot, "nothing changed or saved")
    done["entries"] = saving.settled(
        "COMMIT" if args.commit else "READ_ONLY", done["entries"], ("RESET",))
    return done


def main(arguments: list[str] | None = None) -> None:
    """Check, run and write the log."""
    parser = argparse.ArgumentParser()
    for option in ("--plan", "--plan-sha256", "--baseline-sha256", "--snapshot"):
        parser.add_argument(option, required=True)
    parser.add_argument("--project", default=str(planner.LIVE))
    parser.add_argument("--log-dir", default=str(planner.LEDGER))
    parser.add_argument("--commit", action="store_true")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--repo", default=str(REPO))
    args = parser.parse_args(arguments)
    mode = "COMMIT" if args.commit else "READ_ONLY"
    plan = check_plan(args)
    snapshot, signature = check_snapshot(args)
    record = {}
    if args.commit:
        record = snapshot_record.check_record(
            args.run_id, args.repo, snapshot, args.project, args.baseline_sha256, args.plan,
            args.plan_sha256, SCRIPT, str(Path(__file__).resolve()))
    done = run(args, plan, record.get("program_name"))
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    out = Path(args.log_dir, f"library_withdrawal_log_{stamp}_{mode}.json")
    with out.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump({"artifact_type": "library_withdrawal_log", "provenance": {
            "program_name": done["program_name"], "program_sha256": done["program_sha256"],
            "script_name": SCRIPT, "run_mode": mode, "plan": args.plan,
            "plan_sha256": args.plan_sha256.lower(), "snapshot": snapshot,
            "snapshot_signature_files_bytes": list(signature), "project": args.project,
            "generated_utc": stamp, **snapshot_record.log_fields(record)},
            "count_verification": {"plan_records": len(plan["records"]),
                                   "entries": len(done["entries"]),
                                   "failure": done["failure"], "saved": done["saved"]},
            "entries": done["entries"]}, handle, indent=1)
    if done["failure"]:
        print(f"FAILED, {done['state']}: {done['failure']}; log {out}")
        sys.exit(1)
    print(f"{'withdrawn' if args.commit else 'would withdraw'} {len(done['entries'])} of "
          f"{len(plan['records'])}; saved {done['saved']}; log {out}")


if __name__ == "__main__":
    main()
