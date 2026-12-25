r"""Committer for the build-recipe line of 270 library comments (item 432).

Runtime:
    Python: >=3.13
    Environments: pyghidra (tools\.venv313)
    Compatibility: Not supported in the analysis and angr environments.

Consumes only a plan of plan_recipe_comments.py. Dry run by default (READ_ONLY, nothing
changed); --commit only after the user typed COMMIT for this script. Checked before Ghidra
starts: the plan's SHA-256 and origin, that it holds exactly the expected records with the
planner's own lines, the baseline, the snapshot (files, bytes, content) and, with --commit, the
snapshot record at git HEAD (snapshot_record.check_record). All or nothing: each function must
still carry the plan's name as USER_DEFINED and the comment the plan saw; any difference stops
the run (with --commit: the whole transaction rolled back, nothing saved). In each comment the
wrong line is replaced and one "Corrected" line is added before the closing bar; every other
byte, the names and the signatures stay.

Usage (-I, Ghidra GUI closed):
    tools\.venv313\Scripts\python.exe -I tools\ghidra\commit_recipe_comments.py
        --plan <plan> --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <folder>
        [--project <folder>] [--log-dir <folder>] [--commit --run-id <id> [--repo <git>]]
Output: recipe_comment_log_<UTC>_<READ_ONLY|COMMIT>.json with every comment as it was.
"""
import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_recipe_comments as planner
import snapshot_record
from commit_library_withdrawal import REPO, check_snapshot, refuse

SCRIPT = "tools/ghidra/commit_recipe_comments.py"


def check_plan(args: argparse.Namespace) -> dict:
    """Return the plan if it is one of the planner, for the expected records and no more."""
    raw = Path(args.plan).read_bytes()
    if planner.digest(raw) != args.plan_sha256.lower():
        refuse("the plan's SHA-256 differs from --plan-sha256")
    plan = json.loads(raw.decode("utf-8-sig"))
    source = plan.get("provenance", {})
    if (plan.get("artifact_type") != planner.ARTIFACT
            or source.get("script_name") != planner.SCRIPT
            or source.get("run_mode") != "READ_ONLY"):
        refuse("the plan was not written READ_ONLY by the planner of the recipe comments")
    records = plan["records"]
    if (Counter(r.get("label") for r in records) != planner.EXPECTED
            or len({r.get("function_entry") for r in records}) != len(records)):
        refuse("the plan does not hold exactly the expected records")
    wanted = {label: {"action": planner.ACTION, **planner.texts(label)}
              for label in planner.EXPECTED}
    for record in records:
        if set(record) != planner.RECORD or any(
                record[field] != text for field, text in wanted[record["label"]].items()):
            refuse(f"{record['function_entry']}: the record is not the planner's")
    if source.get("program_sha256", "").lower() != args.baseline_sha256.lower():
        refuse("--baseline-sha256 differs from the plan's program_sha256")
    return plan


def corrected(comment: str, record: dict, note: str) -> str:
    """The comment with the right line and the note before the closing bar."""
    lines = [record["new_line"] if line == record["old_line"] else line
             for line in comment.split("\n")]
    return "\n".join([*lines[:-1], note, lines[-1]])


def correct(program: object, records: list, commit: bool, head: str) -> list:
    """Correct every comment, or say what would be done; any difference raises."""
    from ghidra.program.model.symbol import SourceType
    space = program.getAddressFactory().getDefaultAddressSpace()
    log = []
    for record in records:
        entry = record["function_entry"]
        function = program.getFunctionManager().getFunctionAt(
            space.getAddress(int(entry, 16)))
        if function is None:
            raise RuntimeError(f"no function at {entry}")
        name, source = str(function.getName(True)), function.getSymbol().getSource()
        if name != record["name"] or source != SourceType.USER_DEFINED:
            raise RuntimeError(f"state changed at {entry}: the name is {name} ({source})")
        before = str(function.getComment() or "")
        if planner.digest(before.encode("utf-8")) != record["comment_sha256"]:
            raise RuntimeError(f"state changed at {entry}: the comment differs")
        problem = planner.comment_problem(before, name, record["old_line"],
                                          record["new_line"])
        if problem:
            raise RuntimeError(f"{entry}: {problem}")
        after = corrected(before, record, f"{head}: {record['note']}")
        if commit:
            function.setComment(after)
            if str(function.getComment()) != after or str(function.getName(True)) != name:
                raise RuntimeError(f"the correction is not verified at {entry}")
        log.append({"function_entry": entry, "name": name, "label": record["label"],
                    "before_plate_comment": before,
                    "after_comment_sha256": planner.digest(after.encode("utf-8")),
                    "result": "CORRECTED" if commit else "WOULD_CORRECT"})
    return log


def run(args: argparse.Namespace, plan: dict, program_name: str | None, stamp: str) -> dict:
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
        change = program.startTransaction("Recipe comments") if args.commit else None
        good = False
        try:
            head = f"  - Corrected: {stamp} by {SCRIPT} ({Path(args.plan).name})"
            done["entries"] = correct(program, plan["records"], args.commit, head)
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
        "COMMIT" if args.commit else "READ_ONLY", done["entries"], ("CORRECTED",))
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
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    done = run(args, plan, record.get("program_name"), stamp)
    out = Path(args.log_dir, f"recipe_comment_log_{stamp}_{mode}.json")
    with out.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump({"artifact_type": "recipe_comment_log", "provenance": {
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
    print(f"{'corrected' if args.commit else 'would correct'} {len(done['entries'])} of "
          f"{len(plan['records'])}; saved {done['saved']}; log {out}")


if __name__ == "__main__":
    main()
