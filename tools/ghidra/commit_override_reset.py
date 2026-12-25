r"""Committer for the reset of committed Override names (r435 (iii); HISTORY.md 2203, 2209).

Runtime:
    Python: >=3.13
    Environments: pyghidra (tools\.venv313)
    Compatibility: Not supported in the analysis and angr environments.

Consumes only a plan of plan_override_reset.py. Dry run by default (READ_ONLY, nothing
changed); --commit only after the user typed COMMIT for this script. Refuses unless the plan's
SHA-256 equals --plan-sha256, the plan was written READ_ONLY by the reset planner and every
record's action is RESET_TO_DEFAULT; --baseline-sha256 equals the plan's and the program's
SHA-256; the snapshot folder holds TSW.gpr and TSW.rep with the same file count and byte total
as the project (lock files excluded). All or nothing: each function must still carry the
plan's name as USER_DEFINED and a plate comment whose SHA-256 is the plan's; any difference
stops the run (with --commit: the whole transaction rolled back, nothing saved). Reset: global
namespace, Ghidra's default name (source DEFAULT), plate comment removed (reads back None,
side E of r442; no note written); other comment kinds untouched. Writes
override_reset_log_<UTC>_<READ_ONLY|COMMIT>.json with the whole before state of each record.
With --commit, before the project is opened: the snapshot record (draft version 2 of
Amendment M, M4 items 1-4; HISTORY.md 2217, 2218) `snapshot_records/<snapshot name>.txt`
must stand at git HEAD of --repo, clean in git's status, in the exact form, with no outcome
entry, verification_result PASS, and agree with --run-id, the snapshot, the project, the
baseline, the plan and this committer; else refused, no log. The COMMIT log carries the run
identifier, the record's path and the SHA-256 of the record as read at HEAD.

Usage (-I, Ghidra GUI closed):
    tools\.venv313\Scripts\python.exe -I tools\ghidra\commit_override_reset.py --plan <plan>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <folder> [--project <folder>]
        [--log-dir <folder>] [--commit --run-id <id> [--repo <git repository>]]
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import signature_removal
import snapshot_record

PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
ROOT = r"C:\TSW_Analysis"
LEDGER = os.path.join(ROOT, "Ledger")
LIVE = os.path.join(PROJ, "ghidra_project")
SCRIPT = "tools/ghidra/commit_override_reset.py"
PLANNER = "tools/ghidra/plan_override_reset.py"
FIELDS = ("record_format", "run_id", "snapshot_name", "snapshot_created_utc", "project_folder",
          "program_name", "baseline_sha256", "verification_method", "project_files",
          "project_bytes", "snapshot_files", "snapshot_bytes", "verification_result",
          "plan_file", "plan_sha256", "committer", "committer_sha256")
OUTCOME = ("event", "run_id", "event_utc", "mutation", "commit_log", "commit_log_sha256")
SHA = re.compile(r"[0-9a-f]{64}")
UTC = re.compile(r"\d{8}T\d{6}Z")
RUN_ID = re.compile(r"[A-Za-z0-9_-]+")


def fail(message: str) -> None:
    print(message)
    sys.exit(2)


def git(repo: str, *args: str) -> tuple[int, bytes]:
    done = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=False)
    return done.returncode, done.stdout


def parse_record(raw: bytes) -> tuple[dict, list]:
    """The 17 fields and the lines after them, or a refusal for a record not in the form."""
    if raw.startswith(b"\xef\xbb\xbf"):
        fail("refused: the snapshot record is not in the form (a byte order mark)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        fail("refused: the snapshot record is not in the form (not UTF-8)")
    lines = text.split("\n")
    if lines[-1] != "" or any(": " not in line for line in lines[:-1]):
        fail("refused: the snapshot record is not in the form (a line without '<field>: ')")
    pairs = [tuple(line.split(": ", 1)) for line in lines[:-1]]
    names = [name for name, _ in pairs[:len(FIELDS)]]
    if tuple(names) != FIELDS:
        fail(f"refused: the snapshot record is not in the form (fields {names} differ from "
             "the schema: missing, twice, unknown or out of order)")
    fields = dict(pairs[:len(FIELDS)])
    rest = pairs[len(FIELDS):]
    if fields["record_format"] != "1":
        fail(f"refused: the snapshot record is not in the form (record_format "
             f"{fields['record_format']})")
    if rest and tuple(n for n, _ in rest) == OUTCOME and rest[0][1] == "outcome":
        fail("refused: the snapshot record already holds an outcome entry; a new attempt "
             "needs a new snapshot and a new record")
    if rest:
        fail(f"refused: the snapshot record is not in the form (lines after the 17 fields: "
             f"{[n for n, _ in rest]})")
    return fields, rest


def check_record(args, plan: dict, snap: str, signature: tuple[int, int]) -> dict:
    """The snapshot-record refusal (r446 p, point 6); returns what the COMMIT log carries."""
    if not args.run_id:
        fail("refused: --commit needs --run-id (the snapshot record's run identifier)")
    code, _ = git(args.repo, "rev-parse", "--show-toplevel")
    if code != 0:
        fail(f"refused: --repo {args.repo} is no git repository")
    rel = f"snapshot_records/{os.path.basename(os.path.normpath(snap))}.txt"
    code, raw = git(args.repo, "show", f"HEAD:{rel}")
    if code != 0:
        fail(f"refused: the snapshot record {rel} is absent from HEAD "
             "(missing or uncommitted)")
    code, status = git(args.repo, "status", "--porcelain", "--", rel)
    if code != 0 or status.strip():
        fail(f"refused: the snapshot record {rel} differs from HEAD (changed, not committed)")
    fields, _ = parse_record(raw)
    with open(os.path.abspath(__file__), "rb") as handle:
        own_sha = hashlib.sha256(handle.read()).hexdigest()
    project = tree_signature(args.project)
    want = {"run_id": args.run_id, "snapshot_name": os.path.basename(os.path.normpath(snap)),
            "project_folder": os.path.normcase(os.path.abspath(args.project)),
            "program_name": plan["provenance"]["program_name"],
            "baseline_sha256": args.baseline_sha256.lower(),
            "project_files": str(project[0]), "project_bytes": str(project[1]),
            "snapshot_files": str(signature[0]), "snapshot_bytes": str(signature[1]),
            "plan_file": os.path.basename(args.plan), "plan_sha256": args.plan_sha256.lower(),
            "committer": SCRIPT, "committer_sha256": own_sha}
    got = dict(fields, project_folder=os.path.normcase(fields["project_folder"]))
    for name, value in want.items():
        if got[name] != value:
            fail(f"refused: the snapshot record's field {name} does not agree "
                 f"({got[name]!r}, expected {value!r})")
    if fields["verification_result"] != "PASS":
        fail(f"refused: the snapshot record's verification_result is "
             f"{fields['verification_result']!r}, not PASS")
    if not (RUN_ID.fullmatch(fields["run_id"])
            and UTC.fullmatch(fields["snapshot_created_utc"])
            and all(SHA.fullmatch(fields[n]) for n in ("baseline_sha256", "plan_sha256",
                                                       "committer_sha256"))):
        fail("refused: the snapshot record is not in the form (run_id, time or SHA-256)")
    return {"run_id": args.run_id, "snapshot_record": rel,
            "snapshot_record_sha256": hashlib.sha256(raw).hexdigest()}


def tree_signature(path: str) -> tuple[int, int]:
    files = total = 0
    for folder, _, names in os.walk(path):
        for name in names:
            if ".lock" in name.lower():
                continue
            files += 1
            total += os.path.getsize(os.path.join(folder, name))
    return files, total


def check_plan(args) -> dict:
    with open(args.plan, "rb") as handle:
        raw = handle.read()
    if hashlib.sha256(raw).hexdigest() != args.plan_sha256.lower():
        fail("refused: plan SHA-256 differs from --plan-sha256")
    plan = json.loads(raw.decode("utf-8-sig"))
    prov = plan.get("provenance", {})
    if (plan.get("artifact_type") != "override_reset_plan"
            or prov.get("script_name") != PLANNER or prov.get("run_mode") != "READ_ONLY"):
        fail("refused: the plan was not written READ_ONLY by the reset planner")
    if any(r.get("action") != "RESET_TO_DEFAULT" for r in plan.get("records", [])):
        fail("refused: a record's action is not RESET_TO_DEFAULT")
    if prov.get("program_sha256", "").lower() != args.baseline_sha256.lower():
        fail("refused: --baseline-sha256 differs from the plan's program_sha256")
    return plan


def check_snapshot(args) -> tuple[str, tuple[int, int]]:
    snap = args.snapshot if os.path.isabs(args.snapshot) else os.path.join(ROOT, args.snapshot)
    if not (os.path.isfile(os.path.join(snap, "TSW.gpr"))
            and os.path.isdir(os.path.join(snap, "TSW.rep"))):
        fail(f"refused: snapshot {snap} does not hold TSW.gpr and TSW.rep")
    signature = tree_signature(snap)
    if signature != tree_signature(args.project):
        fail(f"refused: snapshot {signature} differs from the project "
             f"{tree_signature(args.project)}")
    if snapshot_record.tree_digest(snap) != snapshot_record.tree_digest(args.project):
        fail("refused: the snapshot's content differs from the project's")
    return snap, signature


def reset_all(prog, plan, commit: bool, logs: dict) -> tuple[list, str | None]:
    from ghidra.program.model.symbol import SourceType, SymbolUtilities
    space = prog.getAddressFactory().getDefaultAddressSpace()
    fm, glob_ns = prog.getFunctionManager(), prog.getGlobalNamespace()
    log = []
    for record in plan["records"]:
        address = record["function_entry"]
        addr = space.getAddress(int(address, 16))
        func = fm.getFunctionAt(addr)
        if func is None:
            raise RuntimeError(f"no function at {address}")
        before, source, comment = str(func.getName(True)), func.getSymbol().getSource(), \
            func.getComment()
        entry = {"function_entry": address, "before_name": before,
                 "before_source": str(source), "before_plate_comment": comment}
        if before != record["current_name"] or source != SourceType.USER_DEFINED:
            raise RuntimeError(f"state changed at {address}: the name is {before} ({source})")
        digest = hashlib.sha256((comment or "").encode("utf-8")).hexdigest()
        if comment is None or digest != record["comment_sha256"]:
            raise RuntimeError(f"state changed at {address}: the plate comment differs")
        signature, problem = signature_removal.planned(func, logs)
        if problem:
            raise RuntimeError(f"{address}: {problem}")
        default = SymbolUtilities.getDefaultFunctionName(addr)
        if commit:
            func.setParentNamespace(glob_ns)
            func.setName(default, SourceType.DEFAULT)
            func.setComment(None)
            if (func.getSymbol().getSource() != SourceType.DEFAULT
                    or not func.getParentNamespace().isGlobal()
                    or func.getComment() is not None):
                raise RuntimeError(f"reset not verified at {address}")
            entry.update(after_name=str(func.getName(True)), result="RESET")
        else:
            entry.update(after_name=default, result="WOULD_RESET")
        if signature:
            entry.update(signature, signature_after=signature_removal.clear(func) if commit
                         else signature_removal.after(default))
        log.append(entry)
    return log, None


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in ("--plan", "--plan-sha256", "--baseline-sha256", "--snapshot"):
        parser.add_argument(name, required=True)
    parser.add_argument("--project", default=LIVE)
    parser.add_argument("--log-dir", default=LEDGER)
    parser.add_argument("--commit", action="store_true")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--repo", default=PROJ)
    args = parser.parse_args()
    mode = "COMMIT" if args.commit else "READ_ONLY"
    plan = check_plan(args)
    snap, signature = check_snapshot(args)
    record = check_record(args, plan, snap, signature) if args.commit else {}
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    saving = snapshot_record.Saving(args.project, args.log_dir)
    proj = GhidraProject.openProject(args.project, "TSW", False)
    log, failure = [], None
    try:
        name = next(iter(proj.getRootFolder().getFiles())).getName()
        if args.commit:     # the record's name was held against the plan's
            snapshot_record.check_name(plan["provenance"]["program_name"], name)
        prog = proj.openProgram("/", name, not args.commit)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != args.baseline_sha256.lower():
            proj.close(prog)
            fail(f"refused: program SHA-256 {sha} != --baseline-sha256")
        tx = prog.startTransaction("SOP override reset") if args.commit else None
        ok = False
        try:
            log, _ = reset_all(prog, plan, args.commit, signature_removal.applied(args.log_dir))
            ok = True
        except Exception as error:  # noqa: BLE001 - any failure rolls the whole run back
            failure = f"{type(error).__name__}: {error}"
            log = []
        finally:
            if args.commit:
                prog.endTransaction(tx, ok)
        if args.commit and ok:
            saving.save(proj, prog)
        proj.close(prog)
    finally:
        proj.close()
    saving.close()
    failure = failure or saving.failure
    log = saving.settled(mode, log, ("RESET",))
    out = os.path.join(args.log_dir, f"override_reset_log_{stamp}_{mode}.json")
    with open(out, "x", encoding="utf-8") as handle:
        json.dump({"artifact_type": "override_reset_log",
                   "provenance": {"program_name": name, "program_sha256": sha,
                                  "script_name": SCRIPT, "run_mode": mode, "plan": args.plan,
                                  "plan_sha256": args.plan_sha256.lower(), "snapshot": snap,
                                  "snapshot_signature_files_bytes": list(signature),
                                  "project": args.project, "generated_utc": stamp,
                                  **record},
                   "count_verification": {"plan_records": len(plan["records"]),
                                          "entries": len(log), "failure": failure,
                                          "saved": saving.done},
                   "entries": log}, handle, indent=1)
    if failure:
        print(f"FAILED, {saving.state(snap, 'nothing changed or saved')}: "
              f"{failure}; log {out}")
        sys.exit(1)
    verb = "reset" if args.commit else "would reset"
    print(f"{verb} {len(log)} of {len(plan['records'])}; saved {saving.done}; log {out}")


if __name__ == "__main__":
    main()
