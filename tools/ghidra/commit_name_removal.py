# @runtime PyGhidra
"""SOP-REV-001 Phase 6 committer: reset the function names listed in an approved name_removal_plan to Ghidra's
default names (FUN_xxxxxxxx in the global namespace). Consumes only a plan written by plan_name_removal.py.

  Dry run (default, READ_ONLY, nothing is changed):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_name_removal.py --plan <plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <folder name under C:\\TSW_Analysis>
  Apply (only after the user typed COMMIT for this script):
    the same command plus --commit

Refuses to run unless
  - the plan file's SHA-256 equals --plan-sha256, its keys match the planner's output exactly, run_mode READ_ONLY;
  - --baseline-sha256, the plan's program_sha256 and the open program's executable SHA-256 are equal (case-insensitive);
  - the snapshot folder C:\\TSW_Analysis\\<snapshot> holds TSW.gpr and TSW.rep and has the same files and byte total as
    the live ghidra_project (lock files excluded), i.e. it is a verified copy of the current state.
  - no planned function has a formal name today (sop_gates._formal_names); one is
    enough to stop the whole run.
The signature goes with the name (signature_removal.py); one that our logs do not
explain fails the run, dry or not.
Per record: the function must exist and still carry the plan's current_name as a USER_DEFINED name; otherwise it is
skipped as STATE_CHANGED (never forced). In --commit mode all changes run in one transaction; if any reset cannot be
verified (Ghidra-generated DEFAULT name in the global namespace afterwards; thunks get thunk_<target>) the whole
transaction is rolled back, nothing is saved, and the log records the failure.
Writes C:\\TSW_Analysis\\Ledger\\name_removal_log_<UTC>_<READ_ONLY|COMMIT>.json with provenance and the before/after
state of every record (enough to restore each name).

Does NOT: change comments, data labels or namespaces (emptied namespaces stay); rename anything not in the plan;
restore names (the log holds the data for that).
"""
import os, sys, json, hashlib, datetime, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import signature_removal as SIG
import snapshot_record as SR
import sop_gates as S

PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
ROOT = r"C:\TSW_Analysis"
LEDGER = os.path.join(ROOT, "Ledger")
LIVE = os.path.join(PROJ, "ghidra_project")
SCRIPT = "tools/ghidra/commit_name_removal.py"
PLAN_KEYS = {"artifact_type", "provenance", "scope", "count_verification", "records", "not_from_lists", "non_actions"}
PROV_KEYS = {"program_name", "program_sha256", "script_name", "run_mode", "project", "generated_utc", "inputs"}
REC_KEYS = {"function_entry", "current_name", "name_lists", "status", "reason", "action", "anchors", "other_evidence",
            "vtable_bindings", "source_files"}


def fail(msg):
    print(msg); sys.exit(2)


def tree_signature(path):
    files, total = 0, 0
    for d, _, fs in os.walk(path):
        for f in fs:
            if ".lock" in f.lower(): continue
            files += 1; total += os.path.getsize(os.path.join(d, f))
    return files, total


def run_committer():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True); ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--baseline-sha256", required=True); ap.add_argument("--snapshot", required=True)
    ap.add_argument("--commit", action="store_true")
    ap.add_argument("--run-id", default=None); ap.add_argument("--repo", default=PROJ)
    a = ap.parse_args()
    mode = "COMMIT" if a.commit else "READ_ONLY"
    record = {}
    if a.commit:
        record = SR.check_record(a.run_id, a.repo, os.path.join(ROOT, a.snapshot), LIVE,
                                 a.baseline_sha256, a.plan, a.plan_sha256, SCRIPT,
                                 os.path.abspath(__file__))

    raw = open(a.plan, "rb").read()
    if hashlib.sha256(raw).hexdigest().lower() != a.plan_sha256.lower():
        fail(f"refused: plan SHA-256 {hashlib.sha256(raw).hexdigest()} != --plan-sha256")
    plan = json.loads(raw.decode("utf-8-sig"))
    if set(plan) != PLAN_KEYS or plan.get("artifact_type") != "name_removal_plan" or set(plan["provenance"]) != PROV_KEYS:
        fail("[SCHEMA_MISMATCH] plan top-level or provenance keys differ from plan_name_removal.py output")
    if plan["provenance"]["run_mode"] != "READ_ONLY" or plan["provenance"]["script_name"] != "tools/ghidra/plan_name_removal.py":
        fail("[SCHEMA_MISMATCH] plan was not written by the READ_ONLY planner")
    for r in plan["records"]:
        if set(r) != REC_KEYS or r["action"] != "RESET_TO_DEFAULT":
            fail(f"[SCHEMA_MISMATCH] record {r.get('function_entry')} keys/action differ")
    if plan["provenance"]["program_sha256"].lower() != a.baseline_sha256.lower():
        fail("refused: --baseline-sha256 differs from the plan's program_sha256")
    formal = S._formal_names({})
    taken = [r["function_entry"] for r in plan["records"]
             if int(r["function_entry"], 16) in formal]
    if taken:
        fail(f"refused: {len(taken)} planned functions have a formal name "
             f"({', '.join(taken[:5])}); nothing changed")

    snap = os.path.join(ROOT, a.snapshot)
    if not (os.path.isfile(os.path.join(snap, "TSW.gpr")) and os.path.isdir(os.path.join(snap, "TSW.rep"))):
        fail(f"refused: snapshot {snap} does not hold TSW.gpr and TSW.rep")
    s_sig, l_sig = tree_signature(snap), tree_signature(LIVE)
    if s_sig != l_sig:
        fail(f"refused: snapshot {s_sig} (files, bytes) differs from the live project {l_sig}; take a fresh snapshot")

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType, SymbolUtilities

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log, counts, failure = [], {"reset": 0, "state_changed": 0, "no_function": 0, "thunks": 0}, None
    saving = SR.Saving(LIVE, LEDGER)
    proj = GhidraProject.openProject(LIVE, "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, not a.commit)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != a.baseline_sha256.lower():
            proj.close(prog); fail(f"refused: program SHA-256 {sha} != --baseline-sha256")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        space = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager()
        glob_ns = prog.getGlobalNamespace()
        logs, gone = SIG.applied(LEDGER), {}
        tx = prog.startTransaction("SOP name removal") if a.commit else None
        ok = False
        try:
            for r in plan["records"]:
                addr = space.getAddress(int(r["function_entry"], 16))
                f = fm.getFunctionAt(addr)
                entry = {"function_entry": r["function_entry"], "plan_name": r["current_name"], "status": r["status"]}
                if f is None:
                    counts["no_function"] += 1; entry.update(result="NO_FUNCTION"); log.append(entry); continue
                cur, src = f.getName(True), f.getSymbol().getSource()
                entry.update(before_name=cur, before_source=str(src))
                if cur != r["current_name"] or src != SourceType.USER_DEFINED:
                    counts["state_changed"] += 1; entry.update(result="STATE_CHANGED"); log.append(entry); continue
                signature, problem = SIG.planned(f, logs)
                if problem: raise RuntimeError(f"{r['function_entry']}: {problem}")
                default = SymbolUtilities.getDefaultFunctionName(addr)
                if f.isThunk(): counts["thunks"] += 1     # Ghidra names a thunk after its target: thunk_FUN_<target>
                if a.commit:
                    f.setParentNamespace(glob_ns)
                    f.setName(default, SourceType.DEFAULT)
                    # verified = Ghidra-generated name (DEFAULT source) in the global namespace
                    # (a thunk shows the name and the namespace of its target)
                    if f.getSymbol().getSource() != SourceType.DEFAULT \
                       or not (f.isThunk() or f.getParentNamespace().isGlobal()):
                        raise RuntimeError(f"reset not verified at {r['function_entry']}: {f.getName(True)} "
                                           f"{f.getSymbol().getSource()}")
                    entry.update(after_name=f.getName(True))
                else:
                    entry.update(after_name=("thunk_<target default name>" if f.isThunk() else default))
                if signature:
                    entry.update(signature, signature_after=SIG.clear(f) if a.commit
                                 else SIG.after(default))
                entry.update(after_source="DEFAULT", result="RESET" if a.commit else "WOULD_RESET")
                counts["reset"] += 1; log.append(entry)
            ok = True
        except Exception as e:
            failure = f"{type(e).__name__}: {e}"
            log.append({"result": "ROLLED_BACK", "error": failure})
        finally:
            if a.commit:
                prog.endTransaction(tx, ok)
        if a.commit and ok:
            saving.save(proj, prog)
        proj.close(prog)
    finally:
        proj.close()
    saving.close()
    failure = failure or saving.failure

    os.makedirs(LEDGER, exist_ok=True)
    out = os.path.join(LEDGER, f"name_removal_log_{stamp}_{mode}.json")
    json.dump({"artifact_type": "name_removal_log",
               "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": mode,
                              "plan": a.plan, "plan_sha256": a.plan_sha256.lower(), "snapshot": snap,
                              "snapshot_signature_files_bytes": list(s_sig),
                              "generated_utc": stamp, **SR.log_fields(record)},
               "count_verification": {"plan_records": len(plan["records"]), **counts,
               "reset": saving.count(mode, counts["reset"]), "failure": failure,
                                      "saved": saving.done,
                                      "accounting_matches": len(plan["records"]) == counts["reset"] + counts["state_changed"] + counts["no_function"]},
               "entries": saving.settled(mode, log, ("RESET",))},
              open(out, "w", encoding="utf-8"), indent=1)
    verb = "reset" if a.commit else "would reset"
    print(f"program {pname}  sha256 {sha}  run_mode {mode}  snapshot {a.snapshot} verified {s_sig}")
    if failure:
        print(f"FAILED and {saving.state(snap, 'rolled back, nothing saved')}: {failure}")
    print(f"plan records {len(plan['records']):,}: {verb} "
          f"{saving.count(mode, counts['reset']):,} (thunks {counts['thunks']:,}), "
          f"state changed {counts['state_changed']:,}, no function {counts['no_function']:,}; accounting matches: "
          f"{len(plan['records']) == counts['reset'] + counts['state_changed'] + counts['no_function']}")
    if failure: sys.exit(1)
    print(f"log: {out}")


if __name__ == "__main__":
    run_committer()
