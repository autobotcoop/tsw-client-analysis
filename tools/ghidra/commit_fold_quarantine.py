# @runtime PyGhidra
"""SOP-REV-001 committer: quarantine committed game-evidence names listed in a fold_quarantine_plan (written by
plan_fold_quarantine.py; SOP Rev 1.35, Phase 5 "Fold proofs", Committed names). Per QUARANTINE_RESET record the function
gets Ghidra's default name in the global namespace (SourceType.DEFAULT) and its plate comment is replaced by a quarantine
note in the SOP Section 2A form for folded bodies (fold_gates.quarantine_note).

  Dry run (default, nothing changed):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_fold_quarantine.py --plan <plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <folder under C:\\TSW_Analysis>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Refuses unless the plan's SHA-256, artifact type, script and READ_ONLY mode check out; the baseline equals the plan's and
the open program's SHA-256; the snapshot holds the same files and byte total as the live project; and the plan's
fold_context.py SHA-256 is the current, ground-truth-validated one (fold_gates.standing). Per record (fail closed) the
function must still carry the plan's current_name (USER_DEFINED) and exactly the plate comment its promotion wrote
(SHA-256 recorded in the plan); otherwise nothing is changed. Its signature goes
with the name (signature_removal.py); one our logs do not explain stops the run. Changes are undone with GhidraProject checkPoint/rollback
on any failure and reach disk only via save. Log: C:\\TSW_Analysis\\Ledger\\fold_quarantine_log_<UTC>_<READ_ONLY|COMMIT>.json
with the before state (name, namespace, source, plate comment) needed to restore it.
"""
import os, sys, json, hashlib, datetime, argparse

PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
ROOT = r"C:\TSW_Analysis"; LEDGER = os.path.join(ROOT, "Ledger"); LIVE = os.path.join(PROJ, "ghidra_project")
SCRIPT = "tools/ghidra/commit_fold_quarantine.py"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fold_gates as FG                                   # standard library only (standing check, note text)
import signature_removal as SIG
import snapshot_record as SR


def fail(msg):
    print(msg); sys.exit(2)


def tree_signature(path):
    files, total = 0, 0
    for d, _, fs in os.walk(path):
        for f in fs:
            if ".lock" in f.lower(): continue
            files += 1; total += os.path.getsize(os.path.join(d, f))
    return files, total


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True); ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--baseline-sha256", required=True); ap.add_argument("--snapshot", required=True)
    ap.add_argument("--commit", action="store_true")
    ap.add_argument("--run-id", default=None); ap.add_argument("--repo", default=PROJ)
    a = ap.parse_args(); mode = "COMMIT" if a.commit else "READ_ONLY"
    record = {}
    if a.commit:
        record = SR.check_record(a.run_id, a.repo, os.path.join(ROOT, a.snapshot), LIVE,
                                 a.baseline_sha256, a.plan, a.plan_sha256, SCRIPT,
                                 os.path.abspath(__file__))
    raw = open(a.plan, "rb").read(); plan_sha = hashlib.sha256(raw).hexdigest()
    if plan_sha != a.plan_sha256.lower(): fail(f"refused: plan SHA-256 {plan_sha} != --plan-sha256")
    plan = json.loads(raw.decode("utf-8"))
    if plan.get("artifact_type") != "fold_quarantine_plan" or plan.get("run_mode") != "READ_ONLY" \
       or plan.get("script_name") != "tools/ghidra/plan_fold_quarantine.py":
        fail("[SCHEMA_MISMATCH] not a READ_ONLY plan from plan_fold_quarantine.py")
    if plan["program_sha256"].lower() != a.baseline_sha256.lower(): fail("refused: baseline differs from the plan")
    st = FG.standing()
    if st["fold_context_sha256"] != (plan.get("fold_standing") or {}).get("fold_context_sha256"):
        fail("refused: the plan was not made with the current, ground-truth-validated fold_context.py (SOP Rev 1.35)")
    snap = os.path.join(ROOT, a.snapshot)
    if not (os.path.isfile(os.path.join(snap, "TSW.gpr")) and os.path.isdir(os.path.join(snap, "TSW.rep"))):
        fail(f"refused: snapshot {snap} does not hold TSW.gpr and TSW.rep")
    s_sig, l_sig = tree_signature(snap), tree_signature(LIVE)
    if s_sig != l_sig: fail(f"refused: snapshot {s_sig} differs from the live project {l_sig}; take a fresh snapshot")
    todo = [r for r in plan["records"] if r.get("action") == "QUARANTINE_RESET"]
    if not todo: fail("nothing to do: the plan has no QUARANTINE_RESET record")

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType, SymbolUtilities
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log, failure, done = [], None, 0
    saving = SR.Saving(LIVE, LEDGER)
    proj = GhidraProject.openProject(LIVE, "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, not a.commit)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != a.baseline_sha256.lower(): proj.close(prog); fail(f"refused: program SHA-256 {sha} != baseline")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        space = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager()
        glob_ns = prog.getGlobalNamespace()
        logs, gone = SIG.applied(LEDGER), {}
        for r in todo:                                    # verify every record before any change (fail closed)
            f = fm.getFunctionAt(space.getAddress(int(r["function_entry"], 16)))
            msg = None
            if f is None: msg = "no function"
            elif f.getName(True) != r["current_name"] or f.getSymbol().getSource() != SourceType.USER_DEFINED:
                msg = f"name now {f.getName(True)} ({f.getSymbol().getSource()})"
            elif hashlib.sha256((f.getComment() or "").encode("utf-8")).hexdigest() != r["expected_comment_sha256"]:
                msg = "the plate comment is not the one its promotion wrote"
            else:
                gone[r["function_entry"]], msg = SIG.planned(f, logs)
            if msg:
                proj.close(prog)
                fail(f"refused: {r['function_entry']} is not in the planned state ({msg}); nothing changed")
        if a.commit: proj.checkPoint(prog)
        ok = False
        try:
            for r in todo:
                addr = space.getAddress(int(r["function_entry"], 16)); f = fm.getFunctionAt(addr)
                entry = {"function_entry": r["function_entry"], "kind": r["kind"], "before_name": f.getName(True),
                         "before_namespace": f.getParentNamespace().getName(True),
                         "before_source": str(f.getSymbol().getSource()), "before_plate_comment": f.getComment()}
                comment = FG.quarantine_note(r, f"{r['kind']} evidence", a.snapshot, os.path.basename(a.plan), plan_sha,
                                             stamp, SCRIPT, plan["fold_standing"])
                default = SymbolUtilities.getDefaultFunctionName(addr)
                if a.commit:
                    f.setParentNamespace(glob_ns)
                    f.setName(default, SourceType.DEFAULT)
                    f.setComment(comment)
                    if f.getSymbol().getSource() != SourceType.DEFAULT or not f.getParentNamespace().isGlobal() \
                       or f.getComment() != comment:
                        raise RuntimeError(f"quarantine not verified at {r['function_entry']}: {f.getName(True)}")
                signature = gone[r["function_entry"]]
                if signature:
                    entry.update(signature, signature_after=SIG.clear(f) if a.commit
                                 else SIG.after(default))
                entry.update(after_name=f.getName(True) if a.commit else default, after_source="DEFAULT",
                             after_plate_comment=comment, result="QUARANTINED" if a.commit else "WOULD_QUARANTINE")
                log.append(entry); done += 1
            ok = True
        except Exception as e:
            failure = f"{type(e).__name__}: {e}"; log.append({"result": "ROLLED_BACK", "error": failure})
        finally:
            if a.commit and not ok: proj.rollback(prog)
        if a.commit and ok: saving.save(proj, prog)
        proj.close(prog)
    finally:
        proj.close()
    saving.close()
    failure = failure or saving.failure
    out = os.path.join(LEDGER, f"fold_quarantine_log_{stamp}_{mode}.json")
    json.dump({"artifact_type": "fold_quarantine_log", "script_name": SCRIPT, "run_mode": mode, "program": pname,
               "program_sha256": sha, "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap,
               "snapshot_signature_files_bytes": list(s_sig), "generated_utc": stamp,
               "fold_standing": plan["fold_standing"], **SR.log_fields(record),
               "count_verification": {"planned": len(todo), "done": saving.count(mode, done),
               "failure": failure,
                                      "saved": saving.done},
               "entries": saving.settled(mode, log,
                                     ("QUARANTINED",))},
              open(out, "w", encoding="utf-8"), indent=1)
    for e in saving.settled(mode, log, ("QUARANTINED",)):
        if "function_entry" in e: print(f"   {e['function_entry']}  {e['before_name']} -> {e['after_name']}  ({e['result']})")
    if failure: print(f"FAILED and {saving.state(snap, 'rolled back, nothing saved')}: "
          f"{failure}"); sys.exit(1)
    if not a.commit and todo:
        print("planned note (first record):"); print(log[0]["after_plate_comment"])
    print(f"planned {len(todo)}, {'quarantined' if a.commit else 'would quarantine'} {done}"); print("log:", out)


if __name__ == "__main__":
    main()
