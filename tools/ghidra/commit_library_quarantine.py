# @runtime PyGhidra
"""SOP-REV-001 committer: quarantine committed library names listed in a library_quarantine_plan (written by
plan_library_quarantine.py). Per QUARANTINE_RESET record the function gets Ghidra's default name in the global
namespace (SourceType.DEFAULT) and its [Library Match] plate comment is replaced by a quarantine note.

  Dry run (default, nothing changed):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_library_quarantine.py --plan <plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <folder under C:\\TSW_Analysis>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Refuses unless the plan's SHA-256, artifact type, script and READ_ONLY mode check out, the baseline equals the plan's
and the open program's SHA-256, and the snapshot holds the same files and byte total as the live project. Per record
the function must still carry the plan's current_name (USER_DEFINED) and a plate comment starting with "[Library
Match]"; otherwise nothing is changed. Its signature goes with the name
(signature_removal.py); one that our logs do not explain stops the run. Changes are undone with GhidraProject checkPoint/rollback on any failure and
reach disk only via save. Log: C:\\TSW_Analysis\\Ledger\\library_quarantine_log_<UTC>_<READ_ONLY|COMMIT>.json with the
before state (name, source, plate comment) needed to restore it.
"""
import os, sys, json, hashlib, datetime, argparse

PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
ROOT = r"C:\TSW_Analysis"; LEDGER = os.path.join(ROOT, "Ledger"); LIVE = os.path.join(PROJ, "ghidra_project")
SCRIPT = "tools/ghidra/commit_library_quarantine.py"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fold_gates as FG                                   # standard library only (standing check, note text)
import signature_removal as SIG
import snapshot_record as SR
PLAN_STANDING = [None]


def fail(msg):
    print(msg); sys.exit(2)


def tree_signature(path):
    files, total = 0, 0
    for d, _, fs in os.walk(path):
        for f in fs:
            if ".lock" in f.lower(): continue
            files += 1; total += os.path.getsize(os.path.join(d, f))
    return files, total


def note(r, snapshot, plan_name, plan_sha, stamp):
    bar = "=" * 80
    if r.get("grounds_held"):                         # SOP Rev 1.35 plans: grounds 1-3, uses in the Section 2A form
        return FG.quarantine_note(r, "library match", snapshot, plan_name, plan_sha, stamp, SCRIPT, PLAN_STANDING[0])
    binds = "\n".join(f"    - {c} (vtable offset {o:#x}, slot {s})" for c, o, s in r["vtable_bindings"])
    return (f"{bar}\n[QUARANTINED_SHARED_ICF] folded code shared by unrelated classes\n{bar}\n"
            f"FORMER NAME:\n  - {r['current_name']} (library match, committed by {r['committed_by']})\n"
            f"FOLDING EVIDENCE:\n  - Bound in {len(r['vtable_bindings'])} RTTI vtables:\n{binds}\n"
            f"  - Not the symbol's class and not derived from it: {', '.join(r['unrelated_classes'])}\n"
            f"  - {r['reason']}\n"
            f"STATUS:\n  - QUARANTINED_SHARED_ICF (SOP Section 8): no single name is claimed for this body.\n"
            f"INTEGRITY METADATA:\n  - Snapshot:  {snapshot}\n  - Plan:      {plan_name} (sha256 {plan_sha})\n"
            f"  - Committed: {stamp} by {SCRIPT} after the user's COMMIT\n{bar}")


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
    if plan.get("artifact_type") != "library_quarantine_plan" or plan.get("run_mode") != "READ_ONLY" \
       or plan.get("script_name") != "tools/ghidra/plan_library_quarantine.py":
        fail("[SCHEMA_MISMATCH] not a READ_ONLY plan from plan_library_quarantine.py")
    if plan["program_sha256"].lower() != a.baseline_sha256.lower(): fail("refused: baseline differs from the plan")
    if any(r.get("action") == "WITHDRAW_RESET" for r in plan["records"]):
        fail("refused: the plan holds a withdrawal, which leaves no note and is no quarantine "
             "(r695): it goes through plan_library_withdrawal.py --from-quarantine-plan; "
             "nothing changed")
    snap = os.path.join(ROOT, a.snapshot)
    if not (os.path.isfile(os.path.join(snap, "TSW.gpr")) and os.path.isdir(os.path.join(snap, "TSW.rep"))):
        fail(f"refused: snapshot {snap} does not hold TSW.gpr and TSW.rep")
    s_sig, l_sig = tree_signature(snap), tree_signature(LIVE)
    if s_sig != l_sig: fail(f"refused: snapshot {s_sig} differs from the live project {l_sig}; take a fresh snapshot")
    todo = [r for r in plan["records"] if r.get("action") == "QUARANTINE_RESET"]
    # SOP Rev 1.35 standing validation: the plan's scanner must be the current, ground-truth-validated one
    if any(r.get("grounds_held") for r in todo):
        st = FG.standing()
        if st["fold_context_sha256"] != (plan.get("fold_standing") or {}).get("fold_context_sha256"):
            fail("refused: the plan was not made with the current, ground-truth-validated fold_context.py (SOP Rev 1.35)")
        PLAN_STANDING[0] = plan["fold_standing"]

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
        for r in todo:                                    # verify every record before any change
            f = fm.getFunctionAt(space.getAddress(int(r["function_entry"], 16)))
            has_lib_header = f is not None and "[Library Match]" in (f.getComment() or "")[:300]   # header line
            if f is None or f.getName(True) != r["current_name"] or f.getSymbol().getSource() != SourceType.USER_DEFINED \
               or not has_lib_header:
                proj.close(prog)
                fail(f"refused: {r['function_entry']} is not in the planned state "
                     f"({f.getName(True) if f else 'no function'}); nothing changed")
            gone[r["function_entry"]], problem = SIG.planned(f, logs)
            if problem:
                proj.close(prog)
                fail(f"refused: {r['function_entry']}: {problem}; nothing changed")
        if a.commit: proj.checkPoint(prog)
        ok = False
        try:
            for r in todo:
                addr = space.getAddress(int(r["function_entry"], 16)); f = fm.getFunctionAt(addr)
                entry = {"function_entry": r["function_entry"], "before_name": f.getName(True),
                         "before_source": str(f.getSymbol().getSource()), "before_plate_comment": f.getComment()}
                comment = note(r, a.snapshot, os.path.basename(a.plan), plan_sha, stamp)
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
    out = os.path.join(LEDGER, f"library_quarantine_log_{stamp}_{mode}.json")
    json.dump({"artifact_type": "library_quarantine_log", "script_name": SCRIPT, "run_mode": mode, "program": pname,
               "program_sha256": sha, "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap,
               "snapshot_signature_files_bytes": list(s_sig), "generated_utc": stamp,
               **SR.log_fields(record),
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
    if not a.commit and log and "after_plate_comment" in log[0]:
        print("planned note (first record):"); print(log[0]["after_plate_comment"])
    print(f"planned {len(todo)}, {'quarantined' if a.commit else 'would quarantine'} {done}"); print("log:", out)


if __name__ == "__main__":
    main()
