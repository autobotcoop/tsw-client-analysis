# @runtime PyGhidra
"""SOP-REV-001 committer: correct the plate comments of committed Lua-binding names (plan from plan_lua_comments.py).

  Rehearsal (default: applies inside a GhidraProject checkpoint, verifies, rolls back, saves nothing):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_lua_comments.py --plan <lua_comment_plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <name from make_snapshot.py>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Per CANDIDATE_PENDING_GATES record: the function must carry exactly the committed name (USER_DEFINED) and a
[Lua Binding] plate comment containing the old 'Lua Name' line exactly once; that line is replaced by the planned lines
and one note is added before the closing bar ("  - Corrected: <UTC> by <script> (<plan>): Lua Name / Lua Global lines").
Nothing else changes. Nothing is saved when any record fails. Log: Ledger\\lua_comment_log_<UTC>_<mode>.json.
"""
import os, sys, json, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import snapshot_record as SR

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_lua_comments.py"
PLAN_KEYS = {"artifact_type", "provenance", "scope", "count_verification", "records", "non_actions"}
REC_KEYS = {"function_entry", "proposed_name", "old_line", "new_lines", "lua_global", "status", "reason"}
BAR = "=" * 80


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True); ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--baseline-sha256", required=True); ap.add_argument("--snapshot", required=True)
    ap.add_argument("--commit", action="store_true")
    ap.add_argument("--run-id", default=None); ap.add_argument("--repo", default=S.PROJ)
    a = ap.parse_args()
    mode = "COMMIT" if a.commit else "READ_ONLY"
    record = {}
    if a.commit:
        record = SR.check_record(a.run_id, a.repo, os.path.join(S.ROOT, a.snapshot), S.LIVE,
                                 a.baseline_sha256, a.plan, a.plan_sha256, SCRIPT,
                                 os.path.abspath(__file__))
    plan, plan_sha = S.check_plan(a.plan, a.plan_sha256, "lua_comment_plan", "tools/ghidra/plan_lua_comments.py",
                                  PLAN_KEYS, REC_KEYS)
    if plan["provenance"]["program_sha256"].lower() != a.baseline_sha256.lower():
        raise SystemExit("refused: --baseline-sha256 differs from the plan's program_sha256")
    if S.sha256_file(plan["provenance"]["commit_log"]) != plan["provenance"]["commit_log_sha256"]:
        raise SystemExit("refused: the commit log changed since the plan was written")
    snap, s_sig = S.verify_snapshot(a.snapshot)
    todo = [r for r in plan["records"] if r["status"] == "CANDIDATE_PENDING_GATES"]

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType

    stamp = S.utc_stamp()
    note = f"  - Corrected:      {stamp} by {SCRIPT} ({os.path.basename(a.plan)}): Lua Name / Lua Global lines"
    saving = SR.Saving(S.LIVE, S.LEDGER)
    log, failures, done = [], [], 0
    proj = GhidraProject.openProject(S.LIVE, "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, False)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != a.baseline_sha256.lower():
            proj.close(prog); raise SystemExit(f"refused: program SHA-256 {sha} != --baseline-sha256")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        space = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager()
        proj.checkPoint(prog)
        keep = False
        try:
            for r in todo:
                e = {"function_entry": r["function_entry"], "proposed_name": r["proposed_name"]}
                try:
                    f = fm.getFunctionAt(space.getAddress(int(r["function_entry"], 16)))
                    cm = (f.getComment() or "") if f else ""
                    problem = None
                    if f is None: problem = "no function at the entry"
                    elif f.getName(True) != r["proposed_name"] or f.getSymbol().getSource() != SourceType.USER_DEFINED:
                        problem = f"name is {f.getName(True)} ({f.getSymbol().getSource()})"
                    elif not cm.startswith(BAR + "\n[Lua Binding] " + r["proposed_name"] + "\n"):
                        problem = "plate comment is not this name's [Lua Binding] comment"
                    elif cm.count(r["old_line"]) != 1: problem = "old Lua Name line not found exactly once"
                    elif not cm.endswith("\n" + BAR): problem = "plate comment does not end with its bar"
                    if problem is None:
                        new = cm.replace(r["old_line"], "\n".join(r["new_lines"]))
                        new = new[:-len(BAR)] + note + "\n" + BAR
                        e["before_plate_comment"] = cm
                        f.setComment(new)
                        if f.getComment() != new: problem = "comment not verified after applying"
                        else: e["result"] = "CORRECTED" if a.commit else "WOULD_CORRECT"; done += 1
                    if problem: e.update(result="FAILED", problem=problem); failures.append(e)
                    log.append(e)
                except Exception as ex:
                    e.update(result="FAILED", problem=f"{type(ex).__name__}: {str(ex).splitlines()[0][:200]}")
                    failures.append(e); log.append(e)
            keep = a.commit and not failures
        finally:
            if not keep: proj.rollback(prog)
        if keep: saving.save(proj, prog)
        proj.close(prog)
    finally:
        proj.close()
    unchanged = saving.close()
    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"lua_comment_log_{stamp}_{mode}.json")
    why = collections.Counter(f["problem"].split(" (")[0] for f in failures)
    json.dump({"artifact_type": "lua_comment_log",
               "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": mode,
                              "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap,
                              "snapshot_signature_files_bytes": list(s_sig),
                              "generated_utc": stamp, **SR.log_fields(record)},
               "count_verification": {"plan_records": len(plan["records"]), "candidates": len(todo),
                                      "corrected" if a.commit else "would_correct":
                                      saving.count(mode, done), "failed": len(failures),
                                      "failures_by_reason": dict(why), "saved": saving.done,
                                      **saving.told(), "project_files_unchanged": unchanged},
               "entries": saving.settled(mode, log, ("CORRECTED",))},
              open(out, "w", encoding="utf-8"), indent=1)
    print(f"program {pname}  sha256 {sha}  run_mode {mode}  snapshot {a.snapshot} verified {s_sig}")
    print(f"candidates {len(todo)}: {'corrected' if a.commit else 'would correct'} "
          f"{saving.count(mode, done)}; failed {len(failures)} {dict(why)}")
    print(f"{saving.state(snap)}; project files unchanged: {unchanged}")
    for f in failures[:10]: print(f"   FAILED {f['function_entry']} {f['proposed_name']}: {f['problem']}")
    print(f"log: {out}")
    if (a.commit and failures) or saving.failure: sys.exit(1)


if __name__ == "__main__":
    main()
