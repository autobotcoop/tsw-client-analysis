# @runtime PyGhidra
"""SOP-REV-001 committer: create the functions of an approved function-creation plan (Ghidra default names only).

  Dry run (default; a rehearsal that changes nothing on disk):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_function_creation.py --plan <function_creation_plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <name from make_snapshot.py>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Refuses to run unless the plan's SHA-256 matches, it was written by the READ_ONLY plan_function_creation.py, the
baseline SHA-256 equals the plan's, the exe's and the open program's, and the snapshot matches the live project.

Per planned record (status CANDIDATE_PENDING_GATES; [UNRESOLVED] records are skipped), in address order:
  pre-check  no function contains the entry, no defined data contains it, and no instruction overlaps it unless one
             starts exactly there
  create     disassemble from the entry, restricted to the record's gap (so no bytes outside the gap are touched),
             then CreateFunctionCmd at the entry (Ghidra computes the body by flow; default FUN_ name)
  verify     a function now starts at the entry with source DEFAULT, its body lies inside the gap, and it overlaps no
             other function
Rehearsal (dry run): the program is opened for update, a GhidraProject checkpoint is taken, everything above runs,
then it is rolled back to the checkpoint; the program is never saved, and the function count and the project's files
are checked afterwards. It reports exactly which records would fail. With --commit the same steps run and are kept
(saved) only if every record verifies; any failure rolls back to the checkpoint and nothing is saved.
Log: C:\\TSW_Analysis\\Ledger\\function_creation_log_<UTC>_<READ_ONLY|COMMIT>.json.

Does NOT: name, comment, type or re-analyse anything; touch existing functions or data.
"""
import os, sys, json, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import snapshot_record as SR

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_function_creation.py"
PLAN_KEYS = {"artifact_type", "provenance", "scope", "count_verification", "records", "non_actions"}
REC_KEYS = {"entry", "status", "reason", "evidence", "evidence_count", "code_bytes", "instructions", "ends", "region", "gap"}


def run_committer():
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
    plan, plan_sha = S.check_plan(a.plan, a.plan_sha256, "function_creation_plan", "tools/ghidra/plan_function_creation.py",
                                  PLAN_KEYS, REC_KEYS)
    if plan["provenance"]["program_sha256"].lower() != a.baseline_sha256.lower():
        raise SystemExit("refused: --baseline-sha256 differs from the plan's program_sha256")
    snap, s_sig = S.verify_snapshot(a.snapshot)
    if S.sha256_file(S.P("TheSecretWorldDX11.exe")) != a.baseline_sha256.lower():
        raise SystemExit("refused: exe on disk differs from --baseline-sha256")
    todo = sorted((r for r in plan["records"] if r["status"] == "CANDIDATE_PENDING_GATES"), key=lambda r: int(r["entry"], 16))

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd

    stamp = S.utc_stamp()
    before_sig = S.tree_signature(S.LIVE)
    log, failures, created = [], [], 0
    proj = GhidraProject.openProject(S.LIVE, "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, False)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != a.baseline_sha256.lower():
            proj.close(prog); raise SystemExit(f"refused: program SHA-256 {sha} != --baseline-sha256")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        space = prog.getAddressFactory().getDefaultAddressSpace()
        A = lambda x: space.getAddress(x)
        fm, listing = prog.getFunctionManager(), prog.getListing()
        count = lambda: sum(1 for _ in fm.getFunctions(True))
        n_before = count()
        # GhidraProject keeps its own transaction open on a program opened for update, so an inner transaction's
        # abort undoes nothing; its checkPoint/rollback does (tested 2026-11-09). Changes reach disk only via save.
        proj.checkPoint(prog)
        keep = False
        try:
            for r in todo:
                T = int(r["entry"], 16); lo, hi = (int(x, 16) for x in r["gap"])
                e = {"entry": r["entry"], "gap": r["gap"], "planned_code_bytes": r["code_bytes"]}
                problem = None
                if fm.getFunctionContaining(A(T)) is not None:
                    problem = "a function already contains the entry"
                elif listing.getDefinedDataContaining(A(T)) is not None:
                    problem = "defined data contains the entry"
                else:
                    ins = listing.getInstructionContaining(A(T))
                    if ins is not None and ins.getAddress().getOffset() != T:
                        problem = f"an instruction at {ins.getAddress().getOffset():#x} overlaps the entry"
                if problem is None:
                    gap = AddressSet(A(lo), A(hi - 1))
                    DisassembleCommand(A(T), gap, True).applyTo(prog)
                    if listing.getInstructionAt(A(T)) is None:
                        problem = "disassembly produced no instruction at the entry"
                    else:
                        CreateFunctionCmd(A(T)).applyTo(prog)
                        f = fm.getFunctionAt(A(T))
                        if f is None: problem = "CreateFunctionCmd created no function"
                        else:
                            body = f.getBody()
                            others = [g.getEntryPoint().getOffset() for g in fm.getFunctionsOverlapping(body)
                                      if g.getEntryPoint().getOffset() != T]
                            if f.getSymbol().getSource() != SourceType.DEFAULT: problem = "name source is not DEFAULT"
                            elif not gap.contains(body): problem = "body extends outside the gap"
                            elif others: problem = f"body overlaps functions {[hex(x) for x in others[:3]]}"
                            else:
                                e.update(name=f.getName(), body_bytes=int(body.getNumAddresses()))
                if problem:
                    e["result"] = "FAILED"; e["problem"] = problem; failures.append(e)
                else:
                    e["result"] = "CREATED" if a.commit else "WOULD_CREATE"; created += 1
                log.append(e)
            keep = a.commit and not failures
        finally:
            if not keep: proj.rollback(prog)
        n_after = count()
        if keep: proj.save(prog)
        proj.close(prog)
    finally:
        proj.close()
    after_sig = S.tree_signature(S.LIVE)
    unchanged = before_sig == after_sig
    if not a.commit and not unchanged:
        print(f"WARNING: project files changed during the rehearsal {before_sig} -> {after_sig}")

    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"function_creation_log_{stamp}_{mode}.json")
    why = collections.Counter(e["problem"].split(" at ")[0].split(" [")[0] for e in failures)
    json.dump({"artifact_type": "function_creation_log",
               "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": mode,
                              "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap,
                              "snapshot_signature_files_bytes": list(s_sig),
                              "generated_utc": stamp, **SR.log_fields(record)},
               "count_verification": {"plan_records": len(plan["records"]), "planned": len(todo),
                                      "created" if a.commit else "would_create": created if (keep or not a.commit) else 0,
                                      "failed": len(failures), "failures_by_reason": dict(why),
                                      "functions_before": n_before, "functions_after": n_after,
                                      "saved": bool(keep), "project_files_unchanged": unchanged},
               "entries": log}, open(out, "w", encoding="utf-8"), indent=1)
    print(f"program {pname}  sha256 {sha}  run_mode {mode}  snapshot {a.snapshot} verified {s_sig}")
    print(f"planned {len(todo):,}; {'created' if a.commit else 'would create'} {created:,}; failed {len(failures):,} {dict(why)}")
    print(f"functions before {n_before:,}, after {n_after:,} ({'saved' if keep else 'rolled back, not saved'}); "
          f"project files unchanged: {unchanged}")
    for e in failures[:12]: print(f"   FAILED {e['entry']}: {e['problem']}")
    print(f"log: {out}")
    if a.commit and failures: sys.exit(1)


if __name__ == "__main__":
    run_committer()
