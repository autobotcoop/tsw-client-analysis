# @runtime PyGhidra
"""SOP-REV-001 Phase 6/7 committer: promote the candidates of an approved promotion plan to formal names.

  Dry run (default, READ_ONLY, nothing is changed):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_promotion.py --plan <promotion_plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <name from make_snapshot.py>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Refuses to run unless the plan's SHA-256 matches, it was written by the READ_ONLY plan_promotion.py, the baseline
SHA-256 equals the plan's, the exe's and the open program's, and the snapshot matches the live project
(sop_gates.verify_snapshot).
Phase 7 at commit time: every record is re-evaluated with sop_gates.evaluate() against the current review ledger.
The run aborts with nothing changed if any record fails (status, anchors, any gate, or a different name).
Targets: a function must still have its Ghidra default name; one that already carries exactly the proposed formal
name is skipped as ALREADY_FORMAL; anything else aborts the run.
Per record: the function goes into the RTTI class namespace (existing top-level namespace of that name, else a new
class), gets the method name (USER_DEFINED) and the SOP Section 5 provenance comment as its plate comment. One
transaction, verified per record; any failure rolls back to a GhidraProject checkpoint and nothing is saved. Log:
C:\\TSW_Analysis\\Ledger\\promotion_log_<UTC>_<READ_ONLY|COMMIT>.json (before/after name, namespace, comment).

Does NOT: create data types, structures or signatures (Phase 6 DTM); touch functions outside the plan.
"""
import os, sys, json, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import snapshot_record as SR

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_promotion.py"
PLAN_KEYS = {"artifact_type", "provenance", "scope", "count_verification", "records", "non_actions"}
REC_KEYS = {"function_entry", "kind", "status", "reason", "proposed_name", "review", "anchors", "gate_preview", "facts"}
REC_OPTIONAL = {"review_flag"}                        # Rev 1.33: present only on records passing Gate 1 by the link-time rule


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
    plan, plan_sha = S.check_plan(a.plan, a.plan_sha256, "promotion_plan", "tools/ghidra/plan_promotion.py", PLAN_KEYS, REC_KEYS,
                                  REC_OPTIONAL)
    if plan["provenance"]["program_sha256"].lower() != a.baseline_sha256.lower():
        raise SystemExit("refused: --baseline-sha256 differs from the plan's program_sha256")
    snap, s_sig = S.verify_snapshot(a.snapshot)
    import fold_gates as FG                               # SOP Rev 1.35 standing validation, as recorded by the planner
    if FG.standing()["fold_context_sha256"] != plan["provenance"].get("fold_standing", {}).get("fold_context_sha256"):
        raise SystemExit("refused: the plan was not made with the current, ground-truth-validated fold_context.py (SOP Rev 1.35)")

    # ---- Phase 7: re-run anchors and gates now ----
    ctx = S.context()
    if ctx["sha"] != a.baseline_sha256.lower(): raise SystemExit("refused: exe on disk differs from --baseline-sha256")
    reviews = S.read_reviews()
    phase7 = []
    for r in plan["records"]:
        addr = int(r["function_entry"], 16)
        now = S.evaluate(ctx, addr, reviews[addr]) if addr in reviews else None
        problems = []
        if now is None: problems.append("no review in reviews.tsv")
        else:
            if not S.all_gates_pass(now):
                problems.append(f"status {now['status']}; gates " +
                                ", ".join(f"{k} {v['result']}" for k, v in now["gate_preview"].items() if not S.gate_ok(k, v))
                                + f"; {now['reason']}")
            if now["proposed_name"] != r["proposed_name"]:
                problems.append(f"name now {now['proposed_name']} != plan {r['proposed_name']}")
            if now.get("review_flag") != r.get("review_flag"):
                problems.append(f"review flag now {now.get('review_flag')!r} != plan {r.get('review_flag')!r}")
        phase7.append({"function_entry": r["function_entry"], "name": r["proposed_name"],
                       "result": "PASS" if not problems else "ABORT", "problems": problems})
    if any(p["result"] != "PASS" for p in phase7):
        for p in phase7:
            if p["result"] != "PASS": print(p)
        raise SystemExit("Phase 7 failed: nothing changed; the failing functions are flagged for review")

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType

    stamp = S.utc_stamp()
    log, failure, done, already = [], None, 0, 0
    proj = GhidraProject.openProject(S.LIVE, "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, not a.commit)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != a.baseline_sha256.lower():
            proj.close(prog); raise SystemExit(f"refused: program SHA-256 {sha} != --baseline-sha256")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        space = prog.getAddressFactory().getDefaultAddressSpace()
        fm, st, glob = prog.getFunctionManager(), prog.getSymbolTable(), prog.getGlobalNamespace()
        todo = []
        for r in plan["records"]:                         # pre-check every target before changing anything
            f = fm.getFunctionAt(space.getAddress(int(r["function_entry"], 16)))
            if f is not None and f.getSymbol().getSource() == SourceType.USER_DEFINED and f.getName(True) == r["proposed_name"]:
                already += 1; log.append({"function_entry": r["function_entry"], "proposed_name": r["proposed_name"],
                                          "result": "ALREADY_FORMAL"}); continue
            if f is None or f.getSymbol().getSource() != SourceType.DEFAULT:
                msg = (f"refused: {r['function_entry']} " + ("has no function" if f is None else      # read before close
                       f"is not default-named ({f.getName(True)}, {f.getSymbol().getSource()}); nothing changed"))
                proj.close(prog)
                raise SystemExit(msg)
            todo.append(r)
        # GhidraProject keeps its own transaction open on a program opened for update; its checkPoint/rollback is what
        # undoes changes (an inner transaction's abort does not). Changes reach disk only via save.
        if a.commit: proj.checkPoint(prog)
        ok = False
        try:
            for r in todo:
                f = fm.getFunctionAt(space.getAddress(int(r["function_entry"], 16)))
                cls, method = r["proposed_name"].rsplit("::", 1)
                parts = cls.split("::")                   # RTTI class path, e.g. BassiNet_n::PlayerAgentProxy_t
                parent, ns = glob, None
                for n, part in enumerate(parts):
                    ns = st.getNamespace(part, parent)
                    if ns is None: break
                    parent = ns
                entry = {"function_entry": r["function_entry"], "proposed_name": r["proposed_name"], "kind": r["kind"],
                         "before_name": f.getName(True), "before_source": str(f.getSymbol().getSource()),
                         "before_plate_comment": f.getComment(),
                         "namespace": ("existing " + str(ns.getSymbol().getSymbolType())) if ns else "new class"}
                if r.get("review_flag"): entry["review_flag"] = r["review_flag"]
                comment = S.gold_comment(r, a.snapshot, os.path.basename(a.plan), plan_sha, stamp, SCRIPT)
                if a.commit:
                    if ns is None:                         # create the missing path: namespaces, then the class
                        parent = glob
                        for n, part in enumerate(parts):
                            got = st.getNamespace(part, parent)
                            if got is None:
                                got = st.createClass(parent, part, SourceType.USER_DEFINED) if n == len(parts) - 1 \
                                      else st.createNameSpace(parent, part, SourceType.USER_DEFINED)
                            parent = got
                        ns = parent
                    f.setParentNamespace(ns)
                    f.setName(method, SourceType.USER_DEFINED)
                    f.setComment(comment)
                    if f.getName(True) != r["proposed_name"] or f.getSymbol().getSource() != SourceType.USER_DEFINED \
                       or f.getComment() != comment:
                        raise RuntimeError(f"promotion not verified at {r['function_entry']}: {f.getName(True)}")
                entry.update(after_name=r["proposed_name"], after_source="USER_DEFINED", after_plate_comment=comment,
                             result="PROMOTED" if a.commit else "WOULD_PROMOTE")
                log.append(entry); done += 1
            ok = True
        except Exception as e:
            failure = f"{type(e).__name__}: {e}"
            log.append({"result": "ROLLED_BACK", "error": failure})
        finally:
            if a.commit and not ok: proj.rollback(prog)
        if a.commit and ok: proj.save(prog)
        proj.close(prog)
    finally:
        proj.close()

    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"promotion_log_{stamp}_{mode}.json")
    json.dump({"artifact_type": "promotion_log",
               "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": mode,
                              "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap,
                              "snapshot_signature_files_bytes": list(s_sig),
                              "generated_utc": stamp, **SR.log_fields(record)},
               "phase7": phase7,
               "count_verification": {"plan_records": len(plan["records"]), "already_formal": already,
                                      "promoted": done if a.commit and ok else 0,
                                      "would_promote": done if not a.commit else 0, "failure": failure,
                                      "saved": bool(a.commit and ok),
                                      "accounting_matches": len(plan["records"]) == already + len(todo)},
               "entries": log}, open(out, "w", encoding="utf-8"), indent=1)
    print(f"program {pname}  sha256 {sha}  run_mode {mode}  snapshot {a.snapshot} verified {s_sig}")
    print("Phase 7 (re-run now): " + "; ".join(f"{p['name']} {p['result']}" for p in phase7))
    if failure: print(f"FAILED and rolled back, nothing saved: {failure}")
    for e in log:
        if "before_name" in e: print(f"   {e['function_entry']}  {e['before_name']} -> {e['proposed_name']}  "
                                     f"(namespace: {e['namespace']}; {e['result']})")
    print(f"plan records {len(plan['records'])}: already formal {already}, "
          f"{'promoted' if a.commit else 'would promote'} {done}")
    print(f"log: {out}")
    if failure: sys.exit(1)


if __name__ == "__main__":
    run_committer()
