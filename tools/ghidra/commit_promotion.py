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
name is skipped as ALREADY_FORMAL; anything else aborts the run. So does a name that
symbol_parts cannot cut into a class path and a method.
Rows of a template class (SOP Rev 1.47, Amendment V) need --round-trip <file>, --second-method
<file>, --second-method-sha256 <hex>, --second-method-script <name> and
--second-method-script-sha256 <hex>, those of check_template_rows.py. The run is refused before
any change when a result is missing or lacks a row, the second method's result is not for this
plan or a control of it failed, the fold validation lacks a named build, the record judged now
is not the plan's, the complete symbol stands at another entry, or the last part of the class
path exists and is no class.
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
import symbol_parts as SP
import template_ddtor as T

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_promotion.py"
PLAN_KEYS = {"artifact_type", "provenance", "scope", "count_verification", "records", "non_actions"}
REC_KEYS = {"function_entry", "kind", "status", "reason", "proposed_name", "review", "anchors", "gate_preview", "facts"}
REC_OPTIONAL = {"review_flag"}                        # Rev 1.33: present only on records passing Gate 1 by the link-time rule


def wrong_parts(f, parts):
    """The own names from the outermost namespace to the function when they are not the parts,
    else None. The whole name cannot show a wrong cut: it reads the same however it was cut."""
    chain, space = [str(f.getName())], f.getParentNamespace()
    while not space.isGlobal():
        chain.insert(0, str(space.getName()))
        space = space.getParentNamespace()
    return None if chain == list(parts) else chain


def run_committer():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True); ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--baseline-sha256", required=True); ap.add_argument("--snapshot", required=True)
    ap.add_argument("--commit", action="store_true")
    for name in ("--round-trip", "--second-method", "--second-method-sha256",
                 "--second-method-script", "--second-method-script-sha256"):
        ap.add_argument(name, default=None)               # Amendment V: what its rows need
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
    ours = [r for r in plan["records"] if T.of_item(r)]
    second = {}
    if ours:                                              # Amendment V, clauses 5 and 7
        second = {"second_method": T.require_results(a, ours, plan_sha)}
        T.require_builds(FG.standing())

    # ---- Phase 7: re-run anchors and gates now ----
    ctx = S.context()
    if ctx["sha"] != a.baseline_sha256.lower(): raise SystemExit("refused: exe on disk differs from --baseline-sha256")
    if a.round_trip: ctx["round_trip"] = a.round_trip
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
            if not T.same_record(r, now):     # the comment is built from the plan's record
                problems.append("the record judged now is not the plan's")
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
    saving = SR.Saving(S.LIVE, S.LEDGER)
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
        todo, standing = [], T.standing_symbols(prog, ours)
        for r in plan["records"]:                         # pre-check every target before changing anything
            if len(SP.parts(r["proposed_name"]) or ()) < 2:
                proj.close(prog)
                raise SystemExit(
                    f"refused: {r['function_entry']} the name {r['proposed_name']} "
                    "cannot be cut into a class path and a method; nothing changed")
            bar = T.project_refusal(prog, r, standing) if T.of_item(r) else ""
            if bar:
                proj.close(prog)
                raise SystemExit(f"refused: {r['function_entry']} {r['proposed_name']}: "
                                 f"{bar}; nothing changed")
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
        # Amendment V: a class before what lies in it; else a plain namespace takes its place
        if ours: todo.sort(key=lambda r: len(SP.parts(r["proposed_name"])))
        # GhidraProject keeps its own transaction open on a program opened for update; its checkPoint/rollback is what
        # undoes changes (an inner transaction's abort does not). Changes reach disk only via save.
        if a.commit: proj.checkPoint(prog)
        ok = False
        try:
            for r in todo:
                f = fm.getFunctionAt(space.getAddress(int(r["function_entry"], 16)))
                # the class path, e.g. BassiNet_n, PlayerAgentProxy_t, and the method
                *parts, method = SP.parts(r["proposed_name"])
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
                    if wrong_parts(f, [*parts, method]):
                        raise RuntimeError(f"cut not verified at {r['function_entry']}: "
                                           f"{wrong_parts(f, [*parts, method])}")
                    if T.of_item(r) and str(ns.getSymbol().getSymbolType()) != "Class":
                        raise RuntimeError(f"no class at {r['function_entry']}: "
                                           f"{ns.getSymbol().getSymbolType()}")
                entry.update(after_name=r["proposed_name"], after_source="USER_DEFINED", after_plate_comment=comment,
                             result="PROMOTED" if a.commit else "WOULD_PROMOTE")
                log.append(entry); done += 1
            ok = True
        except Exception as e:
            failure = f"{type(e).__name__}: {e}"
            log.append({"result": "ROLLED_BACK", "error": failure})
        finally:
            if a.commit and not ok: proj.rollback(prog)
        if a.commit and ok: saving.save(proj, prog)
        proj.close(prog)
    finally:
        proj.close()
    saving.close()
    failure = failure or saving.failure

    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"promotion_log_{stamp}_{mode}.json")
    json.dump({"artifact_type": "promotion_log",
               "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": mode,
                              "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap,
                              "snapshot_signature_files_bytes": list(s_sig),
                              "generated_utc": stamp, **SR.log_fields(record), **second},
               "phase7": phase7,
               "count_verification": {"plan_records": len(plan["records"]), "already_formal": already,
                                      "promoted": saving.count(mode, done) if a.commit else 0,
                                      "would_promote": done if not a.commit else 0, "failure": failure,
                                      "saved": saving.done,
                                      "accounting_matches": len(plan["records"]) == already + len(todo)},
               "entries": saving.settled(mode, log, ("PROMOTED",))},
              open(out, "w", encoding="utf-8"), indent=1)
    print(f"program {pname}  sha256 {sha}  run_mode {mode}  snapshot {a.snapshot} verified {s_sig}")
    print("Phase 7 (re-run now): " + "; ".join(f"{p['name']} {p['result']}" for p in phase7))
    if failure: print(f"FAILED and {saving.state(snap, 'rolled back, nothing saved')}: "
          f"{failure}")
    for e in saving.settled(mode, log, ("PROMOTED",)):
        if "before_name" in e: print(f"   {e['function_entry']}  {e['before_name']} -> {e['proposed_name']}  "
                                     f"(namespace: {e['namespace']}; {e['result']})")
    print(f"plan records {len(plan['records'])}: already formal {already}, "
          f"{'promoted' if a.commit else 'would promote'} {saving.count(mode, done)}")
    print(f"log: {out}")
    if failure: sys.exit(1)


if __name__ == "__main__":
    run_committer()
