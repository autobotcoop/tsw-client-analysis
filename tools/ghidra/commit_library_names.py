# @runtime PyGhidra
"""SOP-REV-001 committer: apply the formal names of an approved library-name plan (evidence kind 'library').

  Rehearsal (default; applies every name inside a GhidraProject checkpoint, verifies, rolls back, saves nothing):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_library_names.py --plan <library_name_plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <name from make_snapshot.py>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Refuses unless the plan's SHA-256 matches, it was written by the READ_ONLY plan_library_names.py, the baseline equals
the plan's, the exe's and the open program's, the snapshot matches the live project, and the match results and the
recipe still have the hashes the plan recorded. Phase 7: every record is re-evaluated (libgates.evaluate_all); any
difference in status or name aborts with nothing changed.
Targets (CANDIDATE_PENDING_GATES records): the function must exist, not be a thunk, and carry a Ghidra default name or a
Function ID (ANALYSIS) name, which is replaced (user decision 2026-11-10); one already carrying exactly the proposed
formal name is ALREADY_FORMAL; a different user-defined name, or another function already holding the same name in
the target namespace, is a failure. Failures are listed; nothing is saved when any record fails.
Per record: the namespace path of the symbol (existing namespaces are reused; missing ones are created: the innermost
as a class for member functions, the others as namespaces), the name (USER_DEFINED) and the library provenance plate
comment (libgates.gold_comment). Log: C:\\TSW_Analysis\\Ledger\\library_name_log_<UTC>_<READ_ONLY|COMMIT>.json.
Restore plans (plan_library_names.py --restore, SOP Rev 1.35): each listed function must also still be default-named and
carry exactly the quarantine note whose SHA-256 the plan recorded (fail closed). Every plan must carry the SOP Rev 1.35
standing validation for the current fold_context.py (fold_gates.standing).
Supersede plans (plan_library_names.py --supersede; supersede_evidence.py): the function must
still bear the proposed name (USER_DEFINED) and the comment whose SHA-256 the plan recorded;
only the plate comment is replaced, and the log entry carries the plan's block `supersedes`.
Does NOT: change signatures or data types, create functions, touch records that are [UNRESOLVED].
"""
import os, sys, json, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import snapshot_record as SR
import libgates as L
import supersede_evidence as SE
N = L.N

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_library_names.py"
PLAN_KEYS = {"artifact_type", "provenance", "scope", "count_verification", "records", "non_actions"}
REC_KEYS = {"function_entry", "kind", "symbol", "proposed_name", "full_declaration", "member", "library", "object",
            "object_sha256", "section_bytes", "masked_bytes", "identity", "reloc_agree", "reloc_disagree", "position",
            "status", "reason", "gate_preview", "anchors", "incoming_confirmations"}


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
    plan, plan_sha = S.check_plan(a.plan, a.plan_sha256, "library_name_plan", "tools/ghidra/plan_library_names.py",
                                  PLAN_KEYS, REC_KEYS, {SE.KEY})
    SE.check_plan(plan)
    prov = plan["provenance"]
    if prov["program_sha256"].lower() != a.baseline_sha256.lower():
        raise SystemExit("refused: --baseline-sha256 differs from the plan's program_sha256")
    if L.input_hashes() != prov["input_sha256"]:
        raise SystemExit("refused: match results or recipe changed since the plan was written")
    snap, s_sig = S.verify_snapshot(a.snapshot)
    import fold_gates as FG                               # SOP Rev 1.35 standing validation, as recorded by the planner
    if FG.standing()["fold_context_sha256"] != plan["provenance"].get("fold_standing", {}).get("fold_context_sha256"):
        raise SystemExit("refused: the plan was not made with the current, ground-truth-validated fold_context.py (SOP Rev 1.35)")

    # ---- Phase 7: re-run anchors and gates ----
    ctx = S.context()
    if ctx["sha"] != a.baseline_sha256.lower(): raise SystemExit("refused: exe on disk differs from --baseline-sha256")
    excl = frozenset(int(x, 16) for x in plan["count_verification"].get("excluded", []))
    restore = frozenset(int(x, 16) for x in plan["count_verification"].get("restore", {}))
    now = {r["function_entry"]: r for r in L.evaluate_all(ctx, excl, restore)}
    bad = [r["function_entry"] for r in plan["records"]
           if r["function_entry"] not in now or now[r["function_entry"]]["status"] != r["status"]
           or now[r["function_entry"]]["proposed_name"] != r["proposed_name"]]
    if bad: raise SystemExit(f"Phase 7 failed for {len(bad)} records (e.g. {bad[:5]}): nothing changed")
    todo = [r for r in plan["records"] if r["status"] == "CANDIDATE_PENDING_GATES"]

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType, SymbolType

    stamp = S.utc_stamp()
    saving = SR.Saving(S.LIVE, S.LEDGER)
    log, failures, done, already, replaced_fid = [], [], 0, 0, 0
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
        fm, st, glob = prog.getFunctionManager(), prog.getSymbolTable(), prog.getGlobalNamespace()
        cand_sym = {int(r["function_entry"], 16): (L.LIBS[r["library"]][1], r["symbol"]) for r in todo}
        proj.checkPoint(prog)
        keep = False
        try:
            for r in todo:
              e = {"function_entry": r["function_entry"], "proposed_name": r["proposed_name"],
                   "library": r["library"], "symbol": r["symbol"]}
              try:
                va = int(r["function_entry"], 16)
                f = fm.getFunctionAt(space.getAddress(va))
                problem = None
                if f is None: problem = "no function at the entry"
                elif f.isThunk(): problem = f"thunk function ({f.getName(True)})"
                else:
                    src = f.getSymbol().getSource()
                    e.update(before_name=f.getName(True), before_source=str(src), before_plate_comment=f.getComment())
                    if SE.KEY in r:
                        e[SE.KEY] = r[SE.KEY]
                        problem = SE.live_problem(str(f.getName(True)), str(src),
                                                  str(f.getComment() or ""), r)
                    elif src == SourceType.USER_DEFINED:
                        if f.getName(True) == r["proposed_name"]:
                            already += 1; e["result"] = "ALREADY_FORMAL"; log.append(e); continue
                        problem = f"already has the user-defined name {f.getName(True)}"
                    elif src not in (SourceType.DEFAULT, SourceType.ANALYSIS):
                        problem = f"name source {src} ({f.getName(True)})"
                    # SOP Rev 1.35 restore: the function must still be default-named and carry exactly the recorded
                    # quarantine note (fail closed on any other comment)
                    rs = plan["count_verification"].get("restore", {}).get(r["function_entry"])
                    if problem is None and rs is not None:
                        import hashlib
                        if src != SourceType.DEFAULT: problem = f"restore precondition: not default-named ({src})"
                        elif hashlib.sha256((f.getComment() or "").encode("utf-8")).hexdigest() != rs["quarantine_note_sha256"]:
                            problem = "restore precondition: the plate comment is not the recorded quarantine note"
                if problem is None:
                    parts = N.split_path(r["proposed_name"]); method = parts[-1]
                    parent = glob; created = []
                    for k, part in enumerate(parts[:-1]):
                        got = st.getNamespace(part, parent)
                        if got is None:
                            got = (st.createClass(parent, part, SourceType.USER_DEFINED) if (r["member"] and k == len(parts) - 2)
                                   else st.createNameSpace(parent, part, SourceType.USER_DEFINED))
                            created.append(part)
                        parent = got
                    # rule B: the same readable name is allowed on another function only when that one is a library match
                    # with a different compiled symbol (an overload), as its provenance comment states
                    # (library, compiled symbol) of the other function: from this plan, or from its provenance comment;
                    # None when it is not a library match. A clash is allowed only with a library match of another
                    # build or another compiled symbol (overloads, rule B; second copies of a library, per-build rule)
                    def other_identity(s):
                        a_ = s.getAddress().getOffset()
                        if a_ in cand_sym: return cand_sym[a_]          # another candidate of this plan (any order)
                        g_ = fm.getFunctionAt(s.getAddress()); cm = (g_.getComment() or "") if g_ else ""
                        if "[Library Match]" not in cm: return None
                        lib = sym = None
                        for ln in cm.splitlines():
                            if ln.strip().startswith("- Library:"): lib = ln.split(":", 1)[1].strip()
                            if ln.strip().startswith("- Symbol:"): sym = ln.split(":", 1)[1].strip()
                        return (lib, sym)
                    mine = (L.LIBS[r["library"]][1], r["symbol"])
                    clash = [s for s in st.getSymbols(method, parent)
                             if s.getSymbolType() == SymbolType.FUNCTION and s.getAddress().getOffset() != va
                             and other_identity(s) in (None, mine)]
                    # a label with exactly this name in this namespace at this address (Function ID adds them) blocks the
                    # rename; an analysis/default one is redundant with the formal name and is removed (logged)
                    same = [s for s in st.getSymbols(space.getAddress(va)) if s.getSymbolType() != SymbolType.FUNCTION
                            and s.getName() == method and s.getParentNamespace().equals(parent)]
                    if SE.KEY in r:
                        same = []                # the labels stay as they are
                    if clash: problem = f"another function already named {r['proposed_name']} at {clash[0].getAddress()}"
                    elif any(s.getSource() not in (SourceType.ANALYSIS, SourceType.DEFAULT) for s in same):
                        problem = "a user-defined or imported label with the same name exists at the entry"
                    else:
                        comment = L.gold_comment(r, a.snapshot, os.path.basename(a.plan), plan_sha, stamp, SCRIPT)
                        if src == SourceType.ANALYSIS: replaced_fid += 1
                        e["labels_removed"] = [f"{s.getName(True)} ({s.getSource()})" for s in same]
                        for s in same: s.delete()
                        if SE.KEY not in r:
                            f.setParentNamespace(parent)
                            f.setName(method, SourceType.USER_DEFINED)
                        if f.getSymbol().getSource() != SourceType.USER_DEFINED:   # same name as before: setName is a
                            f.getSymbol().setSource(SourceType.USER_DEFINED)        # no-op, so set the source itself
                        f.setComment(comment)
                        checks = {"name": f.getName(True) == r["proposed_name"],
                                  "source": f.getSymbol().getSource() == SourceType.USER_DEFINED,
                                  "comment": f.getComment() == comment}
                        if not all(checks.values()):
                            problem = ("not verified after applying: " + ", ".join(k for k, v in checks.items() if not v)
                                       + f" (name now {f.getName(True)}, source {f.getSymbol().getSource()})")
                        else:
                            e.update(after_name=f.getName(True), after_source="USER_DEFINED", namespaces_created=created,
                                     result="PROMOTED" if a.commit else "WOULD_PROMOTE")
                            done += 1
                if problem: e.update(result="FAILED", problem=problem); failures.append(e)
                log.append(e)
              except Exception as ex:                      # a Ghidra refusal for one record is a failure, not a crash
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
    out = os.path.join(S.LEDGER, f"library_name_log_{stamp}_{mode}.json")
    why = collections.Counter(f["problem"].split(" (")[0].split(" at ")[0] for f in failures)
    json.dump({"artifact_type": "library_name_log",
               "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": mode,
                              "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap,
                              "snapshot_signature_files_bytes": list(s_sig),
                              "generated_utc": stamp, **SR.log_fields(record)},
               "count_verification": {"plan_records": len(plan["records"]), "candidates": len(todo),
                                      "already_formal": already, "promoted" if a.commit else "would_promote":
                                      saving.count(mode, done),
                                      "function_id_names_replaced": replaced_fid, "failed": len(failures),
                                      "failures_by_reason": dict(why), "saved": saving.done,
                                      **saving.told(),
                                      "project_files_unchanged": unchanged},
               "entries": saving.settled(mode, log, ("PROMOTED",))},
              open(out, "w", encoding="utf-8"), indent=1)
    print(f"program {pname}  sha256 {sha}  run_mode {mode}  snapshot {a.snapshot} verified {s_sig}")
    print(f"candidates {len(todo):,}: {'promoted' if a.commit else 'would promote'} "
          f"{saving.count(mode, done):,} "
          f"(Function ID names replaced {replaced_fid}); already formal {already}; failed {len(failures)} {dict(why)}")
    print(f"{saving.state(snap)}; project files unchanged: {unchanged}")
    for f in failures[:15]: print(f"   FAILED {f['function_entry']} {f['proposed_name'][:60]}: {f['problem'][:120]}")
    print(f"log: {out}")
    if (a.commit and failures) or saving.failure: sys.exit(1)


if __name__ == "__main__":
    main()
