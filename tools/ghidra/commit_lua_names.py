# @runtime PyGhidra
"""SOP-REV-001 committer: apply the formal names of an approved Lua-binding plan (evidence kind 'Lua binding', SOP
Rev 1.11, user decision 2026-11-10).

  Rehearsal (default; applies every name inside a GhidraProject checkpoint, verifies, rolls back, saves nothing):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_lua_names.py --plan <lua_name_plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <name from make_snapshot.py>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Refuses unless the plan's SHA-256 matches, it was written by the READ_ONLY plan_lua_names.py, the baseline equals the
plan's, the exe's and the open program's, the snapshot matches the live project, and the inputs (Lua API list, code
reviews, gate code) still have the hashes the plan recorded. Phase 7: every record is re-evaluated
(luagates.evaluate_all); any difference in status or name aborts with nothing changed. The Lua API functions the
registrations use must carry their formal library names (USER_DEFINED) in the project.
Targets (CANDIDATE_PENDING_GATES records): the function must exist, not be a thunk, and carry a Ghidra default name; one
already carrying exactly the proposed name is ALREADY_FORMAL; any other name, or another function already holding the
same name, is a failure. Nothing is saved when any record fails.
Per record: namespaces LuaApi and <table> (created when missing, as namespaces), the name (USER_DEFINED) and the
provenance plate comment (luagates.gold_comment). Log: C:\\TSW_Analysis\\Ledger\\lua_name_log_<UTC>_<READ_ONLY|COMMIT>.json.
Does NOT: change signatures or data types, create functions, touch records that are [UNRESOLVED].
"""
import os, sys, json, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import snapshot_record as SR
import luagates as G

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_lua_names.py"
PLAN_KEYS = {"artifact_type", "provenance", "scope", "count_verification", "records", "non_actions"}
REC_KEYS = {"registering_function", "registration_site", "function_entry", "push_site", "lua_name", "table",
            "table_record_site", "table_description", "doc", "params", "returns", "reason", "status", "gate_preview",
            "proposed_name", "relocated_references", "review", "lua_global"}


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
    plan, plan_sha = S.check_plan(a.plan, a.plan_sha256, "lua_name_plan", "tools/ghidra/plan_lua_names.py",
                                  PLAN_KEYS, REC_KEYS)
    prov = plan["provenance"]
    if prov["program_sha256"].lower() != a.baseline_sha256.lower():
        raise SystemExit("refused: --baseline-sha256 differs from the plan's program_sha256")
    if G.input_hashes() != prov["input_sha256"]:
        raise SystemExit("refused: Lua API list, code reviews or gate code changed since the plan was written")
    snap, s_sig = S.verify_snapshot(a.snapshot)
    import fold_gates as FG                               # SOP Rev 1.35 standing validation, as recorded by the planner
    if FG.standing()["fold_context_sha256"] != plan["provenance"].get("fold_standing", {}).get("fold_context_sha256"):
        raise SystemExit("refused: the plan was not made with the current, ground-truth-validated fold_context.py (SOP Rev 1.35)")

    # ---- Phase 7: re-run anchors and gates ----
    ctx = S.context()
    if ctx["sha"] != a.baseline_sha256.lower(): raise SystemExit("refused: exe on disk differs from --baseline-sha256")
    key = lambda r: (r["registration_site"], r["function_entry"])
    now = {key(r): r for r in G.evaluate_all(ctx)}
    bad = [r["registration_site"] for r in plan["records"]
           if key(r) not in now or now[key(r)]["status"] != r["status"] or now[key(r)]["proposed_name"] != r["proposed_name"]]
    if bad or len(now) != len(plan["records"]):
        raise SystemExit(f"Phase 7 failed for {len(bad)} records (e.g. {bad[:5]}): nothing changed")
    todo = [r for r in plan["records"] if r["status"] == "CANDIDATE_PENDING_GATES"]
    api, _ = G.lua_api()

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType, SymbolType

    stamp = S.utc_stamp()
    saving = SR.Saving(S.LIVE, S.LEDGER)
    log, failures, done, already = [], [], 0, 0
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
        for sym, va in api.items():                         # Mechanical anchor: the Lua API functions are formal names
            f = fm.getFunctionAt(space.getAddress(va))
            if f is None or f.getName() != sym.lstrip("_") or f.getSymbol().getSource() != SourceType.USER_DEFINED:
                proj.close(prog)
                raise SystemExit(f"refused: Lua API function {sym} at {va:#x} is not a formal name in the project "
                                 f"({f.getName(True) if f else 'no function'})")
        proj.checkPoint(prog)
        keep = False
        try:
            for r in todo:
                e = {"function_entry": r["function_entry"], "proposed_name": r["proposed_name"]}
                try:
                    va = int(r["function_entry"], 16)
                    f = fm.getFunctionAt(space.getAddress(va))
                    problem = None
                    if f is None: problem = "no function at the entry"
                    elif f.isThunk(): problem = f"thunk function ({f.getName(True)})"
                    else:
                        src = f.getSymbol().getSource()
                        e.update(before_name=f.getName(True), before_source=str(src), before_plate_comment=f.getComment())
                        if src == SourceType.USER_DEFINED and f.getName(True) == r["proposed_name"]:
                            already += 1; e["result"] = "ALREADY_FORMAL"; log.append(e); continue
                        if src != SourceType.DEFAULT: problem = f"name source {src} ({f.getName(True)})"
                    if problem is None:
                        parent, created = glob, []
                        for part in ("LuaApi", r["table"]):
                            got = st.getNamespace(part, parent)
                            if got is None:
                                got = st.createNameSpace(parent, part, SourceType.USER_DEFINED); created.append(part)
                            parent = got
                        method = r["lua_name"]
                        clash = [s for s in st.getSymbols(method, parent)
                                 if s.getSymbolType() == SymbolType.FUNCTION and s.getAddress().getOffset() != va]
                        if clash: problem = f"another function already named {r['proposed_name']} at {clash[0].getAddress()}"
                        else:
                            comment = G.gold_comment(r, a.snapshot, os.path.basename(a.plan), plan_sha, stamp, SCRIPT,
                                                     r["review"])
                            f.setParentNamespace(parent)
                            f.setName(method, SourceType.USER_DEFINED)
                            f.setComment(comment)
                            checks = {"name": f.getName(True) == r["proposed_name"],
                                      "source": f.getSymbol().getSource() == SourceType.USER_DEFINED,
                                      "comment": f.getComment() == comment}
                            if not all(checks.values()):
                                problem = ("not verified after applying: " + ", ".join(k for k, v in checks.items() if not v)
                                           + f" (name now {f.getName(True)})")
                            else:
                                e.update(after_name=f.getName(True), after_source="USER_DEFINED", namespaces_created=created,
                                         after_plate_comment=f.getComment(),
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
    out = os.path.join(S.LEDGER, f"lua_name_log_{stamp}_{mode}.json")
    why = collections.Counter(f["problem"].split(" (")[0].split(" at ")[0] for f in failures)
    json.dump({"artifact_type": "lua_name_log",
               "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": mode,
                              "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap,
                              "snapshot_signature_files_bytes": list(s_sig),
                              "generated_utc": stamp, **SR.log_fields(record)},
               "count_verification": {"plan_records": len(plan["records"]), "candidates": len(todo),
                                      "already_formal": already, "promoted" if a.commit else "would_promote":
                                      saving.count(mode, done),
                                      "failed": len(failures), "failures_by_reason":
                                      dict(why), "saved": saving.done, **saving.told(),
                                      "project_files_unchanged": unchanged},
               "entries": saving.settled(mode, log, ("PROMOTED",))},
              open(out, "w", encoding="utf-8"), indent=1)
    print(f"program {pname}  sha256 {sha}  run_mode {mode}  snapshot {a.snapshot} verified {s_sig}")
    print(f"candidates {len(todo):,}: {'promoted' if a.commit else 'would promote'} "
          f"{saving.count(mode, done):,}; already formal {already}; "
          f"failed {len(failures)} {dict(why)}")
    print(f"{saving.state(snap)}; project files unchanged: {unchanged}")
    for f in failures[:15]: print(f"   FAILED {f['function_entry']} {f['proposed_name'][:60]}: {f['problem'][:120]}")
    print(f"log: {out}")
    if (a.commit and failures) or saving.failure: sys.exit(1)


if __name__ == "__main__":
    main()
