# @runtime PyGhidra
"""SOP-REV-001 committer: apply the source signatures of an approved library-signature plan (SOP Rev 1.12).

  Rehearsal (default; applies everything inside a GhidraProject checkpoint, verifies, rolls back, saves nothing):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_lib_signatures.py --plan <lib_signature_plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <name from make_snapshot.py>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Refuses unless the plan's SHA-256 matches, it was written by the READ_ONLY plan_lib_signatures.py, the baseline equals
the plan's, the exe's and the program's, the snapshot matches the live project and the inputs keep their hashes.
Phase 7: the gates are re-run (libsig.evaluate); any difference aborts with nothing changed.
Data types: the library's declarations are parsed by Ghidra's C parser into a standalone type manager that uses the
program's data organization; every defined structure and union must equal the compiler's layout report (size and every
member offset; types the declarations only forward-declare stay opaque); any difference aborts. The types go into
category /SOP_Phase6/<library>.
Per CANDIDATE_PENDING_GATES record: the function must carry its formal library name (USER_DEFINED) and a [Library Match]
comment naming the plan's symbol; the parsed function definition is applied with __cdecl, the name unchanged, source
USER_DEFINED; one line '- Signature:' is added to the plate comment. Log: Ledger\\lib_signature_log_<UTC>_<mode>.json.
"""
import os, re, sys, json, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import snapshot_record as SR
import libsig as G

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_lib_signatures.py"
PLAN_KEYS = {"artifact_type", "provenance", "scope", "count_verification", "records", "non_actions"}
REC_KEYS = {"function_entry", "symbol", "name", "object", "source", "prototype", "params", "slots", "varargs", "linkage",
            "measured_slots", "status", "reason"}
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
    plan, plan_sha = S.check_plan(a.plan, a.plan_sha256, "lib_signature_plan", "tools/ghidra/plan_lib_signatures.py",
                                  PLAN_KEYS, REC_KEYS)
    prov = plan["provenance"]; lib = prov["library"]
    if prov["program_sha256"].lower() != a.baseline_sha256.lower():
        raise SystemExit("refused: --baseline-sha256 differs from the plan's program_sha256")
    if G.inputs(lib) != prov["input_sha256"]: raise SystemExit("refused: inputs changed since the plan was written")
    snap, s_sig = S.verify_snapshot(a.snapshot)
    ctx = S.context()
    if ctx["sha"] != a.baseline_sha256.lower(): raise SystemExit("refused: exe on disk differs from --baseline-sha256")
    now, sig = G.evaluate(ctx, lib)
    nowd = {r["function_entry"]: r for r in now}
    bad = [r["function_entry"] for r in plan["records"] if nowd.get(r["function_entry"], {}).get("status") != r["status"]
           or nowd[r["function_entry"]]["prototype"] != r["prototype"]]
    if bad or len(now) != len(plan["records"]): raise SystemExit(f"Phase 7 failed for {len(bad)} records: nothing changed")
    todo = [r for r in plan["records"] if r["status"] == "CANDIDATE_PENDING_GATES"]

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType
    from ghidra.program.model.data import StandAloneDataTypeManager, Composite, CategoryPath, BuiltInDataType, FunctionDefinition
    from ghidra.app.util.cparser.C import CParser
    from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
    from ghidra.program.model.listing import FunctionSignature
    from ghidra.program.model.symbol import SymbolUtilities
    try:
        from ghidra.program.model.data import FunctionRenameOption
    except ImportError:
        from ghidra.app.cmd.function import FunctionRenameOption

    stamp = S.utc_stamp()
    before_sig = S.tree_signature(S.LIVE)
    log, failures, done = [], [], 0
    cat = CategoryPath(G.CATEGORY.format(lib=lib))
    proj = GhidraProject.openProject(S.LIVE, "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, False)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != a.baseline_sha256.lower():
            proj.close(prog); raise SystemExit(f"refused: program SHA-256 {sha} != --baseline-sha256")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        # ---- data types: parse, verify layouts against the compiler, move into the category ----
        dtm = StandAloneDataTypeManager("libsig", prog.getDataTypeManager().getDataOrganization())
        tx = dtm.startTransaction("parse")
        parser = CParser(dtm, True, None)
        parser.parse(sig["declarations"])
        L, A = sig["layouts"], sig["anonymous_layouts"]
        lay_ok, opaque, lay_bad = 0, [], []
        # SOP Rev 1.12: every structure and union a signature reaches (parameters, return types, members, pointers,
        # arrays, typedefs, function types) must equal the compiler's layout; these are also the types Ghidra copies
        from ghidra.program.model.data import Pointer, Array, TypeDef, FunctionDefinition as FD
        fdefs0 = parser.getFunctions(); reach, stack = set(), []
        for r in todo:
            fd0 = fdefs0.get(r["name"])
            if fd0 is not None: stack.append(fd0)
        while stack:
            x = stack.pop()
            if x is None: continue
            key = x.getPathName()
            if key in reach: continue
            reach.add(key)
            if isinstance(x, (Pointer, Array)): stack.append(x.getDataType())
            elif isinstance(x, TypeDef): stack.append(x.getBaseDataType())
            elif isinstance(x, FD):
                stack.append(x.getReturnType()); stack.extend(a.getDataType() for a in x.getArguments())
            elif isinstance(x, Composite): stack.extend(c.getDataType() for c in x.getComponents())
        for dt in list(dtm.getAllDataTypes()):
            if isinstance(dt, Composite) and dt.getPathName() in reach:
                if dt.isNotYetDefined() or dt.getNumComponents() == 0: opaque.append(dt.getName())
                else:
                    comps = [[c.getOffset(), c.getFieldName()] for c in dt.getComponents()]
                    ref = L.get(dt.getName()) or next((x for x in A if [m[1] for m in x["members"]] == [n for _, n in comps]), None)
                    if ref is None or ref["size"] != dt.getLength() or ref["members"] != comps:
                        lay_bad.append(f"{dt.getName()} ghidra {dt.getLength()} compiler {ref['size'] if ref else None}")
                    else: lay_ok += 1
            if not isinstance(dt, BuiltInDataType) and dt.getDataTypeManager() == dtm:
                sub = dt.getCategoryPath().getPath()             # keep the parser's sub-categories (e.g. /functions)
                dt.setCategoryPath(cat if sub == "/" else CategoryPath(cat.getPath() + sub))
        fdefs = parser.getFunctions()
        for r in todo:
            fd = fdefs.get(r["name"])
            if fd is not None: fd.setCallingConvention("__cdecl")
        dtm.endTransaction(tx, True)
        if lay_bad:
            proj.close(prog); raise SystemExit(f"refused: {len(lay_bad)} layouts differ from the compiler: {lay_bad[:5]}")
        space = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager()
        proj.checkPoint(prog)
        keep = False
        try:
            for r in todo:
                e = {"function_entry": r["function_entry"], "name": r["name"], "prototype": r["prototype"]}
                try:
                    f = fm.getFunctionAt(space.getAddress(int(r["function_entry"], 16)))
                    fd = fdefs.get(r["name"])
                    cm = (f.getComment() or "") if f else ""
                    problem = None
                    if f is None: problem = "no function at the entry"
                    elif f.getName() != r["name"] or f.getSymbol().getSource() != SourceType.USER_DEFINED:
                        problem = f"not the formal library name ({f.getName(True)}, {f.getSymbol().getSource()})"
                    elif "[Library Match]" not in cm or f"- Symbol:         {r['symbol']}" not in cm:
                        problem = "plate comment is not this symbol's [Library Match] comment"
                    elif fd is None: problem = "Ghidra's C parser has no definition for the function"
                    if problem is None:
                        e["before_signature"] = f.getSignature().getPrototypeString()
                        cmd = ApplyFunctionSignatureCmd(f.getEntryPoint(), fd, SourceType.USER_DEFINED, False,
                                                        FunctionRenameOption.NO_CHANGE)
                        if not cmd.applyTo(prog): problem = f"apply failed: {cmd.getStatusMsg()}"
                    if problem is None:
                        names = [p["name"] for p in r["params"]]
                        got = [p.getName() for p in f.getParameters()]
                        # Ghidra reserves the local_/param_ prefixes for its own names: such a source name is shown as
                        # param_<n>; that position is accepted and logged
                        reserved = [i for i, n in enumerate(names) if re.match(r"^(local|param)_", n or "")]
                        same = len(got) == len(names) and all(g == n or ((i in reserved or n is None) and g == f"param_{i + 1}")
                                                              for i, (g, n) in enumerate(zip(got, names)))
                        if reserved: e["reserved_parameter_names"] = [names[i] for i in reserved]
                        checks = {"name": f.getName() == r["name"], "params": same,
                                  "varargs": bool(f.hasVarArgs()) == bool(r["varargs"]),
                                  "cdecl": f.getCallingConventionName() == "__cdecl",
                                  "source": f.getSignatureSource() == SourceType.USER_DEFINED}
                        if not all(checks.values()):
                            problem = "not verified after applying: " + ", ".join(k for k, v in checks.items() if not v) + f" (params {got})"
                    if problem is None:
                        line = (f"  - Signature:      {r['prototype']} (SOP Rev 1.12; {lib} source via tools/libprotos.py; "
                                f"{os.path.basename(a.plan)}, {stamp})")
                        new = cm[:-len(BAR)] + line + "\n" + BAR if cm.endswith("\n" + BAR) else None
                        if new is None: problem = "plate comment does not end with its bar"
                        else:
                            f.setComment(new)
                            e.update(after_signature=f.getSignature().getPrototypeString(),
                                     result="APPLIED" if a.commit else "WOULD_APPLY"); done += 1
                    if problem: e.update(result="FAILED", problem=problem); failures.append(e)
                    log.append(e)
                except Exception as ex:
                    e.update(result="FAILED", problem=f"{type(ex).__name__}: {str(ex).splitlines()[0][:200]}")
                    failures.append(e); log.append(e)
            keep = a.commit and not failures
        finally:
            if not keep: proj.rollback(prog)
        if keep: proj.save(prog)
        proj.close(prog)
    finally:
        proj.close()
    unchanged = before_sig == S.tree_signature(S.LIVE)
    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"lib_signature_log_{stamp}_{mode}.json")
    why = collections.Counter(f["problem"].split(" (")[0] for f in failures)
    json.dump({"artifact_type": "lib_signature_log",
               "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": mode,
                              "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap, "library": lib,
                              "snapshot_signature_files_bytes": list(s_sig),
                              "generated_utc": stamp, **SR.log_fields(record)},
               "count_verification": {"plan_records": len(plan["records"]), "candidates": len(todo),
                                      "applied" if a.commit else "would_apply": done, "failed": len(failures),
                                      "failures_by_reason": dict(why), "layouts_verified": lay_ok, "opaque_types": opaque,
                                      "saved": bool(keep), "project_files_unchanged": unchanged},
               "entries": log}, open(out, "w", encoding="utf-8"), indent=1)
    print(f"program {pname}  sha256 {sha}  run_mode {mode}  snapshot {a.snapshot} verified {s_sig}")
    print(f"layouts equal to the compiler: {lay_ok}; opaque: {opaque}")
    print(f"candidates {len(todo)}: {'applied' if a.commit else 'would apply'} {done}; failed {len(failures)} {dict(why)}")
    print(f"{'saved' if keep else 'rolled back, not saved'}; project files unchanged: {unchanged}")
    for f in failures[:10]: print(f"   FAILED {f['function_entry']} {f['name']}: {f['problem'][:150]}")
    print(f"log: {out}")
    if a.commit and failures: sys.exit(1)


if __name__ == "__main__":
    main()
