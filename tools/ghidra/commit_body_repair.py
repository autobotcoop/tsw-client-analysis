# @runtime PyGhidra
"""SOP-REV-001 committer: the r57 body repair from a body_repair_plan (plan_body_repair.py).

  Rehearsal (default): performs the change in memory, verifies it, rolls back; nothing is saved.
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_body_repair.py --plan <plan.json> --plan-sha256 <hex>
        --baseline-sha256 <hex> --snapshot <folder under C:\\TSW_Analysis>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit
  Fixture projects only: --project <folder> --project-name <name> --snapshot <copy of that folder> --log-dir <folder>
                         [--test-hook body|create|delete|flag]   (a deliberate fault inside the checkpoint, D5)

Case tables r57 D1-D6 and r61 (i) D7 (AMENDMENT 1); expected file tools/ghidra/body_repair_expected.json. Refuses a
plan whose SHA-256, type, script, READ_ONLY mode or action ADD_BODY_RANGE does not check out (D3: every STOP plan), a
baseline that differs from the plan's and the program's SHA-256, a snapshot that differs from the project (D6), and a
project that changed since the plan (D4): F's body must equal the planned old body, every planned address must still
be in no body, hold the same instructions and be no function entry. In one checkpoint F's body is set to the old body
plus the planned range(s); nothing is disassembled (S-e). Verified inside the checkpoint over the whole program (S-d):
F's body equals old + planned exactly; every other function's entry and body ranges, the function count, every
function's non-returning flag and the instruction count are equal before and after (D1). Any difference rolls back;
after a commit a read-only reopen verifies again (D2).
Log: <log-dir, default C:\\TSW_Analysis\\Ledger>\\body_repair_log_<UTC>_<READ_ONLY|COMMIT>.json"""
import os, sys, json, hashlib, datetime, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import snapshot_record as SR
from commit_noreturn_fix import tree_hash

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_body_repair.py"


def fail(msg):
    print(msg); sys.exit(2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True); ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--baseline-sha256", required=True); ap.add_argument("--snapshot", required=True)
    ap.add_argument("--commit", action="store_true")
    ap.add_argument("--run-id", default=None); ap.add_argument("--repo", default=S.PROJ)
    ap.add_argument("--project"); ap.add_argument("--project-name", default="TSW"); ap.add_argument("--log-dir", default=S.LEDGER)
    ap.add_argument("--test-hook", choices=("body", "create", "delete", "flag"))
    a = ap.parse_args(); mode = "COMMIT" if a.commit else "READ_ONLY"; fixture = a.project is not None
    if a.test_hook and (not fixture or (os.path.isdir(a.project)
                                        and os.path.samefile(a.project, S.LIVE))):
        fail("refused: --test-hook only on a fixture project")
    record = {}
    if a.commit:
        record = SR.check_record(a.run_id, a.repo, a.snapshot if fixture else os.path.join(S.ROOT, a.snapshot), a.project or S.LIVE,
                                 a.baseline_sha256, a.plan, a.plan_sha256, SCRIPT,
                                 os.path.abspath(__file__))
    proj_dir = a.project or S.LIVE
    raw = open(a.plan, "rb").read(); plan_sha = hashlib.sha256(raw).hexdigest()
    if plan_sha != a.plan_sha256.lower(): fail(f"refused: plan SHA-256 {plan_sha} != --plan-sha256 (D6)")
    plan = json.loads(raw.decode("utf-8"))
    if plan.get("artifact_type") != "body_repair_plan" or plan.get("run_mode") != "READ_ONLY" or plan.get("script_name") != "tools/ghidra/plan_body_repair.py":
        fail("[SCHEMA_MISMATCH] not a READ_ONLY plan from plan_body_repair.py")
    if plan.get("action") != "ADD_BODY_RANGE" or plan.get("stops") or not plan.get("add_ranges"):
        fail(f"refused: the plan is not actionable (action {plan.get('action')}, stops {plan.get('stops')}) (D3)")
    if plan["program_sha256"].lower() != a.baseline_sha256.lower(): fail("refused: baseline differs from the plan")
    snap = a.snapshot if fixture else os.path.join(S.ROOT, a.snapshot)
    if not os.path.isdir(snap): fail(f"refused: snapshot {snap} not found")
    if tree_hash(snap) != tree_hash(proj_dir): fail("refused: the snapshot differs from the project; take a fresh snapshot (D6)")
    saving = SR.Saving(proj_dir, a.log_dir)
    F_ = int(plan["function"], 16)
    old = [[int(x, 16), int(y, 16)] for x, y in plan["old_body"]]; add = [[int(x, 16), int(y, 16)] for x, y in plan["add_ranges"]]
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    failure, checks, reopen = None, {}, None

    def inventory(prog):
        fm = prog.getFunctionManager()
        return {"functions": {g.getEntryPoint().getOffset(): ([[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in g.getBody().getAddressRanges()],
                                                              bool(g.hasNoReturn())) for g in fm.getFunctions(True) if not g.isExternal()},
                "function_count": fm.getFunctionCount(), "instruction_count": prog.getListing().getNumInstructions()}

    def merged(rs):
        out = []
        for lo, hi in sorted(rs):
            if out and lo <= out[-1][1] + 1: out[-1][1] = max(out[-1][1], hi)
            else: out.append([lo, hi])
        return out

    def verify(prog, before):
        after = inventory(prog); c = {}
        c["F_body_is_old_plus_planned"] = after["functions"].get(F_, [None])[0] == merged(old + add)
        ob = {k: v[0] for k, v in before["functions"].items() if k != F_}; ab = {k: v[0] for k, v in after["functions"].items() if k != F_}
        c["other_entries_and_bodies_equal"] = ob == ab
        c["all_flags_equal"] = {k: v[1] for k, v in before["functions"].items()} == {k: v[1] for k, v in after["functions"].items()}
        c["function_count_equal"] = before["function_count"] == after["function_count"]
        c["instruction_count_equal"] = before["instruction_count"] == after["instruction_count"]
        c["all"] = all(c.values())
        return c

    proj = GhidraProject.openProject(proj_dir, a.project_name if fixture else "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, False)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != a.baseline_sha256.lower(): proj.close(prog); fail(f"refused: program SHA-256 {sha} != baseline")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        fm, listing = prog.getFunctionManager(), prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda v: sp.getAddress(v)
        aset = lambda rs: (lambda s: [s.addRange(A(lo), A(hi)) for lo, hi in rs] and s)(AddressSet())
        f = fm.getFunctionAt(A(F_))
        if f is None: proj.close(prog); fail("refused: F is no function any more (D4)")
        now = [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in f.getBody().getAddressRanges()]
        if now != old: proj.close(prog); fail(f"refused: F's body {now} is not the planned old body {old} (D4)")
        held = 0
        for lo, hi in add:                                    # the span still in no body, no entry, with instructions
            for k in range(lo, hi + 1):
                if fm.getFunctionContaining(A(k)) is not None or fm.getFunctionAt(A(k)) is not None:
                    proj.close(prog); fail(f"refused: {k:#x} is no longer outside every body (D4)")
            at = lo
            while at <= hi:                                   # instructions without a gap
                ins = listing.getInstructionAt(A(at))
                if ins is None:
                    proj.close(prog)
                    fail(f"refused: no instruction at {at:#x} any more (D4)")
                at += ins.getLength(); held += 1
        if held != plan["instructions"]:
            proj.close(prog)
            fail(f"refused: {held} instructions, planned {plan['instructions']} (D4)")
        before = inventory(prog)
        proj.checkPoint(prog)
        ok = False
        try:
            f.setBody(aset(merged(old + add)))
            if a.test_hook:
                other = next(g for g in fm.getFunctions(True) if g.getEntryPoint().getOffset() != F_)
                if a.test_hook == "body": e = other.getEntryPoint(); other.setBody(AddressSet(e, e))
                elif a.test_hook == "create": fm.createFunction(None, A(0x401ff0), AddressSet(A(0x401ff0), A(0x401ff0)), SourceType.DEFAULT)
                elif a.test_hook == "delete": fm.removeFunction(other.getEntryPoint())
                elif a.test_hook == "flag": other.setNoReturn(not other.hasNoReturn())
            checks = verify(prog, before)
            if not checks["all"]: raise RuntimeError(f"verification failed: {json.dumps({k: v for k, v in checks.items() if v is not True})}")
            ok = True
        except Exception as ex:
            failure = f"{type(ex).__name__}: {ex}"
        finally:
            if not (a.commit and ok): proj.rollback(prog)
        if a.commit and ok: saving.save(proj, prog)
        proj.close(prog)
    finally:
        proj.close()
    failure = failure or saving.failure
    if a.commit and failure is None:
        try:
            proj = GhidraProject.openProject(
                proj_dir, a.project_name if fixture else "TSW", True)
            try:
                prog = proj.openProgram("/", pname, True)
                reopen = verify(prog, before)
                proj.close(prog)
            finally:
                proj.close()
        except Exception as ex:
            saving.add(f"the project could not be read again: {type(ex).__name__}: {ex}")
    unchanged = saving.close()
    failure = failure or saving.failure
    os.makedirs(a.log_dir, exist_ok=True)
    out = os.path.join(a.log_dir, f"body_repair_log_{stamp}_{mode}.json")
    json.dump({"artifact_type": "body_repair_log", "script_name": SCRIPT, "run_mode": mode, "program": pname, "program_sha256": sha,
               "plan": os.path.abspath(a.plan), "plan_sha256": plan_sha, "function": plan["function"], "add_ranges": plan["add_ranges"],
               "snapshot": snap, "generated_utc": stamp, **SR.log_fields(record),
               "fixture_project": os.path.abspath(a.project) if fixture else None,
               "test_hook": a.test_hook, "checks_inside_checkpoint": checks, "failure":
               failure, "saved": saving.done,
               "reopen_verification": reopen, "project_unchanged": unchanged},
              open(out, "w", encoding="utf-8"), indent=1)
    print(f"mode {mode}: F {plan['function']} add {plan['add_ranges']}; checks "
          f"{checks.get('all')}; project unchanged {unchanged}")
    if failure: print(f"FAILED/{saving.state(snap, 'rolled back')}: {failure}")
    elif a.commit: print(f"saved; reopen verified {reopen and reopen.get('all')}")
    else: print("rehearsal rolled back, nothing saved")
    print("log:", out)
    sys.exit(1 if failure or (reopen is not None and not reopen.get("all")) else 0)


if __name__ == "__main__":
    main()
