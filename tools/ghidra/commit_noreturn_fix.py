# @runtime PyGhidra
"""SOP-REV-001 committer: correct a wrong non-returning flag from a noreturn_fix_plan (plan_noreturn_fix.py).

  Rehearsal (default): performs the change in memory, verifies it, then rolls back; nothing is saved.
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_noreturn_fix.py --plan <plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <folder under C:\\TSW_Analysis>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit
  Fixture projects only: --project <folder> --project-name <name> --snapshot <copy of that folder> --log-dir <folder>
                         [--test-hook body|create|delete|reset-named]   (a deliberate fault inside the checkpoint)

Revised 2026-11-15 for the reviewer's rulings r58 (SOP\\Rev1.37_reviewer_r53ii_cut_sites_rulings_20261115.txt lines
155-203) and r59 (c) (SOP\\Rev1.37_reviewer_r59_unowned_code_rulings_20261115.txt lines 13-47); case tables r58 C1-C9
and r59 C10-C14 (expected file tools/ghidra/noreturn_fix_expected.json).

Actions accepted:
  CLEAR_NO_RETURN_AND_RESET_OVERRIDES       no exception; every site planned `reset`
  CLEAR_NO_RETURN_AND_RESET_SAFE_OVERRIDES  an exception naming at least one call; every site `reset` or
                                            `left_unchanged`, the latter exactly the named calls
Each `reset` site must be shared_continuation_entry with CALL_RETURN in the plan AND now (the fall-through an
instruction, the entry of the function containing it, not in the caller's body); each `left_unchanged` site must be
fallthrough_undisassembled with CALL_RETURN in the plan and now. Anything else is refused before any change.
In one GhidraProject checkpoint: clear the function's non-returning flag; reset the CALL_RETURN override at the `reset`
calls to NONE. Nothing is disassembled and no body is touched (planner rule S-e). Verified inside the checkpoint: the
flag is clear; every `reset` call has override NONE and its fall-through is the post-call address; every
`left_unchanged` call still has CALL_RETURN and no instruction behind it; over the WHOLE program (rule S-d) every
function's entry and body ranges, the function count, the instruction count and every other function's non-returning
flag are equal before and after. Any difference or exception rolls everything back and nothing is saved. After a
commit the project is reopened read-only and the same is verified again.
The action of 2026-11-11 (CLEAR_NO_RETURN_AND_REPAIR: disassembly and body fix-up) is refused (C14; rule S-e).
Refuses unless the plan's SHA-256, type, script and READ_ONLY mode check out, the baseline equals the plan's and the
program's SHA-256, and the snapshot equals the project.
Log: <log-dir, default C:\\TSW_Analysis\\Ledger>\\noreturn_fix_log_<UTC>_<READ_ONLY|COMMIT>.json
"""
import os, sys, json, hashlib, datetime, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import snapshot_record as SR

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_noreturn_fix.py"
NEW = ("CLEAR_NO_RETURN_AND_RESET_OVERRIDES", "CLEAR_NO_RETURN_AND_RESET_SAFE_OVERRIDES")
SAFE, UNDIS = "shared_continuation_entry", "fallthrough_undisassembled"


def fail(msg):
    print(msg); sys.exit(2)


def tree_hash(path):
    """SHA-256 over the relative path and content of every file of a project folder (lock files excluded)."""
    h = hashlib.sha256()
    for root, _, files in sorted(os.walk(path)):
        for f in sorted(files):
            if f.endswith((".lock", ".lock~")) or f.startswith("~"): continue
            p = os.path.join(root, f); h.update(os.path.relpath(p, path).encode()); h.update(open(p, "rb").read())
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True); ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--baseline-sha256", required=True); ap.add_argument("--snapshot", required=True)
    ap.add_argument("--commit", action="store_true")
    ap.add_argument("--run-id", default=None); ap.add_argument("--repo", default=S.PROJ)
    ap.add_argument("--project"); ap.add_argument("--project-name", default="TSW"); ap.add_argument("--log-dir", default=S.LEDGER)
    ap.add_argument("--test-hook", choices=("body", "create", "delete", "reset-named", "undo-flag", "undo-override"))
    a = ap.parse_args(); mode = "COMMIT" if a.commit else "READ_ONLY"
    fixture = a.project is not None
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
    if plan_sha != a.plan_sha256.lower(): fail(f"refused: plan SHA-256 {plan_sha} != --plan-sha256")
    plan = json.loads(raw.decode("utf-8"))
    if plan.get("artifact_type") != "noreturn_fix_plan" or plan.get("run_mode") != "READ_ONLY" \
       or plan.get("script_name") != "tools/ghidra/plan_noreturn_fix.py":
        fail("[SCHEMA_MISMATCH] not a READ_ONLY plan from plan_noreturn_fix.py")
    action = plan.get("action")
    if action == "CLEAR_NO_RETURN_AND_REPAIR":
        fail("refused: the action of 2026-11-11 (disassembly and body fix-up) is not carried out (rule S-e; C14); replan")
    if action not in NEW: fail(f"refused: the plan's action {action} is not actionable")
    named = {int(x, 16) for x in ((plan.get("exception") or {}).get("leave_unchanged") or [])}
    if action == NEW[1] and not named: fail("refused: the action needs an exception naming at least one call (C14)")
    if action == NEW[0] and named: fail("refused: an exception is only valid with CLEAR_NO_RETURN_AND_RESET_SAFE_OVERRIDES")
    for s in plan["call_sites"]:                                   # the plan's own sites in a safe planned state (C3, C14)
        n = int(s["call"], 16)
        if n in named:
            if not (s.get("plan") == "left_unchanged" and s.get("state") == UNDIS and s.get("flow_override") == "CALL_RETURN"):
                fail(f"refused: named call {s['call']} is not planned left_unchanged / {UNDIS} / CALL_RETURN")
        elif not (s.get("plan") == "reset" and s.get("state") == SAFE and s.get("flow_override") == "CALL_RETURN"):
            fail(f"refused: call site {s['call']} is not in the safe state ({s.get('state')}, {s.get('flow_override')}, plan {s.get('plan')}) (C3)")
    if not plan["call_sites"]: fail("refused: no call site")
    if plan["program_sha256"].lower() != a.baseline_sha256.lower(): fail("refused: baseline differs from the plan")
    snap = a.snapshot if fixture else os.path.join(S.ROOT, a.snapshot)
    if not os.path.isdir(snap): fail(f"refused: snapshot {snap} not found")
    if tree_hash(snap) != tree_hash(proj_dir) or S.tree_signature(snap) != S.tree_signature(proj_dir):
        fail("refused: the snapshot differs from the project; take a fresh snapshot (C9)")
    saving = SR.Saving(proj_dir, a.log_dir)

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.listing import FlowOverride
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = int(plan["proof"]["function"], 16)
    failure, checks, reopen = None, {}, None

    def inventory(prog):
        fm = prog.getFunctionManager()
        funcs = {g.getEntryPoint().getOffset(): ([[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in g.getBody().getAddressRanges()],
                                                 bool(g.hasNoReturn())) for g in fm.getFunctions(True) if not g.isExternal()}
        return {"functions": funcs, "function_count": fm.getFunctionCount(), "instruction_count": prog.getListing().getNumInstructions()}

    def state_now(prog, s):
        sp = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager(); listing = prog.getListing()
        ci = listing.getInstructionAt(sp.getAddress(int(s["call"], 16)))
        if ci is None: return None, None
        ft = ci.getMaxAddress().add(1); caller = fm.getFunctionContaining(ci.getAddress())
        ftins = listing.getInstructionAt(ft); owner = fm.getFunctionContaining(ft)
        if caller is not None and caller.getBody().contains(ft): st = "ok"
        elif owner is not None and ftins is not None and owner.getEntryPoint().equals(ft): st = SAFE
        elif owner is not None: st = "fallthrough_in_other_function"
        elif ftins is None: st = UNDIS
        else: st = "fallthrough_outside_body"
        return st, str(ci.getFlowOverride())

    def verify(prog, before):
        sp = prog.getAddressFactory().getDefaultAddressSpace(); listing = prog.getListing(); fm = prog.getFunctionManager()
        c = {"flag_clear": not fm.getFunctionAt(sp.getAddress(target)).hasNoReturn()}
        bad = []
        for s in plan["call_sites"]:
            ci = listing.getInstructionAt(sp.getAddress(int(s["call"], 16))); ft = ci.getMaxAddress().add(1)
            if int(s["call"], 16) in named:
                if str(ci.getFlowOverride()) != "CALL_RETURN" or listing.getInstructionAt(ft) is not None: bad.append(s["call"])
            else:
                if str(ci.getFlowOverride()) != "NONE" or ci.getFallThrough() is None or not ci.getFallThrough().equals(ft): bad.append(s["call"])
        c["sites_as_planned"] = not bad; c["sites_not_as_planned"] = bad
        after = inventory(prog)
        tf = {k: v for k, v in before["functions"].items() if k != target}; af = {k: v for k, v in after["functions"].items() if k != target}
        c["entries_and_bodies_equal"] = {k: v[0] for k, v in tf.items()} == {k: v[0] for k, v in af.items()} and \
            before["functions"].get(target, [None])[0] == after["functions"].get(target, [None])[0]
        c["other_flags_equal"] = {k: v[1] for k, v in tf.items()} == {k: v[1] for k, v in af.items()}
        c["function_count_equal"] = before["function_count"] == after["function_count"]
        c["instruction_count_equal"] = before["instruction_count"] == after["instruction_count"]
        c["all"] = all(v for k, v in c.items() if k not in ("sites_not_as_planned",) and isinstance(v, bool))
        return c

    proj = GhidraProject.openProject(proj_dir, a.project_name if fixture else "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, False)            # opened for update in both modes; saved only with --commit
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != a.baseline_sha256.lower(): proj.close(prog); fail(f"refused: program SHA-256 {sha} != baseline")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        sp = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager(); listing = prog.getListing()
        f = fm.getFunctionAt(sp.getAddress(target))
        if f is None or not f.hasNoReturn(): proj.close(prog); fail("refused: the function is not flagged non-returning any more")
        for s in plan["call_sites"]:                           # every site still in its planned state (C4, C5, C12)
            st, ov = state_now(prog, s)
            if (st, ov) != (s["state"], s["flow_override"]):
                proj.close(prog); fail(f"refused: call site {s['call']} is now {st} / {ov}, planned {s['state']} / {s['flow_override']}; nothing changed")
        # a call since the plan
        known, entry = {int(s["call"], 16) for s in plan["call_sites"]}, f.getEntryPoint()
        for ref in prog.getReferenceManager().getReferencesTo(entry):
            ci = listing.getInstructionAt(ref.getFromAddress())
            if ref.getReferenceType().isCall() and ci is not None \
               and ci.getMnemonicString().upper().startswith("CALL") \
               and ci.getAddress().getOffset() not in known:
                where = ci.getAddress(); proj.close(prog)
                fail(f"refused: {where} calls the function and is not in the plan; "
                     "nothing changed")
        before = inventory(prog)
        proj.checkPoint(prog)
        ok = False
        try:
            f.setNoReturn(False)
            for s in plan["call_sites"]:
                if int(s["call"], 16) in named: continue
                listing.getInstructionAt(sp.getAddress(int(s["call"], 16))).setFlowOverride(FlowOverride.NONE)
            if a.test_hook:                                   # fixture only: a deliberate fault the guards must catch
                involved = {target} | {int(s["caller"], 16) for s in plan["call_sites"] if s["caller"]} | \
                           {int(s["fallthrough_owner"], 16) for s in plan["call_sites"] if s.get("fallthrough_owner")}
                other = next(g for g in fm.getFunctions(True) if g.getEntryPoint().getOffset() not in involved)
                if a.test_hook == "body":
                    e = other.getEntryPoint(); other.setBody(AddressSet(e, e))
                elif a.test_hook == "create":
                    fm.createFunction(None, sp.getAddress(0x401ff0), AddressSet(sp.getAddress(0x401ff0), sp.getAddress(0x401ff0)), SourceType.DEFAULT)
                elif a.test_hook == "delete":
                    fm.removeFunction(other.getEntryPoint())
                elif a.test_hook == "undo-flag":                # opus-derived C15: the flag change silently undone
                    f.setNoReturn(True)
                elif a.test_hook == "undo-override":            # opus-derived C16: one reset silently undone
                    s0 = next(s for s in plan["call_sites"] if int(s["call"], 16) not in named)
                    listing.getInstructionAt(sp.getAddress(int(s0["call"], 16))).setFlowOverride(FlowOverride.CALL_RETURN)
                elif a.test_hook == "reset-named":
                    for n in named: listing.getInstructionAt(sp.getAddress(n)).setFlowOverride(FlowOverride.NONE)
            checks = verify(prog, before)
            if not checks["all"]: raise RuntimeError(f"verification failed: {json.dumps({k: v for k, v in checks.items() if v is not True})}")
            ok = True
        except Exception as ex:
            failure = f"{type(ex).__name__}: {ex}"
        finally:
            if not (a.commit and ok): proj.rollback(prog)       # rehearsal always rolls back; a failed commit too
        if a.commit and ok: saving.save(proj, prog)
        proj.close(prog)
    finally:
        proj.close()
    failure = failure or saving.failure
    if a.commit and failure is None:                           # reopen read-only and verify again (C2, C11)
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
    out = os.path.join(a.log_dir, f"noreturn_fix_log_{stamp}_{mode}.json")
    json.dump({"artifact_type": "noreturn_fix_log", "script_name": SCRIPT, "run_mode": mode, "program": pname, "program_sha256": sha,
               "plan": os.path.abspath(a.plan), "plan_sha256": plan_sha, "action": action, "snapshot": snap,
               "generated_utc": stamp, **SR.log_fields(record),
               "fixture_project": os.path.abspath(a.project) if fixture else None, "test_hook": a.test_hook,
               "checks_inside_checkpoint": checks, "failure": failure, "saved": saving.done,
               "reopen_verification": reopen, "project_unchanged": unchanged,
               "reset_sites": [s["call"] for s in plan["call_sites"] if int(s["call"], 16) not in named],
               "left_unchanged_sites": sorted(f"{n:#x}" for n in named)}, open(out, "w", encoding="utf-8"), indent=1)
    print(f"mode {mode}: action {action}; reset {len(plan['call_sites']) - len(named)}, left unchanged {len(named)}; checks {checks.get('all')}; "
          f"project unchanged {unchanged}")
    if failure: print(f"FAILED/{saving.state(snap, 'rolled back')}: {failure}")
    elif a.commit: print(f"saved; reopen verified {reopen and reopen.get('all')}")
    else: print("rehearsal rolled back, nothing saved")
    print("log:", out)
    sys.exit(1 if failure or (reopen is not None and not reopen.get("all")) else 0)


if __name__ == "__main__":
    main()
