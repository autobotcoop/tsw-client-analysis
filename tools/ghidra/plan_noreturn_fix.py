# @runtime PyGhidra
"""SOP-REV-001 planner (READ_ONLY; the project is opened read-only): correct a wrong non-returning flag.

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\plan_noreturn_fix.py --function 0x1123e45
      [--leave-unchanged <call address>[,...] --ruling <ruling file>]
      [--project <project folder> --project-name <name> --out-dir <folder>]      (fixture projects only)

Found 2026-11-11: 0x40D570 is a one-line wrapper that calls the free routine and returns, yet Ghidra flags it
non-returning, so every caller's body stops at the call. Revised 2026-11-15 for the reviewer's rulings r58 (ruling
SOP\\Rev1.37_reviewer_r53ii_cut_sites_rulings_20261115.txt lines 155-203) and r59 (c)
(SOP\\Rev1.37_reviewer_r59_unowned_code_rulings_20261115.txt lines 13-47); case tables r58 and r59 (OPEN_ITEMS bullets
"r53 (ii) paper RULED" and "Paper on r59-r64 RULED"; expected file tools/ghidra/noreturn_fix_expected.json).

The planner proves, for the listed function: it has a RET instruction in its body and every function it calls is not
flagged non-returning (so it returns); Ghidra currently flags it non-returning. It lists every call to it with the
call's flow override and a state:
  ok                           the fall-through lies in the caller's own body
  shared_continuation_entry    the fall-through is a Ghidra instruction, is the entry of the function containing it,
                               and is not in the caller's body (r58's safe case, ruling lines 183-191)
  fallthrough_in_other_function the fall-through lies in another function's body, not at its entry
  fallthrough_undisassembled   no instruction at the fall-through
  fallthrough_outside_body     an instruction in no function
Tail jumps to the function are listed apart (no fall-through).
Action:
  NONE                                        the proof fails or the function is not flagged
  CLEAR_NO_RETURN_AND_RESET_OVERRIDES         no exception named; every site shared_continuation_entry with CALL_RETURN
  CLEAR_NO_RETURN_AND_RESET_SAFE_OVERRIDES    an approved exception (--leave-unchanged, with --ruling pinned by
                                              SHA-256) names at least one call; every site is either
                                              shared_continuation_entry with CALL_RETURN (reset) or named and
                                              fallthrough_undisassembled with CALL_RETURN (left_unchanged)
  NOT_ACTIONABLE                              otherwise; the blocking sites are listed
A named call that is not a call site of the function, is not fallthrough_undisassembled, or does not carry
CALL_RETURN stops the planner ([STOP], no plan written). The action of 2026-11-11 (CLEAR_NO_RETURN_AND_REPAIR,
disassembly and body fix-up) is no longer produced (planner rule S-e, ruling ddd35703 line 409).
Writes <out-dir>\\noreturn_fix_plan_<UTC>.json (default C:\\TSW_Analysis\\Ledger) and prints its SHA-256.
"""
import os, sys, json, argparse, hashlib, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/plan_noreturn_fix.py"
SAFE, UNDIS = "shared_continuation_entry", "fallthrough_undisassembled"


def stop(msg):
    print("[STOP] " + msg); sys.exit(3)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--function", required=True)
    ap.add_argument("--leave-unchanged", default=""); ap.add_argument("--ruling")
    ap.add_argument("--project"); ap.add_argument("--project-name", default="TSW"); ap.add_argument("--out-dir", default=S.LEDGER)
    a = ap.parse_args(); target = int(a.function, 16)
    named = sorted({int(x, 16) for x in a.leave_unchanged.split(",") if x.strip()})
    ruling = None
    if named:
        if not a.ruling or not os.path.isfile(a.ruling): stop("--leave-unchanged needs --ruling <ruling file>")
        ruling = {"file": os.path.abspath(a.ruling), "sha256": hashlib.sha256(open(a.ruling, "rb").read()).hexdigest()}
    fixture = a.project is not None
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    proj = GhidraProject.openProject(a.project or S.LIVE, a.project_name if fixture else "TSW", True)
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
        sha = (prog.getExecutableSHA256() or "").lower()
        if not fixture and sha != S.LOCKED_SHA256: raise SystemExit("[SCHEMA_MISMATCH] program hash differs")
        sp = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager()
        listing = prog.getListing(); rm = prog.getReferenceManager()
        f = fm.getFunctionAt(sp.getAddress(target))
        if f is None: raise SystemExit("no function at the target")
        ins = list(listing.getInstructions(f.getBody(), True))
        rets = [f"{i.getAddress()}" for i in ins if i.getFlowType().isTerminal() and i.getMnemonicString().upper().startswith("RET")]
        callees = []
        for i in ins:
            if i.getFlowType().isCall():
                for r in i.getReferencesFrom():
                    g = fm.getFunctionAt(r.getToAddress())
                    callees.append({"address": f"{r.getToAddress()}", "name": g.getName(True) if g else None,
                                    "no_return": bool(g.hasNoReturn()) if g else None})
        proof = {"function": f"{target:#x}", "name": f.getName(True), "flagged_no_return": bool(f.hasNoReturn()),
                 "instructions": [f"{i.getAddress()} {i}" for i in ins], "ret_instructions": rets, "callees": callees,
                 "returns": bool(rets) and all(c["no_return"] is False for c in callees)}
        sites, per, tails = [], collections.Counter(), []
        for ref in rm.getReferencesTo(sp.getAddress(target)):
            rt = ref.getReferenceType()
            if not rt.isCall():
                if rt.isJump():                                       # a plain tail jump (jump-type reference): listed, not a site (P6)
                    per["tail_jump_excluded"] += 1; tails.append(f"{ref.getFromAddress()}")
                continue
            ci = listing.getInstructionAt(ref.getFromAddress())
            if ci is None: continue
            if not ci.getMnemonicString().upper().startswith("CALL"):     # tail jumps have no fall-through
                per["tail_jump_excluded"] += 1; tails.append(f"{ci.getAddress()}"); continue
            ft = ci.getMaxAddress().add(1)
            caller = fm.getFunctionContaining(ci.getAddress())
            ftins = listing.getInstructionAt(ft)
            in_body = bool(caller and caller.getBody().contains(ft))
            owner = fm.getFunctionContaining(ft)
            if in_body: st = "ok"
            elif owner is not None and ftins is not None and owner.getEntryPoint().equals(ft): st = SAFE
            elif owner is not None: st = "fallthrough_in_other_function"
            elif ftins is None: st = UNDIS
            else: st = "fallthrough_outside_body"
            per[st] += 1
            sites.append({"call": f"{ci.getAddress()}", "caller": f"{caller.getEntryPoint()}" if caller else None,
                          "fallthrough": f"{ft}", "fallthrough_is_instruction": ftins is not None,
                          "fallthrough_in_caller_body": in_body,
                          "fallthrough_owner": f"{owner.getEntryPoint()}" if owner else None,
                          "flow_override": str(ci.getFlowOverride()), "fallthrough_overridden": bool(ci.isFallThroughOverridden()),
                          "state": st})
        proj.close(prog)
    finally:
        proj.close()
    by_addr = {int(s["call"], 16): s for s in sites}
    for n in named:                                               # the approved exception (r59 (c)); P10-P12
        s = by_addr.get(n)
        if s is None: stop(f"the exception names {n:#x}, which is not a call site of {target:#x} (P11)")
        if s["state"] != UNDIS: stop(f"the exception names {n:#x}, whose state is {s['state']}, not {UNDIS} (P10)")
        if s["flow_override"] != "CALL_RETURN": stop(f"the exception names {n:#x}, whose override is {s['flow_override']}, not CALL_RETURN (P12)")
    blocking = []
    for s in sites:
        n = int(s["call"], 16)
        if n in named: s["plan"] = "left_unchanged"
        elif s["state"] == SAFE and s["flow_override"] == "CALL_RETURN": s["plan"] = "reset"
        else: s["plan"] = "blocking"; blocking.append(s["call"])
    if not (proof["returns"] and proof["flagged_no_return"]): action = "NONE"
    elif blocking or not sites: action = "NOT_ACTIONABLE"
    elif named: action = "CLEAR_NO_RETURN_AND_RESET_SAFE_OVERRIDES"
    else: action = "CLEAR_NO_RETURN_AND_RESET_OVERRIDES"
    callers = sorted({s["caller"] for s in sites if s["caller"]})
    plan = {"artifact_type": "noreturn_fix_plan", "script_name": SCRIPT, "run_mode": "READ_ONLY",
            "program_sha256": sha, "fixture_project": os.path.abspath(a.project) if fixture else None,
            "generated_utc": S.utc_stamp(), "proof": proof, "action": action,
            "exception": {"leave_unchanged": [f"{n:#x}" for n in named], "ruling": ruling} if named else None,
            "blocking_sites": blocking,
            "count_verification": {"call_sites": len(sites), "calling_functions": len(callers), "by_state": dict(per),
                                   "by_plan": dict(collections.Counter(s["plan"] for s in sites))},
            "call_sites": sites, "tail_jumps_excluded": tails}
    os.makedirs(a.out_dir, exist_ok=True)
    out = os.path.join(a.out_dir, f"noreturn_fix_plan_{S.utc_stamp()}.json")
    json.dump(plan, open(out, "w", encoding="utf-8"), indent=1)
    print(f"{proof['name']} at {target:#x}: flagged non-returning {proof['flagged_no_return']}; RET in body {proof['ret_instructions']}; "
          f"callees {[(c['address'], c['name'], c['no_return']) for c in callees]}; returns {proof['returns']}")
    print(f"call sites {len(sites)} in {len(callers)} functions; by state {dict(per)}; by plan {plan['count_verification']['by_plan']}; action {action}")
    if blocking: print("blocking sites:", blocking[:12])
    print("plan:", out); print("plan sha256:", hashlib.sha256(open(out, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
