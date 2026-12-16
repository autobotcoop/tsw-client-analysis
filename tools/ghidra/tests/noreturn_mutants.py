"""Negative controls for the r58 / r59 repair tools (CLAUDE.md "Mutant runs are records"): each mutant is a copy of
plan_noreturn_fix.py or commit_noreturn_fix.py with one planted defect from Fable's mutant lists (OPEN_ITEMS bullets
"r53 (ii) paper RULED" (r58) and "Paper on r59-r64 RULED" (r59)); the matching fixture checker must FAIL on it
(caught). A surviving mutant is reported, never hidden.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\tests\\noreturn_mutants.py --work <folder of noreturn_fixture_check.py>

Each mutant copy is written next to the original (tools\\ghidra\\_mut_<name>.py, so its imports resolve) and deleted
after its run; every replacement must match exactly once in the original. Writes
C:\\TSW_Analysis\\Ledger\\mutants_noreturn_<UTC>.json."""
import os, sys, json, shutil, hashlib, argparse, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(GH))
PY = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
PLAN = os.path.join(GH, "plan_noreturn_fix.py"); COMMIT = os.path.join(GH, "commit_noreturn_fix.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()

M = [  # (id, list, description, target, [(old, new), ...])
    ("r58-p-entry", "r58", "the safe state drops 'is the entry' (P2 passes)", PLAN,
     [("elif owner is not None and ftins is not None and owner.getEntryPoint().equals(ft): st = SAFE", "elif owner is not None and ftins is not None: st = SAFE")]),
    ("r58-p-undis", "r58", "an undecoded fall-through is accepted (P3 passes)", PLAN,
     [('elif s["state"] == SAFE and s["flow_override"] == "CALL_RETURN": s["plan"] = "reset"', 'elif s["state"] in (SAFE, UNDIS) and s["flow_override"] == "CALL_RETURN": s["plan"] = "reset"')]),
    ("r58-p-own", "r58", "a fall-through in the caller's body is accepted (P4)", PLAN,
     [('elif s["state"] == SAFE and s["flow_override"] == "CALL_RETURN": s["plan"] = "reset"', 'elif s["state"] in (SAFE, "ok") and s["flow_override"] == "CALL_RETURN": s["plan"] = "reset"')]),
    ("r58-p-override", "r58", "the override requirement dropped (P7)", PLAN,
     [('elif s["state"] == SAFE and s["flow_override"] == "CALL_RETURN": s["plan"] = "reset"', 'elif s["state"] == SAFE: s["plan"] = "reset"')]),
    ("r58-p-tail", "r58", "a tail jump counted as a site (P6)", PLAN,
     [('if not ci.getMnemonicString().upper().startswith("CALL"):     # tail jumps have no fall-through', "if False:")]),
    ("r59-p-state", "r59", "the exception is not checked against the site's state (P10 passes)", PLAN,
     [('if s["state"] != UNDIS: stop(', 'if False: stop(')]),
    ("r59-p-unnamed", "r59", "an unsafe site is tolerated without being named (P9 passes)", PLAN,
     [('else: s["plan"] = "blocking"; blocking.append(s["call"])', 'else: s["plan"] = "left_unchanged"')]),
    ("r59-p-nosite", "r59", "an address that is no call site is accepted (P11)", PLAN,
     [('if s is None: stop(f"the exception names {n:#x}, which is not a call site of {target:#x} (P11)")', "if s is None: continue")]),
    ("r59-p-namedoverride", "r59", "the override requirement on the named call dropped (P12)", PLAN,
     [('if s["flow_override"] != "CALL_RETURN": stop(', 'if False: stop(')]),
    ("r58-c-oldpath", "r58", "the new action runs the old path (disassembles behind the calls)", COMMIT,
     [('                if int(s["call"], 16) in named: continue\n                listing.getInstructionAt',
       '                from ghidra.app.cmd.disassemble import DisassembleCommand as _D; from ghidra.util.task import TaskMonitor as _T\n'
       '                _D(sp.getAddress(int(s["fallthrough"], 16)), None, True).applyTo(prog, _T.DUMMY)\n'
       '                if int(s["call"], 16) in named: continue\n                listing.getInstructionAt')]),
    ("r58-c-flagcheck", "r58", "the flag post-check removed", COMMIT,
     [('c = {"flag_clear": not fm.getFunctionAt(sp.getAddress(target)).hasNoReturn()}', 'c = {"flag_clear": True}')]),
    ("r58-c-overridecheck", "r58", "the override post-check removed", COMMIT,
     [('if str(ci.getFlowOverride()) != "NONE" or ci.getFallThrough() is None or not ci.getFallThrough().equals(ft): bad.append(s["call"])', 'pass')]),
    ("r58-c-callersonly", "r58", "the body guard compares only the callers (C6)", COMMIT,
     [('tf = {k: v for k, v in before["functions"].items() if k != target}; af = {k: v for k, v in after["functions"].items() if k != target}',
       'cal = {int(s["caller"], 16) for s in plan["call_sites"] if s["caller"]}; tf = {k: v for k, v in before["functions"].items() if k in cal}; af = {k: v for k, v in after["functions"].items() if k in cal}')]),
    ("r58-c-count", "r58", "the function-count guard removed (C7, C8)", COMMIT,
     [('c["function_count_equal"] = before["function_count"] == after["function_count"]', 'c["function_count_equal"] = True')]),
    ("r58-c-state", "r58", "the planned-state check at commit removed (C4, C5)", COMMIT,
     [('if (st, ov) != (s["state"], s["flow_override"]):', "if False:")]),
    ("r58-c-rehearsalsaves", "r58", "the rehearsal saves", COMMIT,
     [("if not (a.commit and ok): proj.rollback(prog)", "if not ok: proj.rollback(prog)"), ("if a.commit and ok: proj.save(prog)", "if ok: proj.save(prog)")]),
    ("r59-c-resetall", "r59", "the committer resets every override, the named ones too", COMMIT,
     [('                if int(s["call"], 16) in named: continue\n                listing.getInstructionAt', '                listing.getInstructionAt')]),
    ("r59-c-namedcheck", "r59", "the post-check of the named override removed (C13)", COMMIT,
     [('if str(ci.getFlowOverride()) != "CALL_RETURN" or listing.getInstructionAt(ft) is not None: bad.append(s["call"])', 'pass')]),
    ("r59-c-namedstate", "r59", "the commit-time state check of the named call removed (C12)", COMMIT,
     [('if (st, ov) != (s["state"], s["flow_override"]):', 'if int(s["call"], 16) not in named and (st, ov) != (s["state"], s["flow_override"]):')]),
]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--only"); a = ap.parse_args()
    rows = []
    for mid, lst, desc, target, reps in M:
        if a.only and mid not in a.only.split(","): continue
        src = open(target, encoding="utf-8").read(); mut = src
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, f"_mut_{os.path.basename(target)}")
        open(mp, "w", encoding="utf-8").write(mut)
        try:
            if target == PLAN:                                # own work folder: the mutant's plans must never reach the
                wm = os.path.join(a.work, "mutant_runs", mid)    # plans/ folder the committer checks read
                if os.path.isdir(wm): shutil.rmtree(wm)
                shutil.copytree(os.path.join(a.work, "fixture"), os.path.join(wm, "fixture"))
                cmd = [PY, "-I", "-B", os.path.join(GH, "noreturn_fixture_check.py"), "--work", wm, "--planner", mp, "--no-ledger"]
            else:
                cmd = [PY, "-I", "-B", os.path.join(GH, "commit_noreturn_fixture_check.py"), "--work", a.work, "--committer", mp, "--no-ledger"]
            r = subprocess.run(cmd, capture_output=True, text=True)
        finally:
            os.remove(mp)
        fails = [l for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0
        rows.append({"id": mid, "list": lst, "description": desc, "tool": os.path.basename(target), "caught": caught,
                     "failing_cases": [l.split(" - ")[0] for l in fails], "checker_exit": r.returncode})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", ", ".join(x.split(" - ")[0].replace("FAIL ", "") for x in fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "planner_sha256": sha(PLAN), "committer_sha256": sha(COMMIT), "mutants": rows,
           "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_noreturn_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print(f"{res['caught']} / {res['total']} caught; ledger: {out}")


if __name__ == "__main__":
    main()
