"""Negative controls for tools/ghidra/r4_cost.py (HISTORY.md line 1007 (ix) MUTANTS "r87"; step 7b; CLAUDE.md "Mutant runs
are records"): each mutant is a copy of r4_cost.py with one planted defect; tests\\r4_cost_test.py must FAIL on it with a
failing case (a crash is no catch). Every replacement must match exactly once; copies live next to the original
(tools\\ghidra\\_mut_r4_cost.py) and are deleted after each run.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\cost_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_cost_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(GH, "r4_cost.py"); TEST = os.path.join(GH, "tests", "r4_cost_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("cc1-third-variant", "a third variant accepted (CC1) [Fable]",
     [('    if res.get("variants") != list(VARIANTS) or set(res.get("figures", {})) != set(VARIANTS): raise CostStop("a result with another variant set (CC1)")', "    pass")]),
    ("cc5-not-replaced", "keep_all_bound equal to the simple rule because the call handling was not replaced (CC5) [Fable]",
     [("        F.Machine.call = call\n", "        pass\n")]),
    ("cc2-no-verifier-hash", "a result without verifier_sha256 accepted (CC2) [Fable]",
     [('    if miss or not vp.get("verifier_sha256") or vp.get("note") != VERIFIER_NOTE:', '    if miss or vp.get("note") != VERIFIER_NOTE:')]),
    ("cc2-verifier-imported", "the verifier imported (CC2) [Fable]",
     [("import os, sys, json, hashlib, argparse, datetime, contextlib\n", "import os, sys, json, hashlib, argparse, datetime, contextlib\nimport r137_verify as _V\n")]),
    ("cc2-other-list", "a dependents record of another list accepted (CC2) [Fable]",
     [("    deps = R.load_dependents(dependents, dependents_sha256, flc, flf, bar.sha256)",
       '    deps = R.load_dependents(dependents, dependents_sha256, json.load(open(dependents))["function_list_sha256"], flf, bar.sha256)')]),
    ("cc3-barred-credited", "a barred function's accesses in credited (CC3) [Fable]",
     [('"functions": [x[0]], "selector": None}', '"functions": [x[0]] if x[0] not in bar.addresses else [], "selector": None}')]),
    ("cc4-pre-adoption-copied", "a figure of the pre-adoption file copied into the result (CC4) [Fable]",
     [("    check_result(res)\n", '    res["pre_adoption"] = json.load(open(r"C:\\TSW_Analysis\\next_batch\\frontier_measure.json"))\n    check_result(res)\n')]),
    ("cc6-negative-accepted", "a negative cost accepted (CC6) [Fable]", [("            if n < 0: raise CostStop", "            if False: raise CostStop")]),
    ("cc7-left-in-place", "the patched call handling left in place after the run (CC7) [Fable]",
     [("    finally: F.Machine.call = own", "    finally: pass")]),
]


def main():
    rows = []
    for mid, desc, reps in M:
        mut = open(MOD, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, "_mut_r4_cost.py"); open(mp, "w", encoding="utf-8").write(mut)
        try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", "--module", mp], capture_output=True, text=True, timeout=1200)
        finally: os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"id": mid, "description": desc, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_cost_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
