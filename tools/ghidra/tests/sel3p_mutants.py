"""Negative controls for SEL3' (HISTORY.md line 1002 (vi) MUTANTS, "SEL3'": "a key `barred_dependency_path` in a draw
record accepted; `call_on_path` refused"; CLAUDE.md "Mutant runs are records"). The key check of SEL3' lives in the
checker r137_select3_test.py (the selection writes no such key, so the defect is planted in the check): each mutant is a
copy of r137_select3_test.py with one defect; the copy must FAIL (caught). A crash without a failing case is no catch.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\sel3p_mutants.py
Copies are written next to the original (tests\\_mut_r137_select3_test.py) and deleted after each run; every
replacement must match exactly once. Writes C:\\TSW_Analysis\\Ledger\\mutants_sel3p_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
T = os.path.dirname(os.path.abspath(__file__)); TEST = os.path.join(T, "r137_select3_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("sel3p-bdp-accepted", "a key barred_dependency_path in a draw record accepted (SEL3')",
     [('"closure", "closure_of", "path", "barred_dependency_path", "dependency_path",', '"closure", "closure_of", "path", "dependency_path",')]),
    ("sel3p-call-on-path-refused", "call_on_path refused (SEL3')",
     [('SEL3P_ALLOWED_IN_P2 = {"call_on_path", "call_since_copy"}', 'SEL3P_ALLOWED_IN_P2 = {"call_since_copy"}\nSEL3P_FORBIDDEN.add("call_on_path")')]),
]


def main():
    rows = []
    for mid, desc, reps in M:
        mut = open(TEST, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(T, "_mut_r137_select3_test.py"); open(mp, "w", encoding="utf-8").write(mut)
        try: r = subprocess.run([sys.executable, "-I", "-B", mp], capture_output=True, text=True, timeout=600)
        finally: os.remove(mp)
        fails = [l[5:] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"id": mid, "description": desc, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", "; ".join(f[:60] for f in fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_sel3p_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
