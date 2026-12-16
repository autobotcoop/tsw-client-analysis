"""Negative controls for tools/ghidra/r137_text_population.py (CLAUDE.md "Mutant runs are records"; the MUTANTS paragraph of
HISTORY.md line 1168 (x), TF14, stored in tools/ghidra/bar_expected.json): each mutant is applied to a copy of the script beside it
(tools\\ghidra\\_mut_r137_text_population.py), and tests\\r137_text_population_test.py --tool <copy> must FAIL the case TF14; a crash
without a failing case is no catch. Every replacement must be found exactly once before any run. python -B.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r137_text_population_mutants.py --work <fixture work folder>
Writes C:\\TSW_Analysis\\Ledger\\mutants_r137_text_population_<UTC>.json."""
import os, sys, json, hashlib, argparse, datetime, subprocess
T = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(T)
TOOL = os.path.join(GH, "r137_text_population.py"); CHECK = os.path.join(T, "r137_text_population_test.py")
MOD = TOOL                                                       # the target, as next_batch\mutant_sweep_7b.py resolves it
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
F = "[Fable, line 1168]"
M = [
    ("tf14-unexpected-not-listed", f"an unexpected transition not listed (TF14) {F}", [('        if t == "unexpected":', "        if False:")], ["TF14"]),
    ("tf14-key-true-in-class", f"a row with comment_and_identifier true counted in the class (TF14) {F}",
     [('    subst = [r["address"] for r in rows_after if r.get("class") == "other" and r.get("comment_and_identifier") is False]',
       '    subst = [r["address"] for r in rows_after if r.get("class") == "other" and r.get("comment_and_identifier") in (False, True)]')], ["TF14"]),
    ("tf14-sums-not-checked", f"the sums not checked (TF14) {F}",
     [("    if sum(counts.values()) != len(rows2): raise Stop(", "    if False: raise Stop("),
      ('    if sum(meta.values()) + len(subst) + cls2.get("text_equal", 0) != compared:', "    if False:")], ["TF14"]),
    ("tf14-population-from-first", f"the population taken from the first measurement (TF14) {F}", [("    meta, subst = population(rows2)", "    meta, subst = population(rows1)")], ["TF14"]),
]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); a = ap.parse_args()
    py = sys.executable; rows = []
    src0 = open(TOOL, encoding="utf-8").read()
    for mid, desc, reps, must in M:
        for old, new in reps:
            if src0.count(old) != 1: raise SystemExit(f"{mid}: replacement text found {src0.count(old)} times (must be once): {old[:80]}")
    for mid, desc, reps, must in M:
        t = src0
        for old, new in reps: t = t.replace(old, new)
        mp = os.path.join(GH, "_mut_r137_text_population.py"); open(mp, "w", encoding="utf-8").write(t)
        try: r = subprocess.run([py, "-I", "-B", CHECK, "--work", a.work, "--tool", mp, "--no-ledger"], capture_output=True, text=True, timeout=1800)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "description": desc, "must_fail_one_of": must, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "tool_sha256": sha(TOOL), "checker_sha256": sha(CHECK), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_r137_text_population_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
