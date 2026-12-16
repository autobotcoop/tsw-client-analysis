"""Negative controls for tools/ghidra/r4_run.py (CLAUDE.md "Mutant runs are records"; step (5) parts 5f-5i; the M4 mutant
of Fable's list in HISTORY.md line 258 / 265 ("the rows changed") expressed on the run helper): r4_scripts_test.py must
FAIL on each. opus-derived.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r4_scripts_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_r4_scripts_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(GH, "r4_run.py"); TEST = os.path.join(GH, "tests", "r4_scripts_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("pin-not-checked", "a script that is not the pinned original accepted (RUN1, M4)",
     [("    if not h.startswith(pin8): raise", "    if False: raise")]),
    ("count-not-checked", "an input text found 0 or 2 times accepted (RUN2)",
     [("        if n != 1: raise", "        if False: raise")]),
    ("rows-changed", "the original's code changed beyond its inputs: the rows reordered (RUN3, M4) [Fable M4]",
     [("        src = src.replace(old, new)\n", "        src = src.replace(old, new).replace('sorted(d)', 'list(d)')\n")]),
    ("bar-list-optional", "the wrappers run without a bar list (W-M1, M1)",
     [("    bar = R.load_bar(a.bar_list, a.function_list, formal)\n", "    bar = R.load_bar(a.bar_list, a.function_list, formal) if a.bar_list else None\n    if bar is None: raise SystemExit(0)\n")]),
    # ---- step (7b): Fable's list, HISTORY.md line 1002 (vi) MUTANTS "Runner" and "Figures" (M2c, M8); the target module is the
    # fourth element ("run" r4_run.py, "gap" r4_gap.py, "b5" r4_b5.py)
    ("run4-thread-exit-dropped", "the thread's exit dropped (RUN4) [Fable]",
     [("            except BaseException as e: errors.append(e)", "            except BaseException as e: pass")]),
    # m2c-side-table-unused (M2c) removed in step (7e-1): M2c is superseded by GP1-GP3; the gap mutants of HISTORY.md line
    # 1049 are in tests/r4_gap_mutants.py
    ("m8-count-differs-accepted", "a count that differs from the list accepted (M8) [Fable]",
     [("        if len(listed[\"intervals\"]) != intervals: raise", "        if False: raise")], "gap"),
    ("m8-open-accepted", "an open figure accepted in a final result (M8) [Fable]",
     [("    if OPEN: raise", "    if False: raise")], "gap"),
    ("m8-b5-count-differs-accepted", "a count that differs from the list accepted, B-5 copy (M8) [Fable]",
     [("    if bad: raise R.FigureError(f\"{what}: listed numbers differ", "    if False: raise R.FigureError(f\"{what}: listed numbers differ")], "b5"),
]
TARGET = {"run": (MOD, "--run-module"), "gap": (os.path.join(GH, "r4_gap.py"), "--gap-module"), "b5": (os.path.join(GH, "r4_b5.py"), "--b5-module")}


def main():
    rows = []
    for m in M:
        mid, desc, reps = m[:3]; tgt, flag = TARGET[m[3] if len(m) > 3 else "run"]
        mut = open(tgt, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, "_mut_" + os.path.basename(tgt)); open(mp, "w", encoding="utf-8").write(mut)
        bak = MOD + ".bak_mut"
        try:
            if mid == "bar-list-optional":          # the wrappers import r4_run by name: swap the file for this mutant only
                os.replace(MOD, bak); os.replace(mp, MOD)
                r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger"], capture_output=True, text=True, timeout=600)
            else:
                r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", flag, mp], capture_output=True, text=True, timeout=600)
        finally:
            if os.path.exists(bak): os.replace(bak, MOD)
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"id": mid, "description": desc, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_r4_scripts_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
