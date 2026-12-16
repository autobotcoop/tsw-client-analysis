"""Negative controls for the r74 adjustment script (CLAUDE.md "Mutant runs are records"): each mutant is a copy of
r137_sample_adjust.py with one planted defect from Fable's mutant list (bar_expected.json, amendment "TABLE O AS CAST +
TABLE G", "G"); r137_sample_adjust_test.py must FAIL on it with a failing case (a crash is not a catch).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\sample_adjust_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_sample_adjust_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(GH, "r137_sample_adjust.py"); TEST = os.path.join(GH, "tests", "r137_sample_adjust_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [   # step (5) part 5m: Fable's G mutants of HISTORY.md lines 265 and 970 on the r84 version, with the earlier G1 ones
    ("sample-rewritten", "the sample file rewritten (G2, G6c) [Fable]",
     [('    if sha(sample_path) != s_before or {os.path.basename(p): sha(p) for p in pfiles} != p_before:\n',
       '    json.dump(read_json(sample_path), open(sample_path, "w"))\n    if False:\n')]),
    ("credited-raw-minus-barred", "credited = raw - barred (G6a) [Fable]",
     [('"credited": raw - len(b_rows) - len(d_rows)', '"credited": raw - len(b_rows)')]),
    ("dep-hashes-not-compared", "the dependents record's hashes not compared (G6b) [Fable]",
     [("    try: return R.load_dependents(dep_path, dep_sha, DEP.function_list_sha256(body), sha(fl_path), bar.sha256)",
       "    return frozenset(int(x['entry'], 16) for x in read_json(dep_path)['dependents']) if dep_path else None\n    try: pass")]),
    ("naming-work-accepted", "a naming-work sample accepted (G5'') [Fable]",
     [('    elif not (fixture and base.startswith("fixture_")):', '    elif not (fixture and (base.startswith("fixture_") or base.endswith(".json"))):')]),
    ("table-hash-not-compared", "a record outside the table accepted: a tabled name with another content (G5'') [Fable]",
     [('        if SAMPLES[base][1] != sha(sample_path): raise', '        if False: raise')]),
    ("population-as-drawn", "a population member counted as a drawn member (G1)",
     [("drawn_barred = sorted({f for _, f in drawn} & barred)", "drawn_barred = sorted(pop & barred)")]),
    ("member-in-both-lists", "a barred member also listed as barred_dependent (G6a)",
     [("d_rows = [f for _, f in drawn if f not in barred and f in deps]", "d_rows = [f for _, f in drawn if f in deps or f in barred]")]),
]


def main():
    rows = []
    for mid, desc, reps in M:
        mut = open(MOD, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, "_mut_r137_sample_adjust.py"); open(mp, "w", encoding="utf-8").write(mut)
        try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", "--module", mp], capture_output=True, text=True, timeout=600)
        finally: os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"id": mid, "description": desc, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_sample_adjust_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
