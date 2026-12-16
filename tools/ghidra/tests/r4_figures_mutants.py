"""Negative controls for tools/ghidra/r4_figures.py (CLAUDE.md "Mutant runs are records"; step (5) part 5b of
HISTORY.md line 970's NEXT): each mutant is a copy of the module with one planted defect from Fable's measurement
mutant lists (HISTORY.md line 265 (vi) "Measurements", line 970 (vi) "Figures"; M1 from line 258's list as entered in
bar_expected.json); r4_figures_test.py must FAIL on it with a failing case (a crash is not a catch).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r4_figures_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_r4_figures_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(GH, "r4_figures.py"); TEST = os.path.join(GH, "tests", "r4_figures_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("credited-raw-minus-barred", "credited = raw - barred on a function_level_derived figure (M7b)",
     [('        out.update(barred_dependent=dep, credited=len(elements) - len(barred) - len(dep))\n    elif kind == "location_by_summary":',
       '        out.update(barred_dependent=dep, credited=len(elements) - len(barred))\n    elif kind == "location_by_summary":')]),
    ("dep-hashes-not-compared", "the dependents record's hashes not compared (M7c)",
     [("        if not want or d.get(k) != want: raise", "        if False: raise")]),
    ("no-record-empty-set", "no dependents record accepted as an empty set (M7c)",
     [('    if not path: raise FigureError("no dependents record given (M7c)")', '    if not path: return frozenset()')]),
    ("bd-on-code-location", "barred_dependent put on a code_location figure (M7d)",
     [("    else:\n        out.update(credited=len(elements) - len(barred))\n    return out",
       "    else:\n        out.update(barred_dependent=[], credited=len(elements) - len(barred))\n    return out")]),
    ("barred-in-both-lists", "a barred element counted in both lists (M7b)",
     [('        dep = [e["id"] for e in elements if e["id"] not in bset and any(f in D for f in e["functions"])]\n        out.update(barred_dependent=dep, credited',
       '        dep = [e["id"] for e in elements if any(f in D for f in e["functions"])]\n        out.update(barred_dependent=dep, credited')]),
    ("kind-defaulted", "the figure kind defaulted (M7a)",
     [('        if k not in KINDS: raise FigureError(f"{n}: figure without a valid figure_kind (M7a)")', '        k = k or "code_location"')]),
    ("bd-subtracted-structural", "barred_dependent subtracted from a function_structural figure (M7h')",
     [("        out.update(credited=len(elements) - len(barred), dependent_functions_not_subtracted=dns)",
       "        out.update(credited=len(elements) - len(barred) - len(dns), dependent_functions_not_subtracted=dns)")]),
    ("bd-not-subtracted-lbs", "barred_dependent not subtracted from a location_by_summary figure (M7i)",
     [('        dep = [e["id"] for e in elements if e["id"] not in bset and e.get("selector") is not None and e["selector"] in D]\n        out.update(barred_dependent=dep, credited=len(elements) - len(barred) - len(dep))',
       '        dep = [e["id"] for e in elements if e["id"] not in bset and e.get("selector") is not None and e["selector"] in D]\n        out.update(barred_dependent=dep, credited=len(elements) - len(barred))')]),
    ("run-in-both-lists", "a run counted in both lists (M7i)",
     [('        dep = [e["id"] for e in elements if e["id"] not in bset and e.get("selector") is not None and e["selector"] in D]',
       '        dep = [e["id"] for e in elements if e.get("selector") is not None and (e["selector"] in D or e["selector"] in B)]')]),
    ("bar-list-optional", "no bar list accepted (M1)",
     [('    if not path: raise FigureError("no --bar-list given (M1)")', '    if not path: return None')]),
    ("credited-equals-raw-code-location", "credited = raw on a code_location figure with a barred element (M3)",
     [("    else:\n        out.update(credited=len(elements) - len(barred))\n    return out",
       "    else:\n        out.update(credited=len(elements))\n    return out")]),
    ("place-first-function-only", "a place belongs to a barred function only through its first associated function (M2)",
     [('    barred = [e["id"] for e in elements if any(f in B for f in e["functions"])]',
       '    barred = [e["id"] for e in elements if e["functions"][:1] and e["functions"][0] in B]')]),
    ("not-pinned-accepted", "a dependents record without a pinned SHA-256 accepted (M7c)",
     [('    if not required_sha256: raise FigureError("the dependents record is not pinned by SHA-256 (M7c)")\n    h = sha(path)\n    if h != required_sha256.lower():',
       '    h = sha(path)\n    if required_sha256 and h != required_sha256.lower():')]),
    # ---- step (7b): Fable's list, HISTORY.md line 1002 (vi) MUTANTS "Figures" (M9)
    ("m9-code-location", "one of the four figures of (c20) given code_location (M9)",
     [('    "join sites": "location_by_summary",', '    "join sites": "code_location",')]),
    # ---- step (7d): Fable's list, HISTORY.md line 1048 (iv) MUTANTS, M9' (planted in the cast table the B-5 copy is held to)
    ("m9p-esp-row-code-location", "an `ESP-write row: ` figure formed as code_location (M9') [Fable]",
     [('                        "ESP-write row: ": "location_by_summary",', '                        "ESP-write row: ": "code_location",')]),
    ("m9p-noops-all-lbs", "`verifier: d_identity_noops_decoded_all` formed as location_by_summary (M9') [Fable]",
     [('    "verifier: d_identity_noops_decoded_all": "code_location",', '    "verifier: d_identity_noops_decoded_all": "location_by_summary",')]),
    ("m9p-closure-structural", "a `closure: ` figure formed as function_structural (M9') [Fable]",
     [('                        "closure: ": "function_level_derived",', '                        "closure: ": "function_structural",')]),
]


def main():
    rows = []
    for mid, desc, reps in M:
        mut = open(MOD, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, "_mut_r4_figures.py"); open(mp, "w", encoding="utf-8").write(mut)
        try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", "--module", mp], capture_output=True, text=True, timeout=600)
        finally: os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"id": mid, "description": desc, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_r4_figures_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
