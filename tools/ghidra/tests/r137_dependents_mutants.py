"""Negative controls for tools/ghidra/r137_dependents.py (CLAUDE.md "Mutant runs are records"; step (5) part 5c): the
dependents-record mutants of Fable's list in HISTORY.md line 970 (vi) "MUTANTS" (DEP2, DEP4, DEP5, DEP7, DEP9; the
DEP10 mutant belongs to the Ghidra dump of part 5d) and opus-derived mutants of the link rules (casts (c1), (c10)-(c12));
r137_dependents_test.py must FAIL on each with a failing case (a crash is not a catch).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_dependents_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_dependents_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(GH, "r137_dependents.py"); TEST = os.path.join(GH, "tests", "r137_dependents_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("union-of-sets", "the union taken of the two dependent sets, not of the links (DEP4) [Fable]",
     [("pt, pg, pu = dependents([T], barred), dependents([G], barred), dependents([T, G], barred)",
       "pt, pg = dependents([T], barred), dependents([G], barred); pu = {b: pt[b] | pg[b] for b in pt}")]),
    ("one-set-as-both", "one set's result written as `both` (DEP2) [Fable]",
     [('cls = {x: ("both" if x in Dt and x in Dg else', 'cls = {x: ("both" if x in Dt or x in Dg else')]),
    ("classes-not-summed", "the classes not summed: total = `both` only (DEP5) [Fable]",
     [('    for g in counts: counts[g]["total"] = sum(counts[g][c] for c in CLASSES)', '    for g in counts: counts[g]["total"] = counts[g]["both"]'),
      ("    assert sum(counts[g][\"total\"] for g in counts) == len(Du) and not (Du & barred)\n", "")]),
    ("other-list-accepted", "a link dump of another function list accepted (DEP7) [Fable]",
     [('        if d.get(k) != want: raise DependentsError(f"{side} link file {k}', '        if False: raise DependentsError(f"{side} link file {k}')]),
    ("ghidra-fallthrough-dropped", "the fall-through rows left out of the Ghidra set (DEP9) [Fable]",
     [('        if kind in FALLS:\n', '        if kind in FALLS and side != "ghidra":\n')]),
    ("call-no-fall", "a call not counted as falling through (DEP1, DEP9; cast (c10))",
     [('FALLS = {"call", "cond", "fall"}', 'FALLS = {"cond", "fall"}')]),
    ("into-barred-ignored", "a direct transfer into B's body at a non-entry address not a link (DEP1, K)",
     [('                    if g in barred: src[g].add(("into", f))                         # into_barred [20-21]', '                    pass')]),
    ("out-at-entry-dropped", "the out-of-barred fall-through at the entered function's entry dropped (C11; cast (c11))",
     [("            if not skip_out_at_entry: seeds |= s[\"out_at_entry\"].get(b, set())\n", "")]),
    ("nonbarred-fall-followed", "a fall-through between two non-barred functions followed (C12; cast (c12))",
     [("                    if not (f in barred or g in barred): continue                   # (c12): no other fall-through",
       "                    if not (f in barred or g in barred): adj[f].add(g) if t == g else None; continue")]),
    ("barred-in-class", "a barred function put into a class (DEP5)",
     [("    U = lambda per: set().union(*per.values()) - barred", "    U = lambda per: set().union(*per.values())"),
      ("    assert sum(counts[g][\"total\"] for g in counts) == len(Du) and not (Du & barred)\n", "")]),
]


def main():
    rows = []
    for mid, desc, reps in M:
        mut = open(MOD, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, "_mut_r137_dependents.py"); open(mp, "w", encoding="utf-8").write(mut)
        try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", "--module", mp], capture_output=True, text=True, timeout=600)
        finally: os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"id": mid, "description": desc, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_dependents_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
