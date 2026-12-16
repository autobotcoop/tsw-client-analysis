"""Negative controls for DU2 of check 4 (CLAUDE.md "Mutant runs are records"; step (3a) of HISTORY.md line 970). Mutant 1
is Fable's ("the dump following a barred function's callees (DU2)", amendment "TABLES r76-r80 RULED" of
tools/ghidra/bar_expected.json); 2-6 are `opus-derived`. Each mutant is a copy of r137_verify_dump.py with one planted
defect; bar_dump_fixture_check.py (pyghidra, tools\\.venv313) must FAIL on it with a failing case (a crash is not a
catch). Every replacement must match exactly once.
    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\tests\\bar_dump_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_bar_dump_<UTC>.json ({"caught", "total", "mutants": [...]})."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(GH, "r137_verify_dump.py"); CHECK = os.path.join(GH, "bar_dump_fixture_check.py")
CHECKERS = {"fixture": CHECK, "roots": os.path.join(GH, "tests", "r137_verify_dump_roots_test.py")}   # step 7b: DU5 without Ghidra
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
BB = '        out["barred_bodies"] = {f"{e:#x}": dump_fn(e) for e in sorted(bar.addresses)}'
M = [
    ("du2-follow-callees", "the dump following a barred function's callees (DU2; Fable)", "Fable-derived",
     [(BB, BB + '\n        for d in list(out["barred_bodies"].values()):\n            for i in d["ins"]:\n                for t in i["fl"]:\n'
                '                    if t in entries: out["functions"].setdefault(f"{t:#x}", dump_fn(t))')]),
    ("du2-barred-as-roots", "the bar-list entries added to the roots of the walk (since 7b: the walk is walk()); since 7d also "
     "Fable's DU2' mutant 'a barred function added to `functions` with no join' (must fail DU2')", "opus-derived; DU2' Fable-derived",
     [("    fns, rest, joins = walk(roots, entries, dump_fn, bar.addresses if bar is not None else None)",
       "    fns, rest, joins = walk(set(roots) | (bar.addresses if bar is not None else set()), entries, dump_fn, bar.addresses if bar is not None else None)")],
     {"must_fail": ["DU2'-1"]}),
    # ---- step (7d): Fable's list, HISTORY.md line 1048 (iv) MUTANTS, DU2'
    ("du2p-join-unlisted", "a join followed and not listed in `fall_through_joins` (DU2'; Fable)", "Fable-derived",
     [('                joins.append({"source_function": f"{e:#x}", "source_instruction": f"{i[\'a\']:#x}", "barred_function": f"{t:#x}"})\n',
       "                pass\n")], {"must_fail": ["DU2'-2"]}),
    # ---- step (7b): Fable's list, HISTORY.md line 1002 (vi) MUTANTS, "Dump and credit" (dump side)
    ("du4-no-join", "the dump not following a fall-through join (DU4; Fable)", "Fable-derived",
     [("                if t not in seen: seen.add(t); work.append(t)\n", "                pass\n")]),
    ("du4-nonbarred-followed", "following a fall-through into a function that is not barred (DU4; Fable)", "Fable-derived",
     [("                if t not in barred or any(lo <= t <= hi for lo, hi in d[\"body\"]): continue",
       "                if (t not in barred and t not in entries) or any(lo <= t <= hi for lo, hi in d[\"body\"]): continue")]),
    ("du5-added-left-out", "the added records left out of the roots (DU5; Fable)", "Fable-derived",
     [('    roots |= {int(x["entry"], 16) for d in draw["strata"].values() for sd in d.get("sub_strata", []) for x in sd.get("added", [])}\n', "")],
     "roots"),
    ("du2-closure-only", "barred_bodies only for barred functions inside the closure", "opus-derived",
     [("dump_fn(e) for e in sorted(bar.addresses)}", "dump_fn(e) for e in sorted(bar.addresses) if e in fns}")]),
    ("du2-no-sha", "the bar list's SHA-256 not named in the dump", "opus-derived",
     [('out["bar_list"] = {"file": os.path.basename(path), "sha256": bar.sha256}', 'out["bar_list"] = {"file": os.path.basename(path)}')]),
    ("du2-required-dropped", "the required SHA-256 (the draw's bar list) not passed to the loader", "opus-derived",
     [("required_sha256=required)", "required_sha256=None)")]),
    ("du2-missing-unchecked", "a bar-list entry with no function in the program not stopped", "opus-derived",
     [("        if missing: raise SystemExit", "        if False: raise SystemExit")]),
]


def main():
    rows = []
    for m in M:
        mid, desc, basis, reps = m[:4]; opt = m[4] if len(m) > 4 else "fixture"
        if isinstance(opt, dict): must = opt.get("must_fail", []); checker = CHECKERS[opt.get("checker", "fixture")]   # step 7d
        else: must = []; checker = CHECKERS[opt]
        mut = open(MOD, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, "_mut_r137_verify_dump.py"); open(mp, "w", encoding="utf-8").write(mut)
        try: r = subprocess.run([sys.executable, "-I", "-B", checker, "--no-ledger", "--module", mp], capture_output=True, text=True, timeout=1200)
        finally: os.remove(mp)
        fails = [l[5:].split()[0] for l in r.stdout.splitlines() if l.startswith("FAIL ")]
        caught = r.returncode != 0 and bool(fails) and all(p in fails for p in must)        # step 7d: named cases must fail
        rows.append({"id": mid, "description": desc, "basis": basis, "checker": os.path.basename(checker), "caught": caught, "failing_cases": fails,
                     "must_fail": must,
                     "checker_exit": r.returncode, "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(CHECK), "checkers_sha256": {k: sha(v) for k, v in CHECKERS.items()}, "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_bar_dump_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
