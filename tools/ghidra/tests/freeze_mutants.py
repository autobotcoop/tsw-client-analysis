"""Negative controls for the freeze record in the pipeline (HISTORY.md line 1002 (vi) MUTANTS "Freeze record"; step 7b;
CLAUDE.md "Mutant runs are records"): each mutant is a copy of one module with one planted defect; tests\\r137_freeze_test.py
must FAIL on it with a failing case (a crash is no catch). FR7 (the writer accepting another bar-list hash) is built at
step (9) and gets its mutant there. Mutants of the exporter run the test with its exporter part (LOCAL, minutes); the
others run it with --no-exporter.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\freeze_mutants.py
Copies are written next to the original (tools\\ghidra\\_mut_<name>.py) and deleted after each run; every replacement must
match exactly once. Writes C:\\TSW_Analysis\\Ledger\\mutants_freeze_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); TEST = os.path.join(GH, "tests", "r137_freeze_test.py")
MODS = {"freeze": ("r137_freeze.py", "--freeze-module"), "validation": ("r137_validation.py", "--validation-module"),
        "credit": ("r137_credit.py", "--credit-module"), "exporter": ("describe_functions.py", "--exporter-module")}
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("fr1-own-hash-unchecked", "its own hash not checked (FR1) [Fable]", "freeze",
     [("    if h != required_sha256.lower(): raise FreezeStop", "    if False: raise FreezeStop")]),
    ("fr1-bar-hash-uncompared", "the bar hash not compared (FR1) [Fable]", "exporter",
     [('        required = fr["bar_list"]["sha256"]\n', "        required = a.bar_list_sha256\n")]),
    ("fr4-export-without-accepted", "an export without a freeze record accepted by a draw with one (FR4) [Fable]", "validation",
     [('    if em.get("sha256") != frz["sha256"]: raise SystemExit', '    if em and em.get("sha256") != frz["sha256"]: raise SystemExit')]),
    ("fr4-two-different-accepted", "two different freeze records accepted (FR4) [Fable]", "validation",
     [('    if em.get("sha256") != frz["sha256"]: raise SystemExit', "    if not em: raise SystemExit")]),
    ("fr6-designated-without", "designated true without a freeze record (FR6) [Fable]", "credit",
     [('    return {"designated": bool(fr and fr.get("sha256")), "freeze_record": fr or None}', '    return {"designated": True, "freeze_record": fr or None}')]),
    # ---- step (7d): Fable's list, HISTORY.md line 1048 (iv) MUTANTS, FR3' (planted in the changed exporter)
    ("fr3p-pick-other-key", "review_pick ordering its pool by another key in the changed exporter (FR3') [Fable]", "exporter",
     [('        pool.sort(key=lambda r: hashlib.sha256((review_id + r["function"]).encode()).hexdigest())', '        pool.sort(key=lambda r: r["function"])')]),
    ("fr3p-id-missing-part", "the id formed without one of its four parts (FR3') [Fable]", "exporter",
     [('review_id = hashlib.sha256(f"{tool_sha}|{S.LOCKED_SHA256}|{fl_sha}|{names_digest}".encode())', 'review_id = hashlib.sha256(f"{tool_sha}|{S.LOCKED_SHA256}|{fl_sha}".encode())')]),
    ("fr3p-record-field-changed", "a record field outside the exempt keys changed (FR3') [Fable]", "exporter",
     [('        d = {"function": _hx(f), "exe_sha256": S.LOCKED_SHA256, "tool_sha256": tool_sha,', '        d = {"function": _hx(f), "exe_sha256": S.LOCKED_SHA256[:63] + "0", "tool_sha256": tool_sha,')]),
]


def main():
    rows = []
    for mid, desc, mod, reps in M:
        fn, flag = MODS[mod]; src = open(os.path.join(GH, fn), encoding="utf-8").read(); mut = src
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, f"_mut_{fn}"); open(mp, "w", encoding="utf-8").write(mut)
        cmd = [sys.executable, "-I", "-B", TEST, "--no-ledger", flag, mp] + ([] if mod == "exporter" else ["--no-exporter"])
        try: r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        finally: os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"id": mid, "description": desc, "module": fn, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "checker_sha256": sha(TEST), "modules_sha256": {fn: sha(os.path.join(GH, fn)) for fn, _ in MODS.values()},
           "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_freeze_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
