"""Negative controls for tools/ghidra/r137_earlier_files.py (EF1-EF8) and tools/ghidra/r137_a5_export.py (A5e, A5f) (CLAUDE.md
"Mutant runs are records"; the MUTANTS of HISTORY.md line 1102 (ix) "Earlier files" and of line 1103 (vii) "A-5" and "Earlier
files"): tests/r137_earlier_files_test.py must FAIL the named case on each; a crash without a failing case is no catch; python -B.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\earlier_files_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_earlier_files_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = os.path.join(GH, "r137_earlier_files.py"); A5 = os.path.join(GH, "r137_a5_export.py"); TEST = os.path.join(GH, "tests", "r137_earlier_files_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("ef2-prefix-not-searched", "the hash prefixes not searched (EF2) [Fable, line 1102]", [(', ("prefix", f["sha256_8"])', "")], ["EF2"], SCAN),
    ("ef2-upper-not-searched", "the upper-case form not searched (EF2) [Fable, line 1102]", [("    t = text.lower(); hits = []", "    t = text; hits = []")], ["EF2", "EF4"], SCAN),
    ("ef1-specs-not-searched", "the specs of the copy runner not searched (EF1) [Fable, line 1102]",
     [('    scan_file(copy_runner, lst, scanned, "the copy runner (its specs)")\n', "")], ["EF1"], SCAN),
    ("ef4-stem-with-extension-only", "the stem searched only with its extension (EF4) [Fable, line 1103]", [('(("stem", f["stem"])', '(("stem", f["file"])')], ["EF4"], SCAN),
    ("ef4-full-hash-not-searched", "the full hash not searched (EF4) [Fable, line 1103]", [('("sha256", f["sha256"]), ', "")], ["EF4"], SCAN),
    ("ef4-list-sha-not-checked", "the SHA-256 of the list file not checked (EF4) [Fable, line 1103]",
     [("    if not sha256 or sha(path) != sha256.lower(): raise", "    if False: raise")], ["EF4"], SCAN),
    ("ef5-plan-text-not-scanned", "the plan's own text not scanned (EF5) [Fable, line 1103]",
     [('    scan_file(plan_path, lst, scanned, "the plan\'s own text")\n', "")], ["EF5"], SCAN),
    ("ef5-closure-first-level", "the closure cut after the first level (EF5) [Fable, line 1103]",
     [("    try: return W.import_closure(files, folders)",
       "    try: return sorted(set(files) | {os.path.join(fo, n + '.py') for f in files for n in W._imported_names(f) for fo in folders if os.path.isfile(os.path.join(fo, n + '.py'))})")],
     ["EF5"], SCAN),
    ("ef5-missing-script-skipped", "a command whose script is not found skipped (EF5) [Fable, line 1103]",
     [("        if len(c) != 1: raise EarlierStop(f\"the script {t} resolves to", "        if len(c) != 1: continue\n        if False: raise EarlierStop(f\"the script {t} resolves to")], ["EF5"], SCAN),
    ("ef6-arg-sha-not-formed", "the SHA-256 of an argument's file not formed (EF6) [Fable, line 1103]", [("            if x in hh: raise", "            if False: raise")], ["EF6"], SCAN),
    ("ef6-freeze-record-not-scanned", "the freeze record not scanned (EF6) [Fable, line 1103]",
     [("        if h: raise EarlierStop(f\"the freeze record names", "        if False: raise EarlierStop(f\"the freeze record names")], ["EF6"], SCAN),
    ("ef7-after-accepted", "a scan after the run accepted (EF7) [Fable, line 1103]", [("    if not ts < tr: raise", "    if False: raise")], ["EF7"], SCAN),
    ("ef8-known-changed-accepted", "a known script changed in one byte accepted (EF8) [Fable, line 1103]",
     [("                if x not in known: raise", "                if False: raise"), ('naming.append({"file": p, "sha256": x, "known_as": known[x]})', 'naming.append({"file": p, "sha256": x, "known_as": known.get(x)})'),
      ("if os.path.basename(p).lower() != os.path.basename(known[x]).lower()", "if x in known and os.path.basename(p).lower() != os.path.basename(known[x]).lower()")], ["EF8"], SCAN),
    ("ef8-records-not-scanned", "the records not scanned (EF8) [Fable, line 1103]", [("    for rp in records:", "    for rp in ():")], ["EF8"], SCAN),
    ("a5e-no-freeze-record-accepted", "an export without freeze_record accepted (A5e) [Fable, line 1103]",
     [('    if (meta.get("freeze_record") or {}).get("sha256") != str(fr_sha).lower(): raise', "    if False: raise")], ["A5e"], A5),
    ("a5e-missing-record-skipped", "a missing record skipped (A5e) [Fable, line 1103]", [('    missing = [r["entry"] for r in rows if not r["record"]]', "    missing = []")], ["A5e"], A5),
    ("a5f-export-sha-not-compared", "the SHA-256 of the export not compared with the list (A5f) [Fable, line 1103]", [("    if x in EF.full_hashes(lst): raise", "    if False: raise")], ["A5f"], A5),
]
FLAG = {SCAN: "--scan", A5: "--a5"}


def main():
    rows = []
    for mid, desc, reps, must, tgt in M:
        t = open(tgt, encoding="utf-8").read()
        for old, new in reps:
            n = t.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            t = t.replace(old, new)
        mp = os.path.join(GH, "_mut_" + os.path.basename(tgt)); open(mp, "w", encoding="utf-8").write(t)
        try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", FLAG[tgt], mp], capture_output=True, text=True, timeout=600)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "description": desc, "must_fail_one_of": must, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "scan_sha256": sha(SCAN), "a5_sha256": sha(A5), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_earlier_files_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
