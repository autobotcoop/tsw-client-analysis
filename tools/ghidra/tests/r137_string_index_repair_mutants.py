"""Negative controls for tools/ghidra/r137_string_index_repair.py (CLAUDE.md "Mutant runs are records"; the MUTANTS paragraph of
HISTORY.md line 1168 ("Reviewer ruling on r100 and r101 RECORDED") (x), SR1-SR5, stored in tools/ghidra/bar_expected.json): each
mutant is applied to a copy of the tool beside it (tools\\ghidra\\_mut_r137_string_index_repair.py), and
tests\\r137_string_index_repair_test.py --tool <copy> --only <case> must FAIL the named case; a crash without a failing case is no
catch. Every replacement must be found exactly once before any run. python -B.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r137_string_index_repair_mutants.py --work <fixture work folder>
Writes C:\\TSW_Analysis\\Ledger\\mutants_r137_string_index_repair_<UTC>.json."""
import os, sys, json, hashlib, argparse, datetime, subprocess
T = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(T)
TOOL = os.path.join(GH, "r137_string_index_repair.py"); CHECK = os.path.join(T, "r137_string_index_repair_test.py")
MOD = TOOL                                                       # the target, as next_batch\mutant_sweep_7b.py resolves it
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
F = "[Fable, line 1168]"
M = [
    ("sr1-obsolete-target-accepted", f"a target of the obsolete entries accepted (SR1) {F}", [("    if hit: raise Stop(", "    if False: raise Stop(")], ["SR1"]),
    ("sr2-same-set-passed-over", f"S equal to X passed over (SR2) {F}", [("        if s_set == x_set: raise Stop(", "        if False: raise Stop(")], ["SR2"]),
    ("sr3-missing-added-stale-kept", f"missing items added and stale ones not removed (SR3) {F}",
     [('    new_strings = string_index_update(strings, {ad: st[ad]["S"] for ad in targets})', '    new_strings = string_index_update(strings, {ad: st[ad]["S"] | st[ad]["X"] for ad in targets})')], ["SR3"]),
    ("sr3-stale-removed-missing-not-added", f"stale items removed and missing ones not added (SR3) {F}",
     [('    new_strings = string_index_update(strings, {ad: st[ad]["S"] for ad in targets})', '    new_strings = string_index_update(strings, {ad: st[ad]["S"] & st[ad]["X"] for ad in targets})')], ["SR3"]),
    ("sr5-file-hash-not-compared", f"the file's hash not compared after the write (SR5) {F}",
     [('          "files_unchanged": all(r["file_unchanged"] for r in out_rows),', '          "files_unchanged": True,')], ["SR5"]),
    ("sr5-other-items-changed", f"another address's items changed (SR5) {F}",
     [('        sdoc = dict(sfull); sdoc["strings"] = new_strings', '        sdoc = dict(sfull); sdoc["strings"] = {k: [x for x in v if x in want] for k, v in new_strings.items()}')], ["SR5"]),
    ("sr5-index-written", f"the index written (SR5) {F}",
     [("        open(tmp, \"w\").write(json.dumps(sdoc)); os.replace(tmp, sidx_path)", "        open(tmp, \"w\").write(json.dumps(sdoc)); os.replace(tmp, sidx_path); open(ipath, \"a\").write(\" \")")], ["SR5"]),
]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); a = ap.parse_args()
    py = sys.executable; rows = []
    src0 = open(TOOL, encoding="utf-8").read()
    for mid, desc, reps, must in M:                        # every replacement found exactly once, before any run
        for old, new in reps:
            if src0.count(old) != 1: raise SystemExit(f"{mid}: replacement text found {src0.count(old)} times (must be once): {old[:80]}")
    for mid, desc, reps, must in M:
        t = src0
        for old, new in reps: t = t.replace(old, new)
        mp = os.path.join(GH, "_mut_r137_string_index_repair.py"); open(mp, "w", encoding="utf-8").write(t)
        try: r = subprocess.run([py, "-I", "-B", CHECK, "--work", a.work, "--tool", mp, "--only", *must, "--no-ledger"], capture_output=True, text=True, timeout=1800)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "description": desc, "must_fail_one_of": must, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "tool_sha256": sha(TOOL), "checker_sha256": sha(CHECK), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_r137_string_index_repair_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
