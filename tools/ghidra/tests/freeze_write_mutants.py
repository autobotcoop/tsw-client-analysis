"""Negative controls for tools/ghidra/r137_freeze_write.py (FR7) and r137_freeze_check.py (FR8) (CLAUDE.md "Mutant runs are
records"; HISTORY.md line 1095 (vi) MUTANTS "Freeze record", the FR7 mutant of line 1002 owed since (7b); FR12' and FR15 of line 1203 (ix)
MUTANTS and the mutants of line 1209 (iv); those of FR12-FR14 stand in tests/text_gate_mutants.py):
tests/r137_freeze_write_test.py must FAIL the named case on each; a crash without a failing case is no catch; python -B.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\freeze_write_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_freeze_write_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WRITER = os.path.join(GH, "r137_freeze_write.py"); CHECK = os.path.join(GH, "r137_freeze_check.py"); TEST = os.path.join(GH, "tests", "r137_freeze_write_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("fr7-other-bar-hash", "the writer accepting another bar-list hash (FR7) [Fable, line 1002]",
     [("    if not want or sha(bar_path) != want: raise", "    if False: raise")], ["FR7"], WRITER),
    ("fr8-other-dependents", "an R4 result of another dependents record accepted (FR8) [Fable]",
     [('      ("inputs.dependents_sha256", DEPR), ', "      ")], ["FR8"], CHECK),
    ("fr8-names-none", "a result that names none of the inputs accepted (FR8) [Fable]",
     [("    if not named: raise", "    if False: raise")], ["FR8"], CHECK),
    ("fr9-first-level", "the closure cut after the first level (FR9) [Fable, line 1102]",
     [("            if hits and hits[0] not in seen: todo.append(hits[0])", "            if hits and p in [os.path.abspath(f) for f in files]: seen.add(hits[0])")], ["FR9"], WRITER),
    ("fr9-unparseable-skipped", "an unparseable module skipped (FR9) [Fable, line 1102]",
     [("    except (SyntaxError, UnicodeDecodeError, ValueError) as e: raise FreezeWriteStop(", "    except (SyntaxError, UnicodeDecodeError, ValueError) as e: return set()\n    if False: raise FreezeWriteStop(")],
     ["FR9"], WRITER),
    ("fr10-changed-accepted", "a changed script accepted (FR10) [Fable, line 1102]", [("        if sha(p) != h: raise FreezeHoldStop", "        if False: raise FreezeHoldStop")], ["FR10"], CHECK),
    ("fr10-table-not-checked", "the table file not checked (FR10) [Fable, line 1102]",
     [('    if not os.path.isfile(lp) or sha(lp) != lm.get("sha256"): raise', "    if False: raise")], ["FR10"], CHECK),
    ("fr11-list-left-out", "the list file left out of the record (FR11) [Fable, line 1103]",
     [('            "earlier_files_list": {"file": os.path.basename(earlier_list), "sha256": sha(earlier_list)},\n', "")], ["FR11"], WRITER),
    # FR12' and FR15 (HISTORY.md line 1203 (ix) MUTANTS)
    ("fr12p-false-accepted", "a false requirement accepted (FR12', FR15) [Fable, line 1203]",
     [("        if req[k] is not True: raise FreezeWriteStop(", "        if req[k] is not True and req[k] is not False: raise FreezeWriteStop(")], ["FR15"], WRITER),
    ("fr12p-missing-key-accepted", "a missing requirement key accepted (FR12', FR15) [Fable, line 1203]",
     [("        if k not in req: raise FreezeWriteStop(", "        if k not in req: continue\n        if False: raise FreezeWriteStop(")], ["FR15"], WRITER),
    ("fr12p-inputs-sha", "the inputs' SHA-256 not compared (FR12', FR15) [Fable, line 1203]",
     [('        if sha(p) != str(x.get("sha256")).lower(): raise FreezeWriteStop(', "        if False: raise FreezeWriteStop(")], ["FR15"], WRITER),
    ("fr12p-project-hash-not-formed", "the project content hash not formed (FR12', FR15) [Fable, line 1203]",
     [("    pch = TG.tree_hash(project_dir or TG.S.LIVE)", '    pch = m.get("project_content_hash")')], ["FR15"], WRITER),
    ("fr15-block-changed", "the block changed in the copy (FR15) [Fable, line 1203]",
     [("    return ts, json.loads(json.dumps(td))", '    return ts, {k_: v_ for k_, v_ in td.items() if k_ != "inputs"}')], ["FR15"], WRITER),
    # the sub-cases of HISTORY.md line 1209 (iv)
    ("fr9-missing-listed-skipped", "a listed script that is no file skipped (FR9-m) [Fable, line 1209]",
     [('        if not os.path.isfile(p): raise FreezeWriteStop(f"{p}: not found (FR9)")', "        if not os.path.isfile(p): continue")], ["FR9"], WRITER),
    ("fr15-population-not-listed", "r137_text_population.py left out of the list (FR15-l) [Fable, line 1209]",
     [('FR15_SCRIPTS = ["r137_text_population.py", "r137_string_index_repair.py", "r137_current_text.py"]', 'FR15_SCRIPTS = ["r137_string_index_repair.py", "r137_current_text.py"]')], ["FR15"], WRITER),
    ("fr15-repair-not-listed", "r137_string_index_repair.py left out of the list (FR15-l) [Fable, line 1209]",
     [('FR15_SCRIPTS = ["r137_text_population.py", "r137_string_index_repair.py", "r137_current_text.py"]', 'FR15_SCRIPTS = ["r137_text_population.py", "r137_current_text.py"]')], ["FR15"], WRITER),
    ("fr15-route-not-listed", "r137_current_text.py left out of the list (FR15-l) [Fable, line 1209]",
     [('FR15_SCRIPTS = ["r137_text_population.py", "r137_string_index_repair.py", "r137_current_text.py"]', 'FR15_SCRIPTS = ["r137_text_population.py", "r137_string_index_repair.py"]')], ["FR15"], WRITER),
    ("fr12p-null-accepted", "a requirement taken as held unless it is false (FR12'-n) [Fable, line 1209]",
     [("        if req[k] is not True: raise FreezeWriteStop(", "        if req[k] is False: raise FreezeWriteStop(")], ["FR12'"], WRITER),
    ("fr12p-truthy-accepted", "a requirement taken as held when its value is truthy (FR12'-o) [Fable, line 1209]",
     [("        if req[k] is not True: raise FreezeWriteStop(", "        if not req[k]: raise FreezeWriteStop(")], ["FR12'"], WRITER),
    ("fr12p-missing-input-skipped", "a named file that is not found skipped (FR12'-f) [Fable, line 1209]",
     [('        if not os.path.isfile(p): raise FreezeWriteStop(f"the named file', '        if not os.path.isfile(p): continue\n        if False: raise FreezeWriteStop(f"the named file')], ["FR12'"], WRITER),
]
FLAG = {WRITER: "--writer", CHECK: "--check"}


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
           "writer_sha256": sha(WRITER), "check_sha256": sha(CHECK), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_freeze_write_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
