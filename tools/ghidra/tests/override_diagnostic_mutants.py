"""Negative controls for tools/ghidra/r137_override_diagnostic.py (CLAUDE.md "Mutant runs are records"; step (7e-3c);
Fable's MUTANTS "Diagnostic" of HISTORY.md line 1080 part (vi)): override_diagnostic_fixture_check.py (tools\\.venv313,
temporary fixture projects, through memwatch.py with the 20 GB limit) must FAIL a named case (`must_fail`, one of) on
each; a crash without a failing case is no catch. Run with python -B (HISTORY.md line 1056).
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\override_diagnostic_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_override_diagnostic_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(GH))
PY = sys.executable; PY313 = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
MOD = os.path.join(GH, "r137_override_diagnostic.py"); CHECK = os.path.join(GH, "override_diagnostic_fixture_check.py")
MW = os.path.join(GH, "memwatch.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
# (id, description [source], replacements, must_fail (one of))
M = [
    ("dg1-only-jump-as-call", "only a jump typed as a call listed (DG1) [Fable]",
     [("            if str(own) == str(proj): continue", "            if not (LG.kind_of(own) == \"jump\" and LG.kind_of(proj) == \"call\"): continue")], ["DG1"]),
    ("dg1-row-decoded-not-compared", "the `row_decoded` of an entry not compared with the approved row (DG1) [Fable]",
     [("        if x[\"row_decoded\"] != want:", "        if False:")], ["DG1"]),
    ("dg1-kind-copy-call-return-nofall", "the kind taken from a copy of `kind_of` that types a call under CALL_RETURN as no fall-through (DG1) [Fable]",
     [("decoded_kind = LG.kind_of(own); project_kind = LG.kind_of(proj)",
       "decoded_kind = LG.kind_of(own); project_kind = (\"nofall\" if proj.isTerminal() else LG.kind_of(proj))")], ["DG1"]),
    ("dg2-appearing-row-left-out", "only the kind of rows already in the approved file changed, a row that appears left out (DG2) [Fable]",
     [("    rows += [list(x[\"row_project\"]) for x in entries if x[\"row_project\"] is not None]",
       "    rows += [list(x[\"row_project\"]) for x in entries if x[\"row_project\"] is not None and x[\"row_decoded\"] is not None]")], ["DG2"]),
    ("dg2-vanishing-row-kept", "a row that vanishes kept (DG2) [Fable]",
     [("    rows = [list(r) for r in approved_rows if (int(r[0]), int(r[1])) not in listed]",
       "    rows = [list(r) for r in approved_rows if (int(r[0]), int(r[1])) not in listed or any(x[\"row_project\"] is None and "
       "(x[\"function\"], x[\"instruction\"]) == (int(r[0]), int(r[1])) for x in entries)]")], ["DG2"]),
    ("dg2-unlisted-row-changed", "a row of an instruction that is not listed changed (DG2) [Fable]",
     [("    rows.sort(key=lambda r: (int(r[0]), int(r[1])))",
       "    rows.sort(key=lambda r: (int(r[0]), int(r[1]))); rows = [r if r[3] != \"jump\" else r[:3] + [\"call\"] + r[4:] for r in rows]")], ["DG2", "DG4"]),
    ("dg3-other-builder-accepted", "a builder of another SHA-256 accepted (DG3) [Fable]",
     [("    if rec.get(\"script_sha256\") != sha(DEP.__file__): raise", "    if False: raise")], ["DG3"]),
    ("dg3-temporary-file-left", "the temporary link file left on disk (DG3) [Fable]",
     [("        shutil.rmtree(tmp, ignore_errors=True)", "        pass")], ["DG3"]),
    ("dg3-record-as-dependents-record", "the record written in the form of a dependents record, artifact `r137_dependents` with the fields at the top (DG3, DG5) [Fable]",
     [("    return {\"artifact\": \"override_typed_diagnostic\", \"DIAGNOSTIC_ONLY\": not_used_lines(),", "    return {**rec2, \"DIAGNOSTIC_ONLY\": not_used_lines(),")], ["DG3", "DG5"]),
    ("dg3-historical-other-entry", "`historical` true for one entry other than 0x9013a0 (DG3) [Fable]",
     [("    historical = len(diff) == 1 and int(diff[0][\"entry\"], 16) == HISTORICAL_ENTRY and diff[0][\"held_by\"] == \"diagnostic\"",
       "    historical = len(diff) == 1 and diff[0][\"held_by\"] == \"diagnostic\"")], ["DG3", "DG4"]),
    ("dg3-historical-approved-only", "`historical` true for 0x9013a0 dependent in the approved record only (DG3) [Fable]",
     [("    historical = len(diff) == 1 and int(diff[0][\"entry\"], 16) == HISTORICAL_ENTRY and diff[0][\"held_by\"] == \"diagnostic\"",
       "    historical = len(diff) == 1 and int(diff[0][\"entry\"], 16) == HISTORICAL_ENTRY")], ["DG3", "DG4"]),
    ("dg4-rows-into-approved-file", "the diagnostic rows written into the approved link file (DG4) [Fable]",
     [("        tp = os.path.join(tmp, \"diagnostic_ghidra_links.json\")", "        tp = ghidra_path")], ["DG4", "DG3"]),
    ("dg4-approved-record-rebuilt-from-diagnostic", "the approved record built again from the diagnostic rows (DG4) [Fable]: the second build written over the approved record",
     [("        rec2 = DEP.build(fl_path, bar_path, tool_path, tp)\n",
       "        rec2 = DEP.build(fl_path, bar_path, tool_path, tp)\n        json.dump(rec2, open(dep_path, \"w\", encoding=\"utf-8\"), indent=1)\n")], ["DG4"]),
]


def main():
    rows = []
    env = dict(os.environ, JAVA_HOME=os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "temurin25-jdk", "current"))
    for mid, desc, reps, must in M:
        mut = open(MOD, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, "_mut_r137_override_diagnostic.py"); open(mp, "w", encoding="utf-8").write(mut)
        try:
            r = subprocess.run([PY, "-I", "-B", MW, "--limit-gb", "20", "--no-ledger", "--", PY313, "-I", "-B", CHECK, "--no-ledger", "--module", mp],
                               capture_output=True, text=True, timeout=1800, cwd=REPO, env=env)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "description": desc, "must_fail_one_of": must, "caught": caught, "failing_cases": fails,
                     "checker_exit": r.returncode, "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(CHECK), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_override_diagnostic_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
