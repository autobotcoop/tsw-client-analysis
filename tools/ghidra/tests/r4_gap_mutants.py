"""Negative controls for tools/ghidra/r4_gap.py in the ruled form and the case lookup tests/case_lookup.py (CLAUDE.md
"Mutant runs are records"; step (7e-1)): the gap mutants of HISTORY.md line 1049 part (vi) MUTANTS (their brackets
(G1)-(G8) name the cases GP1-GP8: HISTORY.md line 1069 (iv)) and the lookup mutant of line 1069 (vi). Each mutant is run
on its own; tests/r4_gap_test.py must FAIL on it, with the case named (`must_fail`, a list of which one suffices) among
the failing ones; a crash without a failing case is no catch. The test runs with python -B (HISTORY.md line 1056).
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r4_gap_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_r4_gap_<UTC>.json ({"caught", "total", "mutants": [...]})."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GAP = os.path.join(GH, "r4_gap.py"); LOOK = os.path.join(GH, "tests", "case_lookup.py"); TEST = os.path.join(GH, "tests", "r4_gap_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
# (id, id of line 1049 / 1069, description [source], replacements, must_fail (one of), target path)
M = [
    ("gp1-target-in-other-body-in-gap", "G1", "a target in another function's body between the ranges taken as a target in the gap (GP1) [Fable]",
     [("            runj = [sorted(jumpers_in(jidx, s, e)) for s, e in own]", "            runj = [sorted(jumpers_in(jidx, lo, hi)) for s, e in own]")], ["GP1"], GAP),
    ("gp1-skipped-interval-no-swept-bytes", "G1", "an interval the sweep skips given no swept bytes (GP1) [Fable]",
     [("            q = sorted(set().union(*map(set, runj))) if runj else []",
       "            q = [] if any(lo < e and s <= hi for s, e in ctx[\"data\"]) else (sorted(set().union(*map(set, runj))) if runj else [])")], ["GP1"], GAP),
    ("gp3-one-jumper-bars-whole-gap", "G3", "one barred jumping function barring every transfer of the gap (GP3) [Fable]",
     [("\"jumping_function_into_own_run\": rj},", "\"jumping_function_into_own_run\": q},")], ["GP3"], GAP),
    ("gp3-run-is-whole-gap", "G3", "the run of an element taken as the whole gap (GP3) [Fable]",
     [("\"jumping_function_into_own_run\": rj},", "\"jumping_function_into_own_run\": sorted(jumpers_in(jidx, lo, hi))},")], ["GP3", "GP4"], GAP),
    ("gp4-target-function-left-out", "G4", "the target's function left out (GP4) [Fable]",
     [("t = i.target; cls, tf = target_of(owners, f, t)", "t = i.target; cls, tf = target_of(owners, f, t); tf = []")], ["GP4"], GAP),
    ("gp4-no-body-to-own-function", "G4", "a target in no body associated with the gap's own function (GP4) [Fable]",
     [("    if f in ow: return \"own_function_body\", []", "    if f in ow or not ow: return \"own_function_body\", [f]")], ["GP4"], GAP),
    ("gp4-shared-range-own", "G4", "a target in a shared range classed own_function_body (GP4) [Fable]",
     [("    others = sorted(ow - {f})", "    others = sorted(ow - {f}) if f not in ow else []")], ["GP4"], GAP),
    ("gp5-target-function-bars-other-transfers", "G5", "the target's function barring the interval or another transfer (GP5) [Fable]",
     [("            runj = [sorted(jumpers_in(jidx, s, e)) for s, e in own]", "            gap_t = []\n            runj = [sorted(jumpers_in(jidx, s, e)) for s, e in own]"),
      ("t = i.target; cls, tf = target_of(owners, f, t)", "t = i.target; cls, tf = target_of(owners, f, t); gap_t.extend(tf)"),
      ("\"target_function\": tf,", "\"target_function\": sorted(set(tf) | set(gap_t)),")], ["GP5", "GP4"], GAP),
    ("gp5-reason-sets-not-adding-up-accepted", "G5", "reason sets that do not add up accepted (GP5) [Fable]",
     [("        raise R.FigureError(f\"{n}: the reason sets do not add up to the barred elements (GP2 / GP5)\")", "        pass")], ["GP5"], GAP),
    ("gp6-run-with-barred-member-not-barred", "G6", "a run with a barred member not barred (GP6) [Fable]",
     [("members[lst[k][2]] |= set(e[\"functions\"])", "members[lst[k][2]] |= {f}")], ["GP6"], GAP),
    ("gp7-option-a-jumping-function-accepted", "G7", "a jumping function of option (a) in the result accepted (GP7) [Fable]",
     [("    if \"side_table\" in res or \"jumping_functions\" in res:", "    if False:")], ["GP7"], GAP),
    ("gp7-no-definitions-accepted", "G7", "a result without `definitions` accepted (GP7) [Fable]",
     [("    if not isinstance(d, dict) or not str(d.get(\"sha256\", \"\")).startswith(DEF_PIN) or not d.get(\"text\"):", "    if False:")], ["GP7"], GAP),
    ("gp8-rows-file-changed", "G8", "a rows file changed (GP8) [Fable]",
     [("    sw = json.load(open(sw_rows)); apx = json.load(open(ap_rows))",
       "    json.dump(json.load(open(sw_rows)), open(sw_rows, \"w\"), indent=1)\n    sw = json.load(open(sw_rows)); apx = json.load(open(ap_rows))")], ["GP8"], GAP),
    # ---- step (7e-3a): Fable's list, HISTORY.md line 1079 (vi) MUTANTS "Gap" (GP10, GP11)
    ("gp10-instruction-start-always-true", "GP10", "`target_instruction_start` true for every target (GP10) [Fable]",
     [("\"target_instruction_start\": {hx(k): t in ins_starts(k) for k in tf}}", "\"target_instruction_start\": {hx(k): True for k in tf}}")], ["GP10"], GAP),
    ("gp10-own-range-from-class", "GP10", "`target_in_own_range` taken from the class (GP10) [Fable]",
     [("{\"target_in_own_range\": any(x <= t <= y for x, y in r),", "{\"target_in_own_range\": cls == \"own_function_body\",")], ["GP10"], GAP),
    ("gp11-no-recomputation-accepted", "GP11", "a result without `required_recomputation` accepted (GP11) [Fable]",
     [("    if not isinstance(rr, dict) or not str(rr.get(\"sha256\", \"\")).startswith(DEF_PIN) or not rr.get(\"text\"):", "    if False:")], ["GP11"], GAP),
    ("idl-lookup-by-id-alone", "IDL3", "the lookup by id alone in the house pattern (a list per id, live unless any case with the id carries "
     "`superseded_by`, the first case taken) in place of the lookup of IDL1 (IDL3) [Fable, line 1069 (vi)]",
     [("    inv = {v: k for k, v in ID_MAP.items()}\n    out = {}\n    for i in ids:",
       "    byid = {}\n    for c in exp[\"cases\"]: byid.setdefault(c.get(\"id\"), []).append(c)\n    out = {}\n    for i in ids:\n"
       "        if not byid.get(i) or any(c.get(\"superseded_by\") for c in byid[i]): raise LookupError(f\"{i}: not live\")\n"
       "        out[i] = byid[i][0]\n    return out\n    inv = {}\n    for i in ids:")], ["IDL3", "IDL5"], LOOK),
]
FLAG = {GAP: "--gap-module", LOOK: "--lookup-module"}


def main():
    rows = []
    for mid, ref, desc, reps, must, tg in M:
        tgt, flag = tg, FLAG[tg]
        mut = open(tgt, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(os.path.dirname(tgt), "_mut_" + os.path.basename(tgt)); open(mp, "w", encoding="utf-8").write(mut)
        try:
            r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", flag, mp], capture_output=True, text=True, timeout=900)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "id_in_ruling_text": ref, "description": desc, "must_fail_one_of": must, "caught": caught,
                     "failing_cases": fails, "checker_exit": r.returncode, "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(GAP), "lookup_sha256": sha(LOOK), "checker_sha256": sha(TEST), "mutants": rows,
           "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_r4_gap_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
