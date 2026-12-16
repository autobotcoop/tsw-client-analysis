"""Negative controls of the reader's route tools/ghidra/r137_current_text.py (RR1-RR6 of HISTORY.md line 1203 (ix) MUTANTS; CLAUDE.md
"Mutant runs are records"): each mutant is one exact text replacement in a copy of the route; the fixture check
tests/r137_current_text_test.py must FAIL the named case; a crash without a failing case is no catch; python -B. The mutant list is
Fable's; the replacement texts are Opus's.
    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\current_text_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_current_text_<UTC>.json; exit 1 if a mutant survives."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTE = os.path.join(GH, "r137_current_text.py"); TEST = os.path.join(GH, "tests", "r137_current_text_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("rr1-hashes-before", "the three hashes not compared before the run (RR1)",
     [("            if res[k] != m.get(mk): raise Stop(", "            if False: raise Stop(")], ["RR1"]),
    ("rr1-strings-index-not-compared", "the string-index hash left out of the hashes compared before the run (RR1-s) [Fable, line 1214]",
     [('        for k, mk in (("index_sha256", "index_sha256"), ("strings_index_sha256", "strings_index_sha256"), ("project_content_hash_before", "project_content_hash")):',
       '        for k, mk in (("index_sha256", "index_sha256"), ("project_content_hash_before", "project_content_hash")):')], ["RR1"]),
    ("rr2-outside-decompiled", "an address outside the class decompiled (RR2)",
     [("        if ad not in klass:                                                                     # RR2: nothing decompiled", "        if False:")], ["RR2"]),
    ("rr3-under-decomp-root", "the text written under the decomp root (RR3)",
     [("        if under(a.text_dir, root) or under(a.text_dir, REPO): raise Refused(", "        if under(a.text_dir, REPO): raise Refused(")], ["RR3"]),
    ("rr4-hash-of-another-text", "the hash formed from another text than the one written (RR4)",
     [("                rec.update(current_decompilation_sha256=sha(tp), text_file=fn)", '                rec.update(current_decompilation_sha256=sha_b(part.encode("utf-8")), text_file=fn)')], ["RR3", "RR4"]),
    ("rr5-code-level-always-true", "`code_level_equal` always true (RR5)", [('                c_eq = row["code_literals_equal"]', "                c_eq = True")], ["RR5"]),
    ("rr5-code-difference-exit-0", "a difference in the code passed with exit code 0 (RR5)",
     [('                if not c_eq: rec["verdict"] = "literal set differs in the code"; rc = 1', '                if not c_eq: rec["verdict"] = "literal set differs in the code"; rc = 0')], ["RR5"]),
    ("rr6-after-not-compared", "the hashes after the run not compared (RR6)",
     [('        if changed: rec["verdict"] = "CHANGED during the run: " + ", ".join(changed); rc = 1', "        if False: pass")], ["RR6"]),
    ("rr4-literal-in-record", "a literal written into the record (RR4, RR7)",
     [("                rec.update(current_decompilation_sha256=sha(tp), text_file=fn)", "                rec.update(current_decompilation_sha256=sha(tp), text_file=fn, lits=sorted(TF.literals(part)))")], ["RR7", "RR4"]),
    ("rr2-external-row-parsed", "the passing over of an external row taken out (RR2-x) [Fable, line 1244]",
     [('                if r.get("status") == "external" and ra.startswith("EXTERNAL:0x") and ra[11:] and all(c in "0123456789abcdefABCDEF" for c in ra[11:]): continue',
       "                pass")], ["RR2-x"]),
    ("rr2-any-nonhex-row-passed", "every row whose address does not parse passed over (RR2-y) [Fable, line 1244]",
     [('                raise Stop("STOP: a row of the rows file has an address that is no hex number and is not an external row (RR2)")', "                continue")], ["RR2-y"]),
    ("rr2-status-not-checked", "the test of the status taken out of the route's row search (RR2-z) [Fable, line 1253]",
     [('                if r.get("status") == "external" and ra.startswith("EXTERNAL:0x")', '                if ra.startswith("EXTERNAL:0x")')], ["RR2-z"]),
]


def main():
    rows = []
    src = open(ROUTE, encoding="utf-8").read()
    for mid, desc, reps, must in M:
        t = src
        for old, new in reps:
            n = t.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            t = t.replace(old, new)
        mp = os.path.join(GH, "_mut_" + os.path.basename(ROUTE)); open(mp, "w", encoding="utf-8", newline="\n").write(t)
        try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", "--route", mp], capture_output=True, text=True, timeout=1800)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "description": desc, "must_fail_one_of": must, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "target": {"r137_current_text.py": sha(ROUTE)}, "checker": {"r137_current_text_test.py": sha(TEST)},
           "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_current_text_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
