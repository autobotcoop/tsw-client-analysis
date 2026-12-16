"""Negative-control mutants of tools\\ghidra\\step9_r116_statement.py (HISTORY.md line 1386 MUTANTS, RF: "the arithmetic not checked; the
kind not read; a zero written for the unformed figure"). Each mutant is a copy of the tool in a temp folder with one replacement (the
original text must occur exactly once); the fixture check tools\\ghidra\\tests\\step9_r116_statement_test.py runs against it with its
result in the temp folder; caught = the check ends with exit code 1 and a FAIL line (a crash without a failing case is no catch).
Control: the tool as it stands passes.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\step9_r116_statement_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_step9_r116_statement_<UTC>.json. Exit 0 when every mutant is caught and the control holds."""
import os, sys, json, shutil, hashlib, datetime, tempfile, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(HERE)
TOOL = os.path.join(GH, "step9_r116_statement.py"); CHECK = os.path.join(HERE, "step9_r116_statement_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
MUTANTS = [
    ("rf-arithmetic-not-checked", "        if f[\"credited\"] != f[\"raw\"] - nb - nd: raise Stop", "        if False: raise Stop"),
    ("rf-kind-not-read", "        if f.get(\"figure_kind\") != \"function_level_derived\": raise Stop", "        if False: raise Stop"),
    ("rf-zero-written", "    return {\"figure\": FIGURE, \"status\": STATUS, \"block\": block, \"ruling_lines\": f\"{a}-{b}\"}",
     "    return {\"figure\": FIGURE, \"status\": STATUS, \"block\": block, \"ruling_lines\": f\"{a}-{b}\", \"value\": 0}"),
]


def run_check(tool, tmp):
    rd = os.path.join(tmp, "result"); os.makedirs(rd, exist_ok=True)
    p = subprocess.run([sys.executable, "-I", "-B", CHECK, "--tool", tool, "--result-dir", rd], capture_output=True, text=True, timeout=600)
    out = p.stdout + p.stderr
    return p.returncode, [l[5:].strip() for l in out.splitlines() if l.startswith("FAIL ")]


def main():
    src = open(TOOL, encoding="utf-8").read(); rows = []; tmp = tempfile.mkdtemp(prefix="rfmut_")
    try:
        rc, fails = run_check(TOOL, os.path.join(tmp, "control")); control = {"exit": rc, "fails": fails, "ok": rc == 0 and not fails}
        for name, old, new in MUTANTS:
            n = src.count(old)
            if n != 1: rows.append({"mutant": name, "applied": False, "occurrences": n, "caught": False}); continue
            md = os.path.join(tmp, name); os.makedirs(md); mp = os.path.join(md, "step9_r116_statement.py")
            open(mp, "w", encoding="utf-8").write(src.replace(old, new))
            rc, fails = run_check(mp, md)
            rows.append({"mutant": name, "basis": "Fable", "applied": True, "exit": rc, "failing_cases": fails, "caught": rc == 1 and bool(fails)})
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    caught = sum(r["caught"] for r in rows); ok = caught == len(rows) and control["ok"]
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_step9_r116_statement_{utc}.json")
    json.dump({"artifact": "mutants_step9_r116_statement", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "tool_sha256": sha(TOOL),
               "fixture_check_sha256": sha(CHECK), "control": control, "mutants": rows, "caught": caught, "total": len(rows),
               "verdict": "pass" if ok else "FAIL"}, open(out, "x", encoding="utf-8"), indent=1)
    print(f"control: {'OK' if control['ok'] else 'FAIL'} {control['fails']}")
    for r in rows: print(f"{r['mutant']}: {'caught' if r['caught'] else 'SURVIVED'} {r.get('failing_cases', r.get('occurrences'))}")
    print(f"{caught} / {len(rows)} caught"); print(out, sha(out)[:8]); sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
