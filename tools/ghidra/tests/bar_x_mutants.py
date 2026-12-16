"""Negative controls for AMENDMENT X-1 (HISTORY.md line 257, "Mutants for X"; CLAUDE.md "Mutant runs are records").
Each mutant is a copy of tools/ghidra/describe_functions.py with one planted defect, run through
tests/r137_bar_x_test.py --new-module <copy> --reuse-old <work folder> --no-ledger (the pre-change export of that work
folder is reused; the changed tool is run again for each mutant); a mutant is caught when the check exits non-zero.
Every replacement must match exactly once. Writes C:\\TSW_Analysis\\Ledger\\mutants_bar_x_<UTC>.json.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\bar_x_mutants.py --work <x_fixture folder>"""
import os, sys, json, hashlib, tempfile, datetime, subprocess, argparse, shutil
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(GH)); PY = os.path.join(REPO, "tools", ".venv", "Scripts", "python.exe")
DFN = os.path.join(GH, "describe_functions.py"); CHECK = os.path.join(GH, "tests", "r137_bar_x_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
WRITE = '            if r["function"] in members: r["review_sample_member"] = True\n'
POOL = '        pool = [r for r in recs if r.get("lead") == kind and int(r["function"], 16) not in barred]\n'
M = [
    ("x-barred-dropped", "the barred record dropped from the export file (X2)",
     [(WRITE, '            if int(r["function"], 16) in bar.addresses: continue\n' + WRITE)]),
    ("x-barred-field", "a field added to the barred record (X2)",
     [(WRITE, '            if int(r["function"], 16) in bar.addresses: r["barred"] = True\n' + WRITE)]),
    ("x-coverage-unbarred", "coverage.records counted without the barred records (X4)",
     [('"records": len(recs),', '"records": len([r for r in recs if int(r["function"], 16) not in bar.addresses]),')]),
    ("x-pick-share-first", "review_pick taking the share first and removing barred members afterwards (X8)",
     [(POOL, '        pool = [r for r in recs if r.get("lead") == kind]\n'),
      ('        pick += pool[:max(1, sample // len(REVIEW_KINDS))]',
       '        pick += [r for r in pool[:max(1, sample // len(REVIEW_KINDS))] if int(r["function"], 16) not in barred]')]),
    ("x-pick-other-order", "review_pick ordering by another key than the old tool (X9)",
     [('hashlib.sha256((review_id + r["function"]).encode())', 'hashlib.sha256((r["function"] + review_id).encode())')]),
]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); a = ap.parse_args()
    src = open(DFN, encoding="utf-8", newline="").read(); rows = []
    for mid, desc, reps in M:
        mut = src
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement found {n} times: {old[:70]}")
            mut = mut.replace(old, new)
        d = tempfile.mkdtemp(prefix="xmut_"); mp = os.path.join(d, "describe_functions.py")
        open(mp, "w", encoding="utf-8", newline="").write(mut)
        try:
            r = subprocess.run([PY, "-I", "-B", CHECK, "--new-module", mp, "--reuse-old", a.work, "--no-ledger"], capture_output=True, text=True)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        fails = [l.split(" ")[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        rows.append({"id": mid, "description": desc, "caught": r.returncode != 0, "failing_cases": fails, "exit": r.returncode})
        print(("caught  " if r.returncode else "SURVIVED"), mid, "-", desc, "|", ", ".join(fails) or (r.stderr.strip().splitlines() or [""])[-1][:100], flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "describe_functions_sha256": sha(DFN), "check_sha256": sha(CHECK), "work": a.work, "mutants": rows,
           "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_bar_x_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print(f"{res['caught']} / {res['total']} caught; ledger: {out}"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
