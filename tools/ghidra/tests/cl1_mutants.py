"""Negative control of CL1 (HISTORY.md line 1002 (vi) MUTANTS "Runner": "a runner deleting in `descriptions` (CL1)";
step 7b; CLAUDE.md "Mutant runs are records"). The planted defect is in the runner itself: a copy of
tests\\body_repair_mutants.py that deletes a file in the folder whose listing it guards. The copy runs with that folder
redirected to a new temporary folder holding one probe file (never the real descriptions folder) and one cheap planner
mutant (--only r57-p-start); it must stop with the CL1 listing message (caught). The unchanged runner on the same
temporary folder is the control: it must not stop for CL1. Needs the body-repair fixture work folder (--work).
    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\tests\\cl1_mutants.py --work C:\\TSW_Analysis\\next_batch\\br6_fixture_work
Writes C:\\TSW_Analysis\\Ledger\\mutants_cl1_<UTC>.json."""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, subprocess
T = os.path.dirname(os.path.abspath(__file__)); RUNNER = os.path.join(T, "body_repair_mutants.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
PLANT = ("    desc0 = listing()\n", "    desc0 = listing()\n    for _f in os.listdir(a.desc): os.remove(os.path.join(a.desc, _f))   # planted: a deletion in the guarded folder\n")
MSG = "the descriptions folder changed during the run (CL1)"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); a = ap.parse_args()
    src = open(RUNNER, encoding="utf-8").read()
    if src.count(PLANT[0]) != 1: raise SystemExit("[STOP] the planted line's anchor is not found once")
    rows = []
    for mid, text in (("control-unchanged-runner", src), ("cl1-runner-deletes", src.replace(*PLANT))):
        tmp = tempfile.mkdtemp(prefix="cl1_desc_"); open(os.path.join(tmp, "probe.json"), "w").write("{}")
        mp = os.path.join(T, "_mut_body_repair_mutants.py"); open(mp, "w", encoding="utf-8").write(text)
        try:
            r = subprocess.run([sys.executable, "-I", "-B", mp, "--work", a.work, "--only", "r57-p-start", "--desc", tmp], capture_output=True, text=True, timeout=3600)
        finally:
            os.remove(mp); shutil.rmtree(tmp, ignore_errors=True)
        out = r.stdout + r.stderr
        stopped = r.returncode != 0 and MSG in out
        ok = stopped if mid != "control-unchanged-runner" else (MSG not in out)
        rows.append({"id": mid, "ok": ok, "stopped_for_cl1": stopped, "exit": r.returncode, "tail": out.strip().splitlines()[-2:]})
        print(("caught  " if mid != "control-unchanged-runner" and ok else "OK      " if ok else "SURVIVED" if mid != "control-unchanged-runner" else "FAIL    "), mid, "|", rows[-1]["tail"])
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "body_repair_mutants_sha256": sha(RUNNER), "mutants": [x for x in rows if x["id"] != "control-unchanged-runner"],
           "control": next(x for x in rows if x["id"] == "control-unchanged-runner"),
           "caught": sum(x["ok"] for x in rows if x["id"] != "control-unchanged-runner"), "total": 1}
    p = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_cl1_{res['utc']}.json"); json.dump(res, open(p, "x"), indent=1)
    print("ledger:", p); print(f"{res['caught']} / {res['total']} caught; control {'OK' if res['control']['ok'] else 'FAIL'}")
    sys.exit(0 if res["caught"] == res["total"] and res["control"]["ok"] else 1)


if __name__ == "__main__":
    main()
