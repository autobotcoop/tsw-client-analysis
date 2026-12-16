"""Negative controls for tools/ghidra/memwatch.py (CLAUDE.md "Mutant runs are records"; opus-derived tool cases): each
mutant is a copy of the wrapper with one planted defect; memwatch_test.py must FAIL on it with a failing case.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\memwatch_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_memwatch_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(GH, "memwatch.py"); TEST = os.path.join(GH, "tests", "memwatch_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("not-assigned", "the command not put into the job (no limit at all) (MW2, MW3)",
     [("    if not k32.AssignProcessToJobObject(job, int(p._handle)):\n        p.kill(); _err(\"AssignProcessToJobObject\")\n", "")]),
    ("no-kill-on-close", "kill-on-close not set: children outlive a killed wrapper (MW7)",
     [("JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", "JOB_OBJECT_LIMIT_JOB_MEMORY")]),
    ("kill-command-only", "at the stop only the command is killed, not the job (MW5)",
     [("stopped = True; k32.TerminateJobObject(job, STOP_RC); p.wait(); break", "stopped = True; p.kill(); p.wait(); k32.CloseHandle(job) if False else None; break"),
      ("JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", "JOB_OBJECT_LIMIT_JOB_MEMORY")]),
    ("exit-code-lost", "the command's exit code not passed through (MW4)",
     [("    rc = STOP_RC if stopped else p.returncode\n", "    rc = STOP_RC if stopped else 0\n")]),
    ("stop-not-detected", "a run ended at the limit not reported as stopped (MW2, MW3)",
     [("    if not stopped and q.PeakJobMemoryUsed >= limit_bytes - (64 << 20): stopped = True     # allocation refused at the limit\n", ""),
      ("        if q.PeakJobMemoryUsed >= limit_bytes - (64 << 20):\n            stopped = True;", "        if False:\n            stopped = True;")]),
    ("no-limit-set", "the job memory limit not set (MW2 peak)",
     [("    info.JobMemoryLimit = limit_bytes\n", "")]),
    ("field-dropped", "a ledger field dropped (MW6)",
     [('"processes_started": a.TotalProcesses,\n            ', "")]),
    ("overwrite-same-second", "a second row of the same second writes over the first (MW8)",
     [('with open(path, "x", encoding="utf-8")', 'with open(path, "w", encoding="utf-8")')]),
]


def main():
    rows = []
    for mid, desc, reps in M:
        mut = open(MOD, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, "_mut_memwatch.py"); open(mp, "w", encoding="utf-8").write(mut)
        try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", "--module", mp], capture_output=True, text=True, timeout=900)
        finally: os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"id": mid, "description": desc, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_memwatch_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
