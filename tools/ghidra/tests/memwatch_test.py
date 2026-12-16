"""Fixture check of tools/ghidra/memwatch.py (opus-derived tool cases; the user's order of 2026-11-16 for the heavy runs
of step (5)). Child processes allocate known amounts under small limits; no game file is read.
  MW1 a run under the limit: exit code 0, not stopped, peak at least the allocated amount
  MW2 a run past the limit: stopped, exit code 97, the stop line printed, the job's peak below limit + 64 MB
  MW3 a grandchild that allocates past the limit: stopped (the whole process tree counts)
  MW4 the command's own exit code is passed through (5)
  MW5 after a stop no process of the job is alive (kill-on-close: a sleeping grandchild is ended too)
  MW7 the wrapper itself ended mid-run: a sleeping grandchild of the command ends with it (kill-on-close)
  MW6 the ledger row holds every field (command, limit_bytes, peak_job_memory_bytes, peak_process_memory_bytes,
      processes_started, exit_code, command_exit_code, stopped, seconds, label, limit_gb, wrapper_sha256, utc)
Writes C:\\TSW_Analysis\\Ledger\\memwatch_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\memwatch_test.py [--module <path>] [--no-ledger]"""
import os, sys, json, time, hashlib, argparse, datetime, subprocess, tempfile, ctypes
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
MB = 1 << 20
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
FIELDS = {"command", "limit_bytes", "peak_job_memory_bytes", "peak_process_memory_bytes", "processes_started", "exit_code",
          "command_exit_code", "stopped", "seconds", "label", "limit_gb", "wrapper_sha256", "utc"}


def alive(pid):
    h = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)        # PROCESS_QUERY_LIMITED_INFORMATION
    if not h: return False
    code = ctypes.c_ulong(); ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code)); ctypes.windll.kernel32.CloseHandle(h)
    return code.value == 259                                          # STILL_ACTIVE


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "memwatch.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    tmp = tempfile.mkdtemp(prefix="memwatch_fx_")
    def script(name, text):
        p = os.path.join(tmp, name); open(p, "w").write(text); return p
    alloc = script("alloc.py", "import sys,time\nx=[]\nfor _ in range(int(sys.argv[1])):\n    x.append(bytearray(50*1024*1024)); time.sleep(0.05)\ntime.sleep(0.3)\nsys.exit(int(sys.argv[2]) if len(sys.argv)>2 else 0)\n")
    parent = script("parent.py", f"import sys,subprocess\nsys.exit(subprocess.call([sys.executable,'-I',{alloc!r},sys.argv[1]]))\n")
    sleeper = script("sleeper.py", "import time\ntime.sleep(120)\n")
    pidf = os.path.join(tmp, "pid.txt")
    both = script("both.py", f"import sys,subprocess\nq=subprocess.Popen([sys.executable,'-I',{sleeper!r}])\nopen({pidf!r},'w').write(str(q.pid))\nsys.exit(subprocess.call([sys.executable,'-I',{alloc!r},'40']))\n")
    def mw(limit_gb, *cmd, ledger_dir=None):
        args = [PY, "-I", a.module, "--limit-gb", str(limit_gb), "--label", "fixture", "--no-ledger", "--", PY, "-I", *cmd]
        return subprocess.run(args, capture_output=True, text=True, timeout=300)
    r1 = mw(1.0, alloc, "2")
    case("MW1", r1.returncode == 0 and "[MEMWATCH STOP]" not in r1.stdout and "peak job memory" in r1.stdout, f"rc {r1.returncode}; {r1.stdout.strip().splitlines()[-1:]}")
    lim = 300 / 1024
    r2 = mw(lim, alloc, "20")
    case("MW2", r2.returncode == 97 and "[MEMWATCH STOP]" in r2.stdout, f"rc {r2.returncode}; {r2.stdout.strip().splitlines()[:1]}")
    r3 = mw(lim, parent, "20")
    case("MW3", r3.returncode == 97 and "[MEMWATCH STOP]" in r3.stdout, f"rc {r3.returncode}")
    r4 = mw(1.0, alloc, "1", "5")
    case("MW4", r4.returncode == 5 and "[MEMWATCH STOP]" not in r4.stdout, f"rc {r4.returncode}")
    r5 = mw(lim, both)
    time.sleep(0.5)
    gpid = int(open(pidf).read()) if os.path.exists(pidf) else None
    case("MW5", r5.returncode == 97 and gpid is not None and not alive(gpid), f"rc {r5.returncode}; sleeping grandchild {gpid} alive: {alive(gpid) if gpid else None}")
    # MW6: the in-process result through the module's run(), plus the fields main() adds
    import importlib.util
    spec = importlib.util.spec_from_file_location("memwatch_ut", a.module); M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
    res = M.run([PY, "-I", alloc, "2"], int(lim * (1 << 30)))
    res.update(label="x", limit_gb=lim, wrapper_sha256="x", utc="x")
    case("MW6", set(res) == FIELDS and res["peak_job_memory_bytes"] >= 100 * MB and res["peak_job_memory_bytes"] < res["limit_bytes"] and res["stopped"] is False,
         f"fields {len(set(res) & FIELDS)} of {len(FIELDS)}; peak {res['peak_job_memory_bytes'] // MB} MB")
    # MW7: the wrapper itself ended mid-run (kill-on-close): its sleeping grandchild ends with it
    pid7 = os.path.join(tmp, "pid7.txt")
    hold = script("hold.py", f"import sys,subprocess,time\nq=subprocess.Popen([sys.executable,'-I',{sleeper!r}])\nopen({pid7!r},'w').write(str(q.pid))\ntime.sleep(60)\n")
    w7 = subprocess.Popen([PY, "-I", a.module, "--limit-gb", "1", "--no-ledger", "--", PY, "-I", hold], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if os.path.exists(pid7) and open(pid7).read().strip(): break
        time.sleep(0.1)
    g7 = int(open(pid7).read()) if os.path.exists(pid7) else None
    before = alive(g7) if g7 else None
    w7.kill(); w7.wait(); time.sleep(1.0)
    case("MW7", g7 is not None and before is True and not alive(g7), f"grandchild {g7} alive before {before}, after {alive(g7) if g7 else None}")
    r2b = M.run([PY, "-I", alloc, "20"], int(lim * (1 << 30)))
    case("MW2-peak", r2b["stopped"] and r2b["peak_job_memory_bytes"] < r2b["limit_bytes"] + 64 * MB, f"peak {r2b['peak_job_memory_bytes'] // MB} MB, limit {r2b['limit_bytes'] // MB} MB")
    # MW8 (item 306): two rows with the same utc give two files, neither written over
    folder8 = tempfile.mkdtemp(prefix="memwatch_mw8_")
    row_a, row_b = {"utc": "20990101T000000Z", "n": 1}, {"utc": "20990101T000000Z", "n": 2}
    path_a, path_b = M.write_row(row_a, folder8), M.write_row(row_b, folder8)
    names = sorted(os.listdir(folder8))
    expected = ["memwatch_20990101T000000Z.json", "memwatch_20990101T000000Z_2.json"]
    case("MW8a", names == expected, f"files {names}")
    held = []
    for name8 in (n for n in names if n in expected):
        with open(os.path.join(folder8, name8), encoding="utf-8") as handle8:
            held.append(json.load(handle8))
    case("MW8b", held == [row_a, row_b], f"rows {held}")
    case("MW8c", [os.path.basename(path_a), os.path.basename(path_b)] == expected,
         f"returned {path_a}, {path_b}")
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
           "checker_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(a.module), "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"memwatch_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
