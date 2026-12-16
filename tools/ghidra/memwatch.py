"""READ_ONLY wrapper: runs one command inside a Windows Job Object with a memory limit (the user's order of 2026-11-16:
"add the wrapper with a 20 GB limit", for the heavy runs of step (5)). The limit counts the committed memory of the
whole process tree (the command, a JVM inside it, decompile.exe and any other child): the kernel refuses allocations
beyond it, and the wrapper ends the job as soon as the job's peak reaches it. Kill-on-close: no child outlives the run
(no orphaned decompiler). The peak is the kernel's PeakJobMemoryUsed (exact; not a sample). Nothing else is changed.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\memwatch.py [--limit-gb 20] [--label X] [--no-ledger] -- <command ...>

Exit code: the command's own, or 97 when the limit stopped it (the line "[MEMWATCH STOP] ..." is printed).
Writes C:\\TSW_Analysis\\Ledger\\memwatch_<UTC>.json: command, label, limit, peak job memory, peak process memory,
processes started, exit code, stopped, seconds."""
import os, sys, json, time, ctypes, hashlib, argparse, datetime, subprocess
from ctypes import wintypes as W

STOP_RC = 97
LEDGER = r"C:\TSW_Analysis\Ledger"
k32 = ctypes.WinDLL("kernel32", use_last_error=True); ntdll = ctypes.WinDLL("ntdll")
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x200; JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
CREATE_SUSPENDED = 0x4


class BASIC(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", W.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", W.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", W.DWORD), ("SchedulingClass", W.DWORD)]


class IOC(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("R", "W", "O", "RB", "WB", "OB")]


class EXT(ctypes.Structure):
    _fields_ = [("Basic", BASIC), ("Io", IOC), ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class ACCT(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64), ("ThisPeriodTotalUserTime", ctypes.c_int64),
                ("ThisPeriodTotalKernelTime", ctypes.c_int64), ("TotalPageFaultCount", W.DWORD), ("TotalProcesses", W.DWORD),
                ("ActiveProcesses", W.DWORD), ("TotalTerminatedProcesses", W.DWORD)]


k32.CreateJobObjectW.restype = W.HANDLE
k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, W.LPCWSTR]
k32.SetInformationJobObject.argtypes = [W.HANDLE, ctypes.c_int, ctypes.c_void_p, W.DWORD]
k32.QueryInformationJobObject.argtypes = [W.HANDLE, ctypes.c_int, ctypes.c_void_p, W.DWORD, ctypes.c_void_p]
k32.AssignProcessToJobObject.argtypes = [W.HANDLE, W.HANDLE]
k32.TerminateJobObject.argtypes = [W.HANDLE, W.UINT]
k32.CloseHandle.argtypes = [W.HANDLE]
ntdll.NtResumeProcess.argtypes = [W.HANDLE]


def _err(what): raise OSError(f"[STOP] memwatch: {what} failed (Windows error {ctypes.get_last_error()})")


def run(cmd, limit_bytes, poll=0.2):
    """Runs cmd (a list) in a job limited to limit_bytes; returns the result dict (also the ledger row)."""
    job = k32.CreateJobObjectW(None, None)
    if not job: _err("CreateJobObject")
    info = EXT(); info.Basic.LimitFlags = JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    info.JobMemoryLimit = limit_bytes
    if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)): _err("SetInformationJobObject")
    t0 = time.time()
    p = subprocess.Popen(cmd, creationflags=CREATE_SUSPENDED)
    if not k32.AssignProcessToJobObject(job, int(p._handle)):
        p.kill(); _err("AssignProcessToJobObject")
    ntdll.NtResumeProcess(int(p._handle))
    q = EXT(); a = ACCT(); stopped = False
    def peek():
        k32.QueryInformationJobObject(job, 9, ctypes.byref(q), ctypes.sizeof(q), None)
        k32.QueryInformationJobObject(job, 1, ctypes.byref(a), ctypes.sizeof(a), None)
    while p.poll() is None:
        peek()
        if q.PeakJobMemoryUsed >= limit_bytes - (64 << 20):
            stopped = True; k32.TerminateJobObject(job, STOP_RC); p.wait(); break
        time.sleep(poll)
    peek()
    if not stopped and q.PeakJobMemoryUsed >= limit_bytes - (64 << 20): stopped = True     # allocation refused at the limit
    rc = STOP_RC if stopped else p.returncode
    k32.CloseHandle(job)                                                                   # kill-on-close: no child outlives the run
    return {"command": cmd, "limit_bytes": limit_bytes, "peak_job_memory_bytes": q.PeakJobMemoryUsed,
            "peak_process_memory_bytes": q.PeakProcessMemoryUsed, "processes_started": a.TotalProcesses,
            "exit_code": rc, "command_exit_code": p.returncode, "stopped": stopped, "seconds": round(time.time() - t0, 1)}


def write_row(row, ledger_dir=LEDGER):
    """Writes row as memwatch_<utc>.json in exclusive-create mode; when that name exists
    (two runs in one second), memwatch_<utc>_2.json, _3, ... Returns the path written."""
    number = 1
    while True:
        suffix = "" if number == 1 else f"_{number}"
        path = os.path.join(ledger_dir, f"memwatch_{row['utc']}{suffix}.json")
        try:
            with open(path, "x", encoding="utf-8") as handle:
                json.dump(row, handle, indent=1)
            return path
        except FileExistsError:
            number += 1


def main():
    argv = sys.argv[1:]
    if "--" not in argv: raise SystemExit("[STOP] memwatch: give the command after --")
    k = argv.index("--"); ap = argparse.ArgumentParser()
    ap.add_argument("--limit-gb", type=float, default=20.0); ap.add_argument("--label", default=""); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args(argv[:k]); cmd = argv[k + 1:]
    if not cmd: raise SystemExit("[STOP] memwatch: no command")
    r = run(cmd, int(a.limit_gb * (1 << 30)))
    r.update(label=a.label, limit_gb=a.limit_gb, wrapper_sha256=hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(),
             utc=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    gb = lambda b: f"{b / (1 << 30):.2f} GB"
    if r["stopped"]: print(f"[MEMWATCH STOP] job memory reached the limit {a.limit_gb} GB (peak {gb(r['peak_job_memory_bytes'])}); every process of the job ended", flush=True)
    print(f"memwatch: peak job memory {gb(r['peak_job_memory_bytes'])} of {a.limit_gb} GB, processes {r['processes_started']}, exit {r['exit_code']}, {r['seconds']} s", flush=True)
    if not a.no_ledger:
        print("ledger:", write_row(r))
    sys.exit(r["exit_code"])


if __name__ == "__main__":
    main()
