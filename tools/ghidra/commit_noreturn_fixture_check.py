"""READ_ONLY with respect to the game project (never opened): fixture check of commit_noreturn_fix.py against the
committer cases of tools/ghidra/noreturn_fix_expected.json (r58 C1-C9, r59 C10-C14; Fable's case tables, verbatim).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_noreturn_fixture_check.py --work <folder of noreturn_fixture_check.py>
        [--committer <path>]

Uses the fixture and the plans written by noreturn_fixture_check.py into the same work folder (plans of P1, P3, P8;
P2, P4, P7 for C3). Every committer run works on a FRESH COPY of the fixture project (folder runs\\<case>\\project) with
its own snapshot copy (runs\\<case>\\snapshot), so no case sees another's changes. Where a case needs a changed
project (C4 continuation function removed; C5 an override already NONE; C12 the named override NONE, or an instruction
disassembled behind the named call; C9 a snapshot that differs), the copy is changed with pyghidra before the run and
the snapshot is copied afterwards (C9: the snapshot is changed instead). Edited plans (C3 second part, C14) are written
next to the copy with their own SHA-256. A --commit run gets a snapshot record, committed in
a repository of the work folder (HISTORY.md 2232); C17 goes without one. A refusal
counts only with the ground that the case is about (item 434, PC12). Exit 0 only if every
case matches. Writes
C:\\TSW_Analysis\\Ledger\\commit_noreturn_fixture_<UTC>.json."""
import os, sys, json, glob, shutil, hashlib, argparse, datetime, subprocess
GH = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(GH))
EXPECTED = os.path.join(GH, "noreturn_fix_expected.json")
PY = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
LEDGER = r"C:\TSW_Analysis\Ledger"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
B1, B8 = 0x401100, 0x401800                      # scenario bases of P1 and P8 (noreturn_fixture_check.py)


def plan_of(work, case):
    return sorted(glob.glob(os.path.join(work, "plans", case, "noreturn_fix_plan_*.json")))[-1]


def edited_plan(src, dst, change):
    p = json.load(open(src, encoding="utf-8")); change(p); json.dump(p, open(dst, "w", encoding="utf-8"), indent=1); return dst


_started = []


def alter(project_dir, fn):
    """open a fixture copy for update, apply fn(prog, A, fm, listing), save"""
    import pyghidra
    if not _started: pyghidra.start(install_dir=GHIDRA); _started.append(1)
    from ghidra.base.project import GhidraProject
    proj = GhidraProject.openProject(project_dir, "repair_fixture", False)
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), False)
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda v: sp.getAddress(v)
        tx = prog.startTransaction("fixture alteration")
        try: fn(prog, A, prog.getFunctionManager(), prog.getListing())
        finally: prog.endTransaction(tx, True)
        proj.save(prog); proj.close(prog)
    finally:
        proj.close()


def recorded(committer, folder, plan, baseline, name):
    """Commit a snapshot record for one run in a repository of its own; the options."""
    repo = os.path.join(folder, "repo"); os.makedirs(repo)
    git = ["git", "-C", repo, "-c", "user.name=fixture",
           "-c", "user.email=fixture@example.invalid"]
    quiet = {"check": True, "capture_output": True}
    subprocess.run([*git, "init", "-q"], **quiet)
    run_id = f"fixture-{os.path.basename(folder)}"
    subprocess.run([PY, "-I", os.path.join(GH, "write_snapshot_record.py"), "pre",
                    "--repo", repo, "--program-name", "fixture.exe", "--baseline-sha256",
                    baseline, "--snapshot", os.path.join(folder, "snapshot"), "--project",
                    os.path.join(folder, "project"), "--plan", plan, "--run-id", run_id,
                    "--committer", committer, "--committer-name", name], **quiet)
    subprocess.run([*git, "add", "."], **quiet)
    subprocess.run([*git, "commit", "-q", "-m", "record"], **quiet)
    return ["--commit", "--run-id", run_id, "--repo", repo]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True)
    ap.add_argument("--committer", default=os.path.join(GH, "commit_noreturn_fix.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    exp = {c["id"]: c for c in json.load(open(EXPECTED, encoding="utf-8"))["cases"] if not c.get("superseded_by")}
    fx = os.path.join(a.work, "fixture", "project")
    man = json.load(open(os.path.join(a.work, "fixture", "manifest.json"), encoding="utf-8"))
    rows, allok = [], True

    def run(tag, plan, *, commit=False, record=True, hook=None, before=None, snap_alter=None,
    plan_sha=None):
        d = os.path.join(a.work, "runs", tag)
        if os.path.isdir(d): shutil.rmtree(d)
        shutil.copytree(fx, os.path.join(d, "project"))
        if before: alter(os.path.join(d, "project"), before)
        shutil.copytree(os.path.join(d, "project"), os.path.join(d, "snapshot"))
        if snap_alter: snap_alter(os.path.join(d, "snapshot"))
        args = [PY, "-I", a.committer, "--plan", plan, "--plan-sha256", plan_sha or sha(plan), "--baseline-sha256", man["exe_sha256"],
                "--snapshot", os.path.join(d, "snapshot"), "--project", os.path.join(d, "project"), "--project-name", "repair_fixture",
                "--log-dir", os.path.join(d, "log")]
        if commit:
            args += (recorded(a.committer, d, plan, man["exe_sha256"],
                              "tools/ghidra/commit_noreturn_fix.py") if record
                     else ["--commit"])
        if hook: args += ["--test-hook", hook]
        r = subprocess.run(args, capture_output=True, text=True)
        logs = sorted(glob.glob(os.path.join(d, "log", "noreturn_fix_log_*.json")))
        return {"rc": r.returncode, "out": r.stdout[-600:], "err": r.stderr[-400:], "log": json.load(open(logs[-1], encoding="utf-8")) if logs else None}

    def refused(r, *grounds):
        """Refused without a log, on one of the grounds that the case is about."""
        return r["rc"] == 2 and r["log"] is None and any(g in r["out"] for g in grounds)
    planned = ("is not actionable",)
    def clean_rehearsal(r): return r["rc"] == 0 and r["log"]["checks_inside_checkpoint"].get("all") and not r["log"]["saved"] and r["log"]["project_unchanged"]
    def saved_ok(r): return r["rc"] == 0 and r["log"]["saved"] and r["log"]["reopen_verification"] and r["log"]["reopen_verification"].get("all")
    def failed_nothing_saved(r): return r["rc"] == 1 and r["log"] and r["log"]["failure"] and not r["log"]["saved"] and r["log"]["project_unchanged"]

    p1, p8 = plan_of(a.work, "P1"), plan_of(a.work, "P8")
    ed = os.path.join(a.work, "edited"); os.makedirs(ed, exist_ok=True)
    results = {}
    results["C1"] = (lambda r: (clean_rehearsal(r), r))(run("C1", p1))
    results["C2"] = (lambda r: (saved_ok(r), r))(run("C2", p1, commit=True))
    c3 = [run(f"C3_{c}", plan_of(a.work, c)) for c in ("P2", "P3", "P4", "P7")]
    c3e = edited_plan(plan_of(a.work, "P3"), os.path.join(ed, "C3_P3_as_reset.json"), lambda p: p.__setitem__("action", "CLEAR_NO_RETURN_AND_RESET_OVERRIDES"))
    c3.append(run("C3_edited", c3e))
    results["C3"] = (all(refused(r, *planned) for r in c3[:-1])
                     and refused(c3[-1], "is not in the safe state",
                                 "an exception is only valid"), c3)
    results["C4"] = (lambda r: (refused(r, "is now"), r))(run("C4", p1, before=lambda prog,
    A, fm, l: fm.removeFunction(A(B1 + 0x35))))
    from_nf = lambda addr: (lambda prog, A, fm, l: l.getInstructionAt(A(addr)).setFlowOverride(__import__("ghidra.program.model.listing", fromlist=["FlowOverride"]).FlowOverride.NONE))
    results["C5"] = (lambda r: (refused(r, "is now"), r))(run("C5", p1,
    before=from_nf(B1 + 0x30)))
    for c, hk in (("C6", "body"), ("C7", "create"), ("C8", "delete")):
        results[c] = (lambda r: (failed_nothing_saved(r), r))(run(c, p1, commit=True, hook=hk))
    c9a = run("C9_hash", p1, plan_sha="0" * 64)
    def snap_change(path):
        shutil.rmtree(path); shutil.copytree(os.path.join(a.work, "runs", "C4", "project"), path)
    c9b = run("C9_snapshot", p1, snap_alter=snap_change)
    results["C9"] = (refused(c9a, "plan SHA-256") and refused(
        c9b, "the snapshot differs from the project"), [c9a, c9b])
    r10 = run("C10", p8)
    results["C10"] = (clean_rehearsal(r10) and r10["log"]["left_unchanged_sites"] == [hex(B8 + 0x60)], r10)
    results["C11"] = (lambda r: (saved_ok(r), r))(run("C11", p8, commit=True))
    def disasm_behind(prog, A, fm, l):
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.program.model.address import AddressSet
        from ghidra.util.task import TaskMonitor
        DisassembleCommand(A(B8 + 0x65), AddressSet(A(B8 + 0x65), A(B8 + 0x65)), False).applyTo(prog, TaskMonitor.DUMMY)
    c12 = [run("C12_override", p8, before=from_nf(B8 + 0x60)), run("C12_instruction", p8, before=disasm_behind)]
    results["C12"] = (all(refused(r, "is now") for r in c12), c12)
    results["C13"] = (lambda r: (failed_nothing_saved(r), r))(run("C13", p8, commit=True, hook="reset-named"))
    c14a = edited_plan(plan_of(a.work, "P3"), os.path.join(ed, "C14_old_action.json"), lambda p: p.__setitem__("action", "CLEAR_NO_RETURN_AND_REPAIR"))
    c14b = edited_plan(p8, os.path.join(ed, "C14_empty_exception.json"), lambda p: p["exception"].__setitem__("leave_unchanged", []))
    c14a, c14b = run("C14_old_action", c14a), run("C14_empty_exception", c14b)
    c14 = [c14a, c14b]
    results["C14"] = (refused(c14a, "is not carried out") and refused(
        c14b, "needs an exception naming at least one call"), c14)
    # opus-derived (2026-11-15, after mutants r58-c-flagcheck / r58-c-overridecheck survived): the change itself silently
    # undone inside the checkpoint -> the flag / override post-check must fail the run; nothing saved
    results["C15"] = (lambda r: (failed_nothing_saved(r), r))(run("C15", p1, commit=True, hook="undo-flag"))
    results["C16"] = (lambda r: (failed_nothing_saved(r), r))(run("C16", p1, commit=True, hook="undo-override"))
    # opus-derived (item 434, row TKB-I3): a --commit run without a snapshot record
    results["C17"] = (lambda r: (refused(r, "--run-id", "snapshot record"), r))(
        run("C17", p1, commit=True, record=False))
    OPUS = {"C17": {"basis": "opus-derived",
                    "expected": {"refused": True, "ground": "no snapshot record"}},
            "C15": {"basis": "opus-derived", "expected":
            {"failure": True, "rollback": True, "nothing_saved": True, "hook": "undo-flag"}},
            "C16": {"basis": "opus-derived", "expected": {"failure": True, "rollback": True, "nothing_saved": True, "hook": "undo-override"}}}
    for case in [f"C{i}" for i in range(1, 18)]:
        ok, r = results[case]; allok &= bool(ok)
        rs = r if isinstance(r, list) else [r]
        e = exp.get(case) or OPUS[case]
        rows.append({"case": case, "basis": e["basis"], "expected": e["expected"], "ok": bool(ok),
                     "runs": [{"rc": x["rc"], "stdout_tail": x["out"][-300:], "log": x["log"]} for x in rs]})
        print(("OK  " if ok else "FAIL"), case, "-", " | ".join((x["out"].strip().splitlines() or ["(no output)"])[-1][:110] for x in rs))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "committer": a.committer, "committer_sha256": sha(a.committer), "expected_sha256": sha(EXPECTED),
           "fixture_exe_sha256": man["exe_sha256"], "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        out = os.path.join(LEDGER, f"commit_noreturn_fixture_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1); print("ledger:", out)
    print(f"{res['passed']} / {res['total']} committer cases")
    sys.exit(0 if allok else 1)


if __name__ == "__main__":
    main()
