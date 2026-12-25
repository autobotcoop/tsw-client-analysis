# @runtime PyGhidra
"""SOP-REV-001 committer: plate comments for the vtordisp thunks listed in a thunk_comment_plan (written by
plan_thunk_comments.py; SOP Rev 1.28 Decision point 2). Per record the thunk keeps its name; only its plate comment is
set. Nothing is renamed and nothing is counted as a formal name.

  Dry run (default, nothing changed):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_thunk_comments.py --plan <plan.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <folder under C:\\TSW_Analysis>
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Refuses unless the plan's SHA-256, artifact type, script and READ_ONLY mode check out, the baseline equals the plan's
and the open program's SHA-256, and the snapshot holds the same files and byte total as the live project. Every record
is verified before any change: a function at the thunk, a default (not user-defined) name, no plate comment other than
the leftover note of the retired pre-SOP rtti_names.py run (replaced, user decision 2026-11-12; kept in the log),
the exact thunk instructions (`sub ecx, [ecx-4]`, optional `sub ecx, imm`, `jmp handler`), and the handler carrying the
planned formal name. Any failure rolls back to a GhidraProject checkpoint and nothing is saved. Log:
C:\\TSW_Analysis\\Ledger\\thunk_comment_log_<UTC>_<READ_ONLY|COMMIT>.json with the before state.
"""
import os, re, sys, json, hashlib, datetime, argparse

# the only existing comment that may be replaced (user decision 2026-11-12): the leftover note of the retired pre-SOP
# bulk naming run; its text is kept in the log's before state
LEGACY_RTTI_NOTE = re.compile(r"Virtual function of .+ \(vtable slot \d+(_at[0-9a-f]+)?\); named from MSVC RTTI "
                              r"\(tools/ghidra/rtti_names\.py\)\. In \d+ class vtable\(s\)\.")
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
ROOT = r"C:\TSW_Analysis"; LEDGER = os.path.join(ROOT, "Ledger"); LIVE = os.path.join(PROJ, "ghidra_project")
SCRIPT = "tools/ghidra/commit_thunk_comments.py"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import snapshot_record as SR


def fail(msg):
    print(msg); sys.exit(2)


def tree_signature(path):
    files, total = 0, 0
    for d, _, fs in os.walk(path):
        for f in fs:
            if ".lock" in f.lower(): continue
            files += 1; total += os.path.getsize(os.path.join(d, f))
    return files, total


def note(r, snapshot, plan_name, plan_sha, stamp):
    bar = "=" * 80
    adj = "ecx -= [ecx-4]" + (f"; ecx -= {r['adjust']}" if int(r["adjust"], 16) else "") + f"; jmp {r['handler']}"
    tables = "\n".join(f"    - {c} (handler table at object offset {o}, slot {r['slot']})" for c, o in r["tables"])
    return (f"{bar}\n[vtordisp thunk] of {r['handler_name']}\n{bar}\n"
            f"THUNK:\n  - Code:           {adj}\n"
            f"  - Held by the RTTI handler tables of:\n{tables}\n"
            f"  - Compiler-generated: keeps its default name and is not counted as a formal name (SOP Rev 1.28,\n"
            f"    Decision point 2, decided by the user on 2026-11-11)\n"
            f"HANDLER:\n  - {r['handler_name']} at {r['handler']} (RPC handler evidence, SOP Rev 1.28, owner rule Rev 1.29)\n"
            f"  - Dispatcher {r['dispatcher']} ({r['dispatch']}), handler base {r['base']}\n"
            f"INTEGRITY METADATA:\n  - Snapshot:  {snapshot}\n  - Plan:      {plan_name} (sha256 {plan_sha})\n"
            f"  - Committed: {stamp} by {SCRIPT} after the user's COMMIT\n{bar}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True); ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--baseline-sha256", required=True); ap.add_argument("--snapshot", required=True)
    ap.add_argument("--commit", action="store_true")
    ap.add_argument("--run-id", default=None); ap.add_argument("--repo", default=PROJ)
    a = ap.parse_args(); mode = "COMMIT" if a.commit else "READ_ONLY"
    record = {}
    if a.commit:
        record = SR.check_record(a.run_id, a.repo, os.path.join(ROOT, a.snapshot), LIVE,
                                 a.baseline_sha256, a.plan, a.plan_sha256, SCRIPT,
                                 os.path.abspath(__file__))
    raw = open(a.plan, "rb").read(); plan_sha = hashlib.sha256(raw).hexdigest()
    if plan_sha != a.plan_sha256.lower(): fail(f"refused: plan SHA-256 {plan_sha} != --plan-sha256")
    plan = json.loads(raw.decode("utf-8"))
    if plan.get("artifact_type") != "thunk_comment_plan" or plan.get("run_mode") != "READ_ONLY" \
       or plan.get("script_name") != "tools/ghidra/plan_thunk_comments.py":
        fail("[SCHEMA_MISMATCH] not a READ_ONLY plan from plan_thunk_comments.py")
    if plan["program_sha256"].lower() != a.baseline_sha256.lower(): fail("refused: baseline differs from the plan")
    snap = os.path.join(ROOT, a.snapshot)
    if not (os.path.isfile(os.path.join(snap, "TSW.gpr")) and os.path.isdir(os.path.join(snap, "TSW.rep"))):
        fail(f"refused: snapshot {snap} does not hold TSW.gpr and TSW.rep")
    s_sig, l_sig = tree_signature(snap), tree_signature(LIVE)
    if s_sig != l_sig: fail(f"refused: snapshot {s_sig} differs from the live project {l_sig}; take a fresh snapshot")
    todo = [r for r in plan["records"] if r.get("action") == "SET_PLATE_COMMENT"]

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log, failure, done = [], None, 0
    saving = SR.Saving(LIVE, LEDGER)
    proj = GhidraProject.openProject(LIVE, "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, not a.commit)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != a.baseline_sha256.lower(): proj.close(prog); fail(f"refused: program SHA-256 {sha} != baseline")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        space = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager(); lst = prog.getListing()
        for r in todo:                                    # verify every record before any change
            addr = space.getAddress(int(r["function_entry"], 16)); f = fm.getFunctionAt(addr)
            h = fm.getFunctionAt(space.getAddress(int(r["handler"], 16)))
            ins = []
            if f is not None:
                it = lst.getInstructions(f.getBody(), True)
                while it.hasNext(): ins.append(str(it.next()).lower())
            ns = [i.replace(" ", "") for i in ins]
            shape = (2 <= len(ns) <= 3 and ns[0] in ("subecx,dwordptr[ecx+-0x4]", "subecx,dwordptr[ecx-0x4]")
                     and (len(ns) == 2 or ns[1].startswith("subecx,0x")))
            jmp_ok = bool(ins) and ins[-1].startswith("jmp") and int(r["handler"], 16) == int(ins[-1].split()[-1], 16)
            problem = ("no function at the thunk" if f is None else
                       "thunk name is user-defined" if f.getSymbol().getSource() == SourceType.USER_DEFINED else
                       "thunk has a plate comment other than the legacy rtti_names note"
                       if f.getComment() and not LEGACY_RTTI_NOTE.fullmatch(f.getComment().strip()) else
                       f"thunk instructions differ: {ins}" if not (shape and jmp_ok) else
                       "handler does not carry the planned name" if h is None or h.getName(True) != r["handler_name"] else None)
            if problem:
                proj.close(prog); fail(f"refused: {r['function_entry']}: {problem}; nothing changed")
        if a.commit: proj.checkPoint(prog)
        ok = False
        try:
            for r in todo:
                f = fm.getFunctionAt(space.getAddress(int(r["function_entry"], 16)))
                entry = {"function_entry": r["function_entry"], "name": f.getName(True),
                         "name_source": str(f.getSymbol().getSource()), "before_plate_comment": f.getComment()}
                comment = note(r, a.snapshot, os.path.basename(a.plan), plan_sha, stamp)
                if a.commit:
                    f.setComment(comment)
                    if f.getComment() != comment or f.getName(True) != entry["name"]:
                        raise RuntimeError(f"comment not verified at {r['function_entry']}")
                entry.update(after_plate_comment=comment, result="COMMENTED" if a.commit else "WOULD_COMMENT")
                log.append(entry); done += 1
            ok = True
        except Exception as e:
            failure = f"{type(e).__name__}: {e}"; log.append({"result": "ROLLED_BACK", "error": failure})
        finally:
            if a.commit and not ok: proj.rollback(prog)
        if a.commit and ok: saving.save(proj, prog)
        proj.close(prog)
    finally:
        proj.close()
    saving.close()
    failure = failure or saving.failure
    out = os.path.join(LEDGER, f"thunk_comment_log_{stamp}_{mode}.json")
    json.dump({"artifact_type": "thunk_comment_log", "script_name": SCRIPT, "run_mode": mode, "program": pname,
               "program_sha256": sha, "plan": a.plan, "plan_sha256": plan_sha, "snapshot": snap,
               "snapshot_signature_files_bytes": list(s_sig), "generated_utc": stamp,
               **SR.log_fields(record),
               "count_verification": {"planned": len(todo), "done": saving.count(mode, done),
               "failure": failure,
                                      "saved": saving.done},
               "entries": saving.settled(mode, log,
                                     ("COMMENTED",))},
              open(out, "w", encoding="utf-8"), indent=1)
    if failure: print(f"FAILED and {saving.state(snap, 'rolled back, nothing saved')}: "
          f"{failure}"); sys.exit(1)
    print(f"planned {len(todo)}, {'commented' if a.commit else 'would comment'} {done}"); print("log:", out)


if __name__ == "__main__":
    main()
