# @runtime PyGhidra
"""SOP-REV-001 Phase 6 committer: create class structures from an approved struct plan (data types only).

  Rehearsal (default; nothing is saved):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\commit_structs.py --plan <struct_plan_UTC.json>
        --plan-sha256 <hex> --baseline-sha256 <hex> --snapshot <name> --only "ClassA,ClassB"
  Apply (only after the user typed COMMIT for this script): the same command plus --commit

Refuses unless the plan SHA-256 matches, it was written by the READ_ONLY tools/ghidra/plan_structs.py, the baseline
SHA-256 equals the plan's, the exe's and the program's, and the snapshot matches the live project.

Per class in --only (required, so each COMMIT names its classes):
  structure  /SOP_Phase6/<class path with :: replaced by __>, size = the plan's lower bound (stated in the description)
  members    only CANDIDATE_PENDING_GATES offsets; type by size alone (undefined1/2/4/8: no type guessing); a name only
             if the plan anchors one AND it passes checked_name() now: the assert uses the member directly (not
             m_X.Method()), every anchoring assert's source file (read from the exe) is the class's own .cpp, and the
             name occurs at no other offset; refused names are logged. The member at +0 is named `vftable` only when
             the plan records a store of the class's own vtable there; others stay unnamed
  refuses    a class whose structure already exists in /SOP_Phase6 (no overwrite), or with no consistent member
Does NOT: apply the structure to functions or variables, change signatures, name functions, touch other categories.
Rehearsal and commit both run every step after a GhidraProject checkpoint; the rehearsal (and any failed commit)
rolls back and never saves. Log: C:\\TSW_Analysis\\Ledger\\struct_log_<UTC>_<READ_ONLY|COMMIT>.json.
"""
import os, re, sys, json, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import snapshot_record as SR

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/commit_structs.py"
CATEGORY = "/SOP_Phase6"


def assert_files(ctx, func, expr):
    """Source files of the assert-handler calls that follow a push of the expression string `expr` in `func`
    (read from the exe: the handler's second pushed argument)."""
    img, B = ctx["img"], ctx["B"]

    def cstr(va):
        o = va - B
        if not 0 <= o < len(img): return None
        r = img[o:o + 260].split(b"\0", 1)[0]
        return r.decode("latin-1") if r and all(32 <= c < 127 for c in r) else None
    ins = S.instructions(ctx, func)
    files = set()
    for k, i in enumerate(ins):
        if i.mnemonic == "push" and re.fullmatch(r"0x[0-9a-f]+", i.op_str) and cstr(int(i.op_str, 16)) == expr:
            for n in range(k + 1, min(k + 80, len(ins))):
                if ins[n].mnemonic == "call" and ins[n].op_str == hex(S.ASSERT_HANDLER):
                    pushes = [x.op_str for x in ins[max(0, n - 6):n] if x.mnemonic == "push"]
                    files.add(cstr(int(pushes[-2], 16)) if len(pushes) >= 2 and pushes[-2].startswith("0x") else None)
                    break
    return files


def checked_name(ctx, cls, m, all_members):
    """The member name if every rule holds, else (None, reason). Rules: the plan anchored it on an assert expression
    that uses the member directly (not m_X.Method() / m_X->...); every anchoring assert's source file (read from the
    exe now) is a .cpp whose stem equals the class name (norm_class, as Gate 2); the name occurs at no other offset."""
    name = m.get("name")
    if not name: return None, None
    an = m.get("name_anchors", [])
    if not an: return None, "no anchor recorded"
    if any(re.search(re.escape(name) + r"\s*(\.|->)", x.get("expression", "")) for x in an):
        return None, "the assert reaches the member through . or -> (the offset may be a part of it)"
    for x in an:
        files = assert_files(ctx, int(x["function"], 16), x["expression"])
        stems = {re.split(r"[\\/]", f)[-1][:-4].lower() for f in files if f and f.lower().endswith(".cpp")}
        if not files or None in files or stems != {S.norm_class(cls)}:
            return None, f"assert source file(s) {sorted(f or '?' for f in files)} are not the class's own .cpp"
    if sum(1 for o in all_members if o.get("name") == name) > 1:
        return None, "the same name is anchored at more than one offset"
    return name, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", required=True); ap.add_argument("--plan-sha256", required=True)
    ap.add_argument("--baseline-sha256", required=True); ap.add_argument("--snapshot", required=True)
    ap.add_argument("--only", required=True); ap.add_argument("--commit", action="store_true")
    ap.add_argument("--run-id", default=None); ap.add_argument("--repo", default=S.PROJ)
    a = ap.parse_args()
    mode = "COMMIT" if a.commit else "READ_ONLY"
    record = {}
    if a.commit:
        record = SR.check_record(a.run_id, a.repo, os.path.join(S.ROOT, a.snapshot), S.LIVE,
                                 a.baseline_sha256, a.plan, a.plan_sha256, SCRIPT,
                                 os.path.abspath(__file__))
    raw = open(a.plan, "rb").read()
    import hashlib
    sha = hashlib.sha256(raw).hexdigest()
    if sha != a.plan_sha256.lower(): raise SystemExit("refused: plan SHA-256 differs from --plan-sha256")
    plan = json.loads(raw)
    pv = plan.get("provenance", {})
    if plan.get("artifact_type") != "struct_plan" or pv.get("run_mode") != "READ_ONLY" or \
       pv.get("script_name") != "tools/ghidra/plan_structs.py":
        raise SystemExit("[SCHEMA_MISMATCH] not a READ_ONLY struct_plan from tools/ghidra/plan_structs.py")
    if pv.get("program_sha256", "").lower() != a.baseline_sha256.lower(): raise SystemExit("refused: baseline differs from the plan")
    if S.sha256_file(S.P("TheSecretWorldDX11.exe")) != a.baseline_sha256.lower(): raise SystemExit("refused: exe differs from baseline")
    snap, s_sig = S.verify_snapshot(a.snapshot)
    ctx = S.context()                                   # exe evidence for the name checks
    only = [c for c in a.only.split(",") if c]
    missing = [c for c in only if c not in plan["classes"]]
    if missing: raise SystemExit(f"refused: classes not in the plan: {missing}")

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.data import StructureDataType, CategoryPath, Undefined1DataType, Undefined2DataType, \
        Undefined4DataType, Undefined8DataType, DataTypeConflictHandler
    UNDEF = {1: Undefined1DataType.dataType, 2: Undefined2DataType.dataType, 4: Undefined4DataType.dataType,
             8: Undefined8DataType.dataType}
    stamp = S.utc_stamp()
    log, failures = [], []
    proj = GhidraProject.openProject(S.LIVE, "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, False)
        if (prog.getExecutableSHA256() or "").lower() != a.baseline_sha256.lower():
            proj.close(prog); raise SystemExit("refused: program SHA-256 differs from baseline")
        if a.commit:
            SR.check_name(record["program_name"], pname)
        dtm = prog.getDataTypeManager()
        cat = CategoryPath(CATEGORY)
        proj.checkPoint(prog)
        keep = False
        try:
            for c in only:
                k = plan["classes"][c]
                sname = c.replace("::", "__")
                entry = {"class": c, "structure": f"{CATEGORY}/{sname}", "size_lower_bound": k["size_lower_bound"]}
                if dtm.getDataType(cat, sname) is not None:
                    entry.update(result="FAILED", problem="structure already exists"); failures.append(entry); log.append(entry); continue
                mem = [m for m in k["members"] if m["status"] == "CANDIDATE_PENDING_GATES" and m["size"] in UNDEF]
                if not mem:
                    entry.update(result="FAILED", problem="no consistent member"); failures.append(entry); log.append(entry); continue
                size = max(k["size_lower_bound"], max(int(m["offset"], 16) + m["size"] for m in mem))
                st = StructureDataType(cat, sname, size, dtm)
                st.setDescription(f"SOP Phase 6 from {os.path.basename(a.plan)} (sha256 {sha[:16]}...): "
                                  f"{len(mem)} members from this+offset accesses in {k.get('decompiled_with_this_known', k.get('decompiled_with_this_in_ecx'))} "
                                  f"functions; size {size:#x} is a lower bound; member types by size only.")
                placed = []
                for m in mem:
                    off = int(m["offset"], 16)
                    name, why_not = checked_name(ctx, c, m, k["members"])
                    if why_not: entry.setdefault("names_refused", []).append({"offset": m["offset"], "name": m.get("name"), "reason": why_not})
                    if off == 0 and any(v.startswith(f"vtable {c}/0") for v in m.get("vtable_stores", [])): name = "vftable"
                    st.replaceAtOffset(off, UNDEF[m["size"]], m["size"], name, f"evidence: {m['functions']} functions, kinds {m['kinds']}")
                    placed.append({"offset": m["offset"], "size": m["size"], "name": name})
                added = dtm.addDataType(st, DataTypeConflictHandler.DEFAULT_HANDLER)
                ok = added is not None and added.getLength() == size and added.getCategoryPath().getPath() == CATEGORY
                entry.update(result=("CREATED" if a.commit else "WOULD_CREATE") if ok else "FAILED", size=size, members=placed)
                if not ok: entry["problem"] = "structure not verified after adding"; failures.append(entry)
                log.append(entry)
            keep = a.commit and not failures
        finally:
            if not keep: proj.rollback(prog)
        if keep: proj.save(prog)
        proj.close(prog)
    finally:
        proj.close()
    out = os.path.join(S.LEDGER, f"struct_log_{stamp}_{mode}.json")
    json.dump({"artifact_type": "struct_log",
               "provenance": {"program_sha256": a.baseline_sha256.lower(), "script_name": SCRIPT, "run_mode": mode,
                              "plan": a.plan, "plan_sha256": sha, "snapshot": snap,
                              "snapshot_signature_files_bytes": list(s_sig),
                              "generated_utc": stamp, **SR.log_fields(record)},
               "count_verification": {"classes": len(only), "failed": len(failures), "saved": bool(a.commit and keep)},
               "entries": log}, open(out, "w", encoding="utf-8"), indent=1)
    for e in log:
        print(f"   {e['class']}: {e['result']}" + (f" ({e.get('problem')})" if e.get("problem") else
              f"; size {e['size']:#x}; members " + ", ".join(f"{m['offset']}{'=' + m['name'] if m['name'] else ''}" for m in e["members"])))
        for r in e.get("names_refused", []): print(f"      name refused at {r['offset']} ({r['name']}): {r['reason']}")
    print(f"run_mode {mode}; {'saved' if a.commit and keep else 'rolled back, not saved'}; log: {out}")
    if failures: sys.exit(1)


if __name__ == "__main__":
    main()
