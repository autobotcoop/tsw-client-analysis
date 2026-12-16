"""READ_ONLY: instruction dump for the independent verifier of the SOP Rev 1.37 DRAFT validation draw (check 3, step 1).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_verify_dump.py --draw <r137_validation_draw_<UTC>.json>
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_verify_dump.py --roots <roots.json>     (batch B-6)
    ... --draw <draw> --bar-list <r137_known_input_defects.json> --function-list <function_list_<UTC>.json>    (DU2)

The verifier must not share a decoder with the description tool (Capstone): this dump takes every instruction from
Ghidra's own disassembly (SLEIGH), with the registers each instruction reads and writes as Ghidra's p-code gives them
(Instruction.getInputObjects / getResultObjects, implicit operands included), the operand texts, the operand reference
types, the flow type, flows and fall-through. Functions dumped: the drawn records, the review-sample members, and the
closure of their direct call and jump targets that are function entries (callee summaries need the callees' bodies).
Also written: every function entry with its name source (a formal name's full namespace path only when USER_DEFINED),
and for each drawn function its direct callers (CALL references from a CALL instruction inside a function) and the
targets of the data references made by its instructions.
Step (7b) (HISTORY.md line 1002 (vi)): DU4, with --bar-list a fall-through (the credit module's rule) from a walked
function into a barred entry joins that function to the walk (walk(); `fall_through_joins`); DU5, the --draw roots
come from one function, roots_from_draw() (tested without Ghidra: tests\\r137_verify_dump_roots_test.py).

Writes C:\\TSW_Analysis\\descriptions\\r137_verify_dump_<UTC>.json (local only: holds formal names of game code). The
project is opened read-only; close the Ghidra GUI first."""
import os, sys, json, hashlib, argparse, datetime, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))          # r137_bar (DU2); -I does not add the script's folder
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
OUT = r"C:\TSW_Analysis\descriptions"
LOCKED_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
MAX_FUNCS = 60000
LINK_FT = ("UNCONDITIONAL_CALL", "CONDITIONAL_CALL", "UNCONDITIONAL_JUMP", "CONDITIONAL_JUMP", "CALL_TERMINATOR", "JUMP_TERMINATOR")


def walk(roots, entries, dump_fn, barred=None, limit=MAX_FUNCS):
    """The closure walk: from the roots, every direct call or jump (LINK_FT) to a function entry, followed to the end.
    DU4 (HISTORY.md line 1002 (vi), cast (c17)), only when a bar list is given (`barred` = its entries): an instruction
    of a walked function that is not itself barred, that falls through by (c18) (the credit module's rule,
    r137_credit.falls_through, imported) and whose next address (a + n) is the entry of a barred function outside the
    walked function's own body joins that function to the walk as if reached over an E-link; the join is listed
    {source_function, source_instruction, barred_function}. A fall-through into a function that is not barred, into a
    barred body at a non-entry address, or out of a barred body is not followed. Without a bar list the walk is the one
    of the tool before DU4. Returns (functions {entry: dump}, the work left (non-empty: cut at the limit), joins)."""
    if barred is not None:
        import r137_credit as CR
    fns, joins = {}, []; work = sorted(roots); seen = set(work)
    while work:
        e = work.pop()
        if e not in entries: continue
        d = dump_fn(e); fns[e] = d
        if len(fns) % 2000 == 0: print(f"  {len(fns)} functions, queue {len(work)}", flush=True)
        if len(fns) >= limit: print("[LIMIT] closure cut at", limit); break
        for i in d["ins"]:
            if i["ft"] in LINK_FT:
                for t in i["fl"]:
                    if t in entries and t not in seen: seen.add(t); work.append(t)
        if barred is not None and e not in barred:            # DU4; out of a barred body: not followed
            for i in d["ins"]:
                if not CR.falls_through(i): continue
                t = i["a"] + i["n"]
                if t not in barred or any(lo <= t <= hi for lo, hi in d["body"]): continue
                joins.append({"source_function": f"{e:#x}", "source_instruction": f"{i['a']:#x}", "barred_function": f"{t:#x}"})
                if t not in seen: seen.add(t); work.append(t)
    joins.sort(key=lambda j: (int(j["source_instruction"], 16), int(j["barred_function"], 16)))
    return fns, work, joins


def roots_from_draw(draw):
    """DU5: the dump's roots from a draw record: the selected records of every stratum, the records the draw added for
    its sub-strata, and the review-sample members (step 3d: every drawn record)."""
    roots = {int(x["entry"], 16) for d in draw["strata"].values() for x in d["selected"]}
    roots |= {int(x["entry"], 16) for d in draw["strata"].values() for sd in d.get("sub_strata", []) for x in sd.get("added", [])}
    roots |= {int(x, 16) for x in draw["review_sample_members"]}
    return roots


def dump_program(prog, Register, roots, out, extras=True, bar_args=None):
    """Adds entries, functions (closure of `roots`), closure_complete, callers and datarefs of one open program to
    `out`. extras=False (--roots, batch B-6): no callers / datarefs (the verifier's status run needs only the bodies).
    bar_args = (bar-list path, function-list path, required SHA-256 or None) (DU2, HISTORY.md line 265 (vi); the bar list
    is read only through r137_bar.load, with the formal names of this program): adds `barred_bodies` = for every bar-list
    entry its body ranges and instructions in the row format of `functions`, and `bar_list` = {file, sha256}. A barred
    function is not added to the roots and its callees are not followed for it; the closure walk, `entries`,
    `functions`, `closure_complete`, `callers` and `datarefs` are those of a run without the bar list, except that
    since step (7b) a fall-through into a barred entry joins that function to the walk (DU4, see walk(); listed under
    `fall_through_joins`, written only with the bar list)."""
    fm = prog.getFunctionManager(); listing = prog.getListing(); rm = prog.getReferenceManager()
    sp = prog.getAddressFactory().getDefaultAddressSpace()
    A = lambda x: sp.getAddress(x)
    entries = {}
    for f in fm.getFunctions(True):
        if f.isExternal(): continue
        e = f.getEntryPoint().getOffset()
        src = str(f.getSymbol().getSource())
        entries[e] = {"source": src}
        if src == "USER_DEFINED":
            entries[e]["name"] = str(f.getName(True))
    out["entries"] = {f"{e:#x}": v for e, v in sorted(entries.items())}

    def dump_fn(e):
        f = fm.getFunctionAt(A(e))
        body = f.getBody()
        ins = []
        it = listing.getInstructions(body, True)
        while it.hasNext():
            i = it.next()
            regs_in, regs_out = [], []
            for o in i.getInputObjects():
                if isinstance(o, Register): regs_in.append(str(o.getName()))
            for o in i.getResultObjects():
                if isinstance(o, Register): regs_out.append(str(o.getName()))
            nops = i.getNumOperands()
            ops = [str(i.getDefaultOperandRepresentation(k)) for k in range(nops)]
            rts = [str(i.getOperandRefType(k)) for k in range(nops)]
            ft = i.getFlowType()
            ins.append({"a": i.getAddress().getOffset(), "n": i.getLength(),
                        "b": bytes([x & 0xff for x in i.getBytes()]).hex(),
                        "m": str(i.getMnemonicString()), "t": str(i), "ops": ops, "rt": rts,
                        "in": regs_in, "out": regs_out, "ft": str(ft),
                        "fl": [x.getOffset() for x in (i.getFlows() or [])],
                        "ff": (i.getFallThrough().getOffset() if i.getFallThrough() is not None else None)})
        return {"body": [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in body.getAddressRanges()],
                "ins": ins}

    bar = None
    if bar_args is not None:                                 # DU2: the bar list through the loader, before the walk (DU4)
        import r137_bar as BR
        path, fl_path, required = bar_args
        bar = BR.load(path, fl_path, {e: v["name"] for e, v in entries.items() if "name" in v}, required_sha256=required)
        missing = sorted(e for e in bar.addresses if fm.getFunctionAt(A(e)) is None)
        if missing: raise SystemExit(f"[STOP] bar-list entries with no function in the program: {[hex(e) for e in missing]}")
    fns, rest, joins = walk(roots, entries, dump_fn, bar.addresses if bar is not None else None)
    out["closure_complete"] = not rest
    out["functions"] = {f"{e:#x}": d for e, d in sorted(fns.items())}
    if bar is not None:
        out["fall_through_joins"] = joins                    # DU4
        out["bar_list"] = {"file": os.path.basename(path), "sha256": bar.sha256}
        out["barred_bodies"] = {f"{e:#x}": dump_fn(e) for e in sorted(bar.addresses)}
    if not extras:
        out["callers"] = out["datarefs"] = "not computed (--roots)"
        return
    # callers and data references of the drawn functions
    callers, datarefs = {}, {}
    for e in sorted(roots):
        cs = set()
        for r in rm.getReferencesTo(A(e)):
            if not r.getReferenceType().isCall(): continue
            fa = r.getFromAddress(); ii = listing.getInstructionAt(fa)
            if ii is None or str(ii.getMnemonicString()).upper() != "CALL": continue
            g = fm.getFunctionContaining(fa)
            if g is not None: cs.add(g.getEntryPoint().getOffset())
        callers[f"{e:#x}"] = sorted(cs)
        f = fm.getFunctionAt(A(e)); dr = []
        if f is not None:
            it = listing.getInstructions(f.getBody(), True)
            while it.hasNext():
                i = it.next()
                for r in i.getReferencesFrom():
                    if r.getReferenceType().isData() and r.getToAddress().isMemoryAddress():
                        dr.append([i.getAddress().getOffset(), r.getToAddress().getOffset(), str(r.getReferenceType())])
        datarefs[f"{e:#x}"] = dr
    out["callers"] = callers; out["datarefs"] = datarefs


def main():
    ap = argparse.ArgumentParser(); g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--draw"); g.add_argument("--roots", help="JSON {\"roots\": [hex entries]} (batch B-6: the r37 set)")
    ap.add_argument("--bar-list", help="the known-input-defects appendix (DU2); needs --function-list")
    ap.add_argument("--function-list", help="the function list the bar list is checked against (r137_bar.load, L4)")
    a = ap.parse_args()
    if bool(a.bar_list) != bool(a.function_list): raise SystemExit("[STOP] --bar-list and --function-list go together")
    required = None
    if a.draw:
        draw = json.load(open(a.draw, encoding="utf-8"))
        required = (draw.get("barred") or {}).get("sha256")         # the draw's bar list must be the one given (L8)
        roots = roots_from_draw(draw)                                         # DU5
    else:
        roots = {int(x, 16) for x in json.load(open(a.roots, encoding="utf-8"))["roots"]}
    exe = hashlib.sha256(open(os.path.join(PROJ, "TheSecretWorldDX11.exe"), "rb").read()).hexdigest()
    if exe != LOCKED_SHA256: raise SystemExit(f"[SCHEMA_MISMATCH] exe SHA-256 {exe}")
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.lang import Register
    from ghidra.program.model.symbol import SourceType
    proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", True)
    src = a.draw or a.roots
    out = {"exe_sha256": exe, ("draw" if a.draw else "roots_file"): os.path.basename(src),
           "input_sha256": hashlib.sha256(open(src, "rb").read()).hexdigest(), "roots": sorted(f"{f:#x}" for f in roots)}
    try:
        name = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", name, True)
        dump_program(prog, Register, roots, out, extras=bool(a.draw),
                     bar_args=(a.bar_list, a.function_list, required) if a.bar_list else None)
        proj.close(prog)
    finally:
        proj.close()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out["utc"] = stamp
    out["tool_sha256"] = hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest()
    path = os.path.join(OUT, f"r137_verify_dump_{stamp}.json")
    json.dump(out, open(path, "w", encoding="utf-8"))
    print(f"{len(out['functions'])} functions dumped (closure complete: {out['closure_complete']})\n{path}")


if __name__ == "__main__":
    main()
