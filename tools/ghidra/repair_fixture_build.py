"""READ_ONLY with respect to the game project (it is not opened): builds a hand-assembled fixture program for the
body / flow repair planners and committers (r57 body repair, r58 no-return / flow-override repair; OPEN_ITEMS bullets
"r53 (ii) paper RULED" NEXT (3) and the ruling on r57-r64), in a NEW Ghidra project in an empty folder.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\repair_fixture_build.py --spec <spec.json> --work <empty folder>

Spec (JSON), every state the planners read is explicit; nothing is left to auto-analysis (analyze() is NOT called):
  {"name": "...", "bytes": [[address, "hex", ...], ...],      # placed in .text (0x401000...); the rest is 0xcc
   "disassemble": [[lo, hi], ...],                              # DisassembleCommand restricted to each range, no flow
   "functions": [{"entry": a, "body": [[lo, hi], ...], "name": "..."|null, "no_return": bool}, ...],
   "flow_overrides": {"0x...": "CALL_RETURN" | ...},           # set on the instruction at that address
   "basis": "opus-derived" | "<case table / rule>"}
Addresses may be hex strings or integers. After the build every item is read back and compared with the spec
(instructions decoded exactly at the listed instruction starts inside the disassembly ranges and nowhere else, bodies,
flags, overrides, names); any difference stops the build ([STOP]). The project is created with
GhidraProject.createProject and closed; the committers are tested on copies of it.
Written into the work folder: fixture.exe, project\\, manifest.json (spec, its SHA-256, exe SHA-256, read-back state,
Ghidra release, builder SHA-256), build_log.txt."""
import os, sys, json, uuid, hashlib, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import d10_fixture_build as B
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
KIND = "HAND_ASSEMBLED_REPAIR_FIXTURE"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
num = lambda v: int(v, 16) if isinstance(v, str) else int(v)


def load_spec(path):
    s = json.load(open(path, encoding="utf-8"))
    table = []
    for item in s["bytes"]:
        a = num(item[0])
        for hx in item[1:]:
            b = bytes.fromhex(hx); table.append((None, a, b)); a += len(b)
    funcs = [{"entry": num(f["entry"]), "body": [[num(lo), num(hi)] for lo, hi in f["body"]], "name": f.get("name"),
              "no_return": bool(f.get("no_return", False))} for f in s["functions"]]
    dis = [[num(lo), num(hi)] for lo, hi in s.get("disassemble", [])]
    ovr = {num(k): v for k, v in s.get("flow_overrides", {}).items()}
    starts = sorted(a for _, a, _ in table if any(lo <= a <= hi for lo, hi in dis))
    return s, table, funcs, dis, ovr, starts


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--spec", required=True); ap.add_argument("--work", required=True); a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    if os.listdir(a.work): raise SystemExit(f"--work must be empty: {a.work}")
    spec, table, funcs, dis, ovr, starts = load_spec(a.spec)
    top = max(s + len(b) for _, s, b in table)
    text_size = ((top - 0x401000) // 0x1000 + 1) * 0x1000
    exe_path = os.path.join(a.work, "fixture.exe"); open(exe_path, "wb").write(B.build_pe(table, text_size))
    exe = sha(exe_path)
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from java.io import File
    from ghidra.framework import Application
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType
    from ghidra.program.model.listing import FlowOverride
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.util.task import TaskMonitor
    os.makedirs(os.path.join(a.work, "project"))
    log = [f"fixture.exe from spec {os.path.basename(a.spec)} (SHA-256 {sha(a.spec)}), exe SHA-256 {exe}",
           "GhidraProject.createProject(<work>/project, repair_fixture) in an empty folder; no existing project opened"]
    # temporary=False: the planners and committers open this project afterwards (a temporary project is deleted on close)
    proj = GhidraProject.createProject(os.path.join(a.work, "project"), "repair_fixture", False)
    try:
        prog = proj.importProgram(File(exe_path))
        release = f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}"
        log += [f"Ghidra {release}; language {prog.getLanguageID()}", "importProgram with the default loader; analyze() NOT called"]
        fm, listing = prog.getFunctionManager(), prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda x: sp.getAddress(x)

        def aset(rs):
            s = AddressSet()
            for lo, hi in rs: s.addRange(A(lo), A(hi))
            return s
        tx = prog.startTransaction("repair fixture setup")
        try:
            for s in starts:
                if listing.getInstructionAt(A(s)) is not None: continue
                rng = next([lo, hi] for lo, hi in dis if lo <= s <= hi)
                ok = DisassembleCommand(A(s), aset([rng]), False).applyTo(prog, TaskMonitor.DUMMY)
                log.append(f"{s:#x}: DisassembleCommand(start, range {rng[0]:#x}-{rng[1]:#x}, no flow) -> {bool(ok)}")
            # FunctionManager.createFunction takes the body exactly as given (non-contiguous ranges allowed) and does no
            # thunk detection; CreateFunctionCmd turned single-jump functions into thunks, whose non-returning flag
            # passes through to the jump target (2026-11-15), and dropped planned second ranges
            for f in funcs:
                g = fm.createFunction(None, A(f["entry"]), aset(f["body"]), SourceType.DEFAULT)
                log.append(f"{f['entry']:#x}: FunctionManager.createFunction(body {f['body']}) -> {g is not None}")
                if g is None: continue
                if f["name"]: g.setName(f["name"], SourceType.USER_DEFINED)
            # Ghidra may create functions of its own (e.g. at a jump target inside a planned second range) and does not
            # always take a non-contiguous body as given: remove every function not in the spec, then set every body
            want_entries = {f["entry"] for f in funcs}
            for g in list(fm.getFunctions(True)):
                e = g.getEntryPoint().getOffset()
                if not g.isExternal() and e not in want_entries:
                    fm.removeFunction(g.getEntryPoint()); log.append(f"{e:#x}: removed (created by Ghidra, not in the spec)")
            for f in funcs:
                g = fm.getFunctionAt(A(f["entry"]))
                if g is None: continue
                if [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in g.getBody().getAddressRanges()] != f["body"]:
                    g.setBody(aset(f["body"])); log.append(f"{f['entry']:#x}: setBody({f['body']})")
            for addr, kind in ovr.items():
                ins = listing.getInstructionAt(A(addr))
                if ins is None: raise SystemExit(f"[STOP] flow override at {addr:#x}: no instruction there")
                ins.setFlowOverride(getattr(FlowOverride, kind)); log.append(f"{addr:#x}: setFlowOverride({kind})")
            for f in funcs:                                    # flags LAST and both ways: Ghidra infers non-returning
                g = fm.getFunctionAt(A(f["entry"]))            # for a function whose only exit is a jump to a
                if g is not None and bool(g.hasNoReturn()) != f["no_return"]:   # non-returning function, and an override
                    g.setNoReturn(f["no_return"]); log.append(f"{f['entry']:#x}: setNoReturn({f['no_return']})")   # set later can change it
        finally:
            prog.endTransaction(tx, True)
        # read back and compare with the spec
        got_f = {g.getEntryPoint().getOffset(): {"body": [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in g.getBody().getAddressRanges()],
                                                 "name": g.getName() if str(g.getSymbol().getSource()) == "USER_DEFINED" else None,
                                                 "no_return": bool(g.hasNoReturn())}
                 for g in fm.getFunctions(True) if not g.isExternal()}
        want_f = {f["entry"]: {"body": f["body"], "name": f["name"], "no_return": f["no_return"]} for f in funcs}
        got_i = sorted(i.getAddress().getOffset() for i in listing.getInstructions(True))
        got_o = {i.getAddress().getOffset(): str(i.getFlowOverride()) for i in listing.getInstructions(True) if str(i.getFlowOverride()) != "NONE"}
        problems = []
        if got_f != want_f:
            diff = {hex(k): {"got": got_f.get(k), "want": want_f.get(k)} for k in sorted(set(got_f) | set(want_f)) if got_f.get(k) != want_f.get(k)}
            problems.append(f"functions differ: {json.dumps(diff)}")
        if got_i != starts: problems.append(f"instruction starts differ: got {[hex(x) for x in got_i]} want {[hex(x) for x in starts]}")
        if got_o != {k: v for k, v in ovr.items()}: problems.append(f"flow overrides differ: got {got_o}")
        decode = [{"address": f"{x:#x}", "text": str(listing.getInstructionAt(A(x))), "flow_type": str(listing.getInstructionAt(A(x)).getFlowType())} for x in got_i]
        if not problems:                                       # importProgram keeps the program in memory only
            proj.saveAs(prog, "/", prog.getName(), True); log.append(f"saved into the project as /{prog.getName()}")
        proj.close(prog)
    finally:
        proj.close()
    with open(os.path.join(a.work, "build_log.txt"), "w", encoding="utf-8", newline="\n") as fh: fh.write("\n".join(log) + "\n")
    if problems: raise SystemExit("[STOP] " + " | ".join(problems))
    manifest = {"fixture_kind": KIND, "run_id": uuid.uuid4().hex, "ghidra_release": release, "builder_sha256": sha(os.path.abspath(__file__)),
                "spec": spec, "spec_sha256": sha(a.spec), "exe": "fixture.exe", "exe_sha256": exe, "project": "project\\repair_fixture",
                "functions": {f"{k:#x}": v for k, v in sorted(got_f.items())}, "flow_overrides": {f"{k:#x}": v for k, v in got_o.items()},
                "ghidra_decode": decode}
    json.dump(manifest, open(os.path.join(a.work, "manifest.json"), "w"), indent=1)
    print(f"fixture built: {len(got_f)} functions, {len(got_i)} instructions, {len(got_o)} overrides, exe {exe[:8]}\n{a.work}")


if __name__ == "__main__":
    main()
