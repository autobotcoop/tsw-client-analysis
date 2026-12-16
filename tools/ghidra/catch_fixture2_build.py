"""READ_ONLY with respect to the game project (it is not opened): imports the COMPILED catch-continuation fixture of
Rev 1.37 amendment 14 (ruling 2026-11-15 on the step 5b paper, Q2: "Add a compiled catch-continuation fixture before
final closure") into a new Ghidra project and exports it with the real exporters.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\catch_fixture2_build.py --truth <catch_truth.json> --work <empty folder>

    fixture_kind: COMPILED_CATCH_CONTINUATION_FIXTURE
    truth_basis:  VC++ 2010 SP1 output of tools/ghidra/catch_fixture/catch_fixture2.cpp (/EHa; copy of catch_fixture_build.py a7bb8cac, exe name changed only; compiled once with the user's
                  approval, 2026-11-15); handler / continuation addresses and body ranges from the compiler listing
                  and the linker map only (next_batch\\catch_truth.py -> catch_truth.json); fixed Ghidra body /
                  export setup

Setup (scripted, no interactive edit; as the hand-assembled fixture builders, but the image is the compiled exe):
  - the exe is copied into the empty work folder; its SHA-256 must be the truth file's;
  - new project, default loader, NO auto-analysis: the C runtime's functions are never created;
  - DisassembleCommand(start, <the function's body range>, False) at every function entry, every catch-funclet
    start and every continuation address of the truth file, unless an earlier command already decoded it;
  - CreateFunctionCmd(None, entry, <body range>, DEFAULT) for the fixture object's seven functions (thrower,
    catch_one, catch_two, nested, no_catch, main, Guard::~Guard), one range each from the listing (padding excluded);
  - the builder stops only when Ghidra's functions / bodies are not the truth file's; what Ghidra holds at every start
    is written to the manifest AS FOUND.
Written into the work folder: catch_fixture2.exe, function_list.json, r137_verify_dump_fixture.json,
r137_inbound_index_fixture.json, r137_catch_index_fixture.json, r137_oob_starts_fixture.json, build_log.txt (no time
stamp), manifest.json. Check with catch_fixture_check.py --work <folder> --truth <catch_truth.json>; reproducibility
with xfer_fixture_check.py-style --compare in catch_fixture_check.py."""
import os, sys, json, uuid, shutil, hashlib, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_verify_dump, r137_verify_index, r137_oob_starts
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
KIND = "COMPILED_CATCH_CONTINUATION_FIXTURE"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def setup(truth):
    """[(entry, start)] of every disassembly start; {entry: [[lo, hi]]} of the explicit bodies."""
    bodies = {int(lo, 16): [[int(lo, 16), int(hi, 16)]] for lo, hi in truth["bodies"].values()}
    owner = lambda a: next(e for e, ((lo, hi),) in bodies.items() if lo <= a <= hi)
    st = {(e, e) for e in bodies}
    for r in truth["catch_handlers"]:
        for k in ("handler_address", "continuation_address"):
            a = int(r[k], 16); st.add((owner(a), a))
    return sorted(st), bodies


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--truth", required=True); ap.add_argument("--work", required=True)
    a = ap.parse_args()
    truth = json.load(open(a.truth, encoding="utf-8"))
    if not truth.get("padding_ok") or not truth.get("all_agree"): raise SystemExit("[STOP] truth file checks not clean")
    src = os.path.join(os.path.dirname(os.path.abspath(a.truth)), "catch_fixture2.exe")
    if sha(src) != truth["exe_sha256"]: raise SystemExit("[STOP] catch_fixture2.exe is not the truth file's")
    os.makedirs(a.work, exist_ok=True)
    if os.listdir(a.work): raise SystemExit(f"--work must be empty: {a.work}")
    exe_path = os.path.join(a.work, "catch_fixture2.exe"); shutil.copyfile(src, exe_path)
    exe = sha(exe_path)
    starts, bodies = setup(truth)
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from java.io import File
    from ghidra.framework import Application
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.lang import Register
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.util.task import TaskMonitor
    os.makedirs(os.path.join(a.work, "project"))
    log = [f"catch_fixture2.exe copied from the compile folder, SHA-256 {exe} (= truth file)",
           "GhidraProject.createProject(<work>/project, catch_fixture) in an empty folder; no existing project opened"]
    proj = GhidraProject.createProject(os.path.join(a.work, "project"), "catch_fixture", True)
    try:
        prog = proj.importProgram(File(exe_path))                       # no analyze(): nothing but the script below
        release = f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}"
        log += [f"Ghidra {release}; language {prog.getLanguageID()} {prog.getLanguage().getVersion()}."
                f"{prog.getLanguage().getMinorVersion()}; compiler specification {prog.getCompilerSpec().getCompilerSpecID()}",
                "importProgram(catch_fixture2.exe) with the default loader; analyze() NOT called (no auto-analysis)"]
        fm = prog.getFunctionManager(); listing = prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda x: sp.getAddress(x)
        rng = lambda e: AddressSet(A(bodies[e][0][0]), A(bodies[e][0][1]))
        pre = sorted(f.getEntryPoint().getOffset() for f in fm.getFunctions(True) if not f.isExternal())
        log.append("functions after import, before the setup: " + (", ".join(hex(x) for x in pre) or "none"))
        tx = prog.startTransaction("compiled catch fixture setup")
        try:
            for f in list(fm.getFunctions(True)):                        # the loader's entry-point function, if any
                if not f.isExternal() and f.getEntryPoint().getOffset() not in bodies:
                    log.append(f"{f.getEntryPoint().getOffset():#x}: loader-created function outside the fixture object removed")
                    fm.removeFunction(f.getEntryPoint())
            for e, s in starts:
                if listing.getInstructionAt(A(s)) is not None:
                    log.append(f"{s:#x}: already decoded by an earlier command; no command"); continue
                d = DisassembleCommand(A(s), rng(e), False).applyTo(prog, TaskMonitor.DUMMY)
                log.append(f"{s:#x}: DisassembleCommand(start, body range of {e:#x}, False) -> {bool(d)}")
            for e in sorted(bodies):
                c = CreateFunctionCmd(None, A(e), rng(e), SourceType.DEFAULT).applyTo(prog, TaskMonitor.DUMMY)
                log.append(f"{e:#x}: CreateFunctionCmd(None, entry, {bodies[e][0][0]:#x}-{bodies[e][0][1]:#x}, DEFAULT) -> {bool(c)}")
        finally:
            prog.endTransaction(tx, True)
        got = {f.getEntryPoint().getOffset(): [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()]
                                               for r in f.getBody().getAddressRanges()]
               for f in fm.getFunctions(True) if not f.isExternal()}
        log += [f"function {e:#x}: body " + ", ".join(f"{lo:#x}-{hi:#x}" for lo, hi in r) for e, r in sorted(got.items())]
        if got != bodies:
            raise SystemExit(f"[STOP] Ghidra's functions / bodies differ from the truth file's: {json.dumps({hex(k): v for k, v in got.items()})}")
        decode = []
        for e, s in starts:
            i = listing.getInstructionAt(A(s))
            rec = {"function": e, "address": s, "decoded_by_ghidra": i is not None}
            if i is not None:
                rec.update({"length": i.getLength(), "bytes": bytes([x & 0xff for x in i.getBytes()]).hex(),
                            "text": str(i), "flow_type": str(i.getFlowType())})
            decode.append(rec)
            log.append(f"start {s:#x}: " + (f"{rec['text']} | length {rec['length']} | flow type {rec['flow_type']}" if i is not None
                                            else "NOT decoded by Ghidra"))
        undecoded = []
        for e, ((lo, hi),) in sorted(bodies.items()):                   # body bytes Ghidra holds no instruction for
            x = lo
            while x <= hi:
                i = listing.getInstructionContaining(A(x))
                if i is None: undecoded.append(x); x += 1
                else: x = i.getAddress().getOffset() + i.getLength()
        log.append(f"body bytes not covered by a Ghidra instruction: {len(undecoded)}" +
                   (" at " + ", ".join(hex(x) for x in undecoded[:40]) if undecoded else ""))
        fl = {"exe_sha256": exe, "program": "catch_fixture2.exe",
              "function_list_sha256": r137_oob_starts.function_list_sha256({e: [tuple(x) for x in r] for e, r in got.items()}),
              "ghidra_release": release,
              "processor_language": f"{prog.getLanguageID()} {prog.getLanguage().getVersion()}.{prog.getLanguage().getMinorVersion()}",
              "compiler_specification": str(prog.getCompilerSpec().getCompilerSpecID()),
              "exporter_sha256": sha(os.path.abspath(__file__)), "functions": [
            {"entry": f"{e:#x}", "source": "DEFAULT", "thunk": False, "external": False,
             "body": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in r]} for e, r in sorted(got.items())]}
        json.dump(fl, open(os.path.join(a.work, "function_list.json"), "w"))
        out = {"exe_sha256": exe, "draw": "compiled catch-continuation fixture", "roots": sorted(f"{e:#x}" for e in got)}
        r137_verify_dump.dump_program(prog, Register, set(got), out)
        out["utc"] = "fixture"; out["tool_sha256"] = sha(r137_verify_dump.__file__)
        dump_path = os.path.join(a.work, "r137_verify_dump_fixture.json"); json.dump(out, open(dump_path, "w"))
        dump_sha = sha(dump_path)
        closure = sorted(got)
        flist_sha = hashlib.sha256("\n".join(f"{e:#x}" for e in closure).encode()).hexdigest()
        img = r137_verify_index.Image(exe_path); fis, rejected = r137_verify_index.funcinfos(img)
        res = r137_verify_index.build(prog, Application, closure, img, fis, rejected, exe, flist_sha,
                                      os.path.basename(dump_path), dump_sha)
        pa, pb = r137_verify_index.write(a.work, "fixture", *res)
        body = r137_oob_starts.collect(prog, Application, AddressSet, exe)
        osha = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        oob_path = os.path.join(a.work, "r137_oob_starts_fixture.json")
        json.dump({"utc": "fixture", "content_sha256": osha, **body}, open(oob_path, "w"))
        proj.close(prog)
    finally:
        proj.close()
    with open(os.path.join(a.work, "build_log.txt"), "w", encoding="utf-8", newline="\n") as fh: fh.write("\n".join(log) + "\n")
    manifest = {"fixture_kind": KIND,
                "truth_basis": "VC++ 2010 SP1 output of catch_fixture2.cpp (/EHa); addresses and bodies from the compiler listing and "
                               "the linker map only (catch_truth.json); fixed Ghidra body / export setup",
                "run_id": uuid.uuid4().hex, "project": "created new in an empty folder by this run",
                "ghidra_release": release, "build_log": "build_log.txt",
                "setup_options": "new project; default loader; no auto-analysis; DisassembleCommand(start, body range, False) per "
                                 "entry / catch funclet / continuation not yet decoded; CreateFunctionCmd(None, entry, body range, "
                                 "DEFAULT) per fixture function; loader-created functions outside the fixture object removed",
                "builder_sha256": sha(os.path.abspath(__file__)), "truth_sha256": sha(a.truth),
                "exe": "catch_fixture2.exe", "exe_sha256": exe, "functions": {f"{e:#x}": r for e, r in sorted(bodies.items())},
                "ghidra_decode": decode, "body_bytes_not_decoded": [hex(x) for x in undecoded],
                "function_list": "function_list.json", "verifier_dump": os.path.basename(dump_path),
                "inbound_index": os.path.basename(pa), "catch_index": os.path.basename(pb),
                "oob_starts": os.path.basename(oob_path), "oob_starts_content_sha256": osha}
    json.dump(manifest, open(os.path.join(a.work, "manifest.json"), "w"), indent=1)
    nd = sum(1 for r in decode if not r["decoded_by_ghidra"])
    print(f"fixture built: {len(bodies)} functions, {len(decode)} starts ({nd} not decoded by Ghidra), "
          f"{len(undecoded)} body bytes without an instruction, exe {exe[:8]}...\n{a.work}")


if __name__ == "__main__":
    main()
