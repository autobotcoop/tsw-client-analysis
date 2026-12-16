"""READ_ONLY with respect to the game project (it is not opened): builds the hand-assembled Ghidra boundary fixture of
SOP Rev 1.37 DRAFT (reviewer's decision of 2026-11-13, Q3) and exports it with the real exporters.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\boundary_fixture_build.py --work <empty folder>

    fixture_kind: HAND_ASSEMBLED_GHIDRA_BOUNDARY_FIXTURE
    truth_basis:  hand-derived machine-code execution plus fixed Ghidra body/export setup

The setup is scripted and reproducible: a minimal PE32 image is written byte by byte from the table below, imported
into a new Ghidra project in the empty work folder WITHOUT auto-analysis, the listed functions are created with
CreateFunctionCmd, the listed loose instructions are disassembled with DisassembleCommand and get no function. No
interactive or manual body edit takes place. The script stops unless the functions and bodies Ghidra then holds are
exactly the expected ones and every loose source is a decoded instruction in no function body.

Code (image base 0x400000; FN = `push ebx; pop ebx; ret 8`, whose interior instruction FN+1 is `pop ebx`):
  0x401000 F0   ret                              image entry point; plain passing function
  0x401010 F1   FN      <- loose 0x401100: jmp F1+1          the rule (source in no body)
  0x401020 F2   FN      <- loose 0x401110: jmp F2            control: transfer to the declared entry
  0x401030 F3   FN      <- .rdata 0x402000: dd F3+1 (relocated)   control: stored address alone
  0x401040 F4   FN      <- loose 0x401120: call F4+1; 0x401125: ret   the rule, call form
  0x401050 F5   push ebx; jmp 0x401070 | 0x401070: nop; 0x401071: pop ebx; 0x401072: ret   (not a bare jmp: Ghidra
                        would make a one-jmp function a thunk and create a second function at its target)
                        <- loose 0x401060: jmp 0x401071      source in a gap between F5's own body ranges
  0x401080 F6   FN      <- function C6 at 0x401090: jmp F6+1  source in another function body (comparison case)
  0x4010a0 F7   FN      <- loose 0x401130: push F7+1 (relocated immediate); pop eax; ret   control: pushed address alone
                loose 0x401140: xor eax, eax; ret             control: out-of-body instructions that are no direct transfer
Hand-derived truth: entered at FN+1 the code pops the caller's return address into ebx and returns through the next
stack dword, removing 8 more bytes: ebx is not preserved and the cleanup is not the entry path's. A summary proven
from the declared entry does not describe that path, so return and preservation summaries must not pass for F1, F4,
F5 and F6; F0, F2, F3 and F7 are entered only at their declared entries and pass (cleanup 0, 8, 8, 8; all four
registers). The loose code at 0x401130 pushes F7+1 and pops it again: the address is never a control-flow target.

Check 2 sub-suite CHECK2_GHIDRA_BOUNDARY_RULE_CASES (reviewer's ruling of 2026-11-13): this fixture is its binary, the
expected results are in boundary_fixture_expected.json, and boundary_fixture_check.py judges them. The setup is run
twice in two empty work folders (two new projects); `boundary_fixture_check.py --compare <A> <B>` requires the same
function-list SHA-256, body ranges, out-of-body start list and inbound-control rows. Each run creates a new Ghidra
project, writes and imports the fixture binary anew, applies the same setup below and touches no other project
(reviewer's confirmation of 2026-11-13); its steps and their results are written to build_log.txt (no time stamp, so
the logs of two runs can be compared), and the manifest records the Ghidra release and the setup options.

Written into the work folder: fixture.exe, function_list.json (the tool's format), r137_verify_dump_fixture.json,
r137_inbound_index_fixture.json, r137_catch_index_fixture.json, r137_oob_starts_fixture.json, manifest.json (paths,
hashes, the setup facts read back from Ghidra). Check with boundary_fixture_check.py."""
import os, sys, json, uuid, struct, hashlib, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_verify_dump, r137_verify_index, r137_oob_starts
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
BASE = 0x400000
FN = bytes.fromhex("535bc20800")
jmp = lambda at, to: b"\xe9" + struct.pack("<i", to - (at + 5))
call = lambda at, to: b"\xe8" + struct.pack("<i", to - (at + 5))
CODE = {0x401000: b"\xc3", 0x401010: FN, 0x401020: FN, 0x401030: FN, 0x401040: FN,
        0x401050: b"\x53" + jmp(0x401051, 0x401070), 0x401060: jmp(0x401060, 0x401071), 0x401070: bytes.fromhex("905bc3"),
        0x401080: FN, 0x401090: jmp(0x401090, 0x401081), 0x4010a0: FN,
        0x401130: b"\x68" + struct.pack("<I", 0x4010a1) + b"\x58\xc3", 0x401140: bytes.fromhex("31c0c3"),
        0x401100: jmp(0x401100, 0x401011), 0x401110: jmp(0x401110, 0x401020),
        0x401120: call(0x401120, 0x401041) + b"\xc3"}
FUNCTIONS = {0x401000: [[0x401000, 0x401000]], 0x401010: [[0x401010, 0x401014]], 0x401020: [[0x401020, 0x401024]],
             0x401030: [[0x401030, 0x401034]], 0x401040: [[0x401040, 0x401044]],
             0x401050: [[0x401050, 0x401055], [0x401070, 0x401072]], 0x401080: [[0x401080, 0x401084]],
             0x401090: [[0x401090, 0x401094]], 0x4010a0: [[0x4010a0, 0x4010a4]]}
LOOSE = [0x401060, 0x401100, 0x401110, 0x401120, 0x401130, 0x401140]      # disassembled, never made functions
LOOSE_STARTS = [0x401060, 0x401100, 0x401110, 0x401120, 0x401125, 0x401130, 0x401135, 0x401136, 0x401140, 0x401142]
PUSHED = (0x401130, 0x4010a1)                                 # loose `push imm32` with a base relocation: F7+1
STORED = (0x402000, 0x401031)                                 # .rdata dword with a base relocation: F3+1


def build_pe():
    text = bytearray(b"\xcc" * 0x400)
    for a, b in CODE.items(): text[a - 0x401000:a - 0x401000 + len(b)] = b
    rdata = bytearray(0x200); struct.pack_into("<I", rdata, STORED[0] - 0x402000, STORED[1])
    reloc = bytearray(0x200)
    struct.pack_into("<IIHH", reloc, 0, 0x1000, 12, (3 << 12) | ((PUSHED[0] + 1) & 0xfff), 0)
    struct.pack_into("<IIHH", reloc, 12, 0x2000, 12, (3 << 12) | (STORED[0] & 0xfff), 0)
    dos = bytearray(0x40); dos[:2] = b"MZ"; struct.pack_into("<I", dos, 0x3c, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14c, 3, 0, 0, 0, 0xe0, 0x0102)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10b, 10, 0, 0x400, 0x400, 0, 0x1000, 0x1000, 0x2000, BASE, 0x1000,
                      0x200, 5, 1, 0, 0, 5, 1, 0, 0x4000, 0x200, 0, 3, 0x40, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8); struct.pack_into("<II", dirs, 5 * 8, 0x3000, 24)
    sec = lambda name, vsz, va, rsz, raw, ch: name.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", vsz, va, rsz, raw, 0, 0, 0, 0, ch)
    secs = sec(b".text", 0x400, 0x1000, 0x400, 0x200, 0x60000020) + sec(b".rdata", 0x200, 0x2000, 0x200, 0x600, 0x40000040) + \
        sec(b".reloc", 0x200, 0x3000, 0x200, 0x800, 0x42000040)
    head = bytes(dos) + b"PE\0\0" + coff + opt + bytes(dirs) + secs
    assert len(opt) == 96 and len(head) <= 0x200
    return head.ljust(0x200, b"\0") + bytes(text) + bytes(rdata) + bytes(reloc)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    if os.listdir(a.work): raise SystemExit(f"--work must be empty: {a.work}")
    exe_path = os.path.join(a.work, "fixture.exe")
    open(exe_path, "wb").write(build_pe())
    exe = hashlib.sha256(open(exe_path, "rb").read()).hexdigest()
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from java.io import File
    from ghidra.framework import Application
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.lang import Register
    from ghidra.program.model.address import AddressSet
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.util.task import TaskMonitor
    os.makedirs(os.path.join(a.work, "project"))
    log = [f"fixture.exe written from the builder's table, SHA-256 {exe}",
           "GhidraProject.createProject(<work>/project, boundary_fixture) in an empty folder; no existing project opened"]
    proj = GhidraProject.createProject(os.path.join(a.work, "project"), "boundary_fixture", True)
    try:
        prog = proj.importProgram(File(exe_path))                       # no analyze(): nothing but the script below
        release = f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}"
        log += [f"Ghidra {release}; language {prog.getLanguageID()} {prog.getLanguage().getVersion()}."
                f"{prog.getLanguage().getMinorVersion()}; compiler specification {prog.getCompilerSpec().getCompilerSpecID()}",
                "importProgram(fixture.exe) with the default loader; analyze() NOT called (no auto-analysis)"]
        fm = prog.getFunctionManager(); listing = prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda x: sp.getAddress(x)
        tx = prog.startTransaction("boundary fixture setup")
        try:
            for e in sorted(FUNCTIONS):
                d = DisassembleCommand(A(e), None, True).applyTo(prog, TaskMonitor.DUMMY)
                c = CreateFunctionCmd(A(e)).applyTo(prog, TaskMonitor.DUMMY)
                log.append(f"{e:#x}: DisassembleCommand(addr, None, True) -> {bool(d)}; CreateFunctionCmd(addr) -> {bool(c)}")
            for s in LOOSE:
                d = DisassembleCommand(A(s), None, True).applyTo(prog, TaskMonitor.DUMMY)
                log.append(f"{s:#x}: DisassembleCommand(addr, None, True) -> {bool(d)}; no function created")
        finally:
            prog.endTransaction(tx, True)
        got = {f.getEntryPoint().getOffset(): [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()]
                                               for r in f.getBody().getAddressRanges()]
               for f in fm.getFunctions(True) if not f.isExternal()}
        log += [f"function {e:#x}: body " + ", ".join(f"{lo:#x}-{hi:#x}" for lo, hi in r) for e, r in sorted(got.items())]
        if got != FUNCTIONS:
            raise SystemExit(f"[STOP] Ghidra's functions / bodies differ from the fixture's: {json.dumps({hex(k): v for k, v in got.items()})}")
        setup = []
        for s in LOOSE_STARTS:
            i = listing.getInstructionAt(A(s)); g = fm.getFunctionContaining(A(s))
            setup.append({"address": s, "decoded_by_ghidra": i is not None, "ghidra_text": str(i) if i is not None else None,
                          "in_a_function_body": g is not None})
            log.append(f"loose start {s:#x}: decoded by Ghidra {i is not None} ({i}); in a function body {g is not None}")
            if i is None or g is not None: raise SystemExit(f"[STOP] loose source {s:#x} is not a decoded instruction outside every body")
        # the tool's function list
        fl = {"exe_sha256": exe, "program": "fixture.exe",
              "function_list_sha256": r137_oob_starts.function_list_sha256({e: [tuple(x) for x in r] for e, r in got.items()}),
              "ghidra_release": f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}",
              "processor_language": f"{prog.getLanguageID()} {prog.getLanguage().getVersion()}.{prog.getLanguage().getMinorVersion()}",
              "compiler_specification": str(prog.getCompilerSpec().getCompilerSpecID()),
              "exporter_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(), "functions": [
            {"entry": f"{e:#x}", "source": "DEFAULT", "thunk": False, "external": False,
             "body": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in r]} for e, r in sorted(got.items())]}
        json.dump(fl, open(os.path.join(a.work, "function_list.json"), "w"))
        # the verifier's dump (every function is a root), with the real dump code
        out = {"exe_sha256": exe, "draw": "boundary fixture", "roots": sorted(f"{e:#x}" for e in got)}
        r137_verify_dump.dump_program(prog, Register, set(got), out)
        out["utc"] = "fixture"; out["tool_sha256"] = hashlib.sha256(open(r137_verify_dump.__file__, "rb").read()).hexdigest()
        dump_path = os.path.join(a.work, "r137_verify_dump_fixture.json"); json.dump(out, open(dump_path, "w"))
        dump_sha = hashlib.sha256(open(dump_path, "rb").read()).hexdigest()
        # the two verifier indexes, with the real index code
        closure = sorted(got)
        flist_sha = hashlib.sha256("\n".join(f"{e:#x}" for e in closure).encode()).hexdigest()
        img = r137_verify_index.Image(exe_path); fis, rejected = r137_verify_index.funcinfos(img)
        res = r137_verify_index.build(prog, Application, closure, img, fis, rejected, exe, flist_sha,
                                      os.path.basename(dump_path), dump_sha)
        pa, pb = r137_verify_index.write(a.work, "fixture", *res)
        # the tool's out-of-body start list, with the real export code
        body = r137_oob_starts.collect(prog, Application, AddressSet, exe)
        sha = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        oob_path = os.path.join(a.work, "r137_oob_starts_fixture.json")
        json.dump({"utc": "fixture", "content_sha256": sha, **body}, open(oob_path, "w"))
        proj.close(prog)
    finally:
        proj.close()
    with open(os.path.join(a.work, "build_log.txt"), "w", encoding="utf-8", newline="\n") as fh: fh.write("\n".join(log) + "\n")
    manifest = {"fixture_kind": "HAND_ASSEMBLED_GHIDRA_BOUNDARY_FIXTURE",
                "truth_basis": "hand-derived machine-code execution plus fixed Ghidra body/export setup",
                "run_id": uuid.uuid4().hex, "project": "created new in an empty folder by this run",
                "pushed_address": {"at": PUSHED[0], "value": PUSHED[1]},
                "ghidra_release": release, "build_log": "build_log.txt",
                "setup_options": "new project; default loader; no auto-analysis; DisassembleCommand(addr, None, True) and "
                                 "CreateFunctionCmd(addr) per listed function, DisassembleCommand only per loose start",
                "builder_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(),
                "exe": "fixture.exe", "exe_sha256": exe, "functions": {f"{e:#x}": r for e, r in sorted(FUNCTIONS.items())},
                "loose_sources": setup, "stored_address": {"at": STORED[0], "value": STORED[1]},
                "function_list": "function_list.json", "verifier_dump": os.path.basename(dump_path),
                "inbound_index": os.path.basename(pa), "catch_index": os.path.basename(pb),
                "oob_starts": os.path.basename(oob_path), "oob_starts_content_sha256": sha}
    json.dump(manifest, open(os.path.join(a.work, "manifest.json"), "w"), indent=1)
    print(f"fixture built: {len(FUNCTIONS)} functions, {len(setup)} loose instruction starts, exe {exe[:8]}...\n{a.work}")


if __name__ == "__main__":
    main()
