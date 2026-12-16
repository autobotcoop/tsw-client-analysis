"""READ_ONLY with respect to the game project (it is not opened): builds the hand-assembled control-transfer
classification fixture of SOP Rev 1.37 DRAFT (reviewer's rulings of 2026-11-13 on the prefixed near return and its
follow-up, Q9 / Q10) and exports it with the real exporters.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\xfer_fixture_build.py --work <empty folder>

    fixture_kind: HAND_ASSEMBLED_CONTROL_TRANSFER_FIXTURE
    truth_basis:  hand-assembled byte sequences, canonical classification from the approved mapping; fixed Ghidra
                  body / export setup

Check 2 sub-suite CHECK2_CONTROL_TRANSFER_CLASSIFICATION_CASES: this fixture is its binary, the expected records are
in xfer_fixture_expected.json, xfer_fixture_check.py judges them. It uses the pristine import process of the boundary
fixture (boundary_fixture_build.py): a minimal PE32 image written byte by byte from the table below, imported into a
new Ghidra project in the empty work folder WITHOUT auto-analysis.

Setup, scripted and reproducible, no interactive edit. The condition tested is the classification of an instruction,
not Ghidra's body ownership, so both implementations must see the same bytes, including the instruction after a
transfer (the no-fall-through cases). Therefore:
  - every instruction start of the table is disassembled on its own (DisassembleCommand(start, <the function's byte
    range>, False)) unless an earlier command already decoded an instruction there;
  - every function gets its body explicitly: CreateFunctionCmd(None, entry, <the function's byte range>, DEFAULT).
What Ghidra then holds at each table start (decoded or not, length, bytes, mnemonic, flow type, flows, fall-through)
is read back and written to the manifest AS FOUND. A start Ghidra does not decode, or decodes with another length, is
not a setup failure: the builder does not stop on it and does not alter the table (reviewer's ruling Q9: a fixture is
not altered to conceal a decoder disagreement); the checker reports it as DECODER_CLASSIFICATION_DIFFERENCE. The
builder stops only when the function entries or the explicit bodies are not the table's.

Code (image base 0x400000; one function per 0x10; `|` separates instructions):
  near returns          0x401000 C3            0x401010 C2 08 00      0x401020 F3 C3         0x401030 F2 C3
                        0x401040 F3 C2 08 00   0x401050 F2 C2 08 00   0x401060 F3 C3 | C2 08 00
  unsupported, each     0x401070 CB (retf)     0x401080 CA 08 00 (retf 8)   0x401090 CF (iretd)   0x4010a0 66 C3
  followed by C2 08 00  0x4010b0 CD 29 (int)   0x4010c0 EA .. (jmp far ptr) 0x4010d0 9A .. (call far ptr)
                        0x4010e0 FF 28 (jmp far [eax])  0x4010f0 FF 18 (call far [eax])  0x401110 CE (into)
                        0x401200 66 C2 08 00
  far-return control    0x401100 CB alone
  mixed / unreached     0x401120 74 01 | C3 | CB       0x401130 C3 | CB
  plain controls        0x401140 jmp 0x4011a0          0x401150 call 0x4011b0 | C3     0x401160 74 01 | 90 | C3
                        0x401170 CC   0x401180 0F 0B   0x401190 F4   0x4011a0 C2 04 00   0x4011b0 C3
                        0x4011c0 E2 01 | 90 | C3 (loop)       0x4011d0 E3 01 | 90 | C3 (jecxz)
                        0x4011e0 FF 20 (jmp [eax])            0x4011f0 FF 10 | C3 (call [eax]; ret)
  added by the ruling   0x401210 2E C3 (near return behind a legacy prefix that is not 66)
  on step 1 (Q9)        0x401220 66 CF | C2 08 00 (operand-size-prefixed interrupt return)
                        0x401230 E1 01 | 90 | C3 (loope)      0x401240 E0 01 | 90 | C3 (loopne)
                        0x401250 67 E3 01 | 90 | C3 (jcxz: jecxz with the address-size prefix)
  added by the ruling   0x401260 E2 01 | C3 | 31 DB | C3 (loop to a block that clears ebx; target not the fall-through)
  on LOOP_FAMILY_EDGE_  0x401270 E1 01 | C3 | 31 F6 | C3 (loope to a block that clears esi)
  MISSING (Q4)          0x401280 E0 01 | C3 | C2 08 00 (loopne to a ret 8)
  added by the step 5b  0x401290 9B D9 38 | C3 (fstcw [eax])   0x4012a0 9B DD 38 | C3 (fstsw [eax])
  ruling (Q3, S3.12)    0x4012b0 9B DF E0 | C3 (fstsw ax): the FWAIT representation difference, two-sided
.rdata 0x402000: dd 0x401000 with a base relocation (a stored entry address; keeps the image's relocation directory).

Written into the work folder: fixture.exe, function_list.json (the tool's format), r137_verify_dump_fixture.json,
r137_inbound_index_fixture.json, r137_catch_index_fixture.json, r137_oob_starts_fixture.json, build_log.txt (no time
stamp), manifest.json (paths, hashes, Ghidra's decode of every table start). Check with xfer_fixture_check.py."""
import os, sys, json, uuid, struct, hashlib, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_verify_dump, r137_verify_index, r137_oob_starts
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
BASE = 0x400000
H = bytes.fromhex
RET8 = H("c20800")
rel32 = lambda op, at, to: op + struct.pack("<i", to - (at + 5))
# entry -> the function's instructions, in address order
TABLE = {
    0x401000: [H("c3")], 0x401010: [H("c20800")], 0x401020: [H("f3c3")], 0x401030: [H("f2c3")],
    0x401040: [H("f3c20800")], 0x401050: [H("f2c20800")], 0x401060: [H("f3c3"), RET8],
    0x401070: [H("cb"), RET8], 0x401080: [H("ca0800"), RET8], 0x401090: [H("cf"), RET8], 0x4010a0: [H("66c3"), RET8],
    0x4010b0: [H("cd29"), RET8], 0x4010c0: [H("ea000000001000"), RET8], 0x4010d0: [H("9a000000001000"), RET8],
    0x4010e0: [H("ff28"), RET8], 0x4010f0: [H("ff18"), RET8], 0x401100: [H("cb")], 0x401110: [H("ce"), RET8],
    0x401120: [H("7401"), H("c3"), H("cb")], 0x401130: [H("c3"), H("cb")],
    0x401140: [rel32(b"\xe9", 0x401140, 0x4011a0)], 0x401150: [rel32(b"\xe8", 0x401150, 0x4011b0), H("c3")],
    0x401160: [H("7401"), H("90"), H("c3")], 0x401170: [H("cc")], 0x401180: [H("0f0b")], 0x401190: [H("f4")],
    0x4011a0: [H("c20400")], 0x4011b0: [H("c3")], 0x4011c0: [H("e201"), H("90"), H("c3")],
    0x4011d0: [H("e301"), H("90"), H("c3")], 0x4011e0: [H("ff20")], 0x4011f0: [H("ff10"), H("c3")],
    0x401200: [H("66c20800"), RET8],
    # added by the reviewer's ruling on step 1 (Q9, 2026-11-13)
    0x401210: [H("2ec3")], 0x401220: [H("66cf"), RET8], 0x401230: [H("e101"), H("90"), H("c3")],
    0x401240: [H("e001"), H("90"), H("c3")], 0x401250: [H("67e301"), H("90"), H("c3")],
    # added by the reviewer's ruling on LOOP_FAMILY_EDGE_MISSING (Q4, 2026-11-13): the loop target is not the fall-through
    0x401260: [H("e201"), H("c3"), H("31db"), H("c3")], 0x401270: [H("e101"), H("c3"), H("31f6"), H("c3")],
    0x401280: [H("e001"), H("c3"), H("c20800")],
    # added by the ruling on the step 5b paper (Q3, 2026-11-15; amendment 14 S3.12): the three FWAIT byte-span forms,
    # one table instruction each in the Ghidra form (the tool's decoder cuts WAIT + the unprefixed instruction)
    0x401290: [H("9bd938"), H("c3")], 0x4012a0: [H("9bdd38"), H("c3")], 0x4012b0: [H("9bdfe0"), H("c3")]}
STORED = (0x402000, 0x401000)                                 # .rdata dword with a base relocation: an entry address


def starts():
    """[(entry, start, bytes)] of every table instruction; {entry: [[lo, hi]]} of the explicit bodies."""
    out, bodies = [], {}
    for e, seq in sorted(TABLE.items()):
        a = e
        for b in seq: out.append((e, a, b)); a += len(b)
        bodies[e] = [[e, a - 1]]
    return out, bodies


def build_pe():
    text = bytearray(b"\xcc" * 0x400)
    for e, seq in TABLE.items():
        b = b"".join(seq); text[e - 0x401000:e - 0x401000 + len(b)] = b
    rdata = bytearray(0x200); struct.pack_into("<I", rdata, STORED[0] - 0x402000, STORED[1])
    reloc = bytearray(0x200)
    struct.pack_into("<IIHH", reloc, 0, 0x2000, 12, (3 << 12) | (STORED[0] & 0xfff), 0)
    dos = bytearray(0x40); dos[:2] = b"MZ"; struct.pack_into("<I", dos, 0x3c, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14c, 3, 0, 0, 0, 0xe0, 0x0102)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10b, 10, 0, 0x400, 0x400, 0, 0x1000, 0x1000, 0x2000, BASE, 0x1000,
                      0x200, 5, 1, 0, 0, 5, 1, 0, 0x4000, 0x200, 0, 3, 0x40, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8); struct.pack_into("<II", dirs, 5 * 8, 0x3000, 12)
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
    table, bodies = starts()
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
    log = [f"fixture.exe written from the builder's table, SHA-256 {exe}",
           "GhidraProject.createProject(<work>/project, xfer_fixture) in an empty folder; no existing project opened"]
    proj = GhidraProject.createProject(os.path.join(a.work, "project"), "xfer_fixture", True)
    try:
        prog = proj.importProgram(File(exe_path))                       # no analyze(): nothing but the script below
        release = f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}"
        log += [f"Ghidra {release}; language {prog.getLanguageID()} {prog.getLanguage().getVersion()}."
                f"{prog.getLanguage().getMinorVersion()}; compiler specification {prog.getCompilerSpec().getCompilerSpecID()}",
                "importProgram(fixture.exe) with the default loader; analyze() NOT called (no auto-analysis)"]
        fm = prog.getFunctionManager(); listing = prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda x: sp.getAddress(x)
        rng = lambda e: AddressSet(A(bodies[e][0][0]), A(bodies[e][0][1]))
        tx = prog.startTransaction("control-transfer fixture setup")
        try:
            for e, s, b in table:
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
            raise SystemExit(f"[STOP] Ghidra's functions / bodies differ from the table's: {json.dumps({hex(k): v for k, v in got.items()})}")
        decode = []
        for e, s, b in table:
            i = listing.getInstructionAt(A(s)); c = listing.getInstructionContaining(A(s)) if i is None else None
            rec = {"function": e, "address": s, "table_bytes": b.hex(), "decoded_by_ghidra": i is not None}
            if i is not None:
                rec.update({"length": i.getLength(), "bytes": bytes([x & 0xff for x in i.getBytes()]).hex(),
                            "mnemonic": str(i.getMnemonicString()), "text": str(i), "flow_type": str(i.getFlowType()),
                            "flows": [x.getOffset() for x in (i.getFlows() or [])],
                            "fall_through": i.getFallThrough().getOffset() if i.getFallThrough() is not None else None})
            elif c is not None:
                rec["inside_instruction_at"] = c.getAddress().getOffset()
            decode.append(rec)
            log.append(f"table start {s:#x} ({b.hex()}): " + (f"{rec['text']} | length {rec['length']} | flow type {rec['flow_type']} | "
                       f"fall-through {'none' if rec['fall_through'] is None else hex(rec['fall_through'])}" if i is not None else "NOT decoded by Ghidra"))
        fl = {"exe_sha256": exe, "program": "fixture.exe",
              "function_list_sha256": r137_oob_starts.function_list_sha256({e: [tuple(x) for x in r] for e, r in got.items()}),
              "ghidra_release": release,
              "processor_language": f"{prog.getLanguageID()} {prog.getLanguage().getVersion()}.{prog.getLanguage().getMinorVersion()}",
              "compiler_specification": str(prog.getCompilerSpec().getCompilerSpecID()),
              "exporter_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(), "functions": [
            {"entry": f"{e:#x}", "source": "DEFAULT", "thunk": False, "external": False,
             "body": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in r]} for e, r in sorted(got.items())]}
        json.dump(fl, open(os.path.join(a.work, "function_list.json"), "w"))
        out = {"exe_sha256": exe, "draw": "control-transfer fixture", "roots": sorted(f"{e:#x}" for e in got)}
        r137_verify_dump.dump_program(prog, Register, set(got), out)
        out["utc"] = "fixture"; out["tool_sha256"] = hashlib.sha256(open(r137_verify_dump.__file__, "rb").read()).hexdigest()
        dump_path = os.path.join(a.work, "r137_verify_dump_fixture.json"); json.dump(out, open(dump_path, "w"))
        dump_sha = hashlib.sha256(open(dump_path, "rb").read()).hexdigest()
        closure = sorted(got)
        flist_sha = hashlib.sha256("\n".join(f"{e:#x}" for e in closure).encode()).hexdigest()
        img = r137_verify_index.Image(exe_path); fis, rejected = r137_verify_index.funcinfos(img)
        res = r137_verify_index.build(prog, Application, closure, img, fis, rejected, exe, flist_sha,
                                      os.path.basename(dump_path), dump_sha)
        pa, pb = r137_verify_index.write(a.work, "fixture", *res)
        body = r137_oob_starts.collect(prog, Application, AddressSet, exe)
        sha = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        oob_path = os.path.join(a.work, "r137_oob_starts_fixture.json")
        json.dump({"utc": "fixture", "content_sha256": sha, **body}, open(oob_path, "w"))
        proj.close(prog)
    finally:
        proj.close()
    with open(os.path.join(a.work, "build_log.txt"), "w", encoding="utf-8", newline="\n") as fh: fh.write("\n".join(log) + "\n")
    manifest = {"fixture_kind": "HAND_ASSEMBLED_CONTROL_TRANSFER_FIXTURE",
                "truth_basis": "hand-assembled byte sequences, canonical classification from the approved mapping; "
                               "fixed Ghidra body / export setup",
                "run_id": uuid.uuid4().hex, "project": "created new in an empty folder by this run",
                "ghidra_release": release, "build_log": "build_log.txt",
                "setup_options": "new project; default loader; no auto-analysis; DisassembleCommand(start, body range, False) "
                                 "per table start not yet decoded; CreateFunctionCmd(None, entry, body range, DEFAULT) per function",
                "builder_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(),
                "exe": "fixture.exe", "exe_sha256": exe, "functions": {f"{e:#x}": r for e, r in sorted(bodies.items())},
                "ghidra_decode": decode, "stored_address": {"at": STORED[0], "value": STORED[1]},
                "function_list": "function_list.json", "verifier_dump": os.path.basename(dump_path),
                "inbound_index": os.path.basename(pa), "catch_index": os.path.basename(pb),
                "oob_starts": os.path.basename(oob_path), "oob_starts_content_sha256": sha}
    json.dump(manifest, open(os.path.join(a.work, "manifest.json"), "w"), indent=1)
    nd = sum(1 for r in decode if not r["decoded_by_ghidra"])
    print(f"fixture built: {len(bodies)} functions, {len(decode)} table instructions ({nd} not decoded by Ghidra), exe {exe[:8]}...\n{a.work}")


if __name__ == "__main__":
    main()
