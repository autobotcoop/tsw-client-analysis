"""READ_ONLY with respect to the game project (it is not opened): builds the hand-assembled fixture of the independent
D10 entry scan of check 3 (r137_d10.py, r137_d10_dump.py; readings r16..r21 of 2026-11-15) and dumps it with the real
dumper, so that the scan is tested on Ghidra's own decoding (operand texts, register inputs / outputs, flow types).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\d10_fixture_build.py --work <empty folder>

    fixture_kind: HAND_ASSEMBLED_D10_ENTRY_SCAN_FIXTURE
    truth_basis:  hand-assembled byte sequences; expected results derived by hand from the DRAFT rule *This at entry*
                  and the membership paragraph with readings r17..r21 (tools/ghidra/d10_fixture_expected.json)

Import process as s3c14_fixture_build.py (minimal PE32 written byte by byte, new Ghidra project in an empty folder, no
auto-analysis, explicit disassembly of every table instruction start, explicit bodies). One function per 0x40 from
0x401000; a case is a list of chunks (offset, [instruction hex]); the body is the union of the chunks.
Written into the work folder: fixture.exe, r137_d10_dump_fixture.jsonl, build_log.txt, manifest.json.
Check with d10_fixture_check.py --work <folder>."""
import os, sys, json, uuid, struct, hashlib, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_d10_dump
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
BASE = 0x400000
KIND = "HAND_ASSEMBLED_D10_ENTRY_SCAN_FIXTURE"
TEXT_SIZE = 0x1000
F = lambda n: 0x401000 + 0x40 * n


def call0(n):
    """call 0x401000 placed at the entry of case n."""
    return "e8" + (0x401000 - (F(n) + 5)).to_bytes(4, "little", signed=True).hex()


R = ["8b01", "c3"]                     # mov eax, [ecx] | ret
CASES = {
    0: [(0, R)], 1: [(0, ["51"] + R)], 2: [(0, ["33c9"] + R)], 3: [(0, ["2bc9"] + R)],
    4: [(0, ["83c104", "c3"])], 5: [(0, ["41", "c3"])], 6: [(0, ["8d4904", "c3"])], 7: [(0, ["8b4904", "c3"])],
    8: [(0, ["91", "c3"])], 9: [(0, ["0fbae101", "c3"])], 10: [(0, ["0fbae901", "c3"])],
    11: [(0, ["8b4c2404"] + R)], 12: [(0, ["b101"] + R)], 13: [(0, ["84c9", "c3"])], 14: [(0, ["0fb6c9"] + R)],
    15: [(0, ["8809", "c3"])], 16: [(0, ["d3e1", "c3"])], 17: [(0, ["f3a5"] + R)], 18: [(0, ["0fa2"] + R)],
    19: [(0, ["60", "c3"])], 20: [(0, ["cc"] + R)], 21: [(0, ["0f0b"] + R)], 22: [(0, ["f4"] + R)],
    23: [(0, [call0(23)] + R)], 24: [(0, ["ffe0"] + R)], 25: [(0, ["8b01", "ebfc"])],
    26: [(0, ["90", "8b01", "75fc", "c3"])], 27: [(0, ["90", "8b01", "e2fc", "c3"])], 28: [(0, ["90", "c3", "ebfd"])],
    29: [(0, ["0f1f01"] + R)], 30: [(0, ["cb"] + R)], 31: [(0, ["6bc805"] + R)], 32: [(0, ["0fafc8", "c3"])],
    33: [(0, ["31c9"] + R)], 34: [(0, ["90"]), (2, R)], 35: [(0, ["c3"])], 36: [(0, ["f3c3"] + R)],
    37: [(0, ["0fb7c1"] + R)], 38: [(0, ["e300"] + R)], 39: [(0, ["6bc905", "c3"])],
    40: [(0, ["0fc1c8", "c3"])], 41: [(0, ["0fc1c1", "c3"])], 42: [(0, ["0fb1c8", "c3"])],
    43: [(0, ["8809"] + R)], 44: [(0, ["d3e1"] + R)], 45: [(0, ["b101", "8809", "c3"])],
    # r30 (Part A implementation ruling; Fable's CASE TABLE r30): bswap / shld / shrd ecx, two-operand imul with a
    # memory source, one-operand imul, cmpxchg with ecx as destination and as source
    46: [(0, ["0fc9", "c3"])], 47: [(0, ["0fa4c104", "c3"])], 48: [(0, ["0facc104", "c3"])],
    49: [(0, ["0fa4c804", "c3"])], 50: [(0, ["660fa4c104", "c3"])], 51: [(0, ["0faf08", "c3"])],
    52: [(0, ["f7e9", "c3"])], 53: [(0, ["0fb1c1", "c3"])], 54: [(0, ["0fb108", "c3"])],
}


def starts():
    """[(entry, start, bytes)] of every table instruction; {entry: [[lo, hi]]} of the explicit bodies."""
    out, bodies = [], {}
    for n, chunks in sorted(CASES.items()):
        e = F(n); rs = []
        for off, seq in chunks:
            a = e + off
            for hx in seq:
                b = bytes.fromhex(hx); out.append((e, a, b)); a += len(b)
            rs.append([e + off, a - 1])
        assert a - e <= 0x40
        bodies[e] = rs
    return out, bodies


def build_pe(table, text_size=TEXT_SIZE):
    """text_size: a multiple of 0x1000 (B-2b: the negative-this fixture outgrew 0x1000; every instruction must fit, a
    slice past the end of the buffer would otherwise be appended at the wrong place)."""
    assert text_size % 0x1000 == 0
    text = bytearray(b"\xcc" * text_size)
    for e, s, b in table:
        assert s - 0x401000 + len(b) <= text_size, f"instruction at {s:#x} outside the .text of {text_size:#x} bytes"
        text[s - 0x401000:s - 0x401000 + len(b)] = b
    dos = bytearray(0x40); dos[:2] = b"MZ"; struct.pack_into("<I", dos, 0x3c, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14c, 1, 0, 0, 0, 0xe0, 0x0103)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10b, 10, 0, text_size, 0, 0, 0x1000, 0x1000, 0x1000 + text_size, BASE,
                      0x1000, 0x200, 5, 1, 0, 0, 5, 1, 0, 0x1000 + text_size, 0x200, 0, 3, 0x40, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8)
    sec = b".text".ljust(8, b"\0") + struct.pack("<IIIIIIHHI", text_size, 0x1000, text_size, 0x200, 0, 0, 0, 0, 0x60000020)
    head = bytes(dos) + b"PE\0\0" + coff + opt + bytes(dirs) + sec
    assert len(opt) == 96 and len(head) <= 0x200
    return head.ljust(0x200, b"\0") + bytes(text)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    if os.listdir(a.work): raise SystemExit(f"--work must be empty: {a.work}")
    table, bodies = starts()
    exe_path = os.path.join(a.work, "fixture.exe")
    open(exe_path, "wb").write(build_pe(table))
    exe = hashlib.sha256(open(exe_path, "rb").read()).hexdigest()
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
           "GhidraProject.createProject(<work>/project, d10_fixture) in an empty folder; no existing project opened"]
    proj = GhidraProject.createProject(os.path.join(a.work, "project"), "d10_fixture", True)
    try:
        prog = proj.importProgram(File(exe_path))                       # no analyze(): nothing but the script below
        release = f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}"
        log += [f"Ghidra {release}; language {prog.getLanguageID()}",
                "importProgram(fixture.exe) with the default loader; analyze() NOT called (no auto-analysis)"]
        fm = prog.getFunctionManager(); listing = prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda x: sp.getAddress(x)

        def aset(rs):
            s = AddressSet()
            for lo, hi in rs: s.addRange(A(lo), A(hi))
            return s
        tx = prog.startTransaction("d10 fixture setup")
        try:
            for e, s, b in table:
                if listing.getInstructionAt(A(s)) is not None:
                    log.append(f"{s:#x}: already decoded by an earlier command; no command"); continue
                d = DisassembleCommand(A(s), aset(bodies[e]), False).applyTo(prog, TaskMonitor.DUMMY)
                log.append(f"{s:#x}: DisassembleCommand(start, body of {e:#x}, False) -> {bool(d)}")
            for e in sorted(bodies):
                c = CreateFunctionCmd(None, A(e), aset(bodies[e]), SourceType.DEFAULT).applyTo(prog, TaskMonitor.DUMMY)
                log.append(f"{e:#x}: CreateFunctionCmd(None, entry, body, DEFAULT) -> {bool(c)}")
        finally:
            prog.endTransaction(tx, True)
        got = {f.getEntryPoint().getOffset(): [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()]
                                               for r in f.getBody().getAddressRanges()]
               for f in fm.getFunctions(True) if not f.isExternal()}
        if got != bodies:
            raise SystemExit(f"[STOP] Ghidra's functions / bodies differ from the table's: {json.dumps({hex(k): v for k, v in got.items()})}")
        decode = []
        for e, s, b in table:
            i = listing.getInstructionAt(A(s))
            rec = {"function": e, "address": s, "table_bytes": b.hex(), "decoded_by_ghidra": i is not None}
            if i is not None:
                rec.update({"length": i.getLength(), "text": str(i), "flow_type": str(i.getFlowType())})
            decode.append(rec)
            log.append(f"table start {s:#x} ({b.hex()}): " + (f"{rec['text']} | length {rec['length']} | flow type {rec['flow_type']}"
                                                              if i is not None else "NOT decoded by Ghidra"))
        dump_path = os.path.join(a.work, "r137_d10_dump_fixture.jsonl")
        tr = r137_d10_dump.dump_program(prog, Register, dump_path, exe, {"utc": "fixture"})
        proj.close(prog)
    finally:
        proj.close()
    with open(os.path.join(a.work, "build_log.txt"), "w", encoding="utf-8", newline="\n") as fh: fh.write("\n".join(log) + "\n")
    manifest = {"fixture_kind": KIND, "run_id": uuid.uuid4().hex, "ghidra_release": release,
                "builder_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(),
                "exe": "fixture.exe", "exe_sha256": exe, "functions": {f"{e:#x}": r for e, r in sorted(bodies.items())},
                "ghidra_decode": decode, "dump": os.path.basename(dump_path),
                "dump_sha256": hashlib.sha256(open(dump_path, "rb").read()).hexdigest(), "dump_trailer": tr}
    json.dump(manifest, open(os.path.join(a.work, "manifest.json"), "w"), indent=1)
    nd = sum(1 for r in decode if not r["decoded_by_ghidra"])
    print(f"fixture built: {len(bodies)} functions, {len(decode)} table instructions ({nd} not decoded by Ghidra), exe {exe[:8]}...\n{a.work}")


if __name__ == "__main__":
    main()
