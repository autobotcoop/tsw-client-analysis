"""READ_ONLY with respect to the game project (it is not opened): builds the hand-assembled fixture of the negative-`this`
control strata of check 3 (r137_negthis.py, r137_negthis_dump.py; readings r22..r28 of 2026-11-15) and dumps it with
the real dumper, so that the script is tested on Ghidra's own decoding.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\negthis_fixture_build.py --work <empty folder>

    fixture_kind: HAND_ASSEMBLED_NEGTHIS_CONTROL_FIXTURE
    truth_basis:  hand-assembled byte sequences; expected results derived by hand from the DRAFT membership paragraph
                  (Q9) with readings r22..r28 (tools/ghidra/negthis_fixture_expected.json)

Import process as d10_fixture_build.py (its PE writer is reused): new Ghidra project in an empty folder, no
auto-analysis, explicit disassembly of every table instruction start, explicit bodies. One function per 0x40 from
0x401000. Written into the work folder: fixture.exe, r137_negthis_dump_fixture.jsonl, build_log.txt, manifest.json.
Check with negthis_fixture_check.py --work <folder>."""
import os, sys, json, uuid, hashlib, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_negthis_dump, d10_fixture_build as B
KIND = "HAND_ASSEMBLED_NEGTHIS_CONTROL_FIXTURE"
F = B.F


def call(n, off):
    """call 0x401000 placed at offset off of case n."""
    return "e8" + (0x401000 - (F(n) + off + 5)).to_bytes(4, "little", signed=True).hex()


A = ["8b41fc", "c3"]                     # mov eax, [ecx - 4] | ret
CASES = {
    0: A, 1: A, 2: A, 3: ["8bf1", "8b46fc", "c3"], 4: ["8d7108", "8b46fc", "c3"], 5: ["83c108", "8b41fc", "c3"],
    6: ["83c108", "83e908", "8b41fc", "c3"], 7: ["85c0", "7402", "8bf1", "8b46fc", "c3"],
    8: ["85c0", "7402", "8b0a", "8b41fc", "c3"], 9: ["85c0", "7405", "83c104", "eb02", "8b0a", "8b41fc", "c3"],
    10: ["8bc1", call(10, 2), "8b50fc", "c3"], 11: [call(11, 0), "8b41fc", "c3"], 12: ["85c0", "7402", "b101", "8b41fc", "c3"],
    13: ["51", "5e", "8b46fc", "c3"], 14: ["87ce", "8b46fc", "c3"], 15: ["0f1849fc", "c3"], 16: ["0f1f41fc", "c3"],
    17: ["8d41fc", "c3"], 18: ["8b4411fc", "c3"], 19: ["648b41fc", "c3"], 20: ["3e8b41fc", "c3"],
    21: ["ffe0", "8b41fc", "c3"], 22: ["85c0", "7403", "8b41fc", "c3"], 23: ["9bd979fc", "c3"], 24: ["d941fc", "c3"],
    25: ["8b41fc", "83c104", "85c0", "75f6", "c3"], 26: ["83c1f8", "8b41fc", "c3"], 27: ["41", "49", "8b41fc", "c3"],
    28: ["ff51fc", "ff61fc"], 29: ["8941fc", "c3"], 30: ["8b41fc", "8b51f8", "c3"], 31: ["8bf1", "8b0a", "8b46fc", "c3"],
    32: ["668bf1", "8b46fc", "c3"], 33: ["8d741108", "8b46fc", "c3"], 34: ["8d31", "8b46fc", "c3"],
    35: ["85c0", "7402", "8bf1", "8b46fc", "c3"], 36: A, 37: ["8d7108", "8b46fc", "c3"], 38: ["87f1", "8b46fc", "c3"],
    # batch A-1/A-2 (ruling Q-A1 / r29, Fable's case table [1]-[13])
    39: ["8b41f8", "c3"], 40: ["8d710c", "8b46f8", "c3"], 41: ["8d710c", "8b46f8", "c3"], 42: ["8b41fc", "c3"],
    43: ["8d7104", "8b46f8", "c3"], 44: ["85c0", "7403", "83c104", "8b41f8", "c3"],
    45: ["85c0", "7402", "8b0a", "8b41f8", "c3"], 46: ["8b41fc", "83c104", "85c0", "75f6", "c3"],
    47: ["85c0", "7405", call(47, 4), "8b41f8", "c3"], 48: ["85c0", "7403", "83c104", "8b41f8", "c3"],
    49: ["0f1f41f8", "c3"], 50: ["85c0", "7402", "8bf1", "8b46fc", "c3"], 51: ["648b42fc", "c3"],
    # batch B-2b (Part A implementation ruling r31 / r32; Fable's CASE TABLE r31 / r32 / P2): C1-C17, E1-E5, M1
    52: ["8bc1", call(52, 2), "8bf0", "8b56fc", "c3"],                       # C1
    53: ["8bc1", call(53, 2), "83c004", "8b50f8", "c3"],                     # C2
    54: ["8d4108", call(54, 3), "8b50fc", "c3"],                             # C3
    55: ["8bd1", call(55, 2), "8b42fc", "c3"],                               # C4
    56: ["8bc1", call(56, 2), "8d7008", "8b56fc", "c3"],                     # C5
    57: ["8bc1", call(57, 2), "96", "8b56fc", "8b50fc", "c3"],               # C6
    58: ["8bc1", call(58, 2), "8b02", "8b50fc", "c3"],                       # C7
    59: ["8bc1", call(59, 2), "b001", "8b50fc", "c3"],                       # C8
    60: ["8bc1", call(60, 2), "8bc1", "8b50fc", "c3"],                       # C9
    61: ["85c0", "7409", "8bc1", call(61, 6), "eb03", "8d4104", "8b50f8", "c3"],   # C10
    62: ["85c0", "7409", "8bc1", call(62, 6), "eb02", "8bc1", "8b50fc", "c3"],     # C11
    63: ["8bc1", call(63, 2), "8bf0", call(63, 9), "8b56fc", "c3"],          # C12
    64: ["8bf1", call(64, 2), "8b56fc", "c3"],                               # C13
    65: ["8bf1", call(65, 2), "8bc6", "8b50fc", "c3"],                       # C14
    66: ["8bf1", call(66, 2), "8bc6", call(66, 9), "8b50fc", "c3"],          # C15
    67: ["8d7108", call(67, 3), "8b56fc", "c3"],                             # C16
    68: ["8bf1", call(68, 2), "83c608", "8b56fc", "c3"],                     # C17
    69: ["8be9", call(69, 2), "8b55fc", "c3"],                               # E1
    70: ["8be1", call(70, 2), "8b5424fc", "c3"],                             # E2
    71: ["8be9", "8b55fc", "c3"],                                            # E3
    72: ["8be1", "8b5424fc", "c3"],                                          # E4
    73: ["8be1", call(73, 2), "8bf4", "8b56fc", "c3"],                       # E5
    74: ["8bc1", call(74, 2), "8b50f8", "c3"],                               # M1
    # batch B-3 (ruling r33 / P1; Fable's CASE TABLE r33): S1-S17
    75: ["8b41f8", "c3"], 76: ["8bf1", "8b46f8", "c3"], 77: ["8d71f4", "8b4604", "c3"],
    78: ["8b742404", "8b46f8", "c3"], 79: ["83e90c", "8b4104", "c3"], 80: ["8b41f8", "8d710c", "8946f8", "c3"],
    81: ["8b41f8", "c3"], 82: ["8bf1", "8b46f8", "c3"], 83: ["8b41f8", "8d710c", "8b46f8", "c3"],
    84: ["8b4104", "8d71f4", "8b4604", "c3"], 85: ["8b41fc", "c3"], 86: ["85c0", "7403", "83c104", "8b41f8", "c3"],
    87: ["8b742404", "8b46f8", "c3"], 88: ["8bc1", call(88, 2), "8b50f8", "c3"],
    89: ["85c0", "7403", "83c104", "8b41f8", "c3"], 90: ["8b4104", "c3"], 91: ["8b41f8", "c3"],
    # batch B-4 (ruling r34; Fable's CASE TABLE r34): P-1 to P-11 (the statuses are the expected file's)
    **{n: ["85c0", "8bf1", "7407", "8b32", call(n, 8), "8b46fc", "c3"] for n in (92, 93, 94, 95, 96, 97, 98, 99, 102)},
    100: ["85c0", "8bf1", "7404", "8b32", "ffd0", "8b46fc", "c3"], 101: [call(101, 0), "8b41fc", "c3"],
    # pre-freeze ruling r51 / r52 (Fable's CASE TABLES r51 / r52): T1-T11, U2
    103: ["0f1f41f8", "c3"], 104: ["0f1849f8", "c3"], 105: ["8b4411f8", "c3"], 106: ["8bf1", "8b4496f8", "c3"],
    107: ["648b41f8", "c3"], 108: ["3e8b41f8", "c3"], 109: ["8d41f8", "c3"], 110: ["8bc1", "c3"],
    111: ["678b47f8", "c3"], 112: ["8b41f8", "8b4411f8", "c3"], 113: ["8b441104", "c3"],
    114: ["85c0", "7402", "8bf1", "8b46fc", "c3"],
    # follow-up ruling r56 (Fable's CASE TABLE r56): Y2-Y8 at a mixed-fact address (Y1 = case 49)
    115: ["0f1849f8", "c3"], 116: ["8b4411f8", "c3"], 117: ["648b41f8", "c3"], 118: ["3e8b41f8", "c3"],
    119: ["8d41f8", "c3"], 120: ["8bc1", "c3"], 121: ["8b41f8", "c3"],
    # pre-freeze ruling B-r39 and follow-up r54 / r55 (Fable's CASE TABLES): V1-V5, W1-W5, X1-X5
    122: ["8d5908", call(122, 3), "8b43fc", "c3"],                                   # V1
    123: ["8bf9", call(123, 2), "83c708", "8b47fc", "c3"],                           # V2
    124: ["8d7108", call(124, 3), "8bc6", "8b50fc", "c3"],                           # V3
    125: ["8d7108", call(125, 3), "83ee08", "8b46fc", "c3"],                         # V4
    126: ["85c0", "740a", "8d7108", call(126, 7), "eb02", "8b32", "8b46fc", "c3"],   # V5
    127: ["85c0", "7409", "8bf1", call(127, 6), "eb03", "8d7108", "8b46fc", "c3"],   # W1
    128: ["85c0", "7409", "8bf1", call(128, 6), "eb02", "8b32", "8b46fc", "c3"],     # W2
    129: ["85c0", "7404", "8bf1", "eb03", "8d7108", "8b46fc", "c3"],                 # W3
    130: ["85c0", "7404", "8bf1", "eb02", "8b32", "8b46fc", "c3"],                   # W4
    131: ["85c0", "7409", "8bd9", call(131, 6), "eb0b", "85d2", "7405", "8d5908", "eb02", "8b1a", "8b43fc", "c3"],   # W5
    132: ["83c108", call(132, 3), "8b41fc", "c3"],                                   # X1
    133: ["8d6908", call(133, 3), "8b45fc", "c3"],                                   # X2
    134: [call(134, 0), "83c108", "8b41fc", "c3"],                                   # X3
    135: ["8be9", call(135, 2), "83c508", "8b45fc", "c3"],                           # X4
    136: ["83c108", call(136, 3), "83e908", "8b41fc", "c3"],                         # X5
}


def starts():
    out, bodies = [], {}
    for n, seq in sorted(CASES.items()):
        e = F(n); a = e
        for hx in seq:
            b = bytes.fromhex(hx); out.append((e, a, b)); a += len(b)
        assert a - e <= 0x40
        bodies[e] = [[e, a - 1]]
    return out, bodies


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    if os.listdir(a.work): raise SystemExit(f"--work must be empty: {a.work}")
    table, bodies = starts()
    exe_path = os.path.join(a.work, "fixture.exe")
    open(exe_path, "wb").write(B.build_pe(table, 0x3000))         # 75 cases x 0x40 > 0x1000 (B-2b); > 0x2000 from 128 cases (r39 / r54 / r55)
    exe = hashlib.sha256(open(exe_path, "rb").read()).hexdigest()
    import pyghidra
    pyghidra.start(install_dir=B.GHIDRA)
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
           "GhidraProject.createProject(<work>/project, negthis_fixture) in an empty folder; no existing project opened"]
    proj = GhidraProject.createProject(os.path.join(a.work, "project"), "negthis_fixture", True)
    try:
        prog = proj.importProgram(File(exe_path))
        release = f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}"
        log += [f"Ghidra {release}; language {prog.getLanguageID()}", "importProgram with the default loader; analyze() NOT called"]
        fm = prog.getFunctionManager(); listing = prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); Ad = lambda x: sp.getAddress(x)

        def aset(rs):
            s = AddressSet()
            for lo, hi in rs: s.addRange(Ad(lo), Ad(hi))
            return s
        tx = prog.startTransaction("negthis fixture setup")
        try:
            for e, s, b in table:
                if listing.getInstructionAt(Ad(s)) is not None:
                    log.append(f"{s:#x}: already decoded by an earlier command; no command"); continue
                d = DisassembleCommand(Ad(s), aset(bodies[e]), False).applyTo(prog, TaskMonitor.DUMMY)
                log.append(f"{s:#x}: DisassembleCommand(start, body of {e:#x}, False) -> {bool(d)}")
            for e in sorted(bodies):
                c = CreateFunctionCmd(None, Ad(e), aset(bodies[e]), SourceType.DEFAULT).applyTo(prog, TaskMonitor.DUMMY)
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
            i = listing.getInstructionAt(Ad(s))
            rec = {"function": e, "address": s, "table_bytes": b.hex(), "decoded_by_ghidra": i is not None}
            if i is not None:
                rec.update({"length": i.getLength(), "text": str(i), "flow_type": str(i.getFlowType()),
                            "operands": [str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands())]})
            decode.append(rec)
            log.append(f"table start {s:#x} ({b.hex()}): " + (f"{rec['text']} | ops {rec['operands']} | length {rec['length']} | flow type {rec['flow_type']}"
                                                              if i is not None else "NOT decoded by Ghidra"))
        dump_path = os.path.join(a.work, "r137_negthis_dump_fixture.jsonl")
        tr = r137_negthis_dump.dump_program(prog, Register, dump_path, exe, None, None, {"utc": "fixture"})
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
