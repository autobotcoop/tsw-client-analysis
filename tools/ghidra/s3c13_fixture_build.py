"""READ_ONLY with respect to the game project (it is not opened): builds the hand-assembled two-sided fixture B of
Rev 1.37 step 3c for the amendment 13 shapes (ruling 2026-11-15 on the step 3c paper, Q4: "Add the pending shapes as
two-sided Step 3c fixtures after Amendment 13 is approved and implemented"; the shapes as written in
SOP\\Rev1.37_step3_text_APPROVED_20261113_amendment13.txt) and exports it with the real exporters.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\s3c13_fixture_build.py --work <empty folder>

    fixture_kind: HAND_ASSEMBLED_STEP3C_A13_POSITION_FIXTURE
    truth_basis:  hand-assembled byte sequences; expected results derived by hand from the amendment 13 text
                  (s3c13_fixture_expected.json, written by next_batch\\s3c13_expected_gen.py); fixed Ghidra body /
                  export setup

Copied from s3c_fixture_build.py (fixture A, the amendment 12 readings): same import process and setup (minimal PE32
written byte by byte, new Ghidra project in an empty folder, no auto-analysis, explicit disassembly per table start,
explicit bodies, real exporters; what Ghidra holds at each table start goes into the manifest AS FOUND). Changed: the
table, the fixture kind, and a .text section of 0x1000 bytes (68 functions of 0x20).

Cases (image base 0x400000; one function per 0x20 from 0x401000):
  T9 identity      and esp, -1; lea esp, [esp + 0]; add esp, 0; sub esp, 0 keep the exact position (4)
  T9 -> T10        mov esp, esp; xchg esp, esp; xor esp, 0; or esp, 0; or esp, esp; and esp, esp after call eax (6)
  T10              or / xor / adc / sbb esp, ebx; inc / dec / neg / not esp; shl / shr / sar / rol / ror / rcl / rcr
                   esp, 1; imul esp, ebx; bswap esp; xadd / cmpxchg / bts / btr / btc esp, ebx after call eax (22)
  T10, 16-bit SP   mov sp, ax; add sp, 4; pop sp; xchg sp, ax; lea sp, [eax]; movzx sp, al; xor sp, sp after call
                   eax (7; drafting note n10)
  T6, T7           enter 0, 0; push es / cs / ss / ds / fs / gs; pop es / ss / ds / fs / gs after call eax (12)
  bounded (n9, Part 6)  and esp, -16 then enter; push es; pop es; or esp, ebx; mov esp, esp; cmove esp, eax; nested
                   alignment and esp, -16 | and esp, -32 with and without a following sub esp, ebx (8)
  escapes (Q6, Q7, Q8)  lea ebp, [ebp] and mov ebp, ebp with a held frame and a saved ebx; push ebx | mov esp, esp |
                   pop ebx; mov esp, esp alone; xor esp, esp and sub esp, esp with a held frame and a saved ebx, then
                   lea esp, [ebp - 4] | pop ebx (the escape would lose the saved ebx slot: a preservation result) (6)
  n6               token held at two positions beside a path that lost it at a call; beside a path that never held it
                   (2)
  5a-2 / B2        frames held at two positions beside a path whose frame proof is UNEXPLAINED (1)
.rdata 0x402000: dd 0x401000 with a base relocation (as in the other fixtures).

Written into the work folder: fixture.exe, function_list.json (the tool's format), r137_verify_dump_fixture.json,
r137_inbound_index_fixture.json, r137_catch_index_fixture.json, r137_oob_starts_fixture.json, build_log.txt (no time
stamp), manifest.json (paths, hashes, Ghidra's decode of every table start). Check with s3c_fixture_check.py
--expected tools\\ghidra\\s3c13_fixture_expected.json --judge-order."""
import os, sys, json, uuid, struct, hashlib, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_verify_dump, r137_verify_index, r137_oob_starts
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
BASE = 0x400000
KIND = "HAND_ASSEMBLED_STEP3C_A13_POSITION_FIXTURE"
TEXT_SIZE = 0x1000
H = bytes.fromhex
F = lambda n: 0x401000 + 0x20 * n
CALL_EAX = "ffd0"
_CASES = [
    # T9 identity forms: X | ret
    ["83e4ff", "c3"],                         # 0  and esp, -1
    ["8d642400", "c3"],                       # 1  lea esp, [esp + 0]
    ["83c400", "c3"],                         # 2  add esp, 0
    ["83ec00", "c3"],                         # 3  sub esp, 0
    # T9 forms that are T10: call eax | X | ret
    [CALL_EAX, "8be4", "c3"],                 # 4  mov esp, esp
    [CALL_EAX, "87e4", "c3"],                 # 5  xchg esp, esp
    [CALL_EAX, "83f400", "c3"],               # 6  xor esp, 0
    [CALL_EAX, "83cc00", "c3"],               # 7  or esp, 0
    [CALL_EAX, "09e4", "c3"],                 # 8  or esp, esp
    [CALL_EAX, "21e4", "c3"],                 # 9  and esp, esp
    # T10 read-modify-write forms: call eax | X | ret
    [CALL_EAX, "09dc", "c3"],                 # 10 or esp, ebx
    [CALL_EAX, "31dc", "c3"],                 # 11 xor esp, ebx
    [CALL_EAX, "11dc", "c3"],                 # 12 adc esp, ebx
    [CALL_EAX, "19dc", "c3"],                 # 13 sbb esp, ebx
    [CALL_EAX, "44", "c3"],                   # 14 inc esp
    [CALL_EAX, "4c", "c3"],                   # 15 dec esp
    [CALL_EAX, "f7dc", "c3"],                 # 16 neg esp
    [CALL_EAX, "f7d4", "c3"],                 # 17 not esp
    [CALL_EAX, "d1e4", "c3"],                 # 18 shl esp, 1
    [CALL_EAX, "d1ec", "c3"],                 # 19 shr esp, 1
    [CALL_EAX, "d1fc", "c3"],                 # 20 sar esp, 1
    [CALL_EAX, "d1c4", "c3"],                 # 21 rol esp, 1
    [CALL_EAX, "d1cc", "c3"],                 # 22 ror esp, 1
    [CALL_EAX, "d1d4", "c3"],                 # 23 rcl esp, 1
    [CALL_EAX, "d1dc", "c3"],                 # 24 rcr esp, 1
    [CALL_EAX, "0fafe3", "c3"],               # 25 imul esp, ebx
    [CALL_EAX, "0fcc", "c3"],                 # 26 bswap esp
    [CALL_EAX, "0fc1dc", "c3"],               # 27 xadd esp, ebx
    [CALL_EAX, "0fb1dc", "c3"],               # 28 cmpxchg esp, ebx
    [CALL_EAX, "0fabdc", "c3"],               # 29 bts esp, ebx
    [CALL_EAX, "0fb3dc", "c3"],               # 30 btr esp, ebx
    [CALL_EAX, "0fbbdc", "c3"],               # 31 btc esp, ebx
    # T10, writes of the 16-bit SP (drafting note n10): call eax | X | ret
    [CALL_EAX, "668be0", "c3"],               # 32 mov sp, ax
    [CALL_EAX, "6683c404", "c3"],             # 33 add sp, 4
    [CALL_EAX, "665c", "c3"],                 # 34 pop sp
    [CALL_EAX, "6687e0", "c3"],               # 35 xchg ax, sp
    [CALL_EAX, "668d20", "c3"],               # 36 lea sp, [eax]
    [CALL_EAX, "660fb6e0", "c3"],             # 37 movzx sp, al
    [CALL_EAX, "6631e4", "c3"],               # 38 xor sp, sp
    # T6 / T7: call eax | X | ret
    [CALL_EAX, "c8000000", "c3"],             # 39 enter 0, 0
    [CALL_EAX, "06", "c3"],                   # 40 push es
    [CALL_EAX, "0e", "c3"],                   # 41 push cs
    [CALL_EAX, "16", "c3"],                   # 42 push ss
    [CALL_EAX, "1e", "c3"],                   # 43 push ds
    [CALL_EAX, "0fa0", "c3"],                 # 44 push fs
    [CALL_EAX, "0fa8", "c3"],                 # 45 push gs
    [CALL_EAX, "07", "c3"],                   # 46 pop es
    [CALL_EAX, "17", "c3"],                   # 47 pop ss
    [CALL_EAX, "1f", "c3"],                   # 48 pop ds
    [CALL_EAX, "0fa1", "c3"],                 # 49 pop fs
    [CALL_EAX, "0fa9", "c3"],                 # 50 pop gs
    # at a bounded position: and esp, -16 | X | ret
    ["83e4f0", "c8000000", "c3"],             # 51 enter 0, 0 (T6)
    ["83e4f0", "06", "c3"],                   # 52 push es (T7)
    ["83e4f0", "07", "c3"],                   # 53 pop es (T7)
    ["83e4f0", "09dc", "c3"],                 # 54 or esp, ebx (T10)
    ["83e4f0", "8be4", "c3"],                 # 55 mov esp, esp (T10)
    ["83e4f0", "0f44e0", "c3"],               # 56 cmove esp, eax (T5, Part 6 a)
    ["83e4f0", "83e4e0", "29dc", "c3"],       # 57 nested: and esp, -16 | and esp, -32 | sub esp, ebx | ret (Part 6 b)
    ["83e4f0", "83e4e0", "c3"],               # 58 nested: and esp, -16 | and esp, -32 | ret
    # escapes
    ["55", "8bec", "53", "8d6d00", "5b", "5d", "c3"],   # 59 push ebp | mov ebp, esp | push ebx | lea ebp, [ebp + 0] | pop ebx | pop ebp | ret
    ["55", "8bec", "53", "8bed", "5b", "5d", "c3"],     # 60 ... | mov ebp, ebp | ...
    ["53", "8be4", "5b", "c3"],                         # 61 push ebx | mov esp, esp | pop ebx | ret
    ["8be4", "c3"],                                     # 62 mov esp, esp | ret
    ["55", "8bec", "53", "31e4", "8d65fc", "5b", "5d", "c3"],   # 63 push ebp | mov ebp, esp | push ebx | xor esp, esp | lea esp, [ebp - 4] | pop ebx | pop ebp | ret
    ["55", "8bec", "53", "29e4", "8d65fc", "5b", "5d", "c3"],   # 64 ... | sub esp, esp | ...
    # 65 n6, beside a lost path: jecxz L1 | jecxz L2 | mov ebx, esp | jmp J | L1: push eax | mov ebx, esp | jmp J |
    #    L2: mov ebx, esp | call eax | J: mov esp, ebx | ret
    ["e306", "e309", "8bdc", "eb09", "50", "8bdc", "eb04", "8bdc", "ffd0", "8be3", "c3"],
    # 66 n6, beside a never-held path: jecxz L1 | jecxz J | mov ebx, esp | jmp J | L1: push eax | mov ebx, esp |
    #    J: mov esp, ebx | ret
    ["e306", "e307", "8bdc", "eb03", "50", "8bdc", "8be3", "c3"],
    # 67 5a-2 / B2: push ebp | jecxz L1 | jecxz L2 | mov ebp, esp | jmp J | L1: push eax | mov ebp, esp | jmp J |
    #    L2: mov ebp, ebx | J: mov esp, ebp | pop ebp | ret
    ["55", "e306", "e309", "8bec", "eb07", "50", "8bec", "eb02", "8beb", "8be5", "5d", "c3"],
]
TABLE = {F(n): [H(x) for x in seq] for n, seq in enumerate(_CASES)}
assert all(sum(map(len, s)) <= 0x20 for s in TABLE.values()) and max(TABLE) + 0x20 <= 0x401000 + TEXT_SIZE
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
    text = bytearray(b"\xcc" * TEXT_SIZE)
    for e, seq in TABLE.items():
        b = b"".join(seq); text[e - 0x401000:e - 0x401000 + len(b)] = b
    rdata = bytearray(0x200); struct.pack_into("<I", rdata, STORED[0] - 0x402000, STORED[1])
    reloc = bytearray(0x200)
    struct.pack_into("<IIHH", reloc, 0, 0x2000, 12, (3 << 12) | (STORED[0] & 0xfff), 0)
    dos = bytearray(0x40); dos[:2] = b"MZ"; struct.pack_into("<I", dos, 0x3c, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14c, 3, 0, 0, 0, 0xe0, 0x0102)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10b, 10, 0, TEXT_SIZE, 0x400, 0, 0x1000, 0x1000, 0x2000, BASE,
                      0x1000, 0x200, 5, 1, 0, 0, 5, 1, 0, 0x4000, 0x200, 0, 3, 0x40, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8); struct.pack_into("<II", dirs, 5 * 8, 0x3000, 12)
    sec = lambda name, vsz, va, rsz, raw, ch: name.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", vsz, va, rsz, raw, 0, 0, 0, 0, ch)
    raw_rdata = 0x200 + TEXT_SIZE; raw_reloc = raw_rdata + 0x200
    secs = sec(b".text", TEXT_SIZE, 0x1000, TEXT_SIZE, 0x200, 0x60000020) + \
        sec(b".rdata", 0x200, 0x2000, 0x200, raw_rdata, 0x40000040) + sec(b".reloc", 0x200, 0x3000, 0x200, raw_reloc, 0x42000040)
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
           "GhidraProject.createProject(<work>/project, s3c13_fixture) in an empty folder; no existing project opened"]
    proj = GhidraProject.createProject(os.path.join(a.work, "project"), "s3c13_fixture", True)
    try:
        prog = proj.importProgram(File(exe_path))                       # no analyze(): nothing but the script below
        release = f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}"
        log += [f"Ghidra {release}; language {prog.getLanguageID()} {prog.getLanguage().getVersion()}."
                f"{prog.getLanguage().getMinorVersion()}; compiler specification {prog.getCompilerSpec().getCompilerSpecID()}",
                "importProgram(fixture.exe) with the default loader; analyze() NOT called (no auto-analysis)"]
        fm = prog.getFunctionManager(); listing = prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda x: sp.getAddress(x)
        rng = lambda e: AddressSet(A(bodies[e][0][0]), A(bodies[e][0][1]))
        tx = prog.startTransaction("step 3c amendment 13 fixture setup")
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
        out = {"exe_sha256": exe, "draw": "step 3c amendment 13 fixture", "roots": sorted(f"{e:#x}" for e in got)}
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
    manifest = {"fixture_kind": KIND,
                "truth_basis": "hand-assembled byte sequences; expected results derived by hand from the amendment 13 text; "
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
