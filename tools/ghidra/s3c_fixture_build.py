"""READ_ONLY with respect to the game project (it is not opened): builds the hand-assembled two-sided fixture of
Rev 1.37 step 3c (ruling 2026-11-15 on the step 6 paper, Q4: "add the readings as two-sided fixtures within Step 3c";
the readings as written in SOP\\Rev1.37_step3_text_APPROVED_20261113_amendment12.txt, ruled parts only) and exports
it with the real exporters.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\s3c_fixture_build.py --work <empty folder>

    fixture_kind: HAND_ASSEMBLED_STEP3C_POSITION_FIXTURE
    truth_basis:  hand-assembled byte sequences; expected results derived by hand from the amendment 12 text
                  (s3c_fixture_expected.json); fixed Ghidra body / export setup

One byte source for both implementations: the tool reads fixture.exe with the function list, the verifier reads the
Ghidra export of the same image (s3c_fixture_check.py judges both against the expected file and against each other).
Import process and setup as xfer_fixture_build.py (from which this builder is copied): a minimal PE32 image written
byte by byte from the table below, imported into a new Ghidra project in the empty work folder WITHOUT
auto-analysis; every table start disassembled on its own (DisassembleCommand(start, <the function's byte range>,
False)) unless already decoded; every function gets its body explicitly (CreateFunctionCmd(None, entry, <range>,
DEFAULT)). What Ghidra holds at each table start is written to the manifest AS FOUND; a decoder disagreement is not
concealed (ruling Q9 of 2026-11-13). The builder stops only when the function entries or bodies are not the table's.

Cases (image base 0x400000; one function per 0x20 from 0x401000; the readings they test):
  5a-2  differing held frames beside a path that lost the frame at an indirect call; R3-1 control (all held)
  5a-3  derived unsupported ESP write at a bounded position (sub esp, ebx; and esp, 7); controls: independent write at
        a bounded position, derived write at an exact position
  5a-4  form table rows T1 (xchg), T2 (movzx, movsx), T3 (les), T4 (66 C9), T8 (xor / sub esp, esp; and esp, 0;
        or esp, -1) after an indirect call (independent), T5 (cmov, retains). Rows T6 / T7 / T10 and the undefined
        identity forms of T9 have NO case: drafting notes n7 / n8 are not ruled (the reviewer requires approved wording
        before a fixture).
  5a-5  partial-register controls: mov bp, bp after the frame setup; mov bx, bx / mov al, al while the register
        holds a saved-position token; the full-width no-op controls mov ebp, ebp and mov ebx, ebx
  5c-1  token held at two different positions on every incoming path; control: the same position on both paths.
        The n6 shape (beside a path without the token) has NO case.
  5c-2  a write of the token register after the token is lost at an indirect call
  5c-3  token lost by a write (UNEXPLAINED), then an indirect call
.rdata 0x402000: dd 0x401000 with a base relocation (keeps the image's relocation directory, as in the other fixtures).

Written into the work folder: fixture.exe, function_list.json (the tool's format), r137_verify_dump_fixture.json,
r137_inbound_index_fixture.json, r137_catch_index_fixture.json, r137_oob_starts_fixture.json, build_log.txt (no time
stamp), manifest.json (paths, hashes, Ghidra's decode of every table start). Check with s3c_fixture_check.py."""
import os, sys, json, uuid, struct, hashlib, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_verify_dump, r137_verify_index, r137_oob_starts
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
BASE = 0x400000
H = bytes.fromhex
RET8 = H("c20800")
rel32 = lambda op, at, to: op + struct.pack("<i", to - (at + 5))
# entry -> the function's instructions, in address order (one function per 0x20; the case names are in
# s3c_fixture_expected.json)
F = lambda n: 0x401000 + 0x20 * n
_CASES = [
    # 0 5a-2: push ebp | jecxz L1 | jecxz L2 | mov ebp, esp | jmp J | L1: push eax | mov ebp, esp | jmp J |
    #   L2: mov ebp, esp | call eax | J: mov esp, ebp | pop ebp | ret
    ["55", "e306", "e309", "8bec", "eb09", "50", "8bec", "eb04", "8bec", "ffd0", "8be5", "5d", "c3"],
    # 1 R3-1 control: push ebp | jecxz L1 | mov ebp, esp | jmp J | L1: push eax | mov ebp, esp | J: mov esp, ebp | pop ebp | ret
    ["55", "e304", "8bec", "eb03", "50", "8bec", "8be5", "5d", "c3"],
    ["83e4f0", "29dc", "c3"],                 # 2 5a-3: and esp, -16 | sub esp, ebx | ret
    ["83e4f0", "83e407", "c3"],               # 3 5a-3: and esp, -16 | and esp, 7 | ret
    ["83e4f0", "89c4", "c3"],                 # 4 5a-3 control: and esp, -16 | mov esp, eax | ret
    ["29dc", "c3"],                           # 5 5a-3 control: sub esp, ebx | ret
    ["ffd0", "87e0", "c3"],                   # 6 T1: call eax | xchg eax, esp | ret
    ["ffd0", "0fb7e0", "c3"],                 # 7 T2: call eax | movzx esp, ax | ret
    ["ffd0", "0fbfe0", "c3"],                 # 8 T2: call eax | movsx esp, ax | ret
    ["ffd0", "c42500104000", "c3"],           # 9 T3: call eax | les esp, [0x401000] | ret
    ["ffd0", "66c9", "c3"],                   # 10 T4: call eax | 66 c9 | ret
    ["ffd0", "31e4", "c3"],                   # 11 T8: call eax | xor esp, esp | ret
    ["ffd0", "29e4", "c3"],                   # 12 T8: call eax | sub esp, esp | ret
    ["ffd0", "83e400", "c3"],                 # 13 T8: call eax | and esp, 0 | ret
    ["ffd0", "83ccff", "c3"],                 # 14 T8: call eax | or esp, -1 | ret
    ["ffd0", "0f44e0", "c3"],                 # 15 T5: call eax | cmove esp, eax | ret
    ["55", "8bec", "668bed", "8be5", "5d", "c3"],   # 16 5a-5: push ebp | mov ebp, esp | mov bp, bp | mov esp, ebp | pop ebp | ret
    ["55", "8bec", "8bed", "8be5", "5d", "c3"],     # 17 5a-5 control: ... | mov ebp, ebp | ...
    ["8bdc", "668bdb", "8be3", "c3"],         # 18 5a-5: mov ebx, esp | mov bx, bx | mov esp, ebx | ret
    ["8bdc", "8bdb", "8be3", "c3"],           # 19 5a-5 control: mov ebx, esp | mov ebx, ebx | mov esp, ebx | ret
    ["8bc4", "8ac0", "8be0", "c3"],           # 20 5a-5: mov eax, esp | mov al, al | mov esp, eax | ret
    # 21 5c-1: jecxz L1 | push eax | mov ebx, esp | jmp J | L1: mov ebx, esp | J: mov esp, ebx | ret
    ["e305", "50", "8bdc", "eb02", "8bdc", "8be3", "c3"],
    # 22 5c-1 control: jecxz L1 | mov ebx, esp | jmp J | L1: mov ebx, esp | J: mov esp, ebx | ret
    ["e304", "8bdc", "eb02", "8bdc", "8be3", "c3"],
    ["8bdc", "ffd0", "bb05000000", "8be3", "c3"],   # 23 5c-2: mov ebx, esp | call eax | mov ebx, 5 | mov esp, ebx | ret
    ["8bdc", "83c304", "ffd0", "8be3", "c3"],       # 24 5c-3: mov ebx, esp | add ebx, 4 | call eax | mov esp, ebx | ret
]
TABLE = {F(n): [H(x) for x in seq] for n, seq in enumerate(_CASES)}
assert all(sum(map(len, s)) <= 0x20 for s in TABLE.values()) and max(TABLE) + 0x20 <= 0x401400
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
           "GhidraProject.createProject(<work>/project, s3c_fixture) in an empty folder; no existing project opened"]
    proj = GhidraProject.createProject(os.path.join(a.work, "project"), "s3c_fixture", True)
    try:
        prog = proj.importProgram(File(exe_path))                       # no analyze(): nothing but the script below
        release = f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}"
        log += [f"Ghidra {release}; language {prog.getLanguageID()} {prog.getLanguage().getVersion()}."
                f"{prog.getLanguage().getMinorVersion()}; compiler specification {prog.getCompilerSpec().getCompilerSpecID()}",
                "importProgram(fixture.exe) with the default loader; analyze() NOT called (no auto-analysis)"]
        fm = prog.getFunctionManager(); listing = prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda x: sp.getAddress(x)
        rng = lambda e: AddressSet(A(bodies[e][0][0]), A(bodies[e][0][1]))
        tx = prog.startTransaction("step 3c fixture setup")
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
        out = {"exe_sha256": exe, "draw": "step 3c fixture", "roots": sorted(f"{e:#x}" for e in got)}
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
    manifest = {"fixture_kind": "HAND_ASSEMBLED_STEP3C_POSITION_FIXTURE",
                "truth_basis": "hand-assembled byte sequences; expected results derived by hand from the amendment 12 text; "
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
