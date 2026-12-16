"""READ_ONLY with respect to the game project (it is not opened): the HAND-ASSEMBLED catch-continuation ORDER fixture
(ruling 2026-11-15 on the two-part paper, B-H4: "a hand-built catch-continuation fixture with at least two
catch-continuation records whose ordering reaches the handler_address tiebreak"; P3: built at binary level and run
through both implementations). No compiler run: the PE32 image (.text, .rdata with hand-written MSVC FuncInfo / try-
block map / handler arrays, .reloc with the HIGHLOW relocations every pointer needs) is written byte by byte below,
then imported and exported with the same pipeline as catch_fixture_build.py.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\catch_order_fixture_build.py --work <empty folder>
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\catch_order_fixture_build.py --image-sha256   (no Ghidra)

    fixture_kind: HAND_ASSEMBLED_CATCH_ORDER_FIXTURE
    truth_basis:  the byte table below; expected records by hand from amendment 14 (01ce9ea0) lines 533, 541-542 and
                  Fable's case table of batch A-3 (OPEN_ITEMS.md) in catch_order_fixture_expected.json

Cases (one function each; every handler is `mov eax, <continuation> ; ret` with a relocation on the immediate):
  H4-1 at 0x401000: continuation C = 0x401003; handlers h_low 0x401006, h_high 0x40100c; the handler array lists
       h_high first. Expected order: (C, h_low), (C, h_high).
  H4-2 at 0x401020: continuations C1 = 0x401023 < C2 = 0x401026; handlers a 0x401029 -> C2, c 0x40102f -> C1,
       b 0x401035 -> C1 (c < b); the handler array lists a, b, c. Expected order: (C1, c), (C1, b), (C2, a).
  H4-3 at 0x401040 (opus-derived): continuation 0x401043; FuncInfo 3 (lower address) holds handler 0x40104c, FuncInfo
       4 holds 0x401046. Expected order: (0x401043, 0x401046), (0x401043, 0x40104c).
Written into the work folder: catch_order_fixture.exe, function_list.json, r137_verify_dump_fixture.json,
r137_inbound_index_fixture.json, r137_catch_index_fixture.json, r137_oob_starts_fixture.json, build_log.txt,
manifest.json. Check with catch_fixture_check.py --work <folder> --expected tools\\ghidra\\catch_order_fixture_expected.json."""
import os, sys, json, uuid, struct, hashlib, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
KIND = "HAND_ASSEMBLED_CATCH_ORDER_FIXTURE"
BASE = 0x400000
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
XOR_RET = bytes.fromhex("33c0c3")                       # xor eax, eax ; ret
MOV_RET = lambda c: b"\xb8" + struct.pack("<I", c) + b"\xc3"
FUNCS = {   # entry: [(address, bytes)] contiguous; bodies = [entry, last byte]
    0x401000: [(0x401000, XOR_RET), (0x401003, XOR_RET), (0x401006, MOV_RET(0x401003)), (0x40100C, MOV_RET(0x401003))],
    0x401020: [(0x401020, XOR_RET), (0x401023, XOR_RET), (0x401026, XOR_RET), (0x401029, MOV_RET(0x401026)),
               (0x40102F, MOV_RET(0x401023)), (0x401035, MOV_RET(0x401023))],
    # H4-3 (opus-derived): one continuation reached from two FuncInfo records; the record at the LOWER address holds
    # the HIGHER handler. The verifier's catch index sorts its rows by (FuncInfo, handler), so only this case makes the
    # verifier's handler_address sort key observable (with one FuncInfo per function the rows are already in order).
    0x401040: [(0x401040, XOR_RET), (0x401043, XOR_RET), (0x401046, MOV_RET(0x401043)), (0x40104C, MOV_RET(0x401043))],
}
CONTINUATIONS = (0x401003, 0x401023, 0x401026, 0x401043)
HANDLERS = (0x401006, 0x40100C, 0x401029, 0x40102F, 0x401035, 0x401046, 0x40104C)
FUNCINFO = [  # (handler array in table order); records are laid out in this order
    (0x40100C, 0x401006),                    # H4-1: h_high first
    (0x401029, 0x401035, 0x40102F),          # H4-2: a, b, c
    (0x40104C,),                             # H4-3: first FuncInfo, the higher handler
    (0x401046,),                             # H4-3: second FuncInfo, the lower handler
]


def image():
    """(bytes of the PE32 file, {entry: [[lo, hi]]})."""
    text = bytearray(b"\xcc" * 0x200); bodies = {}
    for e, parts in FUNCS.items():
        for a, b in parts: text[a - 0x401000:a - 0x401000 + len(b)] = b
        last = parts[-1][0] + len(parts[-1][1]) - 1
        assert all(p[0] + len(p[1]) == q[0] for p, q in zip(parts, parts[1:])), "function bytes not contiguous"
        bodies[e] = [[e, last]]
    rdata = bytearray(); rel = []
    for h in HANDLERS: rel.append(h + 1)                                  # relocated mov immediates
    for harr in FUNCINFO:
        fi = 0x402000 + len(rdata); um = fi + 28; tb = um + 8; ha = tb + 20
        rdata += struct.pack("<7I", 0x19930520, 1, um, 1, tb, 0, 0)       # magic, maxState, pUnwindMap, nTryBlocks, pTryBlockMap, nIPMap, pIPMap
        rdata += struct.pack("<iI", -1, 0)                                # unwind map: toState -1, action 0
        rdata += struct.pack("<5I", 0, 0, 1, len(harr), ha)               # tryLow, tryHigh, catchHigh, nCatches, pHandlerArray
        for h in harr: rdata += struct.pack("<4I", 0, 0, 0, h)            # adjectives, pType, dispCatchObj, addressOfHandler
        rel += [fi + 8, fi + 16, tb + 16] + [ha + 16 * k + 12 for k in range(len(harr))]
    assert len(rdata) <= 0x200
    reloc = bytearray()
    for page in sorted({(r - BASE) & ~0xFFF for r in rel}):
        ents = [((r - BASE) & 0xFFF) | 0x3000 for r in sorted(rel) if (r - BASE) & ~0xFFF == page]
        if len(ents) % 2: ents.append(0)                                  # pad to 4 bytes (IMAGE_REL_BASED_ABSOLUTE)
        reloc += struct.pack("<II", page, 8 + 2 * len(ents)) + struct.pack(f"<{len(ents)}H", *ents)
    dos = bytearray(0x40); dos[:2] = b"MZ"; struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, 3, 0, 0, 0, 0xE0, 0x0102)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 10, 0, 0x200, 0x400, 0, 0x1000, 0x1000, 0x2000, BASE,
                      0x1000, 0x200, 5, 1, 0, 0, 5, 1, 0, 0x4000, 0x200, 0, 3, 0x40, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8); struct.pack_into("<II", dirs, 5 * 8, 0x3000, len(reloc))
    sec = lambda n, vs, va, raw, ch: n.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", vs, va, 0x200, raw, 0, 0, 0, 0, ch)
    head = bytes(dos) + b"PE\0\0" + coff + opt + bytes(dirs) + sec(b".text", 0x200, 0x1000, 0x200, 0x60000020) \
        + sec(b".rdata", len(rdata), 0x2000, 0x400, 0x40000040) + sec(b".reloc", len(reloc), 0x3000, 0x600, 0x42000040)
    assert len(opt) == 96 and len(head) <= 0x200
    out = head.ljust(0x200, b"\0") + bytes(text) + bytes(rdata).ljust(0x200, b"\0") + bytes(reloc).ljust(0x200, b"\0")
    return out, bodies


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work"); ap.add_argument("--image-sha256", action="store_true")
    a = ap.parse_args()
    data, bodies = image()
    if a.image_sha256: print(hashlib.sha256(data).hexdigest()); return
    if not a.work: raise SystemExit("--work required")
    import r137_verify_dump, r137_verify_index, r137_oob_starts
    os.makedirs(a.work, exist_ok=True)
    if os.listdir(a.work): raise SystemExit(f"--work must be empty: {a.work}")
    exe_path = os.path.join(a.work, "catch_order_fixture.exe"); open(exe_path, "wb").write(data); exe = sha(exe_path)
    starts = sorted({(e, e) for e in bodies} | {(next(f for f, ((lo, hi),) in bodies.items() if lo <= x <= hi), x)
                                                 for x in CONTINUATIONS + HANDLERS})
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
    log = [f"catch_order_fixture.exe written from the builder's byte table, SHA-256 {exe}",
           "GhidraProject.createProject(<work>/project, catch_order_fixture) in an empty folder; no existing project opened"]
    proj = GhidraProject.createProject(os.path.join(a.work, "project"), "catch_order_fixture", True)
    try:
        prog = proj.importProgram(File(exe_path))
        release = f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}"
        log += [f"Ghidra {release}; language {prog.getLanguageID()} {prog.getLanguage().getVersion()}."
                f"{prog.getLanguage().getMinorVersion()}; compiler specification {prog.getCompilerSpec().getCompilerSpecID()}",
                "importProgram with the default loader; analyze() NOT called (no auto-analysis)"]
        fm = prog.getFunctionManager(); listing = prog.getListing()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda x: sp.getAddress(x)
        rng = lambda e: AddressSet(A(bodies[e][0][0]), A(bodies[e][0][1]))
        tx = prog.startTransaction("catch order fixture setup")
        try:
            for f in list(fm.getFunctions(True)):                        # loader-created functions (entry point)
                if not f.isExternal():
                    log.append(f"{f.getEntryPoint().getOffset():#x}: loader-created function removed")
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
        if got != bodies:
            raise SystemExit(f"[STOP] Ghidra's functions / bodies differ from the table's: {json.dumps({hex(k): v for k, v in got.items()})}")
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
        for e, ((lo, hi),) in sorted(bodies.items()):
            x = lo
            while x <= hi:
                i = listing.getInstructionContaining(A(x))
                if i is None: undecoded.append(x); x += 1
                else: x = i.getAddress().getOffset() + i.getLength()
        log.append(f"body bytes not covered by a Ghidra instruction: {len(undecoded)}")
        fl = {"exe_sha256": exe, "program": "catch_order_fixture.exe",
              "function_list_sha256": r137_oob_starts.function_list_sha256({e: [tuple(x) for x in r] for e, r in got.items()}),
              "ghidra_release": release,
              "processor_language": f"{prog.getLanguageID()} {prog.getLanguage().getVersion()}.{prog.getLanguage().getMinorVersion()}",
              "compiler_specification": str(prog.getCompilerSpec().getCompilerSpecID()),
              "exporter_sha256": sha(os.path.abspath(__file__)), "functions": [
            {"entry": f"{e:#x}", "source": "DEFAULT", "thunk": False, "external": False,
             "body": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in r]} for e, r in sorted(got.items())]}
        json.dump(fl, open(os.path.join(a.work, "function_list.json"), "w"))
        out = {"exe_sha256": exe, "draw": "hand-assembled catch-continuation order fixture", "roots": sorted(f"{e:#x}" for e in got)}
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
                "truth_basis": "hand-assembled byte table (no compiler); expected records by hand from amendment 14 lines 533, "
                               "541-542 and Fable's case table of batch A-3",
                "run_id": uuid.uuid4().hex, "project": "created new in an empty folder by this run",
                "ghidra_release": release, "build_log": "build_log.txt",
                "setup_options": "new project; default loader; no auto-analysis; loader-created functions removed; "
                                 "DisassembleCommand(start, body range, False) per entry / handler / continuation not yet "
                                 "decoded; CreateFunctionCmd(None, entry, body range, DEFAULT) per function",
                "builder_sha256": sha(os.path.abspath(__file__)), "truth_sha256": None,
                "exe": "catch_order_fixture.exe", "exe_sha256": exe, "functions": {f"{e:#x}": r for e, r in sorted(bodies.items())},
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
