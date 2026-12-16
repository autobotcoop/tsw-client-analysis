"""The fixtures of the r92 override diagnostic (step (7e-3c); cases DG1-DG5 of tools/ghidra/bar_expected.json, HISTORY.md
line 1080; Fable left the place of the shape JB to Opus: a spec of its own, so that links_fixture_spec.py, its shapes and
their expected rows stay unchanged). Three images built from the same layout as links_fixture_spec.build_pe:
  "base" the link fixture of links_fixture_spec.py as it is (J: a jmp under a CALL override, next address the entry of
         the barred X; L: a call under a CALL_RETURN override);
  "ext"  base plus the shape JB: the barred function JB at 0x401070 whose last instruction is `jmp C` under a CALL
         override, the next address 0x401075 the entry of the non-barred function A (`ret`);
  "jb"   the reviewer's fixture alone (ruling 552aaa18 lines 99-109): JB, A and C.
Overrides are named per instruction address ("CALL" / "CALL_RETURN")."""
import struct
import links_fixture_spec as SP

JB, A = 0x401070, 0x401075
C = SP.C


def _spec(kind):
    if kind == "base":
        code = dict(SP.CODE); barred = set(SP.BARRED); names = dict(SP.NAMES)
        over = {SP.L: "CALL_RETURN", SP.J: "CALL"}
    elif kind == "ext":
        code = dict(SP.CODE); code[JB] = SP.jmp(JB, C); code[A] = b"\xc3"
        barred = set(SP.BARRED) | {JB}; names = {**SP.NAMES, JB: "JB", A: "A"}
        over = {SP.L: "CALL_RETURN", SP.J: "CALL", JB: "CALL"}
    elif kind == "jb":
        code = {JB: SP.jmp(JB, C), A: b"\xc3", C: b"\xc3"}; barred = {JB}; names = {JB: "JB", A: "A", C: "C"}
        over = {JB: "CALL"}
    else:
        raise ValueError(kind)
    bodies = {e: [[e, e + len(b) - 1]] for e, b in code.items()}
    return {"kind": kind, "code": code, "bodies": bodies, "barred": barred, "names": names, "overrides": over}


SPECS = {k: _spec(k) for k in ("base", "ext", "jb")}


def build_pe(code):
    """the PE32 of links_fixture_spec.build_pe with the given code table"""
    text = bytearray(b"\xcc" * 0x400)
    for a, b in code.items(): text[a - 0x401000:a - 0x401000 + len(b)] = b
    dos = bytearray(0x40); dos[:2] = b"MZ"; struct.pack_into("<I", dos, 0x3c, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14c, 2, 0, 0, 0, 0xe0, 0x0102)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10b, 10, 0, 0x400, 0x200, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000,
                      0x200, 5, 1, 0, 0, 5, 1, 0, 0x3000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8)
    sec = lambda name, vsz, va, rsz, raw, ch: name.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", vsz, va, rsz, raw, 0, 0, 0, 0, ch)
    secs = sec(b".text", 0x400, 0x1000, 0x400, 0x200, 0x60000020) + sec(b".rdata", 0x200, 0x2000, 0x200, 0x600, 0x40000040)
    head = bytes(dos) + b"PE\0\0" + coff + opt + bytes(dirs) + secs
    assert len(opt) == 96 and len(head) <= 0x200
    return head.ljust(0x200, b"\0") + bytes(text) + bytes(0x200)


def function_list(spec):
    return {"functions": [{"entry": f"{e:#x}", "source": "DEFAULT", "external": False, "body": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in spec["bodies"][e]]}
                          for e in sorted(spec["bodies"])]}


def bar_list(spec):
    return {"entries": [{"function_entry": f"{e:#x}", "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "fixture"} for e in sorted(spec["barred"])]}
