"""The hand-assembled link fixture of step (5) part 5d (opus-derived): one PE32 image, its functions with explicit
bodies, the bar list, and the link rows both producers must write (r137_links_tool.py on tools\\.venv,
r137_links_ghidra.py on tools\\.venv313), derived by hand from the code table below. Used by
tools/ghidra/links_fixture_check.py (Ghidra side, DEP10, DEP9 in the dump) and tools/ghidra/tests/r137_links_tool_test.py.

Code (image base 0x400000, .text at 0x401000):
  F  0x401000  call B; ret                    -> row (call, [B])
  L  0x401010  call C   [flow override CALL_RETURN in the Ghidra fixture]; L's last instruction; next address = B's entry
                                              -> row (call, [C]); Ghidra records no fall-through (DEP9)
  B  0x401015  call C; ret                    BARRED -> row (call, [C])
  K  0x401020  jmp 0x40101a (B's ret: a non-entry address of B); ret   -> row (jump, [0x40101a])
  N1 0x401030  nop  (falls through into N2's entry; neither barred)    -> no row (DEP10: no other fall-through)
  N2 0x401031  ret
  J  0x40103b  jmp C   [flow override CALL in the Ghidra fixture]; next address = X's entry (barred)
                                              -> row (jump, [C]): an unconditional jump never falls through, whatever
                                                 the override makes of its flow type (the DEP8 finding of 2026-11-16)
  X  0x401040  nop  (falls through into C2's entry)  BARRED            -> row (fall, [])
  C2 0x401041  ret
  C  0x401050  ret
  G  0x401060  call F; ret                    -> row (call, [F])
Dependents over these links (r137_dependents.py): F (calls B), G (calls F), L (falls into B's entry), K (into B's
body), C2 (an out-of-barred fall-through from X at C2's entry, cast (c11)); not N1, N2, C."""
import struct

F, L, B, K, N1, N2, X, C2, C, G = 0x401000, 0x401010, 0x401015, 0x401020, 0x401030, 0x401031, 0x401040, 0x401041, 0x401050, 0x401060
J = 0x40103b
call = lambda at, to: b"\xe8" + struct.pack("<i", to - (at + 5))
jmp = lambda at, to: b"\xe9" + struct.pack("<i", to - (at + 5))
CODE = {F: call(F, B) + b"\xc3", L: call(L, C), B: call(B, C) + b"\xc3", K: jmp(K, B + 5) + b"\xc3",
        N1: b"\x90", N2: b"\xc3", X: b"\x90", C2: b"\xc3", C: b"\xc3", G: call(G, F) + b"\xc3", J: jmp(J, C)}
BODIES = {e: [[e, e + len(b) - 1]] for e, b in CODE.items()}
BARRED = {B, X}
OVERRIDE_CALL_RETURN = L
OVERRIDE_CALL = J
NAMES = {F: "F", L: "L", B: "B", K: "K", N1: "N1", N2: "N2", X: "X", C2: "C2", C: "C", G: "G", J: "J"}
# rows as (function, instruction, length, kind, targets); both producers
EXPECTED_ROWS = sorted([(F, F, 5, "call", [B]), (L, L, 5, "call", [C]), (B, B, 5, "call", [C]), (K, K, 5, "jump", [B + 5]),
                        (X, X, 1, "fall", []), (G, G, 5, "call", [F]), (J, J, 5, "jump", [C])])
EXPECTED_DEPENDENTS = {F: "both", G: "both", L: "both", K: "both", C2: "both"}
EXPECTED_AT_ENTRY_ONLY = [C2]


def build_pe():
    text = bytearray(b"\xcc" * 0x400)
    for a, b in CODE.items(): text[a - 0x401000:a - 0x401000 + len(b)] = b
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


def function_list():
    return {"functions": [{"entry": f"{e:#x}", "source": "DEFAULT", "external": False, "body": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in BODIES[e]]}
                          for e in sorted(BODIES)]}


def bar_list():
    return {"entries": [{"function_entry": f"{e:#x}", "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "fixture"} for e in sorted(BARRED)]}
