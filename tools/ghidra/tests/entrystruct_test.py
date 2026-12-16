"""Fixture for the declared-entry start of the structural facts and the shape of describe_functions.py (ruling M1.4;
reviewer's disposition 2026-11-13: corrected inside Rev 1.37 with a fixture). Derived from m14_entry_test.py:
hand-assembled bodies in two ranges, the entry above an earlier range; each case states the result a start at the
lowest address gives. Expected results derived by hand from the Rev 1.22 structure text of the DRAFT. Hand-assembled:
the plain and /GL + /LTCG configurations do not apply.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\entrystruct_test.py [module path]
(with a module path the same cases run against that copy of describe_functions, e.g. the one before the fix)."""
import sys, struct, importlib.util
import inspect, capstone                         # before a copy in next_batch puts that folder (it has a dis.py) on the path
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
if len(sys.argv) > 1:
    sp = importlib.util.spec_from_file_location("describe_functions_other", sys.argv[1]); D = importlib.util.module_from_spec(sp); sp.loader.exec_module(D)
else:
    import describe_functions as D
import libsig
MD =capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
BASE = 0x400000
NEW = "f" in inspect.signature(D.shape).parameters
SEH = BASE + 0x3000                              # stands for an SEH prolog helper
libsig.seh_prologs = lambda ctx: {SEH}


def asm(at, prog):
    out = b""
    for p in prog:
        a = at + len(out)
        if isinstance(p, bytes): out += p
        elif p[0] == "call": out += b"\xe8" + struct.pack("<i", p[1] - (a + 5))
        elif p[0] == "jmp": out += b"\xe9" + struct.pack("<i", p[1] - (a + 5))
        elif p[0] == "jz": out += b"\x0f\x84" + struct.pack("<i", p[1] - (a + 6))
        else: raise ValueError(p)
    return out


def ins_of(ranges):
    return sorted((i for at, prog in ranges for i in MD.disasm(asm(at, prog), at)), key=lambda i: i.address)


def ctx_of(f, ranges):
    return {"body": {f: [(at, at + len(asm(at, prog)) - 1) for at, prog in ranges]}}


def full(f, ranges, entries=None):
    return D.structure(ctx_of(f, ranges), f, ins_of(ranges), {f} | set(entries or ()), {})


def st(f, ranges):
    s = full(f, ranges)
    return s["kind"], s["blocks"], s["cyclomatic"], s["exception_frame"]


def tail(f, ranges, entries=None):
    s = full(f, ranges, entries)
    return s["tail_kind"], s["tail_target"], s["tail_jump"]


def sh(f, ranges):
    ins = ins_of(ranges)
    return D.shape(ins, f) if NEW else D.shape(ins)


def seh_at(f, ranges):
    return D.structure_addresses(ctx_of(f, ranges), f, ins_of(ranges))["seh"]


RET = b"\xc3"; RET20 = b"\xc2\x20\x00"; NOP = b"\x90"; XOR = b"\x33\xc0"; TEST = b"\x85\xc0"
PUSH8 = b"\x6a\x08"; PUSHI = b"\x68\x00\x00\x50\x00"
LOW, E = BASE + 0x1000, BASE + 0x1100
T = []
# 1. low range: L: nop; jmp L (a cycle).  entry: nop; ret.   lowest-address start: kind "loop"
#    leaders: LOW (first in address order), E (entry; also the instruction after the jmp) -> 2 blocks, no conditional jump
r = [(LOW, [NOP, ("jmp", LOW)]), (E, [NOP, RET])]
T.append(("cycle only in the lower range, not reached from the entry: straight-line, 2 blocks", st(E, r) == ("straight-line", 2, 1, False)))
# 2. low range: ret.  entry: L: test eax, eax; jz L2; jmp L; L2: ret (a cycle on the entry path).
#    lowest-address start: the search ends at the ret, kind "branches".  leaders: LOW, E, E+8 (after jz), E+13 (L2, after jmp) -> 4
r = [(LOW, [RET]), (E, [TEST, ("jz", E + 13), ("jmp", E), RET])]
T.append(("cycle reached only from the entry: loop, 4 blocks, cc 2", st(E, r) == ("loop", 4, 2, False)))
# 3. the entry is not otherwise a leader: low range `xor eax, eax` (no jump or ret before the entry), entry: ret.
#    lowest-address start: 1 block.  The entry is a leader by the text -> 2 blocks
r = [(LOW, [XOR]), (E, [RET])]
T.append(("entry is a leader although nothing jumps to it: 2 blocks", st(E, r)[1] == 2))
# 4. the game's shape: entry `sub ecx, [ecx-4]; jmp LOW`, LOW: `ret 20h`.   lowest-address start: shape "empty"
r = [(LOW, [RET20]), (E, [b"\x2b\x49\xfc", ("jmp", LOW)])]
T.append(("entry jumps down to a ret in the lower range: no shape", sh(E, r) is None))
T.append(("  its structure: straight-line, 2 blocks", st(E, r) == ("straight-line", 2, 1, False)))
# 5. low range: xor eax, eax.  entry: ret.   the instruction at the entry is a ret -> "empty"; lowest-address start: none
#    (two instructions ending in ret would read as "returns 0" from the lowest address)
r = [(LOW, [XOR]), (E, [RET])]
T.append(("instruction at the entry is a ret: empty (not 'returns 0')", sh(E, r) == "empty"))
# 6. low range: ret.  entry: xor eax, eax (falls off the body).   lowest-address start: "empty"; from the entry: no shape
r = [(LOW, [RET]), (E, [XOR])]
T.append(("two instructions, the entry is the second: no shape", sh(E, r) is None))
# 7. SEH prolog window = the four instructions from the entry.  low range: push 8; push imm; call SEH; ret.
#    entry: nop x4; ret.   lowest-address start: exception frame
r = [(LOW, [PUSH8, PUSHI, ("call", SEH), RET]), (E, [NOP, NOP, NOP, NOP, RET])]
T.append(("SEH prolog call only in the lower range: no exception frame", st(E, r)[3] is False and seh_at(E, r) is None))
# 8. low range: nop x5; ret.  entry: push 8; push imm; call SEH; ret.   lowest-address start: no exception frame
r = [(LOW, [NOP] * 5 + [RET]), (E, [PUSH8, PUSHI, ("call", SEH), RET])]
T.append(("SEH prolog call among the four instructions from the entry: exception frame, address = the call",
          st(E, r)[3] is True and seh_at(E, r) == E + 7))
# 9. controls, single range with the entry at its lowest address: unchanged behaviour
r = [(E, [TEST, ("jz", E + 13), ("jmp", E), RET])]
T.append(("control: loop, 3 blocks, cc 2", st(E, r) == ("loop", 3, 2, False)))
T.append(("control: xor eax, eax; ret = returns 0", sh(E, [(E, [XOR, RET])]) == "returns 0"))
T.append(("control: ret = empty", sh(E, [(E, [RET])]) == "empty"))
T.append(("control: one jmp = thunk", sh(E, [(E, [("jmp", BASE + 0x5000)])]) == "thunk to 0x405000"))
T.append(("control: SEH prolog as third instruction", st(E, [(E, [PUSH8, PUSHI, ("call", SEH), RET])])[3] is True))
# 10. reviewer's ruling 5: no instruction starts at the entry (the entry lies inside an instruction): no kind, no shape,
#     no window result; the whole-body counts stay; the flag for the unresolved item is set
r = [(E - 1, [PUSHI, ("call", SEH), RET])]
s = full(E, r)
T.append(("no instruction at the entry: no kind, no window SEH result, counts kept, entry_missing",
          (s["kind"], s["blocks"], s["cyclomatic"], s["exception_frame"], s.get("entry_missing")) == (None, 1, 1, False, True)
          and seh_at(E, r) is None))
T.append(("no instruction at the entry: no shape", sh(E, [(E - 1, [b"\x66\xc3"])]) is None and sh(E, r) is None))
T.append(("control: instruction at the entry: no entry_missing key", "entry_missing" not in full(E, [(E, [RET])])))
# 11. ruling 2: the window is not continued through a gap between body ranges.
#     entry range: push 8; push imm (ends).  next range (higher): call SEH; ret.   address-order window across the gap: frame
HI = E + 0x100
r = [(E, [PUSH8, PUSHI]), (HI, [("call", SEH), RET])]
T.append(("SEH prolog call beyond a gap after the entry range: no exception frame", st(E, r)[3] is False and seh_at(E, r) is None))
r = [(E, [PUSH8, PUSHI, NOP, NOP, ("call", SEH), RET])]
T.append(("control: SEH prolog call as fifth instruction: no exception frame", st(E, r)[3] is False))
# 12. ruling 4: the tail-jump fact only for one contiguous range with the entry first
OUT = BASE + 0x5000
T.append(("control: one range, entry first, last instruction jmp out to an entry", tail(E, [(E, [NOP, ("jmp", OUT)])], {OUT}) == ("entry", "0x405000", True)))
T.append(("control: same, target not an entry", tail(E, [(E, [NOP, ("jmp", OUT)])]) == ("non-entry", "0x405000", True)))
T.append(("control: one range, entry first, indirect jmp last", tail(E, [(E, [NOP, b"\xff\xe0"])]) == ("indirect", None, True)))
#     two ranges, the entry range first, a jmp out at the end of the higher range: suppressed
T.append(("two ranges, entry first, jmp out at the highest address: no tail-jump fact",
          tail(E, [(E, [NOP, RET]), (HI, [NOP, ("jmp", OUT)])], {OUT}) == (None, None, False)))
#     two ranges, the entry in the upper range ending in a jmp out: suppressed
T.append(("entry in the upper range, jmp out at the highest address: no tail-jump fact",
          tail(E, [(LOW, [RET]), (E, [NOP, ("jmp", OUT)])], {OUT}) == (None, None, False)))
T.append(("two ranges, indirect jmp at the highest address: no tail-jump fact",
          tail(E, [(E, [NOP, RET]), (HI, [b"\xff\xe0"])]) == (None, None, False)))
#     one contiguous range, the entry not its first instruction: suppressed
T.append(("one range, entry not the first instruction: no tail-jump fact", tail(E + 1, [(E, [NOP, NOP, ("jmp", OUT)])], {OUT}) == (None, None, False)))
#     two adjacent ranges form one contiguous range: the fact is given
T.append(("two adjacent ranges = one contiguous range: tail-jump fact", tail(E, [(E, [NOP]), (E + 1, [("jmp", OUT)])], {OUT}) == ("entry", "0x405000", True)))
bad = [n for n, ok in T if not ok]
for n, ok in T: print("PASS" if ok else "FAIL", n)
print(f"{len(T) - len(bad)} of {len(T)} pass")
