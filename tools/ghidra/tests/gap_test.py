"""Fixture for the body-range-gap rule (reviewer's rulings 2026-11-13: no synthetic fall-through across a gap between
body ranges; reason UNRESOLVED_FALLTHROUGH_GAP; primary-reason order; non-call instructions; the five required
controls are marked R1-R5). Hand-assembled bodies, expected results derived by hand from the rulings. Also the
declared-entry start of `this at entry` (ruling M1.4). Hand-assembled: plain and /GL + /LTCG do not apply.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\gap_test.py [desc_flow path [describe_functions path]]
(with paths the same cases run against those copies, e.g. the ones before the rule)."""
import sys, struct, importlib.util
import inspect, capstone
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))


def load(name, path):
    sp = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m); return m


if len(sys.argv) > 1:
    F = load("desc_flow", sys.argv[1]); sys.modules["desc_flow"] = F
else:
    import desc_flow as F
D = load("describe_functions_other", sys.argv[2]) if len(sys.argv) > 2 else __import__("describe_functions")
import libsig
libsig.seh_prologs = lambda ctx: set()
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
BASE = 0x400000
GAP = "UNRESOLVED_FALLTHROUGH_GAP"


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


def mk(funcs):
    img = bytearray(b"\xcc" * 0x10000); body = {}
    for e, ranges in funcs.items():
        body[e] = []
        for at, prog in ranges:
            b = asm(at, prog); img[at - BASE:at - BASE + len(b)] = b; body[e].append((at, at + len(b) - 1))
    ctx = {"img": img, "B": BASE, "body": body}
    return ctx, F.Summaries(ctx, set(body))


def res(S, f):
    s = S.get(f); return ("".join("Y" if s["pres"][r] else "-" for r in F.SAVED), s["cleanup"], s["returns"], s["reason"])


def cap(ranges):
    return sorted((i for at, prog in ranges for i in MD.disasm(asm(at, prog), at)), key=lambda i: i.address)


RET = b"\xc3"; NOP = b"\x90"; INT3 = b"\xcc"; TEST = b"\x85\xc0"; CALL_EAX = b"\xff\xd0"; THIS = b"\x8b\x01"   # mov eax, [ecx]
E, HI, N, R, C, LOW = BASE + 0x1100, BASE + 0x1140, BASE + 0x2000, BASE + 0x2100, BASE + 0x2200, BASE + 0x1000
NOPASS = "----"
T = []
# R1. ordinary instruction followed by a gap: E: nop | gap | HI: ret.   before the rule: nop falls into the ret, pass
ctx, S = mk({E: [(E, [NOP]), (HI, [RET])]})
s = S.get(E)
T.append(("R1 ordinary instruction before a gap: no pass, reason the gap, status unknown (never non-return)",
          res(S, E) == (NOPASS, None, None, GAP)))
T.append(("   detail record: address, fall-through address, next body instruction, kind NOT_A_CONTROL_TRANSFER",
          s.get("fallthrough_gaps") == [{"address": E, "fallthrough_address": E + 1, "next_body_instruction": HI, "instruction_kind": "NOT_A_CONTROL_TRANSFER"}]))
T.append(("   the instruction after the gap is not reached", [ctx and i for i in F.reached(F.decode(ctx, E))] == [0]))
# R2. direct call followed by a gap, callee proven to have no normal return (N: int3): no continuation, no gap failure
ctx, S = mk({N: [(N, [INT3])], E: [(E, [("call", N)]), (HI, [RET])]})
T.append(("R2 call to a proven non-returning callee before a gap: no gap failure, no normal-return path",
          S.get(N)["returns"] is False and res(S, E) == (NOPASS, None, False, "NO_NORMAL_RETURN_PATH") and "fallthrough_gaps" not in S.get(E)))
# R3. direct call followed by a gap, callee returns (R: ret): the continuation is missing, fail closed
ctx, S = mk({R: [(R, [RET])], E: [(E, [("call", R)]), (HI, [RET])]})
T.append(("R3 call to a returning callee before a gap: no pass, reason the gap, status unknown",
          res(S, R) == ("YYYY", 0, True, None) and res(S, E) == (NOPASS, None, None, GAP)
          and S.get(E)["fallthrough_gaps"][0]["instruction_kind"] == "DIRECT_CALL"))
#     callee with an unknown status (indirect jmp) is not proven non-returning: same result
ctx, S = mk({R: [(R, [b"\xff\xe0"])], E: [(E, [("call", R)]), (HI, [RET])]})
T.append(("   call to a callee with status unknown before a gap: the gap fails closed", S.get(R)["returns"] is None and S.get(E)["reason"] == GAP))
# R4. ret or jmp at a range end: no fall-through, no gap issue
ctx, S = mk({E: [(E, [NOP, ("jmp", HI)]), (HI, [RET])]})
T.append(("R4 jmp at a range end into the next range: pass", res(S, E) == ("YYYY", 0, True, None)))
ctx, S = mk({E: [(E, [TEST, ("jz", HI), RET]), (HI, [NOP, RET])]})
T.append(("R4 ret at a range end: pass", res(S, E) == ("YYYY", 0, True, None)))
ctx, S = mk({E: [(E, [TEST, ("jz", HI), INT3]), (HI, [RET])]})
T.append(("R4 trap at a range end: pass", res(S, E) == ("YYYY", 0, True, None)))
# R5. gap not reachable from the entry: LOW: nop | gap | LOW+0x10: ret; the entry E: ret
ctx, S = mk({E: [(LOW, [NOP]), (LOW + 0x10, [RET]), (E, [RET])]})
T.append(("R5 gap in code not reached from the entry: pass", res(S, E) == ("YYYY", 0, True, None)))
# 6. conditional jump followed by a gap: E: test; jz HI | gap | HI: ret.  the taken path returns: MAY_RETURN, no pass
ctx, S = mk({E: [(E, [TEST, ("jz", HI)]), (HI, [RET])]})
T.append(("conditional jump before a gap: the taken path gives status MAY_RETURN, the summary fails with the gap",
          res(S, E) == (NOPASS, None, True, GAP) and S.get(E)["fallthrough_gaps"][0]["instruction_kind"] == "CONDITIONAL_DIRECT_JUMP"))
# 7. mixed causes: E: test; jz T; nop | gap |  T(=HI): call eax; ret   -> the generic reason, both contributing
ctx, S = mk({E: [(E, [TEST, ("jz", HI), NOP]), (HI, [CALL_EAX, RET])]})
s = S.get(E)
T.append(("gap and an indirect call: generic primary reason, both contributing",
          s["reason"] == "NORMAL_RETURN_SUMMARY_UNPROVEN" and s["contributing_reasons"] == ["INDIRECT_CALL_UNRESOLVED", GAP]
          and s["cleanup"] is None and not any(s["pres"].values())))
# 8. external non-entry entrypoint beside a gap: C jumps to E+1; E: nop; nop | gap | HI: ret
ctx, S = mk({E: [(E, [NOP, NOP]), (HI, [RET])], C: [(C, [("jmp", E + 1)])]})
s = S.get(E)
T.append(("external entrypoint and a gap: the external entry is primary, the gap contributing",
          s["reason"] == "EXTERNAL_NON_ENTRY_ENTRYPOINT" and GAP in s.get("contributing_reasons", []) and s["returns"] is None))
# 9. cycle member with a gap: E: call E | gap | HI: ret
ctx, S = mk({E: [(E, [("call", E)]), (HI, [RET])]})
T.append(("cycle member with a gap: SUMMARY_CYCLE stays primary", S.get(E)["reason"] == "SUMMARY_CYCLE" and S.get(E)["returns"] is None))
# 10. a caller of a gap function: no pruning, summary unavailable
ctx, S = mk({E: [(E, [NOP]), (HI, [RET])], C: [(C, [("call", E), RET])]})
s = S.get(C)
T.append(("caller of a gap function: CALLEE_SUMMARY_UNAVAILABLE, not pruned, status not non-return",
          s["reason"] == "CALLEE_SUMMARY_UNAVAILABLE" and s["returns"] is not False and S.nr == set()))
# 11. the last instruction of the body falling off its end is not a gap between ranges: the older reason stays
ctx, S = mk({E: [(E, [NOP])]})
T.append(("fall-through off the end of the body (no later body instruction): UNRESOLVED_PATH_END, not the gap reason",
          S.get(E)["reason"] == "UNRESOLVED_PATH_END"))
# 12. adjacent ranges are no gap
ctx, S = mk({E: [(E, [NOP]), (E + 1, [RET])]})
T.append(("control: two adjacent ranges: pass", res(S, E) == ("YYYY", 0, True, None)))
# 13. registers live on entry: a read behind a gap is on no path.  E: nop | gap | HI: mov eax, esi; ret
ctx, S = mk({E: [(E, [NOP]), (HI, [b"\x8b\xc6", RET])]})
T.append(("live on entry: a read behind a gap does not count", F.live_in(F.decode(ctx, E)) == {}))
ctx, S = mk({E: [(E, [NOP, b"\x8b\xc6", RET])]})
T.append(("control: the same read without a gap counts", set(F.live_in(F.decode(ctx, E))) == {"esi"}))
# 14. this at entry starts at the declared entry and stops at a gap
ctx, S = mk({E: [(LOW, [THIS, RET]), (E, [b"\x33\xc0", RET])]})
T.append(("this at entry: ecx read only in a range below the entry: not this at entry", D.this_at_entry(F.decode(ctx, E)) == (False, None)))
ctx, S = mk({E: [(LOW, [b"\x33\xc0", RET]), (E, [THIS, RET])]})
T.append(("this at entry: ecx read at the entry above a lower range: this at entry", D.this_at_entry(F.decode(ctx, E)) == (True, E)))
ctx, S = mk({E: [(E, [NOP]), (HI, [THIS, RET])]})
T.append(("this at entry: ecx read behind a gap: not this at entry", D.this_at_entry(F.decode(ctx, E)) == (False, None)))
ctx, S = mk({E: [(E, [NOP, THIS, RET])]})
T.append(("control: ecx read as second instruction: this at entry", D.this_at_entry(F.decode(ctx, E)) == (True, E + 1)))
# 15. structure facts: a block ends at a gap with no edge across it.  E: nop | gap | HI: L: nop; jmp L
r = [(E, [NOP]), (HI, [NOP, ("jmp", HI)])]
s = D.structure({"body": {E: [(E, E), (HI, HI + 5)]}}, E, cap(r), {E}, {})
T.append(("structure: a cycle only behind a gap is not a loop; the instruction after the gap starts a block (2 blocks)",
          (s["kind"], s["blocks"]) == ("straight-line", 2)))
r = [(E, [NOP, NOP, ("jmp", E + 1)])]
s = D.structure({"body": {E: [(E, E + 6)]}}, E, cap(r), {E}, {})
T.append(("control: the same cycle reached without a gap: loop, 2 blocks", (s["kind"], s["blocks"]) == ("loop", 2)))
bad = [n for n, ok in T if not ok]
for n, ok in T: print("PASS" if ok else "FAIL", n)
print(f"{len(T) - len(bad)} of {len(T)} pass")
