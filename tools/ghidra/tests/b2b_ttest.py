"""Tool-side fixture for the reviewer's rulings B2B-1 to B2B-5 (2026-11-13): describe_functions.structure / shape and
the B2B-2 detail of desc_flow.Summaries. Hand-assembled; expected results derived by hand from DRAFT v4 R3f1x.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\b2b_ttest.py [describe_functions copy]"""
import sys
src = open(str(__import__("pathlib").Path(__file__).resolve().parent / "entrystruct_test.py"), encoding="utf-8").read()
exec(src.split("\ndef st(")[0])
import desc_flow as F
E = BASE + 0x1000
NOP = b"\x90"; RET = b"\xc3"; XOR = b"\x31\xc0"
TRAPS = {"int3": b"\xcc", "ud2": b"\x0f\x0b", "hlt": b"\xf4"}


def S(f, pieces, body=None, entries=None):
    """structure with the body ranges given (default: one range per piece)."""
    ctx = {"body": {f: body}} if body else ctx_of(f, pieces)
    return D.structure(ctx, f, ins_of(pieces), {f} | set(entries or ()), {})


def kb(*a, **k): s = S(*a, **k); return s["kind"], s["blocks"]


T = []
T.append(("B2B-1 first instruction after a body-range gap starts a block; no edge across the gap",
          kb(E, [(E, [NOP]), (E + 0x10, [("jmp", E)])]) == ("straight-line", 2)))
T.append(("B2B-2 first instruction after undecoded in-range bytes starts a block; no edge",
          kb(E, [(E, [NOP]), (E + 0x10, [("jz", E), RET])], body=[(E, E + 0x16)]) == ("branches", 3)))
T.append(("  control: the same code decoded contiguously is a loop", kb(E, [(E, [NOP, ("jz", E), RET])]) == ("loop", 2)))
sh = lambda pieces: D.shape(ins_of(pieces), E)
T.append(("B2B-3 two-instruction apparent shape across a gap is suppressed", sh([(E, [XOR]), (E + 0x10, [RET])]) is None))
T.append(("  control: contiguous xor eax, eax; ret is returns 0", sh([(E, [XOR, RET])]) == "returns 0"))
s = S(E, [(E, [("jmp", E + 0x18)])], body=[(E, E + 0x20)])
T.append(("B2B-4 last jmp to an undecoded address inside an own body range: no tail-jump fact",
          not s["tail_jump"] and s["tail_kind"] is None))
s = S(E, [(E, [("jmp", E + 0x100)])])
T.append(("  control: jmp out of the body: tail jump, target unresolved", s["tail_jump"] and s["tail_kind"] == "non-entry"))
for name, b in TRAPS.items():
    T.append((f"B2B-5 {name} followed by decoded code: no fall-through edge, the next instruction starts a block",
              kb(E, [(E, [NOP, b, ("jz", E), RET])]) == ("branches", 3)))
T.append(("  control: without the trap the back jump is a loop in 2 blocks", kb(E, [(E, [NOP, NOP, ("jz", E), RET])]) == ("loop", 2)))
T.append(("  a trap as the last instruction adds no block", kb(E, [(E, [NOP, b"\xcc"])]) == ("straight-line", 1)))


def summ(prog, hi):
    img = bytearray(0x10000); b = asm(E, prog); img[E - BASE:E - BASE + len(b)] = b
    ctx = {"img": img, "B": BASE, "body": {E: [(E, hi)]}}
    return F.Summaries(ctx, {E}).get(E)


r = summ([NOP, b"\x0f\x04", RET], E + 3)
T.append(("B2B-2 summary: undecoded bytes within the body range: path-end reason with the detail",
          r["cleanup"] is None and r["reason"] == "UNRESOLVED_PATH_END" and r.get("path_ends") == [{"address": E,
          "architectural_fallthrough_address": E + 1, "missing_fallthrough_kind": "UNDECODED_BYTES_WITHIN_BODY_RANGE"}]
          and "fallthrough_gaps" not in r))
r = summ([NOP], E)
T.append(("  control: fall-through at the final end of the body: path end, no detail",
          r["reason"] == "UNRESOLVED_PATH_END" and r.get("path_ends") == [{"address": E, "architectural_fallthrough_address": E + 1}]))
bad = 0
for name, ok in T: bad += not ok; print(("OK   " if ok else "FAIL ") + name)
print(f"{len(T) - bad}/{len(T)} OK"); sys.exit(1 if bad else 0)
