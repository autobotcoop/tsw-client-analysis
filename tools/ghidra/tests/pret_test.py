"""Tool-side fixture for the reviewer's ruling PREFIXED_NEAR_RET_CLASSIFICATION (2026-11-13): near returns with
legacy prefixes are returns; a control transfer outside the closed mapping is a terminal unclassified transfer
(UNCLASSIFIED_CONTROL_TRANSFER: no fall-through, no inferred target, return and preservation summaries NO_PASS, never a
proof of non-return; structurally a block end with no successor, no ret, no tail-jump fact). Hand-assembled; expected
results derived by hand from the ruling's table and text.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\pret_test.py [describe_functions copy [desc_flow copy]]"""
import sys, importlib.util
src = open(str(__import__("pathlib").Path(__file__).resolve().parent / "entrystruct_test.py"), encoding="utf-8").read()
_argv = sys.argv; sys.argv = sys.argv[:2]
if len(_argv) > 2:                               # an older desc_flow must be in place before describe_functions loads
    sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
    sp = importlib.util.spec_from_file_location("desc_flow", _argv[2]); _F = importlib.util.module_from_spec(sp)
    sys.modules["desc_flow"] = _F; sp.loader.exec_module(_F)
exec(src.split("\ndef st(")[0])
import desc_flow as F
E = BASE + 0x1000; G = BASE + 0x2000
NOP = b"\x90"; RET = b"\xc3"; XOR = b"\x31\xc0"
ALLP = {r: True for r in F.SAVED}; NOP_ = {r: False for r in F.SAVED}
UNC = "UNCLASSIFIED_CONTROL_TRANSFER"
T = []


def summ(prog, callee=None):
    """Summary of the function at E (one range); `callee`: the code of a second function at G."""
    img = bytearray(0x10000); b = asm(E, prog); img[E - BASE:E - BASE + len(b)] = b
    ctx = {"img": img, "B": BASE, "body": {E: [(E, E + len(b) - 1)]}}; ent = {E}
    if callee is not None:
        c = asm(G, callee); img[G - BASE:G - BASE + len(c)] = c; ctx["body"][G] = [(G, G + len(c) - 1)]; ent.add(G)
    return F.Summaries(ctx, ent).get(E)


def passes(r, cleanup): return r["cleanup"] == cleanup and r["pres"] == ALLP and r["returns"] is True and r["reason"] is None


def unclassified(r, at, hexbytes, mnemonic, returns=None):
    d = r.get("unclassified_transfers") or []
    return (r["cleanup"] is None and r["pres"] == NOP_ and r["returns"] is returns and r["reason"] == UNC and len(d) == 1
            and d[0]["instruction_address"] == at and d[0]["instruction_bytes"] == hexbytes and d[0]["rendered_mnemonic"] == mnemonic
            and isinstance(d[0]["decoder_instruction_id"], int) and isinstance(d[0]["decoder_groups"], list) and d[0]["decoder_groups"])


def case(name, fn):
    try: ok = bool(fn())
    except Exception as e: ok = False; name += f"  [{type(e).__name__}: {e}]"
    T.append((name, ok))


# ---- the ruling's table: near returns
for hexb, cleanup in (("c3", 0), ("c20800", 8), ("f3c3", 0), ("f2c3", 0), ("f3c20800", 8), ("f2c20800", 8)):
    case(f"near return {hexb}: return summary passes, cleanup {cleanup}, MAY_RETURN, four preservation passes",
         lambda hexb=hexb, cleanup=cleanup: passes(summ([bytes.fromhex(hexb)]), cleanup))
case("F3 C3 has no fall-through: `repz ret; ret 8` has cleanup 0 (read as fall-through it would be 8)",
     lambda: passes(summ([b"\xf3\xc3", b"\xc2\x08\x00"]), 0))
case("the game's pattern (jz over; repz ret; jmp G) with G = ret: both ends cleanup 0, pass",
     lambda: passes(summ([("jz", E + 8), b"\xf3\xc3", ("jmp", G)], callee=[RET]), 0))
case("  the same with G = ret 4: UNEQUAL_RETURN_CLEANUP, MAY_RETURN (the prefixed ret is a normal end)",
     lambda: (lambda r: r["cleanup"] is None and r["reason"] == "UNEQUAL_RETURN_CLEANUP" and r["returns"] is True)(
         summ([("jz", E + 8), b"\xf3\xc3", ("jmp", G)], callee=[b"\xc2\x04\x00"])))
# ---- recognized but unsupported transfers
for hexb, mn in (("cb", "retf"), ("ca0800", "retf"), ("cf", "iretd"), ("66c3", "ret"), ("cd29", "int"),
                 ("ea000000001000", "ljmp"), ("9a000000001000", "lcall"), ("ff28", "jmp"), ("ff18", "call")):
    case(f"unsupported transfer {hexb} ({mn}) as the only end: {UNC}, no pass, status UNKNOWN, detail record",
         lambda hexb=hexb, mn=mn: unclassified(summ([bytes.fromhex(hexb)]), E, hexb, mn))
    case(f"  {hexb} followed by `ret 8`: no fall-through, the ret is not reached, same result",
         lambda hexb=hexb, mn=mn: unclassified(summ([bytes.fromhex(hexb), b"\xc2\x08\x00"]), E, hexb, mn))
case("a proven ret on one path and retf on the other: no pass, reason the unclassified transfer alone, MAY_RETURN",
     lambda: unclassified(summ([("jz", E + 7), RET, b"\xcb"]), E + 7, "cb", "retf", returns=True))
case("an unclassified transfer that is not reached from the entry causes nothing (`ret; retf`)",
     lambda: passes(summ([RET, b"\xcb"]), 0))
# ---- controls: plain direct transfers unchanged
case("control: direct tail jump to an entry with `ret 4`: cleanup 4", lambda: passes(summ([("jmp", G)], callee=[b"\xc2\x04\x00"]), 4))
case("control: direct call to an entry with `ret`, then ret: cleanup 0", lambda: passes(summ([("call", G), RET], callee=[RET]), 0))
case("control: conditional jump inside the body to a ret: cleanup 0", lambda: passes(summ([("jz", E + 7), NOP, RET]), 0))
case("control: int3 as the only end: PROVEN_NO_NORMAL_RETURN, as before",
     lambda: (lambda r: r["returns"] is False and r["cleanup"] is None)(summ([b"\xcc"])))


# ---- structure and shape (describe_functions)
def S(pieces, entries=None):
    return D.structure(ctx_of(E, pieces), E, ins_of(pieces), {E} | set(entries or ()), {})


case("structure: `nop; repz ret; jz E; ret`: the prefixed ret ends its block with no successor: branches, 3 blocks, 2 rets",
     lambda: (lambda s: (s["kind"], s["blocks"], s["rets"]) == ("branches", 3, 2))(S([(E, [NOP, b"\xf3\xc3", ("jz", E), RET])])))
case("  control: `nop; nop; jz E; ret` is a loop in 2 blocks, 1 ret",
     lambda: (lambda s: (s["kind"], s["blocks"], s["rets"]) == ("loop", 2, 1))(S([(E, [NOP, NOP, ("jz", E), RET])])))
case("structure: `nop; retf; jz E; ret`: block end with no successor, not counted as a ret: branches, 3 blocks, 1 ret",
     lambda: (lambda s: (s["kind"], s["blocks"], s["rets"]) == ("branches", 3, 1))(S([(E, [NOP, b"\xcb", ("jz", E), RET])])))
case("structure: far jmp (EA) as the last instruction gives no tail-jump fact",
     lambda: (lambda s: not s["tail_jump"] and s["tail_kind"] is None and s["tail_target"] is None)(S([(E, [bytes.fromhex("ea000000001000")])])))
case("structure: far indirect jmp (FF /5) as the last instruction gives no tail-jump fact",
     lambda: (lambda s: not s["tail_jump"] and s["tail_kind"] is None)(S([(E, [b"\xff\x28"])])))
case("  control: near indirect jmp (FF /4) as the last instruction: tail kind indirect",
     lambda: (lambda s: s["tail_jump"] and s["tail_kind"] == "indirect")(S([(E, [b"\xff\x20"])])))
case("structure addresses: the prefixed ret is listed as a ret, the retf is not",
     lambda: D.structure_addresses(ctx_of(E, [(E, [b"\xf3\xc3", b"\xcb"])]), E, ins_of([(E, [b"\xf3\xc3", b"\xcb"])]))["rets"] == [E])
case("shape: a function that is `repz ret` is empty", lambda: D.shape(ins_of([(E, [b"\xf3\xc3"])]), E) == "empty")
case("shape: `xor eax, eax; repz ret` returns 0", lambda: D.shape(ins_of([(E, [XOR, b"\xf3\xc3"])]), E) == "returns 0")
case("shape: a function that is `retf` has no shape", lambda: D.shape(ins_of([(E, [b"\xcb"])]), E) is None)


# ---- entry scans
def dec(prog):
    img = bytearray(0x10000); b = asm(E, prog); img[E - BASE:E - BASE + len(b)] = b
    return F.decode({"img": img, "B": BASE, "body": {E: [(E, E + len(b) - 1)]}}, E)


RD = b"\x8b\x01"                                  # mov eax, [ecx]
MB = b"\x89\xd8"                                  # mov eax, ebx
case("this at entry: a read of ecx after `repz ret` is not on the entry path", lambda: D.this_at_entry(dec([b"\xf3\xc3", RD, RET]))[0] is False)
case("this at entry: a read of ecx after `retf` is not on the entry path", lambda: D.this_at_entry(dec([b"\xcb", RD, RET]))[0] is False)
case("  control: `mov eax, [ecx]; ret` is this at entry", lambda: D.this_at_entry(dec([RD, RET]))[0] is True)
case("live on entry: a read of ebx after `repz ret` is not reached", lambda: "ebx" not in F.live_in(dec([b"\xf3\xc3", MB, RET])))
case("live on entry: a read of ebx after `retf` is not reached", lambda: "ebx" not in F.live_in(dec([b"\xcb", MB, RET])))
case("  control: `mov eax, ebx; ret` has ebx live on entry", lambda: "ebx" in F.live_in(dec([MB, RET])))

bad = 0
for name, ok in T: bad += not ok; print(("OK   " if ok else "FAIL ") + name)
print(f"{len(T) - bad}/{len(T)} OK"); sys.exit(1 if bad else 0)
