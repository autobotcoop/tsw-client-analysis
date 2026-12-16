"""M1.4 fixture (read-only; reviewer's ruling 2026-11-13): the tool (desc_flow) starts every analysis at the declared
function entry, not at the lowest body address. Hand-assembled bodies in two ranges, the entry above an earlier range;
each case has a different result when the analysis wrongly begins at the lower range (stated per case). Expected
results derived by hand. Hand-assembled: the plain and /GL + /LTCG configurations do not apply.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\m14_entry_test.py [module path]
(with a module path the same cases run against that copy of desc_flow, e.g. the one before the fix)."""
import sys, struct, importlib.util
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
if len(sys.argv) > 1:
    sp = importlib.util.spec_from_file_location("desc_flow_other", sys.argv[1]); F = importlib.util.module_from_spec(sp); sp.loader.exec_module(F)
else:
    import desc_flow as F
BASE = 0x400000


def asm(at, prog):
    out = b""
    for p in prog:
        a = at + len(out)
        if isinstance(p, bytes): out += p
        elif p[0] == "call": out += b"\xe8" + struct.pack("<i", p[1] - (a + 5))
        elif p[0] == "jmp": out += b"\xe9" + struct.pack("<i", p[1] - (a + 5))
        else: raise ValueError(p)
    return out


def mk(funcs):
    """funcs: {entry: [(range start, program), ...]} -> (ctx, Summaries)"""
    img = bytearray(0x10000); body = {}
    for e, ranges in funcs.items():
        body[e] = []
        for at, prog in ranges:
            b = asm(at, prog); img[at - BASE:at - BASE + len(b)] = b; body[e].append((at, at + len(b) - 1))
    ctx = {"img": img, "B": BASE, "body": body}
    return ctx, F.Summaries(ctx, set(body))


def res(S, f):
    s = S.get(f); return ("".join("Y" if s["pres"][r] else "-" for r in F.SAVED), s["cleanup"], s["returns"], s["reason"])


RET = b"\xc3"; RET8 = b"\xc2\x08\x00"; RET4 = b"\xc2\x04\x00"; RET20 = b"\xc2\x20\x00"
LOW, E = BASE + 0x1000, BASE + 0x1100
T = []
# 1. low range: mov esi, [ebp+8]; ret.  entry: push ebx; pop ebx; ret 8.   wrong start: esi not preserved, cleanup 0
ctx, S = mk({E: [(LOW, [b"\x8b\x75\x08", RET]), (E, [b"\x53", b"\x5b", RET8])]})
T.append(("lower range not reached from the entry: summary of the entry path", res(S, E) == ("YYYY", 8, True, None)))
ins = F.decode(ctx, E)
T.append(("reached set = the three entry instructions", [ins[k].a for k in F.reached(ins)] == [E, E + 1, E + 2]))
# 2. the game's shape: entry `sub ecx, [ecx-4]; jmp LOW`, LOW: `ret 20h`.   wrong start: the entry is never analysed
ctx, S = mk({E: [(LOW, [RET20]), (E, [b"\x2b\x49\xfc", ("jmp", LOW)])]})
ins = F.decode(ctx, E)
T.append(("entry jumps down into the lower range: whole body reached, cleanup 32",
          res(S, E) == ("YYYY", 32, True, None) and len(F.reached(ins)) == 3 and F.dependencies(ins, {E}) == set()))
# 3. low range: call E; ret.  entry: ret.   wrong start: an edge E -> E, SUMMARY_CYCLE
ctx, S = mk({E: [(LOW, [("call", E), RET]), (E, [RET])]})
T.append(("call in the unreached lower range: no edge, no cycle", S.cycle == set() and S.graph[E] == [] and res(S, E) == ("YYYY", 0, True, None)))
# 4. low range: jmp eax.  entry: ret 4.   wrong start: UNRESOLVED_TERMINAL_TRANSFER
ctx, S = mk({E: [(LOW, [b"\xff\xe0"]), (E, [RET4])]})
T.append(("indirect jump in the unreached lower range: no failure", res(S, E) == ("YYYY", 4, True, None)))
# 5. low range: ret.  entry: mov esi, [ebp+8]; ret.   wrong start: all four preserved
ctx, S = mk({E: [(LOW, [RET]), (E, [b"\x8b\x75\x08", RET])]})
T.append(("register written on the entry path only: esi not preserved", res(S, E) == ("Y-YY", 0, True, None)))
# 6. live-on-entry classification: low range reads ebx, the entry path reads esi.   wrong start: ebx, not esi
ctx, S = mk({E: [(LOW, [b"\x8b\xc3", RET]), (E, [b"\x8b\xc6", RET])]})
T.append(("registers live on entry are those of the entry path", set(F.live_in(F.decode(ctx, E))) == {"esi"}))
# 7. a caller uses the summary: caller `call E; ret` with E as in case 1 (cleanup 8 known -> caller's position proven)
C = BASE + 0x2000
ctx, S = mk({E: [(LOW, [b"\x8b\x75\x08", RET]), (E, [b"\x53", b"\x5b", RET8])], C: [(C, [b"\x6a\x00", b"\x6a\x00", ("call", E), RET])]})
T.append(("caller of the two-range function: push, push, call (cleanup 8), ret proven", res(S, C) == ("YYYY", 0, True, None)))
# 8. single range with the entry at its lowest address: unchanged behaviour
ctx, S = mk({E: [(E, [b"\x53", b"\x5b", RET8])]})
T.append(("entry at the lowest address: as before", res(S, E) == ("YYYY", 8, True, None)))
bad = [n for n, ok in T if not ok]
for n, ok in T: print("PASS" if ok else "FAIL", n)
print(f"{len(T) - len(bad)} of {len(T)} pass")
