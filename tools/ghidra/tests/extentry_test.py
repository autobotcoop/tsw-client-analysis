"""M1.2 / M1.3 fixture (read-only; reviewer's rulings 2026-11-13): EXTERNAL_NON_ENTRY_ENTRYPOINT in the tool
(desc_flow.Summaries). Hand-assembled bodies; expected results derived by hand from the ruling text:
return summary and the four preservation summaries NO_PASS, primary reason EXTERNAL_NON_ENTRY_ENTRYPOINT, status as
computed from the entry, never a proof of non-return from this condition. Plain / LTCG do not apply (hand-assembled).
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\extentry_test.py [module path]"""
import sys, struct, importlib.util
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
if len(sys.argv) > 1:
    sp = importlib.util.spec_from_file_location("desc_flow_other", sys.argv[1]); F = importlib.util.module_from_spec(sp); sp.loader.exec_module(F)
else:
    import desc_flow as F
BASE = 0x400000
X = getattr(F, "EXTERNAL_ENTRY", "EXTERNAL_NON_ENTRY_ENTRYPOINT")


def asm(at, prog):
    out = b""
    for p in prog:
        a = at + len(out)
        if isinstance(p, bytes): out += p
        elif p[0] == "call": out += b"\xe8" + struct.pack("<i", p[1] - (a + 5))
        elif p[0] == "jmp": out += b"\xe9" + struct.pack("<i", p[1] - (a + 5))
        elif p[0] == "jz": out += b"\x0f\x84" + struct.pack("<i", p[1] - (a + 6))
        elif p[0] == "moveax": out += b"\xb8" + struct.pack("<I", p[1])
        else: raise ValueError(p)
    return out


def mk(funcs, extra=None, data=None, rel=None):
    """funcs: {entry: [(range start, program), ...]}; extra: {entry: [(start, end)]} body ranges without own bytes;
    data: {address: dword}; rel: relocation sites -> (ctx, Summaries)"""
    img = bytearray(0x10000); body = {}
    for e, ranges in funcs.items():
        body[e] = []
        for at, prog in ranges:
            b = asm(at, prog); img[at - BASE:at - BASE + len(b)] = b; body[e].append((at, at + len(b) - 1))
    for e, rs in (extra or {}).items(): body[e] += rs
    ctx = {"img": img, "B": BASE, "body": body}
    if rel is not None:
        for a, v in (data or {}).items(): img[a - BASE:a - BASE + 4] = struct.pack("<I", v)
        ctx["rel"] = {s: struct.unpack_from("<I", img, s - BASE)[0] for s in rel}; ctx["data"] = [(BASE + 0x8000, BASE + 0x9000)]
    return ctx, F.Summaries(ctx, set(body))


def res(S, f):
    s = S.get(f); return ("".join("Y" if s["pres"][r] else "-" for r in F.SAVED), s["cleanup"], s["returns"], s["reason"])


def ext(S, f): return [(r["entry_kind"], r["address"], r["source_address"]) for r in S.get(f).get("external_entrypoints", [])]


RET = b"\xc3"; RET8 = b"\xc2\x08\x00"; RET4 = b"\xc2\x04\x00"; PUSHB = b"\x53"; POPB = b"\x5b"; PUSH0 = b"\x6a\x00"
LOW, E, C, H = BASE + 0x1000, BASE + 0x1100, BASE + 0x2000, BASE + 0x3000
FN = [PUSHB, POPB, RET8]                                     # E: push ebx; E+1: pop ebx; E+2: ret 8
NONE = ("----", None)
T = []
# 1. direct jump from another function to E+1
ctx, S = mk({E: [(E, FN)], C: [(C, [("jmp", E + 1)])]})
T.append(("direct jump into the body: all five NO_PASS, MAY_RETURN from the entry path, reason",
          res(S, E) == NONE + (True, X) and ext(S, E) == [("DIRECT_JUMP", E + 1, C)] and "contributing_reasons" not in S.get(E)))
T.append(("  the jumping function: unresolved terminal transfer, no record of its own",
          res(S, C)[3] == F.UNRESOLVED_TERMINAL and ext(S, C) == []))
# 2. control: jump to the declared entry
ctx, S = mk({E: [(E, FN)], C: [(C, [("jmp", E)])]})
T.append(("control, jump to the entry: summary passes, no record", res(S, E) == ("YYYY", 8, True, None) and ext(S, E) == [] and S.external == {}))
# 3. direct call to E+1
ctx, S = mk({E: [(E, FN)], C: [(C, [("call", E + 1), RET])]})
T.append(("direct call into the body", res(S, E) == NONE + (True, X) and ext(S, E) == [("DIRECT_CALL", E + 1, C)]))
# 4. conditional jump to E+1
ctx, S = mk({E: [(E, FN)], C: [(C, [("jz", E + 1), RET])]})
T.append(("conditional jump into the body", res(S, E) == NONE + (True, X) and ext(S, E) == [("CONDITIONAL_DIRECT_JUMP", E + 1, C)]))
# 5. the source instruction is not reached in its own function (ret; jmp E+1)
ctx, S = mk({E: [(E, FN)], C: [(C, [RET, ("jmp", E + 1)])]})
T.append(("source in unreached code of the other function still counts", res(S, E) == NONE + (True, X) and res(S, C) == ("YYYY", 0, True, None)))
# 6. the target is not reached from the entry (two-range body, lower range `ret`, entry `ret 4`)
ctx, S = mk({E: [(LOW, [RET]), (E, [RET4])], C: [(C, [("jmp", LOW)])]})
T.append(("target in a body range not reached from the entry counts", res(S, E) == NONE + (True, X) and ext(S, E) == [("DIRECT_JUMP", LOW, C)]))
# 7. jump inside one function to its own non-entry instruction
ctx, S = mk({E: [(E, [("jmp", E + 6), b"\x90", RET])]})
T.append(("control, internal jump: no record", res(S, E) == ("YYYY", 0, True, None) and S.external == {}))
# 8. status independent: the entry path traps (int3), E+1 `ret` entered from outside
ctx, S = mk({E: [(E, [b"\xcc", RET])], C: [(C, [("jmp", E + 1)])]})
T.append(("entry path proven non-returning by its own rule: status stays, reason is the external entry",
          res(S, E) == NONE + (False, X) and S.get(E)["contributing_reasons"] == ["NO_NORMAL_RETURN_PATH"]))
# 9. status unknown from the entry (indirect jump), E+2 `ret` entered from outside
ctx, S = mk({E: [(E, [b"\xff\xe0", RET])], C: [(C, [("jmp", E + 2)])]})
T.append(("entry path unknown: UNKNOWN, the underlying reason listed, primary the external entry",
          res(S, E) == NONE + (None, X) and S.get(E)["contributing_reasons"] == [F.UNRESOLVED_TERMINAL]))
# 10. cycle member (call E; ret) with an outside jump to its ret
ctx, S = mk({E: [(E, [("call", E), RET])], C: [(C, [("jmp", E + 5)])]})
T.append(("cycle member with an external entry", res(S, E) == NONE + (None, X) and S.cycle == {E}
          and S.get(E)["contributing_reasons"] == [F.CYCLE]))
# 11. a caller of the function of case 1: push 0; push 0; call E; ret
CA = BASE + 0x2800
ctx, S = mk({E: [(E, FN)], C: [(C, [("jmp", E + 1)])], CA: [(CA, [PUSH0, PUSH0, ("call", E), RET])]})
s = S.get(CA)
T.append(("caller: callee summary unavailable, callee reason recorded, caller not pruned",
          res(S, CA) == NONE + (None, F.UNAVAILABLE) and S.nr == set()
          and s["unavailable_callees"] == [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": E, "target_summary_reason": X}]))
# 12. target inside an instruction: E: mov eax, 1; ret -- jump to E+1
ctx, S = mk({E: [(E, [("moveax", 1), RET])], C: [(C, [("jmp", E + 1)])]})
T.append(("target inside an instruction: counts, flagged", res(S, E) == NONE + (True, X)
          and S.get(E)["external_entrypoints"][0].get("target_not_instruction_start") is True))
# 13. overlapping bodies: C's body also holds E+1..E+4; C's jump to E+1 comes from outside E's body
ctx, S = mk({E: [(E, FN)], C: [(C, [("jmp", E + 1)])]}, extra={C: [(E + 1, E + 4)]})
T.append(("shared range: a jump from the other function's own range counts for E, not for C",
          res(S, E)[3] == X and ext(S, C) == []))
# 14. overlapping bodies, jump inside the shared range only (E+1: jmp E+6 ... ) -> source lies in both bodies
ctx, S = mk({E: [(E, [b"\x90", ("jmp", E + 7), b"\x90", RET])], C: [(C, [RET])]}, extra={C: [(E + 1, E + 7)]})
T.append(("shared range: jump from inside both bodies gives no record", S.external == {}))
# 15. parsed catch continuation: FuncInfo -> try block -> handler H: mov eax, offset E+1; ret
D = BASE + 0x8000; TB = D + 0x40; HA = D + 0x80
def eh(cont):
    return mk({E: [(E, FN)], H: [(H, [("moveax", cont), RET])]},
              data={D: 0x19930520, D + 4: 0, D + 8: 0, D + 12: 1, D + 16: TB, TB + 12: 1, TB + 16: HA, HA + 12: H},
              rel=[D + 16, TB + 16, HA + 12, H + 1])
ctx, S = eh(E + 1)
T.append(("catch continuation into the body", res(S, E) == NONE + (True, X) and ext(S, E) == [("CATCH_CONTINUATION", E + 1, H)]
          and S.get(E)["external_entrypoints"][0]["handler_address"] == H and res(S, H) == ("YYYY", 0, True, None)
          and S.catch_counts == {"funcinfo_records": 1, "catch_handlers": 1, "handlers_without_continuation": 0,
                                 "handlers_cut_at_4000_instructions": 0, "continuation_addresses": 1,
                                 "catch_continuations_total": 1, "catch_continuations_into_nonentry_body": 1,
                                 "catch_continuations_at_function_entry": 0, "catch_continuations_outside_any_body": 0}))
LOC = lambda S: tuple(S.catch_counts["catch_continuations_" + k] for k in ("total", "into_nonentry_body", "at_function_entry", "outside_any_body"))
ctx, S = eh(E)
T.append(("control, catch continuation at the entry: no record, counted as at an entry",
          res(S, E) == ("YYYY", 8, True, None) and S.external == {} and LOC(S) == (1, 0, 1, 0)))
# 15b. (reviewer's ruling 2026-11-13) catch continuation to an interior instruction not reached from the entry:
#      two-range body, lower range `ret` (unreached), entry `ret 4`; the handler continues at the lower range
ctx, S = mk({E: [(LOW, [RET]), (E, [RET4])], H: [(H, [("moveax", LOW), RET])]},
            data={D: 0x19930520, D + 4: 0, D + 8: 0, D + 12: 1, D + 16: TB, TB + 12: 1, TB + 16: HA, HA + 12: H},
            rel=[D + 16, TB + 16, HA + 12, H + 1])
T.append(("catch continuation to an entry-unreached interior instruction counts",
          res(S, E) == NONE + (True, X) and ext(S, E) == [("CATCH_CONTINUATION", LOW, H)] and LOC(S) == (1, 1, 0, 0)))
# 15c. catch continuation outside every recognized body: no function gets the reason, counted
ctx, S = eh(BASE + 0x5000)
T.append(("control, catch continuation outside every body: no record, counted as outside",
          res(S, E) == ("YYYY", 8, True, None) and S.external == {} and LOC(S) == (1, 0, 0, 1)))
# 15d. direct jump to an address outside every recognized body: no rule for anyone
ctx, S = mk({E: [(E, FN)], C: [(C, [("jmp", BASE + 0x5000)])]})
T.append(("control, direct jump to an address outside every body: no record", S.external == {} and res(S, E) == ("YYYY", 8, True, None)))
# 16. same `mov eax, offset E+1; ret` without a FuncInfo chain: stored address only (known limit), no record
ctx, S = mk({E: [(E, FN)], H: [(H, [("moveax", E + 1), RET])]}, data={}, rel=[H + 1])
T.append(("control, stored address without a parsed handler: known limit, no record",
          res(S, E) == ("YYYY", 8, True, None) and S.catch_counts["catch_handlers"] == 0))
# 17. relocations not supplied: catch continuations not evaluated, said so
ctx, S = mk({E: [(E, FN)]})
T.append(("no relocations supplied: catch_counts is None", S.catch_counts is None and res(S, E) == ("YYYY", 8, True, None)))
# 18. pushed immediate address of an interior instruction (push offset E+1; ret): known limit, no record
ctx, S = mk({E: [(E, FN)], C: [(C, [b"\x68" + struct.pack("<I", E + 1), POPB, RET])]})
T.append(("control, pushed immediate address: known limit, no record", S.external == {} and res(S, E) == ("YYYY", 8, True, None)))
bad = [n for n, ok in T if not ok]
for n, ok in T: print("PASS" if ok else "FAIL", n)
print(f"{len(T) - len(bad)} of {len(T)} pass")
