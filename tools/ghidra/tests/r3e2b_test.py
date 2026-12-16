"""R3e2b test (read-only): the tool's (desc_flow.Summaries) summary-cycle, reachable-edge and proven-non-return
pruning rules (reviewer's rulings of 2026-11-13) on hand-assembled machine code. Expected results derived by hand from
the DRAFT v4 text; cases 1-12 are the verifier's r3e2a_test.py cases, the rest are the tool-side additions.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r3e2b_test.py"""
import sys, struct
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as F
BASE = 0x400000


def asm(at, prog):
    out = b""
    for p in prog:
        a = at + len(out)
        if p == "ret": out += b"\xc3"
        elif p == "int3": out += b"\xcc"
        elif isinstance(p, bytes): out += p
        elif p[0] == "call": out += b"\xe8" + struct.pack("<i", p[1] - (a + 5))
        elif p[0] == "jmp": out += b"\xe9" + struct.pack("<i", p[1] - (a + 5))
        elif p[0] == "jz": out += b"\x0f\x84" + struct.pack("<i", p[1] - (a + 6))
        else: raise ValueError(p)
    return out


def mk(progs, **kw):
    img = bytearray(0x10000); body = {}
    for e, prog in progs.items():
        b = asm(e, prog); img[e - BASE:e - BASE + len(b)] = b; body[e] = [(e, e + len(b) - 1)]
    return F.Summaries({"img": img, "B": BASE, "body": body}, set(body), **kw)


def res(S, f):
    s = S.get(f); return ("".join("Y" if s["pres"][r] else "-" for r in F.SAVED), s["cleanup"], s["returns"], s["reason"])


CYC = ("----", None, None, "SUMMARY_CYCLE"); UN = ("----", None, None, "CALLEE_SUMMARY_UNAVAILABLE")
A, B, C, D, H, Fa, G, U, X, Y, Z, W, M, P = (BASE + 0x1000 * k for k in range(1, 15))
NOENT = BASE + 0xF800
HANG = [b"\xeb\xfe"]                                   # jmp to itself
LOAD = b"\x8b\x75\x08"                                 # mov esi, [ebp+8]
SUBESP = b"\x2b\xe0"                                   # sub esp, eax (untrackable esp write)
cyc_callee = lambda kind, t, role=None: [{"target_kind": kind, "transfer_role": role, "target_entry": t, "target_summary_reason": "SUMMARY_CYCLE"}]
T = []
S = mk({A: [("call", A), "ret"], C: [("call", A), "ret"]})
T += [("self recursion: member", S.cycle == {A} and res(S, A) == CYC),
      ("caller outside the cycle: not a member, status unknown, CALLEE_SUMMARY_UNAVAILABLE with the callee detail",
       res(S, C) == UN and S.get(C)["unavailable_callees"] == cyc_callee("DIRECT_CALL", A)
       and "contributing_reasons" not in S.get(C))]
S = mk({A: [("call", B), "ret"], B: [("call", A), "ret"], C: [("call", B), "ret"]})
T += [("mutual recursion: both members", S.cycle == {A, B} and res(S, A) == CYC and res(S, B) == CYC),
      ("mutual recursion: outside caller not a member", res(S, C) == UN)]
S = mk({A: [("call", A)], D: [("call", A), "ret"]})
T += [("cycle member without ret is not never-returns", res(S, A) == CYC and A not in S.nr),
      ("no pruning after a call to a cycle member", res(S, D) == UN and S.nr == set() and S.rounds == 1)]
S = mk({U: ["ret", ("call", U)]})
T += [("call in an unreachable block: no edge, no cycle, summary stands", S.cycle == set() and res(S, U) == ("YYYY", 0, True, None))]
S = mk({H: HANG, Fa: [("call", H), ("call", Fa), "ret"], G: [("call", H), LOAD, "ret"],
        D: [("jz", D + 11), ("call", H), "ret"]})
T += [("hang: proven no normal return", res(S, H)[:3] == ("----", None, False)),
      ("self call only behind a proven non-returning call: no cycle after pruning", Fa not in S.cycle and res(S, Fa)[:3] == ("----", None, False)),
      ("reviewer's example: load and ret behind the call do not count", res(S, G)[:3] == ("----", None, False)),
      ("one path ends in the non-returning call, the other returns", res(S, D) == ("YYYY", 0, True, None))]
six = {H: HANG, A: [("call", H), ("call", B), "ret"], B: [("call", A), ("call", B), "ret"]}
S = mk(six)
T += [("fixed point over several rounds", S.cycle == set() and S.nr == {H, A, B} and S.rounds == 4)]
# tool-side additions
S2 = mk(six, incremental=False)
T += [("reuse of unchanged summaries between rounds = full recomputation", S.s == S2.s and S.graph == S2.graph and S.rounds == S2.rounds)]
S = mk({X: ["ret", b"\xff\xe0"]})                      # ret; jmp eax (unreachable)
T += [("indirect jmp in an unreachable block: no failure", res(S, X) == ("YYYY", 0, True, None))]
S = mk({X: ["ret", ("jz", NOENT), "ret"]})
T += [("conditional jump out of the body in an unreachable block: no failure", res(S, X) == ("YYYY", 0, True, None))]
S = mk({X: [b"\xff\xe0"]})
T += [("reached indirect terminal jump: UNRESOLVED_TERMINAL_TRANSFER, both summaries fail",
       res(S, X) == ("----", None, None, "UNRESOLVED_TERMINAL_TRANSFER")
       and S.get(X)["unresolved_transfers"] == [{"transfer_kind": "NEAR_INDIRECT_JUMP", "address": X}])]
S = mk({Y: [("jmp", NOENT)]})
T += [("reached tail jump to a non-entry: UNRESOLVED_TERMINAL_TRANSFER",
       res(S, Y) == ("----", None, None, "UNRESOLVED_TERMINAL_TRANSFER") and S.get(Y)["unresolved_transfers"] ==
       [{"transfer_kind": "DIRECT_JUMP", "address": Y, "target_address": NOENT, "transfer_role": "TAIL_JUMP", "target_not_function_entry": True}])]
S = mk({Z: [("call", NOENT), "ret"]})
T += [("reached direct call to a non-entry: UNRESOLVED_DIRECT_TRANSFER, never CALLEE_SUMMARY_UNAVAILABLE, no edge",
       res(S, Z) == ("----", None, None, "UNRESOLVED_DIRECT_TRANSFER") and "unavailable_callees" not in S.get(Z) and S.graph[Z] == []
       and S.get(Z)["unresolved_transfers"] == [{"transfer_kind": "DIRECT_CALL", "address": Z, "target_address": NOENT, "target_not_function_entry": True}])]
S = mk({Z: [b"\xff\xd0", "ret"]})                      # call eax; ret
T += [("indirect call: INDIRECT_CALL_UNRESOLVED, never CALLEE_SUMMARY_UNAVAILABLE",
       res(S, Z) == ("----", None, None, "INDIRECT_CALL_UNRESOLVED") and "unavailable_callees" not in S.get(Z)
       and S.get(Z)["unresolved_transfers"] == [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": Z}])]
S = mk({A: [("call", A), "ret"], W: [("jmp", A)]})
T += [("tail jump to a cycle member: not a member, status unknown, CALLEE_SUMMARY_UNAVAILABLE, detail DIRECT_JUMP + TAIL_JUMP / SUMMARY_CYCLE",
       W not in S.cycle and res(S, W) == UN and S.get(W)["unavailable_callees"] == cyc_callee("DIRECT_JUMP", A, "TAIL_JUMP"))]
S = mk({A: [("call", A), "ret"], M: [("jz", M + 12), ("call", A), "ret", SUBESP, "ret"]})
T += [("mixed causes on two ends: generic primary reason, both contributing reasons, callee listed",
       res(S, M) == ("----", None, None, "NORMAL_RETURN_SUMMARY_UNPROVEN")
       and S.get(M)["contributing_reasons"] == ["CALLEE_SUMMARY_UNAVAILABLE", "UNKNOWN_ESP_AT_NORMAL_RETURN"]
       and S.get(M)["unavailable_callees"] == cyc_callee("DIRECT_CALL", A))]
S = mk({A: [("call", A), "ret"], M: [SUBESP, ("call", A), "ret"]})
T += [("position already unknown before the call to a cycle member: both reasons, generic primary",
       res(S, M) == ("----", None, None, "NORMAL_RETURN_SUMMARY_UNPROVEN")
       and S.get(M)["contributing_reasons"] == ["CALLEE_SUMMARY_UNAVAILABLE", "UNKNOWN_ESP_AT_NORMAL_RETURN"])]
S = mk({A: [("call", A), "ret"], M: [("jz", M + 12), ("call", A), "ret", "ret"]})
T += [("cycle callee on one end, proven ret on the other: status proven, return summary CALLEE_SUMMARY_UNAVAILABLE",
       res(S, M) == ("----", None, True, "CALLEE_SUMMARY_UNAVAILABLE"))]
S = mk({A: [("call", A), "ret"], M: [("jz", M + 11), ("call", A), "ret"]})   # the call on one branch, both reach one ret
T += [("merge of a position unknown since a cycle callee with the entry position: only CALLEE_SUMMARY_UNAVAILABLE",
       res(S, M) == UN and "contributing_reasons" not in S.get(M))]
S = mk({M: [("jz", M + 7), b"\x50", "ret"]})           # push eax on one branch, both reach one ret
T += [("merge of two different known positions: DISAGREEING_STACK_POSITION_MERGE at the join address",
       res(S, M) == ("YYYY", None, None, "DISAGREEING_STACK_POSITION_MERGE") and S.get(M)["position_merges"] == [M + 7])]
S = mk({A: [("call", A), "ret"], M: [("jz", M + 11), ("call", A), ("jz", M + 18), b"\x50", "ret"]})
T += [("a second join that receives the unknown position of the first: inherits, no merge cause",
       res(S, M) == UN and "position_merges" not in S.get(M))]
S = mk({A: [("call", A), "ret"], B: [("call", B), "ret"], M: [("jz", M + 11), ("call", A), ("call", B), "ret"]})
T += [("two unavailable callees, one category: CALLEE_SUMMARY_UNAVAILABLE, not the generic reason",
       res(S, M) == UN and len(S.get(M)["unavailable_callees"]) == 2)]
S = mk({A: [("call", A), "ret"], M: [("jz", M + 12), ("call", A), "ret", ("jz", M + 19), b"\x50", "ret"]})
T += [("a callee end and a merge end: two categories, generic reason",
       res(S, M) == ("----", None, None, "NORMAL_RETURN_SUMMARY_UNPROVEN")
       and S.get(M)["contributing_reasons"] == ["CALLEE_SUMMARY_UNAVAILABLE", "DISAGREEING_STACK_POSITION_MERGE"])]
S = mk({M: [("jz", M + 7), "ret", SUBESP, "ret"]})
T += [("one exact ret at the entry position and one unproven end: MAY_RETURN, return summary fails",
       res(S, M) == ("YYYY", None, True, "UNKNOWN_ESP_AT_NORMAL_RETURN"))]
S = mk({M: [SUBESP, "ret"]})
T += [("only end at an unknown position: status unknown, UNKNOWN_ESP_AT_NORMAL_RETURN", res(S, M) == ("YYYY", None, None, "UNKNOWN_ESP_AT_NORMAL_RETURN"))]
S = mk({B: [SUBESP, "ret"], M: [("call", B), "ret"]})
T += [("callee with a failed summary outside any cycle: CALLEE_SUMMARY_UNAVAILABLE with the callee's reason",
       res(S, M) == ("YYYY", None, None, "CALLEE_SUMMARY_UNAVAILABLE") and S.get(M)["unavailable_callees"] ==
       [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": B, "target_summary_reason": "UNKNOWN_ESP_AT_NORMAL_RETURN"}])]
S = mk({M: [("jz", M + 7), "ret", b"\xc2\x04\x00"]})   # ret | ret 4
T += [("two proven ends with different cleanup: status proven, UNEQUAL_RETURN_CLEANUP", res(S, M) == ("YYYY", None, True, "UNEQUAL_RETURN_CLEANUP"))]
S = mk({B: ["ret"], M: [("jmp", B)], W: [SUBESP, "ret"], Y: [("jmp", W)]})
T += [("tail jump to a proven-return function: status proven", res(S, M) == ("YYYY", 0, True, None)),
      ("tail jump to a function of unknown status: unknown, CALLEE_SUMMARY_UNAVAILABLE; preservation follows the target",
       res(S, Y) == ("YYYY", None, None, "CALLEE_SUMMARY_UNAVAILABLE"))]
S = mk({P: ["ret", ("call", H)], H: HANG})             # the unreachable callee lies at a lower address (summarized first)
S3 = mk({A: ["ret", ("call", H)], H: HANG})            # ... and at a higher address (summarized later)
T += [("unreachable call to a never-returning function: same result whichever is summarized first",
       res(S, P) == ("YYYY", 0, True, None) and res(S3, A) == ("YYYY", 0, True, None) and "unavailable_callees" not in S.get(P))]
S = mk({A: [("call", B), "ret"], B: ["ret"]})
T += [("plain call chain: no cycle, one round, no detail fields", S.cycle == set() and S.rounds == 1 and res(S, A) == ("YYYY", 0, True, None)
       and set(S.get(A)) == {"pres", "cleanup", "returns", "reason"})]
bad = 0
for name, ok in T: bad += not ok; print(("OK   " if ok else "FAIL ") + name)
print(f"{len(T) - bad}/{len(T)} OK"); sys.exit(1 if bad else 0)