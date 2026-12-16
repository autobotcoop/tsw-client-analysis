"""R3e2a test (read-only): the verifier's summary-cycle and proven-non-return pruning rules (reviewer's rulings of
2026-11-13) on hand-built instruction records. Expected results derived by hand from the DRAFT v4 text.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r3e2a_test.py"""
# Expectations amended 2026-11-13 after completion step 2 (reviewer's rulings Q6, Q7a, Q7b on the classification fixture
# and its step 2 paper): the status is MAY_RETURN only with a proven end at the exact entry position (a ret behind a call
# without a usable cleanup is UNKNOWN, before True); a reached indirect jmp has the code UNRESOLVED_TERMINAL_TRANSFER
# (before the text "indirect jmp"); a function without a normal-return path has the reason NO_NORMAL_RETURN_PATH (before none).
import sys
src = open(str(__import__("pathlib").Path(__file__).resolve().parent / "r3c_test.py"), encoding="utf-8").read()
exec(src.split("\ndef build(")[0])

def mk(progs):
    fns = {}
    for e, ls in progs.items():
        ins = [rec(e + k, t) for k, t in enumerate(ls)]
        for d in ins:
            if d["m"] == "JMP": d["ft"] = "UNCONDITIONAL_JUMP"
            elif d["m"] == "JZ": d["ft"] = "CONDITIONAL_JUMP"
            elif d["m"] == "CALL": d["ft"] = "UNCONDITIONAL_CALL"
        fns[e] = V.Fn(e, {"ins": ins, "body": [[e, e + len(ins) - 1]]})
    return V.Summaries(fns, set(fns))

def res(S, f):
    s = S(f); return ("".join("Y" if s["pres"][r] else "-" for r in V.SAVED), s["cleanup"], s["returns"], s.get("reason"))

CYC = ("----", None, None, "SUMMARY_CYCLE")
A, B, C, D, H, F, G, U = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000, 0x8000
T = []
S = mk({A: ["CALL 0x1000", "RET"], C: ["CALL 0x1000", "RET"]})
T += [("self recursion: member", S.cycle == {A} and res(S, A) == CYC),
      ("caller outside the cycle: not a member, nothing proven, not never-returns", res(S, C)[:3] == ("----", None, None))]
S = mk({A: ["CALL 0x2000", "RET"], B: ["CALL 0x1000", "RET"], C: ["CALL 0x2000", "RET"]})
T += [("mutual recursion: both members", S.cycle == {A, B} and res(S, A) == CYC and res(S, B) == CYC),
      ("mutual recursion: outside caller not a member", res(S, C)[:3] == ("----", None, None))]
S = mk({A: ["CALL 0x1000"], D: ["CALL 0x1000", "RET"]})
T += [("cycle member without ret is not never-returns", res(S, A) == CYC and A not in S.nr),
      ("no pruning after a call to a cycle member", res(S, D)[:3] == ("----", None, None) and S.nr == set())]
S = mk({U: ["RET", "CALL 0x8000"]})
T += [("call in an unreachable block: no edge, no cycle, summary stands", S.cycle == set() and res(S, U)[:3] == ("YYYY", 0, True))]
S = mk({H: ["JMP 0x5000"], F: ["CALL 0x5000", "CALL 0x6000", "RET"], G: ["CALL 0x5000", "MOV ESI,dword ptr [EBP + 0x8]", "RET"],
        D: ["JZ 0x4002", "CALL 0x5000", "RET"]})
T += [("hang: proven no normal return", res(S, H)[:3] == ("----", None, False)),
      ("self call only behind a proven non-returning call: no cycle after pruning", F not in S.cycle and res(S, F)[:3] == ("----", None, False)),
      ("reviewer's example: load and ret behind the call do not count", res(S, G)[:3] == ("----", None, False)),
      ("one path ends in the non-returning call, the other returns", res(S, D)[:3] == ("YYYY", 0, True))]
S = mk({H: ["JMP 0x5000"], A: ["CALL 0x5000", "CALL 0x2000", "RET"], B: ["CALL 0x1000", "CALL 0x2000", "RET"]})
T += [("fixed point over several rounds", S.cycle == set() and S.nr == {H, A, B} and S.rounds == 4)]
bad = 0
for name, ok in T: bad += not ok; print(("OK   " if ok else "FAIL ") + name)
print(f"{len(T) - bad}/{len(T)} OK"); sys.exit(1 if bad else 0)
