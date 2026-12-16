"""R3e2b test (read-only): the verifier's whole-function refusals look at reached instructions only (reviewer's
text 2026-11-13: unreachable blocks cause no return or preservation failure). Hand-derived.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r3e2b_vtest.py"""
# Expectation amended 2026-11-13 after completion step 2 (ruling Q7b): a reached indirect jmp has the code
# UNRESOLVED_TERMINAL_TRANSFER (before the text "indirect jmp").
import sys
src = open(str(__import__("pathlib").Path(__file__).resolve().parent / "r3e2a_test.py"), encoding="utf-8").read()
exec(src.split("\nCYC = ")[0])
X = 0x1000
T = []
S = mk({X: ["RET", "JMP EAX"]})
T += [("indirect jmp in an unreachable block: no failure", res(S, X)[:3] == ("YYYY", 0, True))]
S = mk({X: ["RET", "JZ 0x9000", "RET"]})
T += [("conditional jump out of the body in an unreachable block: no failure", res(S, X)[:3] == ("YYYY", 0, True))]
S = mk({X: ["RET", "JMP 0x9000"]})
T += [("tail jump to a non-entry in an unreachable block: no failure", res(S, X)[:3] == ("YYYY", 0, True))]
S = mk({X: ["JMP EAX"]})
T += [("reached indirect jmp: both summaries fail", res(S, X) == ("----", None, None, "UNRESOLVED_TERMINAL_TRANSFER"))]
S = mk({X: ["JZ 0x9000", "RET"]})
# step 3b-1 (amendment 7): S3.4 d cause UNRESOLVED_DIRECT_TRANSFER, preservation NO_PASS (S3.7); the examination goes on
# through the fall-through to a ret at the entry position, a proven end, so the status is MAY_RETURN (S3.8)
T += [("reached conditional jump out of the body: UNRESOLVED_DIRECT_TRANSFER, MAY_RETURN", res(S, X) == ("----", None, True, "UNRESOLVED_DIRECT_TRANSFER"))]
S = mk({X: ["JMP 0x9000"]})
# step 3b-1 (amendment 7): S3.4 b, a tail transfer to no recognized entry: UNRESOLVED_TERMINAL_TRANSFER, no proven end
T += [("reached tail jump to a non-entry: UNRESOLVED_TERMINAL_TRANSFER", res(S, X) == ("----", None, None, "UNRESOLVED_TERMINAL_TRANSFER"))]
bad = 0
for name, ok in T: bad += not ok; print(("OK   " if ok else "FAIL ") + name)
print(f"{len(T) - bad}/{len(T)} OK"); sys.exit(1 if bad else 0)
