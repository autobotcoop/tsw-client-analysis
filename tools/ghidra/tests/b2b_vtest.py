"""Batch (b2b) test (read-only): the verifier's structural path as the reviewer's rulings on the declared entry and on
body-range gaps read the structure clause (DRAFT v4 R3f1v). Hand-built instruction records, hand-derived results.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\b2b_vtest.py"""
import sys
src = open(str(__import__("pathlib").Path(__file__).resolve().parent / "r3c_test.py"), encoding="utf-8").read()
exec(src.split("\ndef build(")[0])


def fn(e, body, ins):
    recs = [rec(a, t) for a, t in ins]
    for d in recs:
        if d["m"] == "JMP": d["ft"] = "UNCONDITIONAL_JUMP"
        elif d["m"] == "JZ": d["ft"] = "CONDITIONAL_JUMP"
        elif d["m"] == "CALL": d["ft"] = "UNCONDITIONAL_CALL"
    return V.Fn(e, {"ins": recs, "body": body})


def st(f, entries=(), names=None): return V.structure(f, set(entries), names or {})
def kb(f): s = st(f); return s["kind"], s["blocks"]


M = "MOV EAX, EBX"; P = "PUSH EBX"
two = [[0x1000, 0x1000], [0x1010, 0x1010]]
SEH = {0x5000: "__SEH_prolog4"}
T = []
f = fn(0x1001, [[0x1000, 0x1002]], [(0x1000, "RET"), (0x1001, M), (0x1002, "RET")])
T += [("entry not the lowest instruction: kind from the entry, counts over the body, no shape",
       kb(f) == ("straight-line", 2) and V.shape(f) is None and st(f)["rets"] == 2)]
f = fn(0x1001, [[0x1000, 0x1001]], [(0x1000, M), (0x1001, "RET")])
T += [("the declared entry is a ret below other code: shape empty", V.shape(f) == "empty")]
f = fn(0x1000, [[0x1000, 0x1001]], [(0x1000, "RET"), (0x1001, "RET")])
T += [("entry ret, more code after it: shape empty (the entry path, not every range)", V.shape(f) == "empty")]
f = fn(0x1000, two, [(0x1000, "RET"), (0x1010, "JMP 0x1010")])
T += [("cycle only in a range not reached from the entry: not a loop; 2 blocks", kb(f) == ("straight-line", 2))]
f = fn(0x1000, [[0x1000, 0x1001]], [(0x1000, "JZ 0x1000"), (0x1001, "RET")])
T += [("cycle from the entry block: loop, complexity 2", kb(f) == ("loop", 2) and st(f)["cc"] == 2)]
f = fn(0x1000, two, [(0x1000, M), (0x1010, "JMP 0x1000")])
T += [("no block edge across a gap: the back jump beyond the gap makes no loop; the gap starts a block",
       kb(f) == ("straight-line", 2))]
f = fn(0x1000, [[0x1000, 0x1011]], [(0x1000, M), (0x1001, M), (0x1010, "JZ 0x1000"), (0x1011, "RET")])
T += [("undecoded bytes inside one range: no fall-through edge either, the next instruction starts a block",
       kb(f) == ("branches", 3))]
f = fn(0x1000, [[0x1000, 0x1002]], [(0x1000, M), (0x1001, "JZ 0x1000"), (0x1002, "RET")])
T += [("control: the same back jump without a gap is a loop", kb(f) == ("loop", 2))]
f = fn(0x1000, [[0x1000, 0x1001]], [(0x1000, M), (0x1001, "JMP 0x9000")])
s = st(f, {0x9000})
T += [("tail jump: one range, entry first, last a jmp out to an entry", (s["tail_kind"], s["tail_target"]) == ("entry", 0x9000))]
T += [("tail jump to an address that is no entry: unresolved form", st(f)["tail_kind"] == "non-entry")]
f = fn(0x1000, two, [(0x1000, "JMP 0x1010"), (0x1010, "JMP 0x9000")])
T += [("tail jump in a multi-range body: no fact", st(f, {0x9000})["tail_kind"] is None)]
f = fn(0x1001, [[0x1000, 0x1002]], [(0x1000, "RET"), (0x1001, M), (0x1002, "JMP 0x9000")])
T += [("tail jump when the entry is not the first instruction: no fact", st(f, {0x9000})["tail_kind"] is None)]
f = fn(0x1000, [[0x1000, 0x1001]], [(0x1000, M), (0x1001, "JMP EAX")])
T += [("indirect tail jump, one range, entry first: fact", st(f)["tail_kind"] == "indirect")]
f = fn(0x1000, two, [(0x1000, "JMP 0x1010"), (0x1010, "JMP EAX")])
T += [("indirect tail jump in a multi-range body: no fact", st(f)["tail_kind"] is None)]
f = fn(0x1000, [[0x1000, 0x1005]], [(0x1000, "JMP 0x1004")])
T += [("last jmp to an undecoded address inside the body range: not a jump out, no fact", st(f)["tail_kind"] is None)]
f = fn(0x1000, [[0x1000, 0x1004]], [(0x1000, P), (0x1001, P), (0x1002, P), (0x1003, "CALL 0x5000"), (0x1004, "RET")])
T += [("SEH prolog call as the fourth instruction from the entry: found", st(f, names=SEH)["seh"] == 0x1003)]
f = fn(0x1000, [[0x1000, 0x1005]], [(0x1000, P), (0x1001, P), (0x1002, P), (0x1003, P), (0x1004, "CALL 0x5000"), (0x1005, "RET")])
T += [("SEH prolog call as the fifth instruction: not found", st(f, names=SEH)["seh"] is None)]
f = fn(0x1000, [[0x1000, 0x1001], [0x1010, 0x1011]], [(0x1000, P), (0x1001, P), (0x1010, "CALL 0x5000"), (0x1011, "RET")])
T += [("SEH prolog call beyond a gap: the window is not continued", st(f, names=SEH)["seh"] is None)]
f = fn(0x1001, [[0x1000, 0x1002]], [(0x1000, "CALL 0x5000"), (0x1001, P), (0x1002, "RET")])
T += [("SEH prolog call below the declared entry: the window starts at the entry", st(f, names=SEH)["seh"] is None)]
f = fn(0x1000, [[0x1000, 0x1002]], [(0x1000, "JMP 0x1002"), (0x1001, "CALL 0x5000"), (0x1002, "RET")])
T += [("SEH window is the address sequence from the entry (branch targets not followed): call at +1 found",
       st(f, names=SEH)["seh"] == 0x1001)]
f = fn(0x1000, [[0x1000, 0x1002]], [(0x1001, M), (0x1002, "RET")])
s = st(f, names=SEH)
T += [("no instruction at the declared entry: no kind, no shape, counts kept",
       s["kind"] is None and s["has_entry"] is False and V.shape(f) is None and s["blocks"] == 1 and s["rets"] == 1)]
f = fn(0x1000, [[0x1000, 0x1000]], [(0x1000, "JMP 0x9000")])
T += [("thunk: exactly one instruction, entry first", V.shape(f) == "thunk to 0x9000")]
f = fn(0x1001, [[0x1000, 0x1001]], [(0x1000, M), (0x1001, "JMP 0x9000")])
T += [("jmp at the entry with another instruction in the body: no thunk shape", V.shape(f) is None)]
f = fn(0x1000, [[0x1000, 0x1001]], [(0x1000, "XOR EAX, EAX"), (0x1001, "RET")])
T += [("returns 0: two instructions, entry first", V.shape(f) == "returns 0")]
f = fn(0x1000, two, [(0x1000, "XOR EAX, EAX"), (0x1010, "RET")])
T += [("returns 0 with a gap between the two instructions: no shape", V.shape(f) is None)]
f = fn(0x1001, [[0x1000, 0x1001]], [(0x1000, "XOR EAX, EAX"), (0x1001, "RET")])
T += [("two instructions, entry the second (a ret): empty, not returns 0", V.shape(f) == "empty")]

# ---- rulings B2B-1 to B2B-5 (2026-11-13): the five required fixture points (1-4 are also covered above)
for trap in ("INT3", "UD2", "HLT"):
    f = fn(0x1000, [[0x1000, 0x1003]], [(0x1000, M), (0x1001, trap), (0x1002, "JZ 0x1000"), (0x1003, "RET")])
    T += [(f"B2B-5 {trap} followed by decoded code: no fall-through edge, the next instruction starts a block", kb(f) == ("branches", 3))]
f = fn(0x1000, [[0x1000, 0x1003]], [(0x1000, M), (0x1001, M), (0x1002, "JZ 0x1000"), (0x1003, "RET")])
T += [("  control: without the trap the back jump is a loop in 2 blocks", kb(f) == ("loop", 2))]
f = fn(0x1000, [[0x1000, 0x1001]], [(0x1000, M), (0x1001, "INT3")])
T += [("  a trap as the last instruction adds no block", kb(f) == ("straight-line", 1))]
f = fn(0x1000, two, [(0x1000, M), (0x1010, "RET")])
T += [("B2B-1 the first instruction after a body-range gap is a leader (structure and the push scan's leader test)",
       st(f)["blocks"] == 2 and V.is_leader(f, 0x1010))]
f = fn(0x1000, [[0x1000, 0x1011]], [(0x1000, M), (0x1010, "RET")])
T += [("B2B-2 the first instruction after undecoded in-range bytes is a leader", st(f)["blocks"] == 2 and V.is_leader(f, 0x1010))]
f = fn(0x1000, [[0x1000, 0x1002]], [(0x1000, M), (0x1001, "INT3"), (0x1002, "RET")])
T += [("B2B-5 the instruction after a trap is a leader for the push scan too", V.is_leader(f, 0x1002) and not V.is_leader(f, 0x1001))]
bad = 0
for name, ok in T: bad += not ok; print(("OK   " if ok else "FAIL ") + name)
print(f"{len(T) - bad}/{len(T)} OK"); sys.exit(1 if bad else 0)
