"""Check 3 negative-`this` control strata (r137_negthis.py), offline branches the Ghidra fixture (negthis_fixture_build.py
/ negthis_fixture_check.py) cannot reach: stops on an unparsed memory operand, an unclassified flow type, a direct
jump whose operand differs from Ghidra's flow, a this_fields fact without offsets; the CAP / MANY collapse (more than
CAP offsets, and MANY shifted back stays adjusted); the P2 call flags after a copy that follows the call (B-2b;
formerly the r26 count); an undescribable
record; the s32 wrap of offsets. Instructions are hand-written in the dump's Ghidra form (r137_negthis_dump.py).
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_negthis_test.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import r137_negthis as N
E = 0x1000


def I(a, n, m, ops, rin=(), rout=(), ft="FALL_THROUGH", fl=()):
    return [a, n, "90" * n, m, list(ops), list(rin), list(rout), ft, a + n if ft == "FALL_THROUGH" else None, list(fl)]


ACC = lambda a, b="ECX": I(a, 3, "MOV", ["EAX", f"dword ptr [{b} + -0x4]"], [b], ["EAX"])
RET = lambda a: I(a, 1, "RET", [], ["ESP"], ["ESP"], "TERMINATOR")
REC = {"signature": {"this_at_entry": True}, "facts": []}


def fn(ins): return {"e": E, "body": [[E, E + 0xfff]], "ins": ins}
PR = lambda: N.Pruner({0x2000: "MAY_RETURN"}, {0x2000: "MAY_RETURN"})   # B-4 (r34): the test callee 0x2000 returns, both sides
def ev(ins, rec=REC, reached=None): return N.evaluate(fn(ins), rec, reached if reached is not None else {x[0] for x in ins}, PR())


def stops(*a, **k):
    try: ev(*a, **k); return False
    except N.StopList: return True


T = []
T.append(("unparsed memory operand stops", stops([I(E, 3, "MOV", ["EAX", "dword ptr [ECX + foo]"], ["ECX"], ["EAX"]), RET(E + 3)])))
T.append(("unclassified flow type stops", stops([I(E, 2, "XYZZY", [], [], [], "COMPUTED_CALL_TERMINATOR"), ACC(E + 2), RET(E + 5)])))
T.append(("direct jump operand vs flow differs: stops", stops([I(E, 2, "JMP", ["0x00001010"], [], [], "UNCONDITIONAL_JUMP", [E + 0x20]), RET(E + 0x10)])))
T.append(("this_fields fact without offsets stops",
          stops([ACC(E), RET(E + 3)], {"signature": {"this_at_entry": True}, "facts": [{"kind": "this_fields", "text": "reads this", "addresses": []}]})))
T.append(("undescribable record: empty", ev([ACC(E), RET(E + 3)], {"undescribable": "x"})["candidates"] == []))
# CAP + 1 paths with distinct offsets: a chain of conditional jumps, each skipping one `inc ecx`
ins, a = [], E
for k in range(N.CAP + 1):
    ins += [I(a, 2, "JZ", [f"0x{a + 3:08x}"], [], [], "CONDITIONAL_JUMP", [a + 3]), I(a + 2, 1, "INC", ["ECX"], ["ECX"], ["ECX"])]; a += 3
ins += [I(a, 3, "SUB", ["ECX", f"0x{N.CAP + 1:x}"], ["ECX"], ["ECX"]), ACC(a + 3), RET(a + 6)]
at, IN = N.analyse(fn(ins), None, PR())
T.append(("more than CAP offsets collapse to MANY", {v[0] for v in IN[a]["ECX"]} == {N.MANY}))
r = ev(ins)
T.append(("MANY shifted back (one path is net zero) stays adjusted, not unproven",
          r["members"]["negative_this_control_adjusted"] == [a + 3] and not r["members"]["negative_this_control_unproven"]))
ins2, a = [], E
for k in range(N.CAP - 1):
    ins2 += [I(a, 2, "JZ", [f"0x{a + 3:08x}"], [], [], "CONDITIONAL_JUMP", [a + 3]), I(a + 2, 1, "INC", ["ECX"], ["ECX"], ["ECX"])]; a += 3
at, IN = N.analyse(fn(ins2 + [RET(a)]), None, PR())
T.append(("CAP offsets kept exact", len(IN[a]["ECX"]) == N.CAP and N.MANY not in {v[0] for v in IN[a]["ECX"]}))
call = I(E, 5, "CALL", ["0x00002000"], ["ESP"], ["ESP"], "UNCONDITIONAL_CALL", [0x2000])
r = ev([call, I(E + 5, 2, "MOV", ["EAX", "ECX"], ["ECX"], ["EAX"]), ACC(E + 7, "EAX"), RET(E + 10)])
T.append(("copy after the call resets 'call since the last copy', keeps 'call on the path' (P2; was the r26 count)",
          [(c["base"], c["call_on_path"], c["call_since_copy"]) for c in r["candidates"]] == [("EAX", True, False)]
          and r["members"]["negative_this_control_unproven"] == [E + 7]))
r = ev([I(E, 6, "SUB", ["ECX", "0x80000000"], ["ECX"], ["ECX"]), I(E + 6, 6, "SUB", ["ECX", "0x80000000"], ["ECX"], ["ECX"]), ACC(E + 12), RET(E + 15)])
T.append(("offsets wrap mod 2^32: two subtractions of 2^31 are net zero", r["members"]["negative_this_control_unproven"] == [E + 12]))
r = ev([I(E, 2, "MOV", ["ESP", "ECX"], ["ECX"], ["ESP"]), I(E + 2, 3, "MOV", ["EAX", "dword ptr [ESP + -0x4]"], ["ESP"], ["EAX"]), RET(E + 5)])
T.append(("any 32-bit base: esp copied from ecx is a candidate", r["members"]["negative_this_control_unproven"] == [E + 2]))
r = ev([I(E, 2, "MOV", ["EAX", "dword ptr [0x4000]"], [], ["EAX"]), RET(E + 2)])
T.append(("no base register: no candidate", r["candidates"] == []))
r = ev([I(E, 2, "CMOVZ", ["ECX", "EDX"], ["ECX", "EDX"], ["ECX"]), ACC(E + 2), RET(E + 5)])
T.append(("cmov writes ecx with a value not from the entry ecx (r24): no candidate", r["candidates"] == []))
ok = sum(1 for _, v in T if v)
for name, v in T: print(("OK  " if v else "FAIL") + " " + name)
print(f"{ok}/{len(T)} OK")
sys.exit(0 if ok == len(T) else 1)
