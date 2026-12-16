"""Check 3 D10 entry scan (r137_d10.py), offline branches the Ghidra fixture (d10_fixture_build.py / d10_fixture_check.py)
cannot reach: the stop-with-a-list cases of the dump cut and of an unclassified flow type, the gap run ends, an
undescribable record, and a record address that differs while the result agrees (r16: no normalization). Records are
hand-written in the dump's Ghidra form (r137_d10_dump.py); the Ghidra form itself is tested by the fixture.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_d10_test.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import r137_d10 as D
E = 0x1000
NOP = lambda a: [a, 1, "90", "NOP", [], [], [], "FALL_THROUGH", a + 1]
RD = lambda a: [a, 2, "8b01", "MOV", ["EAX", "dword ptr [ECX]"], ["ECX"], ["EAX"], "FALL_THROUGH", a + 2]
RET = lambda a: [a, 1, "c3", "RET", [], ["ESP"], ["ESP"], "TERMINATOR", None]


def fn(run, run_end, body=None, xfer=None):
    return {"e": E, "body": body or [[E, E + 0x3f]], "n_ins": len(run), "run": run, "run_end": run_end, "xfer": xfer or []}


def stops(f):
    try: D.scan(f); return False
    except D.StopList: return True


T = []
T.append(("unclassified flow type stops with a list",
          stops(fn([[E, 2, "0f05", "XYZZY", [], [], [], "COMPUTED_CALL_TERMINATOR", E + 2], RD(E + 2), RET(E + 4)], "no_fallthrough"))))
T.append(("scan passing a run cut at the cap stops with a list", stops(fn([NOP(E), NOP(E + 1)], "cap"))))
T.append(("scan passing a no-fall-through end stops with a list", stops(fn([NOP(E)], "no_fallthrough"))))
T.append(("run_end no_instruction is a gap", D.scan(fn([NOP(E)], "no_instruction"))["end"] == "gap"))
T.append(("entry not decoded: gap, not this", D.scan(fn([], "entry_not_decoded")) == {"this": False, "at": None, "end": "gap", "end_at": E}))
T.append(("run not starting at the entry stops", stops(fn([NOP(E + 1), RET(E + 2)], "no_fallthrough"))))
T.append(("direct jump operand differing from Ghidra's flow stops",
          stops(fn([NOP(E), RET(E + 1)], "no_fallthrough", xfer=[[E + 2, "JMP", ["0x00001001"], "UNCONDITIONAL_JUMP", [E + 5]]]))))
T.append(("control: same run and target agreeing: jump_target",
          D.scan(fn([NOP(E), RET(E + 1)], "no_fallthrough", xfer=[[E + 2, "JMP", ["0x00001001"], "UNCONDITIONAL_JUMP", [E + 1]]]))["end"] == "jump_target"))
T.append(("undescribable record: no names, no difference", D.evaluate(fn([RD(E), RET(E + 2)], "no_fallthrough"), {"undescribable": "x"}) == (set(), None)))
rec = lambda at: {"signature": {"this_at_entry": True}, "facts": [{"kind": "signature", "text": D.THIS_FACT, "addresses": [f"{at:#x}"]}]}
T.append(("record address differing (same result) is a difference", D.evaluate(fn([NOP(E), RD(E + 1), RET(E + 3)], "no_fallthrough"), rec(E))[1] is not None))
T.append(("control: record address equal: no difference", D.evaluate(fn([NOP(E), RD(E + 1), RET(E + 3)], "no_fallthrough"), rec(E + 1))[1] is None))
T.append(("REP-suffixed mnemonic with a jump flow type is not a stop (implicit use)",
          D.scan(fn([[E, 2, "f3a5", "MOVSD.REP", ["ES:EDI", "ESI"], ["ECX", "ESI", "EDI"], ["ECX", "ESI", "EDI"], "CONDITIONAL_JUMP", E + 2], RD(E + 2), RET(E + 4)], "no_fallthrough"))["end"] == "implicit"))
# batch B-2a (r30, ruling line 49; opus-derived tool cases for qualifying_form, in the dump's Ghidra form)
BSW = [E, 2, "0fc9", "BSWAP", ["ECX"], ["ECX"], ["ECX"], "FALL_THROUGH", E + 2]
SHLD = [E, 4, "0fa4c104", "SHLD", ["ECX", "EAX", "0x4"], ["ECX", "EAX"], ["ECX", "CF", "OF", "SF", "ZF", "PF"], "FALL_THROUGH", E + 4]
ADD = [E, 3, "83c104", "ADD", ["ECX", "0x4"], ["ECX"], ["ECX", "CF", "OF", "SF", "ZF", "AF", "PF"], "FALL_THROUGH", E + 3]
T.append(("r30 qualifying form of bswap ecx: BSWAP, ecx@0, 1 operand, outside the examples",
          D.qualifying_form(fn([BSW, RET(E + 2)], "no_fallthrough")) == {"mnemonic": "BSWAP", "ecx_position": 0, "operands": 1, "outside_examples": True}))
T.append(("r30 qualifying form of shld ecx,eax,4: SHLD, ecx@0, 3 operands, outside",
          D.qualifying_form(fn([SHLD, RET(E + 4)], "no_fallthrough")) == {"mnemonic": "SHLD", "ecx_position": 0, "operands": 3, "outside_examples": True}))
T.append(("r30 qualifying form of add ecx,4: inside the examples",
          D.qualifying_form(fn([ADD, RET(E + 3)], "no_fallthrough")) == {"mnemonic": "ADD", "ecx_position": 0, "operands": 2, "outside_examples": False}))
T.append(("r30 no qualifying form for a plain read (mov eax,[ecx])", D.qualifying_form(fn([RD(E), RET(E + 2)], "no_fallthrough")) is None))
bad = [n for n, ok in T if not ok]
for n, ok in T: print(("OK   " if ok else "FAIL ") + n)
print(f"{len(T) - len(bad)}/{len(T)} OK")
sys.exit(1 if bad else 0)
