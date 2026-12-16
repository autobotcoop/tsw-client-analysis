"""Verifier cases for completion step 3b-1 (2026-11-14): the verifier's callee summary rebuilt from the approved step 3
text (Rev1.37_step3_text_APPROVED_20261113_amendment7.txt, S3.3-S3.10) without consulting the tool. Hand-built
instruction records in the dump format (byte-less records classified by vfake; an unclassified transfer carries its
bytes). Every expectation is derived by hand from the text. Position causes here are the direct ones of S3.5 (an
indirect call, a call to a non-entry, an unavailable callee, an ESP write, a bounded alignment, a join of known
positions); join inheritance and the frame-proof provenance are 3b-2 / 3b-3.
Ruling step 5 (2026-11-15): the cases marked 5a-5c bring the verifier to the FINAL step 3 text
(Rev1.37_step3_text_APPROVED_20261113_amendment11.txt): R1-2, R2-1, R3-1, the identity no-op, the token kept across a
preserving direct call, the saved-position token provenance; every expectation again derived by hand from that text.
Ruling step 2 of the step 6 ruling (2026-11-15): text amendment 12, ruled parts only (5a-2, 5a-3, 5c-1 changed, form
table rows T1-T5 and T8); the 5c-1 case is rewritten (before: own origin), the others are added; the drafting-note
shapes n6-n8 get no case until the reviewer rules. Backup before the change: s3b_vtest_before_r6s2.py.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\s3b_vtest.py"""
import sys
src = open(str(__import__("pathlib").Path(__file__).resolve().parent / "r3c_test.py"), encoding="utf-8").read()
exec(src.split("\ndef build(")[0])                       # imports r137_verify as V, installs vfake, defines rec()

E, G, H, K, T, X = 0x1000, 0x2000, 0x2100, 0x2200, 0x2300, 0x9000
CORE = ("pres", "cleanup", "returns", "reason", "contributing_reasons")


def fn(e, body, ins):
    recs = []
    for a, t in ins:
        if isinstance(t, dict): recs.append(dict({"a": a, "n": len(bytes.fromhex(t["b"])), "ops": [], "rt": [], "in": [], "out": [], "fl": []}, **t)); continue
        d = rec(a, t)
        if d["m"] == "JMP": d["ft"] = "UNCONDITIONAL_JUMP"
        elif d["m"] in ("JZ", "LOOP", "JECXZ"): d["ft"] = "CONDITIONAL_JUMP"
        elif d["m"] == "CALL": d["ft"] = "UNCONDITIONAL_CALL"
        recs.append(d)
    return V.Fn(e, {"ins": recs, "body": body})


def seq(e, texts):
    """One body range; each record placed after the previous one by its length (byte-less records are 1 byte)."""
    at, out = e, []
    for t in texts:
        out.append((at, t)); at += len(bytes.fromhex(t["b"])) if isinstance(t, dict) else 1
    return fn(e, [[e, at - 1]], out)


def summ(fns, external=None): return V.Summaries(fns, set(fns), external)


IRETD = {"b": "cf", "m": "IRETD", "t": "IRETD", "ft": "TERMINATOR"}
PUSHF16 = {"b": "669c", "m": "PUSHF", "t": "PUSHF", "ft": "FALL_THROUGH", "in": ["ESP"], "out": ["ESP"]}
POPFD = {"b": "9d", "m": "POPFD", "t": "POPFD", "ft": "FALL_THROUGH", "in": ["ESP"], "out": ["ESP"]}
POPESP = {"b": "5c", "m": "POP", "t": "POP ESP", "ops": ["ESP"], "rt": ["WRITE"], "ft": "FALL_THROUGH", "in": ["ESP"], "out": ["ESP"]}
LEAVE16 = {"b": "66c9", "m": "LEAVE", "t": "LEAVE", "ft": "FALL_THROUGH", "in": ["EBP", "ESP"], "out": ["EBP", "ESP"]}
CALLFAR = {"b": "ff1d00104000", "m": "CALLF", "t": "CALLF dword ptr [0x401000]", "ft": "COMPUTED_CALL"}
R1 = {"entry_kind": "DIRECT_JUMP", "address": 0, "source_address": X, "source_function": X, "source_body_status": "IN_ANOTHER_FUNCTION_BODY"}
PASS4 = "YYYY"; NONE = "----"
FRAME = ["PUSH EBP", "MOV EBP, ESP"]; RESTORE = ["MOV ESP, EBP", "POP EBP", "RET"]


def pc(end, cause, origin, state="UNKNOWN", kind="RET"):
    return {"normal_end_address": end, "normal_end_kind": kind, "position_state": state, "root_cause": cause, "origin_address_or_null": origin}


# S3.9 order of normal_end_position_causes (amendment 13, ruling 2026-11-15 on the step 3c paper, Q5): normal_end_address,
# normal_end_kind, position_state, root_cause, origin_address_or_null; numbers numeric, text lexical, null first. Written
# here from the text (not the verifier's s39_sort); it replaces the retired V.detail_sort_key (JSON text as second key).
def NEPC(r):
    o = r["origin_address_or_null"]
    return (r["normal_end_address"], r["normal_end_kind"], r["position_state"], r["root_cause"], (0, 0) if o is None else (1, o))


def exp(reason, returns, cleanup, pres, contrib=(), **det): return dict(reason=reason, returns=returns, cleanup=cleanup, pres=pres, contrib=list(contrib), det=det)


Tsum = seq(T, ["JECXZ 0x2302", "RET", "RET 0x4"])            # MAY_RETURN, unequal cleanup 0 / 4
Ksum = seq(K, ["PUSH EAX", "RET"])                           # exact non-entry position at the ret
CASES = [
    ("S3.3-1 no decoded instruction", lambda: summ({E: V.Fn(E, {"ins": [], "body": [[E, E]]})}), E,
     exp("NO_INSTRUCTIONS", None, None, NONE)),
    ("S3.3-2 no instruction at the declared entry", lambda: summ({E: fn(E, [[E, E + 1]], [(E + 1, "RET")])}), E,
     exp("MISSING_DECLARED_ENTRY_INSTRUCTION", None, None, NONE,
         missing_entry={"declared_entry": E, "body_ranges": [[E, E + 1]], "missing_entry_instruction": True})),
    ("S3.3-3 self-recursive function: SUMMARY_CYCLE", lambda: summ({E: seq(E, ["CALL 0x1000", "RET"])}), E,
     exp("SUMMARY_CYCLE", None, None, NONE)),
    ("control: ret 8 passes", lambda: summ({E: seq(E, ["RET 0x8"])}), E, exp(None, True, 8, PASS4)),
    ("S3.4a exact non-entry position at a ret", lambda: summ({E: seq(E, ["PUSH EAX", "RET"])}), E,
     exp("EXACT_NON_ENTRY_POSITION_AT_NORMAL_END", None, None, NONE, exact_non_entry_ends=[{"address": E + 1, "normal_end_kind": "RET"}])),
    ("S3.4b tail jump to a non-entry", lambda: summ({E: seq(E, ["JMP 0x9000"])}), E,
     exp("UNRESOLVED_TERMINAL_TRANSFER", None, None, NONE, unresolved_transfers=[
         {"transfer_kind": "DIRECT_JUMP", "address": E, "target_address": X, "transfer_role": "TAIL_JUMP", "target_not_function_entry": True}])),
    ("S3.4b tail jump to a passing target: its cleanup", lambda: summ({E: seq(E, ["JMP 0x2100"]), H: seq(H, ["RET 0x4"])}), E,
     exp(None, True, 4, PASS4)),
    ("S3.4b tail jump to a MAY_RETURN target without a passing summary: unavailable callee, status-only proven end",
     lambda: summ({E: seq(E, ["JMP 0x2300"]), T: Tsum}), E,
     exp("CALLEE_SUMMARY_UNAVAILABLE", True, None, PASS4, unavailable_callees=[
         {"target_kind": "DIRECT_JUMP", "transfer_role": "TAIL_JUMP", "target_entry": T, "target_summary_reason": "UNEQUAL_RETURN_CLEANUP"}])),
    ("S3.4b tail jump to a target whose ret is at an exact non-entry position: unavailable callee, no proven end",
     lambda: summ({E: seq(E, ["JMP 0x2200"]), K: Ksum}), E,
     exp("CALLEE_SUMMARY_UNAVAILABLE", None, None, NONE, unavailable_callees=[
         {"target_kind": "DIRECT_JUMP", "transfer_role": "TAIL_JUMP", "target_entry": K, "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}])),
    ("S3.4b tail jump to a proven non-returning target", lambda: summ({E: seq(E, ["JMP 0x2000"]), G: seq(G, ["INT3"])}), E,
     exp("NO_NORMAL_RETURN_PATH", False, None, NONE, no_normal_return_basis="ONLY_PROVEN_NONRETURNING_ENDS", no_normal_return_end_details=[
         {"address": E, "end_kind": "DIRECT_TAIL_JUMP_TO_PROVEN_NONRETURN", "target_entry_or_null": G, "trap_form_or_null": None}])),
    ("S3.4c indirect jump beside a proven ret: lone cause, MAY_RETURN", lambda: summ({E: seq(E, ["JZ 0x1002", "JMP EAX", "RET"])}), E,
     exp("UNRESOLVED_TERMINAL_TRANSFER", True, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_JUMP", "address": E + 1}])),
    ("S3.4d conditional jump out of the body, fall-through to a proven ret", lambda: summ({E: seq(E, ["JZ 0x9000", "RET"])}), E,
     exp("UNRESOLVED_DIRECT_TRANSFER", True, None, NONE, unresolved_transfers=[
         {"transfer_kind": "CONDITIONAL_DIRECT_JUMP", "address": E, "target_address": X, "target_outside_function_body": True}])),
    ("S3.4d loop out of the body: LOOP_FAMILY_DIRECT_JUMP", lambda: summ({E: seq(E, ["LOOP 0x9000", "RET"])}), E,
     exp("UNRESOLVED_DIRECT_TRANSFER", True, None, NONE, unresolved_transfers=[
         {"transfer_kind": "LOOP_FAMILY_DIRECT_JUMP", "address": E, "target_address": X, "target_outside_function_body": True}])),
    ("S3.4e unclassified transfer beside a proven ret", lambda: summ({E: seq(E, ["JZ 0x1002", IRETD, "RET"])}), E,
     exp("UNCLASSIFIED_CONTROL_TRANSFER", True, None, NONE, unclassified_transfers="?")),
    ("S3.4f trap only: NO_NORMAL_RETURN_PATH, basis ONLY_PROVEN_NONRETURNING_ENDS", lambda: summ({E: seq(E, ["INT3"])}), E,
     exp("NO_NORMAL_RETURN_PATH", False, None, NONE, no_normal_return_basis="ONLY_PROVEN_NONRETURNING_ENDS", no_normal_return_end_details=[
         {"address": E, "end_kind": "TRAP", "target_entry_or_null": None, "trap_form_or_null": "int3"}])),
    ("S3.4g call to a proven non-returning entry", lambda: summ({E: seq(E, ["CALL 0x2000", "RET"]), G: seq(G, ["INT3"])}), E,
     exp("NO_NORMAL_RETURN_PATH", False, None, NONE, no_normal_return_basis="ONLY_PROVEN_NONRETURNING_ENDS", no_normal_return_end_details=[
         {"address": E, "end_kind": "DIRECT_CALL_TO_PROVEN_NONRETURN", "target_entry_or_null": G, "trap_form_or_null": None}])),
    ("S3.6-4 endless loop: NO_NORMAL_END_REACHED, no end details", lambda: summ({E: seq(E, ["JMP 0x1000"])}), E,
     exp("NO_NORMAL_RETURN_PATH", False, None, NONE, no_normal_return_basis="NO_NORMAL_END_REACHED")),
    ("S3.4h path end outside every range", lambda: summ({E: seq(E, ["MOV EAX, EBX"])}), E,
     exp("UNRESOLVED_PATH_END", None, None, NONE, path_ends=[{"address": E, "architectural_fallthrough_address": E + 1}])),
    ("S3.4 unequal cleanup: both proven ends listed", lambda: summ({T: Tsum}), T,
     exp("UNEQUAL_RETURN_CLEANUP", True, None, PASS4, unequal_cleanup_ends=[
         {"address": T + 1, "normal_end_kind": "RET", "cleanup": 0}, {"address": T + 2, "normal_end_kind": "RET", "cleanup": 4}])),
    ("S3.5 ret after an indirect call", lambda: summ({E: seq(E, ["CALL EAX", "RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
         normal_end_position_causes=[{"normal_end_address": E + 1, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                      "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E}])),
    ("S3.5 ret after a direct call to a non-entry", lambda: summ({E: seq(E, ["CALL 0x9000", "RET"])}), E,
     exp("UNRESOLVED_DIRECT_TRANSFER", None, None, NONE, unresolved_transfers=[
         {"transfer_kind": "DIRECT_CALL", "address": E, "target_address": X, "target_not_function_entry": True}],
         normal_end_position_causes=[{"normal_end_address": E + 1, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                      "root_cause": "UNRESOLVED_DIRECT_TRANSFER", "origin_address_or_null": E}])),
    ("S3.5 ret after a call to an entry without a passing summary", lambda: summ({E: seq(E, ["CALL 0x2200", "RET"]), K: Ksum}), E,
     exp("CALLEE_SUMMARY_UNAVAILABLE", None, None, NONE, unavailable_callees=[
         {"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K, "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
         normal_end_position_causes=[{"normal_end_address": E + 1, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                      "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E}])),
    ("S3.5 ret at a bounded position (and esp, -16)", lambda: summ({E: seq(E, ["AND ESP, 0xfffffff0", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, PASS4, normal_end_position_causes=[
         {"normal_end_address": E + 1, "normal_end_kind": "RET", "position_state": "BOUNDED", "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN",
          "origin_address_or_null": E}])),
    ("S3.5 ret after an unsupported ESP write (mov esp, eax)", lambda: summ({E: seq(E, ["MOV ESP, EAX", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, PASS4, normal_end_position_causes=[
         {"normal_end_address": E + 1, "normal_end_kind": "RET", "position_state": "UNKNOWN", "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN",
          "origin_address_or_null": E}])),
    ("S3.5 ret at a join of differing known positions", lambda: summ({E: seq(E, ["JECXZ 0x1002", "PUSH EAX", "RET"])}), E,
     exp("DISAGREEING_STACK_POSITION_MERGE", None, None, PASS4, position_merges=[E + 2], normal_end_position_causes=[
         {"normal_end_address": E + 2, "normal_end_kind": "RET", "position_state": "UNKNOWN", "root_cause": "DISAGREEING_STACK_POSITION_MERGE",
          "origin_address_or_null": E + 2}])),
    ("S3.6-6 two categories: generic reason, sorted contributing, both detail lists", lambda: summ({E: seq(E, ["JZ 0x9000", "JMP EAX"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["UNRESOLVED_DIRECT_TRANSFER", "UNRESOLVED_TERMINAL_TRANSFER"], unresolved_transfers=[
         {"transfer_kind": "CONDITIONAL_DIRECT_JUMP", "address": E, "target_address": X, "target_outside_function_body": True},
         {"transfer_kind": "NEAR_INDIRECT_JUMP", "address": E + 1}])),
    ("S3.6-1 external entrypoint over a passing result: no contributing reason, MAY_RETURN",
     lambda: summ({E: seq(E, ["RET", "RET"])}, {E: [dict(R1, address=E + 1)]}), E,
     exp("EXTERNAL_NON_ENTRY_ENTRYPOINT", True, None, NONE, external_entrypoints="?")),
    ("S3.6-1 external entrypoint over a lone cause: the cause contributing, its detail kept",
     lambda: summ({E: fn(E, [[E, E + 2]], [(E, "MOV EAX, EBX"), (E + 2, "RET")])}, {E: [dict(R1, address=E + 2)]}), E,
     exp("EXTERNAL_NON_ENTRY_ENTRYPOINT", None, None, NONE, ["UNRESOLVED_PATH_END"], external_entrypoints="?",
         path_ends=[{"address": E, "architectural_fallthrough_address": E + 1, "missing_fallthrough_kind": "UNDECODED_BYTES_WITHIN_BODY_RANGE"}])),
    ("S3.6-1 external entrypoint over several causes: the members of C, never the generic word",
     lambda: summ({E: seq(E, ["JZ 0x9000", "JMP EAX", "RET"])}, {E: [dict(R1, address=E + 2)]}), E,
     exp("EXTERNAL_NON_ENTRY_ENTRYPOINT", None, None, NONE, ["UNRESOLVED_DIRECT_TRANSFER", "UNRESOLVED_TERMINAL_TRANSFER"],
         external_entrypoints="?", unresolved_transfers="?")),
    ("S3.6-1 external entrypoint over an immediate base result (missing entry instruction)",
     lambda: summ({E: fn(E, [[E, E + 1]], [(E + 1, "RET")])}, {E: [dict(R1, address=E + 1)]}), E,
     exp("EXTERNAL_NON_ENTRY_ENTRYPOINT", None, None, NONE, ["MISSING_DECLARED_ENTRY_INSTRUCTION"], external_entrypoints="?",
         missing_entry={"declared_entry": E, "body_ranges": [[E, E + 1]], "missing_entry_instruction": True})),
    # 3b-2, S3.5 joins: inheritance of unknown incoming positions, monotonic merge causes, accumulation at calls
    ("S3.5 join with an unknown incoming position inherits the call cause, no merge", lambda: summ({E: seq(E, ["JECXZ 0x1002", "CALL EAX", "RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 1}],
         normal_end_position_causes=[pc(E + 2, "INDIRECT_CALL_UNRESOLVED", E + 1)])),
    ("S3.5 cyclic merge inheritance keeps the merge cause of the join", lambda: summ({E: seq(E, ["JECXZ 0x1002", "PUSH EAX", "LOOP 0x1000", "RET"])}), E,
     exp("DISAGREEING_STACK_POSITION_MERGE", None, None, PASS4, position_merges=[E + 2], normal_end_position_causes=[
         pc(E + 3, "DISAGREEING_STACK_POSITION_MERGE", E + 2)])),
    ("S3.5 the cyclic merge beside an independent exact-entry ret: MAY_RETURN, no pass",
     lambda: summ({E: seq(E, ["JECXZ 0x1005", "JECXZ 0x1003", "PUSH EAX", "LOOP 0x1001", "RET", "RET"])}), E,
     exp("DISAGREEING_STACK_POSITION_MERGE", True, None, PASS4, position_merges=[E + 3], normal_end_position_causes=[
         pc(E + 4, "DISAGREEING_STACK_POSITION_MERGE", E + 3)])),
    ("S3.5 join of an exact and a bounded position is a merge cause", lambda: summ({E: seq(E, ["JECXZ 0x1002", "AND ESP, 0xfffffff0", "RET"])}), E,
     exp("DISAGREEING_STACK_POSITION_MERGE", None, None, PASS4, position_merges=[E + 2], normal_end_position_causes=[
         pc(E + 2, "DISAGREEING_STACK_POSITION_MERGE", E + 2)])),
    ("S3.5 join of two different bounded positions is a merge cause",
     lambda: summ({E: seq(E, ["JECXZ 0x1003", "AND ESP, 0xfffffff0", "JMP 0x1004", "AND ESP, 0xffffffe0", "RET"])}), E,
     exp("DISAGREEING_STACK_POSITION_MERGE", None, None, PASS4, position_merges=[E + 4], normal_end_position_causes=[
         pc(E + 4, "DISAGREEING_STACK_POSITION_MERGE", E + 4)])),
    ("S3.5 identical bounded positions do not disagree (bounded end, origin the mask)",
     lambda: summ({E: seq(E, ["AND ESP, 0xfffffff0", "JECXZ 0x1003", "MOV EAX, EBX", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, PASS4, normal_end_position_causes=[pc(E + 3, "UNKNOWN_ESP_AT_NORMAL_RETURN", E, "BOUNDED")])),
    ("S3.5 a recorded merge cause beside an inherited call cause (generic)",
     lambda: summ({E: seq(E, ["JECXZ 0x1002", "PUSH EAX", "CALL EAX", "LOOP 0x1000", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["DISAGREEING_STACK_POSITION_MERGE", "INDIRECT_CALL_UNRESOLVED"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}], position_merges=[E + 2],
         normal_end_position_causes=sorted([pc(E + 4, "DISAGREEING_STACK_POSITION_MERGE", E + 2), pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 2)],
                                           key=NEPC))),
    ("S3.5 a second call without a usable cleanup at an unknown position adds its cause", lambda: summ({E: seq(E, ["CALL EAX", "CALL EBX", "RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E},
                                                                             {"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 1}],
         normal_end_position_causes=[pc(E + 2, "INDIRECT_CALL_UNRESOLVED", E), pc(E + 2, "INDIRECT_CALL_UNRESOLVED", E + 1)])),
    ("S3.5 a call with a usable cleanup at an unknown position adds no cause",
     lambda: summ({E: seq(E, ["CALL EAX", "CALL 0x2000", "RET"]), G: seq(G, ["RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
         normal_end_position_causes=[pc(E + 2, "INDIRECT_CALL_UNRESOLVED", E)])),
    # 3b-3, S3.5 frame-proof provenance (Q1-Q7, Q10, B2, LOAD); FRAME = push ebp; mov ebp, esp; RESTORE = mov esp, ebp; pop ebp; ret
    # control; ebp's preservation does not pass: the adopted v4 call rule removes every tracked stack slot at every call
    # (also with a proven callee summary), so the saved ebp slot is gone and pop ebp restores nothing
    ("S3.5 frame kept across a callee proven to keep ebp: the restore is exact, the ret passes (control)",
     lambda: summ({E: seq(E, FRAME + ["CALL 0x2000"] + RESTORE), G: seq(G, ["RET"])}), E, exp(None, True, 0, "YYY-")),
    ("S3.5 LOSS: an indirect call loses the frame; the restore inherits only that cause",
     lambda: summ({E: seq(E, FRAME + ["CALL EAX"] + RESTORE)}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=[pc(E + 5, "INDIRECT_CALL_UNRESOLVED", E + 2)])),
    ("S3.5 Q2: a later call carrying a cause adds it while the proof is absent",
     lambda: summ({E: seq(E, FRAME + ["CALL EAX", "CALL EBX"] + RESTORE)}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2},
                                                                             {"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
         normal_end_position_causes=[pc(E + 6, "INDIRECT_CALL_UNRESOLVED", E + 2), pc(E + 6, "INDIRECT_CALL_UNRESOLVED", E + 3)])),
    ("S3.5 LOAD: pop ebp at the position unknown since the call inherits the call cause",
     lambda: summ({E: seq(E, FRAME + ["CALL EAX", "POP EBP"] + RESTORE)}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=[pc(E + 6, "INDIRECT_CALL_UNRESOLVED", E + 2)])),
    ("S3.5 LOAD control: mov ebp, [eax] is UNEXPLAINED; the restore is its own origin, the call cause is dropped (Q3)",
     lambda: summ({E: seq(E, FRAME + ["CALL EAX", "MOV EBP, [EAX]"] + RESTORE)}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, NONE, normal_end_position_causes=[pc(E + 6, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 4)])),
    ("S3.5 Q6: a call with a usable cleanup that does not keep ebp: UNEXPLAINED, the restore is its own origin",
     lambda: summ({E: seq(E, FRAME + ["CALL 0x2100"] + RESTORE), H: seq(H, ["MOV EBP, EAX", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, "YYY-", normal_end_position_causes=[pc(E + 5, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 3)])),
    ("S3.5 B2: LOSS on one path, UNEXPLAINED on the other: the call cause and the restore as origin",
     lambda: summ({E: seq(E, FRAME + ["JECXZ 0x1005", "CALL EAX", "JMP 0x1006", "CALL 0x2100"] + RESTORE), H: seq(H, ["MOV EBP, EAX", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
         normal_end_position_causes=sorted([pc(E + 8, "INDIRECT_CALL_UNRESOLVED", E + 3), pc(E + 8, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 6)],
                                           key=NEPC))),
    ("S3.5 Q5: mov ebp, esp at the position unknown since a call: SETUP inherits that cause",
     lambda: summ({E: seq(E, ["CALL EAX"] + FRAME + RESTORE)}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
         normal_end_position_causes=[pc(E + 5, "INDIRECT_CALL_UNRESOLVED", E)])),
    ("S3.5 Q5: setup at a bounded position: UNKNOWN_ESP with the aligning instruction, position_state BOUNDED",
     lambda: summ({E: seq(E, ["AND ESP, 0xfffffff0", "MOV EBP, ESP", "MOV ESP, EBP", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, "YYY-", normal_end_position_causes=[pc(E + 3, "UNKNOWN_ESP_AT_NORMAL_RETURN", E, "BOUNDED")])),
    ("S3.5 Q4: leave without a frame and without an inherited cause: its own origin",
     lambda: summ({E: seq(E, ["LEAVE", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, "YYY-", normal_end_position_causes=[pc(E + 1, "UNKNOWN_ESP_AT_NORMAL_RETURN", E)])),
    # loop shapes found in the 3b-4 closure comparison: the converged proof is already absent at the losing call
    ("S3.5 loop: an indirect call in a loop behind a proven frame: LOSS only (the loop head's first pass adds nothing)",
     lambda: summ({E: seq(E, FRAME + ["CALL EAX", "LOOP 0x1002"] + RESTORE)}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=[pc(E + 6, "INDIRECT_CALL_UNRESOLVED", E + 2)])),
    ("S3.5 loop + Q6: a call with a usable cleanup that does not keep ebp, in a loop: UNEXPLAINED, the restore is its own origin",
     lambda: summ({E: seq(E, FRAME + ["CALL 0x2100", "LOOP 0x1002"] + RESTORE), H: seq(H, ["MOV EBP, EAX", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, "YYY-", normal_end_position_causes=[pc(E + 6, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 4)])),
    ("S3.5 JOIN + Q6: a path that still holds the proof through a join loses it at a later call with a usable cleanup: "
     "UNEXPLAINED beside the other path's LOSS (B2)",
     lambda: summ({E: seq(E, FRAME + ["JECXZ 0x1004", "CALL EAX", "CALL 0x2100"] + RESTORE), H: seq(H, ["MOV EBP, EAX", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
         normal_end_position_causes=sorted([pc(E + 7, "INDIRECT_CALL_UNRESOLVED", E + 3), pc(E + 7, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 5)],
                                           key=NEPC))),
    ("S3.5 Q3: ESP unknown for an unrelated reason, EBP still proven: the restore recovers the exact position",
     lambda: summ({E: seq(E, FRAME + ["SUB ESP, EAX"] + RESTORE)}), E, exp(None, True, 0, PASS4)),
    # 3b-1b, S3.11 (rulings Q2 / Q3 of 2026-11-14 on the step 3a-2 paper): stack forms read from real opcode bytes
    ("S3.11 66 pushf twice + popfd: -2 -2 +4, the ret passes", lambda: summ({E: seq(E, [PUSHF16, PUSHF16, POPFD, "RET"])}), E,
     exp(None, True, 0, PASS4)),
    ("S3.11 pop esp (5C): unknown position, origin the pop", lambda: summ({E: seq(E, [POPESP, "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, PASS4, normal_end_position_causes=[
         {"normal_end_address": E + 1, "normal_end_kind": "RET", "position_state": "UNKNOWN", "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN",
          "origin_address_or_null": E}])),
    ("S3.11 16-bit leave (66 C9, drafting note n5): an unknown ESP write, origin the leave, ebp written",
     lambda: summ({E: seq(E, ["PUSH EBP", "MOV EBP, ESP", LEAVE16, "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, "YYY-", normal_end_position_causes=[
         {"normal_end_address": E + 4, "normal_end_kind": "RET", "position_state": "UNKNOWN", "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN",
          "origin_address_or_null": E + 2}])),
    ("S3.11 far indirect call (FF /3) is unclassified and terminal, not a call", lambda: summ({E: seq(E, [CALLFAR, "RET"])}), E,
     exp("UNCLASSIFIED_CONTROL_TRANSFER", None, None, NONE, unclassified_transfers="?")),
    # 5a (ruling step 5, 2026-11-15; text amendment 11): S3.5 R1-2, R2-1, R3-1 and the identity no-op (amendment 10, Q2)
    ("S3.5 R1-2: add esp, ebx (derived from the prior ESP) after an indirect call keeps the call cause and adds its own origin",
     lambda: summ({E: seq(E, ["CALL EAX", "ADD ESP, EBX", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
         normal_end_position_causes=sorted([pc(E + 2, "INDIRECT_CALL_UNRESOLVED", E), pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)],
                                           key=NEPC))),
    ("S3.5 R1-2: and esp, 0x7 (not an approved mask; derived) after an indirect call keeps the call cause",
     lambda: summ({E: seq(E, ["CALL EAX", "AND ESP, 0x7", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
         normal_end_position_causes=sorted([pc(E + 2, "INDIRECT_CALL_UNRESOLVED", E), pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)],
                                           key=NEPC))),
    ("S3.5 R1-2: mov esp, ebx (independent) after an indirect call replaces the lineage: only its own origin",
     lambda: summ({E: seq(E, ["CALL EAX", "MOV ESP, EBX", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, NONE, normal_end_position_causes=[pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)])),
    ("S3.5 R1-2: mov esp, [eax] after an indirect call: only its own origin",
     lambda: summ({E: seq(E, ["CALL EAX", "MOV ESP, [EAX]", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, NONE, normal_end_position_causes=[pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)])),
    ("S3.5 R1-2: pop esp after an indirect call: only its own origin",
     lambda: summ({E: seq(E, ["CALL EAX", POPESP, "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, NONE, normal_end_position_causes=[pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)])),
    ("S3.5 R1-2: lea esp, [eax + 0x4] after an indirect call: only its own origin",
     lambda: summ({E: seq(E, ["CALL EAX", "LEA ESP, [EAX + 0x4]", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, NONE, normal_end_position_causes=[pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)])),
    ("S3.5 R2-1: join of one bounded position and an unknown one: the call cause and the bounded cause (origin the mask)",
     lambda: summ({E: seq(E, ["JECXZ 0x1003", "AND ESP, 0xfffffff0", "JMP 0x1004", "CALL EAX", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
         normal_end_position_causes=sorted([pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 3), pc(E + 4, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1, "BOUNDED")],
                                           key=NEPC))),
    ("S3.5 R2-1: join of exact, bounded and unknown: the merge rule, the call cause inherited, no bounded record (reading 5a-1)",
     lambda: summ({E: seq(E, ["JECXZ 0x1005", "JECXZ 0x1004", "AND ESP, 0xfffffff0", "JMP 0x1005", "CALL EAX", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["DISAGREEING_STACK_POSITION_MERGE", "INDIRECT_CALL_UNRESOLVED"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 4}], position_merges=[E + 5],
         normal_end_position_causes=sorted([pc(E + 5, "DISAGREEING_STACK_POSITION_MERGE", E + 5), pc(E + 5, "INDIRECT_CALL_UNRESOLVED", E + 4)],
                                           key=NEPC))),
    ("S3.5 R3-1: two proven frames at different positions join: the restore inherits the merge cause, not UNEXPLAINED",
     lambda: summ({E: seq(E, ["PUSH EBP", "JECXZ 0x1005", "MOV EBP, ESP", "PUSH EAX", "JMP 0x1007", "PUSH EAX", "MOV EBP, ESP",
                              "MOV EAX, EBX"] + RESTORE)}), E,
     exp("DISAGREEING_STACK_POSITION_MERGE", None, None, "YYY-", position_merges=[E + 7],
         normal_end_position_causes=[pc(E + 10, "DISAGREEING_STACK_POSITION_MERGE", E + 7)])),
    ("S3.5 R3-1 + R4-1: after the frame merge a call with a usable cleanup that does not keep ebp adds no UNEXPLAINED",
     lambda: summ({E: seq(E, ["PUSH EBP", "JECXZ 0x1005", "MOV EBP, ESP", "PUSH EAX", "JMP 0x1007", "PUSH EAX", "MOV EBP, ESP",
                              "CALL 0x2100"] + RESTORE), H: seq(H, ["MOV EBP, EAX", "RET"])}), E,
     exp("DISAGREEING_STACK_POSITION_MERGE", None, None, "YYY-", position_merges=[E + 7],
         normal_end_position_causes=[pc(E + 10, "DISAGREEING_STACK_POSITION_MERGE", E + 7)])),
    ("S3.5 identity no-op: mov ebp, ebp after the frame is lost does not change the LOSS provenance",
     lambda: summ({E: seq(E, FRAME + ["CALL EAX", "MOV EBP, EBP"] + RESTORE)}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=[pc(E + 6, "INDIRECT_CALL_UNRESOLVED", E + 2)])),
    ("S3.5 identity no-op: lea ebp, [ebp] after the frame is lost does not change the LOSS provenance",
     lambda: summ({E: seq(E, FRAME + ["CALL EAX", "LEA EBP, [EBP]"] + RESTORE)}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=[pc(E + 6, "INDIRECT_CALL_UNRESOLVED", E + 2)])),
    ("S3.5 identity control: lea ebp, [ebp + 0x4] is an ebp write (UNEXPLAINED): the restore is its own origin, the call cause dropped",
     lambda: summ({E: seq(E, FRAME + ["CALL EAX", "LEA EBP, [EBP + 0x4]"] + RESTORE)}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, NONE, normal_end_position_causes=[pc(E + 6, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 4)])),
    ("S3.5 identity no-op in the tracker: lea ebx, [ebx] keeps ebx (control)", lambda: summ({E: seq(E, ["LEA EBX, [EBX]", "RET"])}), E,
     exp(None, True, 0, PASS4)),
    ("S3.5 identity control: lea ebx, fs:[ebx] has a segment override: a write, ebx not preserved",
     lambda: summ({E: seq(E, ["LEA EBX, FS:[EBX]", "RET"])}), E, exp(None, True, 0, "-YYY")),
    # 5b (amendment 10 / 11, S3.5): a direct call whose preservation summary for the token register is PASS keeps the token
    ("S3.5 token kept across a direct call that keeps ebx, usable cleanup: mov esp, ebx restores the entry position",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL 0x2000", "MOV ESP, EBX", "RET"]), G: seq(G, ["RET"])}), E, exp(None, True, 0, "-YYY")),
    ("S3.5 token kept across a callee that keeps ebx without a usable cleanup (unequal cleanup): the restore is still exact",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL 0x2300", "MOV ESP, EBX", "RET"]), T: Tsum}), E, exp(None, True, 0, "-YYY")),
    ("S3.5 token ended by a direct call whose callee does not keep ebx: mov esp, ebx is its own origin (no cause at the call)",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL 0x2100", "MOV ESP, EBX", "RET"]), H: seq(H, ["MOV EBX, EAX", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, "-YYY", normal_end_position_causes=[pc(E + 3, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 2)])),
    ("S3.5 token across a callee proven not to return: no continuation (NO_NORMAL_RETURN_PATH)",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL 0x2000", "MOV ESP, EBX", "RET"]), G: seq(G, ["INT3"])}), E,
     exp("NO_NORMAL_RETURN_PATH", False, None, NONE, no_normal_return_basis="ONLY_PROVEN_NONRETURNING_ENDS", no_normal_return_end_details=[
         {"address": E + 1, "end_kind": "DIRECT_CALL_TO_PROVEN_NONRETURN", "target_entry_or_null": G, "trap_form_or_null": None}])),
    # 5c (amendment 9 Q1 A / Q2 / Q3, amendment 10 Q2 / Q3, amendment 11 Q2): saved-position token provenance at mov esp, r
    ("S3.5 token lost at an indirect call: mov esp, ebx inherits the call cause, no own origin",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL EAX", "MOV ESP, EBX", "RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 1}],
         normal_end_position_causes=[pc(E + 3, "INDIRECT_CALL_UNRESOLVED", E + 1)])),
    ("S3.5 token lost at a call to an entry without a passing summary that does not keep ebx: inherits CALLEE_SUMMARY_UNAVAILABLE",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL 0x2200", "MOV ESP, EBX", "RET"]), K: Ksum}), E,
     exp("CALLEE_SUMMARY_UNAVAILABLE", None, None, NONE, unavailable_callees=[
         {"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K, "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
         normal_end_position_causes=[pc(E + 3, "CALLEE_SUMMARY_UNAVAILABLE", E + 1)])),
    ("S3.5 token lost at a call to a non-entry: inherits UNRESOLVED_DIRECT_TRANSFER",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL 0x9000", "MOV ESP, EBX", "RET"])}), E,
     exp("UNRESOLVED_DIRECT_TRANSFER", None, None, NONE, unresolved_transfers=[
         {"transfer_kind": "DIRECT_CALL", "address": E + 1, "target_address": X, "target_not_function_entry": True}],
         normal_end_position_causes=[pc(E + 3, "UNRESOLVED_DIRECT_TRANSFER", E + 1)])),
    ("S3.5 token mixed: lost at an indirect call on one path, never held on the other: the cause and the assignment as origin",
     lambda: summ({E: seq(E, ["JECXZ 0x1003", "MOV EBX, ESP", "CALL EAX", "MOV ESP, EBX", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=sorted([pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 2), pc(E + 4, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 3)],
                                           key=NEPC))),
    ("S3.5 token mixed: lost at an indirect call on one path, by a write (UNEXPLAINED) on the other",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "JECXZ 0x1004", "CALL EAX", "JMP 0x1005", "ADD EBX, 0x4", "MOV ESP, EBX", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=sorted([pc(E + 6, "INDIRECT_CALL_UNRESOLVED", E + 2), pc(E + 6, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 5)],
                                           key=NEPC))),
    ("S3.5 token held on one path, lost at an indirect call on the other: the held path adds nothing, the cause only",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "JECXZ 0x1003", "CALL EAX", "MOV ESP, EBX", "RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=[pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 2)])),
    ("S3.5 Q3 (amendment 10): a second causeful call after the loss adds its cause",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL EAX", "CALL ECX", "MOV ESP, EBX", "RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 1},
                                                                             {"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=[pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 1), pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 2)])),
    ("S3.5 Q3: a later call proven to keep ebx adds nothing to the lost-token provenance",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL EAX", "CALL 0x2000", "MOV ESP, EBX", "RET"]), G: seq(G, ["RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 1}],
         normal_end_position_causes=[pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 1)])),
    ("S3.5 amendment 11 Q2: after the loss a token-ending call without a root cause adds no UNEXPLAINED",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL EAX", "CALL 0x2100", "MOV ESP, EBX", "RET"]), H: seq(H, ["MOV EBX, EAX", "RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 1}],
         normal_end_position_causes=[pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 1)])),
    ("S3.5 reading 5c-3: lost by a write (UNEXPLAINED), then a causeful call adds its cause: the cause and the assignment as origin",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "ADD EBX, 0x4", "CALL EAX", "MOV ESP, EBX", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=sorted([pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 2), pc(E + 4, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 3)],
                                           key=NEPC))),
    ("S3.5 reading 5c-2: a write of ebx after the loss adds nothing",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL EAX", "MOV EBX, 0x5", "MOV ESP, EBX", "RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 1}],
         normal_end_position_causes=[pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 1)])),
    ("S3.5 Q1: the bounded-alignment cause is not inherited through the token rule",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "AND ESP, 0xfffffff0", "CALL EAX", "MOV ESP, EBX", "RET"])}), E,
     exp("INDIRECT_CALL_UNRESOLVED", None, None, NONE, unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
         normal_end_position_causes=[pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E + 2)])),
    ("S3.5 identity no-op while the token is held: lea ebx, [ebx] keeps it, the restore is exact",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "LEA EBX, [EBX]", "MOV ESP, EBX", "RET"])}), E, exp(None, True, 0, "-YYY")),
    ("S3.5 the rule is for register sources only: mov esp, [ebx] after the loss is its own origin",
     lambda: summ({E: seq(E, ["MOV EBX, ESP", "CALL EAX", "MOV ESP, [EBX]", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, NONE, normal_end_position_causes=[pc(E + 3, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 2)])),
    # Ruling step 2 of the step 6 ruling (2026-11-15; text amendment 12, ruled parts only): reading 5c-1 CHANGED. Before:
    # "tokens held at two different positions join: no recorded cause, the assignment is its own origin" (its own
    # UNKNOWN_ESP_AT_NORMAL_RETURN at E + 5). Amendment 12, S3.5: the token held at two different positions creates
    # DISAGREEING_STACK_POSITION_MERGE at the join (E + 5), the merge cause enters the token-loss provenance, the later
    # mov esp, ebx inherits it rather than becoming an unexplained own-origin restore.
    ("S3.5 reading 5c-1 (amendment 12): tokens held at two different positions join: the restore inherits the merge cause",
     lambda: summ({E: seq(E, ["JECXZ 0x1004", "PUSH EAX", "MOV EBX, ESP", "JMP 0x1005", "MOV EBX, ESP", "MOV ESP, EBX", "RET"])}), E,
     exp("DISAGREEING_STACK_POSITION_MERGE", None, None, "-YYY", position_merges=[E + 5],
         normal_end_position_causes=[pc(E + 6, "DISAGREEING_STACK_POSITION_MERGE", E + 5)])),
    # Amendment 12 (ruled parts), every expectation derived by hand from the text:
    # 5a-2 (S3.5 frame-proof provenance, required text): two held frames at -4 and -8 and a third path that lost the
    # frame at an indirect call meet at E + 10: the merge is recorded although that path already lost proof; its cause
    # is inherited beside the merge cause; S3.6: two categories -> NORMAL_RETURN_SUMMARY_UNPROVEN.
    ("S3.5 reading 5a-2 (amendment 12): differing held frames beside an already-lost path: the merge cause and the call cause",
     lambda: summ({E: seq(E, ["PUSH EBP", "JECXZ 0x1005", "JECXZ 0x1008", "MOV EBP, ESP", "JMP 0x100a", "PUSH EAX", "MOV EBP, ESP",
                              "JMP 0x100a", "MOV EBP, ESP", "CALL EAX", "MOV ESP, EBP", "POP EBP", "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["DISAGREEING_STACK_POSITION_MERGE", "INDIRECT_CALL_UNRESOLVED"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 9}], position_merges=[E + 10],
         normal_end_position_causes=sorted([pc(E + 12, "DISAGREEING_STACK_POSITION_MERGE", E + 10),
                                            pc(E + 12, "INDIRECT_CALL_UNRESOLVED", E + 9)], key=NEPC))),
    # 5a-3 (required text): an unsupported ESP transformation derived from a bounded prior position retains the
    # bounded-position cause and alignment origin (origin the mask, position_state BOUNDED) and adds its own origin.
    ("S3.5 reading 5a-3 (amendment 12): sub esp, ebx at a bounded position: the bounded cause (the mask) and its own origin",
     lambda: summ({E: seq(E, ["AND ESP, 0xfffffff0", "SUB ESP, EBX", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, PASS4, normal_end_position_causes=sorted(
         [pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E, "BOUNDED"), pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)], key=NEPC))),
    ("S3.5 reading 5a-3 (amendment 12): and esp, 0x7 (derived, no approved mask) at a bounded position: both records",
     lambda: summ({E: seq(E, ["AND ESP, 0xfffffff0", "AND ESP, 0x7", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, PASS4, normal_end_position_causes=sorted(
         [pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E, "BOUNDED"), pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)], key=NEPC))),
    ("S3.5 5a-3 control: mov esp, eax (independent, R1-2) at a bounded position: only its own origin",
     lambda: summ({E: seq(E, ["AND ESP, 0xfffffff0", "MOV ESP, EAX", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, PASS4, normal_end_position_causes=[pc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)])),
    ("S3.5 5a-3 control: sub esp, ebx at an exact position: only its own origin",
     lambda: summ({E: seq(E, ["SUB ESP, EBX", "RET"])}), E,
     exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, PASS4, normal_end_position_causes=[pc(E + 1, "UNKNOWN_ESP_AT_NORMAL_RETURN", E)])),
    # 5a-4, the ESP-write form table: each row after an indirect call; "independent" = only its own origin (the call's
    # lineage replaced), "retains" = the call cause kept beside its own origin.
    *[(f"S3.5 5a-4 row {row} (amendment 12): {text} after an indirect call is independent: only its own origin",
       (lambda r=r: summ({E: seq(E, ["CALL EAX", r, "RET"])})), E,
       exp("UNKNOWN_ESP_AT_NORMAL_RETURN", None, None, NONE,
           normal_end_position_causes=[pc(E + 1 + len(bytes.fromhex(r["b"])), "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)]))
      for row, text, r in [
          ("T1", "xchg eax, esp", {"b": "87e0", "m": "XCHG", "t": "XCHG EAX, ESP", "ops": ["EAX", "ESP"], "rt": ["READ_WRITE", "READ_WRITE"],
                                   "in": ["EAX", "ESP"], "out": ["EAX", "ESP"], "ft": "FALL_THROUGH"}),
          ("T2", "movzx esp, ax", {"b": "0fb7e0", "m": "MOVZX", "t": "MOVZX ESP, AX", "ops": ["ESP", "AX"], "rt": ["WRITE", "READ"],
                                   "in": ["AX"], "out": ["ESP"], "ft": "FALL_THROUGH"}),
          ("T2", "movsx esp, ax", {"b": "0fbfe0", "m": "MOVSX", "t": "MOVSX ESP, AX", "ops": ["ESP", "AX"], "rt": ["WRITE", "READ"],
                                   "in": ["AX"], "out": ["ESP"], "ft": "FALL_THROUGH"}),
          ("T3", "les esp, [0x401000]", {"b": "c42500104000", "m": "LES", "t": "LES ESP, [0x401000]", "ops": ["ESP", "[0x401000]"],
                                         "rt": ["WRITE", "READ"], "in": [], "out": ["ESP", "ES"], "ft": "FALL_THROUGH"}),
          ("T4", "66 c9 (16-bit leave)", LEAVE16),
          ("T8", "xor esp, esp", {"b": "31e4", "m": "XOR", "t": "XOR ESP, ESP", "ops": ["ESP", "ESP"], "rt": ["READ_WRITE", "READ"],
                                  "in": ["ESP"], "out": ["ESP"], "ft": "FALL_THROUGH"}),
          ("T8", "sub esp, esp", {"b": "29e4", "m": "SUB", "t": "SUB ESP, ESP", "ops": ["ESP", "ESP"], "rt": ["READ_WRITE", "READ"],
                                  "in": ["ESP"], "out": ["ESP"], "ft": "FALL_THROUGH"}),
          ("T8", "and esp, 0", {"b": "83e400", "m": "AND", "t": "AND ESP, 0x0", "ops": ["ESP", "0x0"], "rt": ["READ_WRITE", "DATA"],
                                "in": ["ESP"], "out": ["ESP"], "ft": "FALL_THROUGH"}),
          ("T8", "or esp, -1", {"b": "83ccff", "m": "OR", "t": "OR ESP, 0xffffffff", "ops": ["ESP", "0xffffffff"], "rt": ["READ_WRITE", "DATA"],
                                "in": ["ESP"], "out": ["ESP"], "ft": "FALL_THROUGH"})]],
    ("S3.5 5a-4 row T5 (amendment 12): cmovz esp, eax after an indirect call retains: the call cause and its own origin",
     lambda: summ({E: seq(E, ["CALL EAX", {"b": "0f44e0", "m": "CMOVZ", "t": "CMOVZ ESP, EAX", "ops": ["ESP", "EAX"], "rt": ["WRITE", "READ"],
                                           "in": ["EAX", "ESP"], "out": ["ESP"], "ft": "FALL_THROUGH"}, "RET"])}), E,
     exp("NORMAL_RETURN_SUMMARY_UNPROVEN", None, None, NONE, ["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
         unresolved_transfers=[{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
         normal_end_position_causes=sorted([pc(E + 4, "INDIRECT_CALL_UNRESOLVED", E), pc(E + 4, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 1)],
                                           key=NEPC))),
    ("S3.8 under an external entrypoint the status stays PROVEN_NO_NORMAL_RETURN",
     lambda: summ({E: seq(E, ["INT3", "RET"])}, {E: [dict(R1, address=E + 1)]}), E,
     exp("EXTERNAL_NON_ENTRY_ENTRYPOINT", False, None, NONE, ["NO_NORMAL_RETURN_PATH"], external_entrypoints="?",
         no_normal_return_basis="ONLY_PROVEN_NONRETURNING_ENDS", no_normal_return_end_details="?")),
]
ok_all = 0
for name, build, f, x in CASES:
    try: s = build()(f); err = None
    except Exception as ex: s = None; err = f"{type(ex).__name__}: {ex}"
    bad = []
    if s is None: bad.append(err)
    else:
        got = {"reason": s["reason"], "returns": s["returns"], "cleanup": s["cleanup"],
               "pres": "".join("Y" if s["pres"][r] else "-" for r in V.SAVED)}
        for k in ("reason", "returns", "cleanup", "pres"):
            if got[k] != x[k] or type(got[k]) is not type(x[k]): bad.append(f"{k} {got[k]!r} != {x[k]!r}")
        if s.get("contributing_reasons") != x["contrib"]: bad.append(f"contributing {s.get('contributing_reasons')} != {x['contrib']}")
        det = {k: v for k, v in s.items() if k not in CORE and k != "normal_return_status"}
        if set(det) != set(x["det"]): bad.append(f"detail keys {sorted(det)} != {sorted(x['det'])}")
        for k, v in x["det"].items():
            if v != "?" and det.get(k) != v: bad.append(f"{k} {det.get(k)} != {v}")
        word = {True: "MAY_RETURN", False: "PROVEN_NO_NORMAL_RETURN", None: "UNKNOWN"}[x["returns"]]
        if s.get("normal_return_status") != word: bad.append(f"status {s.get('normal_return_status')} != {word}")
    ok_all += not bad
    print("OK  " if not bad else "FAIL", name, "" if not bad else "| " + "; ".join(map(str, bad)))
print(f"{ok_all}/{len(CASES)} OK")
sys.exit(0 if ok_all == len(CASES) else 1)
