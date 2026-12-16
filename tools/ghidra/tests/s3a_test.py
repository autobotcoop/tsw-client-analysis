"""Tool-side cases for completion step 3a-1 (2026-11-13): the callee summary from the approved step 3 text
(SOP\\Rev1.37_step3_text_APPROVED_20261113.txt, S3.3 - S3.10). Raw bytes; every expectation is derived by hand from
the text, not from the tool. Rule-regression test only (no decoder / classification validation).
Ruling step 2 of the step 6 ruling (2026-11-15): 16 cases added from text amendment 12, ruled parts only (5a-2, 5c-1,
5a-3 with controls, form table rows T1-T5 and T8); backup before the change: s3a_test_before_r6s2.py.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\s3a_test.py [desc_flow file]"""
import sys, struct, importlib.util
GH = str(__import__("pathlib").Path(__file__).resolve().parents[1]); sys.path.insert(0, GH)
mod = sys.argv[1] if len(sys.argv) > 1 else GH + r"\desc_flow.py"
sp = importlib.util.spec_from_file_location("desc_flow_under_test", mod); F = importlib.util.module_from_spec(sp); sp.loader.exec_module(F)
BASE = 0x400000; E, G, H, K, X = 0x401000, 0x402000, 0x403000, 0x404000, 0x405000
CORE = ("pres", "cleanup", "returns", "reason")
rel = lambda op, src, dst: op + struct.pack("<i", dst - (src + 5))
h = bytes.fromhex


def summ(funcs, bodies=None):
    """funcs {entry: bytes}; bodies {entry: [(lo, hi)]} overrides the default one range; extra bytes via tuples."""
    img = bytearray(0x10000); body = {}
    for a, code in funcs.items():
        if isinstance(code, dict):
            for at, b in code.items(): img[at - BASE:at - BASE + len(b)] = b
        else:
            img[a - BASE:a - BASE + len(code)] = code; body[a] = [(a, a + len(code) - 1)]
    body.update(bodies or {})
    return F.Summaries({"img": img, "B": BASE, "body": body}, set(body))


def pres(s): return "".join("Y" if s["pres"][r] else "-" for r in F.SAVED)


Hsum = h("e301c3c20400")            # jecxz +1; ret; ret 4   -> MAY_RETURN, unequal cleanup
Ksum = h("50c3")                    # push eax; ret          -> exact non-entry, UNKNOWN
Xsum = h("31db") + Hsum             # xor ebx, ebx; Hsum     -> unequal cleanup, ebx not kept
npc = lambda end, cause, origin, state="UNKNOWN": {"normal_end_address": end, "normal_end_kind": "RET", "position_state": state,
                                                   "root_cause": cause, "origin_address_or_null": origin}   # added ruling-6 step 2
CASES = [
    # name, build, function, expected {reason, returns, cleanup, pres, contrib, details}
    ("S3.3-1 no decoded instruction", lambda: summ({E: h("0f")}), E,
     dict(reason="NO_INSTRUCTIONS", returns=None, cleanup=None, pres="----", det={})),
    ("S3.3-2 no instruction at the declared entry", lambda: summ({E: {E: h("90c3")}}, {E: [(E + 1, E + 1)]}), E,
     dict(reason="MISSING_DECLARED_ENTRY_INSTRUCTION", returns=None, cleanup=None, pres="----",
          det={"missing_entry": {"declared_entry": E, "body_ranges": [[E + 1, E + 1]], "missing_entry_instruction": True}})),
    ("control: ret 8 passes", lambda: summ({E: h("c20800")}), E,
     dict(reason=None, returns=True, cleanup=8, pres="YYYY", det={})),
    ("S3.4c indirect jump beside a proven ret: lone cause, MAY_RETURN", lambda: summ({E: h("e302ffe0c3")}), E,
     dict(reason="UNRESOLVED_TERMINAL_TRANSFER", returns=True, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_JUMP", "address": E + 2}]})),
    ("S3.4d conditional jump out of the body, fall-through to a proven ret", lambda: summ({E: h("7410c3")}), E,
     dict(reason="UNRESOLVED_DIRECT_TRANSFER", returns=True, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "CONDITIONAL_DIRECT_JUMP", "address": E, "target_address": E + 0x12,
                                         "target_outside_function_body": True}]})),
    ("S3.4d loop out of the body: LOOP_FAMILY_DIRECT_JUMP", lambda: summ({E: h("e210c3")}), E,
     dict(reason="UNRESOLVED_DIRECT_TRANSFER", returns=True, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "LOOP_FAMILY_DIRECT_JUMP", "address": E, "target_address": E + 0x12,
                                         "target_outside_function_body": True}]})),
    ("S3.4a exact non-entry position at a ret", lambda: summ({E: Ksum}), E,
     dict(reason="EXACT_NON_ENTRY_POSITION_AT_NORMAL_END", returns=None, cleanup=None, pres="----",
          det={"exact_non_entry_ends": [{"address": E + 1, "normal_end_kind": "RET"}]})),
    ("S3.4h path end outside every range", lambda: summ({E: h("90")}), E,
     dict(reason="UNRESOLVED_PATH_END", returns=None, cleanup=None, pres="----",
          det={"path_ends": [{"address": E, "architectural_fallthrough_address": E + 1}]})),
    ("S3.4h path end, undecoded bytes within the range", lambda: summ({E: h("900f")}), E,
     dict(reason="UNRESOLVED_PATH_END", returns=None, cleanup=None, pres="----",
          det={"path_ends": [{"address": E, "architectural_fallthrough_address": E + 1,
                              "missing_fallthrough_kind": "UNDECODED_BYTES_WITHIN_BODY_RANGE"}]})),
    ("S3.4h conditional jump with an in-body target and a missing fall-through", lambda: summ({E: h("eb01c374fd")}), E,
     dict(reason="UNRESOLVED_PATH_END", returns=True, cleanup=None, pres="----",
          det={"path_ends": [{"address": E + 3, "architectural_fallthrough_address": E + 5}]})),
    ("S3.6-6 indirect jump + exact non-entry ret: generic", lambda: summ({E: h("e302ffe050c3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["EXACT_NON_ENTRY_POSITION_AT_NORMAL_END", "UNRESOLVED_TERMINAL_TRANSFER"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_JUMP", "address": E + 2}],
               "exact_non_entry_ends": [{"address": E + 5, "normal_end_kind": "RET"}]})),
    ("T1 gap + path end: generic", lambda: summ({E: {E: h("e30e90"), E + 0x10: h("90")}}, {E: [(E, E + 2), (E + 0x10, E + 0x10)]}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["UNRESOLVED_FALLTHROUGH_GAP", "UNRESOLVED_PATH_END"],
          det={"fallthrough_gaps": [{"address": E + 2, "fallthrough_address": E + 3, "next_body_instruction": E + 0x10,
                                     "instruction_kind": "NOT_A_CONTROL_TRANSFER"}],
               "path_ends": [{"address": E + 0x10, "architectural_fallthrough_address": E + 0x11}]})),
    ("S3.4f trap only", lambda: summ({E: h("cc")}), E,
     dict(reason="NO_NORMAL_RETURN_PATH", returns=False, cleanup=None, pres="----",
          det={"no_normal_return_basis": "ONLY_PROVEN_NONRETURNING_ENDS", "no_normal_return_end_details": [
              {"address": E, "end_kind": "TRAP", "target_entry_or_null": None, "trap_form_or_null": "int3"}]})),
    ("T2 endless loop", lambda: summ({E: h("ebfe")}), E,
     dict(reason="NO_NORMAL_RETURN_PATH", returns=False, cleanup=None, pres="----",
          det={"no_normal_return_basis": "NO_NORMAL_END_REACHED"})),          # the empty end-details list is omitted (ruling)
    ("n2 trap on one path, endless loop on the other", lambda: summ({E: h("e301ccebfe")}), E,
     dict(reason="NO_NORMAL_RETURN_PATH", returns=False, cleanup=None, pres="----",
          det={"no_normal_return_basis": "ONLY_PROVEN_NONRETURNING_ENDS", "no_normal_return_end_details": [
              {"address": E + 2, "end_kind": "TRAP", "target_entry_or_null": None, "trap_form_or_null": "int3"}]})),
    ("S3.4g call to a callee proven not to return", lambda: summ({E: rel(b"\xe8", E, G), G: h("0f0b")}), E,
     dict(reason="NO_NORMAL_RETURN_PATH", returns=False, cleanup=None, pres="----",
          det={"no_normal_return_basis": "ONLY_PROVEN_NONRETURNING_ENDS", "no_normal_return_end_details": [
              {"address": E, "end_kind": "DIRECT_CALL_TO_PROVEN_NONRETURN", "target_entry_or_null": G, "trap_form_or_null": None}]})),
    ("S3.4b tail jump to a callee proven not to return", lambda: summ({E: rel(b"\xe9", E, G), G: h("f4")}), E,
     dict(reason="NO_NORMAL_RETURN_PATH", returns=False, cleanup=None, pres="----",
          det={"no_normal_return_basis": "ONLY_PROVEN_NONRETURNING_ENDS", "no_normal_return_end_details": [
              {"address": E, "end_kind": "DIRECT_TAIL_JUMP_TO_PROVEN_NONRETURN", "target_entry_or_null": G, "trap_form_or_null": None}]})),
    ("S3.4b tail jump to an address that is no function entry", lambda: summ({E: rel(b"\xe9", E, X)}), E,
     dict(reason="UNRESOLVED_TERMINAL_TRANSFER", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "DIRECT_JUMP", "address": E, "target_address": X,
                                         "transfer_role": "TAIL_JUMP", "target_not_function_entry": True}]})),
    ("S3.4a/UNEQUAL two proven ends with different cleanups", lambda: summ({H: Hsum}), H,
     dict(reason="UNEQUAL_RETURN_CLEANUP", returns=True, cleanup=None, pres="YYYY",
          det={"unequal_cleanup_ends": [{"address": H + 2, "normal_end_kind": "RET", "cleanup": 0},
                                        {"address": H + 3, "normal_end_kind": "RET", "cleanup": 4}]})),
    ("T4 tail jump to MAY_RETURN without a passing return summary: cause and proven end", lambda: summ({E: rel(b"\xe9", E, H), H: Hsum}), E,
     dict(reason="CALLEE_SUMMARY_UNAVAILABLE", returns=True, cleanup=None, pres="YYYY",
          det={"unavailable_callees": [{"target_kind": "DIRECT_JUMP", "transfer_role": "TAIL_JUMP", "target_entry": H,
                                        "target_summary_reason": "UNEQUAL_RETURN_CLEANUP"}]})),
    ("S3.4b tail jump to a target with status UNKNOWN: no proven end", lambda: summ({E: rel(b"\xe9", E, K), K: Ksum}), E,
     dict(reason="CALLEE_SUMMARY_UNAVAILABLE", returns=None, cleanup=None, pres="----",
          det={"unavailable_callees": [{"target_kind": "DIRECT_JUMP", "transfer_role": "TAIL_JUMP", "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}]})),
    ("S3.4b tail jump at an exact non-entry position to an unavailable target: generic", lambda: summ({E: h("50") + rel(b"\xe9", E + 1, K), K: Ksum}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["CALLEE_SUMMARY_UNAVAILABLE", "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"],
          det={"exact_non_entry_ends": [{"address": E + 1, "normal_end_kind": "TAIL_JUMP"}],
               "unavailable_callees": [{"target_kind": "DIRECT_JUMP", "transfer_role": "TAIL_JUMP", "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}]})),
    ("S3.5 ret after a call to a callee without a passing return summary", lambda: summ({E: rel(b"\xe8", E, K) + h("c3"), K: Ksum}), E,
     dict(reason="CALLEE_SUMMARY_UNAVAILABLE", returns=None, cleanup=None, pres="----",
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
               "normal_end_position_causes": [{"normal_end_address": E + 5, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E}]})),
    ("S3.5 ret after an indirect call", lambda: summ({E: h("ffd0c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
               "normal_end_position_causes": [{"normal_end_address": E + 2, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E}]})),
    ("S3.5 ret after a direct call to an address that is no function entry", lambda: summ({E: rel(b"\xe8", E, X) + h("c3")}), E,
     dict(reason="UNRESOLVED_DIRECT_TRANSFER", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "DIRECT_CALL", "address": E, "target_address": X,
                                         "target_not_function_entry": True}],
               "normal_end_position_causes": [{"normal_end_address": E + 5, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNRESOLVED_DIRECT_TRANSFER", "origin_address_or_null": E}]})),
    ("S3.5 ret at a bounded position (and esp, -16)", lambda: summ({E: h("83e4f0c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYYY",
          det={"normal_end_position_causes": [{"normal_end_address": E + 3, "normal_end_kind": "RET", "position_state": "BOUNDED",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E}]})),
    ("S3.5 ret at a join of differing known positions", lambda: summ({E: h("e30150c3")}), E,
     dict(reason="DISAGREEING_STACK_POSITION_MERGE", returns=None, cleanup=None, pres="YYYY",
          det={"position_merges": [E + 3],
               "normal_end_position_causes": [{"normal_end_address": E + 3, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "DISAGREEING_STACK_POSITION_MERGE", "origin_address_or_null": E + 3}]})),
    ("S3.4e unclassified transfer (iretd) beside a proven ret", lambda: summ({E: h("e301cfc3")}), E,
     dict(reason="UNCLASSIFIED_CONTROL_TRANSFER", returns=True, cleanup=None, pres="----", det={"unclassified_transfers": "?"})),
    ("S3.6-1 external entrypoint over a lone cause", lambda: summ({E: rel(b"\xe9", E, G + 1), G: h("9050c3")}), G,
     dict(reason="EXTERNAL_NON_ENTRY_ENTRYPOINT", returns=None, cleanup=None, pres="----",
          contrib=["EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"],
          det={"exact_non_entry_ends": [{"address": G + 2, "normal_end_kind": "RET"}], "external_entrypoints": "?"})),
    ("S3.6-1 external entrypoint over a passing entry-rooted result: no contributing reason, MAY_RETURN", lambda: summ({E: rel(b"\xe9", E, G + 1), G: h("90c3")}), G,
     dict(reason="EXTERNAL_NON_ENTRY_ENTRYPOINT", returns=True, cleanup=None, pres="----", det={"external_entrypoints": "?"})),
    ("S3.6-1 external entrypoint over several causes: the members of C", lambda: summ({E: rel(b"\xe9", E, G + 1), G: h("e302ffe050c3")}), G,
     dict(reason="EXTERNAL_NON_ENTRY_ENTRYPOINT", returns=None, cleanup=None, pres="----",
          contrib=["EXACT_NON_ENTRY_POSITION_AT_NORMAL_END", "UNRESOLVED_TERMINAL_TRANSFER"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_JUMP", "address": G + 2}],
               "exact_non_entry_ends": [{"address": G + 5, "normal_end_kind": "RET"}], "external_entrypoints": "?"})),
    ("S3.6-1 external entrypoint over an immediate base result (missing entry instruction)",
     lambda: summ({E: rel(b"\xe9", E, G + 1), G: {G: h("90c3")}}, {G: [(G + 1, G + 1)]}), G,
     dict(reason="EXTERNAL_NON_ENTRY_ENTRYPOINT", returns=None, cleanup=None, pres="----",
          contrib=["MISSING_DECLARED_ENTRY_INSTRUCTION"],
          det={"missing_entry": {"declared_entry": G, "body_ranges": [[G + 1, G + 1]], "missing_entry_instruction": True},
               "external_entrypoints": "?"})),
    ("S3.3 order: a self-jump from a body without an entry instruction is no cycle",
     lambda: summ({E: {E: h("90") + rel(b"\xe8", E + 1, E)}}, {E: [(E + 1, E + 5)]}), E,
     dict(reason="MISSING_DECLARED_ENTRY_INSTRUCTION", returns=None, cleanup=None, pres="----",
          det={"missing_entry": {"declared_entry": E, "body_ranges": [[E + 1, E + 5]], "missing_entry_instruction": True}})),
    ("S3.3-3 a self-recursive function is a cycle member", lambda: summ({E: rel(b"\xe8", E, E) + h("c3")}), E,
     dict(reason="SUMMARY_CYCLE", returns=None, cleanup=None, pres="----", det={})),
    # POSITION_MERGE_CAUSE_LOST_IN_CYCLE (ruling 2026-11-13): jecxz E+3 | push eax | E+3: loop E | ret. The join at E+3
    # receives differing known positions on the first pass; its merge cause stays although both joins later inherit
    ("ruling: cyclic merge inheritance keeps the merge cause of the join E+3", lambda: summ({E: h("e30150e2fbc3")}), E,
     dict(reason="DISAGREEING_STACK_POSITION_MERGE", returns=None, cleanup=None, pres="YYYY",
          det={"position_merges": [E + 3],
               "normal_end_position_causes": [{"normal_end_address": E + 5, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "DISAGREEING_STACK_POSITION_MERGE", "origin_address_or_null": E + 3}]})),
    # the same ring behind `jecxz X`, X an independent ret at the exact entry position
    ("ruling: the cyclic merge beside an independent exact-entry ret: MAY_RETURN, no pass", lambda: summ({E: h("e306" "e30150e2fbc3" "c3")}), E,
     dict(reason="DISAGREEING_STACK_POSITION_MERGE", returns=True, cleanup=None, pres="YYYY",
          det={"position_merges": [E + 5],
               "normal_end_position_causes": [{"normal_end_address": E + 7, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "DISAGREEING_STACK_POSITION_MERGE", "origin_address_or_null": E + 5}]})),
    # second ruling (2026-11-13): differing tracked known-position descriptors, exact or bounded
    ("ruling: join of an exact and a bounded position is a merge cause", lambda: summ({E: h("e303" "83e4f0" "c3")}), E,
     dict(reason="DISAGREEING_STACK_POSITION_MERGE", returns=None, cleanup=None, pres="YYYY",
          det={"position_merges": [E + 5],
               "normal_end_position_causes": [{"normal_end_address": E + 5, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "DISAGREEING_STACK_POSITION_MERGE", "origin_address_or_null": E + 5}]})),
    ("ruling: join of two different bounded positions is a merge cause", lambda: summ({E: h("e305" "83e4f0" "eb03" "83e4e0" "c3")}), E,
     dict(reason="DISAGREEING_STACK_POSITION_MERGE", returns=None, cleanup=None, pres="YYYY",
          det={"position_merges": [E + 10],
               "normal_end_position_causes": [{"normal_end_address": E + 10, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "DISAGREEING_STACK_POSITION_MERGE", "origin_address_or_null": E + 10}]})),
    ("ruling: identical bounded positions do not disagree (bounded end, origin the mask)", lambda: summ({E: h("83e4f0" "e301" "90" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYYY",
          det={"normal_end_position_causes": [{"normal_end_address": E + 6, "normal_end_kind": "RET", "position_state": "BOUNDED",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E}]})),
    # ring of a join and an indirect call beside a recorded merge: the merge cause stands beside the inherited one
    #   E: jecxz E+3 | push eax | E+3: call eax | loop E | ret
    ("ruling: a recorded merge cause beside an inherited call cause (generic)", lambda: summ({E: h("e301" "50" "ffd0" "e2f9" "c3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["DISAGREEING_STACK_POSITION_MERGE", "INDIRECT_CALL_UNRESOLVED"],
          det={"position_merges": [E + 3], "unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 7, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "DISAGREEING_STACK_POSITION_MERGE", "origin_address_or_null": E + 3},
                   {"normal_end_address": E + 7, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 3}]})),
    # ruling on the Q4 sample (2026-11-13): a leave without a proven frame propagates the inherited causes
    #   push ebp | mov ebp, esp | call K (no passing summary) | leave | ret
    ("Q4 ruling: frame lost at a direct call, leave, ret: the call cause only", lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, K) + h("c9c3"), K: Ksum}), E,
     dict(reason="CALLEE_SUMMARY_UNAVAILABLE", returns=None, cleanup=None, pres="----",
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
               "normal_end_position_causes": [{"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E + 3}]})),
    ("Q4 ruling: frame lost at an indirect call, leave, ret: the call cause only", lambda: summ({E: h("558bec" "ffd0" "c9c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
               "normal_end_position_causes": [{"normal_end_address": E + 6, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 3}]})),
    ("Q4 ruling: a direct and an indirect call before the leave: generic, both, no UNKNOWN_ESP",
     lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, K) + h("ffd0" "c9c3"), K: Ksum}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["CALLEE_SUMMARY_UNAVAILABLE", "INDIRECT_CALL_UNRESOLVED"],
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
               "unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 8}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E + 3},
                   {"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 8}]})),
    #   the callee G (xor ebp, ebp | ret) has a passing return summary but no ebp-preservation proof: the position
    #   before the leave is exact, no inherited root cause explains the lost frame -> the leave is the origin
    ("Q4 ruling: frame lost without a root cause (usable call that does not keep ebp): the leave is the origin",
     lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, G) + h("c9c3"), G: h("31edc3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYY-",
          det={"normal_end_position_causes": [{"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 8}]})),
    ("ruling: leave without a proven frame is the origin of the unknown position", lambda: summ({E: h("c9c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYY-",
          det={"normal_end_position_causes": [{"normal_end_address": E + 1, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E}]})),
    ("ruling: an unsupported ESP write (sub esp, eax) is the origin", lambda: summ({E: h("2be0c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYYY",
          det={"normal_end_position_causes": [{"normal_end_address": E + 2, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E}]})),
    # ---- ruling on the batch 3a-1t paper (2026-11-13): the rule covers leave, mov esp, ebp and lea esp, [ebp+d];
    # propagation follows the cause of the lost frame proof (batch 3a-1u). 55 push ebp | 8bec mov ebp, esp |
    # 8be5 mov esp, ebp | 5d pop ebp | 8d65fc lea esp, [ebp-4] | 8d6504 lea esp, [ebp+4] | 2be0 sub esp, eax
    ("EBP restore: frame lost at a direct call, mov esp, ebp: the call cause only",
     lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, K) + h("8be55dc3"), K: Ksum}), E,
     dict(reason="CALLEE_SUMMARY_UNAVAILABLE", returns=None, cleanup=None, pres="----",
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
               "normal_end_position_causes": [{"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E + 3}]})),
    ("EBP restore: frame lost at an indirect call, mov esp, ebp: the call cause only", lambda: summ({E: h("558bec" "ffd0" "8be55dc3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
               "normal_end_position_causes": [{"normal_end_address": E + 8, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 3}]})),
    ("EBP restore: frame lost at a direct call, lea esp, [ebp-4]: the call cause only",
     lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, K) + h("8d65fc5dc3"), K: Ksum}), E,
     dict(reason="CALLEE_SUMMARY_UNAVAILABLE", returns=None, cleanup=None, pres="----",
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
               "normal_end_position_causes": [{"normal_end_address": E + 12, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E + 3}]})),
    ("EBP restore: frame lost at an indirect call, lea esp, [ebp+4]: the call cause only", lambda: summ({E: h("558bec" "ffd0" "8d6504" "c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
               "normal_end_position_causes": [{"normal_end_address": E + 8, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 3}]})),
    ("EBP restore control: frame lost without a root cause (usable call that does not keep ebp), mov esp, ebp is the origin",
     lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, G) + h("8be55dc3"), G: h("31edc3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYY-",
          det={"normal_end_position_causes": [{"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 8}]})),
    ("EBP restore control: mov esp, ebp with no frame set up is the origin", lambda: summ({E: h("8be5c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYYY",
          det={"normal_end_position_causes": [{"normal_end_address": E + 2, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E}]})),
    ("EBP restore control: lea esp, [ebp-4] with no frame set up is the origin", lambda: summ({E: h("8d65fcc3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYYY",
          det={"normal_end_position_causes": [{"normal_end_address": E + 3, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E}]})),
    # Q3: esp unknown for an unrelated reason (sub esp, eax), ebp still proven exact: the restore recovers the position
    ("Q3: esp unknown, frame proven: mov esp, ebp restores an exact position, the summary passes",
     lambda: summ({E: h("558bec" "2be0" "8be55dc3")}), E,
     dict(reason=None, returns=True, cleanup=0, pres="YYYY", det={})),
    # Q3: esp already unknown (sub esp, eax) but the frame proof is absent without a recorded cause (the usable call
    # to G does not keep ebp): the leave is an origin. "esp already unknown" alone does not make it propagate.
    # Ruling Q3 of 2026-11-14 (reading c rejected): the restore replaces ESP, so the earlier unknown-ESP origin E+8
    # is NOT listed; the leave E+10 alone (the 3a-1u tool listed both)
    ("Q3: esp already unknown, frame loss unexplained: the leave alone is the origin",
     lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, G) + h("2be0" "c9c3"), G: h("31edc3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYY-",
          det={"normal_end_position_causes": [
              {"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 10}]})),
    # Q4 / reading d (confirmed 2026-11-14): esp unknown since sub esp, eax while the frame stays proven, then the frame
    # is lost at call eax: the restore inherits the call cause only; the sub E+3 is no frame-loss cause
    #   push ebp | mov ebp, esp | sub esp, eax | call eax | mov esp, ebp | pop ebp | ret
    ("Q4 reading d: an earlier ESP cause that did not touch the frame does not follow the restore",
     lambda: summ({E: h("558bec" "2be0" "ffd0" "8be55dc3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 5}],
               "normal_end_position_causes": [{"normal_end_address": E + 10, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 5}]})),
    # Q1 B2 (ruling 2026-11-14): frame lost without a recorded cause at G (usable cleanup, ebp not proven kept), then
    # a causeful call K (Q2: adds its cause): the restore inherits K's cause AND is the origin of UNKNOWN_ESP
    #   push ebp | mov ebp, esp | call G | call K | mov esp, ebp | pop ebp | ret
    ("Q1 B2: unexplained loss then a causeful call: the call cause and the restore as origin",
     lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, G) + rel(b"\xe8", E + 8, K) + h("8be55dc3"), G: h("31edc3"), K: Ksum}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["CALLEE_SUMMARY_UNAVAILABLE", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 16, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E + 8},
                   {"normal_end_address": E + 16, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 13}]})),
    # Q1 B2 / Q3 (the 0x1119640 shape): ebp overwritten (mov ebp, [ebp-4]: UNEXPLAINED), then call eax, then leave
    #   push ebp | mov ebp, esp | mov ebp, [ebp-4] | call eax | leave | ret
    ("Q1 B2: ebp overwritten, then an indirect call, leave: the call cause and the leave as origin",
     lambda: summ({E: h("558bec" "8b6dfc" "ffd0" "c9c3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 6}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 6},
                   {"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 8}]})),
    # Q5 bounded setup (ruling 2026-11-14, the reviewer's fixture): the setup at the bounded position carries the
    # bounded-position cause, origin the aligning instruction, position_state BOUNDED; not UNEXPLAINED, so the
    # restore adds no origin of its own
    #   and esp, -16 | mov ebp, esp | mov esp, ebp | ret
    ("Q5: frame set up at a bounded position, mov esp, ebp: the bounded cause at the alignment",
     lambda: summ({E: h("83e4f0" "8bec" "8be5" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYY-",
          det={"normal_end_position_causes": [{"normal_end_address": E + 7, "normal_end_kind": "RET", "position_state": "BOUNDED",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E}]})),
    # Q5 + B2: one path sets up the frame at the bounded position, the other sets up none (UNEXPLAINED): the restore
    # inherits the bounded cause and is in addition an origin
    #   and esp, -16 | jecxz L | mov ebp, esp | L: mov esp, ebp | ret
    ("Q5 + B2: bounded setup on one path, no setup on the other: bounded cause and the restore as origin",
     lambda: summ({E: h("83e4f0" "e302" "8bec" "8be5" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYY-",
          det={"normal_end_position_causes": [
              {"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "BOUNDED",
               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E},
              {"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 7}]})),
    # a join: one path keeps the frame, the other loses it at an indirect call: the leave inherits the call cause
    #   push ebp | mov ebp, esp | jecxz L | call eax | L: leave | ret
    ("EBP restore: a join inheriting a frame loss, leave: the call cause only", lambda: summ({E: h("558bec" "e302" "ffd0" "c9c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 5}],
               "normal_end_position_causes": [{"normal_end_address": E + 8, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 5}]})),
    # two epilogues: push ebp | mov ebp, esp | call eax | jecxz L | mov esp, ebp | pop ebp | ret | L: the same
    ("EBP restore: two mov esp, ebp epilogues after one indirect call", lambda: summ({E: h("558bec" "ffd0" "e304" "8be55dc3" "8be55dc3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 10, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 3},
                   {"normal_end_address": E + 14, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 3}]})),
    # (reading e, confirmed by ruling Q5 of 2026-11-14) a frame set up while the position is unknown since an indirect call: the frame
    # proof is absent because of that call:  call eax | push ebp | mov ebp, esp | mov esp, ebp | pop ebp | ret
    ("EBP restore (reading): frame set up at a position unknown since an indirect call inherits that call",
     lambda: summ({E: h("ffd0" "558bec" "8be55dc3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
               "normal_end_position_causes": [{"normal_end_address": E + 8, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E}]})),
    # ---- ruling Q2 of 2026-11-14 on the batch 3a-1x paper: a modeled load of ebp through an ESP-derived stack
    # address (pop ebp, mov ebp, [esp + d]) at an unknown position inherits that position's causes; no UNEXPLAINED,
    # so the restore adds no origin of its own. Any other ebp write stays UNEXPLAINED.
    # 1) push ebp | mov ebp, esp | call K (no passing summary) | pop ebp | mov esp, ebp | pop ebp | ret
    ("Q2 (3a-1x): call K, pop ebp at the unknown position, mov esp, ebp: the call cause only",
     lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, K) + h("5d" "8be55dc3"), K: Ksum}), E,
     dict(reason="CALLEE_SUMMARY_UNAVAILABLE", returns=None, cleanup=None, pres="----",
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
               "normal_end_position_causes": [{"normal_end_address": E + 12, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E + 3}]})),
    # 2) push ebp | mov ebp, esp | call eax | pop ebp | mov esp, ebp | pop ebp | ret
    ("Q2 (3a-1x): call eax, pop ebp at the unknown position, mov esp, ebp: the call cause only",
     lambda: summ({E: h("558bec" "ffd0" "5d" "8be55dc3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
               "normal_end_position_causes": [{"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 3}]})),
    # 3) push ebp | mov ebp, esp | call eax | mov ebp, [esp + 4] | mov esp, ebp | pop ebp | ret
    ("Q2 (3a-1x): call eax, mov ebp, [esp+4] at the unknown position, mov esp, ebp: the call cause only",
     lambda: summ({E: h("558bec" "ffd0" "8b6c2404" "8be55dc3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
               "normal_end_position_causes": [{"normal_end_address": E + 12, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 3}]})),
    # 4) control: push ebp | mov ebp, esp | call eax | mov ebp, [eax] (not ESP-derived) | mov esp, ebp | pop ebp | ret
    #    the load replaces the provenance by UNEXPLAINED: the restore E+7 alone is the origin, the call cause is gone
    ("Q2 (3a-1x) control: call eax, mov ebp, [eax]: UNEXPLAINED, the restore alone is the origin",
     lambda: summ({E: h("558bec" "ffd0" "8b28" "8be55dc3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="----",
          det={"normal_end_position_causes": [{"normal_end_address": E + 10, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 7}]})),
    # 5) the mixed-provenance sentence: frame lost unexplained at G (usable cleanup, ebp not kept); one path then
    #    calls eax and pops ebp at the unknown position (LOAD), the other goes straight to the restore (UNEXPLAINED):
    #    B2 at the join: the call cause and the restore as origin
    #    push ebp | mov ebp, esp | call G | jecxz L | call eax | pop ebp | L: mov esp, ebp | pop ebp | ret
    ("Q2 (3a-1x) + B2: load on one path, unexplained on the other: the call cause and the restore as origin",
     lambda: summ({E: h("558bec") + rel(b"\xe8", E + 3, G) + h("e303" "ffd0" "5d" "8be55dc3"), G: h("31edc3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 10}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 16, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 10},
                   {"normal_end_address": E + 16, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 13}]})),
    # Rulings of 2026-11-14 on the step 3b readings (amendment 8), expectations by hand from the text
    # Saved-position restore (amendment 9, ruling 2026-11-14 Q1 A): the reviewer's eight required cases, by hand.
    # S1 mov ebx, esp | and esp, -16 | call K (no usable summary, ebx not kept) | mov esp, ebx | ret
    ("SP1: saved token in ebx lost at a direct callee without usable summary: the call cause only, no bounded cause",
     lambda: summ({E: h("8bdc" "83e4f0") + rel(b"\xe8", E + 5, K) + h("8be3" "c3"), K: Ksum}), E,
     dict(reason="CALLEE_SUMMARY_UNAVAILABLE", returns=None, cleanup=None, pres="----",
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": K,
                                        "target_summary_reason": "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"}],
               "normal_end_position_causes": [{"normal_end_address": E + 12, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E + 5}]})),
    # S2 mov ebx, esp | and esp, -16 | call eax | mov esp, ebx | ret
    ("SP2: saved token in ebx lost at an indirect call: the call cause only",
     lambda: summ({E: h("8bdc" "83e4f0" "ffd0" "8be3" "c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 5}],
               "normal_end_position_causes": [{"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 5}]})),
    # S3 the same with esi: mov esi, esp | and esp, -16 | call eax | mov esp, esi | ret
    ("SP3: saved token in esi (another general register): the call cause only",
     lambda: summ({E: h("8bf4" "83e4f0" "ffd0" "8be6" "c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 5}],
               "normal_end_position_causes": [{"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 5}]})),
    # S4 mov ebx, esp | and esp, -16 | call X (xor ebx, ebx; ret: usable cleanup 0, ebx not kept) | mov esp, ebx | ret
    #   the call carries no root cause, the path held the token: UNEXPLAINED -> the restore is its own origin
    ("SP4: usable-cleanup call without proof of keeping ebx: the restore is its own origin",
     lambda: summ({E: h("8bdc" "83e4f0") + rel(b"\xe8", E + 5, X) + h("8be3" "c3"), X: h("31dbc3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="-YYY",
          det={"normal_end_position_causes": [{"normal_end_address": E + 12, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 10}]})),
    # S5 control, token intact: mov ebx, esp | and esp, -16 | mov esp, ebx | ret -- the exact restore
    ("SP5: token still intact: the exact restore, a proven end",
     lambda: summ({E: h("8bdc" "83e4f0" "8be3" "c3")}), E,
     dict(reason=None, returns=True, cleanup=0, pres="-YYY", det={})),
    # S6 control, never held: call eax | mov esp, ebx | ret -- R1-2: its own origin only
    ("SP6: ebx never held a token: the restore is its own origin (the call cause is dropped)",
     lambda: summ({E: h("ffd0" "8be3" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="----",
          det={"normal_end_position_causes": [{"normal_end_address": E + 4, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 2}]})),
    # S7 control, token made after the alignment: and esp, -16 | mov ebx, esp (bounded: no token) | call eax |
    #   mov esp, ebx | ret -- not a saved-position token: its own origin only
    ("SP7: mov ebx, esp after the alignment is no saved-position token: the restore is its own origin",
     lambda: summ({E: h("83e4f0" "8bdc" "ffd0" "8be3" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="----",
          det={"normal_end_position_causes": [{"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 7}]})),
    # S8 mixed: mov ebx, esp | jecxz L | call eax | jmp M | L: mov ebx, eax | M: mov esp, ebx | ret
    #   one path lost the token at the indirect call, the other overwrote ebx without a token: the call cause and
    #   UNKNOWN_ESP_AT_NORMAL_RETURN at the restore
    ("SP8: mixed paths (token lost with a cause / ebx overwritten): the call cause plus the restore as origin",
     lambda: summ({E: h("8bdc" "e304" "ffd0" "eb02" "8bd8" "8be3" "c3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 4}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 12, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 4},
                   {"normal_end_address": E + 12, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 10}]})),
    # S9 the padding no-op after the loss: mov ebx, esp | and esp, -16 | call eax | lea ebx, [ebx] | mov esp, ebx | ret
    #   lea ebx, [ebx] leaves ebx unchanged: no write of ebx; the restore still inherits the call cause only
    ("SP9: lea ebx, [ebx] after the token loss is no write of ebx: the call cause only",
     lambda: summ({E: h("8bdc" "83e4f0" "ffd0" "8d1b" "8be3" "c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 5}],
               "normal_end_position_causes": [{"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 5}]})),
    # S10 the same no-op while the token is held: mov ebx, esp | and esp, -16 | lea ebx, [ebx] | mov esp, ebx | ret
    ("SP10: lea ebx, [ebx] while the token is held: the exact restore",
     lambda: summ({E: h("8bdc" "83e4f0" "8d1b" "8be3" "c3")}), E,
     dict(reason=None, returns=True, cleanup=0, pres="-YYY", det={})),
    # Saved-position token at calls (amendment 10, ruling 2026-11-15): the reviewer's six fixture groups, by hand from the
    # text. Callees: G = ret (cleanup 0, keeps ebx); H = Hsum (unequal cleanup: no usable cleanup, keeps ebx);
    # X = Xsum (xor ebx, ebx + Hsum: no usable cleanup, ebx not kept); SP4's X (usable cleanup, ebx not kept).
    # TC1 mov ebx, esp | and esp, -16 | call G | mov esp, ebx | ret -- G's preservation summary for ebx is PASS: the token
    #   survives, the restore is exact (before amendment 10 the token ended at the call)
    ("TC1: token kept across a direct callee that keeps ebx: the exact restore, a proven end",
     lambda: summ({E: h("8bdc" "83e4f0") + rel(b"\xe8", E + 5, G) + h("8be3" "c3"), G: h("c3")}), E,
     dict(reason=None, returns=True, cleanup=0, pres="-YYY", det={})),
    # TC2 mov ebx, esp | call H | mov esp, ebx | ret -- H has no usable cleanup (ESP unknown after the call) but keeps
    #   ebx: usable cleanup is not required for the token; the restore recovers the exact entry position
    ("TC2: token kept across a direct callee with unusable cleanup that keeps ebx: the exact restore",
     lambda: summ({E: h("8bdc") + rel(b"\xe8", E + 2, H) + h("8be3" "c3"), H: Hsum}), E,
     dict(reason=None, returns=True, cleanup=0, pres="-YYY", det={})),
    # TC3 mov ebx, esp | call X | mov esp, ebx | ret -- X has no usable cleanup and does not keep ebx: the token ends
    #   with the call's root cause (the usable-cleanup variant is SP4: UNEXPLAINED, the restore its own origin)
    ("TC3: token lost at a direct callee that does not keep ebx (no usable cleanup): the call cause only",
     lambda: summ({E: h("8bdc") + rel(b"\xe8", E + 2, X) + h("8be3" "c3"), X: Xsum}), E,
     dict(reason="CALLEE_SUMMARY_UNAVAILABLE", returns=None, cleanup=None, pres="-YYY",
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": X,
                                        "target_summary_reason": "UNEQUAL_RETURN_CLEANUP"}],
               "normal_end_position_causes": [{"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E + 2}]})),
    # TC4 mov ebx, esp | call G | call eax | mov esp, ebx | ret -- kept across G, lost at the indirect call (SP2 is the
    #   plain indirect case)
    ("TC4: token kept across a keeping callee, then lost at an indirect call: the indirect call cause only",
     lambda: summ({E: h("8bdc") + rel(b"\xe8", E + 2, G) + h("ffd0" "8be3" "c3"), G: h("c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 7}],
               "normal_end_position_causes": [{"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 7}]})),
    # TC5 mixed: mov ebx, esp | jecxz L | call eax | jmp M | L: call G | M: mov esp, ebx | ret
    #   one path lost the token at the indirect call, the other still holds it (a holding path adds no entry): the
    #   restore inherits the call cause only, no UNKNOWN_ESP of its own
    ("TC5: mixed paths (token kept across G / lost at an indirect call): the call cause only",
     lambda: summ({E: h("8bdc" "e304" "ffd0" "eb05") + rel(b"\xe8", E + 8, G) + h("8be3" "c3"), G: h("c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 4}],
               "normal_end_position_causes": [{"normal_end_address": E + 15, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 4}]})),
    # TC6 mixed, both keep: mov ebx, esp | jecxz L | call G | jmp M | L: call H | M: mov esp, ebx | ret
    #   ESP is exact on one path and unknown on the other (unknown at the join), the token is held on both: exact restore
    ("TC6: mixed paths, token kept on both (usable / unusable cleanup): the exact restore",
     lambda: summ({E: h("8bdc" "e307") + rel(b"\xe8", E + 4, G) + h("eb05") + rel(b"\xe8", E + 11, H) + h("8be3" "c3"),
                   G: h("c3"), H: Hsum}), E,
     dict(reason=None, returns=True, cleanup=0, pres="-YYY", det={})),
    # TC7 control: mov ebx, esp | and esp, -16 | mov ebx, ebx | mov esp, ebx | ret -- mov r, r is no write of r
    ("TC7: mov ebx, ebx while the token is held: the exact restore",
     lambda: summ({E: h("8bdc" "83e4f0" "8bdb" "8be3" "c3")}), E,
     dict(reason=None, returns=True, cleanup=0, pres="-YYY", det={})),
    # TC8 control: mov ebx, esp | and esp, -16 | call eax | mov ebx, ebx | mov esp, ebx | ret -- no write after the loss
    ("TC8: mov ebx, ebx after the token loss is no write of ebx: the call cause only",
     lambda: summ({E: h("8bdc" "83e4f0" "ffd0" "8bdb" "8be3" "c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 5}],
               "normal_end_position_causes": [{"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 5}]})),
    # TC9 control: mov ebx, esp | call H | lea ebx, [ebx] | mov esp, ebx | ret -- kept across H, the no-op keeps it too
    ("TC9: lea ebx, [ebx] after a keeping call with unusable cleanup: the exact restore",
     lambda: summ({E: h("8bdc") + rel(b"\xe8", E + 2, H) + h("8d1b" "8be3" "c3"), H: Hsum}), E,
     dict(reason=None, returns=True, cleanup=0, pres="-YYY", det={})),
    # TC10 (Q3): mov ebx, esp | call eax | call H | mov esp, ebx | ret -- after the loss, the later direct call H is
    #   proven to keep ebx: it adds nothing to the token-loss provenance although it has no usable cleanup
    ("TC10: a later call proven to keep ebx adds nothing to a lost token: the indirect call cause only",
     lambda: summ({E: h("8bdc" "ffd0") + rel(b"\xe8", E + 4, H) + h("8be3" "c3"), H: Hsum}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
               "normal_end_position_causes": [{"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 2}]})),
    # TC11 (Q3): mov ebx, esp | call eax | call X | mov esp, ebx | ret -- the later call X carries a root cause and is
    #   not proven to keep ebx: it adds its cause
    ("TC11: a later root-cause call not proven to keep ebx adds its cause to a lost token: both causes",
     lambda: summ({E: h("8bdc" "ffd0") + rel(b"\xe8", E + 4, X) + h("8be3" "c3"), X: Xsum}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["CALLEE_SUMMARY_UNAVAILABLE", "INDIRECT_CALL_UNRESOLVED"],
          det={"unavailable_callees": [{"target_kind": "DIRECT_CALL", "transfer_role": None, "target_entry": X,
                                        "target_summary_reason": "UNEQUAL_RETURN_CLEANUP"}],
               "unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "CALLEE_SUMMARY_UNAVAILABLE", "origin_address_or_null": E + 4},
                   {"normal_end_address": E + 11, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 2}]})),
    # R1-1 (the ruling's own example): call eax | call ebx | ret -- the second call, made at an unknown position, adds
    #   its cause: two INDIRECT_CALL_UNRESOLVED records, one per call
    ("R1-1: a call without usable cleanup at an unknown position adds its cause (two records)",
     lambda: summ({E: h("ffd0" "ffd3" "c3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E},
                                        {"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 2}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 4, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E},
                   {"normal_end_address": E + 4, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 2}]})),
    # R1-2 absolute: call eax | mov esp, eax | ret -- the assignment replaces the lineage: its own origin only
    ("R1-2: mov esp, eax at an unknown position is the sole origin (the call cause is dropped)",
     lambda: summ({E: h("ffd0" "8be0" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="----",
          det={"normal_end_position_causes": [{"normal_end_address": E + 4, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 2}]})),
    # R1-2 relative: call eax | sub esp, eax | ret -- the transformation keeps the call cause and adds its own origin
    ("R1-2: sub esp, eax at an unknown position keeps the call cause and adds its own origin",
     lambda: summ({E: h("ffd0" "2be0" "c3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 4, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E},
                   {"normal_end_address": E + 4, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 2}]})),
    # R2-1: jecxz L1 | and esp, -16 | jmp L2 | L1: call eax | L2: ret -- one bounded + one unknown incoming position
    ("R2-1: a join of a bounded and an unknown position keeps the bounded cause beside the call cause",
     lambda: summ({E: h("e305" "83e4f0" "eb02" "ffd0" "c3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 7}],
               # S3.9 order (amendment 13, Q5): position_state before root_cause, so BOUNDED before UNKNOWN (before
               # amendment 13 this list stood in the tool's old order, root_cause first)
               "normal_end_position_causes": [
                   {"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "BOUNDED",
                    "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 2},
                   {"normal_end_address": E + 9, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 7}]})),
    # R3-1: push ebp | jecxz L1 | mov ebp, esp | jmp L2 | L1: push eax | mov ebp, esp | L2: mov esp, ebp | pop ebp | ret
    #   both paths hold a proven frame, at -4 and -8: the join records the merge cause; the restore inherits it
    ("R3-1: a join of proven frames at differing positions: the restore inherits the merge cause, not UNEXPLAINED",
     lambda: summ({E: h("55" "e304" "8bec" "eb03" "50" "8bec" "8be5" "5d" "c3")}), E,
     dict(reason="DISAGREEING_STACK_POSITION_MERGE", returns=None, cleanup=None, pres="YYY-",
          det={"position_merges": [E + 10],
               "normal_end_position_causes": [{"normal_end_address": E + 13, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "DISAGREEING_STACK_POSITION_MERGE", "origin_address_or_null": E + 10}]})),
    # R4-1 pre-lost frame: push ebp | mov ebp, esp | call eax | call G (cleanup 0, ebp not kept) | mov esp, ebp | pop ebp | ret
    ("R4-1: a usable-cleanup call that does not keep ebp after the frame is already lost adds no UNEXPLAINED",
     lambda: summ({E: h("558bec" "ffd0") + rel(b"\xe8", E + 5, G) + h("8be55dc3"), G: h("31edc3")}), E,
     dict(reason="INDIRECT_CALL_UNRESOLVED", returns=None, cleanup=None, pres="----",
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 3}],
               "normal_end_position_causes": [{"normal_end_address": E + 13, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                                               "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 3}]})),
    # R4-1 still-proven path: push ebp | mov ebp, esp | jecxz L | call eax | L: call G | mov esp, ebp | pop ebp | ret
    #   the path through jecxz still holds the proof at call G: UNEXPLAINED there; B2 at the restore
    ("R4-1: the same call on a path that still holds the proof creates UNEXPLAINED (B2 at the restore)",
     lambda: summ({E: h("558bec" "e302" "ffd0") + rel(b"\xe8", E + 7, G) + h("8be55dc3"), G: h("31edc3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 5}],
               "normal_end_position_causes": [
                   {"normal_end_address": E + 15, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "INDIRECT_CALL_UNRESOLVED", "origin_address_or_null": E + 5},
                   {"normal_end_address": E + 15, "normal_end_kind": "RET", "position_state": "UNKNOWN",
                    "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": E + 12}]})),
    # ---- Ruling step 2 of the step 6 ruling (2026-11-15): text amendment 12, ruled parts only; every expectation
    # derived by hand from the text (S3.5), not from the tool.
    # 5a-2: push ebp | jecxz L1 | jecxz L2 | mov ebp, esp | jmp J | L1: push eax | mov ebp, esp | jmp J |
    #       L2: mov ebp, esp | call eax | J: mov esp, ebp | pop ebp | ret
    #   frames held at -4 and -8 on two paths, the third lost its frame at the indirect call: the join records the merge
    #   although that path already lost proof; the call cause is inherited beside it (two categories: generic reason)
    ("5a-2 (amendment 12): differing held frames beside an already-lost path: the merge cause and the call cause",
     lambda: summ({E: h("55" "e306" "e309" "8bec" "eb09" "50" "8bec" "eb04" "8bec" "ffd0" "8be5" "5d" "c3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["DISAGREEING_STACK_POSITION_MERGE", "INDIRECT_CALL_UNRESOLVED"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E + 16}], "position_merges": [E + 18],
               "normal_end_position_causes": [npc(E + 21, "DISAGREEING_STACK_POSITION_MERGE", E + 18),
                                              npc(E + 21, "INDIRECT_CALL_UNRESOLVED", E + 16)]})),
    # 5c-1 (changed): jecxz L1 | push eax | mov ebx, esp | jmp J | L1: mov ebx, esp | J: mov esp, ebx | ret
    #   the token in ebx held at -4 and at 0: the merge at J enters the token-loss provenance; the restore inherits it
    ("5c-1 (amendment 12): tokens held at two different positions join: the restore inherits the merge cause",
     lambda: summ({E: h("e305" "50" "8bdc" "eb02" "8bdc" "8be3" "c3")}), E,
     dict(reason="DISAGREEING_STACK_POSITION_MERGE", returns=None, cleanup=None, pres="-YYY",
          det={"position_merges": [E + 9], "normal_end_position_causes": [npc(E + 11, "DISAGREEING_STACK_POSITION_MERGE", E + 9)]})),
    # 5a-3: and esp, -16 | sub esp, ebx | ret  -- the bounded cause (origin the mask, BOUNDED) and its own origin
    ("5a-3 (amendment 12): sub esp, ebx at a bounded position: the bounded cause (the mask) and its own origin",
     lambda: summ({E: h("83e4f0" "29dc" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYYY",
          det={"normal_end_position_causes": [npc(E + 5, "UNKNOWN_ESP_AT_NORMAL_RETURN", E, "BOUNDED"),
                                              npc(E + 5, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 3)]})),
    ("5a-3 (amendment 12): and esp, 7 (derived, no approved mask) at a bounded position: both records",
     lambda: summ({E: h("83e4f0" "83e407" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYYY",
          det={"normal_end_position_causes": [npc(E + 6, "UNKNOWN_ESP_AT_NORMAL_RETURN", E, "BOUNDED"),
                                              npc(E + 6, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 3)]})),
    ("5a-3 control: mov esp, eax (independent, R1-2) at a bounded position: only its own origin",
     lambda: summ({E: h("83e4f0" "89c4" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYYY",
          det={"normal_end_position_causes": [npc(E + 5, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 3)]})),
    ("5a-3 control: sub esp, ebx at an exact position: only its own origin",
     lambda: summ({E: h("29dc" "c3")}), E,
     dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="YYYY",
          det={"normal_end_position_causes": [npc(E + 2, "UNKNOWN_ESP_AT_NORMAL_RETURN", E)]})),
    # 5a-4, the ESP-write form table: call eax | <row form> | ret. Independent = only its own origin (E + 2).
    *[(f"5a-4 row {row} (amendment 12): {text} after an indirect call is independent: only its own origin",
       (lambda b=b: summ({E: h("ffd0" + b + "c3")})), E,
       dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres="----",
            det={"normal_end_position_causes": [npc(E + 2 + len(h(b)), "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 2)]}))
      for row, text, b in [("T1", "xchg eax, esp", "87e0"), ("T2", "movzx esp, ax", "0fb7e0"), ("T2", "movsx esp, ax", "0fbfe0"),
                           ("T3", "les esp, [0x401000]", "c42500104000"), ("T4", "66 c9 (16-bit leave)", "66c9"),
                           ("T8", "xor esp, esp", "31e4"), ("T8", "sub esp, esp", "29e4"), ("T8", "and esp, 0", "83e400"),
                           ("T8", "or esp, -1", "83ccff")]],
    ("5a-4 row T5 (amendment 12): cmove esp, eax after an indirect call retains: the call cause and its own origin",
     lambda: summ({E: h("ffd0" "0f44e0" "c3")}), E,
     dict(reason="NORMAL_RETURN_SUMMARY_UNPROVEN", returns=None, cleanup=None, pres="----",
          contrib=["INDIRECT_CALL_UNRESOLVED", "UNKNOWN_ESP_AT_NORMAL_RETURN"],
          det={"unresolved_transfers": [{"transfer_kind": "NEAR_INDIRECT_CALL", "address": E}],
               "normal_end_position_causes": [npc(E + 5, "INDIRECT_CALL_UNRESOLVED", E),
                                              npc(E + 5, "UNKNOWN_ESP_AT_NORMAL_RETURN", E + 2)]})),
]
ok_all = 0
for name, build, f, x in CASES:
    try:
        s = build().get(f); err = None
    except Exception as ex:
        import traceback; s = None; err = f"{type(ex).__name__}: {ex} | " + traceback.format_exc().splitlines()[-3].strip()
    bad = []
    if s is None: bad.append(err)
    else:
        got = {"reason": s["reason"], "returns": s["returns"], "cleanup": s["cleanup"], "pres": pres(s)}
        for k, v in got.items():
            if x[k] not in ("?",) and not (k == "pres" and x[k] is None) and (v != x[k] or type(v) is not type(x[k])): bad.append(f"{k} {v!r} != {x[k]!r}")
        if x.get("det") is not None:
            if (s.get("contributing_reasons") or None) != x.get("contrib"): bad.append(f"contributing {s.get('contributing_reasons')} != {x.get('contrib')}")
            det = {k: v for k, v in s.items() if k not in CORE and k != "contributing_reasons"}
            if set(det) != set(x["det"]): bad.append(f"detail keys {sorted(det)} != {sorted(x['det'])}")
            for k, v in x["det"].items():
                if v != "?" and det.get(k) != v: bad.append(f"{k} {det.get(k)} != {v}")
            for r in det.get("unclassified_transfers", []):
                if r.get("decoder_provider") != "CAPSTONE" or len(r) != 7: bad.append(f"unclassified record {sorted(r)}")
    ok_all += not bad
    print("OK  " if not bad else "FAIL", name, "" if not bad else "| " + "; ".join(map(str, bad)))
    if x.get("det") is None and s is not None:
        print("     (shown, not judged):", {k: v for k, v in s.items() if k != "pres"}, pres(s))
print(f"{ok_all}/{len(CASES)} OK")
sys.exit(0 if ok_all == len(CASES) else 1)
