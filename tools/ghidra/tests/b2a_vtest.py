"""Batch (b2a) test (read-only): the verifier's external non-entry entrypoint rule (from the two indexes) and its
body-range gap rule, on hand-built instruction records. Expected results derived by hand from DRAFT v4 R3f1v.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\b2a_vtest.py"""
# Expectations amended 2026-11-13 after completion step 2 (reviewer's rulings Q6, Q7a, Q7b on the classification fixture
# and its step 2 paper): the status is MAY_RETURN only with a proven end at the exact entry position (a ret behind a call
# without a usable cleanup is UNKNOWN, before True); a reached indirect jmp has the code UNRESOLVED_TERMINAL_TRANSFER
# (before the text "indirect jmp"); a function without a normal-return path has the reason NO_NORMAL_RETURN_PATH (before none).
# Amended 2026-11-14 for step 3b-1 (approved step 3 text, amendment 7): contributing_reasons is always a list, [] when empty
# (S3.2); instruction_kind takes the canonical class (S3.10: NOT_A_CONTROL_TRANSFER, DIRECT_CALL, CONDITIONAL_DIRECT_JUMP
# for the retired OTHER, CALL, CONDITIONAL_JUMP); a reached proven end gives MAY_RETURN whatever C holds (S3.8); a path end
# has the code UNRESOLVED_PATH_END and its fields live in path_ends records, never top level (S3.4 h, S3.9).
import sys, hashlib, copy
src = open(str(__import__("pathlib").Path(__file__).resolve().parent / "r3c_test.py"), encoding="utf-8").read()
exec(src.split("\ndef build(")[0])


def fn(e, body, ins):
    recs = [rec(a, t) for a, t in ins]
    for d in recs:
        if d["m"] == "JMP": d["ft"] = "UNCONDITIONAL_JUMP"
        elif d["m"] in ("JZ", "LOOP", "JECXZ"): d["ft"] = "CONDITIONAL_JUMP"
        elif d["m"] == "CALL": d["ft"] = "UNCONDITIONAL_CALL"
    return V.Fn(e, {"ins": recs, "body": body})


def seq(e, texts): return fn(e, [[e, e + len(texts) - 1]], [(e + k, t) for k, t in enumerate(texts)])
def res(S, f):
    s = S(f); return ("".join("Y" if s["pres"][r] else "-" for r in V.SAVED), s["cleanup"], s["returns"], s.get("reason"))


def index(fns, rows_a, rows_b, **over):
    p = {"target_sha256": "T", "function_list_sha256": hashlib.sha256("\n".join(V.hx(e) for e in sorted(fns)).encode()).hexdigest(),
         "ghidra_release": "x", "processor_language": "x", "compiler_specification": "x", "exporter_or_parser_sha256": "x",
         "schema_version": "r137-index-2"}
    a = dict(p, fields=V.A_REQUIRED + ["e1", "e2"], rows=rows_a)
    b = dict(p, fields=V.B_REQUIRED + ["closure_relevant", "e2"], rows=rows_b, scan_scope="FULL_IMAGE",
             comparison_scope="CLOSURE_RELEVANT_ROWS")
    a.update(over.get("a", {})); b.update(over.get("b", {}))
    return a, b


def ext(fns, rows_a, rows_b=(), **over):
    a, b = index(fns, list(rows_a), list(rows_b), **over)
    try: return V.external_entrypoints(a, b, fns, "T")[0]
    except SystemExit as e: return "STOP: " + str(e)


def stops(x, word): return isinstance(x, str) and x.startswith("STOP") and word in x


F, G, H = 0x2000, 0x3000, 0x4000
T = []
# ----------------------------------------------------------------------------------------------- index -> records
base = {F: seq(F, ["MOV EAX, EBX", "RET", "MOV EAX, EBX", "RET"]), G: seq(G, ["JMP 0x2002"])}
row = [F, 0x2002, G, G, "DIRECT_JUMP", False, False, True]
r = ext(base, [row])
T += [("direct jump from another body into an entry-unreached fragment: one record, IN_ANOTHER_FUNCTION_BODY",
       r == {F: [{"entry_kind": "DIRECT_JUMP", "address": 0x2002, "source_address": G, "source_function": G,
                  "source_body_status": "IN_ANOTHER_FUNCTION_BODY", "source_location_context": "OTHER_FUNCTION_BODY"}]})]
only = {F: base[F]}
r = ext(only, [[F, 0x2001, None, 0x2800, "CONDITIONAL_DIRECT_JUMP", False, False, True]])
T += [("source in no function body: record with OUTSIDE_ANY_FUNCTION_BODY",
       isinstance(r, dict) and r[F][0]["source_body_status"] == "OUTSIDE_ANY_FUNCTION_BODY" and r[F][0]["source_function"] is None and r[F][0]["source_location_context"] == "OTHER_OUT_OF_BODY")]
gapf = {F: fn(F, [[F, F + 1], [F + 0x10, F + 0x11]], [(F, "JMP 0x2010"), (F + 1, "RET"), (F + 0x10, "MOV EAX, EBX"), (F + 0x11, "RET")])}
r = ext(gapf, [[F, F + 0x10, F, F, "DIRECT_JUMP", True, False, True], [F, F + 0x11, None, F + 8, "DIRECT_JUMP", False, False, True]])
T += [("source in a gap between the target function's own body ranges: context BETWEEN_TARGET_FUNCTION_BODY_RANGES",
       isinstance(r, dict) and len(r[F]) == 1 and r[F][0]["source_body_status"] == "OUTSIDE_ANY_FUNCTION_BODY"
       and r[F][0]["source_location_context"] == "BETWEEN_TARGET_FUNCTION_BODY_RANGES")]
T += [("target at the declared entry: no record", ext(only, [[F, F, None, 0x2800, "DIRECT_CALL", False, True, True]]) == {})]
selfj = {F: seq(F, ["JZ 0x2002", "RET", "RET"])}
T += [("source and target in the same body: no record",
       ext(selfj, [[F, 0x2002, F, F, "CONDITIONAL_DIRECT_JUMP", True, False, True]]) == {})]
r = ext(only, [], [[0x5000, 0x2002, 0x6000, F, True, False, "CONTINUATION_PARSED", "", True, True]])
T += [("catch continuation into an interior address: one record",
       isinstance(r, dict) and [x["entry_kind"] for x in r[F]] == ["CATCH_CONTINUATION"] and r[F][0]["handler_address"] == 0x5000)]
T += [("catch continuation at a declared entry: no record",
       ext(only, [], [[0x5000, F, 0x6000, F, True, True, "CONTINUATION_PARSED", "", True, True]]) == {})]
T += [("catch continuation outside every body: no record",
       ext(only, [], [[0x5000, 0x7000, 0x6000, None, False, False, "CONTINUATION_PARSED", "", False, True]]) == {})]
T += [("handler without a continuation: no record",
       ext(only, [], [[0x5000, None, 0x6000, None, False, False, "NO_CONTINUATION", "", False, False]]) == {})]
T += [("row whose inside flag contradicts the dump's body: stop",
       stops(ext(only, [[F, 0x2010, None, 0x2800, "DIRECT_JUMP", False, False, True]]), "disagrees"))]
T += [("row whose source is another instruction in the dump: stop",
       stops(ext(base, [[F, 0x2001, G, G, "DIRECT_JUMP", False, False, True]]), "not that direct transfer"))]
T += [("a transfer the dump shows but index A lacks: stop", stops(ext(base, []), "lacks the dump's transfer"))]
T += [("unknown schema version: stop", stops(ext(base, [row], a={"schema_version": "r137-index-1"}), "schema"))]
T += [("index of another function list: stop", stops(ext(base, [row], a={"function_list_sha256": "0"}), "function list"))]
T += [("index B without scope fields: stop", stops(ext(base, [row], b={"scan_scope": None}), "scope"))]
T += [("unknown transfer kind: stop", stops(ext(only, [[F, 0x2001, None, 0x2800, "CONDITIONAL_JUMP", False, False, True]]), "kind"))]

# ----------------------------------------------------------------------------------------------- summaries
R1 = [{"entry_kind": "DIRECT_JUMP", "address": 0x2002, "source_address": G, "source_function": G,
       "source_body_status": "IN_ANOTHER_FUNCTION_BODY"}]
S = V.Summaries(dict(base), set(base))
T += [("control: without the indexes the function passes", res(S, F) == ("YYYY", 0, True, None))]
S = V.Summaries(dict(base), set(base), {F: R1})
s = S(F)
T += [("external entry: no pass, returns kept (a normal return is proven), primary reason, no contributing reason",
       res(S, F) == ("----", None, True, "EXTERNAL_NON_ENTRY_ENTRYPOINT") and s["contributing_reasons"] == []
       and s["external_entrypoints"] == R1)]
fns = {F: seq(F, ["INT3", "RET"])}
S = V.Summaries(fns, set(fns), {F: [dict(R1[0], address=0x2001)]})
T += [("entry path independently proven non-returning: status stays, reason external",
       res(S, F) == ("----", None, False, "EXTERNAL_NON_ENTRY_ENTRYPOINT"))]
fns = {F: seq(F, ["CALL 0x3000", "RET"]), G: seq(G, ["CALL 0x2000", "RET"])}
S = V.Summaries(fns, set(fns), {F: [dict(R1[0], address=0x2001)]})
T += [("summary-cycle member with an external entry: external primary, SUMMARY_CYCLE contributing, returns unknown",
       res(S, F) == ("----", None, None, "EXTERNAL_NON_ENTRY_ENTRYPOINT") and S(F)["contributing_reasons"] == ["SUMMARY_CYCLE"]
       and res(S, G)[3] == "SUMMARY_CYCLE")]
fns = {F: base[F], H: seq(H, ["CALL 0x2000", "RET"])}
S = V.Summaries(fns, set(fns), {F: R1})
T += [("caller of an external-entry function: not pruned, no cleanup, no preservation",
       res(S, H)[:3] == ("----", None, None) and H not in S.nr and F not in S.nr)]
fns = {F: seq(F, ["JMP EAX", "RET"])}
S = V.Summaries(fns, set(fns), {F: [dict(R1[0], address=0x2001)]})
T += [("external entry beside an indirect jmp: external primary, the other cause contributing",
       res(S, F) == ("----", None, None, "EXTERNAL_NON_ENTRY_ENTRYPOINT") and S(F)["contributing_reasons"] == ["UNRESOLVED_TERMINAL_TRANSFER"])]

# ----------------------------------------------------------------------------------------------- body-range gap
GAP = "UNRESOLVED_FALLTHROUGH_GAP"; END = "UNRESOLVED_PATH_END"
two = [[0x1000, 0x1000], [0x1010, 0x1010]]
fns = {0x1000: fn(0x1000, two, [(0x1000, "MOV EAX, EBX"), (0x1010, "RET")])}
S = V.Summaries(fns, set(fns))
T += [("ordinary instruction before a gap: gap, both summaries fail, returns unknown",
       res(S, 0x1000) == ("----", None, None, GAP) and S(0x1000)["fallthrough_gaps"] ==
       [{"address": 0x1000, "fallthrough_address": 0x1001, "next_body_instruction": 0x1010, "instruction_kind": "NOT_A_CONTROL_TRANSFER"}])]
fns = {0x1000: fn(0x1000, two, [(0x1000, "CALL 0x3000"), (0x1010, "RET")]), G: seq(G, ["RET"])}
S = V.Summaries(fns, set(fns))
T += [("call to a returning callee before a gap: gap, kind CALL",
       res(S, 0x1000) == ("----", None, None, GAP) and S(0x1000)["fallthrough_gaps"][0]["instruction_kind"] == "DIRECT_CALL")]
fns = {0x1000: fn(0x1000, two, [(0x1000, "CALL 0x3000"), (0x1010, "RET")]), G: seq(G, ["INT3"])}
S = V.Summaries(fns, set(fns))
T += [("call to a callee proven non-returning before a gap: no gap failure, the caller is proven non-returning",
       res(S, 0x1000) == ("----", None, False, "NO_NORMAL_RETURN_PATH") and "fallthrough_gaps" not in S(0x1000))]
fns = {0x1000: fn(0x1000, two, [(0x1000, "JZ 0x1010"), (0x1010, "RET")])}
S = V.Summaries(fns, set(fns))
T += [("conditional jump with an inside target before a gap: gap, kind CONDITIONAL_DIRECT_JUMP, MAY_RETURN (the target ret is a proven end)",
       res(S, 0x1000) == ("----", None, True, GAP) and S(0x1000)["fallthrough_gaps"][0]["instruction_kind"] == "CONDITIONAL_DIRECT_JUMP")]
fns = {0x1000: fn(0x1000, [[0x1000, 0x1001], [0x1010, 0x1010]], [(0x1000, "RET"), (0x1001, "MOV EAX, EBX"), (0x1010, "RET")])}
S = V.Summaries(fns, set(fns))
T += [("gap not reachable from the entry: no effect", res(S, 0x1000) == ("YYYY", 0, True, None))]
fns = {0x1000: fn(0x1000, two, [(0x1000, "JMP 0x1010"), (0x1010, "RET")])}
S = V.Summaries(fns, set(fns))
T += [("jmp before a gap: no gap", res(S, 0x1000) == ("YYYY", 0, True, None))]
fns = {0x1000: fn(0x1000, [[0x1000, 0x1001], [0x1010, 0x1010]], [(0x1000, "JZ 0x1010"), (0x1001, "INT3"), (0x1010, "RET")])}
S = V.Summaries(fns, set(fns))
T += [("trap before a gap: no gap", res(S, 0x1000) == ("YYYY", 0, True, None))]
fns = {0x1000: seq(0x1000, ["MOV EAX, EBX"])}
S = V.Summaries(fns, set(fns))
T += [("fall-through at the final end of the body: path end, not a gap",
       res(S, 0x1000) == ("----", None, None, END) and "fallthrough_gaps" not in S(0x1000)
       and S(0x1000)["path_ends"] == [{"address": 0x1000, "architectural_fallthrough_address": 0x1001}])]
fns = {0x1000: fn(0x1000, [[0x1000, 0x1001]], [(0x1000, "JZ 0x1000")])}
S = V.Summaries(fns, set(fns))
T += [("conditional jump at the final end of the body: path end", res(S, 0x1000) == ("----", None, None, END))]
fns = {0x1000: fn(0x1000, [[0x1000, 0x1005]], [(0x1000, "MOV EAX, EBX"), (0x1004, "RET")])}
S = V.Summaries(fns, set(fns))
T += [("fall-through address undecoded inside the same range: path end, not a gap, with the B2B-2 detail", res(S, 0x1000) == ("----", None, None, END)
       and S(0x1000)["path_ends"] == [{"address": 0x1000, "architectural_fallthrough_address": 0x1001,
                                        "missing_fallthrough_kind": "UNDECODED_BYTES_WITHIN_BODY_RANGE"}]
       and "missing_fallthrough_kind" not in S(0x1000) and "architectural_fallthrough_address" not in S(0x1000))]
fns = {0x1000: seq(0x1000, ["MOV EAX, EBX"])}; S = V.Summaries(fns, set(fns))
T += [("fall-through at the final end of the body: no such detail", "missing_fallthrough_kind" not in S(0x1000)["path_ends"][0])]
fns = {0x1000: fn(0x1000, two, [(0x1000, "MOV EAX, EBX"), (0x1010, "RET")])}
S = V.Summaries(fns, set(fns), {0x1000: [dict(R1[0], address=0x1010)]})
s = S(0x1000)
T += [("gap beside an external entry: external primary, the gap contributing with its detail",
       res(S, 0x1000) == ("----", None, None, "EXTERNAL_NON_ENTRY_ENTRYPOINT") and s["contributing_reasons"] == [GAP]
       and len(s["fallthrough_gaps"]) == 1)]
fns = {0x1000: fn(0x1000, two, [(0x1000, "MOV EAX, EBX"), (0x1010, "RET")]), H: seq(H, ["CALL 0x1000", "RET"])}
S = V.Summaries(fns, set(fns))
T += [("caller of a function with a gap: not pruned", res(S, H)[2] is None and not S.nr)]

bad = 0
for name, ok in T: bad += not ok; print(("OK   " if ok else "FAIL ") + name)
print(f"{len(T) - bad}/{len(T)} OK"); sys.exit(1 if bad else 0)
