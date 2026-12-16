"""Stage 4 fixture (read-only; reviewer's decision 2026-11-13, option A): out-of-body direct-transfer sources in the
tool (desc_flow.add_oob_starts, external_entrypoints, Summaries). Hand-assembled bytes; the start list is written as an
export file and loaded through add_oob_starts. Expected results derived by hand from DRAFT v4 R3f1w.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\oob_test.py"""
import sys, os, json, struct, tempfile
src = open(str(__import__("pathlib").Path(__file__).resolve().parent / "extentry_test.py"), encoding="utf-8").read()
sys.argv = sys.argv[:1]
exec(src.split("\nRET = ")[0])
RET = b"\xc3"; RET8 = b"\xc2\x08\x00"; PUSHB = b"\x53"; POPB = b"\x5b"
E, C, G = BASE + 0x1100, BASE + 0x2000, BASE + 0x3000
FN = [PUSHB, POPB, RET8]
TMP = tempfile.mkdtemp(prefix="oob_test_")


def build(funcs, loose=None, data=None):
    """funcs: {entry: [(range start, program)]}; loose: {address: program} bytes outside every body."""
    img = bytearray(0x10000); body = {}
    for e, ranges in funcs.items():
        body[e] = []
        for at, prog in ranges:
            b = asm(at, prog); img[at - BASE:at - BASE + len(b)] = b; body[e].append((at, at + len(b) - 1))
    for at, prog in (loose or {}).items():
        b = asm(at, prog); img[at - BASE:at - BASE + len(b)] = b
    for a, v in (data or {}).items(): img[a - BASE:a - BASE + 4] = struct.pack("<I", v)
    return {"img": img, "B": BASE, "body": body}


def export(ctx, starts, **over):
    x = {"target_sha256": "T", "function_list_sha256": F.function_list_sha256(ctx["body"]), "ghidra_release": "g",
         "processor_language": "l", "compiler_specification": "c", "exporter_sha256": "e",
         "schema_version": "r137-oob-starts-1", "instruction_start_count": len(starts), "instruction_start": list(starts)}
    x.update(over); x = {k: v for k, v in x.items() if v is not None}
    p = os.path.join(TMP, f"x{len(os.listdir(TMP))}.json"); json.dump(x, open(p, "w")); return p


def run(funcs, loose=None, starts=(), data=None, **over):
    ctx = build(funcs, loose, data)
    try: F.add_oob_starts(ctx, export(ctx, starts, **over), "T")
    except SystemExit as e: return "STOP: " + str(e), None
    try: return ctx, F.Summaries(ctx, set(ctx["body"]))
    except SystemExit as e: return "STOP: " + str(e), None


def recs(S, f): return [(r["entry_kind"], r["address"], r["source_address"], r["source_function"], r["source_body_status"],
                        r["source_location_context"]) for r in S.get(f).get("external_entrypoints", [])]
def stop(r, word): return isinstance(r[0], str) and word in r[0]


OUT, GAPC, OOB = "OUTSIDE_ANY_FUNCTION_BODY", "BETWEEN_TARGET_FUNCTION_BODY_RANGES", "OTHER_OUT_OF_BODY"
PASS = ("YYYY", 8, True, None); NOPASS = ("----", None, True, X)
T = []
ctx, S = run({E: [(E, FN)]}, {G: [("jmp", E + 1)]}, [G])
T.append(("out-of-body jmp to an interior instruction: rule, record with status and context",
          res(S, E) == NOPASS and recs(S, E) == [("DIRECT_JUMP", E + 1, G, None, OUT, OOB)]))
T.append(("  counts", S.oob_counts == {"out_of_body_starts": 1, "direct_transfers": 1, "into_nonentry_body": 1,
                                      "context_" + OOB: 1, "functions_with_an_out_of_body_source": 1}))
ctx, S = run({E: [(E, FN)]}, {G: [("jmp", E)]}, [G])
T.append(("control: the same transfer to the declared entry does not trigger the rule",
          res(S, E) == PASS and S.external == {} and S.oob_counts["target_at_declared_entry"] == 1))
ctx, S = run({E: [(E, FN)]}, {G: [RET]}, [G], data={BASE + 0x8000: E + 1})
T.append(("control: a stored address alone (and an out-of-body ret) does not trigger the rule",
          res(S, E) == PASS and S.external == {} and S.oob_counts["out_of_body_starts"] == 1))
ctx, S = run({E: [(E, FN), (E + 0x20, [RET])]}, {E + 0x10: [("jmp", E + 1)]}, [E + 0x10])
T.append(("source in a gap between the target function's body ranges: context BETWEEN_TARGET_FUNCTION_BODY_RANGES",
          res(S, E) == NOPASS and recs(S, E) == [("DIRECT_JUMP", E + 1, E + 0x10, None, OUT, GAPC)]))
ctx, S = run({E: [(E, FN)]}, {G: [("call", E + 1), RET]}, [G, G + 5])
T.append(("out-of-body call into the body", recs(S, E) == [("DIRECT_CALL", E + 1, G, None, OUT, OOB)]))
ctx, S = run({E: [(E, FN)]}, {G: [("jz", E + 2), RET]}, [G, G + 6])
T.append(("out-of-body conditional jump into the body", recs(S, E) == [("CONDITIONAL_DIRECT_JUMP", E + 2, G, None, OUT, OOB)]))
ctx, S = run({E: [(E, FN)]}, {G: [b"\xe2\x00"]}, [G])            # loop $+2 -> G+2, outside every body
T.append(("out-of-body transfer to an address outside every body: nothing",
          res(S, E) == PASS and S.oob_counts.get("target_outside_every_body") == 1))
ctx, S = run({E: [(E, FN)]}, {G: [("jmp", E + 1)]}, [])
T.append(("bytes that are not in the start list are not a source (the list is the population); evaluated, 0 starts",
          res(S, E) == PASS and S.oob_counts == {"out_of_body_starts": 0, "functions_with_an_out_of_body_source": 0}))
c2 = build({E: [(E, FN)]}, {G: [("jmp", E + 1)]}); S2 = F.Summaries(c2, set(c2["body"]))
T.append(("no start list supplied: not evaluated (oob_counts None), which the callers refuse", S2.oob_counts is None and res(S2, E) == PASS))
ctx, S = run({E: [(E, FN)], C: [(C, [("jmp", E + 1)])]}, {G: [("jmp", E + 2)]}, [G])
T.append(("in-body and out-of-body sources together: both records, each with its status",
          recs(S, E) == [("DIRECT_JUMP", E + 1, C, C, "IN_ANOTHER_FUNCTION_BODY", "OTHER_FUNCTION_BODY"),
                         ("DIRECT_JUMP", E + 2, G, None, OUT, OOB)]))
ctx, S = run({E: [(E, [b"\xff\xe0", RET])]}, {G: [("jmp", E + 2)]}, [G])       # E: jmp eax; ret
T.append(("beside another cause: external entry primary, the other cause contributing",
          S.get(E)["reason"] == X and S.get(E).get("contributing_reasons")))
# ---- fail closed
base = ({E: [(E, FN)]}, {G: [("jmp", E + 1)]})
def refuses(path_or_kwargs, word, starts=(G,)):
    r = run(*base, starts, **path_or_kwargs); return stop(r, word)
def missing_file():
    c = build(*base)
    try: F.add_oob_starts(c, os.path.join(TMP, "none.json"), "T")
    except SystemExit as e: return "unreadable" in str(e)
    return False
T.append(("missing export file: stop", missing_file()))
T.append(("missing provenance field: stop", refuses({"ghidra_release": None}, "malformed")))
T.append(("missing count: stop", refuses({"instruction_start_count": None}, "malformed")))
T.append(("unknown schema: stop", refuses({"schema_version": "r137-oob-starts-0"}, "schema")))
T.append(("another target: stop", refuses({"target_sha256": "U"}, "another target")))
T.append(("another function list: stop", refuses({"function_list_sha256": "0" * 64}, "another function list")))
T.append(("count differs: stop", refuses({"instruction_start_count": 2}, "count differs")))
T.append(("unsorted starts: stop", refuses({}, "unsorted or duplicate", starts=(G + 5, G))))
T.append(("duplicate starts: stop", refuses({}, "unsorted or duplicate", starts=(G, G))))
T.append(("a start inside a function body: stop", refuses({}, "inside a function body", starts=(E + 1,))))
T.append(("a start the tool cannot decode (outside the image): stop", refuses({}, "does not decode", starts=(BASE + 0x20000,))))
T.append(("a non-integer start: stop", refuses({"instruction_start": ["0x403000"], "instruction_start_count": 1}, "malformed")))

bad = 0
for name, ok in T: bad += not ok; print(("OK   " if ok else "FAIL ") + name)
print(f"{len(T) - bad}/{len(T)} OK"); sys.exit(1 if bad else 0)
