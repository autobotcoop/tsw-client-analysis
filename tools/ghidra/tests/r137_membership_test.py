"""r137_validation.py (5c-1c) part 2: membership() joins r137_strata, r137_d10 and r137_negthis per record and turns
every undecided case into a stop; dump_checks() stops on a dump from another executable or project state;
lists_for_record() sums the reading lists. Functions are byte-encoded (desc_flow decoding for the tool side) with
hand-written dumps in Ghidra's form (r137_d10_dump / r137_negthis_dump). Expected results by hand.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_membership_test.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D, r137_validation as V, r137_d10_dump as DD
B, G = 0x1000, 0x1100
THIS = "reads ecx before writing it in the entry block (this at entry)"


def ctx_of(code):
    img = bytearray(code) + bytearray(b"\xcc" * (G - B - len(code))) + bytearray(b"\xc3")
    return {"img": img, "B": B, "body": {B: [(B, B + len(code) - 1)], G: [(G, G)]}}


def env(code):
    ctx = ctx_of(code); S = D.Summaries(ctx, [B, G])
    return (lambda f: D.decode(ctx, f)), S, (lambda a, n: bytes(ctx["img"][a - B:a - B + n]))


# mov eax, [ecx-4] ; ret  -- Ghidra form
ACC = [B, 3, "8b41fc", "MOV", ["EAX", "dword ptr [ECX + -0x4]"], ["ECX"], ["EAX"], "FALL_THROUGH", B + 3]
RET = [B + 3, 1, "c3", "RET", [], ["ESP"], ["ESP"], "TERMINATOR", None]
D10F = {"e": B, "body": [[B, B + 3]], "n_ins": 2, "run": [ACC, RET], "run_end": "no_fallthrough", "xfer": [[B + 3, "RET", [], "TERMINATOR", []]]}
NEGF = {"e": B, "body": [[B, B + 3]], "ins": [ACC + [[]], RET + [[]]]}
# fstcw [ecx-4] (9b d9 79 fc) ; ret -- Ghidra decodes one FSTCW instruction
FST = [B, 4, "9bd979fc", "FSTCW", ["word ptr [ECX + -0x4]"], ["ECX"], [], "FALL_THROUGH", B + 4]
RET4 = [B + 4, 1, "c3", "RET", [], ["ESP"], ["ESP"], "TERMINATOR", None]
D10S = {"e": B, "body": [[B, B + 4]], "n_ins": 2, "run": [FST, RET4], "run_end": "no_fallthrough", "xfer": [[B + 4, "RET", [], "TERMINATOR", []]]}
NEGS = {"e": B, "body": [[B, B + 4]], "ins": [FST + [[]], RET4 + [[]]]}


def rec(this=True):
    return {"function": f"{B:#x}", "signature": {"this_at_entry": this, "live_in": {}, "stack_arg_slots": 0, "rets": [""]},
            "facts": [{"n": 1, "kind": "signature", "text": THIS, "addresses": [f"{B:#x}"]}] if this else []}


T = []
dec, S, raw = env(bytes.fromhex("8b41fcc3"))
m, x, st = V.membership({B: rec()}, dec, S, raw, {B: D10F}, {B: NEGF})
T.append(("clean record: no stop", st == []))
T.append(("D10 positive control from r137_d10", m.get("d10_positive_control") == {B}))
T.append(("Q9 unproven control from r137_negthis (no negative-this fact)", m.get("negative_this_control_unproven") == {B}))
T.append(("per-function Q9 candidates kept for the draw record", list(x["negthis"]) == [f"{B:#x}"]))
m, x, st = V.membership({B: rec(this=False)}, dec, S, raw, {B: D10F}, {B: NEGF})
T.append(("record says no this at entry, the scan says this: Q7 blocking finding is a stop",
          len(st) == 1 and st[0]["source"].startswith("r137_d10 (Q7") and not m.get("d10_positive_control")))
r2 = dict(rec(this=False), this_fields={"0x8": "r"})
m, x, st = V.membership({B: r2}, dec, S, raw, {B: D10F}, {B: NEGF})
T.append(("a record stopped by Q7 keeps none of its record strata (`this`)", len(st) == 1 and not m.get("this")))
# add ecx, 4 ; ret: this at entry by a read-modify-write of ecx (r21) -- the literal flag stays out of the strata
dec3, S3, raw3 = env(bytes.fromhex("83c104c3"))
ADD = [B, 3, "83c104", "ADD", ["ECX", "0x4"], ["ECX"], ["ECX", "CF", "OF", "SF", "ZF", "AF", "PF"], "FALL_THROUGH", B + 3]
D10A = dict(D10F, run=[ADD, RET]); NEGA = dict(NEGF, ins=[ADD + [[]], RET + [[]]])
m, x, st = V.membership({B: rec()}, dec3, S3, raw3, {B: D10A}, {B: NEGA})
T.append(("this_by_rmw_ecx member; the flag _rmw_literal goes to the list, not to the strata",
          st == [] and m.get("this_by_rmw_ecx") == {B} and "_rmw_literal" not in m and x["d10_rmw_literal"] == [B]))
m, x, st = V.membership({B: rec()}, dec, S, raw, {}, {B: NEGF})
T.append(("function missing from the D10 dump: stop", len(st) == 1 and st[0]["source"] == "r137_d10_dump"))
m, x, st = V.membership({B: rec()}, dec, S, raw, {B: D10F}, {})
T.append(("this-at-entry record missing from the negative-this dump: stop", len(st) == 1 and st[0]["source"] == "r137_negthis_dump"))
m, x, st = V.membership({B: {"function": f"{B:#x}", "undescribable": "x"}}, dec, S, raw, {}, {})
T.append(("undescribable record: no stratum, no stop", st == [] and not any(m.values())))
dec2, S2, raw2 = env(bytes.fromhex("9bd979fcc3"))
r3 = dict(rec(), this_fields={"0x8": "r"})
m, x, st = V.membership({B: r3}, dec2, S2, raw2, {B: D10S}, {B: NEGS})
T.append(("r137_negthis StopList (S3.12 form, r28) is a stop", len(st) == 1 and st[0]["source"] == "r137_negthis (StopList)"))
T.append(("a record stopped by r137_negthis adds no membership (not `this`, not the D10 control)", not any(m.values())))
fl = {B: [(B, B + 3)]}
good = {"exe_sha256": V.S.LOCKED_SHA256, "function_list_sha256": DD.function_list_sha256(fl)}
T.append(("dumps from the export's state: no stop", V.dump_checks(fl, [("d10", good), ("neg", good)]) == []))
T.append(("dump with another function list: stop", len(V.dump_checks(fl, [("d10", dict(good, function_list_sha256="0" * 64))])) == 1))
T.append(("dump of another executable: stop", len(V.dump_checks(fl, [("d10", dict(good, exe_sha256="0" * 64))])) == 1))
ADDF = {"mnemonic": "ADD", "ecx_position": 0, "operands": 2, "outside_examples": False}
lst = V.lists_for_record({"this_by_rmw_ecx": {1, 2}}, {"d10_rmw_literal": [1, 2, 3], "rmw_forms": {1: ADDF, 2: ADDF}, "negthis": {
    "0x1": {"dropped": [{"a": 5}], "hint_excluded": [], "candidates": []},
    "0x2": {"dropped": [], "hint_excluded": [{"a": 7}], "candidates": []}}})
T.append(("reading lists: r21 pools, r30 forms, r23, r27 (the r26 sums are gone, B-2b)",
          lst == {"r21_pools": {"this_by_rmw_ecx": 2, "rmw_literal": 3},
                  "r30_forms": {"pool": 2, "by_mnemonic": {"ADD": 2}, "by_form": {"ADD/ecx@0/2ops": 2}},
                  "r23_dropped": {"0x1": [{"a": 5}]},
                  "r27_hint_excluded": {"0x2": [{"a": 7}]}, "s1_seg_excluded": {}, "q_a1_r29": {}, "r34_pruned_edges": {}}))
# batch A-2, Fable's case table (ruling Q-A1 line 37; P1)
T.append(("Q-A1: a record with one candidate_3c access is marked", V.q_a1_marked({"r29": {"excluded_3b": [], "candidate_3c": [5]}})))
T.append(("P1: a record with only an excluded_3b access is marked", V.q_a1_marked({"r29": {"excluded_3b": [5], "candidate_3c": []}})))
T.append(("P1: a record with neither is not marked", not V.q_a1_marked({"r29": {"excluded_3b": [], "candidate_3c": []}})
          and not V.q_a1_marked(None)))
# batch B-2a, Fable's CASE TABLE r30, draw-record cases (ruling line 49; DRAFT 0db44f26 lines 2446-2447)
fm = lambda mn, pos=0, n=2: {"mnemonic": mn, "ecx_position": pos, "operands": n, "outside_examples": mn not in V.D10.ORIGINAL_EXAMPLES}
pool_x = {"d10_rmw_literal": [], "negthis": {}, "rmw_forms": {1: fm("ADD"), 2: fm("ADD"), 3: fm("BSWAP", 0, 1)}}
c30 = V.r30_counts({"this_by_rmw_ecx": {1, 2, 3}}, pool_x)
T.append(("r30: pool of 2 add ecx + 1 bswap ecx: counts per mnemonic and per form, sum = pool size",
          c30 == {"pool": 3, "by_mnemonic": {"ADD": 2, "BSWAP": 1}, "by_form": {"ADD/ecx@0/2ops": 2, "BSWAP/ecx@0/1ops": 1}}))
try:
    V.r30_counts({"this_by_rmw_ecx": {1, 4}}, pool_x); missing_stops = False
except ValueError:
    missing_stops = True
T.append(("r30: a pool member without a recorded form is an error, not a silent count", missing_stops))
outside = {10: fm("BSWAP", 0, 1), 11: fm("SHLD", 0, 3), 12: fm("SHRD", 0, 3)}
inside = {20: fm("ADD"), 21: fm("IMUL"), 22: fm("CMPXCHG")}
xf = {"rmw_forms": {**outside, **inside}}
T.append(("r30: drawn bswap / shld / shrd ecx records are flagged in the draw record",
          V.r30_flagged({10, 11, 12, 20, 21, 22}, xf) == ["0xa", "0xb", "0xc"]))
T.append(("r30: drawn bswap / shld / shrd ecx records carry the flag line in the sheet",
          all(V.r30_sheet_mark(v).startswith("- **[r30:") for v in outside.values())))
T.append(("r30: drawn add / imul / cmpxchg ecx records are not flagged (record and sheet)",
          V.r30_flagged({20, 21, 22}, xf) == [] and all(V.r30_sheet_mark(v) == "" for v in inside.values())))
T.append(("r30: a drawn record without a qualifying form is not flagged", V.r30_flagged({99}, xf) == [] and V.r30_sheet_mark(None) == ""))
# end to end: bswap ecx ; ret -- membership records the form from the D10 dump (Ghidra form)
decb, Sb, rawb = env(bytes.fromhex("0fc9c3"))
BSW = [B, 2, "0fc9", "BSWAP", ["ECX"], ["ECX"], ["ECX"], "FALL_THROUGH", B + 2]
RET2 = [B + 2, 1, "c3", "RET", [], ["ESP"], ["ESP"], "TERMINATOR", None]
D10B = {"e": B, "body": [[B, B + 2]], "n_ins": 2, "run": [BSW, RET2], "run_end": "no_fallthrough", "xfer": [[B + 2, "RET", [], "TERMINATOR", []]]}
NEGB = {"e": B, "body": [[B, B + 2]], "ins": [BSW + [[]], RET2 + [[]]]}
m, x, st = V.membership({B: rec()}, decb, Sb, rawb, {B: D10B}, {B: NEGB})
T.append(("r30 end to end: bswap ecx is this_by_rmw_ecx and its form (BSWAP, ecx@0, 1 operand, outside) is recorded",
          st == [] and m.get("this_by_rmw_ecx") == {B} and x["rmw_forms"].get(B) == fm("BSWAP", 0, 1)))
# batch B-2b, Fable's CASE TABLE r31 / r32 / P2, draw record / sheet cases (P2 line 201; they replace the r26 cases)
U, C_, A_ = "negative_this_control_unproven", "negative_this_control_clobbered", "negative_this_control_adjusted"
cand = lambda a, base, reasons, on, since: {"a": a, "base": base, "disp": -4, "reasons": reasons, "derived": True,
                                             "call_on_path": on, "call_since_copy": since}
xp = {"negthis": {"0x10": {"candidates": [cand(0x17, "ESI", [U], True, True)]},
                  "0x20": {"candidates": [cand(0x25, "ECX", [U], False, False)]},
                  "0x30": {"candidates": [cand(0x37, "EAX", [C_], False, False), cand(0x3a, "ESI", [A_], True, False)]}}}
p2 = V.p2_entries({0x10: [U], 0x20: [U], 0x30: [U]}, xp)
T.append(("P2: a selected unproven member, base ESI, call on the path: listed with base and both flags",
          p2.get("0x10") == [{"a": "0x17", "base": "ESI", "call_on_path": True, "call_since_copy": True}]))
T.append(("P2: a selected unproven member, base ECX, no call: listed, both flags no",
          p2.get("0x20") == [{"a": "0x25", "base": "ECX", "call_on_path": False, "call_since_copy": False}]))
T.append(("P2: a selected record whose candidates are clobbered or adjusted only: no P2 entry", "0x30" not in p2))
T.append(("P2: a record drawn by another stratum only: no P2 entry", V.p2_entries({0x10: [C_]}, xp) == {}))
T.append(("P2 sheet line carries base and both flags",
          V.p2_sheet_line(cand(0x17, "ESI", [U], True, False)).endswith("P2: base ESI, call on the path yes, call since the last copy no")))
# batch B-3, Fable's CASE TABLE r33 / P1: membership through r137_negthis.substrata, S17 stop, P1 mark, S18 list
rneg = dict(rec(), this_fields={"-0x4": "r"},
            facts=rec()["facts"] + [{"n": 2, "kind": "this_fields", "text": "reads this -0x4", "addresses": [f"{B:#x}"]}])
m, x, st = V.membership({B: rneg}, dec, S, raw, {B: D10F}, {B: NEGF})
T.append(("r33 end to end: [ecx-4] in an only-negative fact: parent from the record, :direct from the script, no stop",
          st == [] and m.get("negative_this_displacement") == {B} and m.get("negative_this_displacement:direct") == {B}
          and not m.get("negative_this_displacement:copied_register")))
# S17: mov ecx,[esp+4] ; mov eax,[ecx-4] ; ret -- no this at entry (full write), but a negative this fact
decw, Sw, raww = env(bytes.fromhex("8b4c24048b41fcc3"))
WR = [B, 4, "8b4c2404", "MOV", ["ECX", "dword ptr [ESP + 0x4]"], ["ESP"], ["ECX"], "FALL_THROUGH", B + 4]
ACC4 = [B + 4, 3, "8b41fc", "MOV", ["EAX", "dword ptr [ECX + -0x4]"], ["ECX"], ["EAX"], "FALL_THROUGH", B + 7]
RET7 = [B + 7, 1, "c3", "RET", [], ["ESP"], ["ESP"], "TERMINATOR", None]
D10W = {"e": B, "body": [[B, B + 7]], "n_ins": 3, "run": [WR, ACC4, RET7], "run_end": "no_fallthrough", "xfer": [[B + 7, "RET", [], "TERMINATOR", []]]}
r17 = dict(rec(this=False), this_fields={"-0x4": "r"},
           facts=[{"n": 1, "kind": "this_fields", "text": "reads this -0x4", "addresses": [f"{B + 4:#x}"]}])
m, x, st = V.membership({B: r17}, decw, Sw, raww, {B: D10W}, {})
T.append(("S17: a negative this fact in a record without this at entry is a stop (stated (f))",
          len(st) == 1 and st[0]["source"] == "r137_negthis (stated (f))" and not m.get("negative_this_displacement:direct")))
T.append(("P1: a record with an r33-decided access is marked", V.q_a1_marked({"r29": {"excluded_3b": [], "candidate_3c": []},
                                                                              "sub_decided": [{"a": "0x5", "t": -8, "result": "direct"}]})))
xs = {"negthis": {"0x10": {"sub_decided": [{"a": "0x17", "t": -8, "result": "direct"}, {"a": "0x1d", "t": 4, "result": None}]},
                  "0x20": {"sub_decided": []}}}
T.append(("S18: the draw record lists each r33-decided access of a drawn record with its result",
          V.r33_decided_drawn({0x10, 0x20, 0x30}, xs) == {"0x10": [{"a": "0x17", "t": -8, "result": "direct"}, {"a": "0x1d", "t": 4, "result": None}]}))
# batch B-4 (r34): mov eax,[ecx-4] ; call G ; mov eax,[ecx-8] ; ret -- the tool's status of G from its own summaries
decc, Sc, rawc = env(bytes.fromhex("8b41fc" "e8f8000000" "8b41f8" "c3"))
CALLG = [B + 3, 5, "e8f8000000", "CALL", ["0x00001100"], ["ESP"], ["ESP"], "UNCONDITIONAL_CALL", B + 8]
ACC8 = [B + 8, 3, "8b41f8", "MOV", ["EAX", "dword ptr [ECX + -0x8]"], ["ECX"], ["EAX"], "FALL_THROUGH", B + 11]
RETB = [B + 11, 1, "c3", "RET", [], ["ESP"], ["ESP"], "TERMINATOR", None]
D10C = {"e": B, "body": [[B, B + 11]], "n_ins": 4, "run": [ACC], "run_end": "no_fallthrough", "xfer": [[B + 3, "CALL", ["0x00001100"], "UNCONDITIONAL_CALL", [G]], [B + 11, "RET", [], "TERMINATOR", []]]}
NEGC = {"e": B, "body": [[B, B + 11]], "ins": [ACC[:8] + [B + 3, []], CALLG + [[G]], ACC8 + [[]], RETB + [[]]]}
m, x, st = V.membership({B: rec()}, decc, Sc, rawc, {B: D10C}, {B: NEGC})
T.append(("r34 / r38: a direct callee without a verifier status is a stop", len(st) == 1 and st[0]["source"] == "r137_negthis (StopList)"))
m, x, st = V.membership({B: rec()}, decc, Sc, rawc, {B: D10C}, {B: NEGC}, {G: "MAY_RETURN"})
T.append(("r34: tool (own summaries) and verifier agree on MAY_RETURN: no stop, no pruned edge",
          st == [] and m.get("negative_this_control_unproven") == {B} and not (x["negthis"].get(f"{B:#x}") or {}).get("pruned_edges")))
m, x, st = V.membership({B: rec()}, decc, Sc, rawc, {B: D10C}, {B: NEGC}, {G: "PROVEN_NO_NORMAL_RETURN"})
T.append(("r34: tool MAY_RETURN against verifier PROVEN_NO_NORMAL_RETURN is a stop", len(st) == 1 and st[0]["source"] == "r137_negthis (StopList)"))
T.append(("r34: pruned edges go to the record lists",
          V.lists_for_record({}, {"d10_rmw_literal": [], "rmw_forms": {}, "negthis": {"0x10": {"dropped": [], "hint_excluded": [], "pruned_edges": [["0x13", "0x1100"]]}}})
          ["r34_pruned_edges"] == {"0x10": [["0x13", "0x1100"]]}))
# pre-freeze ruling r51 / r52 (Fable's CASE TABLES): T13 and U3
dect, St, rawt = env(bytes.fromhex("8b4411f8c3"))          # mov eax, [ecx+edx-8] ; ret
IDX = [B, 4, "8b4411f8", "MOV", ["EAX", "dword ptr [ECX + EDX*0x1 + -0x8]"], ["ECX", "EDX"], ["EAX"], "FALL_THROUGH", B + 4]
RET4b = [B + 4, 1, "c3", "RET", [], ["ESP"], ["ESP"], "TERMINATOR", None]
D10T = {"e": B, "body": [[B, B + 4]], "n_ins": 2, "run": [IDX, RET4b], "run_end": "no_fallthrough", "xfer": [[B + 4, "RET", [], "TERMINATOR", []]]}
NEGT = {"e": B, "body": [[B, B + 4]], "ins": [IDX + [[]], RET4b + [[]]]}
rt13 = dict(rec(), this_fields={"-0x8": "r"},
            facts=rec()["facts"] + [{"n": 2, "kind": "this_fields", "text": "reads this -0x8", "addresses": [f"{B:#x}"]}])
m, x, st = V.membership({B: rt13}, dect, St, rawt, {B: D10T}, {B: NEGT})
w13 = str(st[0]["why"]) if st else ""
T.append(("r51 T13: an index form at an only-negative fact address stops; the list names entry, address, form and fact; no member",
          len(st) == 1 and st[0]["entry"] == f"{B:#x}" and "form index" in w13 and f"{B:#x}" in w13.replace(str(B), f"{B:#x}")
          and "reads this -0x8" in w13 and not any(m.values())))
# pre-freeze ruling B-r39, V6: a drawn record whose only control candidate is C16 (adjusted and unproven) has its P2 entry
xv6 = {"negthis": {"0x40": {"candidates": [cand(0x48, "ESI", [A_, U], True, True)]}}}
T.append(("B-r39 V6: a candidate that is adjusted and unproven is in the P2 data with base ESI and both call data",
          V.p2_entries({0x40: [A_, U]}, xv6) == {"0x40": [{"a": "0x48", "base": "ESI", "call_on_path": True, "call_since_copy": True}]}))
# follow-up ruling r56, Y9: the record of Y3 (index form at a mixed-fact address) stops; no member, no exclusion recorded
ry9 = dict(rec(), this_fields={"-0x8": "r", "0x4": "r"},
           facts=rec()["facts"] + [{"n": 2, "kind": "this_fields", "text": "reads this +0x4, -0x8", "addresses": [f"{B:#x}"]}])
m, x, st = V.membership({B: ry9}, dect, St, rawt, {B: D10T}, {B: NEGT})
w9 = str(st[0]["why"]) if st else ""
T.append(("r56 Y9: an index form at a mixed-fact address stops; the list names entry, address, form and fact; no member",
          len(st) == 1 and st[0]["entry"] == f"{B:#x}" and "form index" in w9 and "reads this +0x4, -0x8" in w9
          and not any(m.values()) and f"{B:#x}" not in x["negthis"]))
# U3 (opus-derived substitute: the harness's tool reaches every instruction, so an unreached derivation cannot be built
# here; the stop of the same r33 safeguard is shown with a base the script cannot derive, as S13): the run stops
decu, Su, rawu = env(bytes.fromhex("8b4104" "8b742404" "8b46f8" "c3"))   # mov eax,[ecx+4]; mov esi,[esp+4]; mov eax,[esi-8]; ret
RD4 = [B, 3, "8b4104", "MOV", ["EAX", "dword ptr [ECX + 0x4]"], ["ECX"], ["EAX"], "FALL_THROUGH", B + 3]
LD = [B + 3, 4, "8b742404", "MOV", ["ESI", "dword ptr [ESP + 0x4]"], ["ESP"], ["ESI"], "FALL_THROUGH", B + 7]
AC = [B + 7, 3, "8b46f8", "MOV", ["EAX", "dword ptr [ESI + -0x8]"], ["ESI"], ["EAX"], "FALL_THROUGH", B + 10]
RT7 = [B + 10, 1, "c3", "RET", [], ["ESP"], ["ESP"], "TERMINATOR", None]
D10U = {"e": B, "body": [[B, B + 10]], "n_ins": 4, "run": [RD4], "run_end": "no_fallthrough", "xfer": [[B + 10, "RET", [], "TERMINATOR", []]]}
NEGU = {"e": B, "body": [[B, B + 10]], "ins": [RD4 + [[]], LD + [[]], AC + [[]], RT7 + [[]]]}
ru3 = dict(rec(this=True), this_fields={"-0x8": "r", "0x4": "r"},
           facts=[{"n": 1, "kind": "signature", "text": THIS, "addresses": [f"{B:#x}"]},
                  {"n": 2, "kind": "this_fields", "text": "reads this +0x4, -0x8", "addresses": [f"{B + 7:#x}"]}])
m, x, st = V.membership({B: ru3}, decu, Su, rawu, {B: D10U}, {B: NEGU})
T.append(("r52 U3 (substitute): a mixed-fact access whose base has no single entry-ecx offset stops the run; no member",
          len(st) == 1 and st[0]["source"] == "r137_negthis (StopList)" and not m.get("negative_this_displacement:copied_register")))
ok = sum(1 for _, v in T if v)
for name, v in T: print(("OK  " if v else "FAIL") + " " + name)
print(f"{ok}/{len(T)} OK")
sys.exit(0 if ok == len(T) else 1)
