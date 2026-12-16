"""Fixture check of tools/ghidra/cast_difference.py (step (7e-3b); cases CD1, CD1' (tables of HISTORY.md lines 1007 / 1048),
CD2-CD4 (line 1049), CD5-CD11 (line 1079), CD12-CD15 and DG6 (line 1080), each taken through the lookup of IDL1,
tests/case_lookup.py). Synthetic inputs only, no game file: a dependents record, r4 results (reloc, m1, b5, gap) built in
the result forms of the tools, a dispositions file, and for DG6 five pairs of an approved dependents record and a
diagnostic record written by the diagnostic script itself (r137_override_diagnostic.second_build, with r137_dependents'
unchanged builder) on a synthetic function list and link files; for the row of (c17) (CD16-CD18, HISTORY.md line 1089) synthetic
check-4 dumps, credit records and draw records walked by the dump module's own walk().
Writes C:\\TSW_Analysis\\Ledger\\cast_difference_fixture_<UTC>.json ({"passed", "total", "cases"}) unless --no-ledger.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\cast_difference_test.py [--module <copy>] [--no-ledger]"""
import os, sys, json, copy, hashlib, argparse, datetime, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH); sys.path.insert(0, os.path.join(GH, "tests"))
import case_lookup as CL, r137_dependents as DEP, r137_override_diagnostic as DG
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
lsha = lambda ls: hashlib.sha256("\n".join(ls).encode("utf-8")).hexdigest()
hx = lambda a: f"{a:#x}"
ST = "FUNCTION_BOUNDARY_INPUT_DEFECT"
FLC, BARS = "f" * 64, "b" * 64
KEY = "table" + "_shaped"          # never spelled here (RL17)


def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "cast_difference.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    M = load("cast_difference_ut", a.module)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(detail)[:400]}); print(("OK  " if ok else "FAIL"), cid, str(detail)[:200])
    def stops(fn, *x, **k):
        try: fn(*x, **k); return None
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"
    def guard(cid, fn):
        try: fn()
        except BaseException as e: case(cid, False, f"crashed: {e!r}")
    tmp = tempfile.mkdtemp(prefix="castdiff_fx_")
    def w(name, obj):
        p = os.path.join(tmp, name); json.dump(obj, open(p, "w", encoding="utf-8"), indent=1); return p, sha(p)
    exp = CL.load(os.path.join(GH, "bar_expected.json"))
    def ids():
        CL.file_id_map(exp)
        CL.lookup(exp, CL.T_GAP, ["CD2", "CD3", "CD4"]); CL.lookup(exp, CL.T_1079, ["CD5", "CD6", "CD7", "CD8", "CD9", "CD10", "CD11"])
        CL.lookup(exp, CL.T_1080, ["CD12", "CD13", "CD14", "CD15", "DG6"])
        CL.lookup(exp, "TABLE remark F (cast differences)", ["CD1"]); CL.lookup(exp, "TABLE step (7c) Fable call (HISTORY.md line 1048 (iv))", ["CD1'"])
        case("expected-ids", True, "CD1, CD1', CD2-CD15, DG6 found once, live, in their tables")
    try: ids()
    except LookupError as e: case("expected-ids", False, str(e))
    # ---------------------------------------------------------------- the synthetic results
    F, G, H, B, K, J = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000          # B barred
    dep = {"artifact": "r137_dependents", "function_list_sha256": FLC, "bar_list_sha256": BARS, "total": 3,
           "counts": {"with_record": {"total": 2}, "named": {"total": 1}},
           "dependents": [{"entry": hx(F), "class": "both", "group": "with_record", "barred": [hx(B)]},
                          {"entry": hx(G), "class": "both", "group": "with_record", "barred": [hx(B)]},
                          {"entry": hx(H), "class": "both", "group": "named", "barred": [hx(B)]}],
           "dependent_by_out_of_barred_fall_through_at_entry_only": [hx(G)]}
    barblk = {"file": "bar.json", "sha256": BARS, "entries": [{"entry": hx(B), "input_status": ST, "reason": "fixture", "in_population": True}]}
    inp = {"function_list_sha256": FLC, "bar_list_sha256": BARS}
    srow = lambda slot, tgt, hold, barred, **x: dict({"slot": hx(slot), "target": hx(tgt + 4), "target_functions": [hx(tgt)], "holding_functions": [hx(h) for h in hold], "barred": barred}, **x)
    st_rows = [srow(0x8000, F, [], False, transfer_seen_by="tool"), srow(0x8004, B, [], True, transfer_seen_by="ghidra"), srow(0x8008, F, [], False),
               srow(0x8100, F, [], False, **{KEY: True, "addressed_by_barred_function": True})]
    pu_rows = [{"instruction": hx(G + 0x20), "function": hx(G), "target": hx(F + 8), "target_functions": [hx(F)], "pusher": "other_function", "barred": False, "transfer_seen_by": "tool"}]
    fig = lambda name, rws: {"name": name, "figure_kind": "code_location", "marks": [], "raw": len(rws), "barred": [r.get("slot") or r.get("instruction") for r in rws if r["barred"]],
                             "credited": len(rws) - sum(r["barred"] for r in rws), "sub_counts": {}, "rows": rws}
    sf = fig("stored_relocated_nonentry", st_rows); sf["cast_c24_c25"] = {"mark": "TABLE_SHAPED_NOT_VALIDATED", "primary_formed_without_matcher": True, "elements_c25": [hx(0x8100)], "elements_c25_count": 1}
    reloc = {"artifact": "r4_reloc", "status": "KNOWN_LIMIT_MEASUREMENT_ONLY", "inputs": inp, "barred": barblk, "figures": [sf, fig("pushed_immediate_nonentry", pu_rows)]}
    lbs = lambda name, ids_, bdep, **x: dict({"name": name, "figure_kind": "location_by_summary", "raw": len(ids_), "barred": [], "barred_dependent": bdep, "credited": len(ids_) - len(bdep)}, **x)
    m1 = {"artifact": "r4_m1", "inputs": inp, "barred": barblk, "figures": [lbs("referenced unreached addresses: JUMP_TABLE (x)", [f"{hx(F)}@0x1010", f"{hx(G)}@0x2010"], [f"{hx(G)}@0x2010"]),
                                                                       {"name": "functions with a referenced unreached instruction", "figure_kind": "function_level_derived", "raw": 2, "barred": [], "barred_dependent": [], "credited": 2}]}
    b5 = {"artifact": "r4_b5", "inputs": inp, "barred": barblk, "figures": [lbs("join sites", [f"{hx(H)}@0x3010#0"], [f"{hx(H)}@0x3010#0"], part="tool")]}
    tr = lambda a_, reasons, cls="own_function_body", **x: dict({"id": f"{hx(K)}@{hx(a_)}", "functions": [], "reasons": reasons, "target": hx(a_ + 0x100), "target_class": cls}, **x)
    def tfig(mode, listing, sets):
        barred = [e for v in sets.values() for e in v]
        return {"name": "apparent_direct_transfers_found", "figure_kind": "code_location", "mode": mode, "raw": len(listing), "barred": barred, "credited": len(listing) - len(barred),
                "barred_by_reason_set": {k: {"count": len(v), "elements": v} for k, v in sets.items()}, "listing": listing}
    t1, t2, t3, t4, t5 = (f"{hx(K)}@{hx(K + o)}" for o in (0x10, 0x20, 0x30, 0x40, 0x50))
    lst = [tr(K + 0x10, {"source_function": [hx(K)], "target_function": [], "jumping_function_into_own_run": [hx(J)]}),
           tr(K + 0x20, {"source_function": [hx(K)], "target_function": [hx(B)], "jumping_function_into_own_run": []}, "another_function_body", target_in_own_range=False, target_instruction_start={hx(B): False}),
           tr(K + 0x30, {"source_function": [hx(K)], "target_function": [hx(B)], "jumping_function_into_own_run": []}, "another_function_body", target_in_own_range=False, target_instruction_start={hx(B): True}),
           tr(K + 0x40, {"source_function": [hx(K)], "target_function": [hx(B)], "jumping_function_into_own_run": [hx(J)]}, "another_function_body", target_in_own_range=True, target_instruction_start={hx(B): True}),
           tr(K + 0x50, {"source_function": [hx(K)], "target_function": [], "jumping_function_into_own_run": []})]
    sets = {"jumping_function_into_own_run": [t1], "target_function": [t2, t3], "target_function+jumping_function_into_own_run": [t4]}
    gap = {"artifact": "r4_gap", "status": "KNOWN_LIMIT_MEASUREMENT_ONLY", "inputs": inp, "barred": barblk, "definitions": {"text": ["x"]}, "required_recomputation": {"text": ["y"]},
           "figures": [{"name": "inter-range_byte_intervals_scanned", "figure_kind": "code_location", "raw": 3, "barred": [f"{hx(K)}@0x5100-0x51ff", f"{hx(B)}@0x4100-0x41ff"], "credited": 1,
                        "barred_by_reason_set": {"qualifying_jumping_function": {"count": 1, "elements": [f"{hx(K)}@0x5100-0x51ff"]}, "own_function+qualifying_jumping_function": {"count": 1, "elements": [f"{hx(B)}@0x4100-0x41ff"]}}},
                       tfig("EVERY_BYTE_OFFSET", lst, sets), tfig("LINEAR_FROM_INTERVAL_START", lst, sets),
                       {"name": "apparent_transfers_into_same_function_nonentry", "figure_kind": "code_location", "mode": "LINEAR_FROM_INTERVAL_START", "raw": 2, "barred": [t1], "credited": 1},
                       {"name": "not_present_sources_linear", "figure_kind": "code_location", "part": "appendix", "raw": 2, "barred": [t1], "credited": 1},
                       {"name": "not_padding_runs", "figure_kind": "code_location", "part": "appendix", "raw": 2, "barred": [f"{hx(K)}@0x5060", f"{hx(B)}@0x4060"], "credited": 0},
                       {"name": "not_padding_runs_in_passing_functions", "figure_kind": "location_by_summary", "part": "appendix", "raw": 1, "barred": [f"{hx(K)}@0x5060"], "barred_dependent": [], "credited": 0}]}
    paths = {"dependents": w("dep.json", dep), "reloc": w("reloc.json", reloc), "m1": w("m1.json", m1), "b5": w("b5.json", b5), "gap": w("gap.json", gap)}
    def form(given_names=("dependents", "reloc", "m1", "b5", "gap"), extra=None, run="9", over=None):
        g = {n: paths[n] for n in given_names}; g.update(extra or {}); g.update(over or {})
        data = M.load_inputs(g); return M.form_record(data, g, run)
    rec = form(); byc = {r["cast_identifier"]: r for r in rec["rows"]}
    # ---------------------------------------------------------------- DG6 pairs (the diagnostic script's own second_build)
    A0, Bh = 0x9013a0, 0x901280                     # the historical shape: barred Bh, its last jmp falls under the project type into A0
    B2, A2, B3, A3, C0 = 0xa00000, 0xa00010, 0xb00000, 0xb00010, 0xc00000
    body = {Bh: [(Bh, A0 - 1)], A0: [(A0, A0 + 0xf)], B2: [(B2, A2 - 1)], A2: [(A2, A2 + 0xf)], B3: [(B3, A3 - 1)], A3: [(A3, A3 + 0xf)], C0: [(C0, C0 + 0xf)]}
    flp, _ = w("dg6_fl.json", {"functions": [{"entry": hx(e), "source": "DEFAULT", "external": False, "body": [[hx(lo), hx(hi)] for lo, hi in r]} for e, r in sorted(body.items())]})
    barp, _ = w("dg6_bar.json", {"entries": [{"function_entry": hx(e), "input_status": ST, "reason": "fixture"} for e in (Bh, B2, B3)]})
    import r137_bar
    bar6 = r137_bar.load(barp, flp, {}); flc6 = DEP.function_list_sha256(body)
    jr = lambda f, nxt, kind: [f, nxt - 5, 5, kind, [C0], None]
    g_rows = [jr(Bh, A0, "jump"), jr(B2, A2, "jump"), jr(B3, A3, "call"), [C0, C0, 5, "call", [C0 + 0x8], None]]
    t_rows = [jr(Bh, A0, "jump"), jr(B2, A2, "jump"), jr(B3, A3, "jump"), [C0, C0, 5, "call", [C0 + 0x8], None]]
    base_l = {"artifact": "r137_links", "function_list_sha256": flc6, "function_list_file_sha256": sha(flp), "bar_list_sha256": bar6.sha256, "decoder": "fixture", "producer_sha256": "fixture"}
    gp, _ = w("dg6_ghidra.json", dict(base_l, side="ghidra", rows=g_rows)); tp, _ = w("dg6_tool.json", dict(base_l, side="tool", rows=t_rows))
    appr = DEP.build(flp, barp, tp, gp); apath, asha = w("dg6_dep.json", appr)
    ent = lambda row, kind: {"function": row[0], "instruction": row[1], "length": 5, "decoded_kind": row[3], "project_kind": kind, "kind_changes": row[3] != kind,
                             "row_decoded": row, "row_project": row[:3] + [kind] + row[4:]}
    meta = {"function_list_sha256": flc6, "bar_list_sha256": bar6.sha256, "name": "fixture", "sha256": None}
    pairs = {"historical": [ent(g_rows[0], "call")], "second_entry": [ent(g_rows[0], "call"), ent(g_rows[1], "call")], "one_other": [ent(g_rows[1], "call")],
             "approved_only": [ent(g_rows[2], "jump")], "no_difference": [ent(g_rows[3], "call")],
             "mixed": [ent(g_rows[0], "call"), ent(g_rows[2], "jump")]}          # opus-derived: one softer and one harder element (the CD2 mutant)
    diag = {}
    for k, ents in pairs.items():
        r = DG.second_build(flp, barp, tp, gp, apath, ents, meta); diag[k] = w(f"dg6_diag_{k}.json", dict(r, utc="fixture"))
    def c18(k, dispositions=None):
        g = {"dependents": (apath, asha), "diagnostic": diag[k]}
        if dispositions is not None: g["dispositions"] = w(f"disp_{k}.json", dispositions)
        data = M.load_inputs(g); r = M.form_record(data, g, "9"); return next(x for x in r["rows"] if x["cast_identifier"] == "(c18)"), r
    r88 = lambda lines_hash: {"entries": [{"cast_identifier": "(c18)", "ruling_file": "Rev1.37_reviewer_r88_remark_F_condition_rulings_20261116.txt",
                                           "sha256": sha(M.R88), "line": 43, "affected_elements_sha256": lines_hash}]}
    # ---------------------------------------------------------------- cases
    def cd1():
        ok = [r["cast_identifier"] for r in rec["rows"]] == M.CASTS and all(r["affected_elements"] for c, r in byc.items() if c in ("(c11)", "(c19)", "(c20)", "(c25)", "(c32)", "(c33)", "(c34)"))
        case("CD1", ok and byc["(c17)"].get("cannot_be_formed") and byc["(c16)"]["no_figure_basis"] and byc["(c22)"]["no_figure_basis"] and byc["(c26)"]["no_figure_basis"],
             "a row per cast; every formed difference listed; (c16), (c22), (c26) without a figure; (c17) without its inputs here")
    guard("CD1", cd1)
    def cd1p():
        r = byc["(c20)"]
        case("CD1'-(c20)", r["affected_elements"] == ["join sites;tool;0x3000@0x3010#0", "referenced unreached addresses: JUMP_TABLE (x);-;0x2000@0x2010"],
             f"{r['affected_elements']} (the (c17) part: CD16-CD18; the (c21) part is superseded by CD4)")
    guard("CD1'", cd1p)
    def cd2():
        r = byc["(c11)"]; ok = all(k in r for k in M.ROW_FIELDS) and r["explicit_sop_rule_check"] == "stated by Fable in the final report"
        e0 = byc["(c16)"]; ok = ok and e0["affected_elements_sha256"] == lsha([]) and e0["affected_entry_list_sha256"] == lsha([])
        soft, _ = c18("historical"); mixed, _ = c18("mixed")
        bad_soft = copy.deepcopy(rec); x = next(r for r in bad_soft["rows"] if r["cast_identifier"] == "(c11)")
        x.update(direction="harder", element_directions=[{"element": "e", "direction": "softer"}])
        bad_hash = copy.deepcopy(rec); next(r for r in bad_hash["rows"] if r["cast_identifier"] == "(c11)")["affected_elements_sha256"] = "0" * 64
        bad_req = copy.deepcopy(rec); y = next(r for r in bad_req["rows"] if r["cast_identifier"] == "(c11)"); y.update(direction="softer", reviewer_disposition_required=False, reviewer_disposition="not required")
        bad_field = copy.deepcopy(rec); del next(r for r in bad_field["rows"] if r["cast_identifier"] == "(c19)")["raw_figure"]
        s = [stops(M.check_record, z) for z in (bad_soft, bad_hash, bad_req, bad_field)]
        case("CD2", ok and soft["direction"] == "softer" and mixed["direction"] == "softer" and soft["reviewer_disposition_required"] and rec["check3_pass_blocked_by_cast"]
             and M.check_record(rec) and all(z and "[STOP]" in z for z in s), f"historical {soft['direction']}, mixed {mixed['direction']}; refusals {s}")
    guard("CD2", cd2)
    def cd3():
        h, _ = c18("historical"); h_lines = h["affected_elements_sha256"]
        hd, _ = c18("historical", r88(h_lines))
        sd, _ = c18("second_entry"); sd2, _ = c18("second_entry", r88(sd["affected_elements_sha256"]))
        rl = hd["report_lines"]["text"]
        case("CD3", rl == ["override-typed call rejected for dependency traversal", "instruction class: unconditional jump", "credited dependent difference from override-based cast: -1 function"]
             and hd["report_lines"]["sha256"].startswith("c5cc2657") and isinstance(hd["reviewer_disposition"], dict) and hd["historical"] is True
             and sd2["reviewer_disposition"] == "open" and h["affected_elements"] == ["dependents;-;0x9013a0"],
             f"historical disposition {hd['reviewer_disposition'] if isinstance(hd['reviewer_disposition'], str) else 'ruling'}; second entry with the r88 entry {sd2['reviewer_disposition']}")
    guard("CD3", cd3)
    def cd4():
        bad = copy.deepcopy(rec); bad["rows"].insert(5, dict(copy.deepcopy(byc["(c11)"]), cast_identifier="(c21)"))   # a formed row, refused only for its identifier
        opt = copy.deepcopy(rec); opt["side_table"] = {}
        gs = copy.deepcopy(gap); gs["side_table"] = {}; gp2 = w("gap_side.json", gs)
        s1, s2, s3 = stops(M.check_record, bad), stops(M.check_record, opt), stops(form, over={"gap": gp2})
        case("CD4", "(c21)" not in byc and all(s and "[STOP]" in s for s in (s1, s2, s3)) and "(c21)" in (s1 or "") and byc["(c32)"]["affected_elements"] == [f"inter-range_byte_intervals_scanned;-;{hx(K)}@0x5100-0x51ff"],
             f"refusals {s1} | {s2} | {s3}")
    guard("CD4", cd4)
    def cd5():
        s1 = stops(form, over={"reloc": (paths["reloc"][0], "0" * 64)})
        other = copy.deepcopy(reloc); other["inputs"] = {"function_list_sha256": "e" * 64, "bar_list_sha256": BARS}
        s2 = stops(form, over={"reloc": w("reloc_other.json", other)})
        r0 = form(given_names=("dependents",)); c = {r["cast_identifier"]: r for r in r0["rows"]}
        ok = [r["cast_identifier"] for r in r0["rows"]] == M.CASTS and c["(c19)"]["cannot_be_formed"] == ["reloc"] and c["(c19)"]["direction"] == "softer" \
             and c["(c19)"]["reviewer_disposition"] == "open" and c["(c18)"]["cannot_be_formed"] == ["diagnostic"] and r0["check3_pass_blocked_by_cast"]
        case("CD5", ok and all(s and "CD5" in s for s in (s1, s2)), f"refusals {s1} | {s2}; rows without inputs kept: {sum(1 for r in r0['rows'] if r.get('cannot_be_formed'))}")
    guard("CD5", cd5)
    def cd6():
        nf = [r for r in rec["rows"] if "no_figure_basis" in r]
        bad = copy.deepcopy(rec); bad["rows"][0]["cast_identifier"] = "(c99)"
        b33 = copy.deepcopy(rec); x = next(r for r in b33["rows"] if r["cast_identifier"] == "(c33)"); x["no_figure_basis"] = "x"
        nr = copy.deepcopy(reloc); del nr["figures"][0]["cast_c24_c25"]; s24 = stops(form, over={"reloc": w("reloc_noblock.json", nr)})
        case("CD6", len(rec["rows"]) == 25 and len(nf) == 16 and byc["(c29)"]["see_row"] == byc["(c38)"]["see_row"] == "(c18)"
             and byc["(c24)"]["no_figure_basis"] == M.NO_FIGURE["(c24)"] and all(r["reviewer_disposition"] == "not required" for r in nf)
             and all(z and "[STOP]" in z for z in (stops(M.check_record, bad), stops(M.check_record, b33), s24)), f"16 without a figure; (c24) without the block: {s24}")
    guard("CD6", cd6)
    def cd7():
        r = byc["(c11)"]; ents = r["affected_entry_list"]
        bad = copy.deepcopy(rec); x = next(z for z in bad["rows"] if z["cast_identifier"] == "(c19)"); x["affected_entry_list"] = x["affected_entry_list"] + x["affected_entry_list"][:1]
        x["affected_entry_list_sha256"] = lsha(x["affected_entry_list"])
        case("CD7", r["direction"] == "harder" and r["affected_elements"] == ["dependents;with_record;0x2000"] and ents == sorted(set(ents), key=lambda e: int(e, 16))
             and r["affected_elements_sha256"] == lsha(r["affected_elements"]) and bool(stops(M.check_record, bad)), f"(c11) {r['affected_elements']}; entry twice refused")
    guard("CD7", cd7)
    def cd8():
        r19 = byc["(c19)"]; r11 = byc["(c11)"]
        figs19 = {e.split(";")[0] for e in r19["affected_elements"]}
        o = copy.deepcopy(json.load(open(diag["historical"][0]))); o["diagnostic_dependents_record"]["tool_links_sha256"] = "0" * 64; op = w("diag_other_tool.json", o)
        g8 = {"dependents": (apath, asha), "diagnostic": op}
        s = stops(lambda: M.form_record(M.load_inputs(g8), g8, "9"))
        s = s if s and "CD8" in s else None
        case("CD8 (without (c17))", figs19 == {"stored_relocated_nonentry", "pushed_immediate_nonentry"} and len(r19["affected_elements"]) == 3
             and r11["figures"][0]["parts_as_built"] == {"barred_dependent": 2} and r11["figures"][0]["parts_other_way"] == {"barred_dependent": 1} and bool(s),
             f"(c19) from both figures {sorted(figs19)}; the second record of another tool link file: {s}")
    guard("CD8", cd8)
    def cd9():
        r = byc["(c25)"]; src = open(a.module, encoding="utf-8").read()
        bad = copy.deepcopy(rec); next(z for z in bad["rows"] if z["cast_identifier"] == "(c25)").pop("mark")
        lines = M.report_lines(rec); l25 = [l for l in lines if l.startswith("(c25)") or l.startswith("(c24)")]
        case("CD9", r["affected_elements"] == ["stored_relocated_nonentry;-;0x8100"] and r["mark"] == "TABLE_SHAPED_NOT_VALIDATED" and KEY not in src
             and all("TABLE_SHAPED_NOT_VALIDATED" in l for l in l25) and bool(stops(M.check_record, bad)),
             f"(c25) {r['affected_elements']}; key in the script: {KEY in src}; marked lines {len(l25)}")
    guard("CD9", cd9)
    def cd10():
        r33, r34 = byc["(c33)"], byc["(c34)"]
        want33 = {f"apparent_direct_transfers_found;EVERY_BYTE_OFFSET;{t1}", f"apparent_direct_transfers_found;LINEAR_FROM_INTERVAL_START;{t1}",
                  f"apparent_transfers_into_same_function_nonentry;LINEAR_FROM_INTERVAL_START;{t1}", f"not_present_sources_linear;appendix;{t1}",
                  f"not_padding_runs;appendix;{hx(K)}@0x5060", f"not_padding_runs_in_passing_functions;appendix;{hx(K)}@0x5060"}
        want34 = {f"apparent_direct_transfers_found;EVERY_BYTE_OFFSET;{t2}", f"apparent_direct_transfers_found;LINEAR_FROM_INTERVAL_START;{t2}",
                  f"not_padding_runs;appendix;{hx(K)}@0x5060", f"not_padding_runs_in_passing_functions;appendix;{hx(K)}@0x5060"}
        nf = copy.deepcopy(gap); [e.pop("target_instruction_start", None) for f in nf["figures"] if f["name"] == "apparent_direct_transfers_found" for e in f["listing"]]
        s = stops(form, over={"gap": w("gap_nofacts.json", nf)})
        case("CD10", set(r33["affected_elements"]) == want33 and set(r34["affected_elements"]) == want34 and bool(s and "GP10" in s)
             and r34["sub_reasons"][f"apparent_direct_transfers_found;EVERY_BYTE_OFFSET;{t2}"] == ["no_instruction_start"],
             f"(c33) {len(r33['affected_elements'])}, (c34) {len(r34['affected_elements'])}; without the facts: {s}")
    guard("CD10", cd10)
    def cd11():
        r10 = form(run="10"); s = stops(M.check_record, r10)
        case("CD11", rec["run"] == "9" and bool(s and "CD11" in s), f"a record of (10) with cannot_be_formed: {s}")
    guard("CD11", cd11)
    def cd12():
        ok = all(byc[c]["direction"] == "REVIEW_REQUIRED" and byc[c]["reason"] == "KNOWN_LIMIT_CREDIT_STATUS_DIFFERENCE" and byc[c]["reviewer_disposition_required"]
                 for c in ("(c19)", "(c20)", "(c25)", "(c32)", "(c33)", "(c34)"))
        raw_only = [l for l in byc["(c19)"]["element_status"] if l.endswith(";absent")]
        e0 = copy.deepcopy(reloc); [r.pop("transfer_seen_by", None) for f in e0["figures"] for r in f["rows"]]
        r0 = {r["cast_identifier"]: r for r in form(over={"reloc": w("reloc_noseen.json", e0)})["rows"]}["(c19)"]
        bad = copy.deepcopy(rec); next(z for z in bad["rows"] if z["cast_identifier"] == "(c20)").update(direction="softer")
        bad2 = copy.deepcopy(rec); next(z for z in bad2["rows"] if z["cast_identifier"] == "(c19)").update(reviewer_disposition_required=False, reviewer_disposition="not required")
        case("CD12", ok and len(raw_only) == 3 and r0["direction"] == "none" and r0["reviewer_disposition_required"] is False and bool(stops(M.check_record, bad))
             and bool(stops(M.check_record, bad2))
             and not any(w_ in json.dumps(byc[c]["direction"] + byc[c]["direction_basis"]) for c in ("(c19)", "(c20)") for w_ in ("harder", "softer")),
             f"six rows REVIEW_REQUIRED; raw-only elements {len(raw_only)}; without elements: {r0['direction']}")
    guard("CD12", cd12)
    def cd13():
        r = byc["(c19)"]
        bad = copy.deepcopy(rec); x = next(z for z in bad["rows"] if z["cast_identifier"] == "(c19)"); x["element_status"] = x["element_status"][1:]; x["element_status_sha256"] = lsha(x["element_status"])
        miss = copy.deepcopy(rec); next(z for z in miss["rows"] if z["cast_identifier"] == "(c32)").pop("element_status")
        k = "stored_relocated_nonentry;-"
        case("CD13", r["approved_result"][k] == {"raw": 4, "barred": 1, "credited": 3} and r["alternative_result"][k] == {"raw": 2, "barred": 0, "credited": 2}
             and all(z and "[STOP]" in z for z in (stops(M.check_record, bad), stops(M.check_record, miss))), f"{r['approved_result'][k]} -> {r['alternative_result'][k]}")
    guard("CD13", cd13)
    def cd14():
        r19 = byc["(c19)"]
        disp = {"entries": [{"cast_identifier": "(c19)", "ruling_file": "x.txt", "sha256": "1" * 64, "line": 1, "affected_elements_sha256": r19["affected_elements_sha256"]},
                            {"cast_identifier": "(c32)", "ruling_file": "x.txt", "sha256": "1" * 64, "line": 2, "affected_elements_sha256": "0" * 64}]}
        rd = form(extra={"dispositions": w("disp.json", disp)}); c = {r["cast_identifier"]: r for r in rd["rows"]}
        bad = copy.deepcopy(rd); next(z for z in bad["rows"] if z["cast_identifier"] == "(c19)")["reviewer_disposition"]["affected_elements_sha256"] = "0" * 64
        nb = copy.deepcopy(rd); nb["check3_pass_blocked_by_cast"] = False
        ret = {x["cast_identifier"] for x in rd["returned_to_reviewer"]}
        case("CD14", isinstance(c["(c19)"]["reviewer_disposition"], dict) and c["(c32)"]["reviewer_disposition"] == "open" and len(rd["dispositions_not_matching"]) == 1
             and rd["check3_pass_blocked_by_cast"] and {"(c19)", "(c20)", "(c25)", "(c32)", "(c33)", "(c34)"} <= ret
             and all(z and "[STOP]" in z for z in (stops(M.check_record, bad), stops(M.check_record, nb))), f"taken (c19); (c32) open; not matching {len(rd['dispositions_not_matching'])}")
    guard("CD14", cd14)
    def cd15():
        bad = copy.deepcopy(rec); bad["rows"] = [r for r in bad["rows"] if r["cast_identifier"] != "(c38)"]
        case("CD15", all(byc[c]["no_figure_basis"] == M.NO_FIGURE[c] for c in ("(c36)", "(c37)", "(c38)", "(c39)", "(c40)")) and bool(stops(M.check_record, bad)),
             "the five rows of (c36)-(c40); a missing (c38) refused")
    guard("CD15", cd15)
    def dg6():
        res = {k: c18(k)[0] for k in pairs if k != "mixed"}
        hd, _ = c18("historical", r88(res["historical"]["affected_elements_sha256"]))
        oo, _ = c18("one_other", r88(res["one_other"]["affected_elements_sha256"]))
        s1 = stops(lambda: M.form_record(M.load_inputs({"dependents": (apath, asha), "diagnostic": (apath, asha)}), {"dependents": (apath, asha), "diagnostic": (apath, asha)}, "9"))
        other = copy.deepcopy(json.load(open(diag["historical"][0]))); other["inputs"]["approved_dependents_record_sha256"] = "0" * 64; op = w("diag_other.json", other)
        s2 = stops(lambda: M.form_record(M.load_inputs({"dependents": (apath, asha), "diagnostic": op}), {"dependents": (apath, asha), "diagnostic": op}, "9"))
        tam = copy.deepcopy(json.load(open(diag["historical"][0]))); tam["difference"] = []; tp_ = w("diag_tampered.json", tam)
        s3 = stops(lambda: M.form_record(M.load_inputs({"dependents": (apath, asha), "diagnostic": tp_}), {"dependents": (apath, asha), "diagnostic": tp_}, "9"))
        ok = (isinstance(hd["reviewer_disposition"], dict) and all(res[k]["reviewer_disposition"] == "open" for k in ("second_entry", "one_other", "approved_only", "no_difference"))
              and oo["reviewer_disposition"] == "open" and all(res[k]["reviewer_disposition_required"] for k in res)
              and res["approved_only"]["direction"] == "harder" and res["no_difference"]["direction"] == "none" and res["one_other"]["direction"] == "softer"
              and res["historical"]["report_lines_r92"]["text"] == ["approved dependency rule: instruction class", "diagnostic override-typed difference: <count and entries>"]
              and res["historical"]["diagnostic_override_typed_difference"] == {"count": -1, "entries": ["0x9013a0"]}
              and all(s and "DG6" in s for s in (s1, s2, s3)) and "override_typed_diagnostic" in (s1 or ""))
        case("DG6", ok, f"{ {k: (v['direction'], v['diagnostic_override_typed_difference']['entries']) for k, v in res.items()} }; stops {s1} | {s2} | {s3}")
    guard("DG6", dg6)
    # ---------------------------------------------------------------- (c17): CD16-CD18 (HISTORY.md line 1089), the dump module's own walk
    try: CL.lookup(exp, CL.T_1089, ["CD16", "CD17", "CD18"]); case("expected-ids-1089", True, "CD16-CD18 found once, live")
    except LookupError as e: case("expected-ids-1089", False, str(e))
    R1, R2, P, Z, Y, Q, W = 0x11000, 0x12000, 0x13000, 0x14000, 0x15000, 0x16000, 0x17000      # P barred
    fn = lambda e, ins: {"body": [[e, e + 4]], "ins": ins}
    ret = lambda e: {"a": e, "n": 1, "m": "RET", "ft": "TERMINATOR", "fl": [], "ff": None}
    callins = lambda e, t: {"a": e, "n": 5, "m": "CALL", "ft": "UNCONDITIONAL_CALL", "fl": [t], "ff": e + 5}
    nop5 = lambda e: {"a": e, "n": 5, "m": "NOP", "ft": "FALL_THROUGH", "fl": [], "ff": e + 5}       # R1 + 5 is P's entry
    def c17_files(shape="one", tweak=None, given=("dump", "credit", "draw")):
        R1e = R1 if shape != "nojoin" else R1
        fns = {R1: fn(R1, [ret(R1)] if shape == "nojoin" else [nop5(P - 5)]), R2: fn(R2, [callins(R2, Y)] + ([callins(R2 + 5, Z)] if shape == "two" else [])
                                                                                       + ([callins(R2 + 10, P)] if shape == "three" else [])),
               Y: fn(Y, [ret(Y)])}
        if shape != "nojoin": fns.update({P: fn(P, [callins(P, Z)]), Z: fn(Z, [ret(Z)])})
        if shape == "two" or shape == "three": fns.setdefault(Z, fn(Z, [ret(Z)])); fns.setdefault(P, fn(P, [callins(P, Z)]))
        fns[R1]["body"] = [[P - 5, P - 1]] if shape != "nojoin" else [[R1, R1 + 4]]
        r1 = P - 5 if shape != "nojoin" else R1
        if r1 != R1: fns[r1] = fns.pop(R1)
        entries = {hx(e): {"source": "DEFAULT"} for e in list(fns) + [P, Z, W]}
        draw = {"strata": {"s": {"selected": [{"entry": hx(r1)}, {"entry": hx(R2)}]}}, "review_sample_members": []}
        joins = [] if shape == "nojoin" else [{"source_function": hx(r1), "source_instruction": hx(P - 5), "barred_function": hx(P)}]
        dmp = {"draw": "draw.json", "roots": sorted([hx(r1), hx(R2)]), "entries": entries, "functions": {hx(e): v for e, v in sorted(fns.items())},
               "fall_through_joins": joins, "bar_list": {"file": "bar.json", "sha256": BARS}, "barred_bodies": {hx(P): fn(P, [callins(P, Z)])}, "closure_complete": True}
        dpath = os.path.join(tmp, f"c17_draw_{shape}_{tweak}.json"); json.dump(draw, open(dpath, "w"))
        dmp["input_sha256"] = sha(dpath)
        if tweak == "draw_byte": open(dpath, "a").write(" ")
        if tweak == "root_out": dmp["roots"] = dmp["roots"][:1]
        if tweak == "roots_file": dmp["roots_file"] = dmp.pop("draw")
        if tweak == "incomplete": dmp["closure_complete"] = False
        if tweak == "z_missing": del dmp["functions"][hx(Z)]
        if tweak == "unreached": dmp["functions"][hx(W)] = fn(W, [ret(W)])
        if tweak == "join_out": dmp["fall_through_joins"] = []
        mpath = os.path.join(tmp, f"c17_dump_{shape}_{tweak}.json"); json.dump(dmp, open(mpath, "w"))
        cred = {"artifact_type": "check4_credit_record", "draw_sha256": dmp["input_sha256"], "dump_sha256": sha(mpath) if tweak != "other_dump" else "0" * 64,
                "bar_list_sha256": BARS,
                "rows": [{"drawn": hx(r1), "barred": hx(P), "via": "fall_through_at_entry", "path": [hx(r1), hx(Z)]}, {"drawn": hx(R2), "barred": hx(P), "via": "entry", "path": [hx(R2)]}],
                "review_sample": {"members": [{"entry": hx(Q), "credited": False, "barred": hx(P), "barred_dependency_path": {"via": "entry", "path": [hx(Q), hx(P)]}},
                                              {"entry": hx(W), "credited": True}]}}
        cpath = os.path.join(tmp, f"c17_credit_{shape}_{tweak}.json"); json.dump(cred, open(cpath, "w"))
        g = {"dependents": paths["dependents"]}
        for n, p in (("dump", mpath), ("credit", cpath), ("draw", dpath)):
            if n in given: g[n] = (p, sha(p))
        return g
    def c17(**k):
        g = c17_files(**k); r = M.form_record(M.load_inputs(g), g, "9"); return next(x for x in r["rows"] if x["cast_identifier"] == "(c17)"), r
    def cd16():
        r, _ = c17()
        s = {t: stops(c17, tweak=t) for t in ("draw_byte", "root_out", "roots_file", "other_dump", "incomplete")}
        nd, rec_nd = c17(given=("dump", "credit"))
        src = open(a.module, encoding="utf-8").read()
        case("CD16", r["affected_elements"] and all(v and "CD16" in v for v in s.values()) and nd.get("cannot_be_formed") == ["draw"]
             and rec_nd["check3_pass_blocked_by_cast"] and "def walk(" not in src and "def roots_from_draw(" not in src,
             f"formed; stops { {k: (v or '')[:40] for k, v in s.items()} }; without the draw: {nd.get('cannot_be_formed')}")
    guard("CD16", cd16)
    def cd17():
        f1, _ = c17(); f2, _ = c17(shape="two"); f3, _ = c17(shape="three"); f4, _ = c17(shape="nojoin")
        s5a, s5b, s6 = stops(c17, tweak="z_missing"), stops(c17, tweak="unreached"), stops(c17, tweak="join_out")
        el = lambda r: [e.split(";")[-1] for e in r["affected_elements"]]
        case("CD17", el(f1) == [hx(P), hx(Z)] and f1["direction"] == "harder" and el(f2) == [hx(P)] and el(f3) == [] and f3["direction"] == "none"
             and f3.get("joins_without_element") and el(f4) == [] and f4["direction"] == "none" and "joins_without_element" not in f4
             and all(v and "CD17" in v for v in (s5a, s5b, s6)), f"(1) {el(f1)} (2) {el(f2)} (3) {el(f3)} (4) {el(f4)}; stops {s5a} | {s5b} | {s6}")
    guard("CD17", cd17)
    def cd18():
        r, _ = c17()
        want = [f"row;{hx(P - 5)};{hx(P)};fall_through_at_entry", f"member;{hx(Q)};{hx(P)};entry"]
        case("CD18", r["credit_rows"] == want and r["credit_rows_sha256"] == lsha(want) and r["affected_entry_list"] == [hx(P), hx(Z)],
             f"{r['credit_rows']}")
    guard("CD18", cd18)
    # ---------------------------------------------------------------- CD19 (HISTORY.md line 1095), through the lookup of IDL1
    def cd19():
        CL.lookup(exp, CL.T_1095, ["CD19"])
        ok = byc["(c20)"]["direction"] == "REVIEW_REQUIRED"                     # the m1 / b5 ids begin with dependents: formed as before
        m1x = copy.deepcopy(m1); m1x["figures"][0]["barred_dependent"] = [f"{hx(K)}@0x5010"]; s1 = stops(form, over={"m1": w("m1_cd19.json", m1x)})
        gx = copy.deepcopy(gap); rf = next(f for f in gx["figures"] if f["name"] == "not_padding_runs_in_passing_functions")
        rf["barred_dependent"] = [f"{hx(K)}@0x5070"]; s2 = stops(form, over={"gap": w("gap_cd19.json", gx)})
        case("CD19", ok and all(s and "CD19" in s for s in (s1, s2)), f"m1 id of no dependent: {s1} | gap run id of no dependent: {s2}")
    guard("CD19", cd19)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(a.module), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"cast_difference_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
