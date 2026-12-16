"""Fixture check of tools/ghidra/r4_reloc.py (step (5) part 5j; step (7b): RL8-RL17) against RL1-RL17 of tools/ghidra/bar_expected.json
(Fable's case texts, verbatim there; every id must be present and not superseded). Synthetic relocations, pushes and
bodies; no game file is read.
Writes C:\\TSW_Analysis\\Ledger\\r4_reloc_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r4_reloc_test.py [--module <path>] [--no-ledger]"""
import os, sys, json, hashlib, argparse, datetime, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH)
import r137_dependents as DEP
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
IDS = ["RL1", "RL2", "RL3", "RL4", "RL5", "RL6", "RL7", "RL8", "RL9", "RL10", "RL11", "RL12", "RL13", "RL14", "RL15", "RL16", "RL17"]
F, G, B = 0x1000, 0x2000, 0x3000                 # bodies 0x100 long; B barred
EXEC = [(0x1000, 0x4000)]; DATA_SLOT = 0x8000


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r4_reloc.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r4_reloc_ut", a.module); M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
    exp = json.load(open(os.path.join(GH, "bar_expected.json"), encoding="utf-8")); byid = {}
    for c in exp["cases"]: byid.setdefault(c["id"], []).append(c)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    def stops(fn, *x):
        try: fn(*x); return None
        except SystemExit as e: return str(e)
    live = [i for i in IDS if byid.get(i) and not any(c.get("superseded_by") for c in byid[i])]
    case("expected-ids", live == IDS, f"{len(live)} of {len(IDS)}")
    def finish():
        out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
               "module_sha256": sha(a.module), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "cases": rows,
               "passed": sum(r["ok"] for r in rows), "total": len(rows)}
        if not a.no_ledger:
            p = os.path.join(r"C:\TSW_Analysis\Ledger", f"r4_reloc_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
        print(f"{out['passed']}/{out['total']} OK")
        sys.exit(0 if out["passed"] == out["total"] else 1)
    def measure_built(*x, **k):
        # (step 7e-3a) a stop of the tool while a case's input is built is a failing case, not a crash (a crash is no catch)
        try: return M.measure(*x, **k)
        except SystemExit as e: case("stop-while-building-a-case", False, str(e)); finish()
    Bd = DEP.Bodies({e: [(e, e + 0xff)] for e in (F, G, B)})
    run = lambda rel, pushes, vt=frozenset(), barred=frozenset({B}): measure_built(rel, pushes, Bd.owners, EXEC, set(vt), set(), set(barred))
    st = lambda figs: figs[0]; pu = lambda figs: figs[1]
    # RL1: a data slot holding a non-entry instruction address of F, no validated context -> one stored element
    r1 = run({DATA_SLOT: F + 0x10}, [])
    case("RL1", st(r1)["raw"] == 1 and st(r1)["rows"][0]["where"] == "data" and pu(r1)["raw"] == 0, f"{st(r1)['raw']}")
    # RL2: the same slot with a validated target (an index row or a decoded direct transfer) -> no element
    r2 = run({DATA_SLOT: F + 0x10}, [], vt={F + 0x10})
    case("RL2", st(r2)["raw"] == 0, f"{st(r2)['raw']}")
    # RL3: a slot holding an entry -> no element; a slot holding an address inside a body that is no instruction start -> an element
    r3 = run({DATA_SLOT: F, DATA_SLOT + 4: F + 0x11}, [])
    case("RL3", st(r3)["raw"] == 1 and st(r3)["rows"][0]["target"] == hex(F + 0x11), f"{[r['target'] for r in st(r3)['rows']]}")
    # RL4: a push in G of a non-entry address of F -> one pushed element (other function), none stored (the push's
    # immediate slot is relocated too); the same push inside F -> own function
    r4 = run({G + 0x21: F + 0x10}, [(G, G + 0x20, G + 0x21, F + 0x10)])
    r4b = run({F + 0x41: F + 0x10}, [(F, F + 0x40, F + 0x41, F + 0x10)])
    case("RL4", pu(r4)["raw"] == 1 and pu(r4)["rows"][0]["pusher"] == "other_function" and st(r4)["raw"] == 0
         and pu(r4b)["rows"][0]["pusher"] == "own_function", f"{pu(r4)['sub_counts']} / {pu(r4b)['sub_counts']}")
    # RL5: the target's function, or the function holding the slot or the push, barred -> in `barred`; credited = raw -
    # barred; no barred_dependent
    r5 = run({DATA_SLOT: B + 0x10, B + 0x51: F + 0x10}, [(B, B + 0x60, B + 0x61, F + 0x20), (G, G + 0x60, G + 0x61, B + 0x30)])
    case("RL5", len(st(r5)["barred"]) == 2 and st(r5)["credited"] == st(r5)["raw"] - 2 and len(pu(r5)["barred"]) == 2 and pu(r5)["credited"] == 0
         and all("barred_dependent" not in f for f in r5) and stops(M.check, [dict(st(r5), barred_dependent=[])]) is not None,
         f"stored barred {st(r5)['barred']}, pushed barred {pu(r5)['barred']}")
    # RL6: each result holds the five marks verbatim and figure_kind code_location; without them the check fails
    marks = ["known-limit measurement only", "not validated control transfer", "not external-entry evidence", "not summary-failure evidence", "not naming evidence"]
    # (step 7d: a missing key or a stop of the check on the result is a failing case, not a crash)
    case("RL6", all(f.get("marks") == marks and f.get("figure_kind") == "code_location" for f in r5) and stops(M.check, r5) is None
         and stops(M.check, [dict(st(r5), marks=marks[:4])]) is not None and stops(M.check, [{k: v for k, v in st(r5).items() if k != "figure_kind"}]) is not None, "marks and kind")
    # RL7: the sub-counts add up to the totals
    case("RL7", all(sum(next(iter(f["sub_counts"].values())).values()) == f["raw"] for f in r5 + r4 + r3) and stops(M.check, [dict(st(r5), sub_counts={"where": {"data": 99}})]) is not None, "sums")
    # ---- step (7b): RL8-RL10 (HISTORY.md line 1002 (vi), cast (c19)) and RL11-RL17 (line 1007 (ix), r86 (b), casts (c23)-(c25)); Fable-derived
    src = open(a.module, encoding="utf-8").read()
    good_t, good_g = {"side": "tool", "function_list_sha256": "aa"}, {"side": "ghidra", "function_list_sha256": "aa"}
    good_c = {"target_sha256": "ee", "program_function_list_sha256": hashlib.sha256(b"0x1\n0x2").hexdigest()}
    ci = lambda t=good_t, g=good_g, c=good_c, ents=(2, 1): M.check_inputs(t, g, c, "aa", "ee", list(ents))
    s8 = [stops(ci, dict(good_t, function_list_sha256="bb")), stops(ci, good_t, dict(good_g, function_list_sha256="bb")),
          stops(ci, dict(good_t, side="ghidra")), stops(ci, good_t, dict(good_g, side="tool")),
          stops(ci, good_t, good_g, dict(good_c, target_sha256="ff")), stops(ci, good_t, good_g, dict(good_c, program_function_list_sha256="00" * 32)),
          stops(ci, good_t, good_g, good_c, (1, 2, 3))]
    case("RL8", ci() is True and all(x and "RL8" in x for x in s8) and "--inbound" not in src and "indexes_bind_to_this_function_list" not in src
         and '"--ghidra-links"' in src, f"{sum(bool(x) for x in s8)}/7 stops; inbound no input; field removed")
    vt9, sb9 = M.validation_sets({F + 0x10, F + 0x20}, {F + 0x10, F + 0x30}, {F + 0x40})
    r9 = measure_built({DATA_SLOT: F + 0x10, DATA_SLOT + 8: F + 0x20, DATA_SLOT + 16: F + 0x30, DATA_SLOT + 24: F + 0x40, G + 0x21: F + 0x20},
                   [(G, G + 0x20, G + 0x21, F + 0x20)], Bd.owners, EXEC, vt9, set(), {B}, seen_by=sb9)
    case("RL9", vt9 == {F + 0x10, F + 0x40} and sb9 == {F + 0x20: "tool", F + 0x30: "ghidra"}
         and [(r["target"], r.get("transfer_seen_by")) for r in st(r9)["rows"]] == [(hex(F + 0x20), "tool"), (hex(F + 0x30), "ghidra")]
         and st(r9)["transfer_seen_by_one_file"] == {"tool": 1, "ghidra": 1} and pu(r9)["transfer_seen_by_one_file"] == {"tool": 1, "ghidra": 0},
         f"{st(r9)['transfer_seen_by_one_file']} / {pu(r9)['transfer_seen_by_one_file']}")
    rel10 = {DATA_SLOT: F + 0x10, G + 0x21: F + 0x11, 0x3800: F + 0x12, F + 0x80: F + 0x13}
    r10 = measure_built(rel10, [], Bd.owners, EXEC, set(), set(), {B}, ins_ranges=[(G + 0x20, G + 0x25)])
    sec = {r["slot"]: (r["section"], r["body"]) for r in st(r10)["rows"]}
    case("RL10", sec == {hex(DATA_SLOT): ("not_in_executable_section", "in_no_function_body"), hex(G + 0x21): ("inside_decoded_instruction", "in_a_function_body"),
                         hex(0x3800): ("executable_section_in_no_decoded_instruction", "in_no_function_body"),
                         hex(F + 0x80): ("executable_section_in_no_decoded_instruction", "in_a_function_body")}
         and all(sum(v.values()) == st(r10)["raw"] for v in st(r10)["sub_counts"].values()), str(st(r10)["sub_counts"]))
    S0 = 0x8100; J = G + 0x40
    def tbl(rel, jumps, barred=frozenset({B}), owners=Bd.owners, matcher=True):
        return measure_built(rel, [], owners, EXEC, set(), set(), set(barred), jumps=jumps, table_matcher=matcher)
    run3 = {S0: F + 0x10, S0 + 4: F + 0x14, S0 + 8: F + 0x18, J + 3: S0}
    jm = [(G, J, 7, "jmp_mem", S0)]
    r11a, r11b = tbl(run3, jm), tbl(run3, jm, matcher=False)
    added = {"table_shaped", "mark", "run_start", "run_length", "addressed_by", "before_lowest_addressed_slot", "addressed_by_barred_function"}   # mark: RL18 (step 7e-2)
    strip11 = lambda rows: [{k: v for k, v in r.items() if k not in added} for r in rows]
    case("RL11", all(strip11(x["rows"]) == y["rows"] and x["raw"] == y["raw"] and x["barred"] == y["barred"] and x["credited"] == y["credited"]
                     for x, y in zip(r11a, r11b)) and st(r11a)["raw"] == 3, f"raw {st(r11a)['raw']} with, {st(r11b)['raw']} without the matcher")
    rows12 = st(r11a)["rows"]
    run3e = {S0: F + 0x10, S0 + 4: F, S0 + 8: F + 0x18, J + 3: S0}
    r12e = tbl(run3e, jm)
    case("RL12", [r["slot"] for r in rows12] == [hex(S0), hex(S0 + 4), hex(S0 + 8)] and all(r["table_shaped"] and r["run_start"] == hex(S0) and r["run_length"] == 3
                 and r["addressed_by"] == [{"instruction": hex(J), "function": hex(G)}] for r in rows12)
         and [r["slot"] for r in st(r12e)["rows"]] == [hex(S0), hex(S0 + 8)] and all(r["table_shaped"] and r["run_length"] == 3 for r in st(r12e)["rows"]),
         f"{[(r['slot'], r.get('run_length')) for r in rows12]} | entry in the run: {[(r['slot'], r.get('run_length')) for r in st(r12e)['rows']]}")
    none_ts = lambda figs: st(figs)["raw"] > 0 and not any(r["table_shaped"] for r in st(figs)["rows"])
    n13 = {"no addressing instruction": tbl({k: v for k, v in run3.items() if k != J + 3}, []),
           "an indirect call": tbl(run3, [(G, J, 7, "call_mem", S0)]),
           "a jump through a register loaded from the run": tbl(run3, [(G, J, 2, "jmp_reg", None)]),
           "a single slot": tbl({S0: F + 0x10, J + 3: S0}, jm),
           "two slots eight bytes apart": tbl({S0: F + 0x10, S0 + 8: F + 0x18, J + 3: S0}, jm),
           "a displacement four bytes before the run": tbl({S0: F + 0x10, S0 + 4: F + 0x14, S0 + 8: F + 0x18, J + 3: S0 - 4}, [(G, J, 7, "jmp_mem", S0 - 4)]),
           "a displacement just behind the run": tbl({S0: F + 0x10, S0 + 4: F + 0x14, S0 + 8: F + 0x18, J + 3: S0 + 12}, [(G, J, 7, "jmp_mem", S0 + 12)]),
           "a displacement in no relocation slot": tbl({k: v for k, v in run3.items() if k != J + 3}, jm),
           "the jump in no function body": tbl({S0: F + 0x10, S0 + 4: F + 0x14, S0 + 8: F + 0x18, 0x3803: S0}, [(G, 0x3800, 7, "jmp_mem", S0)])}
    case("RL13", all(none_ts(v) for v in n13.values()), "; ".join(k for k, v in n13.items() if not none_ts(v)) or "none table-shaped in all nine")
    ruling = open(r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_step7_controls_rulings_20261116.txt", encoding="utf-8").read().splitlines()
    tsb = st(r11a)["table_shaped"]
    case("RL14", tsb["mark"] == ruling[26].strip() == "TABLE_SHAPED_NOT_VALIDATED" and tsb["does_not_become"] == [l.strip() for l in ruling[32:37]]
         and "no table validation" in M.SLOT_VALIDATION and "no slot is left out" in M.SLOT_VALIDATION and '"slot_validation": SLOT_VALIDATION' in src
         and stops(M.check, [dict(st(r11a), table_shaped=dict(tsb, mark="x"))]) is not None
         and stops(M.check, [dict(st(r11a), table_shaped={k: v for k, v in tsb.items() if k != "does_not_become"})]) is not None,
         f"mark {tsb['mark']}; five lines from ruling lines 33-37")
    rel15 = {**run3, DATA_SLOT: B + 0x10, 0x3800: F + 0x20, B + 0x51: F + 0x30}
    r15 = tbl(rel15, jm); s15 = st(r15); t15, n15 = s15["table_shaped"], s15["not_table_shaped"]
    adds = all(t15[k] + n15[k] == ({"raw": s15["raw"], "barred": len(s15["barred"]), "credited": s15["credited"]})[k] for k in ("raw", "barred", "credited"))
    cells = all(sum(blk["location"][c][k] for c in M.LOCATIONS) == blk[k] for blk in (t15, n15, {"location": s15["location"], "raw": s15["raw"],
                "barred": len(s15["barred"]), "credited": s15["credited"]}) for k in ("raw", "barred", "credited"))
    Bd5 = DEP.Bodies({e: [(e, e + 0xff)] for e in (F, G, B, 0x5000)})
    s15stop = stops(M.measure, {0x5010: F + 0x10}, [], Bd5.owners, EXEC, set(), set(), set())
    bad15 = dict(s15, not_table_shaped=dict(n15, raw=n15["raw"] + 1, location=dict(n15["location"], outside_executable_sections=dict(n15["location"]["outside_executable_sections"], raw=n15["location"]["outside_executable_sections"]["raw"] + 1))))   # cells consistent: only the cross-sum fails
    case("RL15", adds and cells and set(s15["location"]) == set(M.LOCATIONS) and s15["location"]["outside_executable_sections"]["barred"] == 1
         and s15["location"]["inside_function_body"]["raw"] == 1 and s15["location"]["executable_section_no_function_body"]["raw"] == 1
         and bool(s15stop and "RL15" in s15stop) and M.check(r15) and "table_shaped + not_table_shaped" in (stops(M.check, [bad15]) or "") and "barred_dependent" not in json.dumps(r15)
         and "location" not in pu(r15) and "table_shaped" not in pu(r15), f"{s15['location']} | stop: {s15stop}")
    jb = [(B, B + 0x40, 7, "jmp_mem", S0 + 4)]; rel16 = {S0: F + 0x10, S0 + 4: F + 0x14, S0 + 8: F + 0x18, B + 0x43: S0 + 4}
    r16 = tbl(rel16, jb); t16 = st(r16)["table_shaped"]
    case("RL16", t16["before_lowest_addressed_slot"] == 1 and t16["at_or_after_lowest_addressed_slot"] == 2 and t16["raw"] == 3
         and t16["addressed_by_barred_function"] == 3 and st(r16)["barred"] == [] and t16["barred"] == 0, str({k: t16[k] for k in ("raw", "barred", "before_lowest_addressed_slot", "addressed_by_barred_function")}))
    import glob, re
    tools_dir = os.path.dirname(GH); key = "table" + "_shaped"
    allowed = {os.path.join(GH, "r4_reloc.py"), os.path.join(GH, "tests", "r4_reloc_test.py")}
    readers = sorted(os.path.relpath(p, tools_dir) for p in glob.glob(os.path.join(tools_dir, "**", "*.py"), recursive=True)
                     if os.path.abspath(p) not in allowed and not os.path.basename(p).startswith("_mut_") and key in open(p, encoding="utf-8", errors="replace").read())
    writes = re.findall(r"open\([^)]*,\s*\"[wxa]b?\"", src)
    case("RL17", readers == [] and len(writes) == 1 and src.count("json.dump(") == 1 and "index" not in src[src.index("p = os.path.join(a.out_dir"):],
         f"other readers {readers}; writes {writes}")
    # ---- step (7e-2): RL18 (HISTORY.md line 1049 (vi); Fable-derived), its case taken through the lookup of IDL1 (line 1069)
    sys.path.insert(0, os.path.join(GH, "tests")); import case_lookup as CL
    try: CL.file_id_map(exp); CL.lookup(exp, CL.T_GAP, ["RL18"]); ids18 = True; d18 = "RL18 found once, live, mapped"
    except LookupError as e: ids18, d18 = False, str(e)
    case("expected-ids-RL18", ids18, d18)
    def rl18():
        import copy
        f18 = r16 + r15; tsr = [r for r in st(r16)["rows"] if r["table_shaped"]]
        ok_res = M.check_table_marks(r16) and M.check_table_marks(r15) and all(r.get("mark") == M.TABLE_MARK for r in tsr) and len(tsr) == 3
        no_blk = copy.deepcopy(r16); del no_blk[0]["table_shaped"]["mark"]
        no_row = copy.deepcopy(r16); del no_row[0]["rows"][0]["mark"]
        s_blk, s_row = stops(M.check_table_marks, no_blk), stops(M.check_table_marks, no_row)
        lines = M.report_lines(r16); tl = [l for l in lines if "table_shaped" in l and "not_table_shaped" not in l]
        ok_lines = len(tl) == 1 and M.TABLE_MARK in tl[0] and str(t16["raw"]) in tl[0] and "addressed_by_barred_function 3" in tl[0] and M.check_report_lines(lines)
        s_line = stops(M.check_report_lines, lines + ["stored_relocated_nonentry table_shaped: raw 3 barred 0 credited 3"])
        # (step 7e-3a: the exception for lines on the other sub-class is taken out by cast (c35) and RL20, HISTORY.md line 1079 (iii))
        case("RL18", ok_res and ok_lines and all(s and "RL18" in s for s in (s_blk, s_row, s_line))
             and "check_table_marks(figs); lines = report_lines(figs); check_report_lines(lines)" in src,
             f"rows marked {len(tsr)}; formatted line: {tl[0][:90] if tl else None}; stops {s_blk} | {s_row} | {s_line}")
    try: rl18()
    except BaseException as e: case("RL18", False, f"crashed: {e!r}")
    # ---- step (7e-3a): RL19, RL20 (HISTORY.md line 1079 (vi); casts (c24), (c25), (c35); Fable-derived), through the lookup of IDL1
    try: CL.lookup(exp, CL.T_1079, ["RL19", "RL20"]); case("expected-ids-1079", True, "RL19, RL20 found once, live")
    except LookupError as e: case("expected-ids-1079", False, str(e))
    def rl19():
        import copy
        rel19 = {S0: F + 0x10, S0 + 4: B + 0x10, J + 3: S0}                       # a run of two; the jump of G addresses it
        a19 = tbl(rel19, jm, barred={G, B}); cc = st(a19)["cast_c24_c25"]
        b19 = tbl(rel19, jm, barred={G, B, F}); cc2 = st(b19)["cast_c24_c25"]
        ok = (cc["mark"] == M.TABLE_MARK and cc["primary_formed_without_matcher"] is True and cc["elements_c25"] == [hex(S0)] and cc["elements_c25_count"] == 1
              and cc2["elements_c25"] == [] and cc2["elements_c25_count"] == 0 and M.check_table_marks(a19)
              and st(a19)["barred"] == [hex(S0 + 4)] and all(r["addressed_by_barred_function"] for r in st(a19)["rows"]))
        rows = copy.deepcopy(st(a19)["rows"]); rows[0]["barred"] = True                    # barred through the addressing function only
        s_row = stops(M.check_primary_without_matcher, rows, {G, B})
        no_mark = copy.deepcopy(a19); del no_mark[0]["cast_c24_c25"]["mark"]; s_mark = stops(M.check_table_marks, no_mark)
        lines = M.report_lines(a19); cl = [l for l in lines if "cast_c24_c25" in l]
        ok = ok and len(cl) == 1 and M.TABLE_MARK in cl[0] and "elements_c25 1" in cl[0] and all(s and "RL19" in s for s in (s_row, s_mark))
        case("RL19", ok, f"elements {cc['elements_c25']} / with the target barred {cc2['elements_c25']}; row check {s_row}; block {s_mark}")
    try: rl19()
    except BaseException as e: case("RL19", False, f"crashed: {e!r}")
    def rl20():
        import copy
        nts = st(r16)["not_table_shaped"]
        no_mark = copy.deepcopy(r16); del no_mark[0]["not_table_shaped"]["mark"]; s_blk = stops(M.check_table_marks, no_mark)
        lines = M.report_lines(r16); nl = [l for l in lines if "not_table_shaped" in l]
        s_line = stops(M.check_report_lines, ["stored_relocated_nonentry: not_table_shaped raw 0 barred 0 credited 0"])
        case("RL20", nts["mark"] == M.TABLE_MARK and len(nl) == 1 and M.TABLE_MARK in nl[0] and M.check_report_lines(lines)
             and all(s and "RL20" in s for s in (s_blk,)) and bool(s_line and "RL18" in s_line),
             f"block marked; line {nl[0][:80] if nl else None}; stops {s_blk} | {s_line}")
    try: rl20()
    except BaseException as e: case("RL20", False, f"crashed: {e!r}")
    finish()


if __name__ == "__main__":
    main()
