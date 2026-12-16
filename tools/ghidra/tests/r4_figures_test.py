"""Fixture check of tools/ghidra/r4_figures.py (step (5) part 5b of HISTORY.md line 970's NEXT) against
tools/ghidra/bar_expected.json: M1, M2, M3, M5 (TABLE O, R4 measurements) and M7a-M7e, M7g, M7h', M7i, M7j (TABLES r76-r80
and r81-r85), Fable's case texts, verbatim in the expected file; every case id must be present there and not superseded.
Synthetic function list, bar list and dependents record in a temporary folder; no game file is read.
Writes C:\\TSW_Analysis\\Ledger\\r4_figures_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r4_figures_test.py [--module <path>] [--no-ledger]"""
import os, sys, json, hashlib, argparse, datetime, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, GH)
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
ST = "FUNCTION_BOUNDARY_INPUT_DEFECT"
B, F, G, K, H, X = 0x2000, 0x2100, 0x2200, 0x2300, 0x2400, 0x2500
IDS = ["M1", "M2", "M3", "M5", "M7a", "M7b", "M7c", "M7d", "M7e", "M7g", "M7h'", "M7i", "M7j", "M9", "M9'"]
FL_CONTENT = "c" * 64          # the measurement's own content hash of the function list (fixture value)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r4_figures.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r4_figures_ut", a.module); R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)
    exp = json.load(open(os.path.join(GH, "bar_expected.json"), encoding="utf-8"))
    byid = {}
    for c in exp["cases"]: byid.setdefault(c["id"], []).append(c)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    def stops(fn, *args, **kw):
        try: fn(*args, **kw); return None
        except SystemExit as e: return str(e)
    live = [i for i in IDS if not any(c.get("superseded_by") for c in byid.get(i, [])) and byid.get(i)]
    case("expected-ids", live == IDS, f"present and not superseded: {len(live)} of {len(IDS)}")
    tmp = tempfile.mkdtemp(prefix="r4fig_fx_")
    def w(name, obj):
        p = os.path.join(tmp, name); json.dump(obj, open(p, "w"), indent=1); return p
    fl = w("function_list.json", {"functions": [{"entry": hex(e), "source": "DEFAULT", "external": False} for e in (B, F, G, K, H, X)]})
    barp = w("bar.json", {"entries": [{"function_entry": hex(B), "input_status": ST, "reason": "fixture"}]})
    bar = R.load_bar(barp, fl, {})
    deprec = {"artifact": "r137_dependents", "function_list_sha256": FL_CONTENT, "function_list_file_sha256": sha(fl),
              "bar_list_sha256": bar.sha256, "dependents": [{"entry": hex(e), "class": "both", "barred": [hex(B)]} for e in (F, G, K)]}
    depp = w("dependents.json", deprec)
    fn = lambda e: {"id": hex(e), "functions": [e], "selector": None}
    five = [fn(e) for e in (B, F, G, K, H)]

    # M1: the bar list is required through the loader; the result's block holds file, hash, every entry with status,
    # reason and whether it occurs in the population
    s1 = stops(R.load_bar, None, fl, {})
    blk = R.bar_block(bar, [F, G, H]); blk2 = R.bar_block(bar, [B, F])
    case("M1", bool(s1 and "M1" in s1) and blk["file"] == "bar.json" and blk["sha256"] == sha(barp)
         and blk["entries"] == [{"entry": hex(B), "input_status": ST, "reason": "fixture", "in_population": False}]
         and blk2["entries"][0]["in_population"] is True, f"no list -> {s1}; block {blk['entries']}")
    # M2: a place belongs to a barred function when any function its row records is on the list
    places = [{"id": "gap1", "functions": [F, B], "selector": None}, {"id": "gap2", "functions": [F, H], "selector": None},
              {"id": "gap3", "functions": [B], "selector": None}]
    m2 = R.figure("m2_fixture", "code_location", places, bar, None)
    case("M2", m2["barred"] == ["gap1", "gap3"], f"barred {m2['barred']}")
    # M3: raw, barred (the elements, by address), credited = raw - barred; descriptive counts included
    m3 = R.figure("m3_fixture_descriptive", "code_location", places, bar, None)
    case("M3", m3["raw"] == 3 and m3["barred"] == ["gap1", "gap3"] and m3["credited"] == 1 and "barred_dependent" not in m3,
         f"raw {m3['raw']} barred {m3['barred']} credited {m3['credited']}")
    # M5: a population without a barred element: raw = the pre-change figure, credited = raw
    nob = [fn(e) for e in (F, H, X)]
    m5 = R.figure("m5_fixture", "code_location", nob, bar, None)
    pre = len(nob)
    case("M5", m5["raw"] == pre and m5["credited"] == m5["raw"] and m5["barred"] == [], f"raw {m5['raw']} = pre-change {pre} = credited {m5['credited']}")
    # M7a: every figure names its kind; a figure without a kind fails the check; an unknown kind stops
    deps = R.load_dependents(depp, sha(depp), FL_CONTENT, sha(fl), bar.sha256)
    good = {"figures": [R.figure("m7a_fixture", "function_level_derived", five, bar, deps)]}
    nokind = {"figures": [{k: v for k, v in good["figures"][0].items() if k != "figure_kind"}]}
    sa1 = stops(R.check_figures, nokind); sa2 = stops(R.figure, "x", "function_level", five, bar, deps)
    sa3 = stops(R.figure, "affected_functions", "code_location", five, bar, deps)
    case("M7a", stops(R.check_figures, good) is None and bool(sa1 and "M7a" in sa1) and bool(sa2 and "M7a" in sa2) and bool(sa3 and "cast kind" in sa3),
         "kind present passes; missing kind stops; unknown kind stops; a cast figure with another kind stops")
    # M7b: function_level_derived in four parts, the two lists disjoint (a barred element that is also in the
    # dependents set is in `barred` only)
    deprec2 = dict(deprec, dependents=deprec["dependents"] + [{"entry": hex(B), "class": "both", "barred": [hex(B)]}])
    depp2 = w("dependents_with_barred.json", deprec2)
    deps2 = R.load_dependents(depp2, sha(depp2), FL_CONTENT, sha(fl), bar.sha256)
    m7b = R.figure("m7b_fixture", "function_level_derived", five, bar, deps2)
    bad_both = {"figures": [dict(m7b, barred_dependent=m7b["barred_dependent"] + [hex(B)], credited=m7b["credited"] - 1)]}
    sb = stops(R.check_figures, bad_both)
    case("M7b", m7b["barred"] == [hex(B)] and m7b["barred_dependent"] == [hex(F), hex(G), hex(K)] and m7b["credited"] == 1
         and not set(m7b["barred"]) & set(m7b["barred_dependent"]) and bool(sb and "both lists" in sb),
         f"barred {m7b['barred']} dependent {m7b['barred_dependent']} credited {m7b['credited']}; an element in both lists stops")
    # M7c: the record is pinned by SHA-256; its function-list and bar-list hashes must equal the measurement's own;
    # no record, another hash or another list -> STOP; a function_level_derived figure without a record stops
    c1 = stops(R.load_dependents, None, None, FL_CONTENT, sha(fl), bar.sha256)
    c2 = stops(R.load_dependents, depp, "0" * 64, FL_CONTENT, sha(fl), bar.sha256)
    c3 = stops(R.load_dependents, depp, sha(depp), "d" * 64, sha(fl), bar.sha256)
    c4 = stops(R.load_dependents, depp, sha(depp), FL_CONTENT, "e" * 64, bar.sha256)
    c5 = stops(R.load_dependents, depp, sha(depp), FL_CONTENT, sha(fl), "f" * 64)
    c6 = stops(R.figure, "m7c_fixture", "function_level_derived", five, bar, None)
    c7 = stops(R.load_dependents, depp, None, FL_CONTENT, sha(fl), bar.sha256)
    case("M7c", all(x and "M7c" in x for x in (c1, c2, c3, c4, c5, c6, c7)) and deps == frozenset({F, G, K}),
         "no record / not pinned / another hash / another function list (content, file) / another bar list / figure without record: all stop")
    # M7d: a code_location figure holds no barred_dependent, also when a dependents set is given
    m7d = R.figure("m7d_fixture", "code_location", five, bar, deps)
    bad_cl = {"figures": [dict(m7d, barred_dependent=[])]}
    sd = stops(R.check_figures, bad_cl)
    case("M7d", "barred_dependent" not in m7d and m7d["credited"] == 4 and bool(sd and "M7d" in sd), f"{ {k: m7d[k] for k in ('raw', 'barred', 'credited')} }; barred_dependent on it stops")
    # M7e: the five-function fixture: a pass count over the five gives raw 5, barred 1, barred_dependent 3, credited 1
    m7e = R.figure("m7e_pass_count", "function_level_derived", five, bar, deps)
    case("M7e", (m7e["raw"], len(m7e["barred"]), len(m7e["barred_dependent"]), m7e["credited"]) == (5, 1, 3, 1),
         f"raw {m7e['raw']} barred {len(m7e['barred'])} dependent {len(m7e['barred_dependent'])} credited {m7e['credited']}")
    # M7g: empty dependents set, no barred element: credited = raw = the pre-change figure
    deprec0 = dict(deprec, dependents=[]); depp0 = w("dependents_empty.json", deprec0)
    deps0 = R.load_dependents(depp0, sha(depp0), FL_CONTENT, sha(fl), bar.sha256)
    m7g = R.figure("m7g_fixture", "function_level_derived", nob, bar, deps0)
    case("M7g", deps0 == frozenset() and m7g["credited"] == m7g["raw"] == len(nob) and m7g["barred"] == m7g["barred_dependent"] == [],
         f"raw {m7g['raw']} = credited {m7g['credited']} = pre-change {len(nob)}")
    # M7h': function_structural: raw, barred, credited = raw - barred, dependents shown beside it, no barred_dependent
    m7h = R.figure("functions_with_multi_range_bodies", "function_structural", five, bar, deps)
    sh = stops(R.check_figures, {"figures": [dict(m7h, barred_dependent=m7h["dependent_functions_not_subtracted"])]})
    case("M7h'", m7h["raw"] == 5 and len(m7h["barred"]) == 1 and m7h["credited"] == 4 and len(m7h["dependent_functions_not_subtracted"]) == 3
         and "barred_dependent" not in m7h and stops(R.check_figures, {"figures": [m7h]}) is None and bool(sh and "M7h'" in sh),
         f"raw 5 barred 1 credited {m7h['credited']} beside {m7h['dependent_functions_not_subtracted']}")
    # M7i: location_by_summary: run in B, run in F (passing, dependent), run in H (passing, not dependent) -> 3, 1, 1, 1;
    # a run attributed to a barred function is in `barred` only (here a run of F's selection that also lies in B)
    runs = [{"id": "run_B", "functions": [B], "selector": B}, {"id": "run_F", "functions": [F], "selector": F},
            {"id": "run_H", "functions": [H], "selector": H}]
    m7i = R.figure("padding_runs_in_passing_functions", "location_by_summary", runs, bar, deps)
    runs2 = runs + [{"id": "run_FB", "functions": [F, B], "selector": F}]
    m7i2 = R.figure("not_padding_runs_in_passing_functions", "location_by_summary", runs2, bar, deps)
    case("M7i", (m7i["raw"], m7i["barred"], m7i["barred_dependent"], m7i["credited"]) == (3, ["run_B"], ["run_F"], 1)
         and m7i2["barred"] == ["run_B", "run_FB"] and m7i2["barred_dependent"] == ["run_F"] and m7i2["credited"] == 1,
         f"{m7i['raw']} / {m7i['barred']} / {m7i['barred_dependent']} / {m7i['credited']}; run in B and F: barred only")
    # M7j: affected_passing_summary_functions is given in the four parts
    m7j = R.figure("affected_passing_summary_functions", "function_level_derived", five, bar, deps)
    sj = stops(R.figure, "affected_passing_summary_functions", "function_structural", five, bar, deps)
    case("M7j", R.FIGURE_KINDS.get("affected_passing_summary_functions") == "function_level_derived"
         and {"raw", "barred", "barred_dependent", "credited"} <= set(m7j) and bool(sj and "cast kind" in sj),
         "four parts; another kind stops")
    # M9 (step 7b; HISTORY.md line 1002 (vi), cast (c20); Fable-derived): the four figures of (c20) are location_by_summary in
    # FIGURE_KINDS; another kind -> STOP
    four = ["bounded derived ESP-write sites", "join sites", "verifier: d_mov_esp_r_without_token", "referenced unreached addresses: JUMP_TABLE (x)"]
    places = [{"id": "p_F", "functions": [F], "selector": F}]
    ok9 = all(R.cast_kind(n) == "location_by_summary" for n in four) and all(R.figure(n, "location_by_summary", places, bar, deps)["figure_kind"] == "location_by_summary" for n in four)
    s9 = [stops(R.figure, n, "code_location", places, bar, deps) for n in four] + [stops(R.figure_from_count, four[0], 1, [], "x")]
    case("M9", ok9 and all(x and "M9" in x for x in s9), f"{sum(bool(x) for x in s9)}/5 stops")
    # M9' (step 7d; HISTORY.md line 1048 (iv), cast (c20), r82 (ii), r77; Fable-derived): the B-5 figures M8 listed
    lbs = ["ESP-write row: EBP-based restore: leave", "verifier: d_mov_lea_xchg_esp_writes_reached: derived | exact | modeled",
           "verifier: d_ebp_restores_without_proven_frame", "verifier: d_of_these_with_a_MERGE_entry", "verifier: d_identity_noops_reached"]
    cl = ["verifier: d_identity_noops_decoded_all"]; fld = ["closure: x", "closure instruction level: x"]
    want = {**{n: "location_by_summary" for n in lbs}, **{n: "code_location" for n in cl}, **{n: "function_level_derived" for n in fld}}
    kinds_ok = all(R.cast_kind(n) == k for n, k in want.items())
    other = {"location_by_summary": "code_location", "code_location": "location_by_summary", "function_level_derived": "function_structural"}
    s9p = [stops(R.figure, n, other[k], places, bar, deps) for n, k in want.items()]
    def formed_as(n, k):
        try: return R.figure(n, k, places, bar, deps)["figure_kind"] == k
        except SystemExit: return False                                   # a stop on the cast kind is a failing case, not a crash
    formed = all(formed_as(n, k) for n, k in want.items())
    b5src = open(os.path.join(GH, "r4_b5.py"), encoding="utf-8").read()
    case("M9'", kinds_ok and formed and all(x and "M9" in x for x in s9p) and "applied by Opus" not in b5src,
         f"cast kinds {kinds_ok}; {sum(bool(x) for x in s9p)}/{len(s9p)} other kinds stop; kind_basis without 'applied by Opus' {'applied by Opus' not in b5src}")
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(a.module), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"r4_figures_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
