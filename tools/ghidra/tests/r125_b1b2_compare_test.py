"""Fixture test of tools\\ghidra\\r125_b1b2_compare.py, step (c8a) of HISTORY.md line 1401 NEXT (c) as line 1409 NEXT (c) (2) amends it:
BC1, BC2, BC2b, BC2c, BC6, BC8, BC9, BC12, BC13 (line 1396 (viii)), BC3, BC4, BC4b, BC5, BC7, BC10, BC11, BC14-BC18 (line 1401 (viii)) and
TG1, BC10b, BC11b, BC19 (line 1409 (vii)), Fable-derived, taken from the expected files through case_lookup.py (T_1396, T_1401, T_1409) before
any case runs. (TG) of line 1409: every case runs in a guard; an exception in its set-up gives FAIL for that case with the exception named,
and every later case is still run. Fixtures synthetic (opus-derived plumbing): outputs written directly, a hand-built classify result, B2,
callees, barred and constructs files. Functions: F BC1/BC16 (calls G), G B1 and B2 for the alignment rule, H BC2/BC15 (barred), J BC2b (calls
K, no instruction), L BC2c (calls M, unchanged summary, then N), P BC6, Q BC3, R / R2 / R3 BC4 (both / summary alone / record alone), S BC4b
(subclass), T BC5 (calls G), V BC19 (no v3 entry, changed by the both-rule variant alone), W BC8 (draw), X BC12 (calls G), Y BC13 (no v3
entry), Z BC14 (draw, credit-eligible).
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r125_b1b2_compare_test.py [--compare <copy>] [--no-ledger]
Writes C:\\TSW_Analysis\\Ledger\\r125_b1b2_compare_fixture_<UTC>.json unless --no-ledger; exit 0 when every case is OK."""
import os, sys, json, copy, shutil, hashlib, argparse, datetime, tempfile, importlib.util, contextlib, io
HERE = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(HERE); NB = r"C:\TSW_Analysis\next_batch"
EXP = {k: os.path.join(NB, f"expected_cases_line{k}.json") for k in ("1396", "1401", "1409")}
sys.path.insert(0, HERE); import case_lookup as CL
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
CLASS = {"F": "ALIGNMENT", "G": "ALIGNMENT", "H": "ALIGNMENT", "J": "ALIGNMENT", "K": "ALIGNMENT", "L": "ALIGNMENT", "N": "ALIGNMENT",
         "P": "LEA_ESP", "S": "OTHER_CAUSE", "T": "ALIGNMENT", "X": "ALIGNMENT", "Z": "ALIGNMENT"}
B2 = {"G": {"alignment": ["0x10"]}, "N": {"alignment": ["0x11"]}, "P": {"lea_esp": ["0x30"]}, "Q": {"alignment": ["0x40"]}, "R": {"alignment": ["0x41"]},
      "R2": {"alignment": ["0x42"]}, "R3": {"alignment": ["0x43"]}, "S": {"alignment": ["0x44"]}, "T": {"lea_esp": ["0x50"]}, "W": {"alignment": ["0x60"]},
      "X": {"lea_esp": ["0x70"]}, "Y": {"alignment": ["0x80"]}}
CALLEES = {"F": ["G"], "J": ["K"], "L": ["M"], "M": ["N"], "T": ["G"], "X": ["G"]}
# changes against the final output: (variant, part) per function; part 0 record, 1 summary
CHG = {"F": [("alignment", 0)], "G": [("alignment", 1)], "H": [("alignment", 0)], "J": [("alignment", 0)], "K": [("alignment", 1)], "L": [("alignment", 0)],
       "N": [("alignment", 1)], "P": [("lea_esp", 0)], "R": [("alignment", 0), ("alignment", 1)], "R2": [("alignment", 1)], "R3": [("alignment", 0)],
       "T": [("alignment", 0)], "V": [("both", 0)], "X": [("alignment", 0), ("lea_esp", 0)], "Y": [("alignment", 0)], "Z": [("alignment", 0)]}
ALL = sorted(set(CLASS) | set(B2) | {"M", "Q", "V", "W"})
NO_V3 = ("V", "Y")
DECLARED_CASES = ["expected-ids", "BC1", "BC2", "BC2b", "BC2c", "BC6", "BC3", "BC4", "BC4b", "BC5", "BC8", "BC12", "BC13", "BC14", "BC15", "BC19",
                  "BC11", "BC11b", "BC16", "BC9", "BC17", "BC7", "BC10", "BC10b", "BC18", "TG1"]   # MR5 of HISTORY.md line 1424: the cases the harness requires
IDS = {"1396":["BC1", "BC2", "BC2b", "BC2c", "BC6", "BC8", "BC9", "BC12", "BC13"],
       "1401": ["BC3", "BC4", "BC4b", "BC5", "BC7", "BC10", "BC11", "BC14", "BC15", "BC16", "BC17", "BC18"],
       "1409": ["TG1", "BC10b", "BC11b", "BC19"]}


def wj(p, d): json.dump(d, open(p, "w", encoding="utf-8")); return p


def output(t, tag, which, funcs):
    rp, sp = os.path.join(t, f"{tag}_r.jsonl"), os.path.join(t, f"{tag}_s.json")
    with open(rp, "w", encoding="utf-8") as f:
        for k in funcs:
            changed = which in [v for v, part in CHG.get(k, []) if part == 0]
            f.write(json.dumps({"function": k, "v": f"{k}-rec" + ("-rev" if changed else ""), "tool_sha256": tag}) + "\n")
    wj(sp, {"s": {k: [f"{k}-sum" + ("-rev" if which in [v for v, part in CHG.get(k, []) if part == 1] else "")] for k in funcs}, "d": {}})
    return rp, sp


def classify_result(funcs=ALL, barred=("H",)):
    fn = {}
    for k, c in CLASS.items():
        if k not in funcs: continue
        fn[k] = {"class": c}
        if c == "OTHER_CAUSE": fn[k].update(both_rule_variant_changes_final=True, both_rule_variant_restores_v3=True, review_required=True,
                                            classification_note="BOTH_RULES_REQUIRED_FOR_V3_RESTORATION")
    three = sorted(k for k, x in fn.items() if x["class"] != "OTHER_CAUSE")
    cnt = {c: sum(1 for x in fn.values() if x["class"] == c) for c in ("ALIGNMENT", "LEA_ESP", "BOTH", "OTHER_CAUSE")}
    sub = [k for k, x in fn.items() if x["class"] == "OTHER_CAUSE"]
    return {"artifact": "r119_variants", "mode": "classify", "stop": None, "functions": fn, "subclass": sub, "equal_with_variant_effect": [],
            "review_list": {"credit_eligible_three_classes": sorted(set(three) - set(barred)), "subclass_apart": sub, "r132_apart": []},
            "figures": {"raw_changed": len(fn), "alignment_only": cnt["ALIGNMENT"], "lea_only": cnt["LEA_ESP"], "both": cnt["BOTH"], "other_cause": cnt["OTHER_CAUSE"]}}


def guarded(rows, cid, thunk):
    """(TG): run one case; an exception gives FAIL for this case with the exception named."""
    try: ok, d = thunk()
    except Exception as ex: ok, d = False, f"set-up raised {type(ex).__name__}: {ex}"
    rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:600]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:220])


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--compare", default=os.path.join(GH, "r125_b1b2_compare.py")); ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    rows = []
    def ids_ok():
        CL.lookup(CL.load(EXP["1396"]), CL.T_1396, IDS["1396"]); CL.lookup(CL.load(EXP["1401"]), CL.T_1401, IDS["1401"]); CL.lookup(CL.load(EXP["1409"]), CL.T_1409, IDS["1409"])
        return True, "25 cases resolve in T_1396, T_1401 and T_1409"
    guarded(rows, "expected-ids", ids_ok)
    spec = importlib.util.spec_from_file_location("b1b2_ut", a.compare); C = importlib.util.module_from_spec(spec); spec.loader.exec_module(C)
    t = tempfile.mkdtemp(prefix="r125_bc_fx_"); n = [0]
    def world(funcs=ALL, cls=None, run_extra=None, draw=("F", "W", "Z"), bad_input=False, barred=("H",)):
        n[0] += 1; w = os.path.join(t, f"w{n[0]}"); os.makedirs(w)
        O = {v: output(w, v, v, funcs) for v in ("final", "alignment", "lea_esp", "both")}
        v3 = output(w, "v3", "final", [k for k in funcs if k not in NO_V3])
        run = {"artifact": "r119_variants", "mode": "run", "stop": None, "listed_fields": ["tool_sha256"], "control_differences_count": 0,
               "variants": {v: {"records": {"path": O[v][0], "sha256": sha(O[v][0])}, "summaries": {"path": O[v][1], "sha256": sha(O[v][1])}} for v in ("alignment", "lea_esp", "both")},
               "final": {"records": {"path": O["final"][0], "sha256": sha(O["final"][0])}, "summaries": {"path": O["final"][1], "sha256": sha(O["final"][1])}}}
        run.update(run_extra or {})
        dfile = wj(os.path.join(w, "draw.json"), list(draw))
        files = {"run": wj(os.path.join(w, "run.json"), run), "cls": wj(os.path.join(w, "cls.json"), cls or classify_result(funcs, barred)),
                 "b2": wj(os.path.join(w, "b2.json"), {"functions": {k: v for k, v in B2.items() if k in funcs}}),
                 "callees": wj(os.path.join(w, "callees.json"), CALLEES), "barred": wj(os.path.join(w, "barred.json"), {"barred": list(barred), "barred_dependent": []}),
                 "constructs": wj(os.path.join(w, "constructs.json"), {"draw": list(draw), "credited_coverage": [], "credited_review_count": [], "required_stratum_minimum": [],
                                                                        "inputs": {"draw": {"path": dfile, "sha256": "0" * 64 if bad_input else sha(dfile)}}})}
        args = ["--run-result", files["run"], sha(files["run"]), "--classify-result", files["cls"], sha(files["cls"]), "--v3", v3[0], sha(v3[0]), v3[1], sha(v3[1])]
        for k in ("b2", "callees", "barred", "constructs"): args += [f"--{k}", files[k], sha(files[k])]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try: rc, out = C.main(args + ["--out-dir", os.path.join(w, "out")])
            except BaseException as ex: return 9, {"crash": repr(ex)}, w
        return rc, json.load(open(out, encoding="utf-8")), w
    def pair(R, k, r): return next((p for p in R.get("pairs", []) if p["function"] == k and p["rule"] == r), {})
    def ret(R, k, r): return any(x["function"] == k and x["rule"] == r for x in R.get("returned", []))
    nofi = lambda p: p.get("formal_impact") is False and p.get("formal_impact_kind") is None and p.get("formal_impact_kinds") == []
    try:
        S = {}
        def base():
            if "R" not in S: S["rc"], S["R"], S["w"] = world()
            return S["rc"], S["R"], S["R"].get("aggregates", {}), f"rc {S['rc']} {S['R'].get('stop') or S['R'].get('crash') or ''}"
        def c_bc1():
            rc, R, ag, info = base(); p = pair(R, "F", "alignment")
            return (rc == 0 and p.get("class") == "B1_ONLY_EXPECTED_PROPAGATED_EFFECT" and p.get("chain") == ["F", "G"] and pair(R, "F", "lea_esp").get("class") == "AGREEMENT"
                    and ag["F"]["aggregate"] == "B1_DIRECTION_ONLY" and nofi(p)), f"{info} {p}"
        guarded(rows, "BC1", c_bc1)
        guarded(rows, "BC2", lambda: (lambda rc, R, ag, info: (rc == 0 and pair(R, "H", "alignment")["class"] == "UNEXPLAINED" and ret(R, "H", "alignment"), f"{info} {pair(R, 'H', 'alignment')}"))(*base()))
        guarded(rows, "BC2b", lambda: (lambda rc, R, ag, info: (rc == 0 and pair(R, "J", "alignment")["class"] == "UNEXPLAINED", f"{info} {pair(R, 'J', 'alignment')}"))(*base()))
        guarded(rows, "BC2c", lambda: (lambda rc, R, ag, info: (rc == 0 and pair(R, "L", "alignment")["class"] == "UNEXPLAINED", f"{info} {pair(R, 'L', 'alignment')}"))(*base()))
        def c_bc6():
            rc, R, ag, info = base()
            return (rc == 0 and pair(R, "P", "alignment")["class"] == pair(R, "P", "lea_esp")["class"] == "AGREEMENT" and ag["P"]["aggregate"] == "AGREEMENT"
                    and "formal_impact" not in pair(R, "P", "lea_esp")), f"{info} {ag.get('P')}"
        guarded(rows, "BC6", c_bc6)
        def c_bc3():
            rc, R, ag, info = base(); q = pair(R, "Q", "alignment")
            return rc == 0 and q["class"] == "B2_ONLY_LOCAL_INSTRUCTION_EFFECT" and q["instructions"] == ["0x40"] and nofi(q) and not ret(R, "Q", "alignment"), f"{info} {q}"
        guarded(rows, "BC3", c_bc3)
        def c_bc4():
            rc, R, ag, info = base()
            return (rc == 0 and all(pair(R, k, "alignment")["class"] == "UNEXPLAINED" and pair(R, k, "alignment")["b1"] is False and ret(R, k, "alignment") for k in ("R", "R2", "R3")),
                    f"{info} {[pair(R, k, 'alignment').get('class') for k in ('R', 'R2', 'R3')]}")
        guarded(rows, "BC4", c_bc4)
        def c_bc4b():
            rc, R, ag, info = base(); s = pair(R, "S", "alignment")
            return (rc == 0 and s["class"] == "B2_ONLY_LOCAL_INSTRUCTION_EFFECT" and nofi(s) and not ret(R, "S", "alignment") and ag["S"]["subclass_member"] is True
                    and ag["S"]["review_required"] is True), f"{info} {s} {ag.get('S')}"
        guarded(rows, "BC4b", c_bc4b)
        def c_bc5():
            rc, R, ag, info = base()
            return (rc == 0 and pair(R, "T", "alignment")["class"] == "B1_ONLY_EXPECTED_PROPAGATED_EFFECT" and pair(R, "T", "lea_esp")["class"] == "B2_ONLY_LOCAL_INSTRUCTION_EFFECT"
                    and ag["T"]["aggregate"] == "BOTH" and ag["T"]["unexplained"] is False and not ret(R, "T", "alignment") and not ret(R, "T", "lea_esp")), f"{info} {ag.get('T')}"
        guarded(rows, "BC5", c_bc5)
        def c_bc8():
            rc, R, ag, info = base(); wp = pair(R, "W", "alignment"); rnr = [x for x in R.get("reported_not_returned", []) if x["function"] == "W"]
            return rc == 0 and wp["class"] == "B2_ONLY_LOCAL_INSTRUCTION_EFFECT" and nofi(wp) and not ret(R, "W", "alignment") and rnr and rnr[0]["draw"] is True, f"{info} {wp} {rnr}"
        guarded(rows, "BC8", c_bc8)
        def c_bc12():
            rc, R, ag, info = base()
            return (rc == 0 and pair(R, "X", "alignment")["class"] == "B1_ONLY_EXPECTED_PROPAGATED_EFFECT" and pair(R, "X", "lea_esp")["class"] == "UNEXPLAINED"
                    and ag["X"]["aggregate"] == "BOTH" and ag["X"]["unexplained"] is True and ret(R, "X", "lea_esp")), f"{info} {ag.get('X')}"
        guarded(rows, "BC12", c_bc12)
        def c_bc13():
            rc, R, ag, info = base(); y = pair(R, "Y", "alignment")
            return rc == 0 and y["class"] == "UNEXPLAINED" and y.get("without_v3_entry") is True and ret(R, "Y", "alignment"), f"{info} {y}"
        guarded(rows, "BC13", c_bc13)
        def c_bc14():
            rc, R, ag, info = base(); z = pair(R, "Z", "alignment")
            return (rc == 0 and z["class"] == "UNEXPLAINED" and z["formal_impact"] is True and z["formal_impact_kind"] == "DRAW_MEMBERSHIP"
                    and z["formal_impact_kinds"] == ["DRAW_MEMBERSHIP", "CREDITED_HAND_REVIEW_POPULATION"] and ret(R, "Z", "alignment")), f"{info} {z}"
        guarded(rows, "BC14", c_bc14)
        guarded(rows, "BC15", lambda: (lambda rc, R, ag, info: (rc == 0 and nofi(pair(R, "H", "alignment")) and ret(R, "H", "alignment"), f"{info} {pair(R, 'H', 'alignment')}"))(*base()))
        def c_bc19():
            rc, R, ag, info = base()
            return (rc == 0 and "V" in R.get("universe", []) and pair(R, "V", "alignment").get("class") == pair(R, "V", "lea_esp").get("class") == "AGREEMENT"
                    and ag.get("V", {}).get("aggregate") == "AGREEMENT" and R["counts"]["functions"] == len(R["universe"])), f"{info} {ag.get('V')} {pair(R, 'V', 'alignment')}"
        guarded(rows, "BC19", c_bc19)
        def cls1(): return json.load(open(os.path.join(S["w"], "cls.json")))
        def c_bc11():
            rc, R, ag, info = base(); cn = R["counts"]
            bad = copy.deepcopy(R["pairs"]); bad.pop()
            fl, _, _ = C.checks(R["universe"], bad, R["aggregates"], cls1(), {"control_differences_count": 0, "stop": None}, {"H"}, set(), True)
            return (rc == 0 and cn["pairs"] == sum(cn["by_class"].values()) == 2 * len(R["universe"]) and cn["functions"] == sum(cn["by_aggregate"].values()) == len(R["universe"])
                    and "BC11-pairs-sum" in fl), f"{info} {cn} | dropped pair -> {sorted(fl)}"
        guarded(rows, "BC11", c_bc11)
        def c_bc11b():
            rc, R, ag, info = base(); aggs = dict(R["aggregates"]); aggs.pop(sorted(aggs)[0])
            fl, _, _ = C.checks(R["universe"], R["pairs"], aggs, cls1(), {"control_differences_count": 0, "stop": None}, {"H"}, set(), True)
            return rc == 0 and "BC11-functions-sum" in fl and "BC11-pairs-sum" not in fl, f"{info} dropped aggregate -> {sorted(fl)}"
        guarded(rows, "BC11b", c_bc11b)
        def c_bc16():
            rc, R, ag, info = base(); p = pair(R, "F", "alignment")
            c16 = classify_result(); c16["figures"]["alignment_only"] += 1; rc2, R2, _ = world(cls=c16); p2 = pair(R2, "F", "alignment")
            return (rc == 0 and nofi(p) and rc2 == 1 and p2["formal_impact"] is True and p2["formal_impact_kind"] == "STATED_INVARIANT" and "VB9-sum" in str(R2.get("stop"))), \
                f"{info} | sum failing: rc {rc2} {p2.get('formal_impact_kinds')} {R2.get('stop')}"
        guarded(rows, "BC16", c_bc16)
        def c_bc9():
            c16 = classify_result(); c16["figures"]["alignment_only"] += 1
            c_cred = classify_result(); c_cred["review_list"]["credit_eligible_three_classes"].append("H")
            runs = [("VB9", world(cls=c16)), ("VB10", world(run_extra={"control_differences_count": 1})), ("credited", world(cls=c_cred)), ("input", world(bad_input=True))]
            ok = all(r[0] == 1 and r[1].get("discrepancies") and pair(r[1], "F", "alignment").get("formal_impact_kinds") == ["STATED_INVARIANT"] for _, r in runs)
            return ok, f"{[(name, r[0], [d['check'] for d in r[1].get('discrepancies', [])]) for name, r in runs]}"
        guarded(rows, "BC9", c_bc9)
        def c_bc17():
            c17 = classify_result(); c17["review_list"]["subclass_apart"] = []; rc3, R3, _ = world(cls=c17); s3 = pair(R3, "S", "alignment")
            d = str(s3.get("formal_impact_other_description"))
            return (rc3 == 1 and s3["formal_impact"] is True and s3["formal_impact_kind"] == "OTHER_FORMAL_CONSTRUCT" and "VB14-review-list" in d and "r131 point 1 (a)" in d
                    and "STATED_INVARIANT" in d and ret(R3, "S", "alignment")), f"rc {rc3} {s3}"
        guarded(rows, "BC17", c_bc17)
        def c_bc7():
            rc4, R4, _ = world(funcs=["P", "Q"], draw=()); rc5, R5, _ = world(funcs=["P", "Q", "H"], draw=(), barred=("H",))
            return rc4 == 0 and R4.get("returned") == [] and rc5 == 0 and [x["function"] for x in R5.get("returned", [])] == ["H"], \
                f"clean: rc {rc4} {R4.get('returned')} {R4.get('stop')} | one: rc {rc5} {R5.get('returned')}"
        guarded(rows, "BC7", c_bc7)
        def c_bc10():
            rc, R, ag, info = base(); z = pair(R, "Z", "alignment"); h = pair(R, "H", "alignment"); s = pair(R, "S", "alignment")
            tam = [dict(z, formal_impact=False), dict(z, formal_impact_kind=None), dict(z, formal_impact_kind="NOT_A_KIND", formal_impact_kinds=["NOT_A_KIND"]),
                   dict(z, formal_impact_kind="CREDITED_HAND_REVIEW_POPULATION"), dict(z, formal_impact_kinds=["CREDITED_HAND_REVIEW_POPULATION", "DRAW_MEMBERSHIP"], formal_impact_kind="CREDITED_HAND_REVIEW_POPULATION"),
                   dict(z, formal_impact_kinds=["DRAW_MEMBERSHIP", "DRAW_MEMBERSHIP"]), dict(z, formal_impact_kinds=["DRAW_MEMBERSHIP", "OTHER_FORMAL_CONSTRUCT"]),
                   dict(z, formal_impact_kinds=["DRAW_MEMBERSHIP", "OTHER_FORMAL_CONSTRUCT"], formal_impact_other_description=" "), dict(z, formal_impact_other_description="a text"),
                   dict(h, formal_impact_kind="DRAW_MEMBERSHIP")]
            return rc == 0 and C.own_fields_check([z, h, s]) == [] and all(C.own_fields_check([x]) for x in tam), f"{[len(C.own_fields_check([x])) for x in tam]}"
        guarded(rows, "BC10", c_bc10)
        def c_bc10b():
            real = C.impact
            def corrupt(pairs, *ar, **kw):
                real(pairs, *ar, **kw)
                p = next(x for x in pairs if x["function"] == "Z" and x["rule"] == "alignment"); p["formal_impact_kind"] = "CREDITED_COVERAGE"
            C.impact = corrupt
            try: rc6, R6, _ = world()
            finally: C.impact = real
            dc = R6.get("declared_checks", {}).get("BC10-fields", {})
            return (rc6 == 1 and any(d["check"] == "BC10-fields" for d in R6.get("discrepancies", [])) and "BC10-fields" in str(R6.get("stop"))
                    and dc.get("form") == "other" and str(dc.get("description") or "").strip() != ""), f"rc {rc6} {R6.get('stop')} declared {dc}"
        guarded(rows, "BC10b", c_bc10b)
        def c_bc18():
            saved = C.DECLARED_CHECKS; outs = []
            try:
                for bad in ({"x": {}}, {"y": {"form": "other"}}):
                    C.DECLARED_CHECKS = bad; outs.append(world())
            finally: C.DECLARED_CHECKS = saved
            return all(r[0] == 1 and "(c132)" in str(r[1].get("stop")) and "pairs" not in r[1] for r in outs), f"{[(r[0], r[1].get('stop')) for r in outs]}"
        guarded(rows, "BC18", c_bc18)
        def c_tg1():
            probe = []; buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                guarded(probe, "probe-raises", lambda: (_ for _ in ()).throw(ValueError("probe")))
                guarded(probe, "probe-after", lambda: (True, "ran"))
            text = buf.getvalue()
            return (len(probe) == 2 and probe[0]["ok"] is False and "ValueError" in probe[0]["detail"] and probe[1]["ok"] is True
                    and "FAIL probe-raises" in text and "OK   probe-after" in text), f"{probe}"
        guarded(rows, "TG1", c_tg1)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)), "compare_sha256": sha(a.compare),
           "expected_sha256": {k: sha(p) for k, p in EXP.items()}, "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows),
           "basis": "BC cases Fable-derived (HISTORY.md lines 1396 (viii), 1401 (viii)); TG1, BC10b, BC11b, BC19 Fable-derived (line 1409 (vii)); the expected-ids check and the fixtures opus-derived"}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"r125_b1b2_compare_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p, sha(p)[:8])
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
