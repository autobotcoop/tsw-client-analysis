"""Fixture test of tools\\ghidra\\r119_variants.py, step (c7) of HISTORY.md line 1401 NEXT (c): VB4, VB5, VB7, VB8, VB10, VB11 (line 1386 (x)),
VB1, VB2, VB3, VB3b, VB6, VB9, VB13 (line 1389 (ix)), VB6b-VB6f, VB14, VB15 (line 1401 (viii)), Fable-derived, taken from the expected files
through case_lookup.py (T_1386, T_1389, T_1401) before any case runs. Fixtures synthetic (opus-derived plumbing):
  --run: a two-function tool whose flags ALIGN and LEA decide one record each; the final outputs are the unchanged tool's.
  --classify: six outputs written directly (v3, final, alignment, lea_esp, both) with one function per row of the table below, and a run
  result naming them. f1 VB1 (and the G of VB4), f2 VB2 (barred), f3 VB3 (barred-dependent), f4 VB3b, f5 VB6/VB6c, f6 VB6b, f7 VB6d
  (barred), f8 VB13, f9 VB6f, f10 VB4 (summary change only, calls f1), f11 VB5, f12 v3 only, f13 v4 only, f14 untouched.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r119_variants_test.py [--variants <copy>] [--no-ledger]
Writes C:\\TSW_Analysis\\Ledger\\r119_variants_fixture_<UTC>.json unless --no-ledger; exit 0 when every case is OK."""
import os, sys, json, copy, shutil, hashlib, argparse, datetime, tempfile, importlib.util, contextlib, io
HERE = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(HERE); NB = r"C:\TSW_Analysis\next_batch"
EXP = {k: os.path.join(NB, f"expected_cases_line{k}.json") for k in ("1386", "1389", "1401")}
sys.path.insert(0, HERE); import case_lookup as CL
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
N1, N2 = "BOTH_RULES_REQUIRED_FOR_V3_RESTORATION", "BOTH_RULES_HAVE_JOINT_EFFECT_WITH_OTHER_V4_CHANGE"
TOOL = '''import sys, json, os
ALIGN = True
LEA = True
out = sys.argv[1]
recs = {"0x1": "A" if ALIGN else "a", "0x2": "B" if LEA else "b"}
with open(os.path.join(out, "r.jsonl"), "w") as f:
    for k, v in recs.items(): f.write(json.dumps({"function": k, "v": v, "tool_sha256": "x"}) + "\\n")
json.dump({"s": {k: [v + "_summary"] for k, v in recs.items()}, "d": {}}, open(os.path.join(out, "s.json"), "w"))
'''
# per function: (record value, summary value) in v3, final, alignment, lea_esp, both (None: absent)
T = {"f1": ["A", "B", "A", "B", "A"], "f2": ["A", "B", "B", "A", "A"], "f3": ["A", "B", "C", "D", "A"], "f4": ["A", "B", "C", "B", "C"],
     "f5": ["A", "B", "B", "B", "B"], "f6": ["A", "B", "B", "B", "A"], "f7": ["A", "B", "B", "B", "C"], "f8": ["A", "A", "C", "A", "C"],
     "f9": ["A", "A", "A", "A", "C"], "f11": ["A"] * 5, "f12": ["A", None, None, None, None], "f13": [None, "A", "A", "A", "A"], "f14": ["Z"] * 5}
S10 = ["s1", "s2", "s1", "s2", "s1"]   # f10: the record equal everywhere, the summary changes


def wj(p, d): json.dump(d, open(p, "w", encoding="utf-8")); return p


def outputs(t, i, tag):
    rp, sp = os.path.join(t, f"{tag}_r.jsonl"), os.path.join(t, f"{tag}_s.json")
    with open(rp, "w", encoding="utf-8") as f:
        for k, v in T.items():
            if v[i] is not None: f.write(json.dumps({"function": k, "v": v[i], "tool_sha256": f"{tag}"}) + "\n")
        f.write(json.dumps({"function": "f10", "v": "X", "tool_sha256": tag}) + "\n")
    s = {k: [v[i]] for k, v in T.items() if v[i] is not None}; s["f10"] = [S10[i]]
    wj(sp, {"s": s, "d": {}}); return rp, sp


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--variants", default=os.path.join(GH, "r119_variants.py")); ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    rows = []
    def case(cid, ok, d=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:600]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:220])
    try:
        CL.lookup(CL.load(EXP["1386"]), CL.T_1386, ["VB4", "VB5", "VB7", "VB8", "VB10", "VB11"])
        CL.lookup(CL.load(EXP["1389"]), CL.T_1389, ["VB1", "VB2", "VB3", "VB3b", "VB6", "VB9", "VB13"])
        CL.lookup(CL.load(EXP["1401"]), CL.T_1401, ["VB6b", "VB6c", "VB6d", "VB6e", "VB6f", "VB14", "VB15"])
        case("expected-ids", True, "20 VB cases resolve in T_1386, T_1389, T_1401")
    except LookupError as e:
        case("expected-ids", False, e)
    spec = importlib.util.spec_from_file_location("variants_ut", a.variants); V = importlib.util.module_from_spec(spec); spec.loader.exec_module(V)
    t = tempfile.mkdtemp(prefix="r119_var_fx_")
    def call(args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try: rc, out = V.main(args + ["--out-dir", os.path.join(t, "out")])
            except BaseException as ex: return 9, {"crash": repr(ex)}
        return rc, json.load(open(out, encoding="utf-8"))
    try:
        # ---------------- --run: VB10, VB11
        tool = os.path.join(t, "tool.py"); open(tool, "w", encoding="utf-8", newline="\n").write(TOOL); th = sha(tool)
        fin = os.path.join(t, "final"); os.makedirs(fin); import subprocess
        subprocess.run([sys.executable, "-I", tool, fin], check=True)
        def rspec(tag, align_count=1, final_r=None):
            sp = {"tool_files": [tool], "variants": {"alignment": [{"file": "tool.py", "old": "ALIGN = True", "new": "ALIGN = False", "count": align_count}],
                                                     "lea_esp": [{"file": "tool.py", "old": "LEA = True", "new": "LEA = False", "count": 1}]},
                  "command": [sys.executable, "-I", "{tool_dir}" + os.sep + "tool.py", "{out_dir}"], "outputs": {"records": "r.jsonl", "summaries": "s.json"},
                  "final": {"records": [final_r or os.path.join(fin, "r.jsonl"), sha(final_r or os.path.join(fin, "r.jsonl"))], "summaries": [os.path.join(fin, "s.json"), sha(os.path.join(fin, "s.json"))]},
                  "listed_fields": ["tool_sha256"]}
            p = wj(os.path.join(t, f"spec_{tag}.json"), sp); return ["--run", "--spec", p, sha(p), "--work", os.path.join(t, f"work_{tag}")]
        rc, r = call(rspec("ok"))
        vv = r.get("variants", {})
        def recs(v): return {json.loads(l)["function"]: json.loads(l)["v"] for l in open(vv[v]["records"]["path"], encoding="utf-8") if l.strip()}
        good = rc == 0 and r.get("stop") is None and sha(tool) == th and r.get("tool_files_in_place", {}).get("tool.py") == th
        eff = good and recs("alignment") == {"0x1": "a", "0x2": "B"} and recs("lea_esp") == {"0x1": "A", "0x2": "b"} and recs("both") == {"0x1": "a", "0x2": "b"} \
            and recs("none") == {"0x1": "A", "0x2": "B"} and vv["alignment"]["summaries"]["sha256"] != r["final"]["summaries"]["sha256"] \
            and vv["alignment"]["tool_files"]["tool.py"] != th and vv["none"]["tool_files"]["tool.py"] == th
        bad = os.path.join(t, "final_bad_r.jsonl"); open(bad, "w").write(json.dumps({"function": "0x1", "v": "Q", "tool_sha256": "x"}) + "\n" + json.dumps({"function": "0x2", "v": "B", "tool_sha256": "x"}) + "\n")
        rc2, r2 = call(rspec("bad", final_r=bad))
        case("VB10", good and eff and rc2 == 1 and "VB10" in str(r2.get("stop")) and sha(tool) == th,
             f"control: rc {rc} {r.get('stop') or r.get('crash')} effects {eff} | final differing: rc {rc2} {r2.get('stop')}")
        rc3, r3 = call(rspec("count", align_count=2))
        case("VB11", rc3 == 1 and "VB11" in str(r3.get("stop")), f"rc {rc3} {r3.get('stop') or r3.get('crash')}")
        # ---------------- --classify
        names = ["v3", "final", "alignment", "lea_esp", "both"]; O = {n: outputs(t, i, n) for i, n in enumerate(names)}
        run = {"artifact": "r119_variants", "mode": "run", "stop": None, "listed_fields": ["tool_sha256"],
               "variants": {n: {"records": {"path": O[n][0], "sha256": sha(O[n][0])}, "summaries": {"path": O[n][1], "sha256": sha(O[n][1])}} for n in names[2:]},
               "final": {k: {"path": p, "sha256": sha(p)} for k, p in zip(("records", "summaries"), O["final"])}}
        rr = wj(os.path.join(t, "run.json"), run)
        b2 = wj(os.path.join(t, "b2.json"), {"functions": {"f1": {"alignment": ["0x10"], "lea_esp": [], "and_esp_count": 1, "lea_esp_count": 0},
                                                           "f11": {"alignment": ["0x20"], "lea_esp": [], "and_esp_count": 2, "lea_esp_count": 1}}})
        ce = wj(os.path.join(t, "callees.json"), {"f10": ["f1", "f14"]})
        ba = wj(os.path.join(t, "barred.json"), {"barred": ["f2", "f7"], "barred_dependent": ["f3"]})
        rv = wj(os.path.join(t, "reviews.json"), ["f6", "f7"])
        rc, R = call(["--classify", "--run-result", rr, sha(rr), "--v3", O["v3"][0], sha(O["v3"][0]), O["v3"][1], sha(O["v3"][1]), "--b2", b2, sha(b2),
                      "--callees", ce, sha(ce), "--barred", ba, sha(ba), "--reviews", rv, sha(rv)])
        fn = R.get("functions", {}); F = R.get("figures", {}); RL = R.get("review_list", {}); SF = R.get("subclass_figures", {})
        cl = lambda k: fn.get(k, {}).get("class"); rest = lambda k: [fn.get(k, {}).get(x) for x in V.REST]
        four = lambda k: [fn.get(k, {}).get(x) for x in ("both_rule_variant_changes_final", "both_rule_variant_restores_v3", "review_required", "classification_note")]
        listed = set(RL.get("credit_eligible_three_classes", [])) | set(RL.get("subclass_apart", [])) | set(RL.get("r132_apart", []))
        info = f"rc {rc} {R.get('stop') or R.get('crash') or ''}"
        case("VB1", rc == 0 and cl("f1") == "ALIGNMENT" and rest("f1") == [True, False, True, False], f"{info} {cl('f1')} {rest('f1')}")
        case("VB2", rc == 0 and cl("f2") == "LEA_ESP" and rest("f2") == [False, True, True, False], f"{info} {cl('f2')} {rest('f2')}")
        case("VB3", rc == 0 and cl("f3") == "BOTH" and rest("f3") == [False, False, True, False], f"{info} {cl('f3')} {rest('f3')}")
        case("VB3b", rc == 0 and cl("f4") == "ALIGNMENT" and rest("f4") == [False, False, False, True] and "f4" in RL.get("credit_eligible_three_classes", []), f"{info} {cl('f4')} {rest('f4')}")
        case("VB6", rc == 0 and cl("f5") == "OTHER_CAUSE" and fn["f5"].get("classification_note") is None and rest("f5") == [False, False, False, True] and "f5" not in listed, f"{info} {fn.get('f5')}")
        case("VB6b", rc == 0 and cl("f6") == "OTHER_CAUSE" and four("f6") == [True, True, True, N1] and rest("f6") == [False, False, True, False] and "f6" in RL.get("subclass_apart", [])
             and "f6" not in RL.get("credit_eligible_three_classes", []) and F.get("alignment_only") == 3 and F.get("lea_only") == 1 and F.get("both") == 1, f"{info} {four('f6')} {rest('f6')}")
        case("VB6c", rc == 0 and four("f5") == [False, False, False, None] and "f5" not in listed, f"{info} {four('f5')}")
        case("VB6d", rc == 0 and cl("f7") == "OTHER_CAUSE" and four("f7") == [True, False, True, N2] and rest("f7") == [False, False, False, True] and "f7" in R.get("subclass", []) and "f7" in RL.get("subclass_apart", []), f"{info} {four('f7')} {rest('f7')}")
        # VB6e: the result's own check on tampered fields
        def tamper(k, **kv): x = copy.deepcopy(R); x["functions"][k].update(kv); return V.own_check(x, {"f2", "f7"}, {"f3"})
        e1 = tamper("f5", both_rule_variant_restores_v3=True); e2 = tamper("f6", review_required=False); e3 = tamper("f7", classification_note=N1)
        e4 = tamper("f5", classification_note=N2); e5 = tamper("f6", classification_note="SOMETHING_ELSE")
        case("VB6e", rc == 0 and all(any("VB6e" in x for x in e) for e in (e1, e2, e3, e4, e5)) and V.own_check(R, {"f2", "f7"}, {"f3"}) == [], f"{[len(e) for e in (e1, e2, e3, e4, e5)]}")
        f9 = [e for e in R.get("equal_with_variant_effect", []) if e.get("function") == "f9"]
        case("VB6f", rc == 0 and "f9" not in fn and R.get("r132_functions") == ["f9"] and f9 and f9[0].get("both_rule_variant_changes_final") is True and f9[0].get("review_required") is True
             and f9[0].get("mark") and F.get("r132") == 1 and F.get("other_cause") == 3 and SF.get("raw") == 2 and "f9" in RL.get("r132_apart", []) and set(R.get("r132_options", {})) >= {"a", "b"}, f"{info} {f9} {F.get('r132')}")
        x = copy.deepcopy(R); x["figures"]["alignment_only"] += 1; e1 = V.own_check(x, {"f2", "f7"}, {"f3"})
        x = copy.deepcopy(R); x["functions"]["f1"]["v3_not_restored_by_these_variants"] = True; e2 = V.own_check(x, {"f2", "f7"}, {"f3"})
        case("VB9", rc == 0 and F.get("raw_changed") == 8 == F.get("alignment_only", 0) + F.get("lea_only", 0) + F.get("both", 0) + F.get("other_cause", 0)
             and "VB9-sum" in e1 and any("VB9-fourth-field" in y for y in e2), f"{info} {F} | {e1} {e2}")
        f8 = [e for e in R.get("equal_with_variant_effect", []) if e.get("function") == "f8"]
        case("VB13", rc == 0 and "f8" not in fn and f8 and not f8[0].get("r132") and F.get("equal_with_variant_effect") == 2 and "f11" not in fn and "f14" not in fn, f"{info} {f8}")
        b1a = {e["function"]: e["b1_callees"] for e in R.get("b1_alone", [])}
        case("VB4", rc == 0 and cl("f10") == "ALIGNMENT" and b1a.get("f10") == ["f1"] and "f1" not in b1a, f"{info} {b1a}")
        case("VB5", rc == 0 and R.get("b2_alone") == ["f11"], f"{info} {R.get('b2_alone')}")
        case("VB7", rc == 0 and R.get("unmatched") == {"v3_only": ["f12"], "v4_only": ["f13"]} and F.get("unmatched") == 2, f"{info} {R.get('unmatched')}")
        case("VB8", rc == 0 and R.get("barred") == ["f2"] and R.get("barred_dependent") == ["f3"] and RL.get("credit_eligible_three_classes") == ["f1", "f10", "f4"] and F.get("credited_review_population") == 3, f"{info} {RL}")
        x1 = copy.deepcopy(R); x1["review_list"]["subclass_apart"] = ["f6", "f7", "f5"]; e1 = V.own_check(x1, {"f2", "f7"}, {"f3"})
        x2 = copy.deepcopy(R); x2["review_list"]["subclass_apart"] = ["f6"]; e2 = V.own_check(x2, {"f2", "f7"}, {"f3"})
        case("VB14", rc == 0 and RL.get("subclass_apart") == ["f6", "f7"] and SF == {"raw": 2, "barred": 1, "barred_dependent": 0, "neither": 1, "reviewed": 2, "credited_reviewed": 1, "reviewed_barred": 1, "reviewed_barred_dependent": 0}
             and not set(RL.get("credit_eligible_three_classes", [])) & {"f6", "f7"} and any("without review_required" in y for y in e1) and any("member missing" in y for y in e2), f"{info} {SF} | {e1} {e2}")
        case("VB15", rc == 0 and F.get("other_cause") == 3 and F.get("other_cause_note_restores") == 1 and F.get("other_cause_note_joint") == 1 and F.get("other_cause_rest") == 1, f"{info} {F}")
    finally:
        shutil.rmtree(t, ignore_errors=True)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)), "variants_sha256": sha(a.variants),
           "expected_sha256": {k: sha(p) for k, p in EXP.items()}, "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows),
           "basis": "VB cases Fable-derived (HISTORY.md lines 1386 (x), 1389 (ix), 1401 (viii)); the expected-ids check and the fixtures opus-derived"}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"r119_variants_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p, sha(p)[:8])
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
