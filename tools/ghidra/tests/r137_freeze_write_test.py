"""Fixture check of tools/ghidra/r137_freeze_write.py (FR7, HISTORY.md line 1002 (vi)) and r137_freeze_check.py (FR8, line
1095 (vi)), both taken through the lookup of IDL1 (tests/case_lookup.py). Synthetic function list, bar list, link files and
dependents record (r137_dependents' unchanged builder), a synthetic step-(8) record naming the bar list's SHA-256; the DRAFT,
the frozen scripts and libmatch_candidates.tsv are read (hashes only). No game file, no project.
Writes C:\\TSW_Analysis\\Ledger\\freeze_write_fixture_<UTC>.json unless --no-ledger.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r137_freeze_write_test.py [--writer <copy>] [--check <copy>] [--no-ledger]"""
import os, sys, json, copy, hashlib, argparse, datetime, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH); sys.path.insert(0, os.path.join(GH, "tests"))
import case_lookup as CL, r137_dependents as DEP, r137_freeze as FZ, r137_text_gate as TG
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"
DRAFT = r"C:\TSW_Analysis\SOP\SOP-REV-001_Rev1.37_DRAFT.txt"


def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--writer", default=os.path.join(GH, "r137_freeze_write.py")); ap.add_argument("--check", default=os.path.join(GH, "r137_freeze_check.py"))
    ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    W = load("freeze_write_ut", a.writer); C = load("freeze_check_ut", a.check)
    rows = []
    def case(cid, ok, d=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:400]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:200])
    def stops(fn, *x, **k):
        try: fn(*x, **k); return None
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"
    def guard(cid, fn):
        try: fn()
        except BaseException as e: case(cid, False, f"crashed: {e!r}")
    exp = CL.load(os.path.join(GH, "bar_expected.json"))
    try:
        CL.lookup(exp, "TABLE step 7 (freeze record)", ["FR7"]); CL.lookup(exp, CL.T_1095, ["FR8"]); CL.lookup(exp, CL.T_1102, ["FR9", "FR10"]); CL.lookup(exp, CL.T_1103, ["FR11"])
        CL.lookup(exp, CL.T_1146, ["FR13"]); CL.lookup(exp, CL.T_1151, ["FR14"]); CL.lookup(exp, CL.T_1203, ["FR12'", "FR15"])
        c12 = [c for c in exp["cases"] if c.get("id") == "FR12"]
        if len(c12) != 1 or c12[0].get("superseded_by") != ["FR12'"]: raise LookupError("FR12 is not marked superseded by FR12'")
        case("expected-ids", True, "FR7, FR8, FR9, FR10, FR11, FR13, FR14; FR12', FR15 (T_1203); FR12 superseded")
    except LookupError as e: case("expected-ids", False, str(e))
    tmp = tempfile.mkdtemp(prefix="freeze_fx_")
    def w(name, obj):
        p = os.path.join(tmp, name); json.dump(obj, open(p, "w", encoding="utf-8"), indent=1); return p
    Bf, A, C0 = 0x901280, 0x9013a0, 0xc00000
    body = {Bf: [(Bf, A - 1)], A: [(A, A + 0xf)], C0: [(C0, C0 + 0xf)]}
    fl = w("fl.json", {"functions": [{"entry": hx(e), "source": "DEFAULT", "external": False, "body": [[hx(lo), hx(hi)] for lo, hi in r]} for e, r in sorted(body.items())]})
    bar = w("bar.json", {"entries": [{"function_entry": hx(Bf), "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "fixture"}]})
    import r137_bar
    b = r137_bar.load(bar, fl, {}); flc = DEP.function_list_sha256(body)
    base = {"artifact": "r137_links", "function_list_sha256": flc, "function_list_file_sha256": sha(fl), "bar_list_sha256": b.sha256, "decoder": "fx", "producer_sha256": "fx"}
    rows_ = [[Bf, A - 5, 5, "jump", [C0], None], [C0, C0, 5, "call", [C0 + 8], None]]
    gl = w("ghidra.json", dict(base, side="ghidra", rows=rows_)); tl = w("tool.json", dict(base, side="tool", rows=rows_))
    dep = w("dep.json", DEP.build(fl, bar, tl, gl))
    s8 = w("step8.json", {"bar_list_sha256_recorded_at_step_8": sha(bar)})
    s8x = w("step8_other.json", {"bar_list_sha256_recorded_at_step_8": "0" * 64})
    # FR12 / FR13 fixture (opus-derived layout): a store of two files, an index, a string index, and a gate record of the mode freeze
    def mk_store(name):
        d = os.path.join(tmp, name); os.makedirs(os.path.join(d, "functions"))
        for a_ in ("0x401000", "0x401010"): open(os.path.join(d, "functions", f"{a_}.c"), "w", encoding="utf-8").write(f"// fx {a_}\n")
        json.dump({"functions": [{"address": "0x401000"}, {"address": "0x401010"}]}, open(os.path.join(d, "decompile-index.json"), "w"))
        si = os.path.join(tmp, name + "_strings.json"); json.dump({"strings": {}}, open(si, "w")); return d, si
    droot, sidx = mk_store("store")
    # FR14 fixture (opus-derived layout): a scope file; the gate record names it and holds the not-refreshed address Bf, an entry of the bar list
    scp = w("r137_r99_scope.json", {"artifact": "r137_r99_scope", "flow_refresh": [], "not_applicable": [{"address": hx(Bf)}]})
    NR = [{"address": hx(Bf), "targeted_refresh": "not applicable"}]
    # FR12' / FR15 fixture (opus-derived layout; HISTORY.md line 1203 (ix), line 1209 (iii)): the gate record's inputs beside it in tmp,
    # the four ruling files in a rulings folder, a fixture project folder whose content hash the merged result names
    PD = os.path.join(tmp, "proj"); os.makedirs(PD); open(os.path.join(PD, "fx.gpr"), "w").write("fixture project\n")
    RD = os.path.join(tmp, "rulings"); os.makedirs(RD)
    RF = []
    for i in (1, 2, 3, 4):
        p_ = os.path.join(RD, f"fx_R{i}.txt"); open(p_, "w").write(f"fixture ruling R{i}\n"); RF.append({"id": f"R{i}", "file": os.path.basename(p_), "sha256": sha(p_)})
    INP = {"merged_result": w("in_merged.json", {"artifact": "r137_text_freshness_merge", "project_content_hash": TG.tree_hash(PD)}),
           "table": w("in_table.json", {"t": 1}), "marking": w("in_marking.json", {"m": 1}), "population": w("in_population.json", {"p": 1}),
           "characterization": w("in_charz.json", {"c": 1}), "list_result": w("in_list_result.json", {"l": 1}), "repair_result": w("in_repair.json", {"r": 1}),
           "disposition_file": w("in_disposition.json", {"artifact": "r137_r100_disposition", "parts": {"D": {"addresses": [{"address": "0x500"}]},
                                                                                                         "E": {"addresses": [{"address": "0x600"}, {"address": "0x700"}]}}})}
    def TD(**kw):
        td = {"requirements": {k_: True for k_, _ in TG.REQ}, "rulings": copy.deepcopy(RF), "r108_disposition": {"option": "(b)", "file": "fx_R4.txt", "sha256": RF[3]["sha256"], "line": 51},
              "part_b": {"count": 0}, "final_rows": [{"function_entry": "0x500", "part": "D"}, {"function_entry": "0x600", "part": "E"}, {"function_entry": "0x700", "part": "E"}],
              "host_interrupted_rows": [], "stale_text_metadata": {"total": 0}, "substantive_drift": {"count": 0}, "invalid_configuration_attempts": {"count": 0},
              "inputs": {k_: {"file": os.path.basename(p_), "sha256": sha(p_)} for k_, p_ in INP.items()}}
        td.update(kw); return td
    def gate_rec(name, d=droot, si=sidx, sc=None, td=None, **kw):
        sc = sc or scp
        g = {"artifact": "r137_text_gate", "mode": "freeze", "verdict": "freeze may be written",
             "freeze": {"function_list": {"file": "fl.json", "file_sha256": sha(fl)}, "text_disposition": TD() if td is None else td},
             "store": TG.store_hashes(d, si), "flow_scope": {"file": os.path.basename(sc), "sha256": sha(sc)}, "not_refreshed": NR}
        g.update(kw); return w(name, g)
    gp = gate_rec("gate.json")
    def FW(fl_, bar_, s8_, s8sha, tl_, gl_, dep_, depsha, draft_, gate=None, gate_sha=None, d=None, si=None, sc=None, rd=None, pd=None, **k):
        g_ = gp if gate is None else gate
        return W.form(fl_, bar_, s8_, s8sha, tl_, gl_, dep_, depsha, draft_, g_ or None, gate_sha or (sha(g_) if g_ else None), decomp_root=d or droot,
                      strings_index=si or sidx, scope_path=sc or scp, rulings_dir=rd or RD, project_dir=pd or PD, **k)
    def fr7():
        rec = FW(fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT)
        rp = w("freeze.json", dict(rec, utc="fx")); d, ref = FZ.load(rp, sha(rp))
        s1 = stops(FW, fl, bar, s8x, sha(s8x), tl, gl, dep, sha(dep), DRAFT)
        s2 = stops(FW, fl, bar, s8, "0" * 64, tl, gl, dep, sha(dep), DRAFT)
        ok = (rec["bar_list"]["sha256"] == sha(bar) and rec["bar_list"]["entries"] == [{"entry": hx(Bf), "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT"}]
              and rec["function_list"] == {"file": "fl.json", "file_sha256": sha(fl), "entries_sha256": flc} and rec["dependents_record"]["sha256"] == sha(dep)
              and rec["draft"]["sha256"] == sha(DRAFT) and set(W.FROZEN_SCRIPTS) <= set(rec["scripts"]) and rec["libmatch_candidates"]["seh_prolog_set"]
              and d["artifact"] == "r137_freeze_record")
        case("FR7", ok and all(s and "FR7" in s for s in (s1, s2)), f"record loads; another recorded hash: {s1} | another step-8 hash: {s2}")
        return rp
    st = {}
    guard("FR7", lambda: st.__setitem__("fr", fr7()))
    def fr8():
        rp = st["fr"]; fr, _ = FZ.load(rp, sha(rp))
        r4 = w("r4.json", {"artifact": "r4_gap", "inputs": {"function_list_sha256": flc, "function_list_file_sha256": sha(fl), "bar_list_sha256": b.sha256,
                                                             "dependents_sha256": sha(dep), "tool_links_sha256": sha(tl)}})
        cd = w("cd.json", {"artifact": "cast_difference", "inputs": {"dependents": {"file": "dep.json", "sha256": sha(dep)}}})
        dg = w("dg.json", {"artifact": "override_typed_diagnostic", "inputs": {"function_list_file_sha256": sha(fl), "bar_list_file_sha256": sha(bar),
                           "tool_links_sha256": sha(tl), "approved_ghidra_links_sha256": sha(gl), "approved_dependents_record_sha256": sha(dep)},
                           "diagnostic_dependents_record": {"function_list_sha256": flc, "function_list_file_sha256": sha(fl), "bar_list_sha256": b.sha256,
                                                            "tool_links_sha256": sha(tl), "ghidra_links_sha256": "1" * 64}})
        sm = w("summ.json", {"s": {}, "d": {}, "desc_flow_sha256": "x", "function_list_file_sha256": sha(fl)})          # opus-derived: the summary dump's row
        held = [C.check_artifact(p, fr) for p in (dep, tl, gl, r4, cd, dg, sm)]
        r4x = w("r4x.json", {"artifact": "r4_reloc", "inputs": {"function_list_sha256": flc, "dependents_sha256": "0" * 64}})
        dgx = json.load(open(dg)); dgx["inputs"]["function_list_file_sha256"] = "0" * 64; dgx = w("dgx.json", dgx)
        none = w("none.json", {"artifact": "r4_m1", "inputs": {"other": 1}})
        smx = w("summx.json", {"s": {}, "d": {}, "desc_flow_sha256": "x", "function_list_file_sha256": "0" * 64})
        s = [stops(C.check_artifact, p, fr) for p in (r4x, dgx, none, smx)]
        case("FR8", len(held) == 7 and all(h["fields_held"] for h in held) and held[-1]["artifact"] == "r4_summ" and all(x and "FR8" in x for x in s), f"held {len(held)}; stops {s}")
    guard("FR8", fr8)
    import shutil
    def wt(p, t): os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w", encoding="utf-8").write(t); return p
    def fr9():
        c = os.path.join(tmp, "clo"); wt(os.path.join(c, "listed.py"), "import os\nimport helper1\n"); wt(os.path.join(c, "helper1.py"), "from helper2 import x\n")
        wt(os.path.join(c, "helper2.py"), "x = 1\n"); wt(os.path.join(c, "helper3.py"), "y = 1\n")
        scripts, listed, added = W.frozen_scripts(gh=c, listed=["listed.py"])
        ok1 = set(scripts) == {"listed.py", "helper1.py", "helper2.py"} and added == ["helper1.py", "helper2.py"]
        wt(os.path.join(c, "listed2.py"), "import broken\n"); wt(os.path.join(c, "broken.py"), "def (:\n")
        s1 = stops(W.frozen_scripts, c, ["listed2.py"])
        s9m = stops(W.frozen_scripts, c, ["listed.py", "not_a_file.py"])                     # FR9-m (HISTORY.md line 1209 (iv))
        rec = FW(fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT)
        ok2 = all(n in rec["scripts"] for n in W.FROZEN_SCRIPTS + W.ENTRY_SCRIPTS) and set(rec["scripts_added_by_closure"]) <= set(rec["scripts"])
        case("FR9", ok1 and ok2 and s1 and "FR9" in s1 and s9m and "FR9" in s9m,
             f"closure of a helper's helper {ok1}; real record holds listed + entry scripts {ok2} ({len(rec['scripts'])} scripts, "
             f"{len(rec['scripts_added_by_closure'])} by the closure); unparseable {s1}; FR9-m a listed name that is no file {s9m}")
    guard("FR9", fr9)
    def fixture_hold():
        h = os.path.join(tmp, "hold"); a_ = wt(os.path.join(h, "a.py"), "a = 1\n"); b_ = wt(os.path.join(h, "b.py"), "b = 1\n")
        ef = wt(os.path.join(h, "r137_earlier_files.py"), "e = 1\n")
        lm = os.path.join(h, "libmatch_candidates.tsv"); shutil.copyfile(W.LIBMATCH, lm); el = wt(os.path.join(h, "r137_earlier_files.json"), "{}\n")
        import libsig
        rec = {"scripts": {n: sha(os.path.join(h, n)) for n in ("a.py", "b.py", "r137_earlier_files.py")},
               "libmatch_candidates": {"file": "libmatch_candidates.tsv", "sha256": sha(lm), "seh_prolog_set": [f"{x:#x}" for x in sorted(libsig.seh_prologs({}))]},
               "earlier_files_list": {"file": "r137_earlier_files.json", "sha256": sha(el)},
               "text_store": dict(TG.store_hashes(droot, sidx), flow_scope={"file": os.path.basename(scp), "sha256": sha(scp)})}
        return h, rec, a_, b_, ef, lm, el
    HK = {"decomp_root": droot, "strings_index": sidx, "scope_path": scp}
    def fr10():
        h, rec, a_, b_, ef, lm, el = fixture_hold()
        ok = len(C.hold(rec, gh=h, **HK)) == 9
        open(a_, "a").write("#"); s1 = stops(C.hold, rec, h, **HK); open(a_, "w").write("a = 1\n")
        os.rename(b_, b_ + ".x"); s2 = stops(C.hold, rec, h, **HK); os.rename(b_ + ".x", b_)
        open(lm, "ab").write(b"\n"); s3 = stops(C.hold, rec, h, **HK)
        case("FR10", ok and all(x and "FR10" in x for x in (s1, s2, s3)), f"unchanged passes {ok} | one byte {s1} | missing {s2} | table file {s3}")
    guard("FR10", fr10)
    def fr11():
        rec = FW(fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT)
        ok = all(n in rec["scripts"] for n in W.FR11_SCRIPTS) and rec["earlier_files_list"] == {"file": "r137_earlier_files.json", "sha256": sha(W.EARLIER_LIST)}
        h, rec2, a_, b_, ef, lm, el = fixture_hold()
        open(el, "a").write(" "); s1 = stops(C.hold, rec2, h, **HK); open(el, "w").write("{}\n")
        open(ef, "a").write("#"); s2 = stops(C.hold, rec2, h, **HK)
        case("FR11", ok and s1 and "FR11" in s1 and s2 and "FR10" in s2, f"writer holds both scripts and the list {ok} | list changed {s1} | scan script changed {s2}")
    guard("FR11", fr11)
    def fr12():
        rec = FW(fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT)
        want12 = dict({"gate_record": {"file": "gate.json", "sha256": sha(gp)}}, **TG.store_hashes(droot, sidx))
        ok = {k: rec["text_store"].get(k) for k in want12} == want12 \
            and all(n in rec["scripts"] for n in W.FR12_SCRIPTS) and set(rec["scripts_added_by_closure"]) <= set(rec["scripts"])
        sub = []
        sub.append(("no --text-gate", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=False)))
        sub.append(("another SHA-256", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate_sha="0" * 64)))
        sub.append(("a record of the mode refresh", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=gate_rec("g_refresh.json", mode="refresh"))))
        sub.append(("the verdict disposition required", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=gate_rec("g_disp.json", verdict="disposition required"))))
        sub.append(("a record of another function list", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT,
                                                         gate=gate_rec("g_fl.json", freeze={"function_list": {"file": "fl.json", "file_sha256": "0" * 64}, "text_disposition": TD()}))))   # FR12-fl (line 1214)
        d2, si2 = mk_store("store_fr12a"); g2 = gate_rec("g_a.json", d=d2, si=si2); open(os.path.join(d2, "functions", "0x401000.c"), "a").write("x")
        sub.append(("a stored file changed after the gate", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=g2, d=d2, si=si2)))
        d3, si3 = mk_store("store_fr12b"); g3 = gate_rec("g_b.json", d=d3, si=si3); json.dump({"strings": {"x": ["0x401000"]}}, open(si3, "w"))
        sub.append(("the string index changed after the gate", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=g3, d=d3, si=si3)))
        # FR12' (HISTORY.md line 1203 (ix)) and the sub-cases of line 1209 (iv)
        n_fr12 = len(sub)                                                                # FR12-t / FR12'-t (line 1214): the 7 earlier stop with (FR12), the rest with (FR12')
        K0 = TG.REQ[0][0]
        def req_as(v): td = TD(); td["requirements"][K0] = v; return td
        sub.append(("FR12'-n a requirement key null", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=gate_rec("g_null.json", td=req_as(None)))))
        sub.append(("FR12'-o a requirement key the number 1", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=gate_rec("g_one.json", td=req_as(1)))))
        sub.append(("FR12'-o a requirement key the string true", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=gate_rec("g_str.json", td=req_as("true")))))
        def gone(path):
            g_ = gate_rec("g_gone_" + os.path.basename(path) + ".json"); keep = open(path, "rb").read(); os.remove(path)
            try: return stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=g_)
            finally: open(path, "wb").write(keep)
        sub.append(("FR12'-f a file of inputs taken out of the folder", gone(INP["table"])))
        sub.append(("FR12'-f a ruling file taken out", gone(os.path.join(RD, "fx_R2.txt"))))
        sub.append(("the final rows fewer than parts D and E hold", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT,
                                                                           gate=gate_rec("g_rows.json", td=TD(final_rows=[{"function_entry": "0x500"}])))))
        tag = lambda i: "(FR12)" if i < n_fr12 else "(FR12')"                           # the tag with its parentheses: the letters of FR12 begin FR12'
        bad = [f"{nm} (wants {tag(i)})" for i, (nm, s) in enumerate(sub) if not (s and tag(i) in s)]
        case("FR12'", ok and n_fr12 == 7 and len(sub) == 13 and not bad,
             f"record with text_store and the three scripts {ok}; {n_fr12} sub-cases tagged (FR12), {len(sub) - n_fr12} tagged (FR12'); not stopped with their tag: {bad}")
    guard("FR12'", fr12)
    def fr15():
        rec = FW(fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT)
        gtd = json.load(open(gp, encoding="utf-8"))["freeze"]["text_disposition"]
        ok = json.dumps(rec["text_disposition"], sort_keys=True) == json.dumps(gtd, sort_keys=True) and rec["text_store"].get("project_content_hash") == TG.tree_hash(PD)
        ok_l = all(n in rec["scripts_listed"] and rec["scripts"].get(n) == sha(os.path.join(GH, n)) for n in ("r137_text_population.py", "r137_string_index_repair.py", "r137_current_text.py"))
        sub = []
        def miss(): td = TD(); td["requirements"].pop(TG.REQ[3][0]); return td
        sub.append(("one requirement false", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=gate_rec("g15_false.json", td=(lambda t: (t["requirements"].update({TG.REQ[2][0]: False}), t)[1])(TD())))))
        sub.append(("one requirement key missing", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=gate_rec("g15_miss.json", td=miss()))))
        g_nb = gate_rec("g15_noblock.json"); d_ = json.load(open(g_nb)); d_["freeze"].pop("text_disposition"); json.dump(d_, open(g_nb, "w"))
        sub.append(("a gate record without the block", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=g_nb)))
        def after(path, data_b):
            g_ = gate_rec("g15_after_" + os.path.basename(path) + ".json"); keep = open(path, "rb").read(); open(path, "ab").write(data_b)
            try: return stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=g_)
            finally: open(path, "wb").write(keep)
        sub.append(("a named input changed after the gate", after(INP["population"], b" ")))
        sub.append(("R4 changed after the gate", after(os.path.join(RD, "fx_R4.txt"), b"x")))
        sub.append(("a file of the project folder changed after the gate", after(os.path.join(PD, "fx.gpr"), b"x")))
        bad = [nm for nm, s in sub if not (s and "FR12'" in s)]
        case("FR15", ok and ok_l and not bad, f"the block equal and the project content hash {ok}; FR15-l the three scripts listed with their SHA-256 {ok_l}; not stopped with FR12': {bad}")
    guard("FR15", fr15)
    HELD = ["index_sha256", "strings_index_sha256", "store_files_sha256", "flow_scope"]
    def fr13():
        d4, si4 = mk_store("store_fr13"); fr = {"text_store": dict(TG.store_hashes(d4, si4), flow_scope={"file": os.path.basename(scp), "sha256": sha(scp)})}
        ok = C.hold_text(fr, d4, si4, scp) == HELD
        sub = []
        p = os.path.join(d4, "functions", "0x401010.c"); keep = open(p, encoding="utf-8").read()
        open(p, "a").write("x"); sub.append(("one stored file changed", stops(C.hold_text, fr, d4, si4, scp))); open(p, "w", encoding="utf-8").write(keep)
        q = os.path.join(d4, "functions", "0x401020.c"); open(q, "w").write("new\n"); sub.append(("a file added under functions", stops(C.hold_text, fr, d4, si4, scp))); os.remove(q)
        ip = os.path.join(d4, "decompile-index.json"); ik = open(ip, "rb").read(); open(ip, "ab").write(b" ")
        sub.append(("the index changed", stops(C.hold_text, fr, d4, si4, scp))); open(ip, "wb").write(ik)
        sub.append(("(opus-derived) a record without text_store", stops(C.hold_text, {}, d4, si4, scp)))
        back = C.hold_text(fr, d4, si4, scp) == HELD
        bad = [nm for nm, s in sub if not (s and "FR13" in s)]
        case("FR13", ok and back and not bad, f"unchanged held {ok}; held again after restoring {back}; not stopped with FR13: {bad}")
    guard("FR13", fr13)
    def fr14():
        rec = FW(fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT)
        ok = rec["text_store"]["flow_scope"] == {"file": "r137_r99_scope.json", "sha256": sha(scp)} and rec["text_store"]["not_refreshed_on_bar_list"] is True
        sub = []
        sc2 = w("r137_r99_scope_b.json", {"artifact": "r137_r99_scope", "x": 1}); g2 = gate_rec("g_sc.json", sc=sc2); open(sc2, "a").write(" ")
        sub.append(("the scope file changed after the gate", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=g2, sc=sc2)))
        sub.append(("a not_refreshed address that the bar list does not hold",
                    stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=gate_rec("g_nr.json", not_refreshed=[{"address": hx(A)}]))))
        sub.append(("a gate record without flow_scope", stops(FW, fl, bar, s8, sha(s8), tl, gl, dep, sha(dep), DRAFT, gate=gate_rec("g_nofs.json", flow_scope=None))))
        d5, si5 = mk_store("store_fr14"); sc3 = w("r137_r99_scope_c.json", {"artifact": "r137_r99_scope", "y": 1})
        frh = {"text_store": dict(TG.store_hashes(d5, si5), flow_scope={"file": os.path.basename(sc3), "sha256": sha(sc3)})}
        held = C.hold_text(frh, d5, si5, sc3) == HELD
        open(sc3, "a").write(" "); sub.append(("at the hold, the scope file changed", stops(C.hold_text, frh, d5, si5, sc3)))
        bad = [nm for nm, s in sub if not (s and "FR14" in s)]
        case("FR14", ok and held and not bad, f"record with flow_scope and not_refreshed_on_bar_list {ok}; hold before the change {held}; not stopped with FR14: {bad}")
    guard("FR14", fr14)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "writer_sha256": sha(a.writer), "check_sha256": sha(a.check), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")),
           "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"freeze_write_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
