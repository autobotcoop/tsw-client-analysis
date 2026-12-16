"""Fixture check of the freeze record in the pipeline (cast (c22), cases FR1-FR6 of tools/ghidra/bar_expected.json,
HISTORY.md line 1002 (vi); step 7b). Fable-derived cases; the reader module tools/ghidra/r137_freeze.py and its keys are
`opus-derived`. LOCAL: the exporter part runs describe_functions.py on the X fixture (a part of a17c927f, built by
tests/r137_bar_x_test.build_fixture; reads the game files) under memwatch with its output folder redirected.
  FR1 the export with --freeze-record / --freeze-record-sha256: its own hash, the bar list's SHA-256 (through the loader,
      L8) and the function list's file hash checked; any difference stops with no export; the meta holds freeze_record
  FR2 --bar-list-sha256 beside it with another value stops
  FR3 without it: freeze_record null and the export equal to that of the tool before the change (next_batch\\
      describe_functions_before_7b_0217330a.py) on the same fixture, apart from tool_sha256 and what the tool's own hash
      selects (review_sample, review_sample_members, the records' review_sample_member flag; named for Fable) and the
      run's own names and times
  FR3' (step 7d, HISTORY.md line 1048 (iv); supersedes FR3) as FR3, and the selection shown: review_sample equals the
      id formed here from the changed tool's hash by the rule of the tool before the change; review_sample_members
      equals review_pick of the tool before the change on the new export's records (that id, sample 30, the bar list's
      entries); the member flags agree; the exporter has no hook that sets its own hash
  FR4 r137_validation.freeze_inputs: the same checks, and the export's meta must hold a freeze_record with the same hash
  FR5 without it: freeze_record null; select() equal to the tool before the change on the fixtures of the selection
      suites (next_batch\\sel2_compare_7b.py) and r137_validation.py differs from bd345892 only in the freeze lines
  FR6 designated true only with a freeze record in the draw; written by the credit script and the verifier
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_freeze_test.py [--no-exporter] [--no-ledger]
Writes C:\\TSW_Analysis\\Ledger\\freeze_fixture_<UTC>.json; the exporter work folder is next_batch\\fr_fixture_<UTC> (local)."""
import os, sys, json, glob, difflib, hashlib, argparse, datetime, tempfile, importlib.util
T = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(T); sys.path.insert(0, GH); sys.path.insert(0, T)
NB = r"C:\TSW_Analysis\next_batch"
OLD_EXP = os.path.join(NB, "describe_functions_before_7b_0217330a.py"); OLD_EXP_PIN = "0217330a"
OLD_VAL = os.path.join(NB, "r137_validation_before_7b_bd345892.py"); OLD_VAL_PIN = "bd345892"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
RUN_KEYS = {"export", "export_sha256", "stamp_utc", "generated", "summaries", "runtime"}       # the run's own names and times
TOOL_KEYS = {"tool_sha256", "review_sample", "review_sample_members"}                          # the tool's hash and what it selects


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--no-exporter", action="store_true"); ap.add_argument("--no-ledger", action="store_true")
    for k, f in (("--freeze-module", "r137_freeze.py"), ("--validation-module", "r137_validation.py"), ("--credit-module", "r137_credit.py"),
                 ("--exporter-module", "describe_functions.py")):
        ap.add_argument(k, default=os.path.join(GH, f))                      # mutant copies (tests\\freeze_mutants.py)
    a = ap.parse_args()
    FZ = load("r137_freeze", a.freeze_module); sys.modules["r137_freeze"] = FZ
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail, flush=True)
    def stops(fn, *x, **k):
        try: fn(*x, **k); return None
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"
    for p, pin in ((OLD_EXP, OLD_EXP_PIN), (OLD_VAL, OLD_VAL_PIN)):
        if not sha(p).startswith(pin): raise SystemExit(f"[STOP] {p} is not {pin}")
    tmp = tempfile.mkdtemp(prefix="freeze_fx_")
    def w(name, obj):
        p = os.path.join(tmp, name); json.dump(obj, open(p, "w")); return p
    flp = w("fl.json", {"functions": []}); flsha = sha(flp)
    def frec(bar_sha="b" * 64, fl_sha=flsha, art=FZ.ARTIFACT, name="freeze.json"):
        p = w(name, {"artifact": art, "bar_list": {"file": "bar.json", "sha256": bar_sha}, "function_list": {"file": "fl.json", "file_sha256": fl_sha}}); return p
    good = frec()
    # ---- FR4 (and the reader of FR1 / FR2) on r137_validation.freeze_inputs
    V = load("r137_validation_fr", a.validation_module)
    class A: pass
    def args(fr=good, frs=None, bls=None, fl=flp):
        x = A(); x.freeze_record, x.freeze_record_sha256, x.bar_list_sha256, x.function_list = fr, (frs if frs is not None else (sha(fr) if fr else None)), bls, fl; return x
    meta_ok = {"freeze_record": {"file": "freeze.json", "sha256": sha(good)}}
    r_ok = V.freeze_inputs(args(), meta_ok)
    s4 = {"own hash": stops(V.freeze_inputs, args(frs="0" * 64), meta_ok),
          "bar-list-sha256 beside it differs (FR2)": stops(V.freeze_inputs, args(bls="c" * 64), meta_ok),
          "function list file differs": stops(V.freeze_inputs, args(fr=frec(fl_sha="d" * 64, name="f2.json")), {"freeze_record": {"sha256": sha(os.path.join(tmp, "f2.json"))}}),
          "export without a freeze record": stops(V.freeze_inputs, args(), {}),
          "export with another freeze record": stops(V.freeze_inputs, args(), {"freeze_record": {"sha256": "e" * 64}}),
          "not a freeze record": stops(V.freeze_inputs, args(fr=frec(art="x", name="f3.json")), meta_ok)}
    src_v = open(a.validation_module, encoding="utf-8").read()
    case("FR4", r_ok == ({"file": "freeze.json", "sha256": sha(good)}, "b" * 64) and all(x and "[STOP]" in x for x in s4.values())
         and "required_sha256=required" in src_v and '"freeze_record": frz' in src_v, "; ".join(f"{k}: {'stop' if v else 'NO STOP'}" for k, v in s4.items()))
    # ---- FR5: without a freeze record; r137_validation.py differs from bd345892 only in the freeze lines
    r_none = V.freeze_inputs(args(fr=None, frs=None, bls="ab"), {})
    old_l = open(OLD_VAL, encoding="utf-8").read().splitlines(); new_l = src_v.splitlines()
    changed = [l for l in difflib.unified_diff(old_l, new_l, lineterm="", n=0) if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    words = ("freeze", "FZ", "FR4", "FR5", "frz", "required")
    added_fr = [l[1:] for l in changed if l[0] == "+" and any(x in l for x in words)]
    def is_freeze_line(l):
        if any(x in l for x in words) or l[1:].strip() in ('"""', "") or l[1:].lstrip().startswith(("#", "(FR1", "SHA-256", "meta must", "the loader", "meta holds")): return True
        # a removed line whose replacement is the same line with the freeze part added (ratio >= 0.8 with a freeze line)
        return l[0] == "-" and any(x.startswith(l[1:]) or difflib.SequenceMatcher(None, l[1:], x).ratio() >= 0.8 for x in added_fr)
    other = [l for l in changed if not is_freeze_line(l)]
    case("FR5", r_none == (None, "ab") and other == [] and len(changed) > 0,
         f"without: {r_none}; {len(changed)} changed lines, outside the freeze lines: {other[:3]}")
    # ---- FR6
    CR = load("r137_credit_fr", a.credit_module)
    d1 = CR.designation({"freeze_record": {"file": "freeze.json", "sha256": "ab"}}); d0 = CR.designation({}); dn = CR.designation({"freeze_record": None})
    src_c = open(a.credit_module, encoding="utf-8").read(); src_r = open(os.path.join(GH, "r137_verify.py"), encoding="utf-8").read()
    case("FR6", d1 == {"designated": True, "freeze_record": {"file": "freeze.json", "sha256": "ab"}} and d0 == dn == {"designated": False, "freeze_record": None}
         and "**designation(draw), **res}" in src_c and "out.update(CR.designation(draw))" in src_r and "check3_pass_blocked" not in CR.designation.__doc__.split("(")[0],
         f"{d1} | {d0}")
    # ---- FR1 / FR2 / FR3 on the real exporter (LOCAL)
    if not a.no_exporter:
        import r137_bar_x_test as BX
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        work = os.path.join(NB, f"fr_fixture_{stamp}"); os.makedirs(work)
        xflp, oobp, E, extra, n = BX.build_fixture(work, 3)
        base_args = ["--function-list", xflp, "--oob-starts", oobp, "--bar-list", BX.BAR]
        st_old = BX.stage_tool(os.path.join(work, "stage_old"), OLD_EXP); st_new = BX.stage_tool(os.path.join(work, "stage_new"), a.exporter_module)
        rc0, m0, t0, _ = BX.run_tool("fr_fixture_before", st_old, os.path.join(work, "out_old"), base_args)
        rc1, m1, t1, _ = BX.run_tool("fr_fixture_plain", st_new, os.path.join(work, "out_plain"), base_args)
        if rc0 or rc1 or not m0 or not m1:
            case("FR3'", False, f"runs failed: before rc {rc0} {t0[-2:]}; changed rc {rc1} {t1[-2:]}")
        else:
            M0, R0, S0 = BX.load_export(m0); M1, R1, S1 = BX.load_export(m1)
            mk = lambda M: {k: v for k, v in M.items() if k not in RUN_KEYS | TOOL_KEYS | {"freeze_record"}}
            rk = lambda R: [{k: v for k, v in r.items() if k not in BX.SKIP} for r in R]       # tool_sha256 and what it selects
            diffk = sorted(k for k in set(mk(M0)) | set(mk(M1)) if mk(M0).get(k) != mk(M1).get(k))
            # FR3' (step 7d, HISTORY.md line 1048 (iv); supersedes FR3): the three keys the tool's hash selects are shown too,
            # with no hook in the exporter: the id formed here by the rule of the tool before the change from the changed
            # tool's hash, and the members by review_pick of the tool before the change on the new export's records
            import sop_gates as SG
            E0 = load("describe_functions_before_7b_fr3p", OLD_EXP)
            nt = sha(a.exporter_module)
            rid = hashlib.sha256(f"{nt}|{SG.LOCKED_SHA256}|{M1.get('function_list_sha256')}|{M1.get('formal_names_sha256')}".encode()).hexdigest()[:16]
            barred_x = {int(e["function_entry"], 16) for e in json.load(open(BX.BAR, encoding="utf-8"))["entries"]}
            pick = [r["function"] for r in E0.review_pick(R1, rid, 30, barred_x)]
            flags = sorted(r["function"] for r in R1 if r.get("review_sample_member"))
            sel_ok = (M1.get("tool_sha256") == nt and M1.get("review_sample") == rid and M1.get("review_sample_members") == pick
                      and flags == sorted(pick) and len(pick) > 0)
            case("FR3'", "freeze_record" in M1 and M1["freeze_record"] is None and "freeze_record" not in M0 and diffk == [] and rk(R0) == rk(R1)
                 and json.load(open(S0)) == json.load(open(S1)) and sel_ok,
                 f"meta keys that differ (beyond tool hash / sample / run names): {diffk}; records equal {rk(R0) == rk(R1)}; summaries equal; "
                 f"sample id formed here {rid} = meta {M1.get('review_sample')}; members by the old review_pick equal {M1.get('review_sample_members') == pick} "
                 f"({len(pick)}); member flags agree {flags == sorted(pick)}")
            barsha, xflsha = sha(BX.BAR), sha(xflp)
            frx = os.path.join(work, "freeze_fixture.json")
            json.dump({"artifact": FZ.ARTIFACT, "bar_list": {"file": os.path.basename(BX.BAR), "sha256": barsha},
                       "function_list": {"file": os.path.basename(xflp), "file_sha256": xflsha}, "note": "fixture freeze record (r137_freeze_test.py)"}, open(frx, "w"))
            rc2, m2, t2, _ = BX.run_tool("fr_fixture_frozen", st_new, os.path.join(work, "out_frozen"), base_args + ["--freeze-record", frx, "--freeze-record-sha256", sha(frx)])
            M2, R2, _ = BX.load_export(m2) if m2 else ({}, [], None)
            def stop_run(tag, extra_args, frpath=frx):
                rc, m, tl, _ = BX.run_tool(f"fr_fixture_stop_{tag}", st_new, os.path.join(work, f"out_stop_{tag}"), base_args + extra_args)
                return rc != 0 and m is None, tl
            other_bar = os.path.join(work, "freeze_otherbar.json"); json.dump(dict(json.load(open(frx)), bar_list={"file": "x", "sha256": "0" * 64}), open(other_bar, "w"))
            other_fl = os.path.join(work, "freeze_otherfl.json"); json.dump(dict(json.load(open(frx)), function_list={"file": "x", "file_sha256": "0" * 64}), open(other_fl, "w"))
            st = {"own hash": stop_run("ownhash", ["--freeze-record", frx, "--freeze-record-sha256", "0" * 64]),
                  "bar list hash": stop_run("bar", ["--freeze-record", other_bar, "--freeze-record-sha256", sha(other_bar)]),
                  "function list file hash": stop_run("fl", ["--freeze-record", other_fl, "--freeze-record-sha256", sha(other_fl)])}
            case("FR1", rc2 == 0 and M2.get("freeze_record") == {"file": "freeze_fixture.json", "sha256": sha(frx)} and rk(R2) == rk(R1)
                 and all(v[0] for v in st.values()), f"frozen run rc {rc2}; meta {M2.get('freeze_record')}; stops " + "; ".join(f"{k}: {v[0]}" for k, v in st.items()))
            s2 = stop_run("fr2", ["--freeze-record", frx, "--freeze-record-sha256", sha(frx), "--bar-list-sha256", "1" * 64])
            case("FR2", s2[0] and "FR2" in " ".join(s2[1]), f"stopped {s2[0]}; " + " ".join(x for x in s2[1] if "FR2" in x)[:200])
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "freeze_module_sha256": sha(a.freeze_module), "exporter_sha256": sha(a.exporter_module),
           "validation_sha256": sha(a.validation_module), "credit_sha256": sha(a.credit_module),
           "verifier_sha256": sha(os.path.join(GH, "r137_verify.py")), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")),
           "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"freeze_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
