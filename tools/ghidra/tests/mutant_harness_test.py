"""Test of the mutant-run harness tools\\ghidra\\tests\\mutant_harness.py through the runner tools\\ghidra\\tests\\r125_b1b2_compare_mutants.py:
MR1-MR4 of HISTORY.md line 1409 (vii) and MR5, MR6 of line 1424 (vii), Fable-derived, taken from next_batch\\expected_cases_line1409.json (T_1409)
and next_batch\\expected_cases_line1424.json (T_1424) before any case runs; every case in the guard (TG). MR1 and MR2 run the runner on one mutant
(`bc-both-to-agreement`) into a temp result folder; MR3 and MR4 judge test outputs written here; MR5 and MR6 run the harness on a small target and a
small test written into a temp folder (opus-derived plumbing). --harness <copy> loads the harness from a copy (for the mutant runner of the harness);
the BC runner then uses that copy.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\mutant_harness_test.py [--harness <copy>] [--no-ledger]
Writes C:\\TSW_Analysis\\Ledger\\mutant_harness_fixture_<UTC>.json unless --no-ledger; exit 0 when every case is OK."""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, contextlib, io, importlib.util
HERE = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(HERE); NB = r"C:\TSW_Analysis\next_batch"
EXP_1409 = os.path.join(NB, "expected_cases_line1409.json"); EXP_1424 = os.path.join(NB, "expected_cases_line1424.json")
DECLARED_CASES = ["expected-ids", "MR1", "MR2", "MR3", "MR4", "MR5", "MR6"]
sys.path.insert(0, HERE); import case_lookup as CL
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
MINI_TARGET = "VALUE = 1\n"
MINI_TEST = '''import os, sys
DECLARED_CASES = ["expected-ids", "A", "B"]
here = os.path.dirname(os.path.abspath(__file__)); open(os.path.join(here, "ran_marker"), "a").write("x")
print("OK   expected-ids x"); print("OK   A x")
sys.exit(0)
'''


def guarded(rows, cid, thunk):
    try: ok, d = thunk()
    except BaseException as ex: ok, d = False, f"set-up raised {type(ex).__name__}: {ex}"
    rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:600]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:220])


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--harness", default=os.path.join(HERE, "mutant_harness.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("mutant_harness", a.harness); MH = importlib.util.module_from_spec(spec); spec.loader.exec_module(MH)
    sys.modules["mutant_harness"] = MH
    import r125_b1b2_compare_mutants as RM
    rows = []
    guarded(rows, "expected-ids", lambda: (bool(CL.lookup(CL.load(EXP_1409), CL.T_1409, ["MR1", "MR2", "MR3", "MR4"]))
                                           and bool(CL.lookup(CL.load(EXP_1424), CL.T_1424, ["MR5", "MR6"])), "MR1-MR4 (T_1409) and MR5, MR6 (T_1424) resolve"))
    t = tempfile.mkdtemp(prefix="mutant_harness_fx_"); copy_path = os.path.join(GH, RM.COPY_NAME)
    def runner(args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf): rc, out = RM.main(args + ["--only", "bc-both-to-agreement", "--out-dir", t])
        return rc, (json.load(open(out, encoding="utf-8")) if out else None), (open(out, encoding="utf-8").read() if out else ""), buf.getvalue()
    def mini():
        w = tempfile.mkdtemp(dir=t); tgt = os.path.join(w, "target.py"); tst = os.path.join(w, "test.py")
        open(tgt, "w", encoding="utf-8").write(MINI_TARGET); open(tst, "w", encoding="utf-8").write(MINI_TEST)
        return w, tgt, tst
    try:
        def c_mr1():
            rc, res, text, log = runner([])
            ok_run = (rc == 0 and res["valid"] is True and res["baseline"]["all_ok"] is True and res["baseline"]["copy_removed"] is True
                      and text.index('"baseline"') < text.index('"mutants"') and res["total"] == 1 and res["mutants"][0]["caught"] is True
                      and res["mutants"][0]["copy_removed"] is True and not os.path.exists(copy_path))
            if os.path.exists(copy_path): raise RuntimeError("the copy path exists before the refusal case")
            open(copy_path, "x", encoding="utf-8").write("# placeholder of MR1\n"); before = sha(copy_path); n0 = len(os.listdir(t))
            try: rc2, res2, _, log2 = runner([]); kept = sha(copy_path) == before
            finally: os.remove(copy_path)
            return ok_run and rc2 == 2 and res2 is None and kept and len(os.listdir(t)) == n0, f"run: rc {rc} valid {res and res['valid']} | refused: rc {rc2} kept {kept}"
        guarded(rows, "MR1", c_mr1)
        def c_mr2():
            rc, res, _, log = runner(["--copy-dir", HERE])
            return (rc == 1 and res["valid"] is False and res["mutants"] == [] and res["caught"] == 0 and not os.path.exists(os.path.join(HERE, RM.COPY_NAME))), \
                f"rc {rc} valid {res and res['valid']} rows {res and len(res['mutants'])} baseline exit {res and res['baseline']['checker_exit']}"
        guarded(rows, "MR2", c_mr2)
        def c_mr3():
            row = MH.judge("OK   expected-ids x\nFAIL BC1 x\nOK   BC2 x\n", 1, ["BC1"], ["expected-ids", "BC1", "BC2", "BC3"])
            return row["incomplete"] is True and row["caught"] is False and row["missing_case_lines"] == ["BC3"], f"{row}"
        guarded(rows, "MR3", c_mr3)
        def c_mr4():
            row = MH.judge("OK   expected-ids x\nFAIL BC6 rc 0 the aggregate\nOK   BC2 x\n", 1, ["BC6"], ["expected-ids", "BC6", "BC2"])
            return row["caught"] is True and row["fail_lines"] == {"BC6": "FAIL BC6 rc 0 the aggregate"} and row["incomplete"] is False, f"{row}"
        guarded(rows, "MR4", c_mr4)
        def c_mr5():
            w, tgt, tst = mini(); buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc, out = MH.run(tgt, tst, "--target", [("m1", "d", [("VALUE = 1", "VALUE = 2")], ["A"])], os.path.join(w, "_mut_target.py"), "mr5", os.path.join(w, "out"))
            res = json.load(open(out, encoding="utf-8")) if out else {}
            return (rc == 1 and res.get("valid") is False and res.get("mutants") == [] and res["baseline"]["missing_declared"] == ["B"]
                    and res["baseline"]["declared_cases"] == ["expected-ids", "A", "B"]), f"rc {rc} valid {res.get('valid')} missing {res.get('baseline', {}).get('missing_declared')}"
        guarded(rows, "MR5", c_mr5)
        def c_mr6():
            w, tgt, tst = mini(); buf = io.StringIO(); cp = os.path.join(w, "_mut_target.py")
            with contextlib.redirect_stdout(buf):
                rc, out = MH.run(tgt, tst, "--target", [("m1", "d", [("VALUE = 1", "VALUE = 2")], ["A"]), ("m2", "d", [("NOT IN THE TARGET", "x")], ["A"])],
                                 cp, "mr6", os.path.join(w, "out"))
            ran = os.path.exists(os.path.join(w, "ran_marker"))
            return rc == 1 and out is None and not ran and not os.path.exists(cp) and "MR6" in buf.getvalue(), f"rc {rc} out {out} test ran {ran}"
        guarded(rows, "MR6", c_mr6)
    finally:
        shutil.rmtree(t, ignore_errors=True)
        if os.path.exists(copy_path) and open(copy_path, encoding="utf-8").read() == "# placeholder of MR1\n": os.remove(copy_path)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "harness_sha256": sha(a.harness), "runner_sha256": sha(RM.__file__), "expected_sha256": {"line1409": sha(EXP_1409), "line1424": sha(EXP_1424)}, "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows),
           "basis": "MR1-MR4 Fable-derived (HISTORY.md line 1409 (vii)), MR5, MR6 Fable-derived (line 1424 (vii)); the expected-ids check and the plumbing opus-derived"}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutant_harness_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p, sha(p)[:8])
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
