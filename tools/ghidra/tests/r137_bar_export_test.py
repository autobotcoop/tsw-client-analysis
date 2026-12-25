"""Fixture check of the bar in tools/ghidra/describe_functions.py against the X cases of tools/ghidra/bar_expected.json
(Fable's CASE TABLE X, verbatim) that need no before / after export: X1 and X7 on synthetic records with the real
review_pick(); X5 and X6 by running the export script itself (X5 without --bar-list: argparse; X6 with a bar list that
breaks L3: the run stops before anything is computed and writes no export file -- only the tool's QA2 failure record
descriptions_<stamp>.FAILED.json, which this check removes after reading it). X2-X4 (before / after export on the same
fixture) are not checked here: as written they cannot hold literally (every record carries tool_sha256 and the review
sample id derived from the tool's own hash); returned to Fable.
Writes C:\\TSW_Analysis\\Ledger\\bar_export_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_bar_export_test.py [--module <path>] [--no-ledger] [--skip-run]"""
import os, sys, json, glob, copy, hashlib, argparse, datetime, subprocess, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, GH)
EXPECTED = os.path.join(GH, "bar_expected.json")
PY = os.path.join(os.path.dirname(os.path.dirname(GH)), "tools", ".venv", "Scripts", "python.exe")
APPX = r"C:\TSW_Analysis\Ledger\r137_known_input_defects.json"
FL = r"C:\TSW_Analysis\descriptions\function_list_20261115T074120Z.json"
OOB = r"C:\TSW_Analysis\descriptions\r137_oob_starts_20261115T074214Z.json"
OUT = r"C:\TSW_Analysis\descriptions"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "describe_functions.py"))
    ap.add_argument("--no-ledger", action="store_true"); ap.add_argument("--skip-run", action="store_true"); a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("describe_functions_ut", a.module); DF = importlib.util.module_from_spec(spec); spec.loader.exec_module(DF)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    rid = "0123456789abcdef"
    key = lambda f: hashlib.sha256((rid + f).encode()).hexdigest()
    # synthetic records: 8 per kind; the barred one is the first of its kind's pool by the sample order
    recs = [{"function": f"{0x500000 + 0x10 * (k * 8 + i):#x}", "lead": kind} for k, kind in enumerate(DF.REVIEW_KINDS) for i in range(8)]
    roles = sorted([r for r in recs if r["lead"] == "role"], key=lambda r: key(r["function"]))
    barred = int(roles[0]["function"], 16)
    pick0 = DF.review_pick(recs, rid, 30); pick1 = DF.review_pick(recs, rid, 30, frozenset({barred}))
    in0 = [r["function"] for r in pick0 if r["lead"] == "role"]; in1 = [r["function"] for r in pick1 if r["lead"] == "role"]
    case("X1", roles[0]["function"] in in0 and roles[0]["function"] not in in1 and len(in1) == len(in0)
         and in1 == [r["function"] for r in roles[1:1 + len(in0)]]
         and [r for r in pick1 if r["lead"] != "role"] == [r for r in pick0 if r["lead"] != "role"],
         "first of its kind without the bar; with the bar the kind keeps its share from the rest; other kinds unchanged")
    small = [r for r in recs if r["lead"] != "strings"] + [r for r in recs if r["lead"] == "strings"][:2]
    s_str = sorted([r for r in small if r["lead"] == "strings"], key=lambda r: key(r["function"]))
    pick7 = DF.review_pick(small, rid, 30, frozenset({int(s_str[0]["function"], 16)}))
    case("X7 (opus-derived)", [r["function"] for r in pick7 if r["lead"] == "strings"] == [s_str[1]["function"]],
         "a kind with fewer records than its share after removal keeps what it has")
    if a.skip_run:
        print("X5 / X6 skipped (--skip-run)")
    else:
        start = set(glob.glob(os.path.join(OUT, "descriptions_*")))   # every file this check causes is accounted for
        r = subprocess.run([PY, "-I", a.module, "--function-list", FL, "--oob-starts", OOB], capture_output=True, text=True)
        case("X5", r.returncode == 2 and "--bar-list" in r.stderr, "argparse refuses an export without --bar-list")
        d = json.load(open(APPX, encoding="utf-8")); d["entries"][0]["input_status"] = "SOMETHING_ELSE"
        # a list in step with today's formal names, else the run stops too early
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import r137_bar_x_test
        work = tempfile.mkdtemp(prefix="barx6_")
        flp, oobp = r137_bar_x_test.build_fixture(work, 3)[:2]
        bad = os.path.join(work, "bad_appendix.json"); json.dump(d, open(bad, "w"), indent=1)
        before = set(glob.glob(os.path.join(OUT, "descriptions_*")))
        r = subprocess.run([PY, "-I", a.module, "--function-list", flp, "--oob-starts", oobp, "--bar-list", bad], capture_output=True, text=True)
        new = sorted(set(glob.glob(os.path.join(OUT, "descriptions_*"))) - before)
        export_files = [p for p in new if not p.endswith(".FAILED.json")]
        failed = [p for p in new if p.endswith(".FAILED.json")]
        reason = json.load(open(failed[0], encoding="utf-8")) if failed else {}
        case("X6", r.returncode != 0 and not export_files and "bar list" in json.dumps(reason),
             f"stopped; export files written {len(export_files)}; failure record {[os.path.basename(p) for p in failed]}")
        for p in sorted(set(glob.glob(os.path.join(OUT, "descriptions_*.FAILED.json"))) - start): os.remove(p)   # only the failure records this check caused
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "module": a.module, "module_sha256": sha(a.module),
           "checker_sha256": sha(os.path.abspath(__file__)), "expected_sha256": sha(EXPECTED), "cases": rows,
           "not_checked_here": ["X2", "X3", "X4"], "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"bar_export_fixture_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1); print("ledger:", out)
    print(f"{res['passed']}/{res['total']} OK; export cases X1, X5, X6, X7")
    sys.exit(0 if res["passed"] == res["total"] else 1)


if __name__ == "__main__":
    main()
