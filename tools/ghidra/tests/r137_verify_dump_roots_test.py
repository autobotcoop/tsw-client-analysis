"""DU5 (`opus-derived`, HISTORY.md line 1002 (vi); step 7b): the dump's roots are formed by one function,
r137_verify_dump.roots_from_draw, tested without Ghidra: the selected records, the records a draw added for sub-strata
and the review-sample members. Also (opus-derived) main() forms its roots through that function (source check), and
walk() without a bar list gives the walk of the tool before DU4 on a synthetic row set (the Ghidra side of DU4 is
bar_dump_fixture_check.py). Synthetic draws only; no game file is read; r137_verify_dump is imported without pyghidra.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_verify_dump_roots_test.py [--module <copy>] [--no-ledger]
Writes C:\\TSW_Analysis\\Ledger\\dump_roots_fixture_<UTC>.json ({"passed", "total", "cases"}) unless --no-ledger."""
import os, sys, json, inspect, hashlib, argparse, datetime, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH)
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r137_verify_dump.py"))
    ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r137_verify_dump_rt", a.module); D = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(D)
    cases = []
    def ok(name, basis, cond, detail=""): cases.append({"case": name, "basis": basis, "ok": bool(cond), "detail": detail})
    e = lambda *xs: [{"entry": hex(x)} for x in xs]
    draw = {"strata": {"s1": {"selected": e(0x10, 0x20), "sub_strata": [{"name": "s1:a", "added": e(0x30)}, {"name": "s1:b", "added": []}]},
                       "s2": {"selected": e(0x40), "sub_strata": [{"name": "s2:a", "added": e(0x50, 0x10)}]},
                       "s3": {"selected": [], "sub_strata": []}},
            "review_sample_members": [hex(0x60), hex(0x20)]}
    got = D.roots_from_draw(draw)
    ok("DU5-1 roots = selected records + records added for sub-strata + review-sample members", "opus-derived",
       got == {0x10, 0x20, 0x30, 0x40, 0x50, 0x60}, str(sorted(hex(x) for x in got)))
    nosub = {"strata": {"s": {"selected": e(0x10)}}, "review_sample_members": []}
    ok("DU5-2 a stratum without sub_strata and an empty review sample: the selected records only", "opus-derived",
       D.roots_from_draw(nosub) == {0x10})
    only_added = {"strata": {"s": {"selected": [], "sub_strata": [{"name": "s:a", "added": e(0x70)}]}}, "review_sample_members": [hex(0x80)]}
    ok("DU5-3 an added record and a review-sample member are roots without any selected record", "opus-derived",
       D.roots_from_draw(only_added) == {0x70, 0x80})
    msrc = inspect.getsource(D.main)
    ok("DU5-4 main() forms its --draw roots through roots_from_draw (one function)", "opus-derived",
       "roots = roots_from_draw(draw)" in msrc and msrc.count("review_sample_members") == 0)
    # walk() without a bar list: the walk of the tool before DU4 (LIFO, E-links only), on synthetic rows
    rows = {0x100: [{"a": 0x100, "n": 5, "m": "CALL", "ft": "UNCONDITIONAL_CALL", "fl": [0x200]}, {"a": 0x105, "n": 1, "m": "RET", "ft": "TERMINATOR", "fl": []}],
            0x200: [{"a": 0x200, "n": 5, "m": "CALL", "ft": "CALL_TERMINATOR", "fl": [0x300]}],
            0x300: [{"a": 0x300, "n": 1, "m": "RET", "ft": "TERMINATOR", "fl": []}],
            0x205: [{"a": 0x205, "n": 1, "m": "RET", "ft": "TERMINATOR", "fl": []}]}
    dfn = lambda x: {"body": [[x, x + 4]], "ins": rows[x]}
    fns, rest, joins = D.walk({0x100}, set(rows), dfn)
    ok("DU5-5 (opus-derived) walk() without a bar list: E-links only, no join, nothing left", "opus-derived",
       sorted(fns) == [0x100, 0x200, 0x300] and rest == [] and joins == [])
    fns2, _, joins2 = D.walk({0x100}, set(rows), dfn, barred={0x205})
    ok("DU5-6 (opus-derived) walk() with a bar list: the call at 0x200 falls through into the barred 0x205 -> joined", "opus-derived",
       sorted(fns2) == [0x100, 0x200, 0x205, 0x300] and joins2 == [{"source_function": "0x200", "source_instruction": "0x200", "barred_function": "0x205"}],
       str(joins2))
    for c in cases: print(("OK   " if c["ok"] else "FAIL ") + c["case"] + ("  " + c["detail"] if c["detail"] and not c["ok"] else ""))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "module": os.path.basename(a.module), "module_sha256": sha(a.module), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")),
           "cases": cases, "passed": sum(c["ok"] for c in cases), "total": len(cases)}
    if not a.no_ledger:
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"dump_roots_fixture_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1); print("ledger:", out)
    print(f"{res['passed']}/{res['total']} OK")
    sys.exit(0 if res["passed"] == res["total"] else 1)


if __name__ == "__main__":
    main()
