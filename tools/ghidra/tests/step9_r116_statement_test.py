"""Fixture check of tools\\ghidra\\step9_r116_statement.py against cases RF1-RF5 (HISTORY.md line 1386 (x); taken through case_lookup,
table T_1386, from next_batch\\expected_cases_line1386.json). Synthetic: a B-5 result, a cast-lines result and a ruling file with the
block at lines 195-203; everything in a temp folder. Cases: rf1 (the two figures pass; the statement holds the block of lines 195-203
and the status; RF1 with RF4's positive side); rf2 (one of them of another kind -> STOP); rf3 (the arithmetic not holding -> STOP);
rf4-number, rf4-null, rf4-zero (the tool's validate_statement(), loaded from the tool's own path, refuses a statement with a number, a
null or a zero under the figure); rf5-two and rf5-four (two or four context figures -> STOP); rf-pin (a pin not met -> refused,
exit 2). Nothing written on a STOP or a refusal.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\step9_r116_statement_test.py [--tool <path>] [--result-dir <folder>]
Writes <result-dir>\\step9_r116_statement_fixture_<UTC>.json (default the Ledger). Exit 0 when every case holds."""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, subprocess, importlib.util
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import case_lookup as CL
GH = os.path.dirname(HERE); EXP = r"C:\TSW_Analysis\next_batch\expected_cases_line1386.json"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
N1 = "functions with a direct-transfer external record"; N2 = "functions with a catch-continuation external record"
BLOCK = ["catch-continuation-by-location cast figure:", "", "  NOT_FORMED_AT_STEP_9", "", "  reason: no matching set", "",
         "  replacement reporting: two external-record function figures and three", "", "                         external-entry context figures"]


def fig(name, kind, raw, nb, nd, credited=None):
    return {"name": name, "figure_kind": kind, "raw": raw, "barred": [f"b{i}" for i in range(nb)], "barred_dependent": [f"d{i}" for i in range(nd)],
            "credited": raw - nb - nd if credited is None else credited}


def fixture(tmp, *, kind2="function_level_derived", credited1=None, contexts=3):
    figs = [fig(N1, "function_level_derived", 33, 3, 2, credited1), fig(N2, kind2, 9, 0, 0), fig("functions: MAY_RETURN | PASS", "function_level_derived", 5, 0, 0)]
    figs += [fig(f"external direct-transfer records: K{i}", "code_location", 10 + i, 0, 0) for i in range(contexts)]
    figs += [fig("normalized FWAIT uses", "code_location", 18, 4, 0)]
    bp = os.path.join(tmp, "b5.json"); json.dump({"artifact": "r4_b5", "figures": figs}, open(bp, "w", encoding="utf-8"))
    rows = [{"name": N1, "kind": "function_level_derived", "cast_line": "none"}, {"name": N2, "kind": "function_level_derived", "cast_line": "none"},
            {"name": "functions: MAY_RETURN | PASS", "kind": "function_level_derived", "cast_line": "265"}]
    cp = os.path.join(tmp, "cast_lines.json"); json.dump({"rows": rows}, open(cp, "w", encoding="utf-8"))
    lines = ["x"] * 194 + BLOCK + ["after"] * 10
    rp = os.path.join(tmp, "ruling.txt"); open(rp, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
    return bp, cp, rp


def run(tool, tmp, bp, cp, rp, bsha=None):
    od = os.path.join(tmp, "out")
    p = subprocess.run([sys.executable, "-I", "-B", tool, "--b5", bp, bsha or sha(bp), "--cast-lines", cp, sha(cp), "--ruling", rp, sha(rp),
                        "--out-dir", od], capture_output=True, text=True, timeout=120)
    files = sorted(os.listdir(od)) if os.path.isdir(od) else []
    return p.returncode, p.stdout + p.stderr, [os.path.join(od, f) for f in files]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--tool", default=os.path.join(GH, "step9_r116_statement.py"))
    ap.add_argument("--result-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args()
    cases = CL.lookup(CL.load(EXP), CL.T_1386, ["RF1", "RF2", "RF3", "RF4", "RF5"])
    res = {}
    def put(k, ok, d): res[k] = {"ok": bool(ok), "detail": str(d)[:300]}
    tmps = []
    def scenario(bsha=None, **kw):
        tmp = tempfile.mkdtemp(prefix="rf_"); tmps.append(tmp); bp, cp, rp = fixture(tmp, **kw); return run(a.tool, tmp, bp, cp, rp, bsha)
    try:
        rc, out, files = scenario(); ok = rc == 0 and len(files) == 1
        if ok:
            d = json.load(open(files[0], encoding="utf-8"))
            ff = {f["name"]: f for f in d["function_figures"]}
            ok = (set(ff) == {N1, N2} and (ff[N1]["raw"], ff[N1]["barred"], ff[N1]["barred_dependent"], ff[N1]["credited"]) == (33, 3, 2, 28)
                  and (ff[N2]["raw"], ff[N2]["credited"]) == (9, 9) and all(f["kind"] == "function_level_derived" for f in ff.values())
                  and len(d["context_figures"]) == 3 and d["statement"]["status"] == "NOT_FORMED_AT_STEP_9"
                  and d["statement"]["block"] == "\n".join(BLOCK) and set(d["statement"]) == {"figure", "status", "block", "ruling_lines"})
        put("rf1", ok, out)
        rc, out, files = scenario(kind2="code_location"); put("rf2", rc == 1 and not files and "RF2" in out, out)
        rc, out, files = scenario(credited1=29); put("rf3", rc == 1 and not files and "RF3" in out, out)
        spec = importlib.util.spec_from_file_location("r116_tool", a.tool); mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        base = {"figure": "catch-continuation-by-location cast figure", "status": "NOT_FORMED_AT_STEP_9", "block": "\n".join(BLOCK), "ruling_lines": "195-203"}
        for name, bad in (("rf4-number", dict(base, value=7)), ("rf4-null", dict(base, value=None)), ("rf4-zero", dict(base, value=0))):
            try:
                mod.validate_statement(bad); put(name, False, "accepted")
            except mod.Stop as e:
                put(name, "RF4" in str(e), e)
        rc, out, files = scenario(contexts=2); put("rf5-two", rc == 1 and not files and "RF5" in out, out)
        rc, out, files = scenario(contexts=4); put("rf5-four", rc == 1 and not files and "RF5" in out, out)
        rc, out, files = scenario(bsha="0" * 64); put("rf-pin", rc == 2 and not files, out)
    finally:
        for t in tmps: shutil.rmtree(t, ignore_errors=True)
    ok = all(v["ok"] for v in res.values())
    for k, v in res.items(): print(("OK   " if v["ok"] else "FAIL ") + k + ("" if v["ok"] else " " + v["detail"]))
    os.makedirs(a.result_dir, exist_ok=True)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    outp = os.path.join(a.result_dir, f"step9_r116_statement_fixture_{utc}.json")
    json.dump({"artifact": "step9_r116_statement_fixture", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "tool": a.tool,
               "tool_sha256": sha(a.tool), "expected_file": {"path": EXP, "sha256": sha(EXP)}, "cases_from_lookup": sorted(cases),
               "cases": res, "verdict": "pass" if ok else "FAIL"}, open(outp, "x", encoding="utf-8"), indent=1)
    print(f"{sum(v['ok'] for v in res.values())} / {len(res)} OK; verdict {'pass' if ok else 'FAIL'}"); print(outp, sha(outp)[:8])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
