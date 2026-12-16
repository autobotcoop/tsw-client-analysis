"""Fixture check of tools\\ghidra\\step9_r117_listing.py against cases RD1-RD3 (HISTORY.md line 1386 (x); taken through case_lookup,
table T_1386, from next_batch\\expected_cases_line1386.json). Synthetic: a population, a reviews.tsv, a store folder, a day ruling file
named with its date, a text ruling file with the three lines at 281, 283, 285, and promotion logs; everything in a temp folder.
Cases: rd1 (three rows of the class dated before the day: hash equal, hash differing, no stored file -> the differing one alone is
listed, by entry, with the three lines, and no other key; a row not in the class and a row on the day not listed); rd2 (the one
differing row of the class dated on the day -> nothing listed, with --expect 0); rd3-count (--expect 2 -> STOP); rd3-promoted (the
listed entry PROMOTED in a COMMIT log -> STOP); rd-lines (line 283 of the text ruling holds other words -> STOP, opus-derived);
rd-pin (a pin not met -> refused, exit 2). Nothing written on a STOP or a refusal.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\step9_r117_listing_test.py [--tool <path>] [--result-dir <folder>]
Writes <result-dir>\\step9_r117_listing_fixture_<UTC>.json (default the Ledger). Exit 0 when every case holds."""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import case_lookup as CL
GH = os.path.dirname(HERE); EXP = r"C:\TSW_Analysis\next_batch\expected_cases_line1386.json"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
tsha = lambda t: hashlib.sha256(t.encode()).hexdigest()
THREE = ["historical review text differs from current stored text", "not a retroactive naming reversal", "not final R4 review credit"]


def fixture(tmp, *, a4_day="2026-11-18", a2_day="2026-11-10", line283=None, promoted=()):
    store = os.path.join(tmp, "store"); os.makedirs(store)
    for ad, body in (("0xa1", "one"), ("0xa2", "two now"), ("0xa4", "four now"), ("0xb1", "b now")):
        open(os.path.join(store, ad + ".c"), "w", encoding="utf-8", newline="\n").write(body)
    pop = os.path.join(tmp, "population.json")
    json.dump({"substantive_class": {"addresses": ["0xa1", "0xa2", "0xa3", "0xa4"], "count": 4}}, open(pop, "w", encoding="utf-8"))
    rows = [("0xa1", sha(os.path.join(store, "0xa1.c")), "2026-11-10"), ("0xa2", tsha("two then"), a2_day), ("0xa3", tsha("three"), "2026-11-11"),
            ("0xa4", tsha("four then"), a4_day), ("0xb1", tsha("b then"), "2026-11-10")]
    rv = os.path.join(tmp, "reviews.tsv")
    open(rv, "w", encoding="utf-8", newline="\n").write("# address\tdecomp_sha256\treviewed\tcall_sites\twire_payload\tnotes\n"
                                                       + "".join(f"{a}\t{h}\t{d} by x\t-\t-\tnote\n" for a, h, d in rows))
    dr = os.path.join(tmp, "ruling_20261118.txt"); open(dr, "w", encoding="utf-8").write("day ruling\n")
    lines = ["x"] * 290
    for ln, w in zip((281, 283, 285), THREE): lines[ln - 1] = w
    if line283: lines[282] = line283
    tr = os.path.join(tmp, "R9.txt"); open(tr, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
    logs = []
    lp = os.path.join(tmp, "promotion_log_20261112T000000Z_COMMIT.json")
    json.dump({"artifact_type": "promotion_log", "entries": [{"function_entry": a, "result": "PROMOTED"} for a in ("0xa1",) + tuple(promoted)]},
              open(lp, "w", encoding="utf-8")); logs.append(lp)
    lr = os.path.join(tmp, "promotion_log_20261112T000001Z_READ_ONLY.json")
    json.dump({"artifact_type": "promotion_log", "entries": [{"function_entry": "0xa2", "result": "WOULD_PROMOTE"}]}, open(lr, "w", encoding="utf-8")); logs.append(lr)
    return pop, rv, dr, tr, logs, store


def run(tool, tmp, pop, rv, dr, tr, logs, store, expect, psha=None):
    od = os.path.join(tmp, "out")
    cmd = [sys.executable, "-I", "-B", tool, "--population", pop, psha or sha(pop), "--reviews", rv, sha(rv), "--day-ruling", dr, sha(dr),
           "--ruling-date", "2026-11-18", "--text-ruling", tr, sha(tr), "--expect", str(expect), "--store", store, "--out-dir", od]
    for l in logs: cmd += ["--log", l, sha(l)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    files = sorted(os.listdir(od)) if os.path.isdir(od) else []
    return p.returncode, p.stdout + p.stderr, [os.path.join(od, f) for f in files]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--tool", default=os.path.join(GH, "step9_r117_listing.py"))
    ap.add_argument("--result-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args()
    cases = CL.lookup(CL.load(EXP), CL.T_1386, ["RD1", "RD2", "RD3"])
    res = {}
    def put(k, ok, d): res[k] = {"ok": bool(ok), "detail": str(d)[:300]}
    tmps = []
    def scenario(expect=1, psha=None, **kw):
        tmp = tempfile.mkdtemp(prefix="rd_"); tmps.append(tmp); f = fixture(tmp, **kw); return run(a.tool, tmp, *f, expect, psha)
    try:
        rc, out, files = scenario(); ok = rc == 0 and len(files) == 1
        if ok:
            d = json.load(open(files[0], encoding="utf-8"))
            ok = (d["listed"] == [{"function_entry": "0xa2", "lines": THREE}]
                  and d["counts"] == {"class_rows_before": 3, "hash_equal": 1, "hash_differs": 1, "no_stored_file": 1, "class_rows_on_day_or_after": 1})
        put("rd1", ok, out)
        rc, out, files = scenario(expect=0, a2_day="2026-11-18")
        ok = rc == 0 and len(files) == 1 and json.load(open(files[0], encoding="utf-8"))["listed"] == [] if rc == 0 and files else False
        put("rd2", ok, out)
        rc, out, files = scenario(expect=2); put("rd3-count", rc == 1 and not files and "RD3" in out, out)
        rc, out, files = scenario(promoted=("0xa2",)); put("rd3-promoted", rc == 1 and not files and "RD3" in out, out)
        rc, out, files = scenario(line283="a retroactive naming reversal"); put("rd-lines", rc == 1 and not files and "[STOP]" in out, out)
        rc, out, files = scenario(psha="0" * 64); put("rd-pin", rc == 2 and not files, out)
    finally:
        for t in tmps: shutil.rmtree(t, ignore_errors=True)
    ok = all(v["ok"] for v in res.values())
    for k, v in res.items(): print(("OK   " if v["ok"] else "FAIL ") + k + ("" if v["ok"] else " " + v["detail"]))
    os.makedirs(a.result_dir, exist_ok=True)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    outp = os.path.join(a.result_dir, f"step9_r117_listing_fixture_{utc}.json")
    json.dump({"artifact": "step9_r117_listing_fixture", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "tool": a.tool,
               "tool_sha256": sha(a.tool), "expected_file": {"path": EXP, "sha256": sha(EXP)}, "cases_from_lookup": sorted(cases),
               "cases": res, "verdict": "pass" if ok else "FAIL"}, open(outp, "x", encoding="utf-8"), indent=1)
    print(f"{sum(v['ok'] for v in res.values())} / {len(res)} OK; verdict {'pass' if ok else 'FAIL'}"); print(outp, sha(outp)[:8])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
