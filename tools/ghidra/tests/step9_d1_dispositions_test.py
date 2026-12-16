"""Fixture check of tools\\ghidra\\step9_d1_dispositions.py against case DS1 (HISTORY.md line 1386 (x); taken through case_lookup, table
T_1386, from next_batch\\expected_cases_line1386.json). Synthetic: a ruling file with the headings and ruling lines at R9's line numbers
and a cast-difference record with its `returned_to_reviewer` rows; everything in a temp folder. Cases (DS1 as cast; the reasons of the
STOP cases and the missing-row case are opus-derived): ds1-five (the five entries, each list hash read from the record, the ruling file
by full SHA-256, the lines 45, 69, 99, 111, 123, no (c17)); ds1-heading (the heading above line 69 names another cast -> STOP);
ds1-words (line 99 holds other words -> STOP); ds1-row-missing (no row of (c33) in the record -> STOP, opus-derived); ds1-pin (a pin
not met -> refused, exit 2). Nothing written on a STOP or a refusal.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\step9_d1_dispositions_test.py [--tool <path>] [--result-dir <folder>]
Writes <result-dir>\\step9_d1_dispositions_fixture_<UTC>.json (default the Ledger). Exit 0 when every case holds."""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import case_lookup as CL
GH = os.path.dirname(HERE); EXP = r"C:\TSW_Analysis\next_batch\expected_cases_line1386.json"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
ACCEPT = "**Accept as reported.**"; CHOOSE = "**Choose (a): approved cast stands.**"
LAYOUT = {41: "### `(c18)` — Instruction class versus flow override", 45: ACCEPT, 65: "### `(c20)` — Summary-derived code-location figures",
          69: CHOOSE, 95: "### `(c32)` — Gap interval figure", 99: CHOOSE, 107: "### `(c33)` — Apparent-transfer same-run attribution",
          111: CHOOSE, 119: "### `(c34)` — Target association in any byte of a body range", 123: CHOOSE,
          131: "### `(c17)` — Barred fall-through closure walk", 135: "Remain open until Check 4."}
HASHES = {c: hashlib.sha256(c.encode()).hexdigest() for c in ("(c17)", "(c18)", "(c20)", "(c32)", "(c33)", "(c34)")}


def fixture(tmp, *, change=None, drop=None):
    lines = [""] * 140
    for k, v in LAYOUT.items(): lines[k - 1] = v
    if change: lines[change[0] - 1] = change[1]
    rp = os.path.join(tmp, "ruling.txt"); open(rp, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
    rows = [{"cast_identifier": c, "elements": 1, "affected_elements_sha256": h, "direction": "softer"} for c, h in HASHES.items() if c != drop]
    cp = os.path.join(tmp, "record.json"); json.dump({"artifact": "cast_difference", "run": 9, "returned_to_reviewer": rows}, open(cp, "w", encoding="utf-8"))
    return rp, cp


def run(tool, tmp, rp, cp, rsha=None):
    od = os.path.join(tmp, "out")
    p = subprocess.run([sys.executable, "-I", "-B", tool, "--record", cp, sha(cp), "--ruling", rp, rsha or sha(rp), "--out-dir", od],
                       capture_output=True, text=True, timeout=120)
    files = sorted(os.listdir(od)) if os.path.isdir(od) else []
    return p.returncode, p.stdout + p.stderr, [os.path.join(od, f) for f in files]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--tool", default=os.path.join(GH, "step9_d1_dispositions.py"))
    ap.add_argument("--result-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args()
    case = CL.lookup(CL.load(EXP), CL.T_1386, ["DS1"])["DS1"]
    res = {}
    def put(k, ok, d): res[k] = {"ok": bool(ok), "detail": str(d)[:300]}
    tmps = []
    def scenario(**kw):
        tmp = tempfile.mkdtemp(prefix="ds1_"); tmps.append(tmp); rp, cp = fixture(tmp, **{k: v for k, v in kw.items() if k != "rsha"})
        return rp, cp, run(a.tool, tmp, rp, cp, kw.get("rsha"))
    try:
        rp, cp, (rc, out, files) = scenario()
        ok = rc == 0 and len(files) == 1
        if ok:
            d = json.load(open(files[0], encoding="utf-8")); es = d["entries"]
            want = [("(c18)", 45), ("(c20)", 69), ("(c32)", 99), ("(c33)", 111), ("(c34)", 123)]
            ok = ([(e["cast_identifier"], e["line"]) for e in es] == want and all(e["affected_elements_sha256"] == HASHES[e["cast_identifier"]] for e in es)
                  and all(e["sha256"] == sha(rp) and e["ruling_file"] == "ruling.txt" for e in es) and not any(e["cast_identifier"] == "(c17)" for e in es))
        put("ds1-five", ok, out)
        for name, kw in (("ds1-heading", {"change": (65, "### `(c21)` — another cast")}), ("ds1-words", {"change": (99, "**Choose (b).**")}),
                         ("ds1-row-missing", {"drop": "(c33)"})):
            _, _, (rc, out, files) = scenario(**kw); put(name, rc == 1 and not files and "[STOP]" in out, out)
        _, _, (rc, out, files) = scenario(rsha="0" * 64); put("ds1-pin", rc == 2 and not files, out)
    finally:
        for t in tmps: shutil.rmtree(t, ignore_errors=True)
    ok = all(v["ok"] for v in res.values())
    for k, v in res.items(): print(("OK   " if v["ok"] else "FAIL ") + k + ("" if v["ok"] else " " + v["detail"]))
    os.makedirs(a.result_dir, exist_ok=True)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    outp = os.path.join(a.result_dir, f"step9_d1_dispositions_fixture_{utc}.json")
    json.dump({"artifact": "step9_d1_dispositions_fixture", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "tool": a.tool,
               "tool_sha256": sha(a.tool), "expected_file": {"path": EXP, "sha256": sha(EXP)}, "case": {"id": case["id"], "table": case["table"]},
               "cases": res, "verdict": "pass" if ok else "FAIL"}, open(outp, "x", encoding="utf-8"), indent=1)
    print(f"{sum(v['ok'] for v in res.values())} / {len(res)} OK; verdict {'pass' if ok else 'FAIL'}"); print(outp, sha(outp)[:8])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
