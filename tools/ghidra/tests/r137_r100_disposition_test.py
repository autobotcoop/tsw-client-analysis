"""Fixture check of tools\\ghidra\\r137_r100_disposition.py against case DL1 (HISTORY.md line 1168 (x); taken through case_lookup, table
T_1168). Synthetic: a merged result with its rows file, two ruling files, a decomp root with an index and the stored file of the address
of D; everything in a temp folder. Cases: the file as DL1 gives it; each of the five conditions broken -> STOP (exit 1), nothing written;
a pin not met -> refused (exit 2).
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r137_r100_disposition_test.py [--tool <path>] [--result-dir <folder>]
Writes <result-dir>\\r137_r100_disposition_fixture_<UTC>.json (default the Ledger). Exit 0 when every case holds."""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import case_lookup as CL
GH = os.path.dirname(HERE); BAR = os.path.join(GH, "bar_expected.json")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
HEADER = "// analysis_profile: retry with a 600s deadline"


def fixture(tmp, *, extra_rows=(), disp_extra=(), header=True, obsolete_overlap=False):
    rows = [{"address": "0xa1", "class": "other", "literal_change": "code", "literal_counts": {"stored": 0, "string_index": 0, "new": 2}},
            {"address": "0xa2", "class": "other", "literal_change": "code", "literal_counts": {"stored": 1, "string_index": 1, "new": 2}},
            {"address": "0xb1", "class": "comment_only", "literal_change": "comments_only", "literal_counts": {"stored": 0, "string_index": 0, "new": 1}},
            {"address": "0xc1", "class": "text_equal", "literal_change": "string_index", "literal_counts": {"stored": 2, "string_index": 0, "new": 2}},
            {"address": "0xd1", "class": "not_decompiled"}, {"address": "0xe1", "class": "no_stored_text"},
            {"address": "0xf1", "class": "no_function"}, {"address": "0x91", "class": "text_equal", "literal_change": "none"}]
    if obsolete_overlap: rows.append({"address": "0xe1", "class": "no_function"})
    rows += list(extra_rows)
    for i, r in enumerate(rows): r["pos"] = i
    rp = os.path.join(tmp, "merge.rows.jsonl"); open(rp, "w", encoding="utf-8").write("".join(json.dumps(r) + "\n" for r in rows))
    disp = [{"address": a, "reasons": ["x"]} for a in ("0xa1", "0xa2", "0xb1", "0xc1", "0xd1")] + [{"address": a, "reasons": ["x"]} for a in disp_extra]
    m = {"artifact": "r137_text_freshness_merge", "verdict": "complete", "rows_file": {"file": "merge.rows.jsonl", "sha256": sha(rp)},
         "disposition_required": disp, "index_sha256": "i" * 64, "strings_index_sha256": "s" * 64, "project_content_hash": "p" * 64}
    mp = os.path.join(tmp, "merge.json"); json.dump(m, open(mp, "w", encoding="utf-8"))
    r1 = os.path.join(tmp, "ruling1.txt"); r2 = os.path.join(tmp, "ruling2.txt"); open(r1, "w").write("one\n"); open(r2, "w").write("two\n")
    root = os.path.join(tmp, "decomp"); os.makedirs(os.path.join(root, "functions"))
    json.dump({"functions": [{"address": "0xd1", "status": "written", "relative_path": "functions/0xd1.c", "sha256": "x"}]},
              open(os.path.join(root, "decompile-index.json"), "w", encoding="utf-8"))
    open(os.path.join(root, "functions", "0xd1.c"), "w", encoding="utf-8").write(("// header\n" + (HEADER + "\n" if header else "")) + "void f(void) {}\n")
    return mp, r1, r2, root


def run(tool, tmp, mp, r1, r2, root, expect, msha=None):
    od = os.path.join(tmp, "out")
    cmd = [sys.executable, "-I", "-B", tool, "--merge", mp, msha or sha(mp), "--ruling", r1, sha(r1), "--ruling", r2, sha(r2),
           "--decomp-root", root, "--out-dir", od, "--expect", *map(str, expect)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    files = sorted(os.listdir(od)) if os.path.isdir(od) else []
    return p.returncode, p.stdout + p.stderr, [os.path.join(od, f) for f in files]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--tool", default=os.path.join(GH, "r137_r100_disposition.py")); ap.add_argument("--result-dir", default=r"C:\TSW_Analysis\Ledger")
    a = ap.parse_args()
    case = CL.lookup(CL.load(BAR), CL.T_1168, ["DL1"])["DL1"]
    res = {}
    def put(k, ok, d): res[k] = {"ok": bool(ok), "detail": str(d)[:300]}
    E = (2, 1, 1, 1, 1)
    def scenario(name, expect=E, msha=None, **kw):
        tmp = tempfile.mkdtemp(prefix="dl1_")
        try:
            mp, r1, r2, root = fixture(tmp, **kw); return run(a.tool, tmp, mp, r1, r2, root, expect, msha)
        finally: pass
    tmps = []
    try:
        rc, out, files = scenario("ok")
        d = json.load(open(files[0], encoding="utf-8")) if len(files) == 1 else {}
        ok = (rc == 0 and d.get("artifact") == "r137_r100_disposition" and len(d.get("rulings", [])) == 2
              and d.get("counts") == {"A": 2, "B": 1, "C": 1, "D": 1, "E": 1} and d.get("obsolete_entries") == ["0xf1"]
              and d.get("long_deadline_seconds") == 600 and d.get("long_deadline_source", {}).get("header_line") == HEADER
              and [x["address"] for x in d["parts"]["A"]["addresses"]] == ["0xa1", "0xa2"]
              and d["parts"]["A"]["addresses"][1].get("literal_counts") == {"stored": 1, "string_index": 1, "new": 2}
              and d["parts"]["D"]["action"] == "longer-deadline attempt" and set(d.get("measurement", {})) >= {"index_sha256", "strings_index_sha256", "project_content_hash", "rows_sha256"}
              and "void f" not in json.dumps(d))
        put("DL1 the file", ok, {"rc": rc, "out": out.strip()[-200:]})
        # each broken condition must stop on its own reason (first version 8ae061af checked only for a STOP; the mutant
        # "parts not disjoint" survived it because that fixture also broke the next condition: Ledger mutants 03b71c6b)
        for name, kw, expect, reason in [("DL1 a count not met -> STOP", {}, (3, 1, 1, 1, 1), "the parts hold"),
                                 ("DL1 parts not disjoint -> STOP", {"extra_rows": [{"address": "0xa1", "class": "other", "literal_change": "comments_only"}]}, (2, 2, 1, 1, 1), "not disjoint"),
                                 ("DL1 A-D not disposition_required -> STOP", {"disp_extra": ["0x77"]}, E, "disposition_required"),
                                 ("DL1 an obsolete entry in a part -> STOP", {"obsolete_overlap": True}, E, "obsolete entry"),
                                 ("DL1 no header line for D -> STOP", {"header": False}, E, "header line")]:
            rc, out, files = scenario(name, expect, **kw)
            put(name, rc == 1 and "STOP" in out and reason in out and not files, {"rc": rc, "files": len(files), "out": out.strip()[-160:]})
        rc, out, files = scenario("pin", E, msha="0" * 64)
        put("DL1 the merged result's SHA-256 not met -> refused", rc == 2 and "refused" in out and not files, {"rc": rc, "out": out.strip()[-160:]})
    finally:
        pass
    okc = sum(r["ok"] for r in res.values()); tot = len(res)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"); os.makedirs(a.result_dir, exist_ok=True)
    out = os.path.join(a.result_dir, f"r137_r100_disposition_fixture_{utc}.json")
    json.dump({"artifact": "r137_r100_disposition_fixture", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "tool": {"file": a.tool, "sha256": sha(a.tool)},
               "case": {"id": "DL1", "table": case["table"], "basis": case["basis"]}, "bar_expected_sha256": sha(BAR), "cases": res,
               "passed": okc, "total": tot, "verdict": "pass" if okc == tot else "FAIL"}, open(out, "x", encoding="utf-8"), indent=1)
    for k, r in res.items(): print(("OK   " if r["ok"] else "FAIL ") + k + ("" if r["ok"] else "  " + r["detail"][:160]))
    print(f"{okc} / {tot} OK"); print(out, sha(out)[:8]); sys.exit(0 if okc == tot else 1)


if __name__ == "__main__":
    main()
