"""Fixture test of tools/ghidra/r137_text_population.py, case TF14 of tools/ghidra/bar_expected.json (HISTORY.md line 1168 (x)),
through the lookup. Synthetic inputs (layout opus-derived): two row sets of eleven index positions with one row of each expected
transition and two unexpected ones, a row of the class `other` with `comment_and_identifier` true (metadata, not the class), and
the pinned disposition file, refresh result, repair result and table of the attempts that go with them:

    pos addr  part  first                              second                             transition
    0   a1    A     other, code                        text_equal, none                   A refreshed
    1   b1    B     comment_only, comments_only        the same                           B unchanged
    2   c1    C     text_equal, string_index           text_equal, none                   C repaired
    3   x1    -     other (key false), none            the same                           unchanged; the substantive class
    4   x2    -     other (key true), none             the same                           unchanged; metadata
    5   x3    -     identifier_only, none              the same                           unchanged; metadata
    6   d1    D     not_decompiled                     the same                           unchanged
    7   e1    E     no_stored_text                     the same                           unchanged
    8   u1    -     text_equal, none                   other (key false), none            unexpected
    9   a2    A     other, code                        other (key false), code            unexpected
    10  ext   -     external                           the same                           unchanged

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_text_population_test.py --work <folder> [--tool <path>] [--no-ledger]
Writes C:\\TSW_Analysis\\Ledger\\r137_text_population_test_<UTC>.json; exit 0 only if every case passes."""
import os, sys, json, glob, shutil, hashlib, argparse, datetime, subprocess
T = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(T); sys.path.insert(0, T)
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
ROWS1 = [(0, "0xa1", "other", True, "code", False), (1, "0xb1", "comment_only", True, "comments_only", None), (2, "0xc1", "text_equal", True, "string_index", None),
         (3, "0x31", "other", True, "none", False), (4, "0x32", "other", True, "none", True), (5, "0x33", "identifier_only", True, "none", None),
         (6, "0xd1", "not_decompiled", True, None, None), (7, "0xe1", "no_stored_text", None, None, None), (8, "0x81", "text_equal", True, "none", None),
         (9, "0xa2", "other", True, "code", False), (10, "EXTERNAL:0x1", "external", None, None, None)]
AFTER = {0: ("text_equal", True, "none", None), 2: ("text_equal", True, "none", None), 8: ("other", True, "none", False), 9: ("other", True, "code", False)}
PARTS = {"A": ["0xa1", "0xa2"], "B": ["0xb1"], "C": ["0xc1"], "D": ["0xd1"], "E": ["0xe1"]}


def row(pos, ad, cls, be, lc, ci):
    r = {"pos": pos, "address": ad, "class": cls}
    if be is not None: r["body_equal"] = be
    if lc is not None: r["literal_change"] = lc
    if ci is not None: r["comment_and_identifier"] = ci
    return r


def write_merge(d, name, rows):
    rp = os.path.join(d, name + ".rows.jsonl"); open(rp, "w", newline="\n").write("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    p = os.path.join(d, name + ".json"); json.dump({"artifact": "r137_text_freshness_merge", "verdict": "complete", "rows_file": {"file": os.path.basename(rp), "sha256": sha(rp)}}, open(p, "w"), indent=1)
    return p


def inputs(d, second_change=None, list_change=None):
    if os.path.isdir(d): shutil.rmtree(d)
    os.makedirs(d)
    r1 = [row(*x) for x in ROWS1]
    r2 = [row(x[0], x[1], *AFTER[x[0]]) if x[0] in AFTER else row(*x) for x in ROWS1]
    if second_change: second_change(r2)
    first, second = write_merge(d, "first", r1), write_merge(d, "second", r2)
    lst = {"artifact": "r137_r100_disposition", "measurement": {"sha256": sha(first)}, "parts": {k: {"addresses": [{"address": a} for a in v]} for k, v in PARTS.items()}}
    if list_change: list_change(lst, first)
    lp = os.path.join(d, "list.json"); json.dump(lst, open(lp, "w"), indent=1); ls = sha(lp)
    files = {"refresh": {"artifact": "decompile_repaired", "kind": "list", "verdict": "written and verified", "list": {"sha256": ls}, "functions": [{"address": a} for a in PARTS["A"]]},
             "repair": {"artifact": "r137_string_index_repair", "verdict": "repaired and verified", "list": {"sha256": ls}, "rows": [{"address": a} for a in PARTS["C"]]},
             "attempts": {"artifact": "r137_text_freshness_attempts", "verdict": "complete", "list": {"sha256": ls},
                          "rows": [{"address": "0xd1", "part": "D", "attempt": {"completed": False}}, {"address": "0xe1", "part": "E", "attempt": {"completed": True}}]}}
    out = {"first": first, "second": second, "list": lp}
    for k, v in files.items():
        p = os.path.join(d, k + ".json"); json.dump(v, open(p, "w"), indent=1); out[k] = p
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--tool", default=os.path.join(GH, "r137_text_population.py"))
    ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    import case_lookup as CL
    rows = []
    def case(cid, ok, d=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:900]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:260])
    try: CL.lookup(CL.load(os.path.join(GH, "bar_expected.json")), CL.T_1168, ["TF14"]); case("expected-ids", True, "TF14")
    except LookupError as e: case("expected-ids", False, str(e))
    if os.path.isdir(a.work): shutil.rmtree(a.work)
    n = [0]
    def run(f, override=None):
        n[0] += 1; out = os.path.join(a.work, f"out{n[0]:02d}")
        args = [sys.executable, "-I", a.tool]
        for k in ("first", "second", "list", "refresh", "repair", "attempts"):
            p = (override or {}).get(k, f[k]); args += [f"--{k}", p, (override or {}).get(k + "_sha", sha(p))]
        r = subprocess.run(args + ["--out-dir", out], capture_output=True, text=True)
        res = sorted(glob.glob(os.path.join(out, "r137_text_population_*.json")))
        return r.returncode, (json.load(open(res[-1], encoding="utf-8")) if res else None)
    f = inputs(os.path.join(a.work, "base"))
    rc, d = run(f); d = d or {}
    want_t = {"A refreshed": 1, "B unchanged": 1, "C repaired": 1, "unchanged": 6, "unexpected": 2}
    t_ok = rc == 0 and d.get("verdict") == "complete" and d.get("transitions") == want_t and [u["address"] for u in d.get("unexpected", [])] == ["0x81", "0xa2"]
    p_ok = d.get("substantive_class") == {"count": 3, "addresses": ["0x31", "0x81", "0xa2"]} and d.get("stale_text_metadata") == {"comment_only": 1, "identifier_only": 1, "other_comment_and_identifier": 1} \
        and d.get("compared") == 8 and d.get("text_equal") == 2 and d.get("entries") == 11
    f_ok = d.get("final_by_part") == {"A": {"none": 1, "code": 1}, "B": {"comments_only": 1}, "C": {"none": 1}, "D": {"D not completed": 1}, "E": {"E completed": 1}}
    # (opus-derived) a row of the class other without the key: the sums do not add up -> STOP; pins
    def drop_key(r2): r2[3].pop("comment_and_identifier")
    s_rc = run(inputs(os.path.join(a.work, "sums"), second_change=drop_key))[0]
    ref = [("another SHA-256", run(f, {"first_sha": "0" * 64})[0]),
           ("the first merge not the list's measurement", run(inputs(os.path.join(a.work, "notmeas"), list_change=lambda l, p: l["measurement"].__setitem__("sha256", "0" * 64)))[0]),
           ("the second merge the first", run(f, {"second": f["first"]})[0])]
    texts = json.dumps(d)
    no_name = "FUN_" not in texts and "//" not in texts
    case("TF14", t_ok and p_ok and f_ok and s_rc == 3 and all(r == 2 for _, r in ref) and no_name,
         f"transitions {t_ok} ({d.get('transitions')}, unexpected {[u['address'] for u in d.get('unexpected', [])]}); population {p_ok}; by part {f_ok}; "
         f"(opus-derived) sums -> rc {s_rc}; refused: " + "; ".join(f"{nm} rc {r}" for nm, r in ref))
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "test_sha256": sha(os.path.abspath(__file__)), "tool": a.tool,
           "tool_sha256": sha(a.tool), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "cases": rows, "passed": sum(x["ok"] for x in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"r137_text_population_test_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
