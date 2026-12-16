"""Fixture check of the bar in tools/ghidra/r137_validation.py against the S cases of tools/ghidra/bar_expected.json
(Fable's CASE TABLE S, verbatim) on synthetic populations, with the real apply_bar / barred_membership / select /
review_entries. S1 carries Fable's trap: the membership function raises if it is ever handed a barred record, so a
membership computed and then discarded fails. S9 runs the script itself without --bar-list.
Writes C:\\TSW_Analysis\\Ledger\\bar_select_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_bar_select_test.py [--module <path>] [--no-ledger]"""
import os, sys, json, hashlib, argparse, datetime, subprocess, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, GH)
import r137_bar as BR
EXPECTED = os.path.join(GH, "bar_expected.json")
PY = os.path.join(os.path.dirname(os.path.dirname(GH)), "tools", ".venv", "Scripts", "python.exe")
PIPE = "ab" * 32
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
ST = "FUNCTION_BOUNDARY_INPUT_DEFECT_PENDING_REPAIR"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r137_validation.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r137_validation_ut", a.module); V = importlib.util.module_from_spec(spec)
    sys.modules["r137_validation_ut"] = V; spec.loader.exec_module(V)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    order = lambda pool, name: sorted(pool, key=lambda f: (V.rank(PIPE, name, f), f))
    def bar_of(entries, status=ST): return BR.BarList("fixture_bar.json", "cd" * 32, sorted((e, status, "fixture") for e in entries))
    def meta_of(bar, sample=()): return {"barred": {"sha256": bar.sha256}, "review_sample_members": [hex(x) for x in sample]}
    def recs_of(q): return {f: {"function": f"{f:#x}", "q": names} for f, names in q.items()}
    def member_fn_for(bar, trap=False):
        def fn(recs):
            m = {}
            for f, r in recs.items():
                if trap and f in bar.addresses: raise RuntimeError(f"membership evaluated for barred {f:#x}")   # S1 trap
                for n in r["q"]: m.setdefault(n, set()).add(f)
            return m
        return fn
    def draw_with_bar(q, barred, table, sample=(), status=ST, trap=False):
        bar = bar_of(barred, status); recs = recs_of(q)
        try: members, block, stops = V.barred_membership(recs, meta_of(bar, sample), bar, member_fn_for(bar, trap))
        except RuntimeError as e: return None, None, None, str(e)
        if stops: return None, block, stops, None
        return V.select(members, PIPE, table), block, stops, members

    # S1: a barred record qualifying for a stratum and a sub-stratum -> member of neither; sizes do not count it
    T1 = (("s", 2, False, [("s:a", 1)]),)
    pool = list(range(0x2000, 0x2004)); b = pool[0]
    ok1 = True
    for word in BR.STATUSES:                                           # once per status word (the table's words)
        res = draw_with_bar({f: ["s", "s:a"] if f == b else ["s"] for f in pool}, [b], T1, status=word, trap=True)
        ok1 &= res[0] is not None and res[0][0]["s"]["size"] == 3 and all(int(x["entry"], 16) != b for x in res[0][0]["s"]["selected"]) and \
            res[0][0]["s"]["sub_strata"][0]["size"] == 0 and isinstance(res[3], dict) and b not in res[3].get("s", set()) | res[3].get("s:a", set())
    case("S1", ok1, "per status word: membership never sees the barred record (trap not sprung); stratum size 3 of 4, sub-stratum size 0")
    # S2: N + 1 qualifying, the barred one first by rank -> the other N selected, size N, no shortfall
    T2 = (("p", 3, False, []),)
    P = list(range(0x3000, 0x3010)); first = order(P, "p")[:4]; b2 = first[0]
    (dr, sf), _, _, _ = draw_with_bar({f: ["p"] for f in first}, [b2], T2)
    case("S2", sorted(int(x["entry"], 16) for x in dr["p"]["selected"]) == sorted(first[1:]) and dr["p"]["size"] == 3 and not sf,
         "selected = the other three, size 3, no shortfall")
    # S3: N qualifying, one barred: not awf -> N-1, shortfall for disposition; awf -> N-1, recorded, no disposition
    T3 = (("u", 3, False, []), ("w", 3, True, []))
    U = list(range(0x4000, 0x4003)); W = list(range(0x5000, 0x5003))
    (dr, sf), _, _, _ = draw_with_bar({**{f: ["u"] for f in U}, **{f: ["w"] for f in W}}, [U[0], W[0]], T3)
    su = [s for s in sf if s["stratum"] == "u"]; sw = [s for s in sf if s["stratum"] == "w"]
    case("S3", len(dr["u"]["selected"]) == 2 and su and su[0]["required_minimum"] == 3 and su[0]["actual_size"] == 2 and su[0]["disposition_required"]
         and len(dr["w"]["selected"]) == 2 and sw and not sw[0]["disposition_required"], "not awf: 2 drawn + shortfall for disposition; awf: 2 drawn, recorded")
    # S4: sub-stratum M = 1 whose only record with the property is barred and would be among the parent's first N
    T4 = (("r", 2, False, [("r:x", 1)]),)
    R_ = list(range(0x6000, 0x6008)); rf = order(R_, "r"); b4 = rf[0]
    (dr, sf), _, _, _ = draw_with_bar({f: (["r", "r:x"] if f == b4 else ["r"]) for f in R_}, [b4], T4)
    sx = [s for s in sf if s["stratum"] == "r:x"]
    case("S4", dr["r"]["sub_strata"][0]["counted"] == 0 and sx and sx[0]["disposition_required"], "coverage 0, sub-stratum shortfall for disposition")
    # S5: ranks and selected entries equal those of the same fixture with the barred record deleted from the export
    T5 = (("p", 3, False, [("p:a", 2)]), ("u", 2, True, []))
    Q = {f: (["p", "p:a"] if f % 3 == 0 else ["p"]) + (["u"] if f % 2 else []) for f in range(0x7000, 0x7014)}
    b5 = order([f for f in Q if "p" in Q[f]], "p")[0]
    (d1, s1), _, _, _ = draw_with_bar(Q, [b5], T5)
    d2, s2 = V.select(member_fn_for(bar_of([]))(recs_of({f: v for f, v in Q.items() if f != b5})), PIPE, T5)
    case("S5", d1 == d2 and s1 == s2, "draw and shortfalls identical to the fixture without the barred record")
    # S6: the block lists every entry with status and reason, also one with no record in the export
    bar6 = bar_of([0x2000, 0x9999])
    _, block, _ = V.apply_bar(recs_of({0x2000: ["s"], 0x2001: ["s"]}), meta_of(bar6), bar6)
    ent = {e["entry"]: e for e in block["entries"]}
    case("S6", set(ent) == {"0x2000", "0x9999"} and ent["0x9999"]["in_export"] is False and ent["0x2000"]["in_export"] is True
         and all(e["input_status"] and e["reason"] for e in block["entries"]) and block["sha256"] == bar6.sha256, "all entries, in_export marked")
    # S7: a barred entry among the export's review-sample members -> STOP before the draw
    bar7 = bar_of([0x2000]); _, _, st7 = V.apply_bar(recs_of({0x2000: ["s"]}), meta_of(bar7, sample=[0x2000]), bar7)
    case("S7", [s["rule"] for s in st7] == ["S7"], "stop, not dropped")
    # S8: the export's meta names another bar-list SHA-256, or none -> STOP
    bar8 = bar_of([0x2000])
    _, _, st8a = V.apply_bar({}, {"barred": {"sha256": "ef" * 32}, "review_sample_members": []}, bar8)
    _, _, st8b = V.apply_bar({}, {"review_sample_members": []}, bar8)
    case("S8", [s["rule"] for s in st8a] == ["S8"] and [s["rule"] for s in st8b] == ["S8"], "other hash / no hash in meta")
    # S9: no bar list given -> STOP (the script's own argument parser; no default)
    r = subprocess.run([PY, "-I", a.module, "--export", "x.jsonl", "--function-list", "x", "--oob-starts", "x", "--d10-dump", "x",
                        "--negthis-dump", "x", "--verifier-status", "x"], capture_output=True, text=True)
    case("S9", r.returncode == 2 and "--bar-list" in r.stderr, "argparse refuses a run without --bar-list")
    # S10: no barred function in the review sheet
    bar10 = bar_of([0x2000]); ok10 = False
    try: V.review_entries({0x2001}, [0x2000], bar10)
    except SystemExit as e: ok10 = "[STOP]" in str(e)
    case("S10", ok10 and V.review_entries({0x2001}, [0x2002], bar10) == {0x2001, 0x2002}, "a barred entry in the sheet stops; others pass")
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "module": a.module, "module_sha256": sha(a.module),
           "checker_sha256": sha(os.path.abspath(__file__)), "expected_sha256": sha(EXPECTED), "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"bar_select_fixture_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1); print("ledger:", out)
    print(f"{res['passed']}/{res['total']} OK; selection cases"); sys.exit(0 if res["passed"] == res["total"] else 1)


if __name__ == "__main__":
    main()
