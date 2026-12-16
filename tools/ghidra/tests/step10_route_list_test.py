"""Fixture test of tools\\ghidra\\step10_route_list.py, step (c5) of HISTORY.md line 1401 NEXT: RV1, RV2, RV3, SC1 of HISTORY.md line 1386 (x),
Fable-derived, taken from next_batch\\expected_cases_line1386.json (T_1386) through case_lookup.py before any case runs; every case in the
guard (TG) of HISTORY.md line 1409; DECLARED_CASES for the harness (MR5 of line 1424). Fixtures synthetic (opus-derived plumbing).
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\step10_route_list_test.py [--script <copy>] [--no-ledger]
Writes C:\\TSW_Analysis\\Ledger\\step10_route_list_fixture_<UTC>.json unless --no-ledger; exit 0 when every case is OK."""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, importlib.util, contextlib, io
HERE = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(HERE); NB = r"C:\TSW_Analysis\next_batch"
EXP = os.path.join(NB, "expected_cases_line1386.json")
DECLARED_CASES = ["expected-ids", "RV1", "RV2", "RV3", "SC1"]
sys.path.insert(0, HERE); import case_lookup as CL
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
H64 = "a" * 64


def guarded(rows, cid, thunk):
    try: ok, d = thunk()
    except Exception as ex: ok, d = False, f"set-up raised {type(ex).__name__}: {ex}"
    rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:600]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:220])


def wj(p, d): json.dump(d, open(p, "w", encoding="utf-8")); return p


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--script", default=os.path.join(GH, "step10_route_list.py")); ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    rows = []
    guarded(rows, "expected-ids", lambda: (bool(CL.lookup(CL.load(EXP), CL.T_1386, ["RV1", "RV2", "RV3", "SC1"])), "RV1-RV3 and SC1 resolve in T_1386"))
    spec = importlib.util.spec_from_file_location("route_list_ut", a.script); S = importlib.util.module_from_spec(spec); spec.loader.exec_module(S)
    t = tempfile.mkdtemp(prefix="route_list_fx_"); n = [0]
    def call(args):
        n[0] += 1; buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc, out = S.main(args + ["--out-dir", os.path.join(t, "out")])
        return rc, json.load(open(out, encoding="utf-8"))
    def pin(p): return [p, sha(p)]
    pop = wj(os.path.join(t, "population.json"), {"substantive_class": {"count": 3, "addresses": ["0x100", "0x300", "0x400"]}})
    disp = wj(os.path.join(t, "disposition.json"), {"parts": {"D": {"addresses": ["0x500"]}, "E": {"addresses": ["0x300"]}}})
    def tsv(name, lines):
        p = os.path.join(t, name); open(p, "w", encoding="utf-8").write("# address\tdecomp_sha256\treviewed\tcall_sites\twire_payload\tnotes\n" + "".join(l + "\n" for l in lines)); return p
    try:
        def c_rv1():
            m2 = wj(os.path.join(t, "members2.json"), [{"address": "0x100", "purpose": "validation_hand_review"}, {"address": "0x200", "purpose": "validation_hand_review"}])
            rc1, r1 = call(["--list", "--population", *pin(pop), "--disposition", *pin(disp), "--members", *pin(m2)])
            m3 = wj(os.path.join(t, "members3.json"), [{"address": "0x100", "purpose": "validation_hand_review"}, {"address": "0x200", "purpose": "validation_hand_review"},
                                                       {"address": "0x300", "purpose": "validation_hand_review"}])
            rc2, r2 = call(["--list", "--population", *pin(pop), "--disposition", *pin(disp), "--members", *pin(m3)])
            return (rc1 == 0 and r1.get("runs") == [{"address": "0x100", "purpose": "validation_hand_review"}] and r1.get("outside_count") == 1
                    and rc2 == 1 and "RV1" in str(r2.get("reason"))), f"two: rc {rc1} {r1.get('runs')} outside {r1.get('outside_count')} | with part E: rc {rc2} {r2.get('reason')}"
        guarded(rows, "RV1", c_rv1)
        def route(name, entry, verdict): return wj(os.path.join(t, name), {"artifact": "r137_review_text", "function_entry": entry, "verdict": verdict})
        good = route("route_good.json", "0x100", "current text given"); other = route("route_other.json", "0x400", "current text given")
        badv = route("route_badv.json", "0x100", "literal set differs in the code")
        rv_tsv = tsv("reviews_rv.tsv", [f"0x100\t{H64}\t2026-11-24\t\t\t"])
        def check(records, routes, tsvp=rv_tsv):
            rr = wj(os.path.join(t, f"records_{len(os.listdir(t))}.json"), records)
            return call(["--check", "--population", *pin(pop), "--reviews", *pin(tsvp), "--review-records", *pin(rr), "--route-records", *routes, "--ruling-date", "2026-11-23"])
        def c_rv2():
            ok_rc, ok_r = check([{"address": "0x100", "route_record": good}], [good])
            r_none = check([{"address": "0x100"}], [good]); r_oth = check([{"address": "0x100", "route_record": other}], [good, other])
            r_ver = check([{"address": "0x100", "route_record": badv}], [badv, good])
            stops = [(x[0], "RV2" in str(x[1].get("reason"))) for x in (r_none, r_oth, r_ver)]
            return ok_rc == 0 and all(rc == 1 and hit for rc, hit in stops), f"good: rc {ok_rc} {ok_r.get('reason')} | none/other/verdict: {stops}"
        guarded(rows, "RV2", c_rv2)
        def c_rv3():
            rc1, r1 = check([], [])
            rc2, r2 = check([], [good])
            return (rc1 == 1 and r1.get("count_without_route") == 1 and "RV3" in str(r1.get("reason")) and rc2 == 0 and r2.get("count_without_route") == 0), \
                f"without route: rc {rc1} count {r1.get('count_without_route')} | with: rc {rc2} {r2.get('count_without_route')}"
        guarded(rows, "RV3", c_rv3)
        def c_sc1():
            six = wj(os.path.join(t, "six.json"), {"screen_date": "2026-11-20", "addresses": ["0x1", "0x2", "0x3", "0x4", "0x5", "0x6"]})
            t_before = tsv("reviews_sc_before.tsv", [f"0x3\t{H64}\t2026-11-19\t\t\t"]); t_after = tsv("reviews_sc_after.tsv", [f"0x3\t{H64}\t2026-11-21\t\t\t"])
            logp = os.path.join(t, "promotion_log_20261122T010203Z_COMMIT.json"); wj(logp, {"entries": [{"function_entry": "0x5", "result": "PROMOTED"}]})
            oldlog = os.path.join(t, "promotion_log_20261119T010203Z_COMMIT.json"); wj(oldlog, {"entries": [{"function_entry": "0x5", "result": "PROMOTED"}]})
            rc0, r0 = call(["--screen", "--six", *pin(six), "--reviews", *pin(t_before), "--log", *pin(oldlog)])
            rc1, r1 = call(["--screen", "--six", *pin(six), "--reviews", *pin(t_after)])
            rc2, r2 = call(["--screen", "--six", *pin(six), "--reviews", *pin(t_before), "--log", *pin(logp)])
            return (rc0 == 0 and rc1 == 1 and "0x3" in str(r1.get("reason")) and rc2 == 1 and "0x5" in str(r2.get("reason"))), \
                f"before: rc {rc0} {r0.get('reason')} | review after: rc {rc1} {r1.get('reason')} | promotion after: rc {rc2} {r2.get('reason')}"
        guarded(rows, "SC1", c_sc1)
    finally:
        shutil.rmtree(t, ignore_errors=True)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)), "script_sha256": sha(a.script),
           "expected_sha256": sha(EXP), "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows),
           "basis": "RV1-RV3, SC1 Fable-derived (HISTORY.md line 1386 (x)); the expected-ids check and the fixtures opus-derived"}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"step10_route_list_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p, sha(p)[:8])
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
