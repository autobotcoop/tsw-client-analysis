"""Fixture check of tools/ghidra/r137_sample_adjust.py against TABLE G of tools/ghidra/bar_expected.json (G1-G4, G5'',
G6a-G6c, Fable's case texts, verbatim in the expected file; G6d is the control on the real samples, a separate saved run;
G6e applies at step (10)). Synthetic samples (both sample formats), mechanical ledgers (both row formats), function list,
bar list and dependents records only; no game file is read. Since step (5) part 5m every adjustment takes a pinned
dependents record (G6b); G1-G5 run with an empty one, their expected outcomes unchanged.
Writes C:\\TSW_Analysis\\Ledger\\sample_adjust_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_sample_adjust_test.py [--module <path>] [--no-ledger]"""
import os, sys, json, hashlib, argparse, datetime, subprocess, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, GH)
import r137_bar as BR, r137_dependents as DEP
PY = sys.executable
ST = "FUNCTION_BOUNDARY_INPUT_DEFECT"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
B, X, Y, Z = 0x2000, 0x2100, 0x2200, 0x2300
IDS = ["G1", "G2", "G3", "G4", "G5''", "G6a", "G6b", "G6c"]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r137_sample_adjust.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r137_sample_adjust_ut", a.module); M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
    exp = json.load(open(os.path.join(GH, "bar_expected.json"), encoding="utf-8")); byid = {}
    for c in exp["cases"]: byid.setdefault(c["id"], []).append(c)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    live = [i for i in IDS if byid.get(i) and not any(c.get("superseded_by") for c in byid[i])]
    case("expected-ids", live == IDS, f"{len(live)} of {len(IDS)}")
    tmp = tempfile.mkdtemp(prefix="adj_fx_")
    def w(name, obj):                       # a layout no rewrite with json defaults reproduces (G2 must see any rewrite)
        p = os.path.join(tmp, name)
        with open(p, "w") as fh: json.dump(obj, fh, indent=3, separators=(" ,", " : "))
        return p
    fl = w("function_list.json", {"functions": [{"entry": hex(e), "source": "DEFAULT", "external": False} for e in (B, X, Y, Z)]})
    barp = w("bar.json", {"entries": [{"function_entry": hex(B), "input_status": ST, "reason": "fixture"}]})
    bar = BR.load(barp, fl, {})
    dep_rec = lambda name, entries, **over: w(name, dict({"artifact": "r137_dependents", "function_list_sha256": DEP.function_list_sha256({}),
                                                          "function_list_file_sha256": sha(fl), "bar_list_sha256": bar.sha256,
                                                          "dependents": [{"entry": hex(e), "class": "both", "barred": [hex(B)]} for e in entries]}, **over))
    d0 = dep_rec("deps_empty.json", []); dX = dep_rec("deps_X.json", [X])
    deps0 = M.load_deps(d0, sha(d0), fl, bar); depsX = M.load_deps(dX, sha(dX), fl, bar)
    facts = lambda fs: {"sample": [{"stratum": s, "function": hex(f)} for s, f in fs]}
    s1 = w("fixture_s3a1u_sample_facts.json", facts([("A", B), ("A", X), ("B", Y)]))
    pop_list = w("fixture_ledger_list.json", {"rows": [{"function": hex(f)} for f in (B, X, Y, Z)]})
    s3 = w("fixture_s3b6_sample.json", {"A": [hex(X)], "B": [hex(Y), hex(Z)]})
    pop_dict = w("fixture_ledger_dict.json", {"rows": {hex(f): [] for f in (B, X, Y, Z)}})
    def stops(fn, *args, **kw):
        try: fn(*args, **kw); return None
        except SystemExit as e: return str(e)
    st0 = {p: (sha(p), os.stat(p).st_mtime_ns) for p in (s1, pop_list)}
    r = M.adjust(s1, sha(s1), pop_list, bar, deps0, fixture=True)
    st1 = {p: (sha(p), os.stat(p).st_mtime_ns) for p in (s1, pop_list)}
    case("G1", r["barred_in_population"] == [{"entry": hex(B), "input_status": ST}] and r["barred_drawn"] == [{"entry": hex(B), "input_status": ST}]
         and r["raw"] == 3 and r["credited"] == 2 and r["sample_sha256"] == sha(s1) and r["per_stratum"] == {"A": {"raw": 2, "credited": 1}, "B": {"raw": 1, "credited": 1}},
         f"raw {r['raw']}, credited {r['credited']}, per stratum {r['per_stratum']}")
    h1, h2 = sha(s1), sha(pop_list)
    cp = subprocess.run([PY, "-I", a.module, "--sample", s1, "--sample-sha256", h1, "--population", pop_list, "--bar-list", barp,
                         "--function-list", fl, "--dependents", d0, "--dependents-sha256", sha(d0), "--out-dir", tmp, "--fixture"], capture_output=True, text=True)
    st2 = {p: (sha(p), os.stat(p).st_mtime_ns) for p in (s1, pop_list)}
    case("G2", cp.returncode == 0 and st0 == st1 == st2 and sha(s1) == h1 and sha(pop_list) == h2 and r["inputs_unchanged"],
         f"cli rc {cp.returncode} {cp.stderr.strip()[-120:]}")
    r3 = M.adjust(s3, sha(s3), pop_dict, bar, deps0, fixture=True)
    case("G3", r3["raw"] == 3 and r3["credited"] == 3 and r3["barred_drawn"] == [] and r3["barred_in_population"] == [{"entry": hex(B), "input_status": ST}],
         f"raw {r3['raw']} = credited {r3['credited']}")
    adj = w("adj.json", {"sample_sha256": sha(s1)})
    ok_a = M.check_report({"cited": [{"sample_sha256": sha(s1), "adjustment_record": adj}]}) == 1
    sb = stops(M.check_report, {"cited": [{"sample_sha256": sha(s3), "adjustment_record": None}]})
    sc = stops(M.check_report, {"cited": [{"sample_sha256": sha(s3), "adjustment_record": adj}]})
    case("G4", ok_a and bool(sb and "G4" in sb) and bool(sc and "G4" in sc) and M.check_report({"cited": []}) == 0, "with record passes; without / another stops")
    # G5'': naming-work samples, other names, a tabled name with another content, and Q4 without its dumps are refused
    n1 = w("spot_check_draw.json", facts([("x", X)])); n2 = w("rtti_names_sample.json", facts([("x", X)]))
    fake = w("s3b6_sample.json", {"A": [hex(X)]}); q4 = w("s3a_q4_facts.json", facts([("x", X)]))
    g5 = [stops(M.adjust, p, sha(p), pop_list, bar, deps0, fixture=True) for p in (n1, n2)] + [stops(M.adjust, s1, sha(s1), pop_list, bar, deps0, fixture=False),
          stops(M.adjust, fake, sha(fake), pop_list, bar, deps0, fixture=True), stops(M.adjust, q4, sha(q4), pop_list, bar, deps0, fixture=True)]
    case("G5''", all(x and "G5" in x for x in g5), f"{len([x for x in g5 if x])} of {len(g5)} refused")
    # G6a: the four parts with the members by address; a member in one list only
    r6 = M.adjust(s1, sha(s1), pop_list, bar, depsX, fixture=True)
    case("G6a", r6["raw"] == 3 and r6["barred"] == [hex(B)] and r6["barred_dependent"] == [hex(X)] and r6["credited"] == 1
         and not set(r6["barred"]) & set(r6["barred_dependent"]) and r6["per_stratum_parts"]["A"] == {"raw": 2, "barred": 1, "barred_dependent": 1, "credited": 0},
         f"raw {r6['raw']} barred {r6['barred']} dependent {r6['barred_dependent']} credited {r6['credited']}")
    # G6b: no record, another hash, a record of another function list or bar list -> STOP
    dF = dep_rec("deps_otherfl.json", [X], function_list_file_sha256="0" * 64); dB = dep_rec("deps_otherbar.json", [X], bar_list_sha256="0" * 64)
    g6b = [stops(M.adjust, s1, sha(s1), pop_list, bar, None, fixture=True), stops(M.load_deps, dX, "0" * 64, fl, bar),
           stops(M.load_deps, dF, sha(dF), fl, bar), stops(M.load_deps, dB, sha(dB), fl, bar), stops(M.load_deps, None, None, fl, bar)]
    case("G6b", all(x and "G6b" in x for x in g6b), f"{len([x for x in g6b if x])} of {len(g6b)} stop")
    # G6c: the sample record and the sample file are byte-identical before and after (G2 holds)
    case("G6c", {p: (sha(p), os.stat(p).st_mtime_ns) for p in (s1, pop_list)} == st0 and r6["inputs_unchanged"], "unchanged after the G6a run")
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(a.module), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"sample_adjust_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
