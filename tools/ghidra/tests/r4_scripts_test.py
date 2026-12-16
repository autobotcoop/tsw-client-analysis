"""Fixture check of the R4 measurement copies of step (5) parts 5f-5i: tools/ghidra/r4_run.py (M4 by construction),
tools/ghidra/r4_m1.py, r4_gap.py and r4_b5.py (M1 at the command line; the figure layers of r4_m1 and r4_gap on synthetic
rows: M3, M5, M7). Cases (opus-derived tool cases built from Fable's M texts, tools/ghidra/bar_expected.json):
  RUN1 a script whose SHA-256 is not the pin stops; RUN2 an input text found 0 or 2 times stops; RUN3 the rows of a run
  through run_original equal the rows of the same original edited by hand to the same input (M4);
  W-M1 each of the three wrappers stops without --bar-list (M1);
  M1F the m1 figure layer: F1 / F2 function_level_derived with barred and dependent parts, F3 location_by_summary per kind
      (M7b, M7i) and an empty population gives zeros (M5);
  GAPF the gap figure layer: with no barred multi-range function the counted figures are exact (credited = raw); with
      one, they go to figures_open and the listed figures are still built (M3, M7h', M7j);
  M8 the two counted gap figures listed and equal to the script's counts (step 7b); M8-B5 the same on the B-5 copy.
  M2c (step 7b) is superseded by GP1-GP3 (HISTORY.md lines 1049, 1069) and tested in tests/r4_gap_test.py (step 7e-1).
Writes C:\\TSW_Analysis\\Ledger\\r4_scripts_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r4_scripts_test.py [--run-module <r4_run.py copy>] [--no-ledger]"""
import os, sys, json, hashlib, argparse, datetime, tempfile, subprocess, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH)
PY = sys.executable
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
ST = "FUNCTION_BOUNDARY_INPUT_DEFECT"
B, F, G, H = 0x2000, 0x2100, 0x2200, 0x2300


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--run-module", default=os.path.join(GH, "r4_run.py")); ap.add_argument("--no-ledger", action="store_true")
    ap.add_argument("--gap-module", default=os.path.join(GH, "r4_gap.py")); ap.add_argument("--b5-module", default=os.path.join(GH, "r4_b5.py"))   # step 7b mutants
    a = ap.parse_args()
    RR = load("r4_run_ut", a.run_module); sys.modules["r4_run"] = RR
    import r4_figures as R
    M1 = load("r4_m1_ut", os.path.join(GH, "r4_m1.py")); GP = load("r4_gap_ut", a.gap_module)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    def stops(fn, *x, **k):
        try: fn(*x, **k); return None
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"      # any other error is a result too (a crash is no catch)
    tmp = tempfile.mkdtemp(prefix="r4scripts_fx_")
    orig = os.path.join(tmp, "orig.py")
    dflt = os.path.join(tmp, "default_out.json")       # CL1 (step 7b): the fixture's default output lies in its own folder, so a mutant
    open(orig, "w").write('import json, sys\nINP = "a.json"\nOUT = ' + repr(dflt) + '\nd = json.load(open(INP))\njson.dump({"rows": sorted(d)}, open(OUT, "w"))\nP = sorted(d)\n')   # that runs it unreplaced writes there
    inp = os.path.join(tmp, "in.json"); json.dump([3, 1, 2], open(inp, "w"))
    o1, o2 = os.path.join(tmp, "o1.json"), os.path.join(tmp, "o2.json")
    reps = [('INP = "a.json"', f"INP = {inp!r}"), (f"OUT = {dflt!r}", f"OUT = {o1!r}")]
    s_pin = stops(RR.run_original, orig, "00000000", reps, [])
    s_none = stops(RR.run_original, orig, sha(orig)[:8], [('NOT THERE', 'x')], [])
    open(os.path.join(tmp, "orig2.py"), "w").write(open(orig).read() + 'INP = "a.json"\n')
    s_two = stops(RR.run_original, os.path.join(tmp, "orig2.py"), sha(os.path.join(tmp, "orig2.py"))[:8], reps[:1], [])
    case("RUN1", bool(s_pin and "pinned" in s_pin), f"{s_pin}")
    case("RUN2", bool(s_none and "0 times" in s_none) and bool(s_two and "2 times" in s_two), "0 and 2 occurrences stop")
    ns, run = RR.run_original(orig, sha(orig)[:8], reps, [])
    hand = open(orig).read().replace('INP = "a.json"', f"INP = {inp!r}").replace(f"OUT = {dflt!r}", f"OUT = {o2!r}")
    hp = os.path.join(tmp, "hand.py"); open(hp, "w").write(hand); subprocess.run([PY, "-I", hp], check=True)
    case("RUN3", json.load(open(o1)) == json.load(open(o2)) and ns["P"] == [1, 2, 3] and run["original_sha256"] == sha(orig), "rows equal (M4)")
    # RUN4 (opus-derived tool case, HISTORY.md line 1002 (vi); step 7b): a stop or an exception raised by an original run through
    # run_original, also inside a thread the original starts, ends the copy non-zero with the original's message, no result file
    def orig_file(name, body):
        p = os.path.join(tmp, name); open(p, "w").write(body); return p
    th_stop = orig_file("th_stop.py", 'import threading\ndef main():\n    raise SystemExit("[STOP] planted stop in the thread")\n'
                                      "threading.stack_size(256 * 1024 * 1024 - 4096)\nt = threading.Thread(target=main); t.start(); t.join()\n")
    th_exc = orig_file("th_exc.py", 'import threading\ndef main():\n    raise ValueError("planted error in the thread")\n'
                                    "t = threading.Thread(target=main); t.start(); t.join()\n")
    pl_stop = orig_file("pl_stop.py", 'raise SystemExit("[STOP] planted plain stop")\n')
    th_ok = orig_file("th_ok.py", "import threading\nR = []\ndef main():\n    R.append(1)\nt = threading.Thread(target=main); t.start(); t.join()\n")
    r_a = stops(RR.run_original, th_stop, sha(th_stop)[:8], [], []); r_b = stops(RR.run_original, th_exc, sha(th_exc)[:8], [], [])
    r_c = stops(RR.run_original, pl_stop, sha(pl_stop)[:8], [], [])
    ns_ok, _ = RR.run_original(th_ok, sha(th_ok)[:8], [], [])
    import threading as _th
    copy_p = orig_file("copy.py", "import sys, json, importlib.util\nspec = importlib.util.spec_from_file_location('rr', sys.argv[1]); rr = importlib.util.module_from_spec(spec)\n"
                                  "spec.loader.exec_module(rr)\nrr.run_original(sys.argv[2], sys.argv[3], [], [])\njson.dump({'result': 1}, open(sys.argv[4], 'w'))\n")
    res_p = os.path.join(tmp, "copy_result.json")
    rc = subprocess.run([PY, "-I", copy_p, a.run_module, th_stop, sha(th_stop)[:8], res_p], capture_output=True, text=True)
    case("RUN4", bool(r_a and "planted stop in the thread" in r_a and "RUN4" in r_a) and bool(r_b and "planted error in the thread" in r_b)
         and bool(r_c and "planted plain stop" in r_c) and ns_ok["R"] == [1] and _th.Thread.__name__ == "Thread" and _th.Thread is not None
         and rc.returncode != 0 and "planted stop in the thread" in rc.stdout + rc.stderr and not os.path.exists(res_p),
         f"{r_a} | {r_b} | {r_c} | copy exit {rc.returncode}, result written {os.path.exists(res_p)}")
    fl = os.path.join(tmp, "fl.json"); json.dump({"functions": [{"entry": hex(e), "source": "DEFAULT", "external": False, "body": [[hex(e), hex(e + 0xff)]]} for e in (B, F, G, H)]}, open(fl, "w"))
    wm = []
    for w, extra in (("r4_m1.py", ["--summary-dump", inp]), ("r4_gap.py", ["--oob", inp, "--summary-dump", inp, "--tool-links", inp, "--tool-links-sha256", sha(inp)]),
                     ("r4_b5.py", ["--oob", inp, "--summary-dump", inp, "--verify-dump", inp, "--inbound", inp, "--catch", inp])):
        r = subprocess.run([PY, "-I", os.path.join(GH, w), "--function-list", fl] + extra, capture_output=True, text=True)
        wm.append(r.returncode != 0 and "(M1)" in (r.stderr + r.stdout))
    case("W-M1", all(wm), f"{wm}")
    barp = os.path.join(tmp, "bar.json"); json.dump({"entries": [{"function_entry": hex(B), "input_status": ST, "reason": "fixture"}]}, open(barp, "w"))
    bar = R.load_bar(barp, fl, {})
    deps = frozenset({F})
    ns1 = {"P": [B, F, G], "detail": {hex(B): {"refs": [{"address": hex(B + 4), "kinds": ["JUMP_TABLE (x)"]}]},
                                       hex(F): {"refs": [{"address": hex(F + 4), "kinds": ["JUMP_TABLE (x)"]}]}}}
    f1 = M1.figures(ns1, bar, deps)
    by = {x["name"]: x for x in f1}
    e = M1.figures({"P": [], "detail": {}}, bar, deps)
    ok = (by["functions with a passing return or preservation summary"]["raw"] == 3 and by["functions with a passing return or preservation summary"]["barred"] == [hex(B)]
          and by["functions with a passing return or preservation summary"]["barred_dependent"] == [hex(F)]
          and by["functions with a referenced unreached instruction"]["credited"] == 0
          and by["referenced unreached addresses: JUMP_TABLE (x)"]["figure_kind"] == "location_by_summary" and by["referenced unreached addresses: JUMP_TABLE (x)"]["credited"] == 0
          and all(x["raw"] == 0 for x in e) and R.check_figures({"figures": f1}) == len(f1))
    case("M1F", ok, f"{[(x['name'][:30], x['raw'], x['credited']) for x in f1]}")
    sw = {"modes": {"LINEAR_FROM_INTERVAL_START": {"records": {hex(G): [{"source_address": G + 0x10, "in_export": False}]}, "passing": [hex(G)],
                                                   "apparent_direct_transfers_found": 4, "apparent_transfers_into_same_function_nonentry": 1,
                                                   "sources_already_present_in_out_of_body_export": 0, "sources_not_present_in_out_of_body_export": 1,
                                                   "affected_functions": 1, "affected_passing_summary_functions": 1}}}
    GP.OPEN.clear(); g1 = GP.sweep_figures(sw, {G: [(G, G + 1), (G + 9, G + 0xf)]}, 2, bar, deps); open1 = list(GP.OPEN)
    GP.OPEN.clear(); g2 = GP.sweep_figures(sw, {G: [(G, G + 1), (G + 9, G + 0xf)], B: [(B, B + 1), (B + 9, B + 0xf)]}, 2, bar, deps); open2 = list(GP.OPEN)
    n1 = {x["name"] for x in g1}; n2 = {x["name"] for x in g2}
    ok = ("apparent_direct_transfers_found" in n1 and "inter-range_byte_intervals_scanned" in n1 and not open1
          and "apparent_direct_transfers_found" not in n2 and len(open2) == 2 and "affected_passing_summary_functions" in n2
          and next(x for x in g2 if x["name"] == "functions_with_multi_range_bodies")["barred"] == [hex(B)]
          and next(x for x in g1 if x["name"] == "affected_passing_summary_functions")["figure_kind"] == "function_level_derived"
          and R.check_figures({"figures": g1}) == len(g1) and R.check_figures({"figures": g2}) == len(g2))
    case("GAPF", ok, f"exact {sorted(n1 - n2)}; open {[o['name'] for o in open2]}")
    # M8 (step 7b; HISTORY.md line 1002 (vi), cast (c20); Fable-derived). M2c is superseded by GP1-GP3 (HISTORY.md lines
    # 1049, 1069; tests/r4_gap_test.py); step (7e-1): the listing is formed by the ruled list_sweep (construction only)
    import copy as _copy
    bodyG = {G: [(G, G + 1), (G + 9, G + 0xf)], H: [(H, H + 0xf)], B: [(B, B + 0xf)]}
    class _I:
        def __init__(self, t): self.target = t
    def _one4(a, e): return (_I(G + 0xa) if a in (G + 2, G + 3, G + 4, G + 5) else None), 1, False
    ns4 = {"multi": {G: bodyG[G]}, "ctx": {"data": []}, "out_of_body": lambda lo, hi: ([(lo, hi)], 0), "one": _one4}
    listed = GP.list_sweep(ns4, GP.Owners(bodyG), GP.jumping_index([[H, H + 2, 5, "jump", [G + 5]], [B, B + 2, 5, "jump", [G + 3]], [F, F, 5, "call", [G + 0x40]]]))
    listed["found"] = {"LINEAR_FROM_INTERVAL_START": listed["found"]["LINEAR_FROM_INTERVAL_START"]}
    sw = _copy.deepcopy(sw); sw["modes"]["LINEAR_FROM_INTERVAL_START"]["records"][hex(G)][0].update(source_address=G + 4, address=G + 0xa)   # a source in the gap
    GP.OPEN.clear(); g3 = GP.sweep_figures(sw, {G: bodyG[G], B: [(B, B + 1), (B + 9, B + 0xf)]}, 1, bar, deps, listed=listed)
    iv = next(x for x in g3 if x["name"] == "inter-range_byte_intervals_scanned"); fd = next(x for x in g3 if x["name"] == "apparent_direct_transfers_found")
    src_g = open(a.gap_module, encoding="utf-8").read()
    bad_listed = {"intervals": listed["intervals"] * 2, "found": listed["found"]}
    s8a = stops(GP.sweep_figures, sw, {G: bodyG[G]}, 1, bar, deps, listed=bad_listed)
    bad_found = {"intervals": listed["intervals"], "found": {"LINEAR_FROM_INTERVAL_START": listed["found"]["LINEAR_FROM_INTERVAL_START"][:3]}}
    s8b = stops(GP.sweep_figures, sw, {G: bodyG[G]}, 1, bar, deps, listed=bad_found)
    def _one(a, e): return (_I(G + 0xa) if a in (G + 3,) else None), 1, False
    nsx = {"multi": {G: [(G, G + 1), (G + 6, G + 0xf)]}, "ctx": {"data": []}, "out_of_body": lambda lo, hi: ([(lo, hi)], 0), "one": _one}
    ls = GP.list_sweep(nsx, GP.Owners({G: nsx["multi"][G]}), GP.jumping_index([]))
    case("M8", GP.OPEN == [] and fd["raw"] == 4 and fd["figure_kind"] == "code_location" and iv["raw"] == 1 and bool(s8a and "M8" in s8a) and bool(s8b and "M8" in s8b)
         and [x["id"] for x in ls["intervals"]] == [f"{G:#x}@{G + 2:#x}-{G + 5:#x}"] and [x["id"] for x in ls["found"]["EVERY_BYTE_OFFSET"]] == [f"{G:#x}@{G + 3:#x}"]
         and '"figures_open": OPEN' not in src_g and "if OPEN: raise" in src_g, f"{s8a} | {s8b} | listed {ls['intervals'][0]['id']}")
    # M8 on the B-5 copy (step 7b; opus-derived structural case; the counts themselves are checked on the game in the (7c) control)
    B5 = load("r4_b5_ut", a.b5_module)
    e1 = stops(B5.equal_counts, {"a": [1, 2]}, {"a": 2}, "x"); e2 = stops(B5.equal_counts, {"a": [1]}, {"a": 2}, "x")
    e3 = stops(B5.equal_counts, {"a": [1]}, {"b": 1}, "x"); e4 = stops(B5.equal_counts, {"a": [], "b": [1]}, {"b": 1, "c": 0}, "x")
    class _O: v = 1
    try:
        with B5.Hooks() as Hk:
            Hk.put(_O, "v", 2); raise ValueError("inside")
    except ValueError: pass
    porig = orig_file("b5like.py", "X = 1\ndef helper():\n    return 2\n\ndef main():\n    raise SystemExit(\"main ran\")\nmain()\n")
    pn = B5.prefix_ns(porig, sha(porig)[:8]); pw = stops(B5.prefix_ns, porig, "00000000")
    src_b = open(a.b5_module, encoding="utf-8").read()
    case("M8-B5", e1 is None and e4 is None and bool(e2 and "M8" in e2) and bool(e3 and "M8" in e3) and _O.v == 1 and pn["helper"]() == 2
         and "main" not in pn and bool(pw and "M8" in pw) and '"figures_open":' not in src_b and '"listed_elements": listed' in src_b,
         f"{e2} | {e3} | hooks restored {_O.v == 1} | prefix without main {'main' not in pn}")
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "run_module_sha256": sha(a.run_module), "gap_module_sha256": sha(a.gap_module), "b5_module_sha256": sha(a.b5_module), "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"r4_scripts_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
