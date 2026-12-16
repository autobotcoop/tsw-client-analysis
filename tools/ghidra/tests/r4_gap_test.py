"""Fixture check of tools/ghidra/r4_gap.py in the ruled form (step (7e-1); HISTORY.md line 1049 "Two reviewer rulings
RECORDED" part (vi), r90 (other), r91 (b), casts (c32)-(c34); ids of HISTORY.md line 1069 "Case ids of step (7e-0)
FIXED": GP1-GP8 are G1-G8 of line 1049). Cases, their texts taken through the lookup of IDL1 (tests/case_lookup.py):
  expected-ids  GP1-GP8 in the gap table and IDL1-IDL5 in the id table, each exactly once, live, mapped (IDL1);
  IDL2-IDL5     the lookup fails on four copies of the expected file (written to a temporary folder);
  GP1-GP6       the listing, the reasons, the target classes and the row figures on a synthetic sweep namespace;
  GP7, GP8      a full run of main() on a fixture: fixture originals with the input texts of the pinned ones (their
                constants SWEEP / SWEEP_PIN / APPX / APPX_PIN set on the module), the result's m2b, definitions and the
                refusals of check_gap_result; the rows files byte-equal to those of the tool before the change
                (next_batch\\r4_gap_before_7e_a10635be.py) on the same fixture.
Fixture (synthetic; `opus-derived` additions to Fable's fixture: J4, a jump into the run behind H, so that the run rule of
GP6 and the own-run reason are tested on a function other than F; S, a function sharing F's second range, for the shared
target of GP4; the transfers t3-t6 for the other target classes of GP4): F has the ranges F..F+0xf and F+0x100..F+0x10f;
the gap holds the whole body of H (F+0x40..F+0x5f) with swept bytes on both sides; J1 jumps to F+0x20 (swept), J2 to
F+0x48 (H's body), J3 calls H; t1 at F+0x18 targets K, t2 at F+0x70 targets F+0x104 (own, an instruction start).
Writes C:\\TSW_Analysis\\Ledger\\r4_gap_fixture_<UTC>.json ({"passed", "total", "cases"}) unless --no-ledger.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r4_gap_test.py [--gap-module <copy>] [--lookup-module <copy>] [--no-ledger]"""
import os, sys, json, copy, hashlib, argparse, datetime, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH); sys.path.insert(0, os.path.join(GH, "tests"))
OLD = r"C:\TSW_Analysis\next_batch\r4_gap_before_7e_a10635be.py"; OLD_PIN = "a10635be"
EXP = os.path.join(GH, "bar_expected.json")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
ST = "FUNCTION_BOUNDARY_INPUT_DEFECT"
F = 0x10000; H = F + 0x40; K = 0x20000; S = F + 0x108; J1, J2, J3, J4 = 0x30000, 0x30100, 0x30200, 0x30300
BODY = {F: [(F, F + 0xf), (F + 0x100, F + 0x10f)], H: [(H, H + 0x1f)], K: [(K, K + 0x3f)], S: [(F + 0x108, F + 0x10f)],
        J1: [(J1, J1 + 0xf)], J2: [(J2, J2 + 0xf)], J3: [(J3, J3 + 0xf)], J4: [(J4, J4 + 0xf)]}
ROWS = [[J1, J1 + 2, 5, "jump", [F + 0x20]], [J2, J2 + 2, 5, "jump", [F + 0x48]], [J3, J3 + 2, 5, "call", [H]],
        [J4, J4 + 2, 5, "cond", [F + 0xc0]], [J1, J1 + 7, 1, "fall", []]]
T1, T2, T3, T4, T5, T6 = F + 0x18, F + 0x70, F + 0x80, F + 0x90, F + 0xa0, F + 0xb0
TARGETS = {T1: K + 4, T2: F + 0x104, T3: 0x50000, T4: F + 0x10a, T5: F, T6: F + 0x101}
INS = [F, F + 0x104, F + 0x106]
STARTS = {K: [K + 4 * i for i in range(16)], S: [S, S + 4]}       # GP10: the decode stub's instruction starts (4-byte instructions)
GAP = f"{F:#x}@{F + 0x10:#x}-{F + 0xff:#x}"
eid = lambda a: f"{F:#x}@{a:#x}"
MODES = ("EVERY_BYTE_OFFSET", "LINEAR_FROM_INTERVAL_START")

FX_SWEEP = r'''import json, sys
DD = "fixture"; NB = "fixture"
FL = DD + r"\function_list_20261113T040230Z.json"
OOB = DD + r"\r137_oob_starts_20261114T005152Z.json"
SUMF = NB + r"\b2b_after.json"
OUT = sys.argv[1]
SPEC = json.load(open(%r))
fl = json.load(open(FL, encoding="utf-8"))
body = {int(x["entry"], 16): sorted((int(s, 16), int(e, 16)) for s, e in x["body"]) for x in fl["functions"] if x["body"] and not x["external"]}
ctx = {"data": []}
T = {int(k): v for k, v in SPEC["targets"].items()}; INS = set(SPEC["ins"]); SUM = json.load(open(SUMF))
class I:
    def __init__(s, t): s.target = t
class _A:
    def __init__(s, a): s.a = a
class _Dec:
    def decode(s, c, k): return [_A(a) for a in SPEC["starts"].get(str(k), [])]
F = _Dec()
def owned(a): return any(s <= a <= e for rs in body.values() for s, e in rs)
def out_of_body(lo, hi):
    res, inb = [], 0
    for a in range(lo, hi + 1):
        if owned(a): inb += 1; continue
        if res and res[-1][1] == a - 1: res[-1] = (res[-1][0], a)
        else: res.append((a, a))
    return res, inb
def one(a, end):
    if a in T: return I(T[a]), 2, a + 1 > end
    return None, 0, False
multi = {f: r for f, r in body.items() if len(r) > 1}
n = 0; modes = {}
for mode in ("EVERY_BYTE_OFFSET", "LINEAR_FROM_INTERVAL_START"):
    found = 0; recs = {}
    for f in sorted(multi):
        r = multi[f]
        for (l0, h0), (l1, h1) in zip(r, r[1:]):
            lo, hi = h0 + 1, l1 - 1
            if lo > hi: continue
            if mode == "EVERY_BYTE_OFFSET": n += 1
            for s, e in out_of_body(lo, hi)[0]:
                a = s
                while a <= e:
                    i, size, over = one(a, e)
                    if i is not None and not over:
                        found += 1; t = i.target
                        if any(x <= t <= y for x, y in r) and t != f and t in INS:
                            recs.setdefault(hex(f), []).append({"source_address": a, "address": t, "in_export": False})
                    a += 1 if mode == "EVERY_BYTE_OFFSET" or not size or over else size
    aff = sorted(recs, key=lambda x: int(x, 16)); passing = [f for f in aff if f in SUM["passing"]]
    nonentry = sum(len(v) for v in recs.values())
    modes[mode] = {"apparent_direct_transfers_found": found, "apparent_transfers_into_same_function_nonentry": nonentry,
                   "sources_already_present_in_out_of_body_export": 0, "sources_not_present_in_out_of_body_export": nonentry,
                   "affected_functions": len(aff), "affected_passing_summary_functions": len(passing), "passing": passing, "records": recs}
json.dump({"inter-range_byte_intervals_scanned": n, "modes": modes}, open(OUT, "w"), sort_keys=True)
'''
FX_APPX = r'''import json, sys
DD = "fixture"
OOB = DD + r"\r137_oob_starts_20261114T005152Z.json"
SWEEP = sys.argv[1]; OUT = sys.argv[2]
fl = json.load(open(DD + r"\function_list_20261113T040230Z.json", encoding="utf-8"))
body = {int(x["entry"], 16): sorted((int(s, 16), int(e, 16)) for s, e in x["body"]) for x in fl["functions"] if x["body"] and not x["external"]}
def owned(a): return any(s <= a <= e for rs in body.values() for s, e in rs)
X = json.load(open(SWEEP))["modes"]["LINEAR_FROM_INTERVAL_START"]; passing = set(X["passing"])
runs = {}; nsrc = 0
for f, rs in sorted(X["records"].items()):
    for r in rs:
        if r["in_export"]: continue
        nsrc += 1; a = r["source_address"]; lo = a
        while not owned(lo - 1): lo -= 1
        hi = a
        while not owned(hi + 1): hi += 1
        if (f, lo) in runs: runs[(f, lo)]["sources"] += 1; continue
        runs[(f, lo)] = {"function": f, "run_start": lo, "run_end": hi, "sources": 1, "passing_function": f in passing, "padding": False}
npad = [v for v in runs.values() if not v["padding"]]
json.dump({"not_present_sources_linear": nsrc, "not_present_runs_linear": len(runs), "padding_runs": len(runs) - len(npad),
           "not_padding_runs": len(npad), "padding_runs_in_passing_functions": 0,
           "not_padding_runs_in_passing_functions": sum(1 for v in npad if v["passing_function"])}, open(OUT, "w"), sort_keys=True)
'''


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


class _I:
    def __init__(self, t): self.target = t


def fx_oob(lo, hi):
    res, inb = [], 0
    for a in range(lo, hi + 1):
        if any(s <= a <= e for rs in BODY.values() for s, e in rs): inb += 1; continue
        if res and res[-1][1] == a - 1: res[-1] = (res[-1][0], a)
        else: res.append((a, a))
    return res, inb


def fx_one(a, end):
    if a in TARGETS: return _I(TARGETS[a]), 2, a + 1 > end
    return None, 0, False


class _A:
    def __init__(self, a): self.a = a


class FxDecode:
    """GP10: the decode stub in the sweep's namespace (`F`), instruction starts per function"""
    def __init__(self, starts): self.starts = starts
    def decode(self, ctx, k): return [_A(a) for a in self.starts.get(k, [])]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--gap-module", default=os.path.join(GH, "r4_gap.py"))
    ap.add_argument("--lookup-module", default=os.path.join(GH, "tests", "case_lookup.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    import r4_figures as R, r137_dependents as DEP
    GP = load("r4_gap_ut", a.gap_module); CL = load("case_lookup_ut", a.lookup_module)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(detail)[:400]}); print(("OK  " if ok else "FAIL"), cid, str(detail)[:200])
    def stops(fn, *x, **k):
        try: fn(*x, **k); return None
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"
    def guard(cid, fn):                        # a crash inside a case is that case's failure (a crash is no catch)
        try: fn()
        except BaseException as e: case(cid, False, f"crashed: {e!r}")
    tmp = tempfile.mkdtemp(prefix="r4gap_fx_")
    # ---- expected-ids, IDL2-IDL5 (IDL1: the lookup of every case of this test)
    exp = CL.load(EXP)
    GPIDS = [f"GP{i}" for i in range(1, 9)]; IDL = [f"IDL{i}" for i in range(1, 6)]
    def ids_case():
        CL.file_id_map(exp); g = CL.lookup(exp, CL.T_GAP, GPIDS); i = CL.lookup(exp, CL.T_IDL, IDL)
        case("expected-ids", len(g) == 8 and len(i) == 5 and all(g[k]["basis"] == "Fable-derived" for k in g), f"{sorted(g)} {sorted(i)}")
    guard("expected-ids", ids_case)
    def copy_fails(cid, mutate, want_id):
        def run():
            d = copy.deepcopy(exp); mutate(d); p = os.path.join(tmp, f"exp_{cid}.json"); json.dump(d, open(p, "w", encoding="utf-8"))
            d2 = CL.load(p)
            try: CL.lookup(d2, CL.T_GAP, [want_id]); case(cid, False, f"lookup of {want_id} did not fail")
            except LookupError as e: case(cid, True, str(e))
        guard(cid, run)
    def idl2(d):
        for c in d["cases"]:
            if c.get("id_in_history_line_1049", "").startswith("G") and c.get("table") == CL.T_GAP: c["id"] = c["id_in_history_line_1049"]
    def idl2_all():
        d = copy.deepcopy(exp); idl2(d); fails = []
        for i in GPIDS + ["GP9"]:
            try: CL.lookup(d, CL.T_GAP, [i]); fails.append(i)
            except LookupError: pass
        case("IDL2", not fails, f"lookups that did not fail: {fails}")
    guard("IDL2", idl2_all)
    copy_fails("IDL3", lambda d: d["cases"].insert(0, dict(next(c for c in d["cases"] if c["id"] == "GP1"), table="TABLE G")), "GP1")
    copy_fails("IDL4", lambda d: next(c for c in d["cases"] if c["id"] == "GP5").__setitem__("superseded_by", ["X"]), "GP5")
    copy_fails("IDL5", lambda d: next(c for c in d["cases"] if c["id"] == "GP2").__setitem__("id_in_history_line_1049", "G3"), "GP2")
    # ---- fixture: function list, bars, dependents, tool links
    fl = os.path.join(tmp, "fl.json")
    json.dump({"functions": [{"entry": hex(e), "source": "DEFAULT", "external": False, "body": [[hex(s), hex(t)] for s, t in r]} for e, r in sorted(BODY.items())]}, open(fl, "w"))
    def mkbar(entries, name):
        p = os.path.join(tmp, f"bar_{name}.json"); json.dump({"entries": [{"function_entry": hex(e), "input_status": ST, "reason": "fixture"} for e in entries]}, open(p, "w"))
        return R.load_bar(p, fl, {}), p
    deps = frozenset()
    owners = GP.Owners(BODY); jidx = GP.jumping_index(ROWS)
    ns = {"multi": {F: BODY[F]}, "ctx": {"data": []}, "out_of_body": fx_oob, "one": fx_one, "F": FxDecode(STARTS)}
    sw = {"inter-range_byte_intervals_scanned": 1, "modes": {m: {
        "apparent_direct_transfers_found": 6, "apparent_transfers_into_same_function_nonentry": 1,
        "sources_already_present_in_out_of_body_export": 0, "sources_not_present_in_out_of_body_export": 1,
        "affected_functions": 1, "affected_passing_summary_functions": 1, "passing": [hex(F)],
        "records": {hex(F): [{"source_address": T2, "address": F + 0x104, "in_export": False}]}} for m in MODES}}
    def figs_for(bars):
        bar, _ = mkbar(bars, "_".join(hex(b) for b in bars) or "none")
        L = GP.list_sweep(ns, owners, jidx)
        fg = GP.sweep_figures(sw, ns["multi"], 1, bar, deps, listed=L)
        return L, fg, bar
    get = lambda fg, name, mode=None: next(x for x in fg if x["name"] == name and x.get("mode") == mode)
    # GP1
    def gp1():
        L = GP.list_sweep(ns, owners, jidx); iv = L["intervals"][0]
        swept_ok = iv["swept"] == [[hex(F + 0x10), hex(F + 0x3f)], [hex(F + 0x60), hex(F + 0xff)]] and owners.free(F + 0x10, F + 0xff) == [(F + 0x10, F + 0x3f), (F + 0x60, F + 0xff)]
        q = iv["reasons"]["qualifying_jumping_function"]
        bad = dict(ns, out_of_body=lambda lo, hi: ([(lo, hi)], 0)); s_bad = stops(GP.list_sweep, bad, owners, jidx)
        skip = dict(ns, ctx={"data": [(F + 0x30, F + 0x31)]}); Ls = GP.list_sweep(skip, owners, jidx)
        s_skip_bad = stops(GP.list_sweep, dict(skip, out_of_body=lambda lo, hi: ([(lo, hi)], 0)), owners, jidx)
        case("GP1", swept_ok and J1 in q and J2 not in q and J3 not in q and q == [J1, J4] and bool(s_bad and "GP1" in s_bad)
             and Ls["intervals"][0]["reasons"]["qualifying_jumping_function"] == [J1, J4] and all(not v for v in Ls["found"].values())
             and bool(s_skip_bad and "GP1" in s_skip_bad),
             f"qualifying {[hex(x) for x in q]}; mismatch stop {s_bad}; skipped interval qualifying {[hex(x) for x in Ls['intervals'][0]['reasons']['qualifying_jumping_function']]}; skipped mismatch {s_skip_bad}")
    guard("GP1", gp1)
    # GP2
    def gp2():
        res = {}
        for name, bars in (("J1", [J1]), ("J2", [J2]), ("J3", [J3]), ("F+J1", [F, J1])):
            _, fg, _ = figs_for(bars); res[name] = get(fg, "inter-range_byte_intervals_scanned")
        both = res["F+J1"]; [GP.check_gap_figure(res[k], GP.INTERVAL_REASONS) for k in res]
        case("GP2", res["J1"]["barred"] == [GAP] and res["J2"]["barred"] == [] and res["J3"]["barred"] == []
             and res["J1"]["barred_by_qualifying_jumping_function"]["elements"] == [GAP] and res["J1"]["barred_by_own_function"]["count"] == 0
             and res["J1"]["barred_by_reason_set"] == {"qualifying_jumping_function": {"count": 1, "elements": [GAP]}}
             and both["barred_by_own_function"]["count"] == 1 and both["barred_by_qualifying_jumping_function"]["count"] == 1
             and both["barred_by_reason_set"] == {"own_function+qualifying_jumping_function": {"count": 1, "elements": [GAP]}},
             f"J1 {res['J1']['barred']}, J2 {res['J2']['barred']}, J3 {res['J3']['barred']}; F+J1 sets {both['barred_by_reason_set']}")
    guard("GP2", gp2)
    # GP3
    def gp3():
        _, fg, _ = figs_for([J1]); ok = get(fg, "inter-range_byte_intervals_scanned")["barred"] == [GAP]; det = []
        for m in MODES:
            fd = get(fg, "apparent_direct_transfers_found", m)
            ok = ok and fd["barred"] == [eid(T1)] and fd["barred_by_reason_set"] == {"jumping_function_into_own_run": {"count": 1, "elements": [eid(T1)]}}
            det.append((m[:5], fd["barred"]))
        case("GP3", ok, f"interval barred; transfers barred {det}")
    guard("GP3", gp3)
    # GP4
    def gp4():
        L, fg, _ = figs_for([K]); ok = True; det = {}
        want = {T1: ("another_function_body", [K]), T2: ("own_function_body", []), T3: ("no_body", []), T4: ("another_function_body", [S]),
                T5: ("own_function_body", []), T6: ("own_function_body", [])}
        for m in MODES:
            by = {e["id"]: e for e in L["found"][m]}
            for t, (cls, tf) in want.items():
                e = by[eid(t)]; det[hex(t)] = (e["target_class"], [hex(x) for x in e["reasons"]["target_function"]])
                ok = ok and e["target_class"] == cls and e["reasons"]["target_function"] == tf and e["target"] == TARGETS[t] and all(x in e["functions"] for x in tf)
            ok = ok and by[eid(T3)]["functions"] == [F, J4] and by[eid(T1)]["functions"] == sorted([F, J1, K])
            fd = get(fg, "apparent_direct_transfers_found", m)
            ok = ok and fd["barred_by_reason_set"] == {"target_function": {"count": 1, "elements": [eid(T1)]}}
        case("GP4", ok, f"{det}")
    guard("GP4", gp4)
    # GP5
    def gp5():
        _, fg, _ = figs_for([K]); ok = True; cells = None
        iv = get(fg, "inter-range_byte_intervals_scanned")
        ok = iv["barred"] == [] and all(hex(K) not in x["functions"] for x in iv["listing"])
        for m in MODES:
            fd = get(fg, "apparent_direct_transfers_found", m); GP.check_gap_figure(fd, GP.TRANSFER_REASONS)
            cells = fd["target_class"]
            ok = ok and fd["raw"] == 6 and fd["barred"] == [eid(T1)] and fd["credited"] == 5 and fd["target_function_barred"]["count"] == 1 \
                 and fd["source_function_barred"]["count"] == 0 and fd["jumping_function_into_own_run_barred"]["count"] == 0 \
                 and cells == {"own_function_body": {"raw": 3, "barred": 0, "credited": 3}, "another_function_body": {"raw": 2, "barred": 1, "credited": 1},
                               "no_body": {"raw": 1, "barred": 0, "credited": 1}} \
                 and get(fg, "apparent_transfers_into_same_function_nonentry", m)["barred"] == []
            bad = copy.deepcopy(fd); bad["barred_by_reason_set"]["target_function"]["count"] = 2
            s_bad = stops(GP.check_gap_figure, bad, GP.TRANSFER_REASONS); ok = ok and bool(s_bad and "GP5" in s_bad)
        case("GP5", ok, f"cells {cells}; malformed reason sets stop")
    guard("GP5", gp5)
    # GP6
    def gp6():
        L, fg, bar = figs_for([J4]); ok = True
        lin = {e["id"]: e for e in L["found"]["LINEAR_FROM_INTERVAL_START"]}
        for m in MODES:
            ok = ok and get(fg, "apparent_transfers_into_same_function_nonentry", m)["barred"] == [eid(T2)] \
                 and get(fg, "apparent_direct_transfers_found", m)["barred"].count(eid(T2)) == 1 \
                 and get(fg, "affected_functions", m)["barred"] == []
        srcs = GP.appendix_sources(sw["modes"]["LINEAR_FROM_INTERVAL_START"], lin)
        runs = {(hex(F), F + 0x60): {"function": hex(F), "run_start": F + 0x60, "run_end": F + 0xff, "sources": 1, "padding": False, "passing_function": True}}
        rl = GP.run_elements(runs, srcs, lambda v: True)
        rf = R.figure("not_padding_runs_in_passing_functions", "location_by_summary", rl, bar, frozenset())
        ok = ok and srcs[0]["functions"] == lin[eid(T2)]["functions"] and rl[0]["functions"] == [F, J4] and rf["barred"] == [f"{hex(F)}@{F + 0x60:#x}"] and rl[0]["selector"] == F
        sw_bad = copy.deepcopy(sw); sw_bad["modes"]["LINEAR_FROM_INTERVAL_START"]["records"][hex(F)][0]["source_address"] = T2 + 1
        s1 = stops(GP.sweep_figures, sw_bad, ns["multi"], 1, bar, deps, listed=L)
        sw_bad2 = copy.deepcopy(sw); sw_bad2["modes"]["EVERY_BYTE_OFFSET"]["records"][hex(F)][0]["address"] = F + 0x106
        s2 = stops(GP.sweep_figures, sw_bad2, ns["multi"], 1, bar, deps, listed=L)
        sw_bad3 = copy.deepcopy(sw); sw_bad3["modes"]["EVERY_BYTE_OFFSET"]["records"][hex(F)][0].update(source_address=T1, address=K + 4)
        s3 = stops(GP.sweep_figures, sw_bad3, ns["multi"], 1, bar, deps, listed=L)
        ok = ok and all(s and "GP6" in s for s in (s1, s2, s3))
        case("GP6", ok, f"run functions {[hex(x) for x in rl[0]['functions']]}, run barred {rf['barred']}; stops {s1} | {s2} | {s3}")
    guard("GP6", gp6)
    # ---- GP7, GP8: main() on the fixture
    spec = os.path.join(tmp, "spec.json")
    json.dump({"targets": {str(k): v for k, v in TARGETS.items()}, "ins": INS, "starts": {str(k): v for k, v in STARTS.items()}}, open(spec, "w"))
    fxs = os.path.join(tmp, "fx_sweep.py"); open(fxs, "w").write(FX_SWEEP % spec)
    fxa = os.path.join(tmp, "fx_appx.py"); open(fxa, "w").write(FX_APPX)
    summ = os.path.join(tmp, "summ.json"); json.dump({"passing": [hex(F)]}, open(summ, "w"))
    oobp = os.path.join(tmp, "oob.json"); json.dump([], open(oobp, "w"))
    _, barp = mkbar([J1], "main")
    body = {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in json.load(open(fl))["functions"]}
    flc = DEP.function_list_sha256(body)
    depp = os.path.join(tmp, "deps.json")
    json.dump({"artifact": "r137_dependents", "function_list_sha256": flc, "function_list_file_sha256": sha(fl), "bar_list_sha256": sha(barp), "dependents": []}, open(depp, "w"))
    tl = os.path.join(tmp, "tool_links.json"); json.dump({"side": "tool", "function_list_sha256": flc, "rows": ROWS}, open(tl, "w"))
    def run_main(mod, outd):
        os.makedirs(outd, exist_ok=True)
        mod.SWEEP, mod.SWEEP_PIN, mod.APPX, mod.APPX_PIN = fxs, sha(fxs)[:8], fxa, sha(fxa)[:8]
        if hasattr(mod, "OPEN"): mod.OPEN.clear()
        old = sys.argv
        sys.argv = ["r4_gap.py", "--function-list", fl, "--bar-list", barp, "--dependents", depp, "--dependents-sha256", sha(depp),
                    "--oob", oobp, "--summary-dump", summ, "--tool-links", tl, "--tool-links-sha256", sha(tl), "--out-dir", outd]
        try: mod.main()
        finally: sys.argv = old
        res = [x for x in os.listdir(outd) if x.startswith("r4_gap_2")]
        return json.load(open(os.path.join(outd, res[0]))), outd
    state = {}
    def gp7():
        res, outd = run_main(GP, os.path.join(tmp, "new")); state["new"] = (res, outd)
        iv = next(x for x in res["figures"] if x["name"] == "inter-range_byte_intervals_scanned")
        q = iv["listing"][0]["reasons"]["qualifying_jumping_function"]
        d = res["definitions"]
        no_def = copy.deepcopy(res); del no_def["definitions"]; s1 = stops(GP.check_gap_result, no_def)
        opt_a = copy.deepcopy(res); opt_a["side_table"] = {"jumping_functions": {GAP: [hex(J2), hex(J3)]}}; s2 = stops(GP.check_gap_result, opt_a)
        m2b = copy.deepcopy(res); m2b["m2b"] = {"jumping_function": "option (a)"}; s3 = stops(GP.check_gap_result, m2b)
        ok = (set(res["m2b"]) == {"own_function", "qualifying_jumping_function", "jumping_function_into_own_run", "target_function"}
              and d["sha256"].startswith("fbf8ade9") and d["text"][0].startswith("## r90") and "**r91: (b).**" in d["text"]
              and d["text"][-1].startswith("This association applies only to the individual apparent-transfer element")
              and q == [hex(J1), hex(J4)] and "side_table" not in res and "figures_open" not in res and iv["barred"] == [GAP]
              and all(s and "GP7" in s for s in (s1, s2, s3)))
        case("GP7", ok, f"qualifying {q}; definitions lines {d['lines']}; refusals {s1} | {s2} | {s3}")
    guard("GP7", gp7)
    def gp8():
        if sha(OLD)[:8] != OLD_PIN: case("GP8", False, f"the tool before the change is {sha(OLD)[:8]}, not {OLD_PIN}"); return
        res, outd = state["new"]
        OM = load("r4_gap_old", OLD); _, outo = run_main(OM, os.path.join(tmp, "old"))
        pick = lambda d, p: sorted(x for x in os.listdir(d) if x.startswith(p))
        eq = []
        for p in ("r4_gap_sweep_rows_", "r4_gap_appendix_rows_"):
            a1, a2 = pick(outd, p), pick(outo, p)
            eq.append(len(a1) == len(a2) == 1 and open(os.path.join(outd, a1[0]), "rb").read() == open(os.path.join(outo, a2[0]), "rb").read())
        swr = json.load(open(os.path.join(outd, pick(outd, "r4_gap_sweep_rows_")[0])))
        counts = all(next(x for x in res["figures"] if x["name"] == "apparent_direct_transfers_found" and x.get("mode") == m)["raw"]
                     == swr["modes"][m]["apparent_direct_transfers_found"] for m in MODES) \
                 and next(x for x in res["figures"] if x["name"] == "inter-range_byte_intervals_scanned")["raw"] == swr["inter-range_byte_intervals_scanned"]
        case("GP8", all(eq) and counts and "figures_open" not in res, f"rows byte-equal {eq}; listed counts equal {counts}")
    guard("GP8", gp8)
    # ---- step (7e-3a): GP10, GP11 (HISTORY.md line 1079 (vi); Fable-derived), through the lookup of IDL1
    def ids2():
        g = CL.lookup(exp, CL.T_1079, ["GP10", "GP11"]); case("expected-ids-1079", len(g) == 2, sorted(g))
    guard("expected-ids-1079", ids2)
    def gp10():
        body10 = dict(BODY); body10[K] = [(K, K + 0x3f), (F + 0x10c, F + 0x10f)]          # K shares a byte range with F (and S)
        t10 = dict(TARGETS); t10[T3] = K + 5; t10[T4] = F + 0x10d                         # second byte of K's instruction at K+4; shared range
        st10 = dict(STARTS); st10[K] = STARTS[K] + [F + 0x10c]
        def one10(a, end):
            if a in t10: return _I(t10[a]), 2, a + 1 > end
            return None, 0, False
        ns10 = dict(ns, one=one10, F=FxDecode(st10))
        L10 = GP.list_sweep(ns10, GP.Owners(body10), jidx)
        ok = True; det = {}
        for m in MODES:
            by = {e["id"]: e for e in L10["found"][m]}
            e1, e3, e4 = by[eid(T1)], by[eid(T3)], by[eid(T4)]
            det = {"t1": (e1["target_in_own_range"], e1["target_instruction_start"]), "t3": (e3["target_in_own_range"], e3["target_instruction_start"]),
                   "t4": (e4["target_in_own_range"], e4["target_instruction_start"])}
            ok = ok and e1["target_instruction_start"] == {hex(K): True} and e1["target_in_own_range"] is False \
                 and e3["target_instruction_start"] == {hex(K): False} and e3["target_in_own_range"] is False \
                 and e4["target_in_own_range"] is True and set(e4["target_instruction_start"]) == {hex(S), hex(K)} \
                 and all("target_in_own_range" not in e for e in L10["found"][m] if e["target_class"] != "another_function_body")
        # the two facts change no class, function, reason or figure: the base listing with them taken out equals itself
        L = GP.list_sweep(ns, owners, jidx)
        strip = lambda e: {k: v for k, v in e.items() if k not in ("target_in_own_range", "target_instruction_start")}
        base_ok = all(strip(e)["target_class"] == e["target_class"] and strip(e)["functions"] == e["functions"] for m in MODES for e in L["found"][m])
        s_nodec = stops(GP.list_sweep, {k: v for k, v in ns.items() if k != "F"}, owners, jidx)
        res = state.get("new", (None,))[0]
        s_res = None; res_ok = False
        if res:
            fd = next(x for x in res["figures"] if x["name"] == "apparent_direct_transfers_found")
            res_ok = all(("target_instruction_start" in e) == (e["target_class"] == "another_function_body") for e in fd["listing"])
            bad = copy.deepcopy(res); fdb = next(x for x in bad["figures"] if x["name"] == "apparent_direct_transfers_found")
            for e in fdb["listing"]: e.pop("target_instruction_start", None)
            s_res = stops(GP.check_gap_result, bad)
        case("GP10", ok and base_ok and res_ok and bool(s_nodec and "GP10" in s_nodec) and bool(s_res and "GP10" in s_res),
             f"{det}; no decode: {s_nodec}; result without the facts: {s_res}")
    guard("GP10", gp10)
    def gp11():
        res = state["new"][0]; rr = res.get("required_recomputation") or {}
        no_rr = copy.deepcopy(res); no_rr.pop("required_recomputation", None); s = stops(GP.check_gap_result, no_rr)
        case("GP11", rr.get("sha256", "").startswith("fbf8ade9") and rr.get("lines") == "157-195" and rr["text"][0].startswith("## Required recomputation")
             and "Recompute the final gap figures with these definitions:" in rr["text"]
             and rr["text"][-1].startswith("The prior control figures using option (a)") and res["definitions"]["lines"] == "21-153"
             and bool(s and "GP11" in s), f"lines {rr.get('lines')}; without it: {s}")
    guard("GP11", gp11)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "gap_module_sha256": sha(a.gap_module), "lookup_module_sha256": sha(a.lookup_module), "expected_sha256": sha(EXP),
           "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"r4_gap_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
