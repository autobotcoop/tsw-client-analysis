"""READ_ONLY: the adjustment record of a historical development sample (ruling 106fd100, r74 (b) [48-62]; ruling
9918fc7f, r84 (b) [229-265]; case table tools/ghidra/bar_expected.json TABLE G: G1-G4, G5'' and G6a-G6e, Fable's,
verbatim). Inputs are the four development samples of the Rev 1.37 work, named below by file and SHA-256 (G5''); a
record not in the table, and any naming-work sample of before Rev 1.37, is refused. An adjustment record is made for a
real sample only when the final validation report cites it (G4, [60]).

  adjust:        tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_sample_adjust.py --sample <file> --sample-sha256 <hex>
                     (--population <mechanical ledger> | --q4-dumps <s3a_after.json> <s3a1r_after.json>)
                     --bar-list <appendix> --function-list <list> --dependents <record> --dependents-sha256 <hex>
                     [--out-dir <dir>] [--fixture]
  report check:  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_sample_adjust.py --check-report <cited.json>

The record (G1, G6a): the barred functions in the population, the barred functions among the drawn members, and the four
parts of [235-241]: raw (drawn member rows), barred (the drawn rows whose function is barred, by address),
barred_dependent (the drawn rows whose function is not barred and is in the dependents record, by address), credited =
raw - barred - barred_dependent; a member is in one list only; per stratum as well (`per_stratum` keeps raw and
credited = raw - barred as G1 cast them; `per_stratum_parts` holds the four parts). The dependents come from a
dependents record (tools/ghidra/r137_dependents.py) pinned by SHA-256 whose function list (content and file hash) and
bar list are the adjustment's own; no record or another hash -> STOP (G6b, through r4_figures.load_dependents). The
sample record and the population file are opened for reading only and their SHA-256 are equal before and after (G2,
G6c). The Q4 sample's population is recomputed from the two summary dumps as next_batch\\d1b_measure.py does (their
hashes recorded; a population other than 621 functions -> STOP). --fixture admits synthetic samples whose file name
begins with "fixture_" (tests only). Writes <out-dir>\\r137_sample_adjust_<UTC>.json."""
import os, sys, json, hashlib, argparse, datetime, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import r137_bar as BR

LEDGER = r"C:\TSW_Analysis\Ledger"
SAMPLES = {   # G5'': file -> (names, SHA-256)
    "s3a1u_sample_facts.json": (["3a-1v", "3a-1u"], "ae1428e3fa5b034ab1dc97255c48db8d47f3c4dff5300c6205051bcd71406d15"),
    "s3a1x_sample_facts.json": (["3a-1x"], "f99a38f92dd72dfc9039d66b430e5ea7910e80c30b058c39cfa3542089806e60"),
    "s3b6_sample.json": (["3b-6"], "37278a5248b1e5f4913c38ef9f42271055c6037ee94b6280242d874c3debc12c"),
    "s3a_q4_facts.json": (["Q4"], "4e5a0dcbf685cd5c49dde5b540f669dece99cf359686e9efe387e5f08a11beec"),
}
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"


class AdjustStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] sample adjustment: {msg}"); self.msg = msg


def read_json(path):
    with open(path, "rb") as fh: return json.loads(fh.read().decode("utf-8"))


def members(d):
    if isinstance(d, dict) and "sample" in d: return [(r["stratum"], int(r["function"], 16)) for r in d["sample"]]
    return [(k, int(f, 16)) for k, v in d.items() if isinstance(v, list) for f in v]


def population(d):
    rows = d["rows"]
    return {int(r["function"], 16) for r in rows} if isinstance(rows, list) else {int(k, 16) for k in rows}


def population_q4(old_path, new_path):
    """next_batch\\d1b_measure.py population_q4 (s3a_q4.py lines 15-21), unchanged in substance."""
    o = read_json(old_path); n = read_json(new_path)
    rs = lambda d, k: tuple(d["d"].get(k, {}).get("contributing_reasons") or [d["s"][k][6]])
    pop = collections.defaultdict(list)
    for k in o["s"]:
        if rs(o, k) != rs(n, k): pop[(rs(o, k), rs(n, k))].append(k)
    size = sum(map(len, pop.values()))
    if size != 621: raise AdjustStop(f"the Q4 population has {size} functions, not 621 (G5'')")
    return {int(k, 16) for v in pop.values() for k in v}


def adjust(sample_path, sample_sha256, population_src, bar, deps, fixture=False):
    """population_src: a ledger path, or ("q4", old dump, new dump). deps: the dependents set (load_dependents)."""
    base = os.path.basename(sample_path)
    if base in SAMPLES:
        if SAMPLES[base][1] != sha(sample_path): raise AdjustStop(f"{base} is not the tabled sample (SHA-256 differs) (G5'')")
    elif not (fixture and base.startswith("fixture_")):
        raise AdjustStop(f"{base} is not one of the four development samples of the Rev 1.37 work (G5'')")
    if deps is None: raise AdjustStop("no dependents record (G6b)")
    q4 = isinstance(population_src, tuple)
    if base == "s3a_q4_facts.json" and not q4: raise AdjustStop("the Q4 sample's population is recomputed from the two summary dumps (G5'')")
    pfiles = list(population_src[1:]) if q4 else [population_src]
    s_before = sha(sample_path); p_before = {os.path.basename(p): sha(p) for p in pfiles}
    if s_before != sample_sha256.lower(): raise AdjustStop(f"sample SHA-256 {s_before} is not the pinned {sample_sha256}")
    drawn = members(read_json(sample_path))
    pop = population_q4(*population_src[1:]) if q4 else population(read_json(population_src))
    barred = bar.addresses; status = {e: s for e, s, _ in bar.entries}
    in_pop = sorted(barred & pop); drawn_barred = sorted({f for _, f in drawn} & barred)
    b_rows = [f for _, f in drawn if f in barred]; d_rows = [f for _, f in drawn if f not in barred and f in deps]
    raw = len(drawn)
    per, parts = {}, {}
    for k, f in drawn:
        p = per.setdefault(k, {"raw": 0, "credited": 0}); p["raw"] += 1; p["credited"] += f not in barred
        q = parts.setdefault(k, {"raw": 0, "barred": 0, "barred_dependent": 0, "credited": 0}); q["raw"] += 1
        if f in barred: q["barred"] += 1
        elif f in deps: q["barred_dependent"] += 1
        else: q["credited"] += 1
    if sha(sample_path) != s_before or {os.path.basename(p): sha(p) for p in pfiles} != p_before:
        raise AdjustStop("an input file changed during the run (G2)")
    return {"sample": base, "sample_names": SAMPLES.get(base, (["fixture"], None))[0], "sample_sha256": s_before,
            "population": "recomputed from the two summary dumps (d1b_measure.py)" if q4 else os.path.basename(population_src),
            "population_sha256": p_before if q4 else p_before[os.path.basename(population_src)], "population_size": len(pop),
            "barred_in_population": [{"entry": hx(e), "input_status": status[e]} for e in in_pop],
            "barred_drawn": [{"entry": hx(e), "input_status": status[e]} for e in drawn_barred],
            "raw": raw, "barred": [hx(f) for f in b_rows], "barred_dependent": [hx(f) for f in d_rows],
            "credited": raw - len(b_rows) - len(d_rows), "per_stratum": per, "per_stratum_parts": parts,
            "inputs_unchanged": True, "bar_list_sha256": bar.sha256}


def check_report(cited):
    """G4: every cited development sample names an adjustment record of that sample; a sample not cited needs none"""
    bad = []
    for c in cited["cited"]:
        p = c.get("adjustment_record")
        if not p or not os.path.isfile(p): bad.append(f"{c['sample_sha256'][:16]}: no adjustment record"); continue
        if read_json(p).get("sample_sha256") != c["sample_sha256"]: bad.append(f"{c['sample_sha256'][:16]}: the adjustment record is of another sample")
    if bad: raise AdjustStop("report check: " + "; ".join(bad) + " (G4)")
    return len(cited["cited"])


def load_deps(dep_path, dep_sha, fl_path, bar):
    import r4_figures as R, r137_dependents as DEP
    fl = read_json(fl_path)["functions"]
    body = {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in fl if not x.get("external") and x.get("body")}
    try: return R.load_dependents(dep_path, dep_sha, DEP.function_list_sha256(body), sha(fl_path), bar.sha256)
    except SystemExit as e: raise AdjustStop(f"{e} (G6b)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample"); ap.add_argument("--sample-sha256"); ap.add_argument("--population"); ap.add_argument("--q4-dumps", nargs=2)
    ap.add_argument("--bar-list"); ap.add_argument("--function-list"); ap.add_argument("--dependents"); ap.add_argument("--dependents-sha256")
    ap.add_argument("--out-dir", default=LEDGER); ap.add_argument("--fixture", action="store_true"); ap.add_argument("--check-report")
    a = ap.parse_args()
    if a.check_report:
        print(f"report check passed: {check_report(read_json(a.check_report))} cited sample(s), each with its adjustment record"); return
    fl = read_json(a.function_list)["functions"]
    formal = {int(x["entry"], 16): "USER_DEFINED" for x in fl if x.get("source") == "USER_DEFINED" and not x.get("external")}
    bar = BR.load(a.bar_list, a.function_list, formal)
    deps = load_deps(a.dependents, a.dependents_sha256, a.function_list, bar)
    src = ("q4", a.q4_dumps[0], a.q4_dumps[1]) if a.q4_dumps else a.population
    rec = adjust(a.sample, a.sample_sha256, src, bar, deps, a.fixture)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = {"artifact_type": "r74_r84_sample_adjustment_record", "rule": "r74 (b) 106fd100 lines 48-62; r84 (b) 9918fc7f lines 229-265", "utc": stamp,
           "script_sha256": sha(os.path.abspath(__file__)), "dependents_record": os.path.basename(a.dependents), "dependents_sha256": sha(a.dependents), **rec}
    os.makedirs(a.out_dir, exist_ok=True)
    p = os.path.join(a.out_dir, f"r137_sample_adjust_{stamp}.json")
    if os.path.exists(p): raise AdjustStop(f"{p} exists")
    json.dump(out, open(p, "w", encoding="utf-8"), indent=1)
    print(f"{rec['sample']} ({'/'.join(rec['sample_names'])}): raw {rec['raw']}, barred {len(rec['barred'])}, barred_dependent {len(rec['barred_dependent'])}, credited {rec['credited']}")
    print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
