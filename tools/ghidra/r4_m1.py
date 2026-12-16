"""READ_ONLY: the R4 rerun of measurement M1 (DRAFT 0f9fade1 lines 1070-1075: "R4 reruns and reports M1 with the final
tool hash, the final function population and the final summary results") with the bar list and the dependents record
(step (5) part 5f of HISTORY.md line 970's NEXT; cases M1, M3, M4, M5, M7 of tools/ghidra/bar_expected.json).
The rows are those of next_batch\\m1_measure.py 71943068, executed unchanged except for its inputs (tools/ghidra/r4_run.py):
the function list, the summary dump, and the rows file. The figures (tools/ghidra/r4_figures.py):
  F1 "functions with a passing return or preservation summary"  function_level_derived (the population)
  F2 "functions with a referenced unreached instruction"          function_level_derived (cast, HISTORY.md line 265)
  F3 "referenced unreached addresses: <apparent kind>"            location_by_summary (opus-proposed: places selected
                                                                    by a passing summary; a note for Fable)
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r4_m1.py --function-list <fl> --summary-dump <r4_summ json>
        --bar-list <appendix> --dependents <record> --dependents-sha256 <sha> [--out-dir C:\\TSW_Analysis\\descriptions]
Writes <out-dir>\\r4_m1_rows_<UTC>.json (the original's rows file) and <out-dir>\\r4_m1_<UTC>.json (the R4 result)."""
import os, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import r4_figures as R, r4_run as RR
ORIG = r"C:\TSW_Analysis\next_batch\m1_measure.py"; PIN = "71943068"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def figures(ns, bar, deps):
    P = ns["P"]; detail = ns["detail"]
    el = lambda f: {"id": f"{f:#x}", "functions": [f], "selector": None}
    figs = [R.figure("functions with a passing return or preservation summary", "function_level_derived", [el(f) for f in P], bar, deps),
            R.figure("functions with a referenced unreached instruction", "function_level_derived", [el(int(f, 16)) for f in sorted(detail, key=lambda x: int(x, 16))], bar, deps)]
    bykind = {}
    for f, rec in detail.items():
        fi = int(f, 16)
        for r in rec["refs"]:
            for k in r["kinds"]: bykind.setdefault(k, []).append({"id": f"{f}@{r['address']}", "functions": [fi], "selector": fi})
    for k in sorted(bykind):
        figs.append(dict(R.figure(f"referenced unreached addresses: {k}", "location_by_summary", bykind[k], bar, deps), kind_basis="opus-proposed"))
    return figs


def main():
    ap = argparse.ArgumentParser(); RR.common_args(ap); ap.add_argument("--summary-dump", required=True); a = ap.parse_args()
    fl, body, formal, bar, deps, ins = RR.prepare(a)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rows_path = os.path.join(a.out_dir, f"r4_m1_rows_{utc}.json")
    ns, run = RR.run_original(ORIG, PIN, [
        ('DUMP = NB + "\\\\" + (sys.argv[1] if len(sys.argv) > 1 else "m14_after_entryfix") + ".json"', f"DUMP = {a.summary_dump!r}"),
        ('FL = r"C:\\TSW_Analysis\\descriptions\\function_list_20261113T040230Z.json"', f"FL = {a.function_list!r}"),
        ('open(NB + r"\\m1_measure_" + DUMP.split("\\\\")[-1], "w")', f"open({rows_path!r}, \"w\")")], [])
    res = {"artifact": "r4_m1", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "figures_module_sha256": sha(R.__file__),
           "inputs": dict(ins, summary_dump=os.path.basename(a.summary_dump), summary_dump_sha256=sha(a.summary_dump), run=run),
           "rows_file": os.path.basename(rows_path), "rows_sha256": sha(rows_path),
           "barred": R.bar_block(bar, body), "figures": figures(ns, bar, deps)}
    p = RR.write_result(a.out_dir, "r4_m1", utc, res)
    for f in res["figures"][:2]: print(f"{f['name']}: raw {f['raw']} barred {len(f['barred'])} dependent {len(f['barred_dependent'])} credited {f['credited']}")
    print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
