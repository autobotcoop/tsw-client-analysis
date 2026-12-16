"""READ_ONLY: the R4 closure / export comparison and the ESP-write measurement (DRAFT 0f9fade1 lines 1105-1108,
1141-1145, 1786-1792; R4-a14) with the bar list and the dependents record (step (5) parts 5h and 5i of HISTORY.md line
970's NEXT; cases M1-M5, M7, V5b). Rows: next_batch\\b5_measure.py b0d609c3, next_batch\\b5_export.py 69c26df0 and
next_batch\\b5_closure_cmp.py c304b626, executed unchanged except for their inputs (tools/ghidra/r4_run.py): the
function list, the out-of-body starts, the verifier closure dump and its two indexes, the tool summary dump, the output
folder, and the pinned verifier hash (the R4 run uses the current verifier).
Figures listed by element (kinds as cast in HISTORY.md line 265 and line 1002 (c20) / M9):
  b5_export: functions per status | return summary word (function_level_derived, from b5_export_tool.jsonl);
    functions with a direct-transfer / a catch-continuation external record (function_level_derived);
    external-entry records per source_location_context (code_location); normalized FWAIT uses (code_location)
  b5_closure_cmp (V5b): closure functions identical / different (function_level_derived; identical = the dump's
    functions with a tool record minus the differing ones)
  b5_measure: bounded derived ESP-write sites, join sites (location_by_summary, cast (c20), M9)
Step (7b), M8 (HISTORY.md line 1002 (vi)): the figures the originals count without listing are listed by this copy under
`listed_elements` and formed like any other; each listed number must equal the original's count, else STOP; the result
holds no `figures_open`. The elements are captured in the same run, by wrappers installed before the original runs
(the original wraps them in turn) and removed after it, and classified with the original's own helper functions (its
text before `def main():`, executed without main): ESP-write rows (b5_measure form_row over the blocks given to
frame_loss), the verifier counts d_* (the original's own verifier Summaries instance and reached states), the closure
counts and the instruction-level counts of b5_export (the categories formed from the captured tool and verifier records,
as its main loop forms them). Kinds of the newly listed figures, cast as M9' (step 7d, HISTORY.md line 1048 (iv); they
stand in r4_figures.FIGURE_KINDS / FIGURE_KIND_PREFIXES, so another kind stops): ESP-write rows and the verifier's reached / restore / merge places location_by_summary (cast (c20): places found while
forming a summary), identity no-ops among all decoded instructions code_location, closure categories
function_level_derived.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r4_b5.py --function-list <fl> --oob <starts> --summary-dump <r4_summ>
        --verify-dump <dump> --inbound <index> --catch <index> --bar-list <appendix> --dependents <record>
        --dependents-sha256 <sha> [--out-dir C:\\TSW_Analysis\\descriptions] [--only measure,export,closure]
Writes <out-dir>\\r4_b5_<UTC>\\ (the originals' rows files) and <out-dir>\\r4_b5_<UTC>.json."""
import os, sys, copy, json, hashlib, argparse, datetime, collections
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import r4_figures as R, r4_run as RR
NB = r"C:\TSW_Analysis\next_batch"
ORIG = {"measure": (NB + r"\b5_measure.py", "b0d609c3"), "export": (NB + r"\b5_export.py", "69c26df0"), "closure": (NB + r"\b5_closure_cmp.py", "c304b626")}
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
fe = lambda f: {"id": f"{f:#x}", "functions": [f], "selector": None}
place = lambda f, a, sel=True: {"id": f"{f:#x}@{a:#x}", "functions": [f], "selector": f if sel else None}
SUMMARY = ("return_summary", "cleanup", "preservation", "normal_return_status", "primary_reason", "contributing_reasons")


def prefix_ns(path, pin8):
    """M8: the original's text before `def main():` (imports, constants, helpers), executed without main"""
    if not sha(path).startswith(pin8): raise R.FigureError(f"{os.path.basename(path)} is not the pinned original {pin8} (M8)")
    src = open(path, encoding="utf-8").read(); cut = src.index("\ndef main():")
    ns = {"__name__": "_r4_b5_helpers", "__file__": path}; exec(compile(src[:cut], path, "exec"), ns); return ns


class Hooks:
    """Wrappers installed before an original runs and removed after it, also after an exception (M8)."""
    def __init__(self): self.saved = []
    def put(self, obj, name, fn): self.saved.append((obj, name, getattr(obj, name))); setattr(obj, name, fn)
    def __enter__(self): return self
    def __exit__(self, *exc):
        for obj, name, old in reversed(self.saved): setattr(obj, name, old)
        self.saved = []


def measure_hooks(H, F, V, form_row, cap):
    ctl = lambda i: F.is_call(i) or F.is_jump(i) or F.is_cond_direct(i) or F.is_near_return(i) or F.is_trap(i) or F.is_unclassified(i)
    real_fl, real_tinit = F.frame_loss, F.Summaries.__init__
    real_fp, real_vinit = V.Summaries.frame_provenance, V.Summaries.__init__
    def tinit(self, ctx, *a, **k):
        if "oob" in ctx: cap["esp"].clear()                     # the game run (the controls' contexts carry no oob)
        return real_tinit(self, ctx, *a, **k)
    def fl(ins, IN, blk, E, reach, sof):
        res = real_fl(ins, IN, blk, E, reach, sof)
        starts, _, _, bend = blk
        cap["esp"][ins[F._entry(ins)].a] = [(i.a, form_row(F, i)[0]) for b in starts for i in ins[b:bend[b] + 1]
                                            if (("esp" in i.wr) or i.sf is not None or i.mn in ("enter", "leave")) and not ctl(i)]
        return res
    def fp(self, fn, IN, OUT, succ):
        cap["reach"][fn.e] = {k: (IN[k].P, OUT[k].P if k in OUT else None) for k in IN}
        return real_fp(self, fn, IN, OUT, succ)
    def vinit(self, *a, **k):
        real_vinit(self, *a, **k); cap["vs"].append(self)
    H.put(F.Summaries, "__init__", tinit); H.put(F, "frame_loss", fl)
    H.put(V.Summaries, "frame_provenance", fp); H.put(V.Summaries, "__init__", vinit)


def export_hooks(H, F, V, he, closure, cap):
    real_ex, real_vx = F.Summaries.export, V.export_function
    S39, OTHER, ee_contract, fwn = he["S39"], he["OTHER_DETAIL"], he["ee_contract"], he["fwait_normalize"]
    def ex(self, f):
        x = real_ex(self, f)
        if f in closure: cap["t"][f] = x
        return x
    def classify(f, t, v):                                       # b5_export.py main(), lines 254-281, on copies
        dk = [k for k in SUMMARY if t.get(k) != v.get(k)]
        for k in sorted((set(t) | set(v)) & (set(S39) | OTHER)):
            a, b = t.get(k), v.get(k)
            if k == "unclassified_transfers":
                a = [[r["instruction_address"], r["instruction_bytes"]] for r in a or []]; b = [[r["instruction_address"], r["instruction_bytes"]] for r in b or []]
            elif k == "external_entrypoints": a, b = ee_contract(a), ee_contract(b)
            if a != b: dk.append(k)
        cap["c"]["summary or detail different" if dk else
                 "summary and every detail list identical (exported order; external_entrypoints on contractual fields)"].append(f)
        tins, treach, uses, refused = fwn(t["instructions"], v["instructions"], t["entry_reachable_instructions"])
        cut = lambda L: [(i["address"], i["bytes"], i["canonical_control_transfer_classification"],
                          [(e["successor_instruction_address"], e["successor_kind"]) for e in i["successors"]]) for i in L]
        ti, vi = cut(tins), cut(v["instructions"]); idk = []
        if [x[:2] for x in ti] != [x[:2] for x in vi]: idk.append("instructions (address, bytes)")
        elif [x[2] for x in ti] != [x[2] for x in vi]: idk.append("canonical class")
        elif [sorted(x[3], key=str) for x in ti] != [sorted(x[3], key=str) for x in vi]: idk.append("successors")
        if treach != v["entry_reachable_instructions"]: idk.append("entry-reachable instructions")
        if t["ret_count"] != v["ret_count"]: idk.append("ret count")
        if idk: cap["ic"]["instruction level different"].append(f); cap["ic"]["kind " + " + ".join(idk)].append(f)
        else: cap["ic"]["instruction level identical" + (" after FWAIT normalization" if uses else "")].append(f)
    def vx(fn, summ):
        v = real_vx(fn, summ)
        t = cap["t"].get(fn.e)
        if t is not None: classify(fn.e, copy.deepcopy(t), copy.deepcopy(v))
        return v
    H.put(F.Summaries, "export", ex); H.put(V, "export_function", vx)


def equal_counts(listed, counts, what):
    """M8: every listed category's number equals the original's count, and no category is on one side only"""
    lk, ck = {k for k, v in listed.items() if v}, {k for k, v in counts.items() if v}
    bad = sorted(k for k in lk | ck if len(listed.get(k, ())) != counts.get(k, 0))
    if bad: raise R.FigureError(f"{what}: listed numbers differ from the original's counts in {bad} (M8)")


def main():
    ap = argparse.ArgumentParser(); RR.common_args(ap)
    for k in ("--oob", "--summary-dump", "--verify-dump", "--inbound", "--catch"): ap.add_argument(k, required=True)
    ap.add_argument("--only", default="measure,export,closure"); a = ap.parse_args()
    fl, body, formal, bar, deps, ins = RR.prepare(a)
    import desc_flow as F, r137_verify as V
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    od = os.path.join(a.out_dir, f"r4_b5_{utc}"); os.makedirs(od)
    rp = lambda s: repr(s)
    inp = [('NB = r"C:\\TSW_Analysis\\next_batch"; DESC = r"C:\\TSW_Analysis\\descriptions"', f'NB = {rp(od)}; DESC = r"C:\\TSW_Analysis\\descriptions"'),
           ('DUMP = DESC + r"\\r137_verify_dump_20261114T005334Z.json"', f"DUMP = {rp(a.verify_dump)}"),
           ('INB, CAT = DESC + r"\\r137_inbound_index_20261114T005223Z.json", DESC + r"\\r137_catch_index_20261114T005223Z.json"', f"INB, CAT = {rp(a.inbound)}, {rp(a.catch)}")]
    tl = [('FL = DESC + r"\\function_list_20261113T040230Z.json"', f"FL = {rp(a.function_list)}"),
          ('OOB = DESC + r"\\r137_oob_starts_20261114T002244Z.json"', f"OOB = {rp(a.oob)}"),
          ('TOOL_SHA, VER_SHA = "58fbc5d9", "8507f376"', f'TOOL_SHA, VER_SHA = "{sha(F.__file__)[:8]}", "{sha(V.__file__)[:8]}"')]
    runs, figs, listed = {}, [], {}
    only = set(a.only.split(","))
    def add(name, kind, els, part, basis=None):
        f = dict(R.figure(name, kind, els, bar, deps), part=part)
        if basis: f["kind_basis"] = basis
        figs.append(f); listed[name] = [{"address": e["id"], "functions": [hex(x) for x in e["functions"]]} for e in els]
        return f
    if "export" in only:
        he = prefix_ns(*ORIG["export"])
        closure = {int(e, 16) for e in json.load(open(a.verify_dump, encoding="utf-8"))["functions"]}
        cap = {"t": {}, "c": collections.defaultdict(list), "ic": collections.defaultdict(list)}
        with Hooks() as H:
            export_hooks(H, F, V, he, closure, cap)
            _, runs["export"] = RR.run_original(*ORIG["export"], inp + tl, [])
        out = json.load(open(os.path.join(od, "b5_export.json")))
        cap["c"]["closure function without a tool record"] = sorted(f for f in closure if f not in cap["t"])
        cap["t"].clear()
        equal_counts(cap["c"], out["closure"]["counts"], "export closure counts")
        equal_counts(cap["ic"], out["closure"]["instruction_level"], "export instruction-level counts")
        words = collections.defaultdict(list); ee_d, ee_c, ctx_rows = [], [], collections.defaultdict(list)
        for line in open(os.path.join(od, "b5_export_tool.jsonl"), encoding="utf-8"):
            x = json.loads(line); f = int(x["function"], 16)
            words[f"{x['normal_return_status']} | {x['return_summary']}"].append(f)
            ee = x.get("external_entrypoints") or []
            if any(r["entry_kind"] != "CATCH_CONTINUATION" for r in ee): ee_d.append(f)
            if any(r["entry_kind"] == "CATCH_CONTINUATION" for r in ee): ee_c.append(f)
            for r in ee:
                if r["entry_kind"] != "CATCH_CONTINUATION":
                    ctx_rows[r["source_location_context"]].append({"id": f"{x['function']}@{r['address']}<-{r['source_address']}",
                                                                  "functions": [f] + ([int(r["source_function"], 16)] if r.get("source_function") else []), "selector": None})
        for w in sorted(words):
            figs.append(dict(R.figure(f"functions: {w}", "function_level_derived", [fe(f) for f in sorted(words[w])], bar, deps), part="export"))
            if figs[-1]["raw"] != out["tool"]["status_x_return_summary"][w]: raise R.FigureError(f"export {w}: count differs")
        figs.append(dict(R.figure("functions with a direct-transfer external record", "function_level_derived", [fe(f) for f in sorted(ee_d)], bar, deps), part="export"))
        figs.append(dict(R.figure("functions with a catch-continuation external record", "function_level_derived", [fe(f) for f in sorted(ee_c)], bar, deps), part="export"))
        for k in sorted(ctx_rows): figs.append(dict(R.figure(f"external direct-transfer records: {k}", "code_location", ctx_rows[k], bar, deps), part="export"))
        fw = out["closure"]["fwait_normalized"].get("list", [])
        figs.append(dict(R.figure("normalized FWAIT uses", "code_location", [{"id": f"{u['function']}@{u['address']}", "functions": [int(u["function"], 16)], "selector": None} for u in fw], bar, deps), part="export"))
        for k, fs in sorted(cap["c"].items()):
            if fs: add(f"closure: {k}", "function_level_derived", [fe(f) for f in sorted(fs)], "export", "M9' (r77, M7b): function elements")
        for k, fs in sorted(cap["ic"].items()):
            if fs: add(f"closure instruction level: {k}", "function_level_derived", [fe(f) for f in sorted(fs)], "export", "M9' (r77, M7b): function elements")
    if "closure" in only:
        _, runs["closure"] = RR.run_original(*ORIG["closure"], inp + [('TOOL = NB + r"\\b5_after.json"', f"TOOL = {rp(a.summary_dump)}")], [])
        out = json.load(open(os.path.join(od, "b5_closure_cmp.json")))
        D = json.load(open(a.verify_dump, encoding="utf-8")); T = json.load(open(a.summary_dump))
        closure = sorted(int(e, 16) for e in D["functions"]); del D
        with_tool = [f for f in closure if hex(f) in T["s"]]; del T
        diff = {int(f, 16) for f in out["differences"]}
        figs.append(dict(R.figure("closure functions: identical", "function_level_derived", [fe(f) for f in with_tool if f not in diff], bar, deps), part="closure"))
        figs.append(dict(R.figure("closure functions: different", "function_level_derived", [fe(f) for f in sorted(diff)], bar, deps), part="closure"))
        for name, k in (("closure functions: identical", "identical"), ("closure functions: different", "different")):
            if next(x for x in figs if x["name"] == name)["raw"] != out["counts"].get(k, 0): raise R.FigureError(f"closure {k}: count differs")
    if "measure" in only:
        hm = prefix_ns(*ORIG["measure"])
        cap = {"esp": {}, "reach": {}, "vs": []}
        with Hooks() as H:
            measure_hooks(H, F, V, hm["form_row"], cap)
            _, runs["measure"] = RR.run_original(*ORIG["measure"], inp + tl, [])
        out = json.load(open(os.path.join(od, "b5_measure.json")))
        t = out["tool"]
        figs.append(dict(R.figure("bounded derived ESP-write sites", "location_by_summary", [{"id": f"{s[0]}@{s[1]}", "functions": [int(s[0], 16)], "selector": int(s[0], 16)} for s in t["b_bounded_derived_sites"]], bar, deps), part="measure", kind_basis="cast (c20), M9"))
        figs.append(dict(R.figure("join sites", "location_by_summary", [{"id": f"{j[0]}@{j[2]}#{n}", "functions": [int(j[0], 16)], "selector": int(j[0], 16)} for n, j in enumerate(t["c_joins"])], bar, deps), part="measure", kind_basis="cast (c20), M9"))
        rows = collections.defaultdict(list)
        for f, lst in cap["esp"].items():
            for x, row in lst: rows[row].append(place(f, x))
        equal_counts(rows, {r: v["instructions"] for r, v in t["a_rows"].items()}, "ESP-write rows")
        for r in sorted(t["a_rows"]):
            if t["a_rows"][r]["instructions"]: add(f"ESP-write row: {r}", "location_by_summary", sorted(rows[r], key=lambda e: e["id"]), "measure", "cast (c20), r82 (ii), M9'")
        if len(cap["vs"]) != 1: raise R.FigureError(f"{len(cap['vs'])} verifier Summaries instances in the measure run, 1 expected (M8)")
        VS = cap["vs"][0]; ver = out["verifier"]
        tok = [place(f, x) for f, s in sorted(VS.token_restores.items()) for x in sorted(s)]
        rst = [place(f, x) for f, s in sorted(VS.restores.items()) for x in sorted(s)]
        mrg = [place(f, x) for f, s in sorted(VS.restores.items()) for x, e in sorted(s.items()) if any(y[0] == "MERGE" for y in e)]
        ida = [place(f, i.a, False) for f, fn in sorted(VS.fns.items()) for i in fn.ins if V.identity_noop(i)]
        idr = [place(f, VS.fns[f].ins[k].a) for f, Rk in sorted(cap["reach"].items()) for k in sorted(Rk) if V.identity_noop(VS.fns[f].ins[k])]
        st = lambda P: "unknown" if P is None else "exact" if P[0] == V.E0 else "bounded" if V.ep_root(P[0]) == V.E0 else "unknown"
        r12 = collections.defaultdict(list)
        for f, Rk in sorted(cap["reach"].items()):
            fn = VS.fns[f]
            for k, (Pi, Po) in sorted(Rk.items()):
                i = fn.ins[k]
                if "esp" not in i.wr or i.base not in ("MOV", "LEA", "XCHG"): continue
                cls = "independent" if V.esp_assignment_independent(i) else "derived"
                unk = Po is not None and Po[0] == ("w", i.a)
                r12[" | ".join((cls, st(Pi), "unknown ESP write here" if unk else "modeled"))].append(place(f, i.a))
        equal_counts({"tok": tok, "rst": rst, "mrg": mrg, "ida": ida, "idr": idr},
                     {"tok": ver["d_mov_esp_r_without_token"]["total"], "rst": ver["d_ebp_restores_without_proven_frame"],
                      "mrg": ver["d_of_these_with_a_MERGE_entry"], "ida": ver["d_identity_noops_decoded_all"], "idr": ver["d_identity_noops_reached"]}, "verifier counts")
        equal_counts(r12, ver["d_mov_lea_xchg_esp_writes_reached"], "verifier ESP writes reached")
        add("verifier: d_mov_esp_r_without_token", "location_by_summary", tok, "measure", "cast (c20), M9")
        add("verifier: d_ebp_restores_without_proven_frame", "location_by_summary", rst, "measure", "cast (c20), r82 (ii), M9'")
        add("verifier: d_of_these_with_a_MERGE_entry", "location_by_summary", mrg, "measure", "cast (c20), r82 (ii), M9'")
        add("verifier: d_identity_noops_decoded_all", "code_location", ida, "measure", "M9' (ruling d3423705 line 64, M3): decoded places, no summary")
        add("verifier: d_identity_noops_reached", "location_by_summary", idr, "measure", "cast (c20), r82 (ii), M9'")
        for k in sorted(r12): add(f"verifier: d_mov_lea_xchg_esp_writes_reached: {k}", "location_by_summary", r12[k], "measure", "cast (c20), r82 (ii), M9'")
        del VS, cap
    res = {"artifact": "r4_b5", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "figures_module_sha256": sha(R.__file__),
           "inputs": dict(ins, oob_file_sha256=sha(a.oob), summary_dump_sha256=sha(a.summary_dump), verify_dump_sha256=sha(a.verify_dump),
                          inbound_sha256=sha(a.inbound), catch_sha256=sha(a.catch), desc_flow_sha256=sha(F.__file__), r137_verify_sha256=sha(V.__file__), runs=runs),
           "rows_folder": os.path.basename(od), "rows_files": {n: sha(os.path.join(od, n)) for n in sorted(os.listdir(od))},
           "barred": R.bar_block(bar, body), "figures": figs, "listed_elements": listed}
    p = RR.write_result(a.out_dir, "r4_b5", utc, res)
    for f in figs: print(f"{f.get('part', ''):8} {f['name'][:60]:60} raw {f['raw']} barred {len(f['barred'])}" + (f" dependent {len(f['barred_dependent'])}" if "barred_dependent" in f else "") + f" credited {f['credited']}")
    print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
