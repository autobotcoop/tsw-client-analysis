"""READ_ONLY: the final measured coverage cost of the simple call rule against the unsound keep-all bound (ruling r87 (b),
C:\\TSW_Analysis\\SOP\\Rev1.37_reviewer_step7_controls_rulings_20261116.txt c8b4efdd lines 58-109; DRAFT 2d08e708 lines
2573-2577; cast (c26) and cases CC1-CC8 of tools/ghidra/bar_expected.json, HISTORY.md line 1007 (ix); step 7b).
Two variants in one process, nothing else (CC1):
  simple_call_rule   the final tool as it is (desc_flow.py; its call handling untouched)
  keep_all_bound     the call handling alone replaced while the variant runs: at a call whose callee has a proven cleanup
                     no tracked stack slot is removed; everything else is the tool's own (Machine.call of the tool, run
                     on the state, then the slots held before the call put back and D8 applied on the resulting
                     position). The proposal's definition: "UPPER: no slot removed at a call with proven cleanup"
                     (3115f95c line 20). The tool's own method is restored after the variant, also after an exception.
Figures per variant (CC3), each function_level_derived in four parts (M7b) with the function as the element:
  accesses by kind (this / argument / live-in register) and their total, over the unnamed universe of the function list
  (element: one distinct (value, offset) access of a function, the tool's own main-mode pass); functions_with_fact by
  kind (same universe); summaries_with_proven_cleanup and preservation per register (ebx, esi, edi, ebp) over every
  function with a body. cost = keep_all_bound minus simple_call_rule per figure and per part, with the numerator and
  the simple figure as integers; a negative cost stops the run with no result (CC6).
Inputs (CC2): the tool's SHA-256, the function list (file hash and the content hash of r137_dependents), the bar list
through the loader (M1), the dependents record by file and SHA-256 (M7c), the verifier's SHA-256 as provenance only (the
verifier is neither imported nor run). With --freeze-record the result carries it and designated true, else false.
The result holds the four historical lines of the ruling (CC4) and no figure of the pre-adoption comparison; no
pre-adoption result is read.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r4_cost.py --function-list <fl> --oob-starts <starts> --bar-list <appendix>
        --dependents <record> --dependents-sha256 <sha> [--freeze-record <f> --freeze-record-sha256 <sha>] [--control]
        [--out-dir C:\\TSW_Analysis\\descriptions]
Writes <out-dir>\\r4_cost_<UTC>.json (never overwrites)."""
import os, sys, json, hashlib, argparse, datetime, contextlib
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
sys.setrecursionlimit(100000)                                      # the tool's summaries over every body (as r4_summ.py; step 7c run E)
import r4_figures as R
VARIANTS = ("simple_call_rule", "keep_all_bound")
KINDS = ("this", "argument", "live_in_register")
PARTS = ("raw", "barred", "barred_dependent", "credited")
RULING = r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_step7_controls_rulings_20261116.txt"
HISTORICAL_LINES = (87, 90)                                     # the ruling's four historical marks, cut verbatim (CC4)
VERIFIER_NOTE = "provenance only: the verifier executes no coverage variant"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


class CostStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] r4_cost: {msg}"); self.msg = msg


@contextlib.contextmanager
def call_rule(F, variant):
    """CC1 / CC7: the tool's Machine.call for simple_call_rule; for keep_all_bound the call handling alone replaced while
    the block runs, and the tool's own method put back afterwards, also after an exception."""
    if variant not in VARIANTS: raise CostStop(f"variant {variant!r} is not one of {VARIANTS} (CC1)")
    own = F.Machine.call
    if variant == "keep_all_bound":
        def call(self, st, i):
            saved, pos0 = dict(st.slots), st.pos
            own(self, st, i)
            s = self.summary_of(i.target) if i.target is not None else None
            if s is not None and s["cleanup"] is not None and pos0 is not None and st.pos is not None and st.pos[0] == pos0[0]:
                for k, v in saved.items(): st.slots.setdefault(k, v)
                self.drop_below(st)
        F.Machine.call = call
    try: yield
    finally: F.Machine.call = own


def measure(F, ctx, universe, variant):
    """the elements of one variant: summaries over ctx['body'], accesses over `universe` (the tool's main-mode pass with
    the live-in registers and `this`), as {figure name: [function entries]} with one entry per element"""
    with call_rule(F, variant):
        summ = F.Summaries(ctx, set(ctx["body"]))
        el = {f"accesses: {k}": [] for k in KINDS}; el.update({f"functions_with_fact: {k}": [] for k in KINDS})
        for f in universe:
            ins = F.decode(ctx, f)
            if not ins: continue
            li = F.live_in(ins); init = {"ecx": "this"}
            for r, v in li.items():
                if not v["only_pushed"]: init[r] = ("in", r)
            seen = set()
            def rec(kind, *a):
                if kind == "access": seen.add((a[0], a[1]))
            try: F.run(ins, "main", summ.get, init, rec, lambda t: (summ.get(t) or {}).get("returns") is False)
            except RuntimeError: continue
            kinds = set()
            for v, off in sorted(seen, key=repr):
                k = "this" if v == "this" else {"arg": "argument", "in": "live_in_register"}.get(v[0] if isinstance(v, tuple) else None)
                if k is None: continue
                el[f"accesses: {k}"].append((f, repr(v), off)); kinds.add(k)
            for k in kinds: el[f"functions_with_fact: {k}"].append((f,))
        el["accesses: total"] = [x for k in KINDS for x in el[f"accesses: {k}"]]
        el["summaries_with_proven_cleanup"] = [(f,) for f in sorted(summ.s) if summ.s[f]["cleanup"] is not None]
        for r in F.SAVED: el[f"preservation: {r}"] = [(f,) for f in sorted(summ.s) if summ.s[f]["pres"][r]]
    return el


def figures(el, bar, deps):
    """CC3: every figure function_level_derived (M7b), the element's function its function"""
    out = {}
    for name, xs in el.items():
        elems = [{"id": "|".join(str(y) if not isinstance(y, int) else f"{y:#x}" for y in x), "functions": [x[0]], "selector": None} for x in xs]
        f = R.figure(f"{name}", "function_level_derived", elems, bar, deps)
        out[name] = {p: (f[p] if p in ("raw", "credited") else len(f[p])) for p in PARTS}
        out[name]["barred_ids"] = f["barred"]; out[name]["barred_dependent_ids"] = f["barred_dependent"]
    for v in out.values():
        if v["raw"] != v["barred"] + v["barred_dependent"] + v["credited"]: raise CostStop("parts do not add up to raw (CC3)")
    for p in PARTS:
        if sum(out[f"accesses: {k}"][p] for k in KINDS) != out["accesses: total"][p]: raise CostStop("kinds do not add up to the total (CC3)")
    return out


def cost(simple, keep):
    """CC3 / CC6: keep_all_bound minus simple_call_rule per figure and per part; a negative cost stops"""
    out = {}
    for name in simple:
        out[name] = {}
        for p in PARTS:
            n = keep[name][p] - simple[name][p]
            if n < 0: raise CostStop(f"keep_all_bound below simple_call_rule in {name} / {p} ({keep[name][p]} < {simple[name][p]}) (CC6): back to Fable")
            out[name][p] = {"numerator": n, "simple_call_rule": simple[name][p]}
    return out


def historical_context():
    lines = open(RULING, encoding="utf-8").read().splitlines()
    return [l.strip() for l in lines[HISTORICAL_LINES[0] - 1:HISTORICAL_LINES[1]]]


def prepare(function_list, bar_list, dependents, dependents_sha256, oob_starts, freeze_record=None, freeze_record_sha256=None):
    """CC2: the inputs, read without the game image: (body, formal names, bar, dependents set, inputs, provenance, freeze ref)"""
    import r137_dependents as DEP
    fl = json.load(open(function_list, encoding="utf-8"))
    proj = {int(x["entry"], 16): x for x in fl["functions"] if not x["external"]}
    formal = {e: "USER_DEFINED" for e, x in proj.items() if x.get("source") == "USER_DEFINED"}
    body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]] for f, x in proj.items() if x.get("body")}
    frz, required = None, None
    if freeze_record or freeze_record_sha256:
        import r137_freeze as FZ
        fr, frz = FZ.load(freeze_record, freeze_record_sha256); FZ.check(fr, None, sha(function_list)); required = fr["bar_list"]["sha256"]
    bar = R.load_bar(bar_list, function_list, formal, required_sha256=required)                       # M1
    flc, flf = DEP.function_list_sha256(body), sha(function_list)
    deps = R.load_dependents(dependents, dependents_sha256, flc, flf, bar.sha256)                       # M7c
    inputs = {"tool": "desc_flow.py", "tool_sha256": sha(os.path.join(GH, "desc_flow.py")), "exporter_sha256": sha(os.path.join(GH, "describe_functions.py")),
              "function_list": os.path.basename(function_list), "function_list_file_sha256": flf, "function_list_sha256": flc,
              "function_list_sha256_definition": "r137_dependents.function_list_sha256 (content of the bodies)",
              "bar_list": os.path.basename(bar_list), "bar_list_sha256": bar.sha256, "dependents": os.path.basename(dependents),
              "dependents_sha256": sha(dependents), "oob_starts": os.path.basename(oob_starts), "oob_starts_sha256": sha(oob_starts)}
    prov = {"verifier_sha256": sha(os.path.join(GH, "r137_verify.py")), "note": VERIFIER_NOTE}
    return body, formal, bar, deps, inputs, prov, frz


INPUT_KEYS = ("tool_sha256", "function_list_file_sha256", "function_list_sha256", "bar_list_sha256", "dependents", "dependents_sha256")


def check_result(res):
    """CC1, CC2, CC4: exactly the two variants; every input named and the verifier's hash as provenance; the historical lines
    verbatim and no figure of the pre-adoption comparison; designated only with a freeze record; else STOP"""
    if res.get("variants") != list(VARIANTS) or set(res.get("figures", {})) != set(VARIANTS): raise CostStop("a result with another variant set (CC1)")
    miss = [k for k in INPUT_KEYS if not (res.get("inputs") or {}).get(k)]
    vp = res.get("validation_provenance") or {}
    if miss or not vp.get("verifier_sha256") or vp.get("note") != VERIFIER_NOTE: raise CostStop(f"inputs missing: {miss or 'validation_provenance'} (CC2)")
    if res.get("designated") and not (res.get("freeze_record") or {}).get("sha256"): raise CostStop("designated without a freeze record (CC2)")
    if res.get("historical_context") != historical_context() or "pre_adoption" in json.dumps(res.get("figures")): raise CostStop("historical context or a pre-adoption figure (CC4)")
    return True


def main():
    ap = argparse.ArgumentParser()
    for k in ("--function-list", "--oob-starts", "--bar-list", "--dependents", "--dependents-sha256"): ap.add_argument(k, required=True)
    ap.add_argument("--freeze-record"); ap.add_argument("--freeze-record-sha256")
    ap.add_argument("--control", action="store_true", help="a control run: marked so in the result, its figures enter no paper")
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions"); a = ap.parse_args()
    body, formal, bar, deps, inputs, prov, frz = prepare(a.function_list, a.bar_list, a.dependents, a.dependents_sha256, a.oob_starts,
                                                         a.freeze_record, a.freeze_record_sha256)
    import sop_gates as S, desc_flow as F
    ctx = S.context(); ctx["body"] = body
    F.add_relocations(ctx, S.P("TheSecretWorldDX11.exe")); F.add_oob_starts(ctx, a.oob_starts, S.LOCKED_SHA256)
    universe = sorted(f for f in body if f not in formal)
    tool0 = sha(F.__file__); own0 = F.Machine.call
    figs = {}
    for v in VARIANTS:
        print(f"variant {v} ...", flush=True)
        figs[v] = figures(measure(F, ctx, universe, v), bar, deps)
    if sha(F.__file__) != tool0 or F.Machine.call is not own0: raise CostStop("the tool file or its call handling changed during the run (CC7)")
    c = cost(figs["simple_call_rule"], figs["keep_all_bound"])
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    res = {"artifact": "r4_cost", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "rule": "r87 (b), c8b4efdd lines 58-109",
           "control_run": bool(a.control), "designated": bool(frz) and not a.control, "freeze_record": frz,
           "inputs": inputs, "validation_provenance": prov, "variants": list(VARIANTS),
           "populations": {"accesses / functions_with_fact": f"the unnamed functions with a body of the function list ({len(universe)})",
                           "summaries_with_proven_cleanup / preservation": f"every function with a body ({len(body)})"},
           "figure_kind": "function_level_derived", "figures": figs, "cost": c, "historical_context": historical_context(),
           "barred": R.bar_block(bar, body)}
    check_result(res)
    p = os.path.join(a.out_dir, f"r4_cost_{utc}.json")
    if os.path.exists(p): raise CostStop(f"{p} exists")
    json.dump(res, open(p, "x", encoding="utf-8"), indent=1)
    for name, x in c.items(): print(f"{name:40} cost raw {x['raw']['numerator']} (simple {x['raw']['simple_call_rule']}) credited {x['credited']['numerator']}")
    print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
