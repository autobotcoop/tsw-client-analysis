"""READ_ONLY: the R4 gap sweep and its descriptive appendix (DRAFT 0f9fade1 lines 1146-1173) with the bar list and the
dependents record (step (5) part 5g of HISTORY.md line 970's NEXT; cases M1-M5, M7 incl. M7h', M7i, M7j).
Rows: next_batch\\r4_gap_sweep.py 6efe4d16 and next_batch\\r4_gap_appendix.py 79185e3a, executed unchanged except for
their inputs (tools/ghidra/r4_run.py): function list, out-of-body start list, summary dump, rows files.

Step (7e-1) (HISTORY.md line 1049 "Two reviewer rulings RECORDED": r90 (other), r91 (b), casts (c32)-(c34); cases
GP1-GP8 of tools/ghidra/bar_expected.json, the ids of HISTORY.md line 1069; G1-G8 there): the association of a gap
element with functions is the ruled one, per element:
  - inter-range_byte_intervals_scanned (one element per interval of a multi-range function F): F (the ranges before and
    after the gap) and every QUALIFYING JUMPING FUNCTION: a function holding an instruction with a direct target (the
    call, jump and cond rows of the pinned tool link file; calls included) in a SWEPT BYTE of the gap, a byte between the
    two ranges that lies in no body range of the function list (GP1, GP2; cast (c32)). This is formed for every interval
    the figure counts, also one the sweep skips for data. The swept bytes, formed here from the function list, must equal
    the sub-intervals the sweep's own out_of_body() returns for the gap; a difference stops the run (GP1: back to Fable).
  - apparent_direct_transfers_found (one element per apparent transfer, per decoder mode): the source function F; the
    TARGET FUNCTIONS (every function other than F in a body range of which the target lies, the target taken from the
    sweep's own decode one(); class another_function_body; a target only in F's ranges: own_function_body; in no body
    range, also outside the image: no_body; r91 (b), cast (c34)); and the JUMPING FUNCTIONS INTO THE ELEMENT'S OWN RUN
    (functions with a direct target in the same unbroken run of swept bytes; cast (c33)) (GP3, GP4, GP5).
  - the row figures (apparent_transfers_into_same_function_nonentry, sources_already_present_..., sources_not_present_...,
    not_present_sources_linear) hold apparent-transfer elements: each must be a listed transfer of its mode with class
    own_function_body and its target, and takes that element's functions; else STOP (GP6). An appendix run takes the
    functions of its member sources (barred when one member is); selectors and the function figures are unchanged.
Each figure with reasons holds raw / barred / credited, per reason the barred elements with it (an element with two
reasons in both) and `barred_by_reason_set` (adding up to the barred list); the transfer figure also holds its
`target_class` cells, adding up part by part; and its `listing` (every element with its functions, reasons, target).
The result holds `m2b` (the four associations as ruled), `definitions` (the lines of the ruling file that define r90
and r91, cut by line, with its SHA-256), no figure, list or count of option (a) of r90 (no jumping function formed from
a target in another function's body), and no `figures_open`; check_gap_result() refuses a result otherwise (GP7).
The rows files are those of the originals (GP8, M4); every listed number must equal the original's count (M8).
Step (7e-3a) (HISTORY.md line 1079 part (vi); cases GP10, GP11): every listed transfer with target_class
another_function_body carries `target_in_own_range` (a body range of F also holds the target byte) and
`target_instruction_start` (per target function: the target is an instruction start in the tool's own decode of that
function, `F.decode` of the sweep's namespace; without that decode the run stops: back to Fable); the two facts change no
class, function, reason, figure or rows file. The result also carries `required_recomputation` (lines 157-195 of the
ruling file, cut by line, with its SHA-256). check_gap_result() refuses a result without either.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r4_gap.py --function-list <fl> --oob <starts> --summary-dump <r4_summ>
        --bar-list <appendix> --dependents <record> --dependents-sha256 <sha> --tool-links <r137_links_tool json>
        --tool-links-sha256 <sha> [--out-dir C:\\TSW_Analysis\\descriptions]
Writes <out-dir>\\r4_gap_sweep_rows_<UTC>.json, r4_gap_appendix_rows_<UTC>.json and r4_gap_<UTC>.json."""
import os, sys, json, bisect, hashlib, argparse, datetime, collections
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import r4_figures as R, r4_run as RR
SWEEP = r"C:\TSW_Analysis\next_batch\r4_gap_sweep.py"; SWEEP_PIN = "6efe4d16"
APPX = r"C:\TSW_Analysis\next_batch\r4_gap_appendix.py"; APPX_PIN = "79185e3a"
DEF_FILE = r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_r90_gap_association_rulings_20261116.txt"; DEF_PIN = "fbf8ade9"
DEF_LINES = (21, 153)            # "## r90 ..." to the last sentence of r91 (GP7)
RECOMP_LINES = (157, 195)        # "## Required recomputation" to the sentence on option (a) (GP11)
TRANSFER_KINDS = ("call", "jump", "cond")
MODES = ("EVERY_BYTE_OFFSET", "LINEAR_FROM_INTERVAL_START")
INTERVAL_REASONS = {"own_function": "barred_by_own_function", "qualifying_jumping_function": "barred_by_qualifying_jumping_function"}
TRANSFER_REASONS = {"source_function": "source_function_barred", "target_function": "target_function_barred",
                    "jumping_function_into_own_run": "jumping_function_into_own_run_barred"}
TARGET_CLASSES = ("own_function_body", "another_function_body", "no_body")
ROW_FIGURES = ("apparent_transfers_into_same_function_nonentry", "sources_already_present_in_out_of_body_export",
               "sources_not_present_in_out_of_body_export")
M2B = {"own_function": "the gap's own function F: the ranges before and after the gap, and the source function of every "
                       "apparent transfer decoded from the gap's bytes (r90, cast (c33))",
       "qualifying_jumping_function": "interval element: every function holding an instruction with a direct target (call, "
                                      "jump, cond rows of the pinned tool link file) in a swept byte of the gap, a byte "
                                      "between the two ranges in no body range of the function list (r90, cast (c32))",
       "jumping_function_into_own_run": "apparent-transfer element: every function holding an instruction with a direct "
                                        "target in the same unbroken run of swept bytes as the element (cast (c33))",
       "target_function": "apparent-transfer element: every function other than F in a body range of which the target "
                          "lies (r91 (b), cast (c34))"}
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"


OPEN = []          # counted figures that cannot be attributed exactly (path without a listing only); a final result refuses them


def counted(name, raw, barred_multi, basis, **extra):
    """A counted (not listed) code_location figure: exact when no barred function has a multi-range body; otherwise open."""
    if not barred_multi: return R.figure_from_count(name, raw, [], basis)
    OPEN.append(dict({"name": name, "figure_kind": "code_location", "raw": raw, "status": "OPEN_FOR_FABLE",
                      "reason": "the script counts these elements without listing them, and barred functions have multi-range bodies",
                      "barred_multi_range_functions": [hex(f) for f in barred_multi]}, **extra))
    return None


class Owners:
    """The body ranges of the function list: at(t) -> the functions with t in a body range; free(lo, hi) -> the
    sub-intervals of [lo, hi] in no body range (the swept bytes, GP1)."""
    def __init__(self, body):
        ev = collections.defaultdict(list)
        for f, rs in body.items():
            for s, e in rs: ev[s].append((f, 1)); ev[e + 1].append((f, -1))
        cnt = collections.Counter(); cache = {}; self.starts, self.sets = [], []
        for p in sorted(ev):
            for f, d in ev[p]:
                cnt[f] += d
                if cnt[f] == 0: del cnt[f]
            key = tuple(sorted(cnt)); self.starts.append(p); self.sets.append(cache.setdefault(key, frozenset(key)))
    def at(self, t):
        k = bisect.bisect_right(self.starts, t) - 1
        return self.sets[k] if k >= 0 else frozenset()
    def free(self, lo, hi):
        res, pos, st = [], lo, self.starts
        k = bisect.bisect_right(st, lo) - 1
        while pos <= hi:
            end = (st[k + 1] - 1) if k + 1 < len(st) else hi
            owned = k >= 0 and bool(self.sets[k])
            e = min(end, hi)
            if not owned:
                if res and res[-1][1] == pos - 1: res[-1] = (res[-1][0], e)
                else: res.append((pos, e))
            pos = e + 1; k += 1
        return res


def jumping_index(tool_rows):
    """(sorted direct targets, their source functions) from the call / jump / cond rows of the pinned tool link file"""
    pairs = sorted((int(t), int(r[0])) for r in tool_rows if r[3] in TRANSFER_KINDS for t in r[4])
    return [p[0] for p in pairs], [p[1] for p in pairs]


def jumpers_in(jidx, lo, hi):
    ts, srcs = jidx
    return set(srcs[bisect.bisect_left(ts, lo):bisect.bisect_right(ts, hi)])


def element(eid, reasons, **extra):
    fs = sorted(set().union(*map(set, reasons.values())))
    return dict({"id": eid, "functions": fs, "selector": None, "reasons": {k: sorted(v) for k, v in reasons.items()}}, **extra)


def target_of(owners, f, t):
    """r91 (b), cast (c34): (target_class, target functions other than F)"""
    ow = owners.at(t) if t is not None else frozenset()
    others = sorted(ow - {f})
    if others: return "another_function_body", others
    if f in ow: return "own_function_body", []
    return "no_body", []


def list_sweep(ns, owners, jidx):
    """M8 with GP1-GP4: every inter-range interval and, per mode, every apparent direct transfer, listed from the
    original's own namespace (its multi-range bodies, out_of_body() and one(), the same loop)."""
    multi, ctx, oob, one = ns["multi"], ns["ctx"], ns["out_of_body"], ns["one"]
    dec = ns.get("F"); starts_of = {}
    def ins_starts(k):                                                          # GP10: the tool's own decode of a target function
        if k not in starts_of:
            if dec is None or not hasattr(dec, "decode"):
                raise R.FigureError(f"the tool's decode is not in the sweep's namespace for target function {k:#x} (GP10): back to Fable")
            starts_of[k] = frozenset(i.a for i in dec.decode(ctx, k))
        return starts_of[k]
    out = {"intervals": [], "found": {m: [] for m in MODES}}
    for f in sorted(multi):
        r = multi[f]
        for (l0, h0), (l1, h1) in zip(r, r[1:]):
            lo, hi = h0 + 1, l1 - 1
            if lo > hi: continue
            own = owners.free(lo, hi); subs = [tuple(x) for x in oob(lo, hi)[0]]
            if own != subs:                                                    # GP1
                raise R.FigureError(f"gap {f:#x}@{lo:#x}-{hi:#x}: swept bytes {[(hx(s), hx(e)) for s, e in own]} differ from the "
                                    f"sweep's sub-intervals {[(hx(s), hx(e)) for s, e in subs]} (GP1): back to Fable")
            runj = [sorted(jumpers_in(jidx, s, e)) for s, e in own]
            q = sorted(set().union(*map(set, runj))) if runj else []
            out["intervals"].append(element(f"{f:#x}@{lo:#x}-{hi:#x}", {"own_function": [f], "qualifying_jumping_function": q},
                                            swept=[[hx(s), hx(e)] for s, e in own]))
            if any(lo < e and s <= hi for s, e in ctx["data"]): continue
            for mode in MODES:
                for (s, e), rj in zip(subs, runj):
                    a = s
                    while a <= e:
                        i, size, over = one(a, e)
                        step = 1 if mode == "EVERY_BYTE_OFFSET" or not size or over else size
                        if i is not None and not over:
                            t = i.target; cls, tf = target_of(owners, f, t)
                            extra = {}
                            if cls == "another_function_body":                 # GP10
                                extra = {"target_in_own_range": any(x <= t <= y for x, y in r),
                                         "target_instruction_start": {hx(k): t in ins_starts(k) for k in tf}}
                            out["found"][mode].append(element(f"{f:#x}@{a:#x}", {"source_function": [f], "target_function": tf,
                                                                                  "jumping_function_into_own_run": rj},
                                                              target=t, target_class=cls, run=[hx(s), hx(e)], **extra))
                        a += step
    return out


def reason_block(elements, B, labels):
    """per reason the barred elements with it, and barred_by_reason_set (adding up to the barred elements)"""
    barred = [e for e in elements if any(f in B for f in e["functions"])]
    out, sets = {}, {}
    for e in barred:
        rs = [n for n in labels if any(f in B for f in e["reasons"][n])]
        if not rs: raise R.FigureError(f"{e['id']}: barred without a reason")
        sets.setdefault("+".join(rs), []).append(e["id"])
    for n, lab in labels.items():
        ids = [e["id"] for e in barred if any(f in B for f in e["reasons"][n])]
        out[lab] = {"count": len(ids), "elements": ids}
    out["barred_by_reason_set"] = {k: {"count": len(v), "elements": v} for k, v in sorted(sets.items())}
    return out


def class_cells(elements, B):
    out = {}
    for c in TARGET_CLASSES:
        els = [e for e in elements if e["target_class"] == c]; nb = sum(1 for e in els if any(f in B for f in e["functions"]))
        out[c] = {"raw": len(els), "barred": nb, "credited": len(els) - nb}
    return out


def listing(elements):
    return [dict({"id": e["id"], "functions": [hx(f) for f in e["functions"]],
                  "reasons": {k: [hx(f) for f in v] for k, v in e["reasons"].items()}},
                 **{k: (hx(e[k]) if k == "target" and e[k] is not None else e[k])
                    for k in ("target", "target_class", "target_in_own_range", "target_instruction_start", "run", "swept") if k in e})
            for e in elements]


def check_gap_figure(fig, labels):
    """GP2 / GP5: the reason parts and the target_class cells add up; else STOP."""
    n = fig["name"]; barred = fig["barred"]; rs = fig.get("barred_by_reason_set")
    if not isinstance(rs, dict): raise R.FigureError(f"{n}: no barred_by_reason_set (GP2 / GP5)")
    ids = [x for v in rs.values() for x in v["elements"]]
    if sum(v["count"] for v in rs.values()) != len(barred) or sorted(ids) != sorted(barred) or any(v["count"] != len(v["elements"]) for v in rs.values()):
        raise R.FigureError(f"{n}: the reason sets do not add up to the barred elements (GP2 / GP5)")
    for lab in labels.values():
        p = fig.get(lab)
        if not isinstance(p, dict) or p["count"] != len(p["elements"]) or not set(p["elements"]) <= set(barred):
            raise R.FigureError(f"{n}: reason part {lab} missing or not within the barred elements (GP2 / GP5)")
    if "target_class" in fig:
        tc = fig["target_class"]
        for part in ("raw", "barred", "credited"):
            want = fig["raw"] if part == "raw" else len(barred) if part == "barred" else fig["credited"]
            if sum(tc[c][part] for c in TARGET_CLASSES) != want: raise R.FigureError(f"{n}: target_class cells do not add up in {part} (GP5)")


def definitions():
    """GP7: the lines of the ruling file fbf8ade9 that define r90 and r91, cut by line, with the file's SHA-256"""
    h = sha(DEF_FILE)
    if not h.startswith(DEF_PIN): raise R.FigureError(f"ruling file {h[:8]} is not the pinned {DEF_PIN} (GP7)")
    lines = open(DEF_FILE, encoding="utf-8").read().split("\n")
    return {"file": os.path.basename(DEF_FILE), "sha256": h, "lines": f"{DEF_LINES[0]}-{DEF_LINES[1]}",
            "text": lines[DEF_LINES[0] - 1:DEF_LINES[1]]}


def required_recomputation():
    """GP11: the lines of the ruling file fbf8ade9 that the cut of definitions leaves out ("## Required recomputation"
    to the sentence on option (a)), cut by line, with the file's SHA-256"""
    h = sha(DEF_FILE)
    if not h.startswith(DEF_PIN): raise R.FigureError(f"ruling file {h[:8]} is not the pinned {DEF_PIN} (GP11)")
    lines = open(DEF_FILE, encoding="utf-8").read().split("\n")
    return {"file": os.path.basename(DEF_FILE), "sha256": h, "lines": f"{RECOMP_LINES[0]}-{RECOMP_LINES[1]}",
            "text": lines[RECOMP_LINES[0] - 1:RECOMP_LINES[1]]}


def check_gap_result(res):
    """GP7: definitions present and pinned; m2b as ruled; no option (a) form (`side_table`, its jumping functions); no
    figures_open; every reason figure adds up. GP11: required_recomputation present and pinned. GP10: every listed
    transfer with target_class another_function_body carries target_in_own_range and target_instruction_start."""
    d = res.get("definitions")
    if not isinstance(d, dict) or not str(d.get("sha256", "")).startswith(DEF_PIN) or not d.get("text"):
        raise R.FigureError("the result holds no definitions of r90 and r91 (GP7)")
    rr = res.get("required_recomputation")
    if not isinstance(rr, dict) or not str(rr.get("sha256", "")).startswith(DEF_PIN) or not rr.get("text"):
        raise R.FigureError("the result holds no required_recomputation (GP11)")
    for f in res["figures"]:
        if f["name"] == "apparent_direct_transfers_found" and "listing" in f:
            for e in f["listing"]:
                if e.get("target_class") == "another_function_body" and not (
                        isinstance(e.get("target_in_own_range"), bool) and isinstance(e.get("target_instruction_start"), dict)
                        and set(e["target_instruction_start"]) == set(e["reasons"]["target_function"])):
                    raise R.FigureError(f"{e['id']}: a transfer into another function's body without the two facts of GP10")
    if res.get("m2b") != M2B: raise R.FigureError("m2b is not the ruled set of associations (GP7)")
    if "side_table" in res or "jumping_functions" in res:
        raise R.FigureError("the result holds a jumping function of option (a) of r90 (GP7)")
    if "figures_open" in res: raise R.FigureError("the result holds figures_open (M8)")
    for f in res["figures"]:
        if f["name"] == "inter-range_byte_intervals_scanned" and "listing" in f: check_gap_figure(f, INTERVAL_REASONS)
        if f["name"] == "apparent_direct_transfers_found" and "listing" in f: check_gap_figure(f, TRANSFER_REASONS)


def row_elements(sw_mode, byid, what):
    """GP6: the row records of a mode as apparent-transfer elements: each one listed, class own_function_body, the same
    target; the element takes the listed element's functions."""
    out = []
    for f in sorted(sw_mode["records"], key=lambda x: int(x, 16)):
        for r in sw_mode["records"][f]:
            eid = f"{int(f, 16):#x}@{r['source_address']:#x}"; e = byid.get(eid)
            if e is None or e["target_class"] != "own_function_body" or e["target"] != r["address"]:
                raise R.FigureError(f"{what}: row {eid} is no listed own-function transfer with its target (GP6)")
            out.append(({"id": eid, "functions": e["functions"], "selector": None}, r))
    return out


def sweep_figures(sw, multi, intervals, bar, deps, listed=None):
    """listed (M8, GP1-GP6): {"intervals": [elements], "found": {mode: [elements]}} from list_sweep; without it the
    counted figures take the old path (exact, or open with a barred multi-range function) and the rows their own function."""
    B = bar.addresses; fe = lambda f: {"id": f"{f:#x}", "functions": [f], "selector": None}
    barred_multi = sorted(f for f in multi if f in B)
    basis = "every element lies between two ranges of its own function; no barred function has a multi-range body"
    figs = [R.figure("functions_with_multi_range_bodies", "function_structural", [fe(f) for f in sorted(multi)], bar, deps)]
    if listed is not None:                                                    # M8, GP2
        if len(listed["intervals"]) != intervals: raise R.FigureError(f"inter-range intervals: {len(listed['intervals'])} listed, the script counts {intervals} (M8)")
        f = R.figure("inter-range_byte_intervals_scanned", "code_location", listed["intervals"], bar, deps)
        f.update(reason_block(listed["intervals"], B, INTERVAL_REASONS), listing=listing(listed["intervals"]))
        figs.append(f)
    else:
        x = counted("inter-range_byte_intervals_scanned", intervals, barred_multi, basis)
        if x: figs.append(x)
    for mode, m in sorted(sw["modes"].items()):
        add = lambda f: figs.append(dict(f, mode=mode))
        if listed is not None:                                                # M8, GP3-GP6
            lf = listed["found"][mode]
            if len(lf) != m["apparent_direct_transfers_found"]:
                raise R.FigureError(f"{mode} apparent_direct_transfers_found: {len(lf)} listed, the script counts {m['apparent_direct_transfers_found']} (M8)")
            f = R.figure("apparent_direct_transfers_found", "code_location", lf, bar, deps)
            f.update(reason_block(lf, B, TRANSFER_REASONS), target_class=class_cells(lf, B), listing=listing(lf))
            add(f)
            rows = row_elements(m, {e["id"]: e for e in lf}, mode)
            fbarred = set(f["barred"])
        else:
            x = counted("apparent_direct_transfers_found", m["apparent_direct_transfers_found"], barred_multi, basis, mode=mode)
            if x: add(x)
            rows = [({"id": f"{fh}@{r['source_address']:#x}", "functions": [int(fh, 16)], "selector": None}, r)
                    for fh in sorted(m["records"], key=lambda x: int(x, 16)) for r in m["records"][fh]]
            fbarred = None
        rel = {"apparent_transfers_into_same_function_nonentry": [e for e, r in rows],
               "sources_already_present_in_out_of_body_export": [e for e, r in rows if r["in_export"]],
               "sources_not_present_in_out_of_body_export": [e for e, r in rows if not r["in_export"]]}
        for k in ROW_FIGURES: add(R.figure(k, "code_location", rel[k], bar, deps))
        add(R.figure("affected_functions", "function_structural", [fe(int(f, 16)) for f in sorted(m["records"], key=lambda x: int(x, 16))], bar, deps))
        add(R.figure("affected_passing_summary_functions", "function_level_derived", [fe(int(f, 16)) for f in m["passing"]], bar, deps))
        for k in ROW_FIGURES + ("affected_functions", "affected_passing_summary_functions"):
            f = next(x for x in figs if x["name"] == k and x.get("mode") == mode)
            if f["raw"] != m[k]: raise R.FigureError(f"{mode} {k}: {f['raw']} elements, the script counts {m[k]}")
            if fbarred is not None and k in ROW_FIGURES and f["barred"] != [e["id"] for e in rel[k] if e["id"] in fbarred]:
                raise R.FigureError(f"{mode} {k}: barred differently from the listed element (GP6)")
    return figs


def appendix_sources(sw_lin, byid):
    """GP6: the not-present linear sources as apparent-transfer elements of the linear mode"""
    return [e for e, r in row_elements(sw_lin, byid, "appendix") if not r["in_export"]]


def run_elements(runs, sources, pred):
    """GP6: an appendix run takes the functions of its member sources (barred when one member is); selector = the run's function"""
    by_f = collections.defaultdict(list)
    for k, v in runs.items(): by_f[int(v["function"], 16)].append((v["run_start"], v["run_end"], k))
    for f in by_f: by_f[f].sort()
    members = collections.defaultdict(set); count = collections.Counter()
    for e in sources:
        fh, a = e["id"].split("@"); f, a = int(fh, 16), int(a, 16)
        lst = by_f.get(f, []); k = bisect.bisect_right([x[0] for x in lst], a) - 1
        if k < 0 or not (lst[k][0] <= a <= lst[k][1]): raise R.FigureError(f"source {e['id']} lies in no appendix run (GP6)")
        members[lst[k][2]] |= set(e["functions"]); count[lst[k][2]] += 1
    out = []
    for k, v in sorted(runs.items(), key=lambda kv: (int(kv[0][0], 16), kv[0][1])):
        if not pred(v): continue
        if count[k] != v["sources"]: raise R.FigureError(f"run {v['function']}@{v['run_start']:#x}: {count[k]} member sources, the script counts {v['sources']} (GP6)")
        out.append({"id": f"{v['function']}@{v['run_start']:#x}", "functions": sorted(members[k]), "selector": int(v["function"], 16)})
    return out


def main():
    ap = argparse.ArgumentParser(); RR.common_args(ap); ap.add_argument("--oob", required=True); ap.add_argument("--summary-dump", required=True)
    ap.add_argument("--tool-links", required=True); ap.add_argument("--tool-links-sha256", required=True); a = ap.parse_args()
    fl, body, formal, bar, deps, ins = RR.prepare(a)
    if sha(a.tool_links) != a.tool_links_sha256.lower(): raise R.FigureError("the tool link file is not the pinned one (GP1)")
    tlk = json.load(open(a.tool_links, encoding="utf-8"))
    if tlk.get("side") != "tool" or tlk.get("function_list_sha256") != ins["function_list_sha256"]:
        raise R.FigureError("the tool link file is not the tool side of this function list (GP1)")
    jidx = jumping_index(tlk["rows"]); del tlk
    owners = Owners(body); defs = definitions(); recomp = required_recomputation()
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    sw_rows = os.path.join(a.out_dir, f"r4_gap_sweep_rows_{utc}.json"); ap_rows = os.path.join(a.out_dir, f"r4_gap_appendix_rows_{utc}.json")
    ns1, run1 = RR.run_original(SWEEP, SWEEP_PIN, [
        ('FL = DD + r"\\function_list_20261113T040230Z.json"', f"FL = {a.function_list!r}"),
        ('OOB = DD + r"\\r137_oob_starts_20261114T005152Z.json"', f"OOB = {a.oob!r}"),
        ('SUMF = NB + r"\\b2b_after.json"', f"SUMF = {a.summary_dump!r}")], [sw_rows])
    ns2, run2 = RR.run_original(APPX, APPX_PIN, [
        ('OOB = DD + r"\\r137_oob_starts_20261114T005152Z.json"', f"OOB = {a.oob!r}"),
        ('fl = json.load(open(DD + r"\\function_list_20261113T040230Z.json", encoding="utf-8"))', f"fl = json.load(open({a.function_list!r}, encoding=\"utf-8\"))")],
        [sw_rows, ap_rows])
    sw = json.load(open(sw_rows)); apx = json.load(open(ap_rows))
    listed = list_sweep(ns1, owners, jidx)
    figs = sweep_figures(sw, ns1["multi"], sw["inter-range_byte_intervals_scanned"], bar, deps, listed=listed)
    lin = sw["modes"]["LINEAR_FROM_INTERVAL_START"]
    srcs = appendix_sources(lin, {e["id"]: e for e in listed["found"]["LINEAR_FROM_INTERVAL_START"]})
    runs = ns2["runs"]
    rel = lambda pred: run_elements(runs, srcs, pred)
    figs += [dict(R.figure("not_present_sources_linear", "code_location", srcs, bar, deps), part="appendix"),
             dict(R.figure("not_present_runs_linear", "code_location", rel(lambda v: True), bar, deps), part="appendix"),
             dict(R.figure("padding_runs", "code_location", rel(lambda v: v["padding"]), bar, deps), part="appendix"),
             dict(R.figure("not_padding_runs", "code_location", rel(lambda v: not v["padding"]), bar, deps), part="appendix"),
             dict(R.figure("padding_runs_in_passing_functions", "location_by_summary", rel(lambda v: v["padding"] and v["passing_function"]), bar, deps), part="appendix"),
             dict(R.figure("not_padding_runs_in_passing_functions", "location_by_summary", rel(lambda v: (not v["padding"]) and v["passing_function"]), bar, deps), part="appendix")]
    for k in ("not_present_sources_linear", "not_present_runs_linear", "padding_runs", "not_padding_runs", "padding_runs_in_passing_functions", "not_padding_runs_in_passing_functions"):
        f = next(x for x in figs if x["name"] == k)
        if f["raw"] != apx[k]: raise R.FigureError(f"appendix {k}: {f['raw']} elements, the script counts {apx[k]}")
    res = {"artifact": "r4_gap", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "figures_module_sha256": sha(R.__file__),
           "inputs": dict(ins, oob_file_sha256=sha(a.oob), summary_dump=os.path.basename(a.summary_dump), summary_dump_sha256=sha(a.summary_dump),
                          tool_links=os.path.basename(a.tool_links), tool_links_sha256=sha(a.tool_links), runs=[run1, run2]),
           "rows_files": {os.path.basename(sw_rows): sha(sw_rows), os.path.basename(ap_rows): sha(ap_rows)},
           "m2b": M2B, "definitions": defs, "required_recomputation": recomp,
           "status": "KNOWN_LIMIT_MEASUREMENT_ONLY", "barred": R.bar_block(bar, body), "figures": figs}
    if OPEN: raise R.FigureError(f"figures left open: {[o['name'] for o in OPEN]} (M8)")
    check_gap_result(res)
    p = RR.write_result(a.out_dir, "r4_gap", utc, res)
    for f in figs: print(f"{f.get('mode', f.get('part', '')):28} {f['name']}: raw {f['raw']} barred {len(f['barred'])}" + (f" dependent {len(f['barred_dependent'])}" if "barred_dependent" in f else "") + f" credited {f['credited']}")
    for f in figs:
        if "barred_by_reason_set" in f: print(f"{f.get('mode', ''):28} {f['name']} reason sets: " + ", ".join(f"{k} {v['count']}" for k, v in f["barred_by_reason_set"].items()))
    print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
