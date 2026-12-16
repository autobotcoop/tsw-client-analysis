"""READ_ONLY: the R4 figure kinds of the Rev 1.37 validation, shared by every R4 measurement script (step (5) of
HISTORY.md line 970's NEXT, part 5b). Expected outcomes: tools/ghidra/bar_expected.json TABLE O (M1, M2, M3, M5) and
TABLE r76-r80 / r81-r85 (M7a-M7e, M7g, M7h', M7i, M7j), Fable's case texts, verbatim there. This module computes no
measurement of its own: a script gives it the elements of a figure, and it splits them.

    import r4_figures as R
    bar  = R.load_bar(bar_list_path, function_list_path, formal_names)                 M1: required, through r137_bar
    blk  = R.bar_block(bar, population_entries)                                         M1: the result's `barred`
    deps = R.load_dependents(path, required_sha256, function_list_sha256,
                             function_list_file_sha256, bar.sha256)                     M7c
    fig  = R.figure(name, kind, elements, bar, deps)                                    M2, M3, M7b, M7d, M7h', M7i
    R.check_figures(result)                                                             M7a (and the arithmetic)

An element is {"id": <text>, "functions": [entry ints the script's row records for it], "selector": <entry int or
None>}: for a function element `functions` = [its entry]; for a place, every function the row associates with it (M2);
`selector` = the function whose summary result selected the place (`location_by_summary` only).

Kinds (HISTORY.md line 265 (iii) (c5), line 970 (c13)):
  function_level_derived  raw, barred, barred_dependent, credited = raw - barred - barred_dependent        (M7b)
  code_location           raw, barred, credited = raw - barred; no barred_dependent                        (M3, M7d)
  function_structural     raw, barred, credited = raw - barred, dependent_functions_not_subtracted          (M7h')
  location_by_summary     raw, barred, barred_dependent (selector in the dependents), credited             (M7i)
`barred` and `barred_dependent` are lists of element ids; an element is in one list at most (barred first).
FIGURE_KINDS holds the kinds the casts name for the R4 figures (step5a_inventory.json 2147d5f7, `figure_map`, cast
rows only); a figure named there with another kind stops."""
import os, json, hashlib
import r137_bar

KINDS = ("function_level_derived", "code_location", "function_structural", "location_by_summary")
FIGURE_KINDS = {
    "functions with a referenced unreached instruction": "function_level_derived",
    "functions_with_multi_range_bodies": "function_structural",
    "inter-range_byte_intervals_scanned": "code_location",
    "apparent_direct_transfers_found": "code_location",
    "apparent_transfers_into_same_function_nonentry": "code_location",
    "affected_functions": "function_structural",
    "affected_passing_summary_functions": "function_level_derived",
    "sources_already_present_in_out_of_body_export": "code_location",
    "sources_not_present_in_out_of_body_export": "code_location",
    "not_present_sources_linear": "code_location",
    "not_present_runs_linear": "code_location",
    "padding_runs": "code_location",
    "not_padding_runs": "code_location",
    "padding_runs_in_passing_functions": "location_by_summary",
    "not_padding_runs_in_passing_functions": "location_by_summary",
    # M9 (step 7b; cast (c20), HISTORY.md line 1002 (iii) and (vi)): code places the tool or the verifier finds while forming
    # a function's summary; the selecting function is the function the place lies in
    "bounded derived ESP-write sites": "location_by_summary",
    "join sites": "location_by_summary",
    "verifier: d_mov_esp_r_without_token": "location_by_summary",
    # M9' (step 7d; HISTORY.md line 1048 (iv); cast (c20), r82 (ii), r77): the B-5 figures M8 listed
    "verifier: d_ebp_restores_without_proven_frame": "location_by_summary",
    "verifier: d_of_these_with_a_MERGE_entry": "location_by_summary",
    "verifier: d_identity_noops_reached": "location_by_summary",
    "verifier: d_identity_noops_decoded_all": "code_location",
}
FIGURE_KIND_PREFIXES = {"referenced unreached addresses: ": "location_by_summary",   # M9: the per-kind referenced addresses of M1
                        "ESP-write row: ": "location_by_summary",                     # M9' (step 7d)
                        "verifier: d_mov_lea_xchg_esp_writes_reached: ": "location_by_summary",
                        "closure: ": "function_level_derived",
                        "closure instruction level: ": "function_level_derived"}


def cast_kind(name):
    """the cast kind of a figure name (FIGURE_KINDS, then FIGURE_KIND_PREFIXES), or None"""
    if name in FIGURE_KINDS: return FIGURE_KINDS[name]
    return next((k for p, k in FIGURE_KIND_PREFIXES.items() if name.startswith(p)), None)
DEP_ARTIFACT = "r137_dependents"


class FigureError(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] R4 figures: {msg}"); self.msg = msg


sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"


def load_bar(path, function_list_path, formal_names, required_sha256=None):
    """M1: the bar list is required and is read through the loader (no default, no empty list)."""
    if not path: raise FigureError("no --bar-list given (M1)")
    return r137_bar.load(path, function_list_path, formal_names, required_sha256)


def bar_block(bar, population_entries):
    """M1: file, SHA-256 and every entry with status, reason and whether it occurs in the population."""
    pop = set(population_entries)
    return {"file": os.path.basename(bar.path), "sha256": bar.sha256,
            "entries": [{"entry": hx(e), "input_status": s, "reason": r, "in_population": e in pop} for e, s, r in bar.entries]}


def load_dependents(path, required_sha256, function_list_sha256, function_list_file_sha256, bar_sha256):
    """M7c: the dependents record given on the command line, pinned by SHA-256; its function-list hashes (content and
    file) and its bar-list hash must equal the measurement's own. No record -> STOP (never read as an empty set)."""
    if not path: raise FigureError("no dependents record given (M7c)")
    if not required_sha256: raise FigureError("the dependents record is not pinned by SHA-256 (M7c)")
    h = sha(path)
    if h != required_sha256.lower(): raise FigureError(f"dependents record SHA-256 {h} differs from the pinned {required_sha256} (M7c)")
    d = json.load(open(path, encoding="utf-8"))
    if d.get("artifact") != DEP_ARTIFACT: raise FigureError(f"not a dependents record (artifact {d.get('artifact')!r})")
    for k, want in (("function_list_sha256", function_list_sha256), ("function_list_file_sha256", function_list_file_sha256),
                    ("bar_list_sha256", bar_sha256)):
        if not want or d.get(k) != want: raise FigureError(f"dependents record {k} {d.get(k)} differs from the measurement's {want} (M7c)")
    deps = d.get("dependents")
    if not isinstance(deps, list): raise FigureError("dependents record without a `dependents` list")
    return frozenset(int(x["entry"], 16) for x in deps)


def figure(name, kind, elements, bar, dependents):
    """The figure `name` of `kind` over `elements` (see the module text), with the bar list and the dependents set."""
    if kind not in KINDS: raise FigureError(f"{name}: figure kind {kind!r} is not one of {KINDS} (M7a)")
    if cast_kind(name) is not None and cast_kind(name) != kind:
        raise FigureError(f"{name}: kind {kind} differs from the cast kind {cast_kind(name)} (M9)")
    if kind in ("function_level_derived", "location_by_summary") and dependents is None:
        raise FigureError(f"{name}: a {kind} figure needs a dependents record (M7c)")
    B = bar.addresses; D = dependents or frozenset()
    ids = [e["id"] for e in elements]
    if len(set(ids)) != len(ids): raise FigureError(f"{name}: an element id occurs twice")
    barred = [e["id"] for e in elements if any(f in B for f in e["functions"])]
    bset = set(barred)
    out = {"name": name, "figure_kind": kind, "raw": len(elements), "barred": barred}
    if kind == "function_level_derived":
        dep = [e["id"] for e in elements if e["id"] not in bset and any(f in D for f in e["functions"])]
        out.update(barred_dependent=dep, credited=len(elements) - len(barred) - len(dep))
    elif kind == "location_by_summary":
        dep = [e["id"] for e in elements if e["id"] not in bset and e.get("selector") is not None and e["selector"] in D]
        out.update(barred_dependent=dep, credited=len(elements) - len(barred) - len(dep))
    elif kind == "function_structural":
        dns = [e["id"] for e in elements if e["id"] not in bset and any(f in D for f in e["functions"])]
        out.update(credited=len(elements) - len(barred), dependent_functions_not_subtracted=dns)
    else:
        out.update(credited=len(elements) - len(barred))
    return out


def figure_from_count(name, raw, barred_ids, basis):
    """A code_location figure whose elements a script counts but does not list: `raw` is the script's own count and
    `barred_ids` the barred elements, which the caller must attribute exactly (stated in `basis`); M3 / M7d."""
    if cast_kind(name) is not None and cast_kind(name) != "code_location":
        raise FigureError(f"{name}: kind code_location differs from the cast kind {cast_kind(name)} (M9)")
    if not isinstance(raw, int) or raw < len(barred_ids): raise FigureError(f"{name}: raw {raw} smaller than the barred list")
    return {"name": name, "figure_kind": "code_location", "raw": raw, "barred": list(barred_ids), "credited": raw - len(barred_ids),
            "elements_listed": False, "attribution_basis": basis}


def check_figures(result):
    """M7a and the arithmetic of every figure of a result's `figures` list; raises FigureError on the first breach."""
    figs = result.get("figures")
    if not isinstance(figs, list) or not figs: raise FigureError("the result holds no `figures` list")
    for f in figs:
        n = f.get("name"); k = f.get("figure_kind")
        if k not in KINDS: raise FigureError(f"{n}: figure without a valid figure_kind (M7a)")
        b = f.get("barred"); raw = f.get("raw"); cr = f.get("credited")
        if not isinstance(b, list) or not isinstance(raw, int) or not isinstance(cr, int): raise FigureError(f"{n}: raw / barred / credited missing")
        if k in ("function_level_derived", "location_by_summary"):
            d = f.get("barred_dependent")
            if not isinstance(d, list): raise FigureError(f"{n}: {k} without barred_dependent (M7b / M7i)")
            if set(b) & set(d): raise FigureError(f"{n}: an element in both lists (M7b / M7i)")
            if cr != raw - len(b) - len(d): raise FigureError(f"{n}: credited != raw - barred - barred_dependent")
        else:
            if "barred_dependent" in f: raise FigureError(f"{n}: a {k} figure holds barred_dependent (M7d / M7h')")
            if cr != raw - len(b): raise FigureError(f"{n}: credited != raw - barred")
            if k == "function_structural" and not isinstance(f.get("dependent_functions_not_subtracted"), list):
                raise FigureError(f"{n}: function_structural without dependent_functions_not_subtracted (M7h')")
    return len(figs)
