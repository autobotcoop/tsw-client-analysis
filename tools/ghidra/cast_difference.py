"""READ_ONLY: the cast-difference record (remark F; rules r88 (a), r89 (b), r92 (a), r93 (c); cases CD1, CD1', CD2-CD4 of
HISTORY.md line 1049, CD5-CD11 of line 1079, CD12-CD15 and DG6 of line 1080, tools/ghidra/bar_expected.json). One row per
cast (c11), (c16)-(c20), (c22)-(c40) (25 rows; none for (c21)); formed from stored results only; never overwritten.

Inputs (CD5), each by path with its SHA-256 on the command line (STOP unless the file has it): the approved dependents
record (required); the diagnostic record of r137_override_diagnostic.py (DG6, the row of (c18)); the check-4 dump, the
check-4 credit record and the draw record (the row of (c17), CD16-CD18 of HISTORY.md line 1089: the dump's own `walk` and
`roots_from_draw`, imported, from the dump's stored roots bound to the draw record; `credit_rows` from the credit record's
`rows` and review-sample members); the results of r4_reloc.py, r4_m1.py, r4_b5.py and r4_gap.py; the dispositions
file. Every input that names a function-list hash or a bar-list hash names those of the dependents record, else STOP. An
input not given -> every row that needs it carries `cannot_be_formed`, direction softer, disposition open (CD5).
Rows (CD6, CD15): 16 without a figure (empty figures and lists, `no_figure_basis`); 9 with one:
  function populations (CD7, r89 (b)): (c11) the out-of-barred fall-through at an entry only; (c17) the functions held
    only through a fall-through join; (c18) the difference of the approved and the diagnostic dependents record (DG6,
    CD3: `report_lines`, `report_lines_r92`, `diagnostic_override_typed_difference`); an element softer when credited as
    built and not the other way or dependent the other way and not as built; harder in the reverse case;
  known-limit figures (CD12, CD13, r93 (c)): (c19) the reloc rows seen by one link file only; (c20) the barred_dependent
    part of the M9 / M9' figures of r4_m1 and r4_b5; (c25) the block of RL19 (`elements_c25`); (c32)-(c34) the reason sets
    of the gap result (CD10); a row with an element: direction REVIEW_REQUIRED, reason KNOWN_LIMIT_CREDIT_STATUS_DIFFERENCE,
    `approved_result`, `alternative_result`, `element_status`.
Dispositions (CD14): an entry is taken only for its own list hash; for (c18) the ruling on r88 only for the historical
difference. `check3_pass_blocked_by_cast` when a row that needs a disposition holds `open`; `returned_to_reviewer`.
The record is formed at (9) and again at (10) (`--run 10`: no `cannot_be_formed` allowed, CD11).
The key of the table-shaped sub-count of r4_reloc.py is read nowhere here (RL17, CD9): (c24) and (c25) read only the
marked block `cast_c24_c25`, and every row and printed line with a number of that block holds the mark.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\cast_difference.py --dependents <rec> <sha> [--diagnostic <rec> <sha>]
        [--dump <dump> <sha> --credit <credit> <sha> --draw <draw> <sha>] [--reloc <res> <sha>] [--m1 <res> <sha>] [--b5 <res> <sha>] [--gap <res> <sha>]
        [--dispositions <file> <sha>] --run 9|10 [--out-dir C:\\TSW_Analysis\\descriptions]
Writes <out-dir>\\cast_difference_<UTC>.json."""
import os, re, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
R88 = r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_r88_remark_F_condition_rulings_20261116.txt"; R88_PIN = "c5cc2657"; R88_LINES = (81, 83, 85)
R92 = r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_r92_cast_difference_record_rulings_20261116.txt"; R92_PIN = "552aaa18"; R92_LINES = (81, 83)
TABLE_MARK = "TABLE_SHAPED_NOT_VALIDATED"
HISTORICAL_ENTRY = 0x9013a0
CASTS = ["(c11)"] + [f"(c{n})" for n in range(16, 21)] + [f"(c{n})" for n in range(22, 41)]
NO_FIGURE = {"(c16)": "the order of the steps; selects no element",
             "(c22)": "the export and the draw stop without the freeze record; selects no element",
             "(c23)": "which classes are reported; every class is shown",
             "(c24)": "how the table-shaped sub-count is matched; no row is barred through the matcher (RL19)",
             "(c26)": "the two variants of the cost script; the cost is their difference and is the figure itself",
             "(c27)": 'what "no objection" covers; a citation rule', "(c28)": "the historical label; a citation rule",
             "(c29)": "the attention of the reviewer to (c18); see that row", "(c30)": "the direction rule of this record",
             "(c31)": "the fields of this record", "(c35)": "the mark beside the other sub-class; changes no number",
             "(c36)": "the rows of the diagnostic link file; no credited figure, draw or name uses them",
             "(c37)": "the form of the diagnostic record; selects no element",
             "(c38)": "what is returned for the row of (c18), and the report lines; see that row",
             "(c39)": "which rows take the rule of r93 (c); changes the direction field of the row of (c20) and no element",
             "(c40)": "the fields of a known-limit row and the binding of a disposition; selects no element"}
SEE_ROW = {"(c29)": "(c18)", "(c38)": "(c18)"}
FUNCTION_ROWS = ("(c11)", "(c17)", "(c18)")
KNOWN_LIMIT_ROWS = ("(c19)", "(c20)", "(c25)", "(c32)", "(c33)", "(c34)")
NEEDS = {"(c11)": ["dependents"], "(c17)": ["dump", "credit", "draw"], "(c18)": ["dependents", "diagnostic"], "(c19)": ["reloc"],
         "(c20)": ["m1", "b5"], "(c24)": ["reloc"], "(c25)": ["reloc"], "(c32)": ["gap"], "(c33)": ["gap"], "(c34)": ["gap"]}
INPUTS = ("dependents", "diagnostic", "dump", "credit", "draw", "reloc", "m1", "b5", "gap", "dispositions")
DUMP_KEYS = ("draw", "input_sha256", "roots", "entries", "functions", "fall_through_joins", "bar_list", "barred_bodies")
M9_NAMES = {"bounded derived ESP-write sites", "join sites", "verifier: d_mov_esp_r_without_token", "verifier: d_ebp_restores_without_proven_frame",
            "verifier: d_of_these_with_a_MERGE_entry", "verifier: d_identity_noops_reached"}
M9_PREFIXES = ("referenced unreached addresses: ", "ESP-write row: ", "verifier: d_mov_lea_xchg_esp_writes_reached: ")
RUN_FIGURES = ("not_present_runs_linear", "padding_runs", "not_padding_runs", "padding_runs_in_passing_functions", "not_padding_runs_in_passing_functions")
GAP_ROW_FIGURES = ("apparent_transfers_into_same_function_nonentry", "sources_already_present_in_out_of_body_export", "sources_not_present_in_out_of_body_export")
KL_REASON = "KNOWN_LIMIT_CREDIT_STATUS_DIFFERENCE"
STATUSES = ("absent", "barred", "barred_dependent", "credited")
ROW_FIELDS = ("cast_identifier", "figures", "raw_figure", "alternative_cast_figure", "credited_difference", "direction", "direction_basis",
              "affected_elements", "affected_elements_sha256", "affected_entry_list", "affected_entry_list_sha256",
              "reviewer_disposition_required", "reviewer_disposition", "explicit_sop_rule_check")
KL_FIELDS = ("reason", "approved_result", "alternative_result", "element_status", "element_status_sha256")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
lines_sha = lambda ls: hashlib.sha256("\n".join(ls).encode("utf-8")).hexdigest()
hx = lambda a: f"{a:#x}"
first_hex = lambda s: int(re.search(r"0x[0-9a-fA-F]+", s).group(0), 16)


class CastStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] cast difference: {msg}"); self.msg = msg


def cut(path, pin, lines):
    h = sha(path)
    if not h.startswith(pin): raise CastStop(f"{os.path.basename(path)} is {h[:8]}, not the pinned {pin}")
    t = open(path, encoding="utf-8").read().split("\n")
    return {"file": os.path.basename(path), "sha256": h, "lines": list(lines), "text": [t[n - 1] for n in lines]}


def load_inputs(given):
    """CD5: {name: (path, sha256)} -> {name: data}; each file must have its SHA-256; the hash bindings checked"""
    data = {}
    for name, (p, want) in given.items():
        if not os.path.isfile(p): raise CastStop(f"input {name}: {p} does not exist (CD5)")
        if sha(p) != want.lower(): raise CastStop(f"input {name}: {os.path.basename(p)} does not have the SHA-256 given (CD5)")
        data[name] = json.load(open(p, encoding="utf-8"))
    dep = data["dependents"]
    if dep.get("artifact") != "r137_dependents": raise CastStop("the dependents record is no record of the artifact r137_dependents (CD5)")
    ref = {"function_list_sha256": dep.get("function_list_sha256"), "bar_list_sha256": dep.get("bar_list_sha256")}
    for name, d in data.items():
        if name == "dependents": continue
        for blk in (d, d.get("inputs") if isinstance(d.get("inputs"), dict) else {}):
            for k, v in ref.items():
                if k in blk and blk[k] != v: raise CastStop(f"input {name} names another {k} than the dependents record (CD5)")
    return data


def element_key(fig, mode, eid):
    return (fig, mode or "-", tuple(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", eid)), eid)


def base_row(cid):
    return {"cast_identifier": cid, "figures": [], "raw_figure": {}, "alternative_cast_figure": {}, "credited_difference": {},
            "direction": "none", "direction_basis": "", "affected_elements": [], "affected_elements_sha256": lines_sha([]),
            "affected_entry_list": [], "affected_entry_list_sha256": lines_sha([]), "reviewer_disposition_required": False,
            "reviewer_disposition": "not required", "explicit_sop_rule_check": "stated by Fable in the final report"}


def no_figure_row(cid):
    r = dict(base_row(cid), direction_basis="no figure", no_figure_basis=NO_FIGURE[cid])
    if cid in SEE_ROW: r["see_row"] = SEE_ROW[cid]
    return r


def cannot_row(cid, missing):
    return dict(base_row(cid), direction="softer", direction_basis="cannot be formed: counted as softer by cast (c30) (CD5)",
                cannot_be_formed=missing, reviewer_disposition_required=True, reviewer_disposition="open")


def finish_lists(row, elements):
    """affected_elements and affected_entry_list with their SHA-256 (CD7)"""
    els = sorted(elements, key=lambda e: element_key(e["figure"], e["mode"], e["id"]))
    row["affected_elements"] = [f"{e['figure']};{e['mode'] or '-'};{e['id']}" for e in els]
    row["affected_elements_sha256"] = lines_sha(row["affected_elements"])
    ents = sorted({f for e in els for f in e["functions"]})
    row["affected_entry_list"] = [hx(f) for f in ents]; row["affected_entry_list_sha256"] = lines_sha(row["affected_entry_list"])
    return els


# ---------------------------------------------------------------- function populations (CD7, CD8, DG6)

def function_row(cid, elements, figures, basis):
    row = base_row(cid); finish_lists(row, elements)
    row["figures"] = figures
    for f in figures:
        k = f"{f['name']};{f.get('mode') or '-'}"
        row["raw_figure"][k] = f["parts_as_built"]; row["alternative_cast_figure"][k] = f["parts_other_way"]
        row["credited_difference"][k] = f["difference"]
    row["element_directions"] = [{"element": f"{e['figure']};{e['mode'] or '-'};{e['id']}", "direction": e["direction"]}
                                 for e in sorted(elements, key=lambda e: element_key(e["figure"], e["mode"], e["id"]))]
    dirs = {e["direction"] for e in elements}
    row["direction"] = "none" if not dirs else "softer" if "softer" in dirs else "harder"
    row["direction_basis"] = basis
    row["reviewer_disposition_required"] = row["direction"] == "softer"
    row["reviewer_disposition"] = "open" if row["reviewer_disposition_required"] else "not required"
    return row


def row_c11(dep):
    ents = [int(x, 16) for x in dep.get("dependent_by_out_of_barred_fall_through_at_entry_only", [])]
    grp = {int(d["entry"], 16): d["group"] for d in dep["dependents"]}
    els = [{"figure": "dependents", "mode": grp.get(e, "with_record"), "id": hx(e), "functions": [e], "direction": "harder"} for e in ents]
    figs = []
    for g in ("with_record", "named"):
        n = dep["counts"][g]["total"]; k = sum(1 for e in els if e["mode"] == g)
        figs.append({"name": "dependents", "mode": g, "population": "barred_dependent", "parts_as_built": {"barred_dependent": n},
                     "parts_other_way": {"barred_dependent": n - k}, "difference": {"barred_dependent": k}})
    return function_row("(c11)", els, figs, "function population (r89 (b), CD7): dependent as built, not the other way")


def row_c18(dep, diag, dispositions, depsha):
    """DG6, CD3: the difference formed again from the two records and held to the stored one"""
    if diag.get("artifact") != "override_typed_diagnostic": raise CastStop("the diagnostic input is no override_typed_diagnostic record (DG6)")
    if diag.get("inputs", {}).get("approved_dependents_record_sha256") != depsha:
        raise CastStop("the diagnostic record names another approved dependents record (DG6)")
    g = diag["diagnostic_dependents_record"]
    for k in ("function_list_sha256", "bar_list_sha256", "tool_links_sha256"):                       # CD8
        if g.get(k) != dep.get(k): raise CastStop(f"the two dependents records name another {k} (CD8)")
    if g.get("ghidra_links_sha256") == dep.get("ghidra_links_sha256"): raise CastStop("the two dependents records do not differ in the Ghidra link file (CD8)")
    a = {d["entry"]: d for d in dep["dependents"]}; b = {d["entry"]: d for d in g["dependents"]}
    diff = []
    for e in sorted(set(a) ^ set(b), key=lambda x: int(x, 16)):
        d, held = (b[e], "diagnostic") if e in b else (a[e], "approved")
        diff.append({"entry": e, "held_by": held, "class": d["class"], "group": d["group"], "barred": d["barred"]})
    if diff != diag["difference"]: raise CastStop("the difference formed again differs from the stored difference (DG6)")
    count = dep["total"] - g["total"]
    historical = len(diff) == 1 and int(diff[0]["entry"], 16) == HISTORICAL_ENTRY and diff[0]["held_by"] == "diagnostic"
    els = [{"figure": "dependents", "mode": "-", "id": d["entry"], "functions": [int(d["entry"], 16)],
            "direction": "softer" if d["held_by"] == "diagnostic" else "harder"} for d in diff]
    figs = [{"name": "dependents", "mode": "-", "population": "barred_dependent", "parts_as_built": {"barred_dependent": dep["total"]},
             "parts_other_way": {"barred_dependent": g["total"]}, "difference": {"barred_dependent": count}}]
    row = function_row("(c18)", els, figs, "function population (r89 (b), CD7, DG6): dependent in the diagnostic record only is softer")
    rl = cut(R88, R88_PIN, R88_LINES)
    rl["text"] = rl["text"][:2] + [rl["text"][2].replace("-1 function", f"{count} function")]
    row.update(report_lines=rl, report_lines_r92=cut(R92, R92_PIN, R92_LINES), historical=historical,
               diagnostic_override_typed_difference={"count": count, "entries": [d["entry"] for d in diff]},
               reviewer_disposition_required=True, reviewer_disposition="open")
    return row


def row_c17(dump, credit, draw, shas):
    """CD16-CD18 (HISTORY.md line 1089): the functions the check-4 dump holds only through a fall-through join. The walk and
    the roots are the dump module's own (`walk`, `roots_from_draw`, imported); the walk starts from the dump's stored roots,
    which must be the roots of the draw record the dump and the credit record are bound to."""
    import r137_verify_dump as VD
    if "roots_file" in dump or any(k not in dump for k in DUMP_KEYS) or dump.get("closure_complete") is not True:
        raise CastStop("the check-4 dump is not one written from a draw with the bar list and a complete closure (CD16)")
    if not (shas["draw"] == dump["input_sha256"] == credit.get("draw_sha256")): raise CastStop("the draw record is not the one of the dump and the credit record (CD16)")
    if shas["dump"] != credit.get("dump_sha256"): raise CastStop("the credit record is of another dump (CD16)")
    if dump["bar_list"].get("sha256") != credit.get("bar_list_sha256"): raise CastStop("the dump's bar list is not the credit record's (CD16)")
    roots = sorted(int(x, 16) for x in dump["roots"])
    if sorted(VD.roots_from_draw(draw)) != roots: raise CastStop("the dump's roots are not the roots of the draw record (CD16)")
    E = {int(k, 16) for k in dump["entries"]}; B = {int(k, 16) for k in dump["barred_bodies"]}
    fns = {int(k, 16): v for k, v in dump["functions"].items()}
    def dump_fn(e):
        if e not in fns: raise CastStop(f"the walk reaches {hx(e)}, which the dump's functions do not hold (CD17)")
        return fns[e]
    with_bar, rest, joins = VD.walk(roots, E, dump_fn, B)
    if set(with_bar) != set(fns) or rest or joins != dump["fall_through_joins"]:
        raise CastStop("the walk with the bar list does not give back the dump's functions, its joins or a complete closure (CD17)")
    without, _, _ = VD.walk(roots, E, dump_fn, None)
    elems = sorted(set(fns) - set(without))
    figure = "check-4 dump functions"
    els = [{"figure": figure, "mode": None, "id": hx(e), "functions": [e], "direction": "harder"} for e in elems]
    figs = [{"name": figure, "mode": None, "population": "barred_dependent", "parts_as_built": {"barred_dependent": len(fns)},
             "parts_other_way": {"barred_dependent": len(fns) - len(elems)}, "difference": {"barred_dependent": len(elems)}}]
    row = function_row("(c17)", els, figs, "function population (r89 (b), CD7): held through a fall-through join as built, not the other way")
    eset = {hx(e) for e in elems}
    order = lambda a, b: (int(a, 16), int(b, 16))
    rl = sorted(((r["drawn"], r["barred"], r["via"]) for r in credit.get("rows", []) if eset & set(r.get("path", []))), key=lambda t: order(t[0], t[1]))
    ml = sorted(((m["entry"], m["barred"], m["barred_dependency_path"]["via"]) for m in credit.get("review_sample", {}).get("members", [])
                 if "barred_dependency_path" in m and eset & set(m["barred_dependency_path"].get("path", []))), key=lambda t: order(t[0], t[1]))
    lines = [f"row;{a};{b};{v}" for a, b, v in rl] + [f"member;{a};{b};{v}" for a, b, v in ml]
    row.update(credit_rows=lines, credit_rows_sha256=lines_sha(lines))
    if joins and not elems: row["joins_without_element"] = joins
    return row


# ---------------------------------------------------------------- known-limit rows (CD12, CD13)

def parts_of(f):
    p = {"raw": f["raw"], "barred": len(f["barred"]) if isinstance(f["barred"], list) else f["barred"], "credited": f["credited"]}
    if "barred_dependent" in f: p["barred_dependent"] = len(f["barred_dependent"])
    return p


def kl_row(cid, figs, elements, extra=None):
    """figs {key (name, mode): parts as built}; elements: figure, mode, id, functions, built, other (statuses)"""
    row = base_row(cid); els = finish_lists(row, elements)
    appr, alt = {}, {}
    for (name, mode), parts in sorted(figs.items(), key=lambda kv: (kv[0][0], kv[0][1] or "-")):
        k = f"{name};{mode or '-'}"; o = dict(parts)
        for e in els:
            if (e["figure"], e["mode"]) != (name, mode): continue
            if e["built"] != "absent": o[e["built"]] -= 1; o["raw"] -= 1
            if e["other"] != "absent": o[e["other"]] = o.get(e["other"], 0) + 1; o["raw"] += 1
        appr[k], alt[k] = dict(parts), o
        row["figures"].append({"name": name, "mode": mode, "population": "known-limit figure", "parts_as_built": dict(parts),
                               "parts_other_way": o, "difference": {p: parts.get(p, 0) - o.get(p, 0) for p in sorted(set(parts) | set(o))}})
        row["raw_figure"][k] = parts["raw"]; row["alternative_cast_figure"][k] = o; row["credited_difference"][k] = parts["credited"] - o["credited"]
    row["approved_result"], row["alternative_result"] = appr, alt
    row["element_status"] = [f"{e['figure']};{e['mode'] or '-'};{e['id']};{e['built']};{e['other']}" for e in els]
    row["element_status_sha256"] = lines_sha(row["element_status"])
    if els:
        row.update(direction="REVIEW_REQUIRED", reason=KL_REASON, reviewer_disposition_required=True, reviewer_disposition="open",
                   direction_basis="r93 (c): a status difference in a known-limit figure")
    else:
        row.update(direction="none", reason="", direction_basis="r93 (c): no status difference")
    if extra: row.update(extra)
    return row


def row_c19(reloc):
    figs, els = {}, []
    for f in reloc["figures"]:
        figs[(f["name"], None)] = parts_of(f)
        for r in f["rows"]:
            if "transfer_seen_by" not in r: continue
            eid = r.get("slot") or r.get("instruction")
            fns = [int(x, 16) for x in r.get("target_functions", []) + r.get("holding_functions", [])] + ([int(r["function"], 16)] if "function" in r else [])
            els.append({"figure": f["name"], "mode": None, "id": eid, "functions": fns, "built": "barred" if r["barred"] else "credited", "other": "absent"})
    return kl_row("(c19)", figs, els)


def row_c20(m1, b5):
    figs, els = {}, []
    for res in (m1, b5):
        for f in res["figures"]:
            if f.get("figure_kind") != "location_by_summary": continue
            if not (f["name"] in M9_NAMES or f["name"].startswith(M9_PREFIXES)): raise CastStop(f"a location_by_summary figure M9 and M9' do not name: {f['name']} (CD8)")
            key = (f["name"], f.get("mode") or f.get("part")); figs[key] = parts_of(f)
            for eid in f["barred_dependent"]:
                els.append({"figure": f["name"], "mode": key[1], "id": eid, "functions": [first_hex(eid)], "built": "barred_dependent", "other": "credited"})
    return kl_row("(c20)", figs, els)


def reloc_block(reloc):
    sf = next(f for f in reloc["figures"] if f["name"] == "stored_relocated_nonentry")
    blk = sf.get("cast_c24_c25")
    if not isinstance(blk, dict) or blk.get("mark") != TABLE_MARK or blk.get("primary_formed_without_matcher") is not True:
        raise CastStop("the reloc result holds no marked block cast_c24_c25 with the check of RL19 (CD6, CD9)")
    return sf, blk


def row_c25(reloc):
    sf, blk = reloc_block(reloc)
    rows = {r["slot"]: r for r in sf["rows"]}
    els = [{"figure": sf["name"], "mode": None, "id": s, "functions": [int(x, 16) for x in rows[s]["target_functions"] + rows[s]["holding_functions"]],
            "built": "credited", "other": "barred"} for s in blk["elements_c25"]]
    if len(els) != blk["elements_c25_count"]: raise CastStop("the block of RL19 does not count its elements (CD9)")
    return kl_row("(c25)", {(sf["name"], None): parts_of(sf)}, els, {"mark": TABLE_MARK})


def gap_checks(gap):
    if "side_table" in gap or "jumping_functions" in gap or not gap.get("definitions"):
        raise CastStop("the gap result holds a side_table or lacks definitions (CD10)")


def only_reason(fig, reason):
    return list(fig["barred_by_reason_set"].get(reason, {}).get("elements", []))


def gap_runs(gap, bar):
    """the appendix run elements barred while the run's own function is not (CD10)"""
    out = []
    for f in gap["figures"]:
        if f["name"] in RUN_FIGURES:
            for eid in f["barred"]:
                if first_hex(eid) not in bar:
                    out.append((f, eid))
    return out


def run_status(f, eid, deps):
    if f["figure_kind"] == "location_by_summary" and first_hex(eid) in deps: return "barred_dependent"
    return "credited"


def row_c32(gap):
    gap_checks(gap)
    iv = next(f for f in gap["figures"] if f["name"] == "inter-range_byte_intervals_scanned")
    els = [{"figure": iv["name"], "mode": None, "id": eid, "functions": [first_hex(eid)], "built": "barred", "other": "credited"}
           for eid in only_reason(iv, "qualifying_jumping_function")]
    return kl_row("(c32)", {(iv["name"], None): parts_of(iv)}, els)


def row_c33(gap, bar, deps):
    gap_checks(gap); figs, els = {}, []
    for fd in (f for f in gap["figures"] if f["name"] == "apparent_direct_transfers_found"):
        m = fd["mode"]; ids = set(only_reason(fd, "jumping_function_into_own_run")); figs[(fd["name"], m)] = parts_of(fd)
        els += [{"figure": fd["name"], "mode": m, "id": e, "functions": [first_hex(e)], "built": "barred", "other": "credited"} for e in sorted(ids)]
        for rf in gap["figures"]:
            if rf.get("mode") == m and rf["name"] in GAP_ROW_FIGURES or (m == "LINEAR_FROM_INTERVAL_START" and rf["name"] == "not_present_sources_linear"):
                hit = [e for e in rf["barred"] if e in ids]
                if hit: figs[(rf["name"], rf.get("mode") or rf.get("part"))] = parts_of(rf)
                els += [{"figure": rf["name"], "mode": rf.get("mode") or rf.get("part"), "id": e, "functions": [first_hex(e)], "built": "barred", "other": "credited"} for e in hit]
    for f, eid in gap_runs(gap, bar):
        figs[(f["name"], f.get("part"))] = parts_of(f)
        els.append({"figure": f["name"], "mode": f.get("part"), "id": eid, "functions": [first_hex(eid)], "built": "barred", "other": run_status(f, eid, deps)})
    return kl_row("(c33)", figs, els)


def row_c34(gap, bar, deps):
    gap_checks(gap); figs, els = {}, []
    for fd in (f for f in gap["figures"] if f["name"] == "apparent_direct_transfers_found"):
        m = fd["mode"]; ids = set(only_reason(fd, "target_function")); lst = {e["id"]: e for e in fd["listing"]}
        hit = []
        for eid in sorted(ids):
            e = lst[eid]
            if "target_instruction_start" not in e or "target_in_own_range" not in e: raise CastStop(f"{eid}: the two facts of GP10 are missing (CD10)")
            barred_t = [t for t in e["reasons"]["target_function"] if int(t, 16) in bar]
            no_start = any(e["target_instruction_start"].get(t) is False for t in barred_t)
            if all(e["target_instruction_start"].get(t) is False or e["target_in_own_range"] for t in barred_t) and barred_t:
                sub = [x for x, c in (("no_instruction_start", no_start), ("shared_range", e["target_in_own_range"])) if c]
                hit.append({"figure": fd["name"], "mode": m, "id": eid, "functions": [first_hex(eid)] + [int(t, 16) for t in barred_t],
                            "built": "barred", "other": "credited", "sub_reason": sub})
        figs[(fd["name"], m)] = parts_of(fd)
        els += hit
    for f, eid in gap_runs(gap, bar):
        figs[(f["name"], f.get("part"))] = parts_of(f)
        els.append({"figure": f["name"], "mode": f.get("part"), "id": eid, "functions": [first_hex(eid)], "built": "barred",
                    "other": run_status(f, eid, deps), "sub_reason": ["run_member"]})
    row = kl_row("(c34)", figs, els)
    row["sub_reasons"] = {f"{e['figure']};{e['mode'] or '-'};{e['id']}": e["sub_reason"] for e in els}
    return row


# ---------------------------------------------------------------- dispositions, record, check

def apply_dispositions(rows, disp):
    """CD14: an entry is taken only for its own list hash; for (c18) the ruling on r88 only for the historical difference"""
    not_matching = []
    entries = (disp or {}).get("entries", [])
    for r in rows:
        if not r["reviewer_disposition_required"] or r.get("cannot_be_formed"): continue
        mine = [e for e in entries if e.get("cast_identifier") == r["cast_identifier"]]
        took = None
        for e in mine:
            ok = e.get("affected_elements_sha256") == r["affected_elements_sha256"]
            if ok and r["cast_identifier"] == "(c18)" and str(e.get("sha256", "")).startswith(R88_PIN) and not r.get("historical"): ok = False
            if ok and took is None: took = {"ruling_file": e["ruling_file"], "sha256": e["sha256"], "line": e["line"], "affected_elements_sha256": e["affected_elements_sha256"]}
            elif not ok: not_matching.append(dict(e, reason="another list hash, or the ruling on r88 for a difference that is not the historical one"))
        r["reviewer_disposition"] = took or "open"
    return not_matching


def check_cd19(data, deps):
    """CD19 (HISTORY.md line 1095): for every location_by_summary figure read from the m1, b5 and gap results, the function
    taken from the id of each element of its barred_dependent list must be a dependent of the approved record; else STOP"""
    for name in ("m1", "b5", "gap"):
        for f in data.get(name, {}).get("figures", []):
            if f.get("figure_kind") != "location_by_summary": continue
            for eid in f.get("barred_dependent", []):
                if first_hex(eid) not in deps:
                    raise CastStop(f"{name} figure {f['name']}: the function of the barred_dependent id {eid} is no dependent of the approved record (CD19)")
    return True


def form_record(data, given, run, dispositions_sha=None):
    rows = []
    deps = {int(d["entry"], 16) for d in data["dependents"]["dependents"]}
    check_cd19(data, deps)
    bar = set()
    for k in ("gap", "reloc", "m1", "b5"):
        if k in data and isinstance(data[k].get("barred"), dict): bar |= {int(e["entry"], 16) for e in data[k]["barred"]["entries"]}
    for cid in CASTS:
        if cid in NO_FIGURE:
            row = no_figure_row(cid)
            if cid == "(c24)":
                if "reloc" not in data: row = cannot_row(cid, ["reloc"])
                else: reloc_block(data["reloc"]); row["mark"] = TABLE_MARK
            rows.append(row); continue
        missing = [n for n in NEEDS[cid] if n not in data]
        if missing: rows.append(cannot_row(cid, missing)); continue
        rows.append({"(c11)": lambda: row_c11(data["dependents"]),
                     "(c17)": lambda: row_c17(data["dump"], data["credit"], data["draw"], {n: given[n][1].lower() for n in ("dump", "draw")}),
                     "(c18)": lambda: row_c18(data["dependents"], data["diagnostic"], data.get("dispositions"), given["dependents"][1].lower()),
                     "(c19)": lambda: row_c19(data["reloc"]), "(c20)": lambda: row_c20(data["m1"], data["b5"]),
                     "(c25)": lambda: row_c25(data["reloc"]), "(c32)": lambda: row_c32(data["gap"]),
                     "(c33)": lambda: row_c33(data["gap"], bar, deps), "(c34)": lambda: row_c34(data["gap"], bar, deps)}[cid]())
    not_matching = apply_dispositions(rows, data.get("dispositions"))
    blocked = any(r["reviewer_disposition_required"] and r["reviewer_disposition"] == "open" for r in rows)
    returned = [{"cast_identifier": r["cast_identifier"], "elements": len(r["affected_elements"]), "affected_elements_sha256": r["affected_elements_sha256"],
                 "direction": r["direction"]} for r in rows if r["cast_identifier"] == "(c18)" or r["direction"] in ("REVIEW_REQUIRED", "softer")]
    return {"artifact": "cast_difference", "run": run,
            "inputs": {n: {"file": os.path.basename(p), "sha256": s.lower()} for n, (p, s) in given.items()},
            "rows": rows, "dispositions_not_matching": not_matching, "returned_to_reviewer": returned,
            "check3_pass_blocked_by_cast": blocked}


def check_record(rec):
    """CD11, CD14: refuse a record that breaks the form; returns True"""
    ids = [r["cast_identifier"] for r in rec["rows"]]
    if ids != CASTS: raise CastStop(f"the rows are not exactly one per cast of the list: {ids} (CD6)")
    if "(c21)" in ids: raise CastStop("a row for (c21) (CD4)")
    if "side_table" in json.dumps(rec) or "jumping_functions" in json.dumps(rec): raise CastStop("a figure or list of option (a) of r90 (CD4)")
    open_needed = False
    for r in rec["rows"]:
        cid = r["cast_identifier"]
        for k in ROW_FIELDS:
            if k not in r: raise CastStop(f"{cid}: field {k} missing (CD2)")
        if r["affected_elements_sha256"] != lines_sha(r["affected_elements"]) or r["affected_entry_list_sha256"] != lines_sha(r["affected_entry_list"]):
            raise CastStop(f"{cid}: a list hash is not that of its lines (CD7)")
        if len(set(r["affected_entry_list"])) != len(r["affected_entry_list"]): raise CastStop(f"{cid}: an entry twice in the entry list (CD7)")
        if cid in NO_FIGURE and not r.get("cannot_be_formed") and (r["figures"] or r["affected_elements"] or "no_figure_basis" not in r):
            raise CastStop(f"{cid}: a cast without a figure holds one, or lacks no_figure_basis (CD6)")
        if cid not in NO_FIGURE and not r.get("cannot_be_formed") and "no_figure_basis" in r: raise CastStop(f"{cid}: a row without a figure (CD6)")
        if r["direction"] == "softer" and not r["reviewer_disposition_required"]: raise CastStop(f"{cid}: a softer row without a disposition required (CD2)")
        if r["direction"] == "harder" and any(x["direction"] == "softer" for x in r.get("element_directions", [])):
            raise CastStop(f"{cid}: a row called harder holds a softer element (CD7)")
        if cid in ("(c24)", "(c25)") and not r.get("cannot_be_formed") and r.get("mark") != TABLE_MARK:
            raise CastStop(f"{cid}: a number of the block of RL19 without the mark (CD9)")
        if cid in KNOWN_LIMIT_ROWS and not r.get("cannot_be_formed"):
            for k in KL_FIELDS:
                if k not in r: raise CastStop(f"{cid}: field {k} missing (CD13)")
            if r["element_status_sha256"] != lines_sha(r["element_status"]): raise CastStop(f"{cid}: element_status hash (CD13)")
            if r["affected_elements"]:
                if r["direction"] != "REVIEW_REQUIRED" or r["reason"] != KL_REASON or not r["reviewer_disposition_required"]:
                    raise CastStop(f"{cid}: a known-limit row with an element without REVIEW_REQUIRED, its reason or a disposition required (CD12, CD14)")
            if re.search(r"\b(harder|softer)\b", f"{r['direction']} {r['direction_basis']}"): raise CastStop(f"{cid}: harder or softer in a known-limit row (CD14)")
            enter = {}
            for line in r["element_status"]:
                parts = line.split(";"); b, o = parts[-2], parts[-1]; k = ";".join(parts[:2])
                if b not in STATUSES or o not in STATUSES: raise CastStop(f"{cid}: a status outside the list (CD13)")
                d = enter.setdefault(k, {})
                if b != "absent": d[b] = d.get(b, 0) - 1; d["raw"] = d.get("raw", 0) - 1
                if o != "absent": d[o] = d.get(o, 0) + 1; d["raw"] = d.get("raw", 0) + 1
            for k in set(r["approved_result"]) | set(r["alternative_result"]) | set(enter):
                a, b = r["approved_result"].get(k, {}), r["alternative_result"].get(k, {})
                for p in set(a) | set(b) | set(enter.get(k, {})):
                    if b.get(p, 0) - a.get(p, 0) != enter.get(k, {}).get(p, 0): raise CastStop(f"{cid}: element_status does not add up for {k} {p} (CD13)")
        if isinstance(r["reviewer_disposition"], dict) and r["reviewer_disposition"].get("affected_elements_sha256") != r["affected_elements_sha256"]:
            raise CastStop(f"{cid}: a disposition taken for another list hash (CD14)")
        if r["reviewer_disposition_required"] and r["reviewer_disposition"] == "open": open_needed = True
        if not r["reviewer_disposition_required"] and r["reviewer_disposition"] != "not required": raise CastStop(f"{cid}: disposition without need (CD6)")
    if open_needed and not rec["check3_pass_blocked_by_cast"]: raise CastStop("a row needing a disposition is open but the record is not blocked (CD14)")
    if rec["run"] == "10" and any(r.get("cannot_be_formed") for r in rec["rows"]): raise CastStop("a record of (10) with cannot_be_formed (CD11)")
    return True


def report_lines(rec):
    out = []
    for r in rec["rows"]:
        mark = f" [{TABLE_MARK}]" if r.get("mark") else ""
        out.append(f"{r['cast_identifier']}{mark}: direction {r['direction']}, elements {len(r['affected_elements'])}, disposition "
                   f"{r['reviewer_disposition'] if isinstance(r['reviewer_disposition'], str) else 'ruling ' + r['reviewer_disposition']['ruling_file']}"
                   + (f", cannot be formed: {r['cannot_be_formed']}" if r.get("cannot_be_formed") else ""))
    out.append(f"check3_pass_blocked_by_cast {rec['check3_pass_blocked_by_cast']}; returned to the reviewer {len(rec['returned_to_reviewer'])} rows")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dependents", nargs=2, required=True)
    for n in INPUTS[1:]: ap.add_argument(f"--{n}", nargs=2)
    ap.add_argument("--run", choices=("9", "10"), required=True); ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions")
    a = ap.parse_args()
    given = {n: tuple(getattr(a, n)) for n in INPUTS if getattr(a, n)}
    data = load_inputs(given)
    rec = form_record(data, given, a.run)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rec = dict(rec, utc=utc, script_sha256=sha(os.path.abspath(__file__)))
    check_record(rec)
    p = os.path.join(a.out_dir, f"cast_difference_{utc}.json")
    if os.path.exists(p): raise CastStop(f"{p} exists")
    json.dump(rec, open(p, "x", encoding="utf-8"), indent=1)
    for l in report_lines(rec): print(l)
    print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
