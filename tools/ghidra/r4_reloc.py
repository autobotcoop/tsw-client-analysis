"""READ_ONLY: the two measurements of r83 (b) (ruling 9918fc7f [165-215]; DRAFT 0f9fade1 lines 1210-1211; Fable's cast
(c14), HISTORY.md line 970; cases RL1-RL7 of tools/ghidra/bar_expected.json), with RL8-RL10 (cast (c19), HISTORY.md
line 1002 (vi)) and RL11-RL17 (ruling r86 (b), C:\\TSW_Analysis\\SOP\\Rev1.37_reviewer_step7_controls_rulings_20261116.txt
c8b4efdd; casts (c23)-(c25), HISTORY.md line 1007 (ix)). Known-limit measurements only.
  stored_relocated_nonentry   a relocation slot (HIGHLOW) whose stored address lies in a function body at an address
                              other than that function's entry (an instruction start or not), the slot not being the
                              immediate of a push instruction, and the target not validated; sub-counts by where the
                              slot lies: data / instruction_operand (an executable section) (RL1-RL7, as built), the
                              three-way split of RL10 and the body split of RL10, and the reviewer's location split
                              (RL15) with raw / barred / credited per cell
  pushed_immediate_nonentry   a push instruction in a function body whose immediate is such an address, not validated;
                              sub-counts own_function / other_function (pushes of the target's own function counted, c14)
Validated (c19): transfer-validated = the target of a direct transfer in BOTH program-wide link files (tool and Ghidra);
a target in one file only is not validated, is counted and carries `transfer_seen_by` (RL9); handler-validated = a
handler or continuation address of the catch index (FULL_IMAGE), bound by program_function_list_sha256 and target_sha256
(RL8). The inbound index is no input (closure-scoped). Table-validated: empty for Rev 1.37 (r86 (b)): no slot is left
out as a table. `table_shaped` (RL12, RL13, cast (c24)): a descriptive, non-validating sub-count of the stored class
marked TABLE_SHAPED_NOT_VALIDATED; it changes no row of the primary count but for the fields it adds (RL11) and enters
no `barred` of the primary figure (RL16, cast (c25)). `barred`: the target's function, or the function holding the slot
or the push, is barred (a slot in data has no holding function); credited = raw - barred; no barred_dependent (RL5,
M7d). Each result holds `figure_kind` code_location and `marks` = the five lines of [207-215].
RL18 (step 7e-2; HISTORY.md line 1049 (vi), the reviewer's reporting condition on the paper ffe65fc5): every object holding
a table-shaped number lies inside an object marked TABLE_SHAPED_NOT_VALIDATED (the table_shaped block, and each
table-shaped row carries the mark itself: check_table_marks), and every line the formatter report_lines() gives with a
table-shaped number names the mark (check_report_lines); main prints those lines only after both checks.
RL19, RL20 (step 7e-3a; HISTORY.md line 1079 (vi); casts (c24), (c25), (c35)): the stored figure holds the marked block
`cast_c24_c25`, written only after check_primary_without_matcher has found every row barred exactly through its target or
holding functions: `primary_formed_without_matcher` and `elements_c25` (the table-shaped slots addressed by a jump of a
barred function and not barred, ascending, with their count). The `not_table_shaped` block holds the mark too, and a
line that names it without the mark fails check_report_lines.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r4_reloc.py --function-list <fl> --bar-list <appendix>
        --tool-links <r137_links_tool json> --ghidra-links <r137_links_ghidra json> --catch <catch index>
        [--out-dir C:\\TSW_Analysis\\descriptions]
Writes <out-dir>\\r4_reloc_<UTC>.json (never overwrites) and no other file (RL17)."""
import os, sys, json, bisect, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
MARKS = ["known-limit measurement only", "not validated control transfer", "not external-entry evidence",
         "not summary-failure evidence", "not naming evidence"]
TABLE_MARK = "TABLE_SHAPED_NOT_VALIDATED"                                   # ruling c8b4efdd line 27
DOES_NOT_BECOME = ["validated table", "control-flow evidence", "external-entry evidence", "summary evidence",
                   "naming evidence"]                                      # ruling c8b4efdd lines 33-37
LOCATIONS = ("outside_executable_sections", "executable_section_no_function_body", "inside_function_body")   # RL15
SECTION_SPLIT = ("not_in_executable_section", "inside_decoded_instruction", "executable_section_in_no_decoded_instruction")   # RL10
BODY_SPLIT = ("in_a_function_body", "in_no_function_body")                  # RL10
SLOT_VALIDATION = ("Rev 1.37 has no table validation (ruling r86 (b), c8b4efdd lines 9 and 56): the table-validated set "
                   "is empty and no slot is left out of the stored class as a table; table_shaped is a descriptive "
                   "sub-count only (TABLE_SHAPED_NOT_VALIDATED)")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"


class RelocStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] r83: {msg}")


def program_list_sha256(entries):
    """RL8: SHA-256 of the list's entries, ascending, as 0x-hex joined by a newline (r137_verify_index.py's
    program_function_list_sha256)."""
    return hashlib.sha256("\n".join(f"{e:#x}" for e in sorted(entries)).encode()).hexdigest()


def check_inputs(tool_meta, ghidra_meta, catch_meta, flc, exe_sha256, entries):
    """RL8: both link files carry the measurement's own function_list_sha256 (r137_dependents' definition) and their
    own side; the catch index carries the exe's target_sha256 and a program_function_list_sha256 equal to
    program_list_sha256(entries); else STOP, no result."""
    for meta, side in ((tool_meta, "tool"), (ghidra_meta, "ghidra")):
        if meta.get("side") != side: raise RelocStop(f"the {side} link file is the {meta.get('side')} side (RL8)")
        if meta.get("function_list_sha256") != flc: raise RelocStop(f"the {side} link file is of another function list (RL8)")
    if catch_meta.get("target_sha256") != exe_sha256: raise RelocStop("the catch index is of another program (target_sha256, RL8)")
    if catch_meta.get("program_function_list_sha256") != program_list_sha256(entries):
        raise RelocStop("the catch index is of another function list (program_function_list_sha256, RL8)")
    return True


def validation_sets(tool_targets, ghidra_targets, handlers):
    """(c19), RL9: (validated targets, seen_by): transfer-validated = in both link files; handler-validated = the catch
    index's handler / continuation addresses; a target in one link file only is not validated and is seen_by that side."""
    vt = (set(tool_targets) & set(ghidra_targets)) | set(handlers)
    seen_by = {t: "tool" for t in set(tool_targets) - set(ghidra_targets)}
    seen_by.update({t: "ghidra" for t in set(ghidra_targets) - set(tool_targets)})
    return vt, {t: s for t, s in seen_by.items() if t not in vt}


def runs_of(rel):
    """RL12 / cast (c24): runs of two or more relocation slots four bytes apart, at their greatest length, whatever they
    store and wherever they lie: {slot: (run_start, run_length)}"""
    out, slots = {}, sorted(rel); k = 0
    while k < len(slots):
        j = k
        while j + 1 < len(slots) and slots[j + 1] == slots[j] + 4: j += 1
        if j > k:
            for s in slots[k:j + 1]: out[s] = (slots[k], j - k + 1)
        k = j + 1
    return out


def addressing(rel, runs, jumps, owners):
    """RL12 / RL13 / cast (c24): {run_start: [(jump address, its function, addressed slot)]}. A jump addresses a run
    when it is an indirect jump with a memory operand decoded from a function body (kind "jmp_mem") whose displacement
    stands in a relocation slot inside the instruction and is the address of a slot of the run. Not addressing: an
    indirect call, a jump through a register, a displacement outside the run, a displacement in no relocation slot, a jump
    in code that lies in no function body (its function must own its address)."""
    out = {}
    for f, a, size, kind, disp in jumps:
        if kind != "jmp_mem" or disp is None or f is None or f not in owners(a): continue
        d = disp & 0xffffffff
        if not any(rel.get(s) == d for s in range(a, a + size - 3)): continue      # the displacement in a relocation slot
        if d not in runs: continue
        out.setdefault(runs[d][0], []).append((a, f, d))
    return out


def measure(rel, pushes, owners, exec_ranges, validated_targets, validated_slots, barred, seen_by=None, jumps=(), ins_ranges=(),
            table_matcher=True):
    """rel {slot: stored value}; pushes [(function, instruction address, immediate slot address, immediate)];
    owners(a) -> set of function entries whose body holds a; exec_ranges [(lo, hi exclusive)]; seen_by {target: tool |
    ghidra} for the targets of a direct transfer in one link file only (RL9); jumps [(function, address, size, kind,
    displacement)] of indirect transfers with a memory operand decoded from function bodies (RL12); ins_ranges
    [(start, end exclusive)] of every instruction decoded from a function body (RL10). table_matcher=False leaves the
    table_shaped matcher out (RL11 compares the two)."""
    seen_by = seen_by or {}
    in_exec = lambda a: any(lo <= a < hi for lo, hi in exec_ranges)
    starts = [s for s, _ in ins_ranges]
    def in_ins(slot):
        k = bisect.bisect_right(starts, slot) - 1
        return k >= 0 and slot + 4 <= ins_ranges[k][1]
    push_slots = {s for _, _, s, _ in pushes}
    def nonentry_owner(v): return sorted(g for g in owners(v) if g != v)
    runs = runs_of(rel) if table_matcher else {}
    addr = addressing(rel, runs, jumps, owners) if table_matcher else {}
    st, pu = [], []
    for slot in sorted(rel):
        v = rel[slot]; tg = nonentry_owner(v)
        if not tg or slot in push_slots or v in validated_targets or slot in validated_slots: continue
        held = sorted(owners(slot))
        if held and not in_exec(slot): raise RelocStop(f"slot {hx(slot)} lies in a function body outside every executable section (RL15)")
        holder = held if in_exec(slot) else []
        b = any(g in barred for g in tg) or any(h in barred for h in holder)
        row = {"slot": hx(slot), "target": hx(v), "target_functions": [hx(g) for g in tg], "holding_functions": [hx(h) for h in holder],
               "where": "instruction_operand" if in_exec(slot) else "data", "barred": b,
               "section": ("not_in_executable_section" if not in_exec(slot) else
                           "inside_decoded_instruction" if in_ins(slot) else "executable_section_in_no_decoded_instruction"),
               "body": "in_a_function_body" if holder else "in_no_function_body",
               "location": ("outside_executable_sections" if not in_exec(slot) else
                            "inside_function_body" if holder else "executable_section_no_function_body")}
        if v in seen_by: row["transfer_seen_by"] = seen_by[v]
        if table_matcher:
            run = runs.get(slot); ab = addr.get(run[0]) if run else None
            row["table_shaped"] = bool(ab)
            if ab:
                row.update({"mark": TABLE_MARK, "run_start": hx(run[0]), "run_length": run[1],                  # RL18
                            "addressed_by": [{"instruction": hx(a), "function": hx(f)} for a, f, _ in sorted(ab)],
                            "before_lowest_addressed_slot": slot < min(d for _, _, d in ab),
                            "addressed_by_barred_function": any(f in barred for _, f, _ in ab)})
        st.append(row)
    for f, a, s, v in sorted(pushes, key=lambda p: p[1]):
        tg = nonentry_owner(v)
        if not tg or v in validated_targets: continue
        row = {"instruction": hx(a), "function": hx(f), "target": hx(v), "target_functions": [hx(g) for g in tg],
               "pusher": "own_function" if f in tg else "other_function", "barred": f in barred or any(g in barred for g in tg)}
        if v in seen_by: row["transfer_seen_by"] = seen_by[v]
        pu.append(row)
    def rbc(rows):
        n, b = len(rows), sum(1 for r in rows if r["barred"]); return {"raw": n, "barred": b, "credited": n - b}
    def fig(name, rows, split, keys):
        barred_ids = [r["slot" if "slot" in r else "instruction"] for r in rows if r["barred"]]
        sub = {k: sum(1 for r in rows if r[split] == k) for k in keys}
        return {"name": name, "figure_kind": "code_location", "marks": list(MARKS), "raw": len(rows), "barred": barred_ids,
                "credited": len(rows) - len(barred_ids), "sub_counts": {split: sub},
                "transfer_seen_by_one_file": {k: sum(1 for r in rows if r.get("transfer_seen_by") == k) for k in ("tool", "ghidra")},
                "rows": rows}
    sf = fig("stored_relocated_nonentry", st, "where", ("data", "instruction_operand"))
    sf["sub_counts"]["section"] = {k: sum(1 for r in st if r["section"] == k) for k in SECTION_SPLIT}       # RL10
    sf["sub_counts"]["body"] = {k: sum(1 for r in st if r["body"] == k) for k in BODY_SPLIT}
    loc = lambda rows: {k: rbc([r for r in rows if r["location"] == k]) for k in LOCATIONS}                 # RL15
    sf["location"] = loc(st)
    if table_matcher:
        ts = [r for r in st if r["table_shaped"]]; nts = [r for r in st if not r["table_shaped"]]
        sf["table_shaped"] = {"mark": TABLE_MARK, "does_not_become": list(DOES_NOT_BECOME), **rbc(ts), "location": loc(ts),
                              "before_lowest_addressed_slot": sum(1 for r in ts if r["before_lowest_addressed_slot"]),
                              "at_or_after_lowest_addressed_slot": sum(1 for r in ts if not r["before_lowest_addressed_slot"]),
                              "addressed_by_barred_function": sum(1 for r in ts if r["addressed_by_barred_function"])}
        sf["not_table_shaped"] = {"mark": TABLE_MARK, **rbc(nts), "location": loc(nts)}                    # RL20, cast (c35)
        check_primary_without_matcher(st, barred)                                                            # RL19, before the block is written
        el = sorted((r for r in ts if r["addressed_by_barred_function"] and not r["barred"]), key=lambda r: int(r["slot"], 16))
        sf["cast_c24_c25"] = {"mark": TABLE_MARK, "primary_formed_without_matcher": True,
                              "elements_c25": [r["slot"] for r in el], "elements_c25_count": len(el)}
    pf = fig("pushed_immediate_nonentry", pu, "pusher", ("own_function", "other_function"))
    return [sf, pf]


def check_primary_without_matcher(rows, barred):
    """RL19 (casts (c24), (c25)): for every row of the stored figure, `barred` is true exactly when a target function or a
    holding function of the row is barred (the function holding an addressing jump never enters it); else STOP."""
    for r in rows:
        want = any(int(g, 16) in barred for g in r["target_functions"] + r["holding_functions"])
        if r["barred"] != want:
            raise RelocStop(f"slot {r['slot']}: barred {r['barred']}, its target and holding functions give {want} (RL19)")
    return True


def check(figs):
    """RL6 / RL7 / RL5, RL14, RL15: the marks verbatim, the kind, every split summing to the total, no barred_dependent;
    the table_shaped block marked and adding up with not_table_shaped to the primary, cell by cell."""
    for f in figs:
        if f.get("marks") != MARKS or f.get("figure_kind") != "code_location": raise RelocStop(f"{f.get('name')} without the marks or the kind (RL6)")
        if "barred_dependent" in json.dumps(f): raise RelocStop(f"{f['name']} holds barred_dependent (RL5)")
        for split, sub in f["sub_counts"].items():
            if sum(sub.values()) != f["raw"]: raise RelocStop(f"{f['name']} sub-counts do not add up (RL7)")
        if f["credited"] != f["raw"] - len(f["barred"]): raise RelocStop(f"{f['name']} credited != raw - barred (RL5)")
        prim = {"raw": f["raw"], "barred": len(f["barred"]), "credited": f["credited"]}
        if "location" in f:
            for k in ("raw", "barred", "credited"):
                if sum(c[k] for c in f["location"].values()) != prim[k]: raise RelocStop(f"{f['name']} location split does not add up (RL15)")
        if f["name"] == "stored_relocated_nonentry" and "table_shaped" in f:
            ts, nts = f["table_shaped"], f.get("not_table_shaped")
            if ts.get("mark") != TABLE_MARK or ts.get("does_not_become") != DOES_NOT_BECOME:
                raise RelocStop("the table_shaped block without the mark or the five lines (RL14)")
            if not isinstance(nts, dict): raise RelocStop("no not_table_shaped block (RL15)")
            for k in ("raw", "barred", "credited"):
                if ts[k] + nts[k] != prim[k]: raise RelocStop(f"table_shaped + not_table_shaped {k} != the primary's (RL15)")
                for blk in (ts, nts):
                    if sum(c[k] for c in blk["location"].values()) != blk[k]: raise RelocStop(f"a sub-class location split does not add up (RL15)")
            if ts["before_lowest_addressed_slot"] + ts["at_or_after_lowest_addressed_slot"] != ts["raw"]:
                raise RelocStop("the run split of table_shaped does not add up (RL16)")
    return True


TABLE_NUMBER_KEYS = ("run_length", "before_lowest_addressed_slot", "at_or_after_lowest_addressed_slot", "addressed_by_barred_function")


def check_table_marks(figs):
    """RL18 (HISTORY.md line 1049 (vi); the reviewer's reporting condition, fbf8ade9 lines 5-17): every object that holds a
    table-shaped number (the table_shaped block with its raw / barred / credited and location cells, the two run parts,
    addressed_by_barred_function; and every table-shaped row) lies inside an object whose `mark` is TABLE_SHAPED_NOT_VALIDATED;
    else STOP."""
    def walk(o, marked, path):
        if isinstance(o, dict):
            m = marked or o.get("mark") == TABLE_MARK
            if not m and (any(k in o for k in TABLE_NUMBER_KEYS) or o.get("table_shaped") is True):
                raise RelocStop(f"{path}: a table-shaped number outside a block marked {TABLE_MARK} (RL18)")
            for k, v in o.items():
                walk(v, m or k == "table_shaped" and isinstance(v, dict) and v.get("mark") == TABLE_MARK, f"{path}.{k}")
        elif isinstance(o, list):
            for i, v in enumerate(o): walk(v, marked, f"{path}[{i}]")
    for f in figs:
        for key, rule in (("table_shaped", "RL18"), ("not_table_shaped", "RL20"), ("cast_c24_c25", "RL19")):
            blk = f.get(key)
            if isinstance(blk, dict) and blk.get("mark") != TABLE_MARK: raise RelocStop(f"{f['name']}: {key} block without the mark ({rule})")
        walk(f, False, f.get("name", "figure"))
    return True


def report_lines(figs):
    """the formatter of the result's figures (printed by main); a line with a table-shaped number names the mark (RL18)"""
    out = []
    for f in figs:
        out.append(f"{f['name']}: raw {f['raw']} barred {len(f['barred'])} credited {f['credited']} {f['sub_counts']}")
        ts = f.get("table_shaped")
        if isinstance(ts, dict):
            out.append(f"{f['name']} table_shaped [{TABLE_MARK}; does not become: {', '.join(ts['does_not_become'])}]: raw {ts['raw']} "
                       f"barred {ts['barred']} credited {ts['credited']}; location {ts['location']}; before_lowest_addressed_slot "
                       f"{ts['before_lowest_addressed_slot']}, at_or_after_lowest_addressed_slot {ts['at_or_after_lowest_addressed_slot']}; "
                       f"addressed_by_barred_function {ts['addressed_by_barred_function']}")
        nts = f.get("not_table_shaped")
        if isinstance(nts, dict):                                                                            # RL20, cast (c35)
            out.append(f"{f['name']} not_table_shaped [{TABLE_MARK}]: raw {nts['raw']} barred {nts['barred']} credited {nts['credited']}; "
                       f"location {nts['location']}")
        cc = f.get("cast_c24_c25")
        if isinstance(cc, dict):                                                                             # RL19
            out.append(f"{f['name']} cast_c24_c25 [{TABLE_MARK}]: primary_formed_without_matcher {cc['primary_formed_without_matcher']}; "
                       f"elements_c25 {cc['elements_c25_count']}")
    return out


def check_report_lines(lines):
    """RL18, RL20 (cast (c35)): a printed or formatted line that names the table-shaped sub-count or the not_table_shaped
    sub-class, or the block of RL19, holds the mark; else STOP."""
    for l in lines:
        if ("table_shaped" in l or "cast_c24_c25" in l) and TABLE_MARK not in l:
            raise RelocStop(f"a table-shaped number printed without {TABLE_MARK} (RL18): {l[:80]}")
    return True


def main():
    ap = argparse.ArgumentParser()
    for k in ("--function-list", "--bar-list", "--tool-links", "--ghidra-links", "--catch"): ap.add_argument(k, required=True)
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions"); a = ap.parse_args()
    import r4_figures as R, r137_dependents as DEP, sop_gates as S, desc_flow as F, fold_context as FC
    fl = json.load(open(a.function_list, encoding="utf-8"))
    proj = {int(x["entry"], 16): x for x in fl["functions"] if not x["external"]}
    formal = {e: "USER_DEFINED" for e, x in proj.items() if x.get("source") == "USER_DEFINED"}
    body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]] for f, x in proj.items() if x.get("body")}
    bar = R.load_bar(a.bar_list, a.function_list, formal)
    flc = DEP.function_list_sha256(body)
    tl = json.load(open(a.tool_links, encoding="utf-8")); gl = json.load(open(a.ghidra_links, encoding="utf-8"))
    cat = json.load(open(a.catch, encoding="utf-8"))
    exe_path = S.P("TheSecretWorldDX11.exe"); exe_sha = sha(exe_path)
    check_inputs(tl, gl, cat, flc, exe_sha, [int(x["entry"], 16) for x in fl["functions"]])          # RL8
    tt = {int(t) for r in tl["rows"] for t in r[4]}; gt = {int(t) for r in gl["rows"] for t in r[4]}
    names = cat["fields"]; hi_, ci_ = names.index("handler_address"), names.index("continuation_address")
    norm = lambda v: v if isinstance(v, int) else (int(v, 16) if isinstance(v, str) and v.startswith("0x") else None)
    handlers = {norm(r[k]) for r in cat["rows"] for k in (hi_, ci_) if norm(r[k]) is not None}
    vt, seen_by = validation_sets(tt, gt, handlers)                                                  # (c19), RL9
    I = FC.Image(exe_path)
    ctx = S.context(); ctx["body"] = body
    pushes, jumps, ins_ranges = [], [], []
    for f in sorted(body):
        for i in F.decode(ctx, f):
            ins_ranges.append((i.a, i.a + i.size))
            if i.mn == "push" and i.ops and i.ops[0][0] == "i" and i.size >= 5:
                pushes.append((f, i.a, i.a + i.size - 4, i.ops[0][1] & 0xffffffff))
            if i.mn in ("jmp", "call") and i.target is None and i.ops:
                o = i.ops[0]
                kind = f"{i.mn}_mem" if o[0] == "m" else f"{i.mn}_reg"
                jumps.append((f, i.a, i.size, kind, o[1][2] if o[0] == "m" else None))
    ins_ranges.sort()
    Bd = DEP.Bodies(body)
    figs = measure(I.rel, pushes, Bd.owners, I.exec, vt, set(), set(bar.addresses), seen_by=seen_by, jumps=jumps, ins_ranges=ins_ranges); check(figs)
    check_table_marks(figs); lines = report_lines(figs); check_report_lines(lines)                     # RL18
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    res = {"artifact": "r4_reloc", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "status": "KNOWN_LIMIT_MEASUREMENT_ONLY",
           "inputs": {"function_list": os.path.basename(a.function_list), "function_list_sha256": flc, "function_list_file_sha256": sha(a.function_list),
                      "bar_list_sha256": bar.sha256, "tool_links_sha256": sha(a.tool_links), "ghidra_links_sha256": sha(a.ghidra_links),
                      "catch_sha256": sha(a.catch), "catch_target_sha256": cat.get("target_sha256"),
                      "catch_program_function_list_sha256": cat.get("program_function_list_sha256"), "exe_sha256": exe_sha,
                      "desc_flow_sha256": sha(F.__file__), "relocation_slots": len(I.rel), "push_immediates_decoded": len(pushes),
                      "indirect_transfers_decoded": {k: sum(1 for j in jumps if j[3] == k) for k in ("jmp_mem", "jmp_reg", "call_mem", "call_reg")},
                      "instructions_decoded": len(ins_ranges),
                      "transfer_targets": {"both_files": len(tt & gt), "tool_only": len(tt - gt), "ghidra_only": len(gt - tt)},
                      "handler_validated_targets": len(handlers), "validated_targets": len(vt)},
           "validation": {"transfer_validated": "target of a direct transfer in both link files (c19)",
                          "handler_validated": "handler or continuation address of the catch index, FULL_IMAGE, bound (RL8)",
                          "inbound_index": "no input (closure-scoped; c19)", "table_validated": "empty for Rev 1.37 (r86 (b))"},
           "slot_validation": SLOT_VALIDATION,
           "barred": R.bar_block(bar, body), "figures": figs}
    p = os.path.join(a.out_dir, f"r4_reloc_{utc}.json")
    if os.path.exists(p): raise SystemExit(f"[STOP] {p} exists")
    json.dump(res, open(p, "x", encoding="utf-8"), indent=1)
    for l in lines: print(l)
    print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
