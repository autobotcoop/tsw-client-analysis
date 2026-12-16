"""READ_ONLY: SOP Rev 1.37 DRAFT pre-adoption validation, check 3 -- the stratified draw from a description export.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_validation.py --export <descriptions_<UTC>.jsonl>
        --function-list <function_list_<UTC>.json> --oob-starts <r137_oob_starts_<UTC>.json>
        --d10-dump <r137_d10_dump_<UTC>.jsonl> --negthis-dump <r137_negthis_dump_<UTC>.jsonl>

Strata: the DRAFT's closed name table (TABLE, asserted equal to the DRAFT at run time; 34 strata, 20 sub-strata).
Membership ((5c-1c) part 2): r137_strata.members (record strata and tracker events, part 1), r137_d10.evaluate (Q7,
independent entry scan on the D10 dump), r137_negthis.evaluate (Q9, on the full-function dump, with the tool's reached
set). Every case those scripts cannot decide, a Q7 difference, a function missing from a dump, a dump whose
function_list_sha256 (r137_d10_dump definition) is not that of the export's function list, and a value tracker that
did not converge are stops: they are written to C:\\TSW_Analysis\\Ledger\\r137_validation_stop_<UTC>.json and nothing
is drawn. Selection by select() (sub-stratum rule, shortfall rule, readings r8 / r9 / r10); the old register top-up and
escape replacement are gone. The draw record also holds the dump hashes, the shortfall records, the per-stratum member
sizes and the lists the readings require (r21 pool sizes, r23 dropped, r27 excluded, r30 form counts and flags; per
function the Q9 candidates; P2: base register and call data of the drawn unproven control members, which replace the
r26 counts); the review sheet lists every Q9 candidate of drawn control records with its P2 data.
Selection rule r137-select-2 (DRAFT check 3; ruling 2026-11-15 on the step 5c paper, Q3; r137-select-1 retired):
selection_pipeline_sha256 = SHA-256 of the UTF-8 text "desc_flow.py|<a>|describe_functions.py|<b>", <a> / <b> the
SHA-256 of the two files in lowercase hex, taken from the export metadata (runtime.desc_flow_sha256,
runtime.exporter_sha256; reading r7) and stopped on if either differs from the file on disk; rank = SHA-256 of the
UTF-8 text "<selection_pipeline_sha256>|<stratum name>|<entry as 8 uppercase hex digits>", ascending in hex, then
entry; the first N distinct records. The export file, the function list and the out-of-body start list must match
the hashes the export metadata records. The draw record states summary_tool_sha256 (desc_flow.py),
exporter_sha256 (describe_functions.py), selection_pipeline_sha256, selection_rule_version and export_sha256;
tool_sha256 only as an alias of summary_tool_sha256. The draw is written to the Ledger (addresses, ranks, strata,
stratum sizes); the review sheet (the drawn records with their disassembly and, for every access fact, the writes of
the base register that reach it -- an independent reaching-definitions check) goes next to the export (game text
inside: local only). The 30-record review sample of the export is reviewed in addition."""
import os, re, sys, json, hashlib, argparse, datetime, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S, desc_flow as F
import r137_strata as R, r137_d10 as D10, r137_d10_dump as DD, r137_negthis as N, r137_negthis_dump as ND
import r137_bar as BR, r137_freeze as FZ

LEDGER = r"C:\TSW_Analysis\Ledger"
GH = os.path.dirname(os.path.abspath(__file__))
RULE = "r137-select-2"
HEX64 = re.compile(r"[0-9a-f]{64}")

# (5c-1c) The name table, closed and normative (DRAFT 0db44f26, "(Same ruling, Q3) The name table", lines 2335-2385;
# unchanged since 035bf5f3):
# (stratum, N, awf, [(sub-stratum, M)] in processing order). draft_table() parses the DRAFT and must equal this.
TABLE = (
    ("register", 100, False, [("register:eax", 15), ("register:ebx", 15), ("register:edx", 15), ("register:esi", 15), ("register:edi", 15)]),
    ("this", 15, False, []), ("argument", 15, False, []), ("only_pushed", 30, False, []),
    ("register_access", 100, False, []), ("no_stack_args_register", 15, False, []),
    ("partial_or_implicit_write", 10, False, []), ("call_after_livein_read", 10, False, []),
    ("kept_across_direct_call", 15, False, []), ("push_store", 10, False, []),
    ("escape_esp", 10, False, [("escape_esp:used", 1)]), ("escape_ebp", 10, False, [("escape_ebp:used", 1)]),
    ("epoch_reset", 10, False, []), ("merge", 15, False, []), ("tail_entry", 10, False, []),
    ("tail_non_entry", 10, True, []), ("tail_indirect", 10, True, []),
    ("call_removed_slots", 15, False, [("call_removed_slots:ebp_slot", 1), ("call_removed_slots:in_child_epoch", 1)]),
    ("child_epoch", 15, False, [("child_epoch:return_through_ebp", 5)]),
    ("ebp_slot_kept_unknown_esp", 10, True, []),
    ("lea_esp_esp", 10, False, [("lea_esp_esp:d_zero", 1), ("lea_esp_esp:d_nonzero", 1)]),
    ("lea_esp_ebp", 10, False, []), ("lea_esp_other", 5, False, []),
    ("this_by_zeroing_idiom", 10, False, []), ("this_by_rmw_ecx", 10, False, []),
    ("d10_scan_end_jump_target", 5, True, []), ("d10_partial_ecx_use", 5, True, []), ("d10_implicit_ecx_use", 5, True, []),
    ("d10_positive_control", 5, False, []),
    ("leave_stack_region", 10, True, [("leave_stack_region:bounded_alignment", 1), ("leave_stack_region:temp_slot_in_aligned_area", 1),
                                      ("leave_stack_region:exact_restore", 1), ("leave_stack_region:slot_retained", 1),
                                      ("leave_stack_region:slot_dropped", 1), ("leave_stack_region:ebp_saved_value_valid", 1)]),
    ("negative_this_displacement", 15, True, [("negative_this_displacement:direct", 1), ("negative_this_displacement:copied_register", 1)]),
    ("negative_this_control_clobbered", 5, True, []), ("negative_this_control_adjusted", 5, True, []),
    ("negative_this_control_unproven", 5, True, []),
)
DRAFT = r"C:\TSW_Analysis\SOP\SOP-REV-001_Rev1.37_DRAFT.txt"


def draft_table(path=DRAFT):
    """The name table parsed from the DRAFT text, in TABLE's form: the rows after the header line "stratum name ...
    sub-strata (M), in processing order" up to the line that begins "`d10_positive_control` is not awf"."""
    lines = open(path, encoding="utf-8").read().splitlines()
    k = next(n for n, l in enumerate(lines) if re.fullmatch(r"\s*stratum name\s+N\s+sub-strata \(M\), in processing order", l))
    out = []
    for l in lines[k + 1:]:
        if l.strip().startswith("`d10_positive_control` is not awf"): break
        m = re.fullmatch(r"\s+([a-z0-9_]+)\s+(\d+)(\s+awf)?(?:\s+([a-z0-9_:]+) \((\d+)\))?", l)
        c = re.fullmatch(r"\s+([a-z0-9_:]+) \((\d+)\)", l)
        if m:
            out.append((m[1], int(m[2]), bool(m[3]), [(m[4], int(m[5]))] if m[4] else []))
        elif c and out and ":" in c[1]:
            out[-1][3].append((c[1], int(c[2])))
        else:
            raise SystemExit(f"[STOP] DRAFT name table line not parsed: {l!r}")
    return tuple(out)


def select(members, pipe, table=TABLE):
    """(5c-1c) The draw under the sub-stratum rule and the shortfall rule (DRAFT lines 2319-2334) with Fable's readings
    r8 (no sub-stratum is awf: every sub-stratum below its M is a shortfall for disposition, also inside an awf parent),
    r9 as changed by the user (only the parent's first N count toward a sub-stratum's M; "unselected" = not yet drawn
    for this parent; a record added for an earlier sub-stratum does not count toward a later one and is not added
    twice) and r10 (distinct within the parent). members: {name: set of entries}; names starting with "_" are flags and
    are ignored; any other undeclared name, or a sub-stratum member that is no member of its parent, raises ValueError.
    Returns (draw, shortfalls)."""
    declared = {t[0] for t in table} | {s for t in table for s, _ in t[3]}
    bad = sorted(k for k in members if not k.startswith("_") and k not in declared)
    if bad: raise ValueError(f"undeclared stratum names: {bad}")
    ent = lambda f, name: {"entry": f"{f:#x}", "rank": rank(pipe, name, f)}
    order = lambda pool, name: sorted(pool, key=lambda f: (rank(pipe, name, f), f))
    draw, shortfalls = {}, []
    for name, N, awf, subs in table:
        pool = set(members.get(name, ()))
        first = order(pool, name)[:N]
        drawn = set(first)
        d = {"size": len(pool), "N": N, "awf": awf, "selected": [ent(f, name) for f in first], "sub_strata": []}
        if len(pool) < N:
            shortfalls.append({"stratum": name, "parent": None, "required_minimum": N, "actual_size": len(pool), "awf": awf,
                               "disposition_required": not awf})
        for sub, M in subs:
            sp = set(members.get(sub, ()))
            if not sp <= pool: raise ValueError(f"{sub}: {len(sp - pool)} members are no members of {name}")
            among = [f for f in first if f in sp]
            earlier = sorted(f for f in sp if f in drawn and f not in first)       # added for an earlier sub-stratum
            added = []
            for f in order(sp, sub):
                if len(among) + len(added) >= M: break
                if f in drawn: continue
                added.append(f); drawn.add(f)
            count = len(among) + len(added)
            d["sub_strata"].append({"name": sub, "size": len(sp), "M": M, "members_among_selected": len(among),
                                    # SEL1 (HISTORY.md line 970 (vi), step (2c)): which of the parent's first N count
                                    # toward M, in the order of `selected` (selection data only; the draw is unchanged)
                                    "members_among_selected_entries": [ent(f, name) for f in among],
                                    "added": [ent(f, sub) for f in added], "drawn_for_earlier_sub_strata": len(earlier),
                                    "counted": count})
            if count < M:
                shortfalls.append({"stratum": sub, "parent": name, "required_minimum": M, "actual_size": len(sp), "awf": False,
                                   "counted": count, "drawn_for_earlier_sub_strata": len(earlier), "disposition_required": True})
        d["records"] = len(drawn)
        draw[name] = d
    return draw, shortfalls


def apply_bar(recs, meta, bar):
    """The bar (ruling 1dcf9c71 r65 (b), r66 (a), r67 (b); DRAFT 0f9fade1 lines 2335-2341; Fable's CASE TABLE S;
    expected file tools/ghidra/bar_expected.json). bar = r137_bar.load(...). Returns (kept records, barred block, stops):
    the export's meta must name the bar list's SHA-256 (S8); a barred entry among the export's review-sample members is
    a stop, never dropped silently (S7); otherwise every barred record is taken out of the record set BEFORE membership
    is computed, so no stratum size, rank, sub-stratum coverage or shortfall sees it (S1-S5). The block lists every
    entry of the list with its input status and reason, also an entry with no record in the export (S6)."""
    stops = []
    mb = (meta.get("barred") or {}).get("sha256")
    if mb != bar.sha256:
        stops.append({"source": "bar", "rule": "S8", "detail": f"export meta names bar-list SHA-256 {mb}, the list given is {bar.sha256}"})
    rs = {int(x, 16) for x in meta.get("review_sample_members", [])}
    for f in sorted(rs & bar.addresses):
        stops.append({"source": "bar", "rule": "S7", "detail": f"barred function {f:#x} is a member of the export's review sample"})
    kept = {f: r for f, r in recs.items() if f not in bar.addresses}
    block = bar.block()
    for e in block["entries"]: e["in_export"] = int(e["entry"], 16) in recs
    return kept, block, stops


def barred_membership(recs, meta, bar, member_fn):
    """apply_bar first, then member_fn on the kept records only (S1: a barred record's membership is never computed)."""
    kept, block, stops = apply_bar(recs, meta, bar)
    if stops: return None, block, stops
    return member_fn(kept), block, []


def review_entries(chosen, sample, bar):
    """The entries of the review sheet (strata + review sample); a barred one is a stop (S10)."""
    s = set(chosen) | set(sample)
    bad = sorted(s & bar.addresses)
    if bad: raise SystemExit(f"[STOP] barred functions in the review sheet: {[hex(x) for x in bad]} (S10)")
    return s


def _file_sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def pipeline_sha(desc_flow_sha, exporter_sha):
    """selection_pipeline_sha256 of r137-select-2 from the two file hashes (lowercase hex)."""
    for h in (desc_flow_sha, exporter_sha):
        if not isinstance(h, str) or not HEX64.fullmatch(h): raise ValueError(f"not a lowercase hex SHA-256: {h!r}")
    return hashlib.sha256(f"desc_flow.py|{desc_flow_sha}|describe_functions.py|{exporter_sha}".encode("utf-8")).hexdigest()


def key_fields(meta, gh=GH):
    """The r137-select-2 key from the export metadata (reading r7): stop if a recorded hash is missing, is not
    lowercase hex, differs from the file on disk, or the metadata's tool_sha256 is not the exporter hash (r6)."""
    rt = meta.get("runtime") or {}
    a, b = rt.get("desc_flow_sha256"), rt.get("exporter_sha256")
    for name, h in (("runtime.desc_flow_sha256", a), ("runtime.exporter_sha256", b)):
        if not isinstance(h, str) or not HEX64.fullmatch(h): raise SystemExit(f"[STOP] export metadata {name} missing or not lowercase hex: {h!r}")
    for name, h in (("desc_flow.py", a), ("describe_functions.py", b)):
        d = _file_sha(os.path.join(gh, name))
        if d != h: raise SystemExit(f"[STOP] {name} on disk {d} != export metadata {h}: export and draw must be generated again")
    if meta.get("tool_sha256") != b: raise SystemExit(f"[STOP] export metadata tool_sha256 {meta.get('tool_sha256')} != runtime.exporter_sha256 {b}")
    return {"selection_rule_version": RULE, "summary_tool_sha256": a, "exporter_sha256": b,
            "selection_pipeline_sha256": pipeline_sha(a, b), "export_sha256": meta.get("export_sha256"),
            "tool_sha256": a, "tool_sha256_is_alias_of": "summary_tool_sha256"}


def check_inputs(meta, export_path, fl_path, oob_path):
    """Stop unless the export file, the function list and the out-of-body start list are the files the metadata names."""
    rt = meta.get("runtime") or {}
    for what, p, h in (("export", export_path, meta.get("export_sha256")),
                       ("function list", fl_path, rt.get("function_list_file_sha256")),
                       ("out-of-body starts", oob_path, rt.get("oob_starts_file_sha256"))):
        d = _file_sha(p)
        if d != h: raise SystemExit(f"[STOP] {what} {p}: SHA-256 {d} != export metadata {h}")


def rank(pipe_sha, stratum, f):
    if not HEX64.fullmatch(pipe_sha): raise ValueError(f"not a lowercase hex SHA-256: {pipe_sha!r}")
    if not (isinstance(f, int) and 0 <= f <= 0xFFFFFFFF): raise ValueError(f"entry out of 32-bit range: {f!r}")
    return hashlib.sha256(f"{pipe_sha}|{stratum}|{f:08X}".encode("utf-8")).hexdigest()


def reaching_writes(ins, at, reg):
    """Independent check for an access through `reg` at address `at`: the instructions that write the register family
    (explicitly or implicitly, calls included) on some path from the entry to `at` without a later write on that
    path -- i.e. the definitions of reg that reach `at`. Instruction-level forward reaching definitions."""
    idx = {i.a: k for k, i in enumerate(ins)}
    succ = F._lsucc(ins)
    defs = lambda i: (reg in i.wr) or (i.mn == "call" and reg in ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"))
    selfmove = lambda i: i.mn in ("mov", "lea") and re.fullmatch(rf"{reg}, \[?{reg}\]?", i.op) is not None
    IN = [None] * len(ins); IN[0] = {"entry"}; work = [0]
    while work:
        k = work.pop(); i = ins[k]
        out = {i.a} if defs(i) and not selfmove(i) else IN[k]
        for s in succ[k]:
            new = (IN[s] or set()) | out
            if IN[s] is None or new != IN[s]: IN[s] = new; work.append(s)
    return sorted(IN[idx[at]] or set(), key=lambda x: -1 if x == "entry" else x)


def _args(s):
    return [f"{x:#x}" if isinstance(x, int) else (x if isinstance(x, (str, dict, list)) or x is None else str(x)) for x in s.args]


TOOL_WORD = {True: "MAY_RETURN", False: "PROVEN_NO_NORMAL_RETURN", None: "UNKNOWN"}


class ToolStatus:
    """r34: the tool's normal-return status word of a direct callee, from its own summaries (None: no summary)."""

    def __init__(self, summ): self.summ = summ

    def get(self, t):
        s = self.summ.get(t)
        return None if s is None else TOOL_WORD[s.get("returns")]


def membership(recs, decode, summ, raw, d10_fns, neg_fns, verifier_status=None):
    """(5c-1c) part 2: every record's strata from r137_strata (part 1), r137_d10 (Q7) and r137_negthis (Q9).
    recs: {entry: export record}; decode(entry) -> desc_flow instructions; raw(address, n) -> bytes; d10_fns /
    neg_fns: the two Ghidra dumps ({entry: function}). Returns (members {name: set of entries}, extra, stops).
    Every case the scripts cannot decide is a stop (StopList of r13 / r16 / r22..r28, a Q7 difference, a function
    missing from a dump, a value tracker that did not converge): the caller draws nothing while any stop remains.
    An undescribable record is in no stratum. Q9 runs only for a record that states `this` at entry (Q9(ii)(a))."""
    members = collections.defaultdict(set); stops = []
    extra = {"d10_rmw_literal": [], "negthis": {}, "rmw_forms": {}}
    stop = lambda f, src, why: stops.append({"entry": f"{f:#x}", "source": src, "why": why})
    for f, r in sorted(recs.items()):
        if "undescribable" in r: continue
        ins = decode(f)
        try:
            names, ev = R.members(r, ins, summ, raw)
        except R.StopList as s:
            stop(f, "r137_strata (r13: stated live-in read is no reached instruction start)", _args(s)); continue
        if ev is None:
            stop(f, "r137_strata", "value tracker did not converge: event membership undecided"); continue
        fd = d10_fns.get(f)
        if fd is None:
            stop(f, "r137_d10_dump", "function missing from the D10 dump"); continue
        try:
            dn, diff = D10.evaluate(fd, r)
        except D10.StopList as s:
            stop(f, "r137_d10 (StopList)", _args(s)); continue
        if diff is not None:
            stop(f, "r137_d10 (Q7: the scan differs from the record's this at entry; blocking finding)", diff); continue
        res = sub = None
        if r["signature"]["this_at_entry"]:
            fn = neg_fns.get(f)
            if fn is None:
                stop(f, "r137_negthis_dump", "this-at-entry record missing from the negative-this dump"); continue
            pr = N.Pruner(ToolStatus(summ), verifier_status or {})                    # B-4: r34, one per record
            try:
                res = N.evaluate(fn, r, set(int(x) for x in ev["_reached"]), pr)
                sub = N.substrata(fn, r, set(int(x) for x in ev["_reached"]), pr)      # B-3: r33 / P1
                res["pruned_edges"] = sorted(pr.edges)                                 # both analyses' edges
            except N.StopList as s:
                stop(f, "r137_negthis (StopList)", _args(s)); continue
        else:
            no, mx, _ = N.negative_this_fact_addresses(r)
            if no or mx:                                                               # B-3: stated (f), fail closed
                stop(f, "r137_negthis (stated (f))", "negative this fact in a record without this at entry"); continue
        for n in names: members[n].add(f)
        for n in dn:
            if n == "_rmw_literal": extra["d10_rmw_literal"].append(f)
            else: members[n].add(f)
        if "this_by_rmw_ecx" in dn: extra["rmw_forms"][f] = D10.qualifying_form(fd)      # r30 form counts / flag
        if res is not None:
            for s_, adds in res["members"].items():
                if adds: members[s_].add(f)
            if sub["direct"]: members["negative_this_displacement:direct"].add(f)
            if sub["copied_register"]: members["negative_this_displacement:copied_register"].add(f)
            res = dict(res, sub_decided=[{"a": f"{a:#x}", "t": t, "result": rr} for a, t, rr in sub["decided"]])
            if res["candidates"] or res["dropped"] or res["hint_excluded"] or res["seg_excluded"] or q_a1_marked(res) or res["pruned_edges"]:
                extra["negthis"][f"{f:#x}"] = {k: res[k] for k in ("candidates", "dropped", "hint_excluded", "seg_excluded", "r29", "sub_decided")}
                extra["negthis"][f"{f:#x}"]["pruned_edges"] = [[f"{a:#x}", f"{t:#x}"] for a, t in res["pruned_edges"]]
    return members, extra, stops


def q_a1_marked(ng):
    """Ruling Q-A1 + P1: a record is marked for instruction-level review when any of its accesses was decided by the
    mixed-fact computation (r29 (3b) or (3c) for the controls; r33 for the two sub-strata, batch B-3)."""
    r29 = (ng or {}).get("r29") or {}
    return bool(r29.get("excluded_3b") or r29.get("candidate_3c") or (ng or {}).get("sub_decided"))


def r33_decided_drawn(chosen, extra):
    """S18 / P1 (ruling line 200): for every drawn record, each access the r33 computation decided, with its result."""
    out = {}
    for f in sorted(chosen):
        d = (extra["negthis"].get(f"{f:#x}") or {}).get("sub_decided")
        if d: out[f"{f:#x}"] = d
    return out


def dump_checks(fl_bodies, trailers):
    """Stops for the two dumps: wrong executable, or a function list other than the export's (same project state)."""
    flsha = DD.function_list_sha256(fl_bodies); out = []
    for name, tr in trailers:
        if tr.get("exe_sha256") != S.LOCKED_SHA256:
            out.append({"entry": None, "source": name, "why": f"exe_sha256 {tr.get('exe_sha256')} is not the locked executable"})
        if tr.get("function_list_sha256") != flsha:
            out.append({"entry": None, "source": name, "why": f"function_list_sha256 {tr.get('function_list_sha256')} != "
                        f"{flsha} of the export's function list (dump not from the export's project state)"})
    return out


def form_key(fm):
    """r30 form = (mnemonic, ecx position, operand count) as one text."""
    return f"{fm['mnemonic']}/ecx@{fm['ecx_position']}/{fm['operands']}ops"


def r30_counts(members, extra):
    """r30 (ruling line 49): mnemonic and form counts over the `this_by_rmw_ecx` pool; they add up to the pool size."""
    pool = sorted(members.get("this_by_rmw_ecx", ()))
    forms = [extra.get("rmw_forms", {}).get(f) for f in pool]
    if any(fm is None for fm in forms): raise ValueError("r30: a this_by_rmw_ecx member without a qualifying form")
    by_m = collections.Counter(fm["mnemonic"] for fm in forms); by_f = collections.Counter(form_key(fm) for fm in forms)
    assert sum(by_m.values()) == sum(by_f.values()) == len(pool)
    return {"pool": len(pool), "by_mnemonic": dict(sorted(by_m.items())), "by_form": dict(sorted(by_f.items()))}


def r30_flagged(chosen, extra):
    """r30 (ruling line 49): the drawn records whose qualifying form lies outside the original examples."""
    fms = extra.get("rmw_forms", {})
    return sorted(f"{f:#x}" for f in chosen if fms.get(f) and fms[f]["outside_examples"])


def r30_sheet_mark(fm):
    """The review-sheet line of a drawn record's r30 flag ("" when not flagged)."""
    if not fm or not fm["outside_examples"]: return ""
    return f"- **[r30: qualifying form {form_key(fm)} is outside the original examples]**"


UNPROVEN = "negative_this_control_unproven"


def p2_entries(tags, extra):
    """P2 (Part A implementation ruling, line 201; DRAFT 0db44f26 lines 2512-2513): for every drawn record selected in
    the unproven control stratum, the base register and the intervening-call data of each of its unproven control
    members: {entry: [{"a", "base", "call_on_path", "call_since_copy"}]}. A drawn record whose candidates are
    clobbered or adjusted only has no entry."""
    out = {}
    for f, ts in sorted(tags.items()):
        if not any(t == UNPROVEN or t.startswith(UNPROVEN + ":") or t.startswith(UNPROVEN + " ") for t in ts): continue
        ng = extra["negthis"].get(f"{f:#x}") or {}
        rows = [{"a": f"{c['a']:#x}", "base": c["base"], "call_on_path": c["call_on_path"], "call_since_copy": c["call_since_copy"]}
                for c in ng.get("candidates", []) if UNPROVEN in c["reasons"]]
        if rows: out[f"{f:#x}"] = rows
    return out


def p2_sheet_line(c):
    """The review-sheet line of one control candidate with its P2 data."""
    yn = lambda b: "yes" if b else "no"
    return (f"- control candidate {c['a']:#x}: [{c['base']} {c['disp']:+#x}] {', '.join(c['reasons'])}; "
            f"P2: base {c['base']}, call on the path {yn(c['call_on_path'])}, call since the last copy {yn(c['call_since_copy'])}")


def lists_for_record(members, extra):
    """The lists the readings require in the draw record (r21, r23, r27; r30 form counts; the r26 sums are replaced by
    the P2 call data of the drawn unproven members, p2_entries)."""
    ng = extra["negthis"]
    return {"r21_pools": {"this_by_rmw_ecx": len(members.get("this_by_rmw_ecx", ())),
                          "rmw_literal": len(extra["d10_rmw_literal"])},
            "r30_forms": r30_counts(members, extra),
            "r23_dropped": {f: v["dropped"] for f, v in ng.items() if v["dropped"]},
            "r27_hint_excluded": {f: v["hint_excluded"] for f, v in ng.items() if v["hint_excluded"]},
            "s1_seg_excluded": {f: v["seg_excluded"] for f, v in ng.items() if v.get("seg_excluded")},
            "q_a1_r29": {f: v["r29"] for f, v in ng.items() if q_a1_marked(v)},
            "r34_pruned_edges": {f: v["pruned_edges"] for f, v in ng.items() if v.get("pruned_edges")}}


def freeze_inputs(a, meta):
    """FR4 / FR5 (HISTORY.md line 1002 (vi), cast (c22); step 7b): with --freeze-record the same checks as the export's
    (FR1, FR2: its own hash, the bar list's SHA-256 through the loader, the function list's file hash) and the export's
    meta must hold a freeze_record with the same SHA-256, else STOP; returns ({file, sha256} or None, the bar-list
    SHA-256 the loader requires). Without it: (None, --bar-list-sha256)."""
    if not (getattr(a, "freeze_record", None) or getattr(a, "freeze_record_sha256", None)): return None, a.bar_list_sha256
    fr, frz = FZ.load(a.freeze_record, a.freeze_record_sha256)
    FZ.check(fr, None, _file_sha(a.function_list), a.bar_list_sha256)
    em = meta.get("freeze_record") or {}
    if em.get("sha256") != frz["sha256"]: raise SystemExit(f"[STOP] the export's meta holds freeze_record {em or None}, not {frz['sha256']} (FR4)")
    return frz, fr["bar_list"]["sha256"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", required=True); ap.add_argument("--function-list", required=True)
    ap.add_argument("--oob-starts", required=True, help="r137_oob_starts_<UTC>.json from r137_oob_starts.py")
    ap.add_argument("--d10-dump", required=True, help="r137_d10_dump_<UTC>.jsonl (same project state as the export)")
    ap.add_argument("--negthis-dump", required=True, help="r137_negthis_dump_<UTC>.jsonl (--entries: the this-at-entry records)")
    ap.add_argument("--verifier-status", required=True,
                    help="r34: JSON {\"statuses\": {callee hex: MAY_RETURN | PROVEN_NO_NORMAL_RETURN | UNKNOWN}} of the "
                         "verifier run over the direct callees (batch B-6), at the final hashes")
    ap.add_argument("--bar-list", required=True,
                    help="the known-input-defects appendix (Ledger\\r137_known_input_defects.json); no default (S9)")
    ap.add_argument("--bar-list-sha256", help="the bar list's SHA-256 the freeze record requires (L8); checked if given")
    ap.add_argument("--freeze-record", help="FR4 (step 7b): the freeze record of cast (c16); needs --freeze-record-sha256")
    ap.add_argument("--freeze-record-sha256", help="FR4: the freeze record's SHA-256")
    a = ap.parse_args()
    vs = json.load(open(a.verifier_status, encoding="utf-8"))
    WORDS = {"MAY_RETURN", "PROVEN_NO_NORMAL_RETURN", "UNKNOWN"}
    if not isinstance(vs.get("statuses"), dict) or any(w not in WORDS for w in vs["statuses"].values()):
        raise SystemExit("[STOP] --verifier-status: no statuses map of the three status words")
    verifier_status = {int(k, 16): w for k, w in vs["statuses"].items()}
    meta = json.load(open(a.export.replace(".jsonl", ".meta.json"), encoding="utf-8"))
    keys = key_fields(meta); check_inputs(meta, a.export, a.function_list, a.oob_starts)
    frz, required = freeze_inputs(a, meta)                              # FR4 / FR5 (step 7b)
    pipe = keys["selection_pipeline_sha256"]
    print(f"selection_pipeline_sha256 {pipe}", flush=True)
    if draft_table() != TABLE: raise SystemExit("[STOP] TABLE differs from the DRAFT name table")
    fl = json.load(open(a.function_list, encoding="utf-8"))
    ctx = S.context(); names = S._formal_names(ctx)
    ctx["body"] = {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in fl["functions"] if x["body"] and not x["external"]}
    fl_bodies = {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in fl["functions"] if not x["external"]}
    bar = BR.load(a.bar_list, a.function_list, names, required_sha256=required)
    recs = {}
    with open(a.export, encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line); recs[int(r["function"], 16)] = r
    all_recs = recs
    kept, barred, bstops = apply_bar(recs, meta, bar)
    if bstops:                                                          # S7 / S8: before any membership or draw
        stamp0 = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        path = os.path.join(LEDGER, f"r137_validation_stop_{stamp0}.json")
        json.dump({"check": "SOP Rev 1.37 DRAFT pre-adoption validation, check 3 (stratified draw)", "utc": stamp0,
                   "export": os.path.basename(a.export), **keys, "barred": barred, "stops": bstops}, open(path, "w", encoding="utf-8"), indent=1)
        print(f"[STOP] bar: {len(bstops)} stop(s), no draw\n{path}"); sys.exit(1)
    recs = kept
    d10_fns, d10_tr = DD.load(a.d10_dump); neg_fns, neg_tr = ND.load(a.negthis_dump)
    dumps = {"d10": {"file": os.path.basename(a.d10_dump), "sha256": _file_sha(a.d10_dump), "trailer": d10_tr},
             "negthis": {"file": os.path.basename(a.negthis_dump), "sha256": _file_sha(a.negthis_dump), "trailer": neg_tr}}
    stops = dump_checks(fl_bodies, (("D10 dump", d10_tr), ("negative-this dump", neg_tr)))
    print("summaries ...", flush=True)
    F.add_relocations(ctx, S.P("TheSecretWorldDX11.exe"))             # parsed catch continuations (ruling M1.3)
    F.add_oob_starts(ctx, a.oob_starts, S.LOCKED_SHA256)                # out-of-body sources (decision 2026-11-13)
    summ = F.Summaries(ctx, set(ctx["body"]))
    if summ.oob_counts is None: raise SystemExit("[STOP] out-of-body sources were not evaluated (no start list)")
    raw = lambda x, n: bytes(ctx["img"][x - ctx["B"]:x - ctx["B"] + n])
    print("membership ...", flush=True)
    res, _, _ = barred_membership(all_recs, meta, bar,                  # the bar first, membership on the kept records only (S1)
                                  lambda kept_recs: membership(kept_recs, lambda f: F.decode(ctx, f), summ, raw, d10_fns, neg_fns, verifier_status))
    members, extra, st = res
    stops += st
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = {"check": "SOP Rev 1.37 DRAFT pre-adoption validation, check 3 (stratified draw)", "utc": stamp,
            "export": os.path.basename(a.export), **keys, "validation_script_sha256": _file_sha(os.path.abspath(__file__)),
            "membership_scripts_sha256": {n: _file_sha(os.path.join(GH, n)) for n in
                                          ("r137_strata.py", "r137_d10.py", "r137_negthis.py", "r137_d10_dump.py", "r137_negthis_dump.py")},
            "draft_sha256": _file_sha(DRAFT), "dumps": dumps, "barred": barred, "freeze_record": frz,
            "bar_list_module_sha256": _file_sha(os.path.join(GH, "r137_bar.py")),
            "verifier_status": {"file": os.path.basename(a.verifier_status), "sha256": _file_sha(a.verifier_status),
                                "callees": len(verifier_status)}}
    if stops:
        path = os.path.join(LEDGER, f"r137_validation_stop_{stamp}.json")
        json.dump({**base, "stops": stops, "member_sizes_so_far": {k: len(v) for k, v in sorted(members.items())}},
                  open(path, "w", encoding="utf-8"), indent=1)
        by = collections.Counter(s["source"] for s in stops)
        print(f"[STOP] {len(stops)} undecided cases, no draw: " + "; ".join(f"{k}: {v}" for k, v in by.items()) + f"\n{path}")
        sys.exit(1)
    draw, shortfalls = select(members, pipe)
    tags = collections.defaultdict(list)
    for st_, d in draw.items():
        for x in d["selected"]: tags[int(x["entry"], 16)].append(st_)
        for sd in d["sub_strata"]:
            for x in sd["added"]: tags[int(x["entry"], 16)].append(f"{sd['name']} (added)")
    chosen = set(tags)
    sample = [int(x, 16) for x in meta["review_sample_members"]]
    review_entries(chosen, sample, bar)                                  # S10 guard (S7 already stopped a barred sample member)
    disp = [s for s in shortfalls if s["disposition_required"]]
    out = {**base, "strata": draw, "shortfalls": shortfalls, "shortfalls_for_disposition": len(disp),
           "check3_pass_blocked_by_shortfalls": bool(disp), "member_sizes": {t[0]: len(members.get(t[0], ())) for t in TABLE},
           "lists": lists_for_record(members, extra), "negthis_per_function": extra["negthis"],
           "q_a1_marked_drawn": sorted(f"{f:#x}" for f in chosen if q_a1_marked(extra["negthis"].get(f"{f:#x}"))),
           "r30_outside_examples_drawn": r30_flagged(chosen, extra),
           "p2_unproven_call_data": p2_entries(tags, extra),
           "r33_decided_drawn": r33_decided_drawn(chosen, extra),
           "distinct_records": len(chosen), "review_sample": meta["review_sample"],
           "review_sample_members": meta["review_sample_members"], "records_to_review": len(chosen | set(sample))}
    dpath = os.path.join(LEDGER, f"r137_validation_draw_{stamp}.json")
    json.dump(out, open(dpath, "w", encoding="utf-8"), indent=1)
    # review sheet
    md = [f"# Rev 1.37 DRAFT validation sheet {stamp}", "",
          f"- Export {os.path.basename(a.export)}, summary tool {keys['summary_tool_sha256']}, exporter {keys['exporter_sha256']}, "
          f"rule {RULE}, selection_pipeline_sha256 {pipe}",
          f"- Draw {os.path.basename(dpath)}; {len(chosen | set(sample))} records (strata + the 30-record review sample); "
          f"{len(disp)} shortfalls for disposition", ""]
    for f in sample: tags[f].append("review_sample")
    for f in sorted(tags):
        r = recs[f]; ins = F.decode(ctx, f)
        md.append(f"## {f:#x} [{', '.join(tags[f])}]"); md.append(f"**{r.get('summary', r.get('undescribable'))}**")
        for x in r.get("facts", []):
            md.append(f"{x['n']}. [{x['kind']}] {x['text']}" + (f" @ {', '.join(x['addresses'][:8])}" if x["addresses"] else ""))
            if x["kind"] in ("this_fields", "arg_fields", "reg_access"):
                for ad in x["addresses"][:8]:
                    at = int(ad, 16); i = next((j for j in ins if j.a == at), None)
                    if i is None: md.append(f"   - {ad}: not an instruction start"); continue
                    bases = sorted({o[1][0] for o in i.ops if o[0] == "m" and o[1][0]} - {"esp"})
                    rw = {b: reaching_writes(ins, at, b) for b in bases}
                    md.append(f"   - {ad}: `{i.mn} {i.op}`; reaching writes " + "; ".join(
                        f"{b}: " + ", ".join(w if w == "entry" else f"{w:#x}" for w in v) for b, v in rw.items()))
        m30 = r30_sheet_mark(extra["rmw_forms"].get(f))
        if m30: md.append(m30)
        ng = extra["negthis"].get(f"{f:#x}")
        if q_a1_marked(ng):
            md.append(f"- **[Q-A1 mark: access decided by the mixed-fact computation -- review at instruction level]** "
                      f"(3b) {', '.join(f'{x:#x}' for x in ng['r29']['excluded_3b']) or '-'}; "
                      f"(3c) {', '.join(f'{x:#x}' for x in ng['r29']['candidate_3c']) or '-'}; "
                      f"r33 sub-strata {', '.join(d['a'] + ' t=' + format(d['t'], '#x') + ' ' + (d['result'] or 'none') for d in ng.get('sub_decided') or []) or '-'}")
        if ng and any(t.startswith("negative_this_control") for t in tags[f]):
            for c in ng["candidates"]: md.append(p2_sheet_line(c))
        for u in r.get("unresolved", []):
            md.append(f"- unresolved: {u['item']}: " + (u.get("text") or f"{u.get('count')}") + (f" @ {', '.join(u['addresses'][:8])}" if u.get("addresses") else ""))
        md.append("```")
        for i in ins[:400]:
            t = f" ; -> {names[i.target]}" if i.target in names else ""
            md.append(f"{i.a:08x}  {i.mn:7} {i.op}{t}")
        if len(ins) > 400: md.append(f"... {len(ins) - 400} more instructions")
        md.append("```"); md.append("")
    spath = os.path.join(os.path.dirname(a.export), f"r137_validation_sheet_{stamp}.md")
    open(spath, "w", encoding="utf-8", newline="\n").write("\n".join(md))
    for st_, d in draw.items():
        print(f"{st_:44} size {d['size']:6} records {d['records']}")
    print(f"distinct records {len(chosen)}; with the review sample {len(chosen | set(sample))}; "
          f"{len(shortfalls)} shortfalls ({len(disp)} for disposition)")
    print(dpath); print(spath)


if __name__ == "__main__":
    main()
