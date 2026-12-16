"""READ_ONLY: the credit record of check 4 under ruling r73 (c) (SOP\\Rev1.37_reviewer_bar_carry_out_rulings_20261116.txt
106fd100: "A drawn record with a barred function anywhere in its required callee closure earns no validation credit."
[9]). Case table: tools/ghidra/bar_expected.json, TABLE O (check 4) V4.1-V4.15 (Fable's, verbatim); step (3b) of
HISTORY.md line 970 adds the links of r76 (b) and r85 (b): V4.16a-j and V4.16k'-V4.16v (V4.16t with V4.18 in 3c);
Step (3c) adds the accounts and the bindings: parents under one rule (c6; V4.9, V4.19a-e: a credited shortfall when the
credited count is below the minimum and a record lost credit; kind awf_stratum for an AWF stratum short at the draw,
else stratum), sub-strata from the members the draw counts toward M (V4.17a-g; members_among_selected_entries + added,
their number = counted, else STOP), the review sample as its own account without a minimum (V4.18a-d, V4.16t), and
bindings() (V4.20c, V4.20d'). Step (3d): r137_verify.py writes the same credit block (BLOCK_KEYS) with the bindings and
the four-part tallies into the check-4 record; this script requires that record and stops unless block, bindings (but
for each record's own script hash) and tallies are equal (compare_check4: V4.20b, V4.20e, V5a); the fixture guard V4.15
is replaced by V4.15' (any draw record; STOP without barred_bodies or without a binding). Step (7b) (HISTORY.md line
1002 (vi)): V4.16o' (the review-sample list `review_sample_dependent_by_out_of_barred_fall_through_at_entry_only`, part
of the block) and V4.20e' (no binding field exempt in the comparison, both script hashes included); V4.16w / V4.16x hold
as built (a joined barred function's E-links are walked; a callee absent from the dump stops, V4.12).
Links (casts (c1)-(c3), (c10)-(c12)): E-links as below; a fall-through from a closure function into a barred entry joins
it to the closure like an E-link (row `via` entry, link in `fall_throughs`); a direct transfer or fall-through from a
closure function (a barred one included, not B itself) into B's body at a non-entry address (`into_barred`), and one
from B's body into a closure function's body other than B (`out_of_barred`; at that function's entry only for a
fall-through, c11) make D dependent (links in `transfers`, or in `fall_throughs` when a fall-through is at an entry);
direct non-entry transfers from closure functions into bodies that are not barred are listed, not followed; nothing
else is a link (no exception data, no fall-through between functions that are not barred). Every instruction row needs
a, n, m, ft and fl (DU3); the dump must hold `barred_bodies` for every bar-list entry (V4.16h).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_credit.py --draw <draw.json> --dump <dump.json>
        --bar-list <appendix.json> --function-list <function_list.json> --export <descriptions_<UTC>.jsonl>
        --verify <r137_verify_<UTC>.json> [--out-dir <dir>]

The closure is the dump's own: from each drawn stratum record, every direct call or jump (flow types UNCONDITIONAL_CALL,
CONDITIONAL_CALL, UNCONDITIONAL_JUMP, CONDITIONAL_JUMP, CALL_TERMINATOR, JUMP_TERMINATOR) to a function entry,
followed to the end, through any function (r137_verify_dump.py 19ed728a lines 67-78; r76 option (a), the part common
to every option). For each drawn record D and each barred function B in its closure: one row {drawn D, barred B, path,
B's input_status from the bar list, credited false}; the path is a shortest one, ties broken by the lowest address at
the first difference (BFS over ascending neighbours), and every consecutive pair is a link of the dump (V4.7). D counts
once in its stratum's reduction (V4.6); the accounts are those of step (3c) above (V4.9, V4.17-V4.19).
No member is replaced (V4.14). The barred functions' summaries are not read, so no status decides the credit (V4.4).
STOP (no record) on: a bar list whose SHA-256 differs from the draw's `barred.sha256` (V4.13), a drawn record on the
list (V2), `closure_complete` false or a closure function absent from the dump (V4.12), V4.16h, V4.17g, V4.20b-e, V4.20d'.
Writes <out-dir, default C:\\TSW_Analysis\\Ledger>\\r137_credit_<UTC>.json."""
import os, sys, json, bisect, hashlib, argparse, datetime, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import r137_bar as BR

LEDGER = r"C:\TSW_Analysis\Ledger"
LINK_FT = ("UNCONDITIONAL_CALL", "CONDITIONAL_CALL", "UNCONDITIONAL_JUMP", "CONDITIONAL_JUMP", "CALL_TERMINATOR", "JUMP_TERMINATOR")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"


class CreditStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] credit: {msg}"); self.msg = msg


def links(dump):
    """adjacency of the dump: function entry -> ascending entries it calls or jumps to directly (E-links)"""
    entries = {int(e, 16) for e in dump["entries"]}
    adj = {}
    for e, d in dump["functions"].items():
        ts = set()
        for i in d["ins"]:
            if i["ft"] in LINK_FT:
                for t in i["fl"]:
                    if t in entries: ts.add(t)
        adj[int(e, 16)] = sorted(ts)
    return adj, entries


# r76 (b) non-entry transfers and r85 (b) fall-throughs (HISTORY.md line 265 casts (c1)-(c3), line 970 casts (c10)-(c12);
# cases V4.16a-j, V4.16k'-V4.16v of tools/ghidra/bar_expected.json). An instruction falls through unless it is an
# unconditional jump, a return or a trap; a call falls through whatever the override or the callee's status says (c10),
# so the next address is a + n and Ghidra's flow type / recorded fall-through are not consulted for it (DU3; the dump
# fixture of HISTORY.md line 980 shows ft CALL_TERMINATOR and ff null under a CALL_RETURN override).
NO_FALL = {"JMP", "RET", "RETN", "RETF", "IRET", "IRETD", "INT3", "UD2", "HLT"}
ROW_KEYS = ("a", "n", "m", "ft", "fl")


def falls_through(i):
    return str(i["m"]).upper().split(".")[0] not in NO_FALL


def bodies_of(dump, bar):
    """{entry: (ranges, rows)} for every function of the dump and every barred function (its rows from barred_bodies)"""
    if not isinstance(dump.get("barred_bodies"), dict): raise CreditStop("the dump holds no barred_bodies (V4.16h)")
    miss = sorted(b for b in bar.addresses if hx(b) not in dump["barred_bodies"])
    if miss: raise CreditStop(f"barred_bodies lacks bar-list entries {[hx(b) for b in miss]} (V4.16h)")
    out = {}
    for e, d in dump["functions"].items(): out[int(e, 16)] = ([tuple(r) for r in d["body"]], d["ins"])
    for b in sorted(bar.addresses):
        d = dump["barred_bodies"][hx(b)]; out[b] = ([tuple(r) for r in d["body"]], d["ins"])
    for f, (_, rows) in out.items():
        for i in rows:
            if any(k not in i for k in ROW_KEYS): raise CreditStop(f"an instruction row of {hx(f)} lacks one of {ROW_KEYS} (DU3)")
    return out


def owner_index(fb):
    rng = sorted((lo, hi, f) for f, (rs, _) in fb.items() for lo, hi in rs)
    for k in range(1, len(rng)):
        if rng[k][0] <= rng[k - 1][1] and rng[k][2] != rng[k - 1][2]:
            raise CreditStop(f"bodies of {hx(rng[k - 1][2])} and {hx(rng[k][2])} overlap")
    los = [r[0] for r in rng]
    def owner(x):
        k = bisect.bisect_right(los, x) - 1
        return rng[k][2] if k >= 0 and rng[k][1] >= x else None
    return owner


def transfer_links(fb, bar, entries):
    """every link of (c1) / (c10) between the dumped bodies, and every direct non-entry transfer into a body that is not
    barred (c3, listed only). link: {kind direct|fall_through, source, target, at, t, ft, barred, direction, at_entry}"""
    owner = owner_index(fb); out, other = [], []
    for f in sorted(fb):
        for i in fb[f][1]:
            cand = []
            if i["ft"] in LINK_FT: cand += [("direct", t) for t in i["fl"]]
            if falls_through(i): cand.append(("fall_through", i["a"] + i["n"]))
            for kind, t in cand:
                g = owner(t)
                if g == f: continue                                  # inside its own body
                if kind == "direct" and t in entries: continue       # an E-link (V4.3, V4.16e)
                if g is None or (g not in bar.addresses and f not in bar.addresses):
                    if kind == "direct": other.append({"source": f, "at": i["a"], "target": g, "t": t})
                    continue                                         # (c3), (c12): not followed; fall-throughs not listed
                base = {"kind": kind, "source": f, "target": g, "at": i["a"], "t": t, "ft": i["ft"], "at_entry": t == g}
                if g in bar.addresses: out.append({**base, "barred": g, "direction": "into_barred"})
                if f in bar.addresses: out.append({**base, "barred": f, "direction": "out_of_barred"})
    out.sort(key=lambda l: (l["at"], l["t"], l["direction"]))
    return out, other


def link_record(l):
    if l["kind"] == "fall_through" and l["at_entry"]:
        return {"source_function": hx(l["source"]), "source_instruction": hx(l["at"]), "barred_function": hx(l["barred"]),
                "target_function": hx(l["target"]), "target_address": hx(l["t"]), "kind": "FALL_THROUGH",
                "at_entry": True, "direction": l["direction"]}
    return {"source_function": hx(l["source"]), "source_instruction": hx(l["at"]), "target_function": hx(l["target"]),
            "target_address": hx(l["t"]), "transfer_kind": "FALL_THROUGH" if l["kind"] == "fall_through" else l["ft"],
            "barred_function": hx(l["barred"]), "direction": l["direction"], "at_entry": l["at_entry"]}


def paths_from(adj, d):
    """shortest paths from d to every reached function; ties broken by the lowest address at the first difference"""
    parent = {d: None}; queue = collections.deque([d])
    while queue:
        x = queue.popleft()
        if x not in adj: raise CreditStop(f"closure function {hx(x)} is absent from the dump (V4.12)")
        for t in adj[x]:
            if t not in parent: parent[t] = x; queue.append(t)
    def path(b):
        p = [b]
        while parent[p[-1]] is not None: p.append(parent[p[-1]])
        return p[::-1]
    return parent, path


def drawn_stratum_records(draw):
    """every stratum record of the draw: the parent's selected entries and the entries the draw added for its sub-strata
    (V4.17b: an added record counts toward its sub-stratum only)"""
    out = {}
    for s, d in draw["strata"].items():
        for x in d["selected"]: out.setdefault(int(x["entry"], 16), s)
        for sd in d.get("sub_strata", []):
            for x in sd.get("added", []): out.setdefault(int(x["entry"], 16), s)
    return out


def credit(draw, dump, bar):
    # V4.15' (step 3d): the fixture guard is gone; any draw record is credited, and the run stops unless the dump holds
    # barred_bodies for the bar list (V4.16h, in bodies_of) and every binding can be formed (main(): bindings())
    if (draw.get("barred") or {}).get("sha256") != bar.sha256:
        raise CreditStop(f"bar list SHA-256 {bar.sha256} differs from the draw's {(draw.get('barred') or {}).get('sha256')} (V4.13)")
    if dump.get("closure_complete") is not True: raise CreditStop("the dump's closure is not complete (V4.12)")
    drawn = drawn_stratum_records(draw)
    sample = {int(x, 16) for x in draw.get("review_sample_members", [])}
    on_list = sorted((set(drawn) | sample) & bar.addresses)
    if on_list: raise CreditStop(f"drawn record(s) on the bar list: {[hx(x) for x in on_list]} (V2)")
    status = {e: s for e, s, _ in bar.entries}
    _, entries = links(dump)
    fb = bodies_of(dump, bar)                                        # V4.16h
    tl, other = transfer_links(fb, bar, entries)
    adj = {}                                                         # E-links of every dumped body, barred ones included
    for f, (_, ins) in fb.items():
        adj[f] = {t for i in ins if i["ft"] in LINK_FT for t in i["fl"] if t in entries}
    for l in tl:                                                     # (c10) (1): a fall-through into a barred entry joins it
        if l["kind"] == "fall_through" and l["at_entry"] and l["direction"] == "into_barred": adj[l["source"]].add(l["target"])
    adj = {f: sorted(ts) for f, ts in adj.items()}
    not_followed = set()

    def dep_rows(d):
        """the rows of one record (a stratum record or a review-sample member): one per barred function it depends on"""
        parent, path = paths_from(adj, d)
        clo = set(parent)
        for o in other:
            if o["source"] in clo: not_followed.add((o["at"], o["t"], o["source"], o["target"]))
        drows = []
        for b in sorted(bar.addresses):
            mine = [l for l in tl if l["barred"] == b and
                    ((l["direction"] == "into_barred" and l["source"] in clo and l["source"] != b) or
                     (l["direction"] == "out_of_barred" and l["target"] in clo and l["target"] != b))]
            if b not in parent and not mine: continue
            trs = [link_record(l) for l in mine if not (l["kind"] == "fall_through" and l["at_entry"])]
            fts = [link_record(l) for l in mine if l["kind"] == "fall_through" and l["at_entry"]]
            if b in parent: via, p = "entry", path(b)
            else:
                via = "non_entry_transfer" if trs else "fall_through_at_entry"
                first = mine[0]; p = path(first["source"] if first["direction"] == "into_barred" else first["target"])
            drows.append({"drawn": hx(d), "barred": hx(b), "via": via, "path": [hx(x) for x in p], "transfers": trs,
                          "fall_throughs": fts, "input_status": status[b], "credited": False})
        return drows

    rows, ft_entry_only = [], []
    for d in sorted(drawn):
        drows = dep_rows(d)
        if drows and all(r["via"] == "fall_through_at_entry" for r in drows): ft_entry_only.append(hx(d))
        rows += drows
    without = sorted({int(r["drawn"], 16) for r in rows})
    lostl = lambda fs: [hx(f) for f in fs if f in without]
    strata, sub_strata, shortfalls = {}, {}, []
    for s, dd in draw["strata"].items():                              # parents: one rule for all (c6; V4.9, V4.19a-e)
        sel = [int(x["entry"], 16) for x in dd["selected"]]
        lost = [f for f in sel if f in without]
        raw = len(sel); credited = raw - len(lost)
        st = {"N": dd["N"], "awf": dd["awf"], "raw": raw, "credited": credited, "members_without_credit": [hx(f) for f in lost]}
        if raw < dd["N"]:
            if dd["awf"]: st["raw_shortfall_waived_awf"] = True     # V4.19a
            else: st["draw_shortfall"] = "the raw shortfall of this stratum stands in the draw record"
        if lost and credited < dd["N"]:
            shortfalls.append({"kind": "awf_stratum" if (dd["awf"] and raw < dd["N"]) else "stratum", "stratum": s,
                               "required_minimum": dd["N"], "raw": raw, "credited": credited,
                               "members_without_credit": [hx(f) for f in lost], "disposition_required": True})
        strata[s] = st
        for sd in dd.get("sub_strata", []):                           # V4.17a-g: the members the draw counts toward M
            if "members_among_selected_entries" not in sd or "added" not in sd:
                raise CreditStop(f"sub-stratum {sd.get('name')}: the draw record lacks members_among_selected_entries or added (V4.17g)")
            mem = [int(x["entry"], 16) for x in sd["members_among_selected_entries"]] + [int(x["entry"], 16) for x in sd["added"]]
            if len(mem) != sd.get("counted") or len(set(mem)) != len(mem):
                raise CreditStop(f"sub-stratum {sd['name']}: {len(mem)} counted members in the draw record, counted = {sd.get('counted')} (V4.17g)")
            slost = [f for f in mem if f in without]; sraw = len(mem); scred = sraw - len(slost)
            e = {"stratum": s, "M": sd["M"], "raw": sraw, "credited": scred, "members_without_credit": [hx(f) for f in slost]}
            if sraw < sd["M"]: e["draw_shortfall"] = "the raw shortfall of this sub-stratum stands in the draw record"
            if slost and scred < sd["M"]:
                shortfalls.append({"kind": "sub_stratum", "stratum": s, "sub_stratum": sd["name"], "required_minimum": sd["M"],
                                   "raw": sraw, "credited": scred, "members_without_credit": [hx(f) for f in slost], "disposition_required": True})
            sub_strata[sd["name"]] = e
    members, dep, rs_ft_entry_only = [], [], []                       # V4.18a-d, V4.16t: the review sample, its own account
    for r in sorted(sample):
        drows = dep_rows(r)
        if not drows: members.append({"entry": hx(r), "credited": True}); continue
        dep.append(hx(r))
        if all(x["via"] == "fall_through_at_entry" for x in drows): rs_ft_entry_only.append(hx(r))   # V4.16o'
        for x in drows:
            members.append({"entry": hx(r), "credited": False, "barred": x["barred"],
                            "barred_dependency_path": {"via": x["via"], "path": x["path"], "transfers": x["transfers"], "fall_throughs": x["fall_throughs"]}})
    review = {"raw_size": len(sample), "barred_dependent_members": dep, "credited_size": len(sample) - len(dep), "members": members}
    return {"rows": rows, "members_without_credit": [hx(f) for f in without],
            "non_entry_transfers_not_followed": [{"source_function": hx(s), "source_instruction": hx(a), "target_function": hx(g) if g is not None else None,
                                                  "target_address": hx(t)} for a, t, s, g in sorted(not_followed)],
            "dependent_by_out_of_barred_fall_through_at_entry_only": ft_entry_only,
            "review_sample_dependent_by_out_of_barred_fall_through_at_entry_only": rs_ft_entry_only,
            "strata": strata, "sub_strata": sub_strata, "review_sample": review, "shortfalls": shortfalls,
            "check3_pass_blocked": bool(shortfalls), "selection_unchanged": True}


# V4.20b: the credit block, written in the check-4 record (r137_verify.py calls credit(), cast (c8)) and in the credit
# record; dependent_by_out_of_barred_fall_through_at_entry_only is part of it (V4.16o: "the credit block lists D"), and
# since step (7b) the review-sample list of V4.16o' (HISTORY.md line 1002 (vi))
BLOCK_KEYS = ("rows", "members_without_credit", "strata", "sub_strata", "review_sample", "shortfalls", "check3_pass_blocked",
              "non_entry_transfers_not_followed", "dependent_by_out_of_barred_fall_through_at_entry_only",
              "review_sample_dependent_by_out_of_barred_fall_through_at_entry_only")
OWN_SCRIPT = ()          # V4.20e' (HISTORY.md line 1002 (vi), supersedes V4.20e): no binding field is exempt, both script hashes included


def without_all(res):
    """every drawn function without credit: stratum records and review-sample members (V5.2b)"""
    return sorted(set(res["members_without_credit"]) | set(res["review_sample"]["barred_dependent_members"]))


def split_tallies(results, barred_addresses, without):
    """V5a, V5.2a, V5.2b: the fact and unresolved tallies of check 4 in four parts per key: raw, barred (by function),
    barred_dependent (the results whose function is without credit, by function), credited = raw - barred -
    barred_dependent"""
    out = {}
    for name, key in (("facts", lambda x: f"{x['kind']}|{x['verdict']}"), ("unresolved", lambda x: f"{x['item']}|{x['verdict']}")):
        raw, bt, dt = collections.Counter(), collections.Counter(), collections.Counter(); bf, df = set(), set()
        for r in results:
            f = r["function"]; isb = int(f, 16) in barred_addresses; isd = not isb and f in without
            if isb: bf.add(f)
            if isd: df.add(f)
            for x in r.get(name, []):
                k = key(x); raw[k] += 1
                if isb: bt[k] += 1
                elif isd: dt[k] += 1
        out[name] = {"raw": dict(sorted(raw.items())), "barred": {"functions": sorted(bf), "tallies": dict(sorted(bt.items()))},
                     "barred_dependent": {"functions": sorted(df), "tallies": dict(sorted(dt.items()))},
                     "credited": {k: raw[k] - bt[k] - dt[k] for k in sorted(raw)}}
    return out


def compare_check4(res, ver, bar):
    """V4.20b, V4.20e', V5a: the check-4 record must hold the same credit block, the same bindings (all eleven fields,
    both script hashes included) and the same four-part tallies as this credit run; any difference -> STOP"""
    if not isinstance(ver.get("credit"), dict): raise CreditStop("the check-4 record holds no credit block (V4.20b)")
    diff = [k for k in BLOCK_KEYS if ver["credit"].get(k) != res[k]] + sorted(set(ver["credit"]) - set(BLOCK_KEYS))
    if diff: raise CreditStop(f"the credit blocks of the two records differ in {diff} (V4.20b)")
    vb, mb = ver.get("bindings") or {}, res.get("bindings") or {}
    miss = [k for k in BINDING_KEYS if not vb.get(k) or not mb.get(k)]
    if miss: raise CreditStop(f"bindings missing in a record: {miss} (V4.20e')")
    diff = [k for k in BINDING_KEYS if k not in OWN_SCRIPT and vb[k] != mb[k]]
    if diff: raise CreditStop(f"the bindings of the two records differ in {diff} (V4.20e')")
    sp = split_tallies(ver.get("results", []), bar.addresses, without_all(res))
    for name, k in (("facts", "tally_facts_split"), ("unresolved", "tally_unresolved_split")):
        if ver.get(k) != sp[name]: raise CreditStop(f"{k} of the check-4 record differs from the credit record's (V5a)")
    return sp


BINDING_KEYS = ("draw_record_sha256", "selection_pipeline_sha256", "appendix_bar_list_sha256", "function_list_sha256",
                "function_list_file_sha256", "verifier_sha256", "verifier_dump_tool_sha256", "dump_sha256", "summary_tool_sha256",
                "exporter_sha256", "credit_script_sha256")


def bindings(draw, draw_path, dump, dump_path, bar, fl_path, export_path, gh=None, script_path=None):
    """V4.20c and V4.20d' (HISTORY.md lines 265 and 970 (vi)): (bindings, binding_checks); any failed comparison or missing
    value -> STOP. The pipeline, summary-tool and exporter values are those of the draw record, recomputed from the two
    files on disk with the selection's own formula (r137_validation.pipeline_sha); function_list_sha256 is the content
    hash (r137_d10_dump.function_list_sha256), function_list_file_sha256 the file hash, checked against the export
    metadata; the draw record holds no hash of the function-list file (V4.20d')."""
    import r137_d10_dump as DD, r137_validation as V
    gh = gh or os.path.dirname(os.path.abspath(__file__))
    chk = {}
    want_bar = (draw.get("barred") or {}).get("sha256")
    chk["appendix_bar_list"] = {"given": bar.sha256, "draw": want_bar, "equal": bar.sha256 == want_bar}
    fl = json.load(open(fl_path, encoding="utf-8"))
    content = DD.function_list_sha256({int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]]
                                       for x in fl["functions"] if not x.get("external")})
    trailers = {k: (((draw.get("dumps") or {}).get(k) or {}).get("trailer") or {}).get("function_list_sha256") for k in ("d10", "negthis")}
    missing = [k for k, v in trailers.items() if not v]
    if missing: raise CreditStop(f"draw record dump trailer(s) {missing} without function_list_sha256 (V4.20d')")
    chk["function_list_content"] = {"given": content, "trailers": trailers,
                                    "equal": len(set(trailers.values())) == 1 and all(v == content for v in trailers.values())}
    ex = sha(export_path)
    chk["export"] = {"given": ex, "draw": draw.get("export_sha256"), "equal": ex == draw.get("export_sha256")}
    meta_path = export_path[:-len(".jsonl")] + ".meta.json" if export_path.endswith(".jsonl") else export_path + ".meta.json"
    mf = (json.load(open(meta_path, encoding="utf-8")).get("runtime") or {}).get("function_list_file_sha256")
    if not mf: raise CreditStop("export metadata without runtime.function_list_file_sha256 (V4.20d')")
    flf = sha(fl_path)
    chk["function_list_file"] = {"given": flf, "export_metadata": mf, "equal": flf == mf}
    bad = [k for k, v in chk.items() if not v["equal"]]
    if bad: raise CreditStop(f"binding checks failed: {bad} (V4.20d')")
    a, b = sha(os.path.join(gh, "desc_flow.py")), sha(os.path.join(gh, "describe_functions.py"))
    pipe = V.pipeline_sha(a, b)
    for name, mine in (("summary_tool_sha256", a), ("exporter_sha256", b), ("selection_pipeline_sha256", pipe)):
        if draw.get(name) != mine: raise CreditStop(f"{name}: recomputed {mine} != the draw record's {draw.get(name)} (V4.20c)")
    bind = {"draw_record_sha256": sha(draw_path), "selection_pipeline_sha256": pipe, "appendix_bar_list_sha256": bar.sha256,
            "function_list_sha256": content, "function_list_file_sha256": flf, "verifier_sha256": sha(os.path.join(gh, "r137_verify.py")),
            "verifier_dump_tool_sha256": dump.get("tool_sha256"), "dump_sha256": sha(dump_path), "summary_tool_sha256": a,
            "exporter_sha256": b, "credit_script_sha256": sha(script_path or os.path.abspath(__file__))}
    gone = [k for k in BINDING_KEYS if not bind.get(k)]
    if gone: raise CreditStop(f"bindings missing: {gone} (V4.20e)")
    return bind, chk


def designation(draw):
    """FR6 (HISTORY.md line 1002 (vi), cast (c22); step 7b): `designated` is true when the draw record holds a freeze record,
    else false, with the draw's `freeze_record`; written into the check-4 record and the credit record; it changes nothing
    else (check3_pass_blocked stays the credit block's, V4.16v). Check 3 PASS is claimed only from records with
    designated true (a rule of the report)."""
    fr = draw.get("freeze_record")
    return {"designated": bool(fr and fr.get("sha256")), "freeze_record": fr or None}


def credited_tallies(verify, without):
    """V4.10: every comparison of a member without credit is kept and counts in the raw figures only"""
    raw, cred = collections.Counter(), collections.Counter()
    results = []
    for r in verify["results"]:
        c = r["function"] not in without
        results.append({"function": r["function"], "credited": c})
        for x in r["facts"]:
            raw[f"{x['kind']}|{x['verdict']}"] += 1
            if c: cred[f"{x['kind']}|{x['verdict']}"] += 1
    return {"results": results, "tally_facts_raw": dict(sorted(raw.items())), "tally_facts_credited": dict(sorted(cred.items()))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--draw", required=True); ap.add_argument("--dump", required=True)
    ap.add_argument("--bar-list", required=True); ap.add_argument("--function-list", required=True)
    ap.add_argument("--export", required=True, help="the designated export (.jsonl; its .meta.json next to it) (V4.20d')")
    ap.add_argument("--verify", required=True, help="the check-4 record of r137_verify.py (V4.20b)"); ap.add_argument("--out-dir", default=LEDGER)
    a = ap.parse_args()
    draw = json.load(open(a.draw, encoding="utf-8")); dump = json.load(open(a.dump, encoding="utf-8"))
    names = {int(e, 16): v["name"] for e, v in dump["entries"].items() if "name" in v}
    bar = BR.load(a.bar_list, a.function_list, names, required_sha256=(draw.get("barred") or {}).get("sha256"))
    res = credit(draw, dump, bar)                                     # V4.16h: stops without barred_bodies (V4.15')
    res["bindings"], res["binding_checks"] = bindings(draw, a.draw, dump, a.dump, bar, a.function_list, a.export)   # V4.15', V4.20c
    ver = json.load(open(a.verify, encoding="utf-8"))
    sp = compare_check4(res, ver, bar)                                # V4.20b, V4.20e, V5a
    res["tally_facts_split"], res["tally_unresolved_split"] = sp["facts"], sp["unresolved"]
    res.update(credited_tallies(ver, set(without_all(res))))          # V4.10
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = {"artifact_type": "check4_credit_record", "rule": "r73 (c), 106fd100 lines 9-39", "utc": stamp,
           "script_sha256": sha(os.path.abspath(__file__)), "draw": os.path.basename(a.draw), "draw_sha256": sha(a.draw),
           "dump": os.path.basename(a.dump), "dump_sha256": sha(a.dump), "bar_list": os.path.basename(a.bar_list),
           "bar_list_sha256": bar.sha256, "verify": os.path.basename(a.verify) if a.verify else None,
           "verify_sha256": sha(a.verify) if a.verify else None, **designation(draw), **res}
    os.makedirs(a.out_dir, exist_ok=True)
    p = os.path.join(a.out_dir, f"r137_credit_{stamp}.json"); json.dump(out, open(p, "w", encoding="utf-8"), indent=1)
    print(f"rows {len(res['rows'])}; members without credit {len(res['members_without_credit'])}; shortfalls {len(res['shortfalls'])}")
    print(p)


if __name__ == "__main__":
    main()
