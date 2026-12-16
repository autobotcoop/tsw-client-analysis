"""READ_ONLY comparison of B1 and B2 (r125 as cast by (c122)-(c124) of HISTORY.md line 1396, replaced in part by (c131)-(c133) of line 1401;
cases BC1, BC2, BC2b, BC2c, BC6, BC8, BC9, BC12, BC13 of next_batch\\expected_cases_line1396.json and BC3, BC4, BC4b, BC5, BC7, BC10, BC11,
BC14-BC18 of next_batch\\expected_cases_line1401.json, Fable-derived). It is no script of the freeze record.
  The universe: every function with a class of r121, that B2 flags, or on which a variant run has an effect; each with both rules.
  B1(f, rule): the class names the rule (BOTH for either). B2(f, rule): an accepted instruction of the rule, listed by address.
  AGREEMENT: B1 = B2. B1_ONLY_EXPECTED_PROPAGATED_EFFECT: B1 true, B2 false and a listed chain of calls from f to a function with B1 and
  B2 true for that rule on which every callee's summary differs between the final run and the run with that rule reverted.
  B2_ONLY_LOCAL_INSTRUCTION_EFFECT ((c131), r127 (a)): B1 false, B2 true, the instruction by address, and the reversion of that same rule
  leaves the final record AND the final summary unchanged (the both-rule variant is no part of the condition). UNEXPLAINED: every other
  mismatch; a function without a v3 entry with a mismatch is UNEXPLAINED and marked so.
  The aggregate per function: AGREEMENT, B1_DIRECTION_ONLY, B2_DIRECTION_ONLY or BOTH (at least one difference in each direction), with
  the yes / no value `unexplained` and the subclass mark with `review_required` beside it.
  Formal impact ((c133)): condition 1, a failing declared check is a discrepancy of the record (STOP) and every difference among its
  elements has `formal_impact` true with STATED_INVARIANT (sum, equality, input hash) or OTHER_FORMAL_CONSTRUCT with a description
  (form other, r131 conduct); condition 2, an UNEXPLAINED pair has it true for each construct its function stands in; condition 3, a
  first- or second-class pair has it false unless condition 1 holds. `formal_impact_kinds` in the order of R123 241-251 with the seventh
  value last; `formal_impact_kind` its first value or null.
  Returned (the list for the row B1B2): every UNEXPLAINED pair, every difference with `formal_impact` true, every discrepancy. A
  second-class pair whose function is in the draw or a credited figure stands in `reported_not_returned` with its membership.
Opus-derived (stated in the batch record): the name and place; the arguments; the constructs file (`draw`, `credited_coverage`,
`credited_review_count`, `required_stratum_minimum` as lists of functions, `inputs` as files with hashes); the credited hand-review
population taken from the classify result's review list; the elements of each declared check; the result layout.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\r125_b1b2_compare.py --run-result <f> <sha> --classify-result <f> <sha>
        --v3 <records> <sha> <summaries> <sha> --b2 <f> <sha> --callees <f> <sha> --barred <f> <sha> --constructs <f> <sha> [--out-dir <dir>]
Writes <out-dir, default C:\\TSW_Analysis\\Ledger>\\r125_b1b2_compare_<UTC>.json in every case (never overwrites); exit 0, 1 on a STOP."""
import os, sys, json, hashlib, argparse, datetime, importlib.util
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
GH = os.path.dirname(os.path.abspath(__file__))
RULES = ("alignment", "lea_esp")
RULE_OF = {"ALIGNMENT": {"alignment"}, "LEA_ESP": {"lea_esp"}, "BOTH": {"alignment", "lea_esp"}}
AG, C1, C2, UX = "AGREEMENT", "B1_ONLY_EXPECTED_PROPAGATED_EFFECT", "B2_ONLY_LOCAL_INSTRUCTION_EFFECT", "UNEXPLAINED"
KINDS = ("DRAW_MEMBERSHIP", "CREDITED_COVERAGE", "CREDITED_HAND_REVIEW_POPULATION", "CREDITED_REVIEW_COUNT", "REQUIRED_STRATUM_MINIMUM",
         "STATED_INVARIANT", "OTHER_FORMAL_CONSTRUCT")
CONSTRUCT_KIND = {"draw": "DRAW_MEMBERSHIP", "credited_coverage": "CREDITED_COVERAGE", "credited_review_count": "CREDITED_REVIEW_COUNT",
                  "required_stratum_minimum": "REQUIRED_STRATUM_MINIMUM"}
FORMS = ("sum", "equality", "input hash", "other")
DECLARED_CHECKS = {
    "BC11-pairs-sum": {"form": "sum"}, "BC11-functions-sum": {"form": "sum"}, "VB9-sum": {"form": "sum"}, "VB10-control": {"form": "equality"},
    "credited-equality": {"form": "equality"}, "inputs": {"form": "input hash"},
    "VB14-review-list": {"form": "other", "description": "the hand-review list of the classify result holds every member of the subclass"},
    "BC10-fields": {"form": "other", "description": "the three fields of formal impact of every difference agree as (c133) states (BC10)"},
}


class Stop(Exception):
    pass


def declared_ok(dc):
    for k, v in dc.items():
        if v.get("form") not in FORMS: raise Stop(f"the check {k} has no declared form ((c132))")
        if v["form"] == "other" and not str(v.get("description") or "").strip(): raise Stop(f"the check {k} of the form other has no description ((c132))")


def pinned(p, h, what):
    if not p or not os.path.isfile(p) or sha(p) != str(h).lower(): raise Stop(f"{what} does not have the SHA-256 given")
    return {"path": os.path.abspath(p), "sha256": sha(p)}


def chain(f, rule, callees, b1, b2, sum_changed):
    """A listed chain f -> ... -> h with B1 and B2 true for the rule at h and every callee's summary changed under the rule's reversion."""
    seen, stack = {f}, [[f]]
    while stack:
        path = stack.pop(0)
        for g in callees.get(path[-1], []):
            if g in seen or not sum_changed(g, rule): continue
            if b1(g, rule) and b2(g, rule): return path + [g]
            seen.add(g); stack.append(path + [g])
    return None


def compare(cls_res, outs, final, v3, b2, callees, constructs, both=None):
    fn = cls_res["functions"]
    eq = {e["function"] for e in cls_res.get("equal_with_variant_effect", [])}
    sub = set(cls_res.get("subclass", []))
    ch = lambda k, v, part: (outs[v].get(k) or (None, None))[part] != (final.get(k) or (None, None))[part]
    effect = {k for k in final if any(ch(k, v, 0) or ch(k, v, 1) for v in outs)}
    if both is not None: effect |= {k for k in set(final) | set(both) if both.get(k) != final.get(k)}   # (c122): the both-rule variant too (E3)
    b2f = {k for k, x in b2.items() if any(x.get(r) for r in RULES)}
    universe = sorted(set(fn) | b2f | effect | eq)
    B1 = lambda k, r: r in RULE_OF.get(fn.get(k, {}).get("class"), set())
    B2 = lambda k, r: bool((b2.get(k) or {}).get(r))
    sumch = lambda k, r: ch(k, r, 1)
    pairs, aggs = [], {}
    for k in universe:
        ps = []
        for r in RULES:
            b1, bb = B1(k, r), B2(k, r); p = {"function": k, "rule": r, "b1": b1, "b2": bb}
            if b1 == bb: p["class"] = AG
            elif k not in v3: p.update({"class": UX, "without_v3_entry": True})
            elif b1:
                c = chain(k, r, callees, B1, B2, sumch)
                p.update({"class": C1, "chain": c} if c else {"class": UX})
            else:
                rec_ch, sum_ch = ch(k, r, 0), ch(k, r, 1)
                p["instructions"] = list(b2[k][r]); p["same_rule_reversion_changes"] = {"record": rec_ch, "summary": sum_ch}
                p["class"] = C2 if p["instructions"] and not rec_ch and not sum_ch else UX
            ps.append(p)
        d1 = any(p["class"] != AG and p["b1"] for p in ps); d2 = any(p["class"] != AG and p["b2"] for p in ps)
        aggs[k] = {"aggregate": "BOTH" if d1 and d2 else "B1_DIRECTION_ONLY" if d1 else "B2_DIRECTION_ONLY" if d2 else "AGREEMENT",
                   "unexplained": any(p["class"] == UX for p in ps), "subclass_member": k in sub,
                   "review_required": bool(fn.get(k, {}).get("review_required")) if k in sub else None}
        pairs += ps
    return universe, pairs, aggs


def impact(pairs, cls_res, constructs, failing):
    """(c133): the three fields on every difference; failing = {check: (form, description, elements)}."""
    rl = cls_res.get("review_list", {}); chr_pop = set(rl.get("credit_eligible_three_classes", []))
    member = {kind: set(constructs.get(c, [])) for c, kind in CONSTRUCT_KIND.items()}; member["CREDITED_HAND_REVIEW_POPULATION"] = chr_pop
    for p in pairs:
        if p["class"] == AG: continue
        kinds, desc = set(), []
        for name, (form, d, elements) in failing.items():
            if p["function"] in elements:
                if form == "other":
                    kinds.add("OTHER_FORMAL_CONSTRUCT")
                    desc.append(f"the failing check {name} ({d}); under r131 point 1 (a) the kind is STATED_INVARIANT")
                else: kinds.add("STATED_INVARIANT")
        if p["class"] == UX:
            kinds |= {kind for kind, s in member.items() if p["function"] in s}
        p["formal_impact_kinds"] = [x for x in KINDS if x in kinds]
        p["formal_impact"] = bool(p["formal_impact_kinds"]); p["formal_impact_kind"] = p["formal_impact_kinds"][0] if p["formal_impact_kinds"] else None
        if "OTHER_FORMAL_CONSTRUCT" in kinds: p["formal_impact_other_description"] = "; ".join(desc)


def own_fields_check(pairs):
    """BC10 -> list of failures."""
    bad = []
    for p in pairs:
        if p["class"] == AG: continue
        fi, k, ks, od = p.get("formal_impact"), p.get("formal_impact_kind"), p.get("formal_impact_kinds"), p.get("formal_impact_other_description")
        ok = isinstance(fi, bool) and isinstance(ks, list) and all(x in KINDS for x in ks) and len(set(ks)) == len(ks) \
            and ks == [x for x in KINDS if x in ks] and fi == bool(ks) and k == (ks[0] if ks else None) \
            and (("OTHER_FORMAL_CONSTRUCT" in ks) == (od is not None)) and (od is None or str(od).strip() != "")
        if not ok: bad.append(f"BC10 {p['function']}/{p['rule']}")
    return bad


def checks(universe, pairs, aggs, cls_res, run, barred, bdep, input_ok):
    """The declared checks -> {failing check: (form, description, elements)}."""
    f = {}; dc = DECLARED_CHECKS; U = set(universe)
    cnt = {c: sum(1 for p in pairs if p["class"] == c) for c in (AG, C1, C2, UX)}
    if len(pairs) != sum(cnt.values()) or len(pairs) != 2 * len(universe): f["BC11-pairs-sum"] = U
    ac = {}
    for a in aggs.values(): ac[a["aggregate"]] = ac.get(a["aggregate"], 0) + 1
    if len(aggs) != sum(ac.values()) or len(aggs) != len(universe): f["BC11-functions-sum"] = U
    F, fn = cls_res.get("figures", {}), cls_res.get("functions", {})
    if F.get("raw_changed") != F.get("alignment_only", 0) + F.get("lea_only", 0) + F.get("both", 0) + F.get("other_cause", 0): f["VB9-sum"] = set(fn)
    if run.get("control_differences_count") not in (0, None) or run.get("stop") is not None: f["VB10-control"] = U
    three = {k for k, x in fn.items() if x.get("class") in RULE_OF}
    cred = set(cls_res.get("review_list", {}).get("credit_eligible_three_classes", []))
    if cred != three - barred - bdep: f["credited-equality"] = three | cred
    if not input_ok: f["inputs"] = U
    missing = set(cls_res.get("subclass", [])) - set(cls_res.get("review_list", {}).get("subclass_apart", []))
    if missing: f["VB14-review-list"] = missing
    return {k: (dc[k]["form"], dc[k].get("description"), v) for k, v in f.items()}, cnt, ac


def main(argv=None):
    ap = argparse.ArgumentParser()
    for k in ("--run-result", "--classify-result", "--b2", "--callees", "--barred", "--constructs"): ap.add_argument(k, nargs=2, required=True)
    ap.add_argument("--v3", nargs=4, required=True); ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args(argv)
    rec = {"artifact": "r125_b1b2_compare", "utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "script_sha256": sha(os.path.abspath(__file__)),
           "basis": "(c122)-(c124) of HISTORY.md line 1396 as (c131)-(c133) of line 1401 replace them; opus-derived layout", "declared_checks": DECLARED_CHECKS, "stop": None}
    rc = 1
    try:
        declared_ok(DECLARED_CHECKS)
        spec = importlib.util.spec_from_file_location("r119_variants_lib", os.path.join(GH, "r119_variants.py")); V = importlib.util.module_from_spec(spec); spec.loader.exec_module(V)
        rec["r119_variants_sha256"] = sha(os.path.join(GH, "r119_variants.py"))
        ins = {"run_result": pinned(*a.run_result, "the run result"), "classify_result": pinned(*a.classify_result, "the classify result"),
               "v3_records": pinned(a.v3[0], a.v3[1], "the v3 records"), "v3_summaries": pinned(a.v3[2], a.v3[3], "the v3 summaries"),
               "b2": pinned(*a.b2, "the B2 file"), "callees": pinned(*a.callees, "the callees file"), "barred": pinned(*a.barred, "the barred file"),
               "constructs": pinned(*a.constructs, "the constructs file")}
        rec["inputs"] = ins
        run = json.load(open(a.run_result[0], encoding="utf-8")); cls_res = json.load(open(a.classify_result[0], encoding="utf-8"))
        if cls_res.get("artifact") != "r119_variants" or cls_res.get("mode") != "classify": raise Stop("the classify result is no classify result of r119_variants.py")
        listed = set(run.get("listed_fields") or [])
        outs = {v: V.load_output(run["variants"][v]["records"]["path"], run["variants"][v]["summaries"]["path"], listed) for v in RULES}
        for v in RULES + ("both",):
            for part in ("records", "summaries"): pinned(run["variants"][v][part]["path"], run["variants"][v][part]["sha256"], f"the {v} {part}")
        both = V.load_output(run["variants"]["both"]["records"]["path"], run["variants"]["both"]["summaries"]["path"], listed)
        final = V.load_output(run["final"]["records"]["path"], run["final"]["summaries"]["path"], listed)
        v3 = V.load_output(a.v3[0], a.v3[2], listed)
        b2 = json.load(open(a.b2[0], encoding="utf-8"))["functions"]; callees = json.load(open(a.callees[0], encoding="utf-8"))
        bf = json.load(open(a.barred[0], encoding="utf-8")); constructs = json.load(open(a.constructs[0], encoding="utf-8"))
        input_ok = True; rec["construct_inputs"] = []
        for name, e in (constructs.get("inputs") or {}).items():
            okh = os.path.isfile(e.get("path", "")) and sha(e["path"]) == e.get("sha256"); input_ok &= okh
            rec["construct_inputs"].append({"name": name, "path": e.get("path"), "sha256": e.get("sha256"), "holds": okh})
        universe, pairs, aggs = compare(cls_res, outs, final, v3, b2, callees, constructs, both)
        failing, cnt, ac = checks(universe, pairs, aggs, cls_res, run, set(bf["barred"]), set(bf["barred_dependent"]), input_ok)
        impact(pairs, cls_res, constructs, failing)
        bad = own_fields_check(pairs)
        if bad: failing["BC10-fields"] = (DECLARED_CHECKS["BC10-fields"]["form"], DECLARED_CHECKS["BC10-fields"]["description"], {b.split()[1].split("/")[0] for b in bad})
        rec["universe"] = universe; rec["pairs"] = pairs; rec["aggregates"] = aggs
        rec["counts"] = {"pairs": len(pairs), "by_class": cnt, "functions": len(aggs), "by_aggregate": ac}
        drawish = set(constructs.get("draw", [])) | set(constructs.get("credited_coverage", [])) | set(constructs.get("credited_review_count", []))
        rec["reported_not_returned"] = [{"function": p["function"], "rule": p["rule"], "draw": p["function"] in set(constructs.get("draw", [])),
                                         "credited_figure": p["function"] in drawish - set(constructs.get("draw", []))}
                                        for p in pairs if p["class"] == C2 and p["function"] in drawish and not p.get("formal_impact")]
        rec["returned"] = [{"function": p["function"], "rule": p["rule"], "class": p["class"]} for p in pairs if p["class"] == UX or p.get("formal_impact")]
        rec["discrepancies"] = [{"check": k, "form": v[0], "description": v[1], "elements": sorted(v[2])} for k, v in failing.items()]
        if failing: raise Stop("a discrepancy of the record: " + ", ".join(sorted(failing)) + " (back to Fable)")
        rc = 0
    except Stop as e:
        rec["stop"] = str(e)
    except Exception as e:
        rec["stop"] = f"{type(e).__name__}: {e}"
    os.makedirs(a.out_dir, exist_ok=True)
    out = os.path.join(a.out_dir, f"r125_b1b2_compare_{rec['utc']}.json"); n = 1
    while os.path.exists(out): out = os.path.join(a.out_dir, f"r125_b1b2_compare_{rec['utc']}_{n}.json"); n += 1
    json.dump(rec, open(out, "x", encoding="utf-8"), indent=1)
    print("STOP:" if rc else "done:", rec["stop"] or f"{len(rec.get('returned', []))} returned"); print(out, sha(out)[:8]); return rc, out


if __name__ == "__main__":
    sys.exit(main()[0])
