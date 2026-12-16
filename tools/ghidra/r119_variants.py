"""READ_ONLY variant script of r119 (cast (c104) of HISTORY.md line 1386 as (c112) of line 1389, (c121) of line 1396 and (c129), (c130),
(c132), (c137) of line 1401 revise it; cases VB4, VB5, VB7, VB8, VB10, VB11 of next_batch\\expected_cases_line1386.json, VB1, VB2, VB3,
VB3b, VB6, VB9, VB13 of next_batch\\expected_cases_line1389.json and VB6b-VB6f, VB14, VB15 of next_batch\\expected_cases_line1401.json,
Fable-derived). It is no script of the freeze record; the final tool is never changed in place.
--run (VB10, VB11): each variant is a copy of the tool files with exact replacements, each replacement matching as often as the spec
  states or STOP; four whole-program runs: `none` (the control), `alignment` (the bounded-alignment rule alone reverted), `lea_esp` (the
  `lea esp` rule alone reverted), `both` (the two lists together, formed here); the control must equal the final tool's output on every
  record and summary, the listed fields aside, else STOP; the tool files in place hold their hashes of before and after.
--classify: per function present in v3 and the final v4 (r121 by causal effect, (c112)): ALIGNMENT / LEA_ESP / BOTH / OTHER_CAUSE by
  which one-rule reversion changes the final record or summary; the four restoration fields; for OTHER_CAUSE the four fields of (c129) and
  the subclass; the functions equal between v3 and the final v4 on which a variant has an effect (VB13), those of them that only the
  both-rule variant changes listed apart under r132 option (b) (conduct (c137)); B1 (the three classes) against B2 (an accepted instruction
  of the rule in the body ranges) at the function level, `B1 alone` with the B1 callees named and `B2 alone`; the unmatched entries; the
  barred and barred-dependent lists; the hand-review list; the subclass's five figures (c130); the credited review population, no member
  of the subclass in it (r133 (a), conduct); the nine lines of R9 409-425. The result's own checks are declared below with their form
  ((c132)); a check without a declared form is refused when the script starts; a failing check: STOP, back to Fable.
Opus-derived (stated in the batch record): the name and place; the spec layout (tool files, replacements per one-rule variant, the
command template with {tool_dir} and {out_dir}, the output names, the listed fields); `both` formed as the two lists applied together;
the input layouts (records jsonl keyed by `function`; summaries with `s` and `d` keyed by entry as describe_functions.summary_dump writes
them; B2 per function with the accepted instruction addresses per rule and the two counts; callees; the barred file; the reviews list);
the subclass's reviewed figures formed from an optional reviews list (none given: zero); the result layout.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\r119_variants.py --run --spec <spec> <sha> --work <new dir> [--out-dir <dir>]
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\r119_variants.py --classify --run-result <file> <sha> --v3 <records> <sha>
        <summaries> <sha> --b2 <file> <sha> --callees <file> <sha> --barred <file> <sha> [--reviews <file> <sha>] [--out-dir <dir>]
Writes <out-dir, default C:\\TSW_Analysis\\Ledger>\\r119_variants_<mode>_<UTC>.json in every case (never overwrites); exit 0, 1 on a STOP."""
import os, sys, json, shutil, hashlib, argparse, datetime, subprocess
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
CLASSES = ("ALIGNMENT", "LEA_ESP", "BOTH", "OTHER_CAUSE")
RULES = ("alignment", "lea_esp")
NOTE_RESTORES = "BOTH_RULES_REQUIRED_FOR_V3_RESTORATION"
NOTE_JOINT = "BOTH_RULES_HAVE_JOINT_EFFECT_WITH_OTHER_V4_CHANGE"
REST = ("v3_restored_by_alignment_only", "v3_restored_by_lea_only", "v3_restored_by_both", "v3_not_restored_by_these_variants")
# (c132): every stated check with its form (sum, equality, input hash, other); `other` carries its description
DECLARED_CHECKS = {
    "VB9-sum": {"form": "sum"}, "VB9-fourth-field": {"form": "equality"}, "VB15-sum": {"form": "sum"},
    "VB14-subclass-raw": {"form": "sum"}, "VB14-subclass-reviewed": {"form": "sum"}, "VB14-credited": {"form": "equality"},
    "VB14-review-list": {"form": "other", "description": "the hand-review list holds every credit-eligible function of the three classes, every member of the subclass and every function of r132, and no function of OTHER_CAUSE without review_required"},
    "VB6e-fields": {"form": "other", "description": "the four fields of OTHER_CAUSE agree with one another as (c129) states"},
    "VB10-control": {"form": "equality"}, "VB10-tool-hashes": {"form": "input hash"}, "VB11-replacements": {"form": "equality"},
    "inputs": {"form": "input hash"},
}
FORMS = ("sum", "equality", "input hash", "other")


class Stop(Exception):
    pass


def declared_ok(dc=None):
    dc = DECLARED_CHECKS if dc is None else dc
    for k, v in dc.items():
        if v.get("form") not in FORMS: raise Stop(f"the check {k} has no declared form ((c132))")
        if v["form"] == "other" and not str(v.get("description") or "").strip(): raise Stop(f"the check {k} of the form other has no description ((c132))")


def pinned(p, h, what):
    if not p or not os.path.isfile(p) or sha(p) != str(h).lower(): raise Stop(f"{what} does not have the SHA-256 given")
    return {"path": os.path.abspath(p), "sha256": sha(p)}


# ---------------------------------------------------------------- outputs
def load_output(records, summaries, listed):
    """-> {entry: (record without the listed fields, summary)}"""
    out = {}
    with open(records, encoding="utf-8") as f:
        for line in f:
            if not line.strip(): continue
            r = json.loads(line); k = r["function"]
            if k in out: raise Stop(f"{os.path.basename(records)}: {k} twice")
            out[k] = [{x: v for x, v in r.items() if x not in listed}, None]
    s = json.load(open(summaries, encoding="utf-8"))
    for k in set(s.get("s", {})) | set(s.get("d", {})):
        out.setdefault(k, [None, None])[1] = [s.get("s", {}).get(k), s.get("d", {}).get(k)]
    return {k: (json.dumps(v[0], sort_keys=True), json.dumps(v[1], sort_keys=True)) for k, v in out.items()}


# ---------------------------------------------------------------- --run
def apply(text, reps, name):
    for r in reps:
        n = text.count(r["old"])
        if n != r["count"]: raise Stop(f"VB11: in {name} the replacement {r['old'][:60]!r} matches {n} times, the spec states {r['count']}")
        text = text.replace(r["old"], r["new"])
    return text


def run_mode(a, rec):
    spec_ref = pinned(a.spec[0], a.spec[1], "the spec"); rec["spec"] = spec_ref
    sp = json.load(open(a.spec[0], encoding="utf-8")); listed = set(sp.get("listed_fields") or [])
    tool = [os.path.abspath(p) for p in sp["tool_files"]]; before = {p: sha(p) for p in tool}
    if os.path.exists(a.work): raise Stop(f"the work folder exists: {a.work}")
    var = {"none": [], "alignment": sp["variants"]["alignment"], "lea_esp": sp["variants"]["lea_esp"]}
    var["both"] = var["alignment"] + var["lea_esp"]
    if not var["alignment"] or not var["lea_esp"]: raise Stop("a one-rule variant without a replacement")
    rec["variants"] = {}
    for v, reps in var.items():
        td = os.path.join(a.work, v, "tool"); od = os.path.join(a.work, v, "out"); os.makedirs(td); os.makedirs(od)
        for p in tool:
            name = os.path.basename(p); t = open(p, encoding="utf-8").read()
            mine = [r for r in reps if r["file"] == name]
            open(os.path.join(td, name), "w", encoding="utf-8", newline="").write(apply(t, mine, name))
        unknown = {r["file"] for r in reps} - {os.path.basename(p) for p in tool}
        if unknown: raise Stop(f"VB11: replacements for files that are not tool files: {sorted(unknown)}")
        cmd = [c.replace("{tool_dir}", td).replace("{out_dir}", od) for c in sp["command"]]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=int(sp.get("timeout", 86400)))
        if r.returncode != 0: raise Stop(f"the run {v} ended with exit code {r.returncode}: {r.stderr.strip()[-300:]}")
        outs = {k: os.path.join(od, sp["outputs"][k]) for k in ("records", "summaries")}
        rec["variants"][v] = {"replacements": len(reps), "exit": 0, **{k: {"path": p, "sha256": sha(p)} for k, p in outs.items()},
                              "tool_files": {os.path.basename(p): sha(os.path.join(td, os.path.basename(p))) for p in tool}}
    fin = sp["final"]; rec["final"] = {k: pinned(fin[k][0], fin[k][1], f"the final {k}") for k in ("records", "summaries")}
    ctl = load_output(rec["variants"]["none"]["records"]["path"], rec["variants"]["none"]["summaries"]["path"], listed)
    final = load_output(rec["final"]["records"]["path"], rec["final"]["summaries"]["path"], listed)
    diff = sorted(k for k in set(ctl) | set(final) if ctl.get(k) != final.get(k))
    rec["control_differences"] = diff[:50]; rec["control_differences_count"] = len(diff)
    if diff: raise Stop(f"VB10: the run with nothing reverted differs from the final tool on {len(diff)} function(s)")
    after = {p: sha(p) for p in tool}
    rec["tool_files_in_place"] = {os.path.basename(p): before[p] for p in tool}
    if after != before: raise Stop("VB10: a tool file in place changed")
    rec["listed_fields"] = sorted(listed)


# ---------------------------------------------------------------- --classify
def classify(v3, final, al, le, bo, b2, callees, barred, bdep, reviews):
    res = {"functions": {}, "unmatched": {"v3_only": sorted(set(v3) - set(final)), "v4_only": sorted(set(final) - set(v3))}}
    common = sorted(set(v3) & set(final))
    raw = [k for k in common if v3[k] != final[k]]
    effect_equal = []
    for k in common:
        a, l, b = al.get(k) != final[k], le.get(k) != final[k], bo.get(k) != final[k]
        if v3[k] == final[k]:
            if a or l or b:
                e = {"function": k, "alignment_changes_final": a, "lea_changes_final": l, "both_rule_variant_changes_final": b}
                if b and not a and not l:   # r132 (b), conduct (c137)
                    e.update(r132=True, review_required=True, mark="equal between v3 and the final v4")
                effect_equal.append(e)
            continue
        cls = "BOTH" if a and l else "ALIGNMENT" if a else "LEA_ESP" if l else "OTHER_CAUSE"
        f = {"class": cls, "alignment_changes_final": a, "lea_changes_final": l}
        f[REST[0]] = al.get(k) == v3[k]; f[REST[1]] = le.get(k) == v3[k]; f[REST[2]] = bo.get(k) == v3[k]
        f[REST[3]] = not (f[REST[0]] or f[REST[1]] or f[REST[2]])
        if cls == "OTHER_CAUSE":
            first, second = b, bo.get(k) == v3[k]
            f.update(both_rule_variant_changes_final=first, both_rule_variant_restores_v3=second, review_required=first,
                     classification_note=(NOTE_RESTORES if second else NOTE_JOINT) if first else None)
        res["functions"][k] = f
    fn = res["functions"]
    b1 = {k for k, f in fn.items() if f["class"] in CLASSES[:3]}
    b2f = {k for k, x in b2.items() if any(x.get(r) for r in RULES)}
    sub = sorted(k for k, f in fn.items() if f["class"] == "OTHER_CAUSE" and f["both_rule_variant_changes_final"])
    r132 = sorted(e["function"] for e in effect_equal if e.get("r132"))
    res["b1_alone"] = [{"function": k, "b1_callees": sorted(set(callees.get(k, [])) & b1)} for k in sorted(b1 - b2f)]
    res["b2_alone"] = sorted(b2f - b1)
    res["equal_with_variant_effect"] = effect_equal
    res["subclass"] = sub; res["r132_functions"] = r132
    res["barred"] = sorted(b1 & barred); res["barred_dependent"] = sorted(b1 & bdep)
    credited = sorted(b1 - barred - bdep)
    res["review_list"] = {"credit_eligible_three_classes": credited, "subclass_apart": sub, "r132_apart": r132}
    sb, sd = [k for k in sub if k in barred], [k for k in sub if k in bdep and k not in barred]
    rv = [k for k in sub if k in reviews]
    res["subclass_figures"] = {"raw": len(sub), "barred": len(sb), "barred_dependent": len(sd), "neither": len(sub) - len(sb) - len(sd),
                               "reviewed": len(rv), "credited_reviewed": len([k for k in rv if k not in barred and k not in bdep]),
                               "reviewed_barred": len([k for k in rv if k in sb]), "reviewed_barred_dependent": len([k for k in rv if k in sd])}
    cnt = {c: sum(1 for f in fn.values() if f["class"] == c) for c in CLASSES}
    oc = [f for f in fn.values() if f["class"] == "OTHER_CAUSE"]
    res["figures"] = {"raw_changed": len(raw), "alignment_only": cnt["ALIGNMENT"], "lea_only": cnt["LEA_ESP"], "both": cnt["BOTH"],
                      "other_cause": cnt["OTHER_CAUSE"], "other_cause_note_restores": sum(1 for f in oc if f["classification_note"] == NOTE_RESTORES),
                      "other_cause_note_joint": sum(1 for f in oc if f["classification_note"] == NOTE_JOINT),
                      "other_cause_rest": sum(1 for f in oc if f["classification_note"] is None),
                      "b1b2_disagreement": len(res["b1_alone"]) + len(res["b2_alone"]), "barred": len(res["barred"]),
                      "barred_dependent": len(res["barred_dependent"]), "credited_review_population": len(credited),
                      "unmatched": len(res["unmatched"]["v3_only"]) + len(res["unmatched"]["v4_only"]),
                      "equal_with_variant_effect": len(effect_equal), "r132": len(r132)}
    res["r132_options"] = {"a": "the subclass is within OTHER_CAUSE; the function is counted and listed with those of VB13 and not reviewed",
                           "b": "it is reviewed as a member is, with the first field and review_required true, a mark of its own and a figure of its own outside OTHER_CAUSE and the five figures",
                           "taken": "b (conduct (c137) until the word)"}
    res["_raw"] = raw; res["_credited"] = credited
    return res


def own_check(res, barred, bdep):
    """The declared checks on the result -> list of failures (VB6e, VB9, VB14, VB15)."""
    p = []; fn = res["functions"]; F = res["figures"]
    if F["raw_changed"] != F["alignment_only"] + F["lea_only"] + F["both"] + F["other_cause"] or F["raw_changed"] != len(fn): p.append("VB9-sum")
    for k, f in fn.items():
        if f.get(REST[3]) != (not (f.get(REST[0]) or f.get(REST[1]) or f.get(REST[2]))): p.append(f"VB9-fourth-field {k}")
        if f["class"] == "OTHER_CAUSE":
            a1, a2, rr, note = f.get("both_rule_variant_changes_final"), f.get("both_rule_variant_restores_v3"), f.get("review_required"), f.get("classification_note")
            ok = isinstance(a1, bool) and isinstance(a2, bool) and not (a2 and not a1) and rr == a1 and \
                 note == ((NOTE_RESTORES if a2 else NOTE_JOINT) if a1 else None)
            if not ok: p.append(f"VB6e-fields {k}")
        elif any(x in f for x in ("both_rule_variant_changes_final", "both_rule_variant_restores_v3", "review_required", "classification_note")):
            p.append(f"VB6e-fields {k} (a one-rule class carries the fields)")
    if F["other_cause"] != F["other_cause_note_restores"] + F["other_cause_note_joint"] + F["other_cause_rest"]: p.append("VB15-sum")
    S = res["subclass_figures"]
    if S["raw"] != S["barred"] + S["barred_dependent"] + S["neither"]: p.append("VB14-subclass-raw")
    if S["reviewed"] != S["credited_reviewed"] + S["reviewed_barred"] + S["reviewed_barred_dependent"]: p.append("VB14-subclass-reviewed")
    three = {k for k, f in fn.items() if f["class"] in CLASSES[:3]}
    want = sorted(three - barred - bdep); rl = res["review_list"]
    if rl["credit_eligible_three_classes"] != want or F["credited_review_population"] != len(want) or set(want) & set(res["subclass"]): p.append("VB14-credited")
    listed = set(rl["credit_eligible_three_classes"]) | set(rl["subclass_apart"]) | set(rl["r132_apart"])
    sub = {k for k, f in fn.items() if f["class"] == "OTHER_CAUSE" and f.get("both_rule_variant_changes_final")}
    if not sub <= set(rl["subclass_apart"]) or set(res["r132_functions"]) - set(rl["r132_apart"]): p.append("VB14-review-list (a member missing)")
    if any(fn.get(k, {}).get("class") == "OTHER_CAUSE" and not fn[k].get("review_required") for k in listed): p.append("VB14-review-list (OTHER_CAUSE without review_required)")
    return p


def classify_mode(a, rec):
    rr = pinned(a.run_result[0], a.run_result[1], "the run result"); run = json.load(open(a.run_result[0], encoding="utf-8"))
    if run.get("artifact") != "r119_variants" or run.get("mode") != "run" or run.get("stop") is not None: raise Stop("the run result is no complete run of this script")
    listed = set(run.get("listed_fields") or [])
    ins = {"run_result": rr, "v3_records": pinned(a.v3[0], a.v3[1], "the v3 records"), "v3_summaries": pinned(a.v3[2], a.v3[3], "the v3 summaries"),
           "b2": pinned(a.b2[0], a.b2[1], "the B2 file"), "callees": pinned(a.callees[0], a.callees[1], "the callees file"),
           "barred": pinned(a.barred[0], a.barred[1], "the barred file")}
    if a.reviews: ins["reviews"] = pinned(a.reviews[0], a.reviews[1], "the reviews list")
    outs = {}
    for v in ("alignment", "lea_esp", "both"):
        x = run["variants"][v]; pinned(x["records"]["path"], x["records"]["sha256"], f"the {v} records"); pinned(x["summaries"]["path"], x["summaries"]["sha256"], f"the {v} summaries")
        outs[v] = load_output(x["records"]["path"], x["summaries"]["path"], listed)
    fin = run["final"]; pinned(fin["records"]["path"], fin["records"]["sha256"], "the final records"); pinned(fin["summaries"]["path"], fin["summaries"]["sha256"], "the final summaries")
    final = load_output(fin["records"]["path"], fin["summaries"]["path"], listed); v3 = load_output(a.v3[0], a.v3[2], listed)
    b2 = json.load(open(a.b2[0], encoding="utf-8"))["functions"]; callees = json.load(open(a.callees[0], encoding="utf-8"))
    bf = json.load(open(a.barred[0], encoding="utf-8")); barred, bdep = set(bf["barred"]), set(bf["barred_dependent"])
    reviews = set(json.load(open(a.reviews[0], encoding="utf-8"))) if a.reviews else set()
    res = classify(v3, final, outs["alignment"], outs["lea_esp"], outs["both"], b2, callees, barred, bdep, reviews)
    res.pop("_raw"); res.pop("_credited")
    rec["inputs"] = ins; rec.update(res)
    rec["b2_counts"] = {k: {"and_esp_count": x.get("and_esp_count"), "lea_esp_count": x.get("lea_esp_count")} for k, x in sorted(b2.items())}
    fails = own_check(res, barred, bdep); rec["own_check_failures"] = fails
    if fails: raise Stop("the result's own check fails: " + "; ".join(fails))


def main(argv=None):
    ap = argparse.ArgumentParser(); g = ap.add_mutually_exclusive_group(required=True); g.add_argument("--run", action="store_true"); g.add_argument("--classify", action="store_true")
    ap.add_argument("--spec", nargs=2); ap.add_argument("--work"); ap.add_argument("--run-result", nargs=2); ap.add_argument("--v3", nargs=4)
    for k in ("--b2", "--callees", "--barred", "--reviews"): ap.add_argument(k, nargs=2)
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args(argv)
    mode = "run" if a.run else "classify"
    rec = {"artifact": "r119_variants", "mode": mode, "utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
           "script_sha256": sha(os.path.abspath(__file__)), "basis": "cast (c104) of HISTORY.md line 1386 as lines 1389, 1396 and 1401 revise it; opus-derived layout",
           "declared_checks": DECLARED_CHECKS, "stop": None}
    rc = 1
    try:
        declared_ok()
        run_mode(a, rec) if mode == "run" else classify_mode(a, rec)
        rc = 0
    except Stop as e:
        rec["stop"] = str(e)
    except Exception as e:
        rec["stop"] = f"{type(e).__name__}: {e}"
    os.makedirs(a.out_dir, exist_ok=True)
    out = os.path.join(a.out_dir, f"r119_variants_{mode}_{rec['utc']}.json"); n = 1
    while os.path.exists(out): out = os.path.join(a.out_dir, f"r119_variants_{mode}_{rec['utc']}_{n}.json"); n += 1
    json.dump(rec, open(out, "x", encoding="utf-8"), indent=1)
    print("STOP:" if rc else "done:", rec["stop"] or mode); print(out, sha(out)[:8]); return rc, out


if __name__ == "__main__":
    sys.exit(main()[0])
