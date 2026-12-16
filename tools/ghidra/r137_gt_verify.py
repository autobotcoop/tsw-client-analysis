"""READ_ONLY: the independent verifier's callee summaries against the summary ground truth (SOP Rev 1.37 DRAFT
validation, batch R3d).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_gt_verify.py --dump <r137_gt_dump_<UTC>.json>

Input: the Ghidra dump of groundtruth_summaries/neg_plain.exe and neg_ltcg.exe (r137_gt_dump.py). The summaries come
from r137_verify.Summaries (Ghidra's decoding and Ghidra's function bodies; no analysis code of the description
tool). They are judged exactly as check 2 judges the tool (gt_summ.py):
  - expected.json through gt_summ.judge (truth side, no analysis): a `rule` entry must be met exactly (else
    rule_mismatch); NO_PASS names a summary kind (category model in gt_summ.py: function-wide for NO_NORMAL_RETURN
    and NORMAL_RETURN_THROUGH_UNFOLLOWED_TRANSFER, return summary only with per-register hand-derived preservation
    for CONDITIONAL_NORMAL_RETURN and NORMAL_RETURN_WITH_UNPROVEN_STACK_POSITION); wrong passes are counted as
    wrong_return_summary_passes and wrong_preservation_passes (subtypes preservation_truth_contradiction_passes
    and preservation_rule_mismatch_passes);
  - neg_plain only: every other non-static map function with a decoration that states the cleanup (gt_summ.declared,
    the truth-side reader of the decoration) is compared on the cleanup; link-time code is compared on the
    hand-written functions only. From the check-2 script only truth-side code is imported (declared, judge,
    NO_PASS_COUNTERS).
Zero wrong passes and zero rule mismatches is the requirement.
Informative, not a requirement: per map function the verifier's summary next to the tool's (desc_flow.Summaries on
the map's bounds), as input for R3e / the R4 reconciliation table.
Batch (b2c): the dump must list its supplemental inputs (r137_gt_dump.py, `supplements`); the verifier's
external-entry rule is evaluated per build from the two indexes (r137_verify.external_entrypoints; without them the
run stops), and a second informative comparison runs the tool on the dump's own Ghidra bodies with the build's
out-of-body start list (the same function list on both sides; cleanup, preservation, external-entrypoint records).
Writes C:\\TSW_Analysis\\Ledger\\r137_gt_verify_<UTC>.json."""
import os, re, sys, json, hashlib, argparse, datetime, collections
HERE = os.path.dirname(os.path.abspath(__file__)); GT = os.path.join(HERE, "groundtruth_summaries")
sys.path.insert(0, HERE); sys.path.insert(0, GT)
import pefile
import r137_verify as V
import r137_gt_dump as D     # load_supplements only (reads the files the dump lists; no Ghidra)
import gt_summ as G          # truth side: declared(), NO_PASS_COUNTERS; tool side (informative comparison): load, F
LEDGER = r"C:\TSW_Analysis\Ledger"


def rec_key(r):
    """One external-entrypoint record of either side as a comparable tuple."""
    if r["entry_kind"] == "CATCH_CONTINUATION":
        return (r["entry_kind"], r["address"], r.get("handler", r.get("handler_address")))
    return (r["entry_kind"], r["address"], r["source_address"], r["source_body_status"], r["source_location_context"])


def tool_on_dump_bodies(label, bd, vsumm, oob_path):
    """Informative (batch (b2c)): the description tool on the SAME function list as the verifier (the dump's Ghidra
    bodies, not the map's bounds), with the relocations and the out-of-body start list of this build, against the
    verifier's summaries: cleanup, preservation and external-entrypoint records per function."""
    exe = os.path.join(GT, label + ".exe")
    pe = pefile.PE(exe, fast_load=True)
    body = {int(e, 16): [(lo, hi) for lo, hi in d["body"]] for e, d in bd["functions"].items() if d["body"]}
    ctx = {"img": pe.get_memory_mapped_image(), "B": pe.OPTIONAL_HEADER.ImageBase, "body": body}
    G.F.add_relocations(ctx, exe)
    G.F.add_oob_starts(ctx, oob_path, bd["exe_sha256"])
    ts = G.F.Summaries(ctx, set(body))
    if ts.catch_counts is None or ts.oob_counts is None: raise SystemExit(f"[STOP] {label}: tool sources not evaluated")
    c = collections.Counter(); diff = []
    for f in sorted(body):
        t = ts.get(f); v = vsumm(f)
        tv = (t["cleanup"], tuple(bool(t["pres"][r]) for r in V.SAVED))
        vv = (None, (False,) * 4) if v is None else (v["cleanup"], tuple(bool(v["pres"][r]) for r in V.SAVED))
        te = sorted({rec_key(r) for r in t.get("external_entrypoints", [])}, key=repr)
        ve = sorted({rec_key(r) for r in (v or {}).get("external_entrypoints", [])}, key=repr)
        c["functions"] += 1; c["tool_external_functions"] += bool(te); c["verifier_external_functions"] += bool(ve)
        c["tool_external_records"] += len(te); c["verifier_external_records"] += len(ve)
        same_s, same_e = tv == vv, te == ve
        c["same_cleanup_and_preservation"] += same_s; c["same_external_records"] += same_e
        if same_s and same_e: continue
        diff.append({"bin": label, "a": hex(f), "names": bd["map"].get(hex(f), {}).get("names", []),
                     "summary_differs": not same_s, "external_records_differ": not same_e,
                     "tool": {"cleanup": tv[0], "pres": tv[1], "reason": t.get("reason"), "external": te},
                     "verifier": {"cleanup": vv[0], "pres": vv[1], "reason": (v or {}).get("reason"), "external": ve}})
    return dict(c), diff, {"catch_counts": ts.catch_counts, "oob_counts": ts.oob_counts, "oob_meta": ctx["oob_meta"]}


def slim(s):
    return {"cleanup": s["cleanup"], "pres": {r: bool(s["pres"][r]) for r in V.SAVED}, "returns": s.get("returns"),
            "reason": s.get("reason")}


def check(label, bd, expected, compare_declared, supp):
    entries = {int(e, 16) for e in bd["entries"]}
    V.SEH.clear()
    for e, v in bd["entries"].items():
        if re.search(r"__SEH_prolog4(_GS)?$", v.get("name", "")): V.SEH.add(int(e, 16))
    fns = {int(e, 16): V.Fn(int(e, 16), d) for e, d in bd["functions"].items()}
    # batch (b2c): the external-entry rule is evaluated from this build's two indexes (stops on any disagreement)
    ext, ext_counts = V.external_entrypoints(supp["inbound_index"], supp["catch_index"], fns, bd["exe_sha256"])
    summ = V.Summaries(fns, entries, ext)
    check.last = (summ, ext, ext_counts)
    res = collections.Counter(); wrong = []; mism = []; honored_not = []; per = {}
    for a_s, md in sorted(bd["map"].items(), key=lambda kv: int(kv[0], 16)):
        a = int(a_s, 16)
        if not md["f"]: continue
        res["functions"] += 1
        if a not in fns: res["no_function_in_dump"] += 1; continue
        s = summ(a)
        if s is None: s = {"pres": {r: False for r in V.SAVED}, "cleanup": None, "returns": None, "reason": "no summary"}
        s = slim(s); per[a] = s
        names = md["names"]
        keys = [re.sub(r"^_|@\d+$", "", n) for n in names]
        hit = [(k, expected[k]) for k in keys if k in expected]
        if hit:
            key, exp = hit[0]
            res["expected_functions"] += 1
            w, rl = G.judge(exp, s, res)
            wrong += [{"bin": label, "a": hex(a), "names": names, "summary": s, "kind": k, "why": why} for k, why in w]
            if rl is not None: mism.append({"bin": label, "a": hex(a), "case": key, "rule": rl, "summary": s})
            continue
        if not compare_declared: continue
        if md["static"]: res["static_not_compared"] += 1; continue
        decl = {G.declared(n) for n in names} - {None}
        if len(decl) != 1: res["not_compared"] += 1; continue
        d = decl.pop()
        rets = {(int(i.ops[0], 16) if i.ops else 0) for i in fns[a].ins if i.base == "RET"}
        if rets and rets != {d}:
            res["declaration_not_honored"] += 1
            honored_not.append({"bin": label, "a": hex(a), "names": names, "declared": d, "ret_operands": sorted(rets),
                                "summary_cleanup": s["cleanup"]})
            continue
        res["compared"] += 1
        if s["cleanup"] is not None:
            res["cleanup_passes"] += 1
            if s["cleanup"] != d:
                wrong.append({"bin": label, "a": hex(a), "names": names, "summary": s, "kind": "return",
                              "why": f"cleanup {s['cleanup']} != declared {d}"})
        res["pres_passes"] += sum(1 for v in s["pres"].values() if v)
    return res, wrong, mism, honored_not, per


def tool_side(label, per, bd):
    """Informative: verifier summary vs tool summary per map function."""
    ctx, syms = G.load(os.path.join(GT, label + ".exe"), os.path.join(GT, label + ".map"))
    sm = G.F.Summaries(ctx, ctx["body"].keys())
    c = collections.Counter(); diff = []
    for a, v in sorted(per.items()):
        if a not in ctx["body"]: c["not_in_tool_bounds"] += 1; continue
        t = sm.get(a)
        tv = {"cleanup": t["cleanup"], "pres": {r: bool(t["pres"][r]) for r in V.SAVED}}
        vv = {"cleanup": v["cleanup"], "pres": v["pres"]}
        if tv == vv: c["same"] += 1; continue
        more_v = (vv["cleanup"] is not None and tv["cleanup"] is None) or any(vv["pres"][r] and not tv["pres"][r] for r in V.SAVED)
        more_t = (tv["cleanup"] is not None and vv["cleanup"] is None) or any(tv["pres"][r] and not vv["pres"][r] for r in V.SAVED)
        clash = vv["cleanup"] is not None and tv["cleanup"] is not None and vv["cleanup"] != tv["cleanup"]
        kind = "cleanup_values_differ" if clash else "both_ways" if (more_v and more_t) else "verifier_proves_more" if more_v else "tool_proves_more"
        c[kind] += 1
        diff.append({"bin": label, "a": hex(a), "names": bd["map"][hex(a)]["names"], "kind": kind, "verifier": v,
                     "tool": {"cleanup": t["cleanup"], "pres": tv["pres"], "reason": t.get("reason")}})
    return c, diff


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--dump", required=True); a = ap.parse_args()
    dump = json.load(open(a.dump, encoding="utf-8"))
    exp = {k: v for k, v in json.load(open(os.path.join(GT, "expected.json"))).items() if not k.startswith("_")}
    exp_hand = {k: v for k, v in exp.items() if k.startswith(("neg_", "npos_", "v4_"))}
    total = collections.Counter(); wrong_all, mism_all, hn_all, diff_all = [], [], [], []; per_bin = {}; tool_cmp = {}
    ext_out = {}; same_bodies = {}; same_bodies_diff = []; supp_rec = {}
    for label, decl in (("neg_plain", True), ("neg_ltcg", False)):
        bd = dump["builds"][label]
        supp = D.load_supplements(a.dump, dump, label)
        if supp is None:
            raise SystemExit(f"[STOP] {label}: the dump lists no supplemental inputs; the external-entry rule cannot be evaluated")
        for ext, key in ((".exe", "exe_sha256"), (".map", "map_sha256")):
            if hashlib.sha256(open(os.path.join(GT, label + ext), "rb").read()).hexdigest() != bd[key]:
                raise SystemExit(f"[SCHEMA_MISMATCH] {label}{ext} is not the dumped file")
        ctl = bd.get("map_start_controls")          # R3f2b-2: only a dump that passed the map-start controls is judged
        if ctl is None or ctl["stops"] or ctl["holds"] or ctl["created_checked"] != len(bd["created"]) \
                or any(c.get("body_source") != "GHIDRA_FLOW_FROM_MAP_START" or not c.get("entry_equals_map_symbol")
                       for c in bd["created"]):
            raise SystemExit(f"[SCHEMA_MISMATCH] {label}: the dump carries no passed map-start controls record")
        res, wrong, mism, hn, per = check(label, bd, exp if decl else exp_hand, decl, supp)
        summ, ext, ext_counts = check.last
        res["external_entrypoint_functions"] = len(ext)
        ext_out[label] = {"counts": ext_counts, "functions": {
            hex(f): {"names": bd["map"].get(hex(f), {}).get("names", []), "records": v} for f, v in sorted(ext.items())}}
        supp_rec[label] = dict(dump["supplements"][label],
                               inbound_index_content_sha256=supp["inbound_index"]["content_sha256"],
                               catch_index_content_sha256=supp["catch_index"]["content_sha256"],
                               oob_starts_content_sha256=supp["oob_starts"]["content_sha256"])
        print(f"{label:10} external-entry rule from the indexes: {ext_counts}", flush=True)
        c2, d2, tool_inputs = tool_on_dump_bodies(label, bd, summ, os.path.join(
            os.path.dirname(os.path.abspath(a.dump)), dump["supplements"][label]["oob_starts"]))
        same_bodies[label] = dict(c2, tool_inputs=tool_inputs); same_bodies_diff += d2
        print(f"{label:10} verifier vs tool on the dump's bodies (informative): {c2}", flush=True)
        res["created_by_dump"] = len(bd["created"]); res["missing_in_dump"] = len(bd["missing"])
        per_bin[label] = dict(res); total.update(res); wrong_all += wrong; mism_all += mism; hn_all += hn
        print(f"{label:10} {dict(res)} wrong {len(wrong)} rule mismatches {len(mism)}", flush=True)
        c, diff = tool_side(label, per, bd); tool_cmp[label] = dict(c); diff_all += diff
        print(f"{label:10} verifier vs tool (informative): {dict(c)}", flush=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
    out = {"check": "SOP Rev 1.37 DRAFT validation, R3d: independent verifier summaries vs summary ground truth",
           "utc": stamp, "dump": os.path.basename(a.dump), "dump_tool_sha256": dump["tool_sha256"],
           "dump_environment": dump.get("environment"), "dump_run_id": dump.get("run_id"),
           "dump_language": {b: [d.get("language_id"), d.get("language_version"), d.get("compiler_spec_id")]
                             for b, d in dump["builds"].items()},
           "dump_exceptions_used": sum(len(d["map_start_controls"]["exceptions_used"]) for d in dump["builds"].values()),
           "verifier_sha256": sha(os.path.join(HERE, "r137_verify.py")),
           "expected_sha256": sha(os.path.join(GT, "expected.json")),
           "desc_flow_sha256": sha(os.path.join(HERE, "desc_flow.py")),
           "total": dict(total), "per_binary": per_bin, **G.wrong_counts(wrong_all),
           "wrong_passes": wrong_all, "rule_mismatch": mism_all,
           "declaration_not_honored": hn_all, "verifier_vs_tool": tool_cmp, "verifier_vs_tool_differences": diff_all,
           "dump_sha256": sha(a.dump), "supplements": supp_rec, "verifier_external_entrypoints": ext_out,
           "verifier_vs_tool_on_dump_bodies": same_bodies, "verifier_vs_tool_on_dump_bodies_differences": same_bodies_diff}
    path = os.path.join(LEDGER, f"r137_gt_verify_{stamp}.json")
    json.dump(out, open(path, "w", encoding="utf-8"), indent=1, default=str)
    print("TOTAL wrong passes", len(wrong_all), "rule mismatches", len(mism_all))
    for p in G.NO_PASS_COUNTERS.values():
        print(f"{p}_total {total[p + '_total']}  {p}_held {total[p + '_held']}")
    for k, v in G.wrong_counts(wrong_all).items(): print(("  - " if k.startswith("preservation_") else "") + k, v)
    for w in wrong_all[:12]: print("  WRONG", w["bin"], w["a"], w["names"][0], w["kind"], w["why"])
    for m in mism_all[:40]: print("  RULE ", m["bin"], m["case"], "rule", m["rule"]["cleanup"],
                                  "".join("Y" if m["rule"]["pres"][r] else "n" for r in V.SAVED), "got", m["summary"]["cleanup"],
                                  "".join("Y" if m["summary"]["pres"][r] else "n" for r in V.SAVED), "|", m["summary"]["reason"])
    print(path)


if __name__ == "__main__":
    main()
