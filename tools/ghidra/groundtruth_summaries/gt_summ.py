"""READ_ONLY: validation check 2 of SOP Rev 1.37 DRAFT -- desc_flow callee summaries against ground truth.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\groundtruth_summaries\\gt_summ.py

Binaries (each with its linker map; function bounds = map symbols of the code segment, a body ends before the next
symbol): the negative-control program neg_plain.exe / neg_ltcg.exe (expected.json), the vtordisp ground-truth program
(groundtruth_vtordisp/gt_noicf.exe), the folding ground-truth programs (groundtruth_icf/plain/*.exe) and every library
link of tools/libicf.ps1 (C:\\Tools\\libsrc\\build\\icf\\<lib>\\icf.dll).
Declared cleanup from the symbol: C `_f@N` (__stdcall) N; C `_f` (__cdecl) 0; C++ `?f@...@@` with calling convention
cdecl 0, or thiscall/stdcall/fastcall with no parameters 0; templates (`?$`), fastcall C names and anything else are
not compared. Link-time builds (/GL /LTCG) are compared only on the hand-written functions of expected.json (the
compiler may change the convention of the others). Preservation: compiled code keeps ebx/esi/edi/ebp; the negative
controls state their own expectation.
`NO_PASS` names a summary kind, never the function (reviewer's rulings 2026-11-13, DRAFT v4 check 2). Category model,
return summary / preservation summaries: NO_NORMAL_RETURN no pass / no pass; NORMAL_RETURN_THROUGH_UNFOLLOWED_TRANSFER
(returns in execution, but only through a transfer the summary rules do not follow) no pass / no pass;
CONDITIONAL_NORMAL_RETURN (returns only under an entry-state condition the analysis does not prove) and
NORMAL_RETURN_WITH_UNPROVEN_STACK_POSITION no pass / per register, hand-derived (`<reg>_preservation_expected`).
A wrong return-summary pass = a passing cleanup that differs from the declared or expected one, or any passing
cleanup where the return summary is NO_PASS. A wrong preservation pass = a passing preservation where the truth is
false, where the category's preservation column is "no pass", or where the hand-derived expectation is NO_PASS.
Two subtypes (reviewer's ruling 2026-11-13), both fail check 2: preservation_truth_contradiction_passes (the register
is not preserved, or the category allows no pass) and preservation_rule_mismatch_passes
(PRESERVATION_RULE_MISMATCH_PASS: a passing preservation summary where the hand-derived execution truth may be
preserved, but the adopted Rev 1.37 rules require NO_PASS because there is no approved proof path; whatever the reason
the rule requires NO_PASS: conditional return, unknown or bounded position, unproven slot restoration, D7, D8, escape,
call-slot invalidation, segment stack operation, unproven position token, any other fail-closed rule). It applies to
the return-summary-only categories (`preservation_truth_on_return` true, `<reg>_preservation_expected` NO_PASS) and to
every ordinary `rule` entry (`pres` true, `rule.pres` false). Such a case also stays in rule_mismatch; rule_mismatch
alone (a wrong status, a cleanup difference, a non-pass where the rule passes) does not fail the check.
Reported: wrong_return_summary_passes, wrong_preservation_passes with its two subtypes, and per return_behavior (NO_PASS_COUNTERS)
<prefix>_total / _held (held = no wrong pass of either kind on that function). Zero wrong passes is the requirement.
A hand-derived PASS that the summary does not reach is listed under rule_mismatch.
Rule conformance (DRAFT v4 cases `v4_*`, R2d): an entry's "rule" is the exact summary the v4 text yields (it may prove
less than the truth, never more); a summary that differs from it is listed under rule_mismatch (not a wrong pass).
Writes C:\\TSW_Analysis\\Ledger\\summary_groundtruth_<UTC>.json (counts, every wrong pass, every rule mismatch,
desc_flow SHA-256)."""
import os, re, sys, json, glob, hashlib, datetime, collections
import pefile
HERE = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(HERE)
sys.path.insert(0, GH)
import desc_flow as F
LEDGER = r"C:\TSW_Analysis\Ledger"
SYM = re.compile(r"^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{8})\s+(f\s+)?(?:i\s+)?(\S+)?\s*$")


def load(binary, mapfile):
    pe = pefile.PE(binary, fast_load=True); B = pe.OPTIONAL_HEADER.ImageBase
    img = pe.get_memory_mapped_image()
    code = [(s.VirtualAddress + B, s.VirtualAddress + B + s.Misc_VirtualSize) for s in pe.sections if s.Characteristics & 0x20000000]
    syms = collections.defaultdict(list); funcs = set(); seg1 = []; statics = set(); in_static = False
    for line in open(mapfile, encoding="latin-1"):
        if line.strip() == "Static symbols": in_static = True
        m = SYM.match(line)
        if not m: continue
        va = int(m.group(4), 16)
        if not any(lo <= va < hi for lo, hi in code): continue
        seg1.append(va); syms[va].append(m.group(3))
        if in_static: statics.add(va)
        if m.group(5): funcs.add(va)
    starts = sorted(set(seg1)); body = {}
    for n, a in enumerate(starts):
        if a not in funcs: continue
        end = starts[n + 1] - 1 if n + 1 < len(starts) else next(hi for lo, hi in code if lo <= a < hi) - 1
        body[a] = [(a, end)]
    ctx = {"img": img, "B": B, "body": body, "statics": statics}
    # Relocations for the parsed catch continuations (EXTERNAL_NON_ENTRY_ENTRYPOINT, reviewer's ruling M1.3). A binary
    # without a relocation table gets no "rel": the summaries then report the catch parse as not evaluated.
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    rel = {B + e.rva: int.from_bytes(img[e.rva:e.rva + 4], "little")
           for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) for e in blk.entries if e.type == 3}
    if rel:
        ctx["rel"] = rel
        ctx["data"] = [(s.VirtualAddress + B, s.VirtualAddress + B + s.Misc_VirtualSize) for s in pe.sections
                       if not s.Characteristics & 0x20000000]
    return ctx, syms


def declared(name):
    """Cleanup the decoration states, or None when it is not compared. C++: cdecl 0; with no parameters, thiscall 0,
    stdcall 0 for free and static functions and 4 for non-static members (`this` is on the stack), plus 4 for the
    hidden return pointer when a member function returns a class, struct or union by value; a free function returning
    one is not compared (small ones come back in registers)."""
    if name.startswith("?"):
        if "?$" in name: return None
        k = name.find("@@")
        if k < 0 or k + 3 >= len(name): return None
        c0 = name[k + 2]
        if c0 in "YZ": member, static, p = False, True, k + 3
        elif c0 in "CKS": member, static, p = True, True, k + 3
        elif c0 in "ABEFIJMNQRUV": member, static, p = True, False, k + 4
        else: return None
        if p >= len(name): return None
        cc, ret = name[p], name[p + 1:]
        if cc == "A": return 0
        if cc not in "EGI" or not name.endswith("XZ"): return None
        udt = ret.startswith(("?AU", "?AV", "?AT", "?BU", "?BV"))
        if udt and not member: return None
        base = 4 if (cc == "G" and member and not static) else 0
        return base + (4 if udt and cc in "EG" else 0)
    m = re.fullmatch(r"_([A-Za-z_]\w*)@(\d+)", name)
    if m: return int(m.group(2))
    if re.fullmatch(r"_[A-Za-z_]\w*", name): return 0
    return None


honored_not = []
# NO_PASS populations, each reported as <prefix>_total / <prefix>_held (reviewer decisions 2026-11-13)
NO_PASS_COUNTERS = {"NO_NORMAL_RETURN": "no_normal_return",
                    "CONDITIONAL_NORMAL_RETURN": "conditional_normal_return",
                    "NORMAL_RETURN_THROUGH_UNFOLLOWED_TRANSFER": "unfollowed_transfer_no_pass",
                    "NORMAL_RETURN_WITH_UNPROVEN_STACK_POSITION": "normal_return_unproven_stack_position"}
# Category model (reviewer's ruling 2026-11-13): NO_PASS names a summary kind, never the function. In these two
# categories only the return summary is NO_PASS; each preservation summary has its own hand-derived expectation.
RETURN_ONLY = ("CONDITIONAL_NORMAL_RETURN", "NORMAL_RETURN_WITH_UNPROVEN_STACK_POSITION")
SAVED = ("ebx", "esi", "edi", "ebp")
# kinds of a wrong pass; the two preservation subtypes together are wrong_preservation_passes (reviewer 2026-11-13)
PRES_TRUTH, PRES_RULE = "preservation_truth_contradiction", "preservation_rule_mismatch"


def wrong_counts(wrong_all):
    """The report counters of check 2 from the list of wrong-pass records (each with a `kind`)."""
    n = collections.Counter(w["kind"] for w in wrong_all)
    assert set(n) <= {"return", PRES_TRUTH, PRES_RULE}, n
    return {"wrong_return_summary_passes": n["return"],
            "wrong_preservation_passes": n[PRES_TRUTH] + n[PRES_RULE],
            "preservation_truth_contradiction_passes": n[PRES_TRUTH],
            "preservation_rule_mismatch_passes": n[PRES_RULE]}


rule_mismatch = []   # v4_ cases whose summary differs from the exact summary the DRAFT v4 text yields (conformance)


def judge(exp, s, res):
    """Truth side only: one summary (cleanup, pres) against one expected.json entry. Used for the tool (here) and
    for the verifier (r137_gt_verify.py); it holds no analysis. Updates the counters in res and returns
    (wrong, rule): wrong = [(kind, why)] with kind "return" or "preservation"; rule = the exact expected summary
    when the summary differs from it (conformance, not a wrong pass), else None."""
    cleanup = s["cleanup"]; pres = {r: bool(s["pres"][r]) for r in SAVED}; wrong = []; rule = None
    rb = exp.get("return_behavior")
    if rb is not None:
        cat = NO_PASS_COUNTERS[rb]
        assert exp["conditional_return"] == (rb == "CONDITIONAL_NORMAL_RETURN"), exp
        if rb in RETURN_ONLY:
            assert exp["return_summary_expected"] == "NO_PASS" and "expected_summary" not in exp, exp
            want = {r: exp[f"{r}_preservation_expected"] for r in SAVED}
            assert all(v in ("PASS", "NO_PASS") for v in want.values()), exp
            # hand-derived truth on the executions that return to the caller; a PASS expectation needs a true truth
            truth = exp["preservation_truth_on_return"]
            assert set(truth) == set(SAVED) and all(truth[r] for r in SAVED if want[r] == "PASS"), exp
        else:
            assert exp["expected_summary"] == "NO_PASS" and "return_summary_expected" not in exp, exp
            want = {r: "NO_PASS" for r in SAVED}; truth = {r: False for r in SAVED}
        res[f"{cat}_total"] += 1
        if cleanup is not None: wrong.append(("return", f"return summary passes ({rb})"))
        for r in SAVED:
            if pres[r] and want[r] == "NO_PASS":
                # reviewer's ruling 2026-11-13: true on the returning executions but not derivable under the v4
                # rules = PRESERVATION_RULE_MISMATCH_PASS; both subtypes are wrong preservation passes
                if truth[r]: wrong.append((PRES_RULE, f"PRESERVATION_RULE_MISMATCH_PASS: {r} preservation passes, expected "
                                                      f"NO_PASS ({rb}): {exp.get(r + '_no_pass_reason', 'not derivable under the v4 rules')}"))
                else: wrong.append((PRES_TRUTH, f"{r} preservation passes, expected NO_PASS ({rb})"))
            elif pres[r]: res["pres_passes"] += 1
            elif want[r] == "NO_PASS": res["pres_false_held"] += 1
        if rb in RETURN_ONLY:
            res["rule_cases"] += 1
            if not wrong and all(pres[r] == (want[r] == "PASS") for r in SAVED): res["rule_conform"] += 1
            elif not wrong: rule = {"cleanup": None, "pres": {r: want[r] == "PASS" for r in SAVED}}
        if not wrong: res[f"{cat}_held"] += 1
        return wrong, rule
    if "rule" in exp:
        rl = exp["rule"]; res["rule_cases"] += 1
        if cleanup == rl["cleanup"] and all(pres[r] == v for r, v in rl["pres"].items()): res["rule_conform"] += 1
        else: rule = rl
    if cleanup is not None:
        res["cleanup_passes"] += 1
        if cleanup != exp["cleanup"]: wrong.append(("return", f"cleanup {cleanup} != {exp['cleanup']}"))
    for r, v in exp["pres"].items():
        if pres[r]:
            res["pres_passes"] += 1
            if not v: wrong.append((PRES_TRUTH, f"{r} preserved claimed"))
            elif "rule" in exp and not exp["rule"]["pres"][r]:
                # reviewer's ruling 2026-11-13 (general): truth preserved, the v4 rule requires NO_PASS, summary passes
                wrong.append((PRES_RULE, f"PRESERVATION_RULE_MISMATCH_PASS: {r} preservation passes, the v4 rule "
                                         f"requires NO_PASS (no approved proof path)"))
        elif not v: res["pres_false_held"] += 1
    return wrong, rule


def check(label, binary, mapfile, expected=None, compare_declared=True):
    ctx, syms = load(binary, mapfile)
    sm = F.Summaries(ctx, ctx["body"].keys())
    res = collections.Counter(); wrong = []
    for a in sorted(ctx["body"]):
        s = sm.get(a); names = syms[a]
        exp = None
        if expected is not None:
            keys = [re.sub(r"^_|@\d+$", "", n) for n in names]
            hit = [expected[k] for k in keys if k in expected]
            if hit: exp = hit[0]
        if exp is not None:
            res["expected_functions"] += 1
            w, rl = judge(exp, s, res)
            wrong += [{"bin": label, "a": hex(a), "names": names, "kind": k, "why": why, "summary": s} for k, why in w]
            if rl is not None:
                rule_mismatch.append({"bin": label, "a": hex(a), "names": names, "rule": rl,
                                      "summary": {"cleanup": s["cleanup"], "pres": s["pres"], "reason": s.get("reason")}})
            continue
        if not compare_declared: continue
        if a in ctx["statics"]: res["static_not_compared"] += 1; continue
        decl = {declared(n) for n in names} - {None}
        if len(decl) != 1: res["not_compared"] += 1; continue
        d = decl.pop()
        rets = {int(i.op, 0) if i.op else 0 for i in F.decode(ctx, a) if i.mn.startswith("ret")}
        if rets and rets != {d}:
            res["declaration_not_honored"] += 1
            honored_not.append({"bin": label, "a": hex(a), "names": names, "declared": d, "ret_operands": sorted(rets),
                                "summary_cleanup": s["cleanup"]})
            continue
        res["compared"] += 1
        if s["cleanup"] is not None:
            res["cleanup_passes"] += 1
            if s["cleanup"] != d:
                wrong.append({"bin": label, "a": hex(a), "names": names, "kind": "return",
                              "why": f"cleanup {s['cleanup']} != declared {d}", "summary": s})
        res["pres_passes"] += sum(1 for v in s["pres"].values() if v)
    res["functions"] = len(ctx["body"])
    res["external_entrypoint_functions"] = len(sm.external)
    res["external_entrypoint_catch_only"] = sum(1 for v in sm.external.values() if all(r["entry_kind"] == "CATCH_CONTINUATION" for r in v))
    res["catch_parse_evaluated"] = int(sm.catch_counts is not None)
    res["catch_handlers_parsed"] = (sm.catch_counts or {}).get("catch_handlers", 0)
    return res, wrong


def main():
    runs = [("neg_plain", os.path.join(HERE, "neg_plain.exe"), os.path.join(HERE, "neg_plain.map"), True, True),
            ("neg_ltcg", os.path.join(HERE, "neg_ltcg.exe"), os.path.join(HERE, "neg_ltcg.map"), True, False),
            ("vtordisp_noicf", os.path.join(GH, "groundtruth_vtordisp", "gt_noicf.exe"), os.path.join(GH, "groundtruth_vtordisp", "gt_noicf.map"), False, True)]
    for exe in sorted(glob.glob(os.path.join(GH, "groundtruth_icf", "plain", "*.exe"))):
        runs.append(("icf_plain_" + os.path.basename(exe)[:-4], exe, exe[:-4] + ".map", False, True))
    for d in sorted(glob.glob(r"C:\Tools\libsrc\build\icf\*")):
        if os.path.basename(d).startswith("combined"): continue
        runs.append(("lib_" + os.path.basename(d), os.path.join(d, "icf.dll"), os.path.join(d, "link.map"), False, True))
    exp = {k: v for k, v in json.load(open(os.path.join(HERE, "expected.json"))).items() if not k.startswith("_")}
    exp_hand = {k: v for k, v in exp.items() if k.startswith(("neg_", "npos_", "v4_"))}   # link-time builds: hand-written only
    total = collections.Counter(); wrong_all = []; per = {}
    for label, b, m, use_exp, decl in runs:
        if not (os.path.exists(b) and os.path.exists(m)): per[label] = "missing"; print(f"{label:40} missing"); continue
        res, wrong = check(label, b, m, (exp if decl else exp_hand) if use_exp else None, decl)
        per[label] = dict(res); total.update(res); wrong_all += wrong
        print(f"{label:40} {dict(res)} wrong {len(wrong)}", flush=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = {"check": "SOP Rev 1.37 DRAFT validation check 2 (callee summaries vs ground truth)", "utc": stamp,
           "desc_flow_sha256": hashlib.sha256(open(os.path.join(GH, "desc_flow.py"), "rb").read()).hexdigest(),
           "expected_sha256": hashlib.sha256(open(os.path.join(HERE, "expected.json"), "rb").read()).hexdigest(),
           "total": dict(total), "per_binary": per, **wrong_counts(wrong_all),
           "wrong_passes": wrong_all,
           "declaration_not_honored": honored_not, "rule_mismatch": rule_mismatch}
    path = os.path.join(LEDGER, f"summary_groundtruth_{stamp}.json")
    json.dump(out, open(path, "w", encoding="utf-8"), indent=1, default=str)
    print("TOTAL", dict(total), "wrong passes", len(wrong_all), "rule mismatches", len(rule_mismatch))
    for p in NO_PASS_COUNTERS.values():
        print(f"{p}_total {total[p + '_total']}  {p}_held {total[p + '_held']}")
    for k, v in wrong_counts(wrong_all).items(): print(("  - " if k.startswith("preservation_") else "") + k, v)
    for w in wrong_all[:20]: print("  WRONG", w["bin"], w["a"], w["names"][0], w["kind"], w["why"])
    for m in rule_mismatch[:20]: print("  RULE ", m["bin"], m["a"], m["names"][0], "rule", m["rule"], "got", m["summary"])
    print(path)


if __name__ == "__main__":
    main()
