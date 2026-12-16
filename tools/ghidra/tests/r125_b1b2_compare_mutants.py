"""Negative controls of tools\\ghidra\\r125_b1b2_compare.py under the rules (M1)-(M4) of HISTORY.md line 1409 (tools\\ghidra\\tests\\mutant_harness.py):
the copy is written beside r119_variants.py in tools\\ghidra (M1), a baseline run of the unchanged copy first (M2), completeness (M3), the FAIL
line stored (M4). The mutants: those of HISTORY.md line 1389 (ix), line 1396 (viii) as line 1401 (vii) leaves them, and line 1401 (viii), with
`bc-kind-free-text` and `bc-undeclared-check-accepted` formed again and the three new ones of line 1409 (vii): 16 + 3 = 19. The ids and
descriptions Fable's, the replacement texts Opus's. Withdrawn by line 1401 (vii) and not run: "the union over the options of r127 replaced by
option (a)". "The per-rule comparison replaced by the per-function one" stands in lines 1389 and 1396 and is run once. The run of
Ledger\\mutants_r125_b1b2_compare_20261123T191842Z.json is invalid (HISTORY.md lines 1408 and 1409) and is not cited.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r125_b1b2_compare_mutants.py [--copy-dir <dir>] [--only <id> ...] [--out-dir <dir>]
Writes C:\\TSW_Analysis\\Ledger\\mutants_r125_b1b2_compare_<UTC>.json; exit 0 when the baseline holds and every mutant is caught, 1 else,
2 when the copy path exists."""
import os, sys, argparse
HERE = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(HERE)
sys.path.insert(0, HERE); import mutant_harness as MH
TGT = os.path.join(GH, "r125_b1b2_compare.py"); TEST = os.path.join(HERE, "r125_b1b2_compare_test.py"); COPY_NAME = "_mut_r125_b1b2_compare.py"
C2LINE = '                p["class"] = C2 if p["instructions"] and not rec_ch and not sum_ch else UX'
B1LINE = '    B1 = lambda k, r: r in RULE_OF.get(fn.get(k, {}).get("class"), set())'
M = [
    # line 1389 (ix)
    ("bc-chain-without-changed-summary", "a chain accepted without a changed callee summary", [("            if g in seen or not sum_changed(g, rule): continue", "            if g in seen: continue")], ["BC2c"]),
    ("bc-b2-alone-changed-second-class", "a B2-alone function with a changed result classed as the second class", [(C2LINE, '                p["class"] = C2 if p["instructions"] else UX')], ["BC4"]),
    ("bc-per-function", "the per-rule comparison replaced by the per-function one (lines 1389 and 1396)",
     [(B1LINE, '    B1 = lambda k, r: fn.get(k, {}).get("class") in RULE_OF'), ("    B2 = lambda k, r: bool((b2.get(k) or {}).get(r))", "    B2 = lambda k, r: any((b2.get(k) or {}).get(x) for x in RULES)")], ["BC5"]),
    # line 1396 (viii)
    ("bc-b1-from-effect", "B1 membership taken from an effect on a function without a class", [(B1LINE, B1LINE + " or (k not in fn and ch(k, r, 0))")], ["BC4"]),
    ("bc-chain-last-no-instruction", "a chain accepted whose last function holds no instruction", [("            if b1(g, rule) and b2(g, rule): return path + [g]", "            if b1(g, rule): return path + [g]")], ["BC2b"]),
    ("bc-both-to-agreement", "the aggregate BOTH given to agreement", [('"B2_DIRECTION_ONLY" if d2 else "AGREEMENT"', '"B2_DIRECTION_ONLY" if d2 else "BOTH"')], ["BC6"]),
    ("bc-fi-every-draw", "`formal_impact` true for every member of the draw", [('        if p["class"] == UX:', "        if True:")], ["BC8", "BC16"]),
    ("bc-kind-free-text", "the kind taken as free text (formed again, HISTORY.md line 1409 (iv): the own check accepts a value outside the seven)",
     [("all(x in KINDS for x in ks)", "True"), ("and ks == [x for x in KINDS if x in ks]", "and [x for x in ks if x in KINDS] == [x for x in KINDS if x in ks]")], ["BC10"]),
    ("bc-pairs-sum-not-checked", "the sum of the pairs not checked",
     [('    if len(pairs) != sum(cnt.values()) or len(pairs) != 2 * len(universe): f["BC11-pairs-sum"] = U', "    pass")], ["BC11"]),
    # line 1401 (viii)
    ("bc-c2-refused-both-rule-changes", "the second class refused when the both-rule variant changes the function",
     [(C2LINE, '                p["class"] = C2 if p["instructions"] and not rec_ch and not sum_ch and not fn.get(k, {}).get("both_rule_variant_changes_final") else UX')], ["BC4b"]),
    ("bc-c2-summary-alone", "the second class given when the same-rule reversion changes the summary alone", [(C2LINE, '                p["class"] = C2 if p["instructions"] and not rec_ch else UX')], ["BC4"]),
    ("bc-unexplained-false-not-returned", "an UNEXPLAINED pair with `formal_impact` false not returned",
     [('for p in pairs if p["class"] == UX or p.get("formal_impact")]', 'for p in pairs if p.get("formal_impact")]')], ["BC2", "BC15"]),
    ("bc-draw-ux-false", "`formal_impact` false for an UNEXPLAINED pair of a draw member",
     [("    member = {kind: set(constructs.get(c, [])) for c, kind in CONSTRUCT_KIND.items()};", '    member = {kind: set(constructs.get(c, [])) for c, kind in CONSTRUCT_KIND.items() if kind != "DRAW_MEMBERSHIP"};')], ["BC14"]),
    ("bc-kinds-not-held-to-kind", "the list of kinds not held against the single kind", [("fi == bool(ks) and k == (ks[0] if ks else None)", "fi == bool(ks)")], ["BC10"]),
    ("bc-seventh-without-description", "the seventh value accepted without a description",
     [('(("OTHER_FORMAL_CONSTRUCT" in ks) == (od is not None)) and (od is None or str(od).strip() != "")', '(od is None or str(od).strip() != "")')], ["BC10"]),
    ("bc-undeclared-check-accepted", "a check without a declared form accepted (formed again, HISTORY.md line 1409 (iv): accepted in fact)",
     [('        if v.get("form") not in FORMS: raise Stop(', "        if False: raise Stop("), ('        if v["form"] == "other" and not', '        if v.get("form") == "other" and not')], ["BC18"]),
    # line 1409 (vii), new
    ("bc-functions-sum-not-checked", "the sum of the functions not checked (BC11b)",
     [('    if len(aggs) != sum(ac.values()) or len(aggs) != len(universe): f["BC11-functions-sum"] = U', "    pass")], ["BC11b"]),
    ("bc-own-check-not-stop", "a failing own check of the fields not made a stop (BC10b)", [('        if bad: failing["BC10-fields"] = (', '        if False: failing["BC10-fields"] = (')], ["BC10b"]),
    ("bc-both-left-out-of-universe", "the both-rule variant's effect left out of the universe (BC19)", [("    if both is not None: effect |=", "    if False: effect |=")], ["BC19"]),
]


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--copy-dir", default=GH); ap.add_argument("--only", nargs="*"); ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger")
    a = ap.parse_args(argv)
    ms = [m for m in M if a.only is None or m[0] in a.only]
    return MH.run(TGT, TEST, "--compare", ms, os.path.join(a.copy_dir, COPY_NAME), "mutants_r125_b1b2_compare", a.out_dir, runner_file=os.path.abspath(__file__),
                  extra={"withdrawn_not_run": ["the union over the options of r127 replaced by option (a) (HISTORY.md line 1401 (vii))"],
                         "invalid_earlier_run": "Ledger\\mutants_r125_b1b2_compare_20261123T191842Z.json (HISTORY.md lines 1408, 1409)"})


if __name__ == "__main__":
    sys.exit(main()[0])
