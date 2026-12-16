"""Negative controls for tools/ghidra/cast_difference.py (CLAUDE.md "Mutant runs are records"; step (7e-3b)): the mutants of
the cast-difference group of HISTORY.md lines 1049, 1079 and 1080 (MUTANTS, "Cast differences"). Each on its own;
tests/cast_difference_test.py must FAIL a named case (`must_fail`, one of); a crash without a failing case is no catch;
the test runs with python -B (HISTORY.md line 1056). The (c17) mutants of lines 1048 and 1079 and the eight of line 1089
(CD16-CD18) are run on the fixtures of CD17. The key of the table-shaped sub-count is never spelled in this file (RL17): the
CD9 mutant builds it from two parts.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\cast_difference_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_cast_difference_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(GH, "cast_difference.py"); TEST = os.path.join(GH, "tests", "cast_difference_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
K = "table" + "_shaped"
# (id, line of the list, description [Fable], replacements, must_fail (one of))
M = [
    ("cd2-softer-as-harder", 1049, "a softer element reported as harder (CD2)",
     [("\"direction\": \"softer\" if d[\"held_by\"] == \"diagnostic\" else \"harder\"} for d in diff]",
       "\"direction\": \"harder\" if d[\"held_by\"] == \"diagnostic\" else \"softer\"} for d in diff]")], ["CD2", "DG6"]),
    ("cd2-mixed-as-harder", 1049, "a mixed cast reported as harder (CD2)",
     [("row[\"direction\"] = \"none\" if not dirs else \"softer\" if \"softer\" in dirs else \"harder\"",
       "row[\"direction\"] = \"none\" if not dirs else \"harder\" if \"harder\" in dirs else \"softer\"")], ["CD2"]),
    ("cd2-no-list-hash", 1049, "a row without the list hash accepted (CD2)",
     [("        if r[\"affected_elements_sha256\"] != lines_sha(r[\"affected_elements\"]) or", "        if False and r[\"affected_elements_sha256\"] != lines_sha(r[\"affected_elements\"]) or")], ["CD2"]),
    ("cd2-softer-without-disposition", 1049, "`reviewer_disposition_required` false on a softer row (CD2)",
     [("        if r[\"direction\"] == \"softer\" and not r[\"reviewer_disposition_required\"]: raise", "        if False: raise")], ["CD2"]),
    ("cd3-second-element-r88", 1049, "the row of (c18) with a second element given the ruling as its disposition (CD3)",
     [(" and str(e.get(\"sha256\", \"\")).startswith(R88_PIN) and not r.get(\"historical\"): ok = False", " and False: ok = False")], ["CD3", "DG6"]),
    ("cd4-row-c21", 1049, "a row for (c21) accepted (CD4)",
     [("    if ids != CASTS: raise CastStop", "    if False: raise CastStop"), ("    if \"(c21)\" in ids: raise", "    if False: raise")], ["CD4"]),
    ("cd4-option-a", 1049, "a figure of option (a) accepted (CD4)",
     [("    if \"side_table\" in json.dumps(rec) or \"jumping_functions\" in json.dumps(rec): raise", "    if False: raise")], ["CD4"]),
    ("cd5-other-hash", 1079, "an input with another hash accepted (CD5)",
     [("        if sha(p) != want.lower(): raise", "        if False: raise")], ["CD5"]),
    ("cd5-other-list", 1079, "an input of another function list accepted (CD5)",
     [("                if k in blk and blk[k] != v: raise", "                if False: raise")], ["CD5"]),
    ("cd5-row-left-out", 1079, "a row left out when its input is not given (CD5)",
     [("        if missing: rows.append(cannot_row(cid, missing)); continue", "        if missing: continue")], ["CD5"]),
    ("cd6-c33-without-figure", 1079, "a row without a figure accepted for (c33) (CD6)",
     [("        if cid not in NO_FIGURE and not r.get(\"cannot_be_formed\") and \"no_figure_basis\" in r: raise", "        if False: raise")], ["CD6"]),
    ("cd6-other-identifier", 1079, "a row for an identifier outside the list accepted (CD6)",
     [("    if ids != CASTS: raise CastStop", "    if False: raise CastStop")], ["CD6"]),
    ("cd7-known-limit-harder", 1079, "a known-limit row with an element given the direction harder (CD7)",
     [("        row.update(direction=\"REVIEW_REQUIRED\",", "        row.update(direction=\"harder\",")], ["CD12", "CD7"]),
    ("cd7-entry-twice", 1079, "the entry list formed with an entry twice (CD7)",
     [("    ents = sorted({f for e in els for f in e[\"functions\"]})", "    ents = sorted([f for e in els for f in e[\"functions\"]])")], ["CD7", "CD2"]),
    ("cd8-other-tool-link", 1079, "the second dependents record of another tool link file accepted (CD8)",
     [("        if g.get(k) != dep.get(k): raise CastStop(f\"the two dependents records name another {k} (CD8)\")", "        pass")], ["CD8 (without (c17))"]),
    ("cd8-c19-one-figure", 1079, "the (c19) elements taken from one figure only (CD8)",
     [("    for f in reloc[\"figures\"]:\n        figs[(f[\"name\"], None)] = parts_of(f)", "    for f in reloc[\"figures\"][:1]:\n        figs[(f[\"name\"], None)] = parts_of(f)")], ["CD8 (without (c17))"]),
    ("cd9-reads-key", 1079, "the script reading the key of the table-shaped sub-count (CD9, caught as by the scan of RL17)",
     [("    rows = {r[\"slot\"]: r for r in sf[\"rows\"]}", "    rows = {r[\"slot\"]: r for r in sf[\"rows\"] if r.get(\"" + K + "\") is not False}")], ["CD9"]),
    ("cd9-block-unmarked", 1079, "a number of the block of RL19 without the mark accepted (CD9)",
     [("        if cid in (\"(c24)\", \"(c25)\") and not r.get(\"cannot_be_formed\") and r.get(\"mark\") != TABLE_MARK:", "        if False:")], ["CD9"]),
    ("cd10-every-reason-set", 1079, "the (c33) elements taken from every reason set that holds the reason (CD10)",
     [("    return list(fig[\"barred_by_reason_set\"].get(reason, {}).get(\"elements\", []))",
       "    return [e for k, v in fig[\"barred_by_reason_set\"].items() if reason in k.split(\"+\") for e in v[\"elements\"]]")], ["CD10", "CD4"]),
    ("cd10-runs-left-out", 1079, "the appendix runs left out (CD10)",
     [("    \"\"\"the appendix run elements barred while the run's own function is not (CD10)\"\"\"",
       "    \"\"\"the appendix run elements barred while the run's own function is not (CD10)\"\"\"\n    return []")], ["CD10"]),
    ("cd10-c34-without-facts", 1079, "the (c34) elements taken without the two facts of GP10 (CD10)",
     [("            if all(e[\"target_instruction_start\"].get(t) is False or e[\"target_in_own_range\"] for t in barred_t) and barred_t:", "            if barred_t:")], ["CD10"]),
    ("cd11-run10-cannot", 1079, "a record of (10) with `cannot_be_formed` accepted (CD11)",
     [("    if rec[\"run\"] == \"10\" and any(r.get(\"cannot_be_formed\") for r in rec[\"rows\"]): raise", "    if False: raise")], ["CD11"]),
    ("dg6-dependents-as-diagnostic", 1080, "a dependents record accepted in the place of the diagnostic record (DG6)",
     [("    if diag.get(\"artifact\") != \"override_typed_diagnostic\": raise", "    if False: raise")], ["DG6"]),
    ("dg6-stored-difference", 1080, "the stored `difference` taken without forming it again (DG6)",
     [("    if diff != diag[\"difference\"]: raise CastStop(\"the difference formed again differs from the stored difference (DG6)\")", "    diff = diag[\"difference\"]")], ["DG6"]),
    ("dg6-no-element-not-required", 1080, "a row of (c18) with no element given `reviewer_disposition_required` false (DG6)",
     [("               reviewer_disposition_required=True, reviewer_disposition=\"open\")", "               reviewer_disposition_required=bool(diff), reviewer_disposition=\"open\")")], ["DG6"]),
    ("dg6-other-entry-r88", 1080, "a row of (c18) with one other entry given the ruling on r88 (DG6)",
     [("    historical = len(diff) == 1 and int(diff[0][\"entry\"], 16) == HISTORICAL_ENTRY and diff[0][\"held_by\"] == \"diagnostic\"\n    els",
       "    historical = len(diff) == 1 and diff[0][\"held_by\"] == \"diagnostic\"\n    els")], ["DG6"]),
    ("cd12-known-limit-softer", 1080, "a known-limit row with an element given the direction softer (CD12)",
     [("        row.update(direction=\"REVIEW_REQUIRED\",", "        row.update(direction=\"softer\",")], ["CD12"]),
    ("cd12-c20-function-rule", 1080, "the row of (c20) left under the rule for a function population (CD12)",
     [("    return kl_row(\"(c20)\", figs, els)", "    return function_row(\"(c20)\", [dict(e, direction=\"harder\") for e in els], [], \"function population\")")], ["CD12", "CD1'-(c20)"]),
    ("cd12-raw-only-left-out", 1080, "an element that only enters the raw count left out (CD12)",
     [("    row = base_row(cid); els = finish_lists(row, elements)\n    appr, alt = {}, {}",
       "    row = base_row(cid); els = finish_lists(row, [e for e in elements if \"absent\" not in (e[\"built\"], e[\"other\"])])\n    appr, alt = {}, {}")], ["CD12", "CD8 (without (c17))"]),
    ("cd12-required-false", 1080, "a known-limit row with an element and `reviewer_disposition_required` false accepted (CD12, CD14)",
     [("                if r[\"direction\"] != \"REVIEW_REQUIRED\" or r[\"reason\"] != KL_REASON or not r[\"reviewer_disposition_required\"]:",
       "                if r[\"direction\"] != \"REVIEW_REQUIRED\" or r[\"reason\"] != KL_REASON:")], ["CD12"]),
    ("cd13-no-element-status", 1080, "a row without `element_status` accepted (CD13)",
     [("                if k not in r: raise CastStop(f\"{cid}: field {k} missing (CD13)\")", "                pass")], ["CD13"]),
    ("cd13-not-adding-up", 1080, "an `element_status` that does not add up accepted (CD13)",
     [("                    if b.get(p, 0) - a.get(p, 0) != enter.get(k, {}).get(p, 0): raise", "                    if False: raise")], ["CD13"]),
    ("cd14-other-list-hash", 1080, "a disposition for another list hash taken (CD14)",
     [("            ok = e.get(\"affected_elements_sha256\") == r[\"affected_elements_sha256\"]", "            ok = True")], ["CD14", "CD3", "DG6"]),
    ("cd14-not-blocked", 1080, "a record with an open REVIEW_REQUIRED row not blocked (CD14)",
     [("    if open_needed and not rec[\"check3_pass_blocked_by_cast\"]: raise", "    if False: raise")], ["CD14"]),
    ("cd15-c38-left-out", 1080, "a row for (c38) left out (CD15)",
     [("[f\"(c{n})\" for n in range(22, 41)]", "[f\"(c{n})\" for n in range(22, 41) if n != 38]")], ["CD15"]),
    # ---- the (c17) row: line 1048 (CD1'), line 1079 (CD8) and line 1089 (CD16-CD18)
    ("cd1p-c17-empty", 1048, "(c17) list left empty although a join is listed (CD1'; run on fixture (1) of CD17)",
     [("    elems = sorted(set(fns) - set(without))", "    elems = []")], ["CD17", "CD18"]),
    ("cd8-walk-not-compared", 1079, "the walk with the joins not compared with the dump's `functions` (CD8; caught by CD17, fixture (5))",
     [("    if set(with_bar) != set(fns) or rest or", "    if rest or")], ["CD17"]),
    ("cd17-walk-from-functions", 1089, "the walk started from the keys of `functions` in the place of the roots (CD17, fixture (1))",
     [("    with_bar, rest, joins = VD.walk(roots, E, dump_fn, B)", "    with_bar, rest, joins = VD.walk(sorted(fns), E, dump_fn, B)"),
      ("    without, _, _ = VD.walk(roots, E, dump_fn, None)", "    without, _, _ = VD.walk(sorted(fns), E, dump_fn, None)")], ["CD17", "CD18"]),
    ("cd17-option-b", 1089, "the elements formed as what the walk reaches from the joined barred functions, option (b) of line 1088 (CD17, fixture (2))",
     [("    elems = sorted(set(fns) - set(without))", "    elems = sorted(VD.walk([int(j[\"barred_function\"], 16) for j in joins], E, dump_fn, None)[0])")], ["CD17"]),
    ("cd17-joins-not-compared", 1089, "the stored `fall_through_joins` not compared with the joins of the walk (CD17, fixture (6))",
     [(" or rest or joins != dump[\"fall_through_joins\"]:", " or rest:")], ["CD17"]),
    ("cd16-roots-not-compared", 1089, "the dump's `roots` not compared with `roots_from_draw` of the draw record (CD16)",
     [("    if sorted(VD.roots_from_draw(draw)) != roots: raise", "    if False: raise")], ["CD16"]),
    ("cd16-draw-hash-accepted", 1089, "a draw record with another SHA-256 than the dump's `input_sha256` accepted (CD16)",
     [("    if not (shas[\"draw\"] == dump[\"input_sha256\"] == credit.get(\"draw_sha256\")): raise", "    if False: raise")], ["CD16"]),
    ("cd16-without-draw", 1089, "the row formed from the dump and the credit record when the draw record is not given (CD16)",
     [("\"(c17)\": [\"dump\", \"credit\", \"draw\"]", "\"(c17)\": [\"dump\", \"credit\"]"),
      ("row_c17(data[\"dump\"], data[\"credit\"], data[\"draw\"], {n: given[n][1].lower() for n in (\"dump\", \"draw\")})",
       "row_c17(data[\"dump\"], data[\"credit\"], data.get(\"draw\"), {n: (given[n][1].lower() if n in given else data[\"dump\"][\"input_sha256\"]) for n in (\"dump\", \"draw\")})"),
      ("    if sorted(VD.roots_from_draw(draw)) != roots: raise", "    if draw is not None and sorted(VD.roots_from_draw(draw)) != roots: raise")], ["CD16"]),
    ("cd16-own-walk", 1089, "a function `walk` of its own in the script (CD16)",
     [("def row_c17(dump, credit, draw, shas):", "def walk(*x):\n    return None\n\n\ndef row_c17(dump, credit, draw, shas):")], ["CD16"]),
    ("cd19-check-taken-out", 1095, "the check of CD19 taken out (CD19)",
     [("    check_cd19(data, deps)\n", "")], ["CD19"]),
    ("cd19-m1-b5-only", 1095, "the check made on the m1 and b5 results only (CD19, the gap fixture)",
     [('    for name in ("m1", "b5", "gap"):', '    for name in ("m1", "b5"):')], ["CD19"]),
    ("cd18-rows-left-out", 1089, "the entries of `rows` left out of `credit_rows` (CD18)",
     [("    rl = sorted(((r[\"drawn\"], r[\"barred\"], r[\"via\"]) for r in credit.get(\"rows\", []) if eset & set(r.get(\"path\", []))), key=lambda t: order(t[0], t[1]))",
       "    rl = []")], ["CD18"]),
]


def main():
    rows = []
    for mid, line, desc, reps, must in M:
        mut = open(MOD, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, "_mut_cast_difference.py"); open(mp, "w", encoding="utf-8").write(mut)
        try:
            r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", "--module", mp], capture_output=True, text=True, timeout=900)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l[4:].strip().split(" ")[0] if not l[4:].strip().startswith("CD8 (") and not l[4:].strip().startswith("CD1'-") else
                 ("CD8 (without (c17))" if "CD8 (" in l else l[4:].strip().split(" ")[0]) for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "list_line": line, "description": desc + " [Fable]", "must_fail_one_of": must, "caught": caught, "failing_cases": fails,
                     "checker_exit": r.returncode, "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_cast_difference_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
