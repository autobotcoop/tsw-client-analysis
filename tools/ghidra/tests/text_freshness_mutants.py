"""Negative controls of the measurement tools/ghidra/r137_text_freshness.py (TF2-TF9) (CLAUDE.md "Mutant runs are records"; the
MUTANTS paragraph of HISTORY.md line 1146, "one for the measurement"): each mutant is one exact text replacement (or a list) in a
copy of the script; tests/r137_text_freshness_test.py must FAIL the named case; a crash without a failing case is no catch;
python -B. The mutant lists are Fable's (lines 1146, 1151 and 1168); the replacement texts are Opus's. The TF mutants run the whole check; the LA and CH mutants run their cases alone (--only). The fixture project of the work folder is
built once (cached) by the check itself.
    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\text_freshness_mutants.py --work <fixture folder>
Writes C:\\TSW_Analysis\\Ledger\\mutants_text_freshness_<UTC>.json; exit 1 if a mutant survives."""
import os, sys, json, hashlib, argparse, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(GH, "r137_text_freshness.py"); TEST = os.path.join(GH, "tests", "r137_text_freshness_test.py")
MOD = TOOL                                                       # the target, as next_batch\mutant_sweep_7b.py resolves it
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("tf2-external-compared", "an external entry decompiled and compared",
     [('    if st == "external": row["class"] = "external"\n    elif st == "failed":', '    if st == "failed":')], ["TF2"]),
    ("tf2-failed-left-out", "a failed entry left out of the rows",
     [('                        if ad in want_ctl:', '                        if e["status"] == "failed": continue\n                        if ad in want_ctl:')], ["TF2"]),
    ("tf2-duplicate", "a duplicate not flagged", [('form_row(k, e, g, root, listed, decompile, count[ad] > 1)[0]', 'form_row(k, e, g, root, listed, decompile, False)[0]')], ["TF2"]),
    ("tf3-file-sha", "the file's SHA-256 not compared", [('            if sha_b(raw) != e.get("sha256"): fault =', '            if False: fault =')], ["TF3"]),
    ("tf4-no-function-compared", "a `no_function` row counted as compared", [('        elif g is None: row["class"] = "no_function"', '        elif g is None: row["class"] = "text_equal"')], ["TF4"]),
    ("tf4-ranges", "the ranges not compared",
     [('            row["body_equal"] = sorted([int(r["start"], 16), int(r["end"], 16)] for r in (e.get("body") or {}).get("ranges", [])) == body',
       '            row["body_equal"] = True')], ["TF4"]),
    ("tf5-comments", "comments not removed", [('        if k == "cmt": parts.append(" " if collapse else "")', '        if k == "cmt": parts.append(s)')], ["TF5"]),
    ("tf5-token-counts", "the token counts not compared", [("    return len(ta) == len(tb) and all(", "    return all(")], ["TF5"]),
    ("tf5-word-list", "the word list not applied", [('x[0] == "id" and y[0] == "id" and x[1] not in W and y[1] not in W', 'x[0] == "id" and y[0] == "id"')], ["TF5"]),
    ("tf5-number-identifier", "a number taken for an identifier", [('("id" if re.match(r"[A-Za-z_]", m) else', '("id" if re.match(r"[A-Za-z_0-9]", m) else')], ["TF5"]),
    ("tf6-comments-removed", "the sets formed with comments removed for `literals_equal`",
     [("    Sx, X, N = literals(stored_part), set(listed), literals(new)", "    Sx, X, N = literals(without_comments(stored_part, collapse=False)), set(listed), literals(without_comments(new, collapse=False))")], ["TF6"]),
    ("tf6-string-index", "the string index not compared", [("    eq = N == Sx and Sx == X", "    eq = N == Sx")], ["TF6"]),
    ("tf7-failed-control", "a failed control passed", [('"equal": row.get("class") == "text_equal" and row.get("body_equal") is True and row.get("literals_equal") is True}', '"equal": True}')], ["TF7"]),
    ("tf8-missing-shard", "a missing shard accepted", [("        if got != list(range(1, n + 1)): raise Refused(", "        if len(set(got)) != len(got): raise Refused(")], ["TF8"]),
    ("tf8-pins", "the pins not compared", [("            if len({json.dumps(d.get(k), sort_keys=True) for _, d in sh}) != 1: raise Refused(", "            if False: raise Refused(")], ["TF8"]),
    ("tf8-sums", "the sums not checked", [('            raise Stop("STOP: the counts do not add up (TF8)")', '            pass')], ["TF8"]),
    ("tf8-not-decompiled", "`not_decompiled` left out of the list", [('            if r["class"] == "not_decompiled": why.append("not_decompiled")\n', "")], ["TF8"]),
    ("tf9-rewritten", "a file of the decomp root rewritten", [('            raw = open(fp, "rb").read()', '            raw = open(fp, "rb").read(); open(fp, "ab").write(b" ")')], ["TF9"]),
    ("tf9-literal-in-row", "a literal written into a row",
     [("                row.update(literal_row(part, listed.get(ad, set()), c))", "                row.update(literal_row(part, listed.get(ad, set()), c)); row[\"lits\"] = sorted(literals(part))")], ["TF9"]),
    # TF11, TF12 (HISTORY.md line 1151 (viii) MUTANTS)
    ("tf11-row-not-required", "the not-applicable row not required (TF11)", [("            if not rr: raise Stop(", "            if not rr: continue\n            if False: raise Stop(")], ["TF11"]),
    ("tf11-na-refreshed-passed", "a not-applicable address among the refreshed functions passed (TF11)", [("            if ad in set(want): raise Stop(", "            if False: raise Stop(")], ["TF11"]),
    ("tf11-flow-not-control-passed", "an address of `flow_refresh` that is no control passed (TF11)",
     [('        if any(hx(int(x["address"], 16)) not in ctl_ads for x in scope["flow_refresh"]): all_eq = False', "        pass")], ["TF11"]),
    ("tf12-comments-included", "the key formed with comments included (TF12)", [("    a, b = without_comments(prep(stored)), without_comments(prep(new))", "    a, b = prep(stored), prep(new)")], ["TF12"]),
    ("tf12-not-added-up", "the two counts not added up (TF12)",
     [('        if counts["other_comment_and_identifier"] + counts["other_rest"] != counts["other"]: raise Stop(', "        if False: raise Stop(")], ["TF12"]),
    # LA1-LA5, CH1-CH4 (HISTORY.md line 1168 (x) MUTANTS)
    ("la-timeout-accepted", "`--timeout` accepted (LA1)", [('        if a.timeout is not None: raise Refused("refused: --timeout is not taken with --attempt', '        if False: raise Refused("refused: --timeout is not taken with --attempt')], ["LA1"]),
    ("la-address-outside-d-e", "an address outside D and E accepted (LA1)", [("        if part is None: raise Refused(", '        if part is None: part = "E"\n        if False: raise Refused(')], ["LA1"]),
    ("la-status-words-exchanged", "the two status words exchanged (LA2, LA4)",
     [('D_NOT_DONE = "NOT_DECOMPILED_AT_FREEZE"; E_NOT_DONE = "NO_STORED_TEXT_AND_NOT_REDECOMPILED"', 'D_NOT_DONE = "NO_STORED_TEXT_AND_NOT_REDECOMPILED"; E_NOT_DONE = "NOT_DECOMPILED_AT_FREEZE"')], ["LA2", "LA4"]),
    ("la-e-code-literal-none", "a completed entry of E with a literal in the code given `none` (LA3)",
     [('    ev = "string_index" if listed_count > 0 else "code" if n_code > 0 else', '    ev = "string_index" if listed_count > 0 else "none" if n_code > 0 else')], ["LA3"]),
    ("la-table-of-ten", "a table that lacks an address accepted (LA5; LA5 superseded by LA5', HISTORY.md line 1188 (ix))", [("        if sorted(got) != sorted(want) or len(got) != len(set(got)): raise Refused(", "        if len(got) != len(set(got)): raise Refused(")], ["LA5'"]),
    # LA7, LA8, LA9, LA5' (HISTORY.md line 1188 (ix) MUTANTS)
    ("la7-size-not-set", "the result size not set (LA7)", [("                opts.setMaxPayloadMBytes(ATTEMPT_MAX_PAYLOAD_MBYTES)", "                pass")], ["LA7"]),
    ("la7-count-not-set", "the instruction count not set (LA7)", [('                opts.setMaxInstructions(1 if a.test_hook == "small-limit" else ATTEMPT_MAX_INSTRUCTIONS)', "                pass")], ["LA7"]),
    ("la7-shard-limits", "the limits set for a shard as well (LA7)",
     [("                opts = DecompileOptions()                                                           # LA7: a shard's limits recorded, not set",
       "                opts = DecompileOptions(); opts.setMaxPayloadMBytes(512); opts.setMaxInstructions(500000)")], ["LA7"]),
    ("la7-hash-from-constants", "the hash formed from the constants and not from the values read back (LA7)",
     [('                cfg = {"deadline_seconds": timeout, **res["decompiler_limits"]}',
       '                cfg = {"deadline_seconds": timeout, "max_payload_mbytes": ATTEMPT_MAX_PAYLOAD_MBYTES, "max_instructions": ATTEMPT_MAX_INSTRUCTIONS}')], ["LA7"]),
    ("la8-deadline-false", "`deadline_reached` always false (LA8)", [('deadline_reached=bool(r is not None and r.isTimedOut()) or a.test_hook == "deadline",', "deadline_reached=False,")], ["LA8"]),
    ("la8-message-text", "the message's text written into the result (LA8)",
     [("message_present=bool(msg), message_sha256=", "message_text=msg, message_present=bool(msg), message_sha256="),
      ("        flags.update(host_interruption=False, memory_wrapper_interruption=False)", '        flags.update(host_interruption=False, memory_wrapper_interruption=False, message_text=last.get("message_text"))')], ["LA8"]),
    ("la8-no-call-line", "the call line not printed (LA8)", [("                    print(f\"attempt call {last['address']} {last['start_utc']} {last['configuration_sha256']}\", flush=True)", "                    pass")], ["LA8"]),
    ("la9-conforming-accepted", "a conforming result accepted (LA9)", [('            if "configuration" in (w.get("attempt") or {}): raise Refused(', "            if False: raise Refused(")], ["LA9"]),
    ("la9-word-changed", "the status word changed (LA9)", [('INVALID_WORD = "ATTEMPT_INVALID_CONFIGURATION"; HOST_WORD', 'INVALID_WORD = "ATTEMPT_INVALID"; HOST_WORD')], ["LA9"]),
    ("la9-disposition-true", "`final_freeze_disposition` true (LA9)", [('"script_status_provisional": w.get("status"), "final_freeze_disposition": False})', '"script_status_provisional": w.get("status"), "final_freeze_disposition": True})')], ["LA9"]),
    ("la5p-result-and-stop", "an address in a result and in a stop accepted (LA5')",
     [("        if set(res_ads) & set(stop_ads): raise Refused(", "        if set(res_ads) & set(stop_ads): stops = [x for x in stops if x[0] not in res_ads]; stop_ads = [x[0] for x in stops]\n        if False: raise Refused(")], ["LA5'"]),
    ("la5p-unequal-configuration", "results of unequal configuration accepted (LA5')", [('        if len({d["row"]["attempt"]["configuration_sha256"] for _, d in rs}) != 1: raise Refused(', "        if False: raise Refused(")], ["LA5'"]),
    ("la5p-no-wrapper", "a result without a wrapper result accepted (LA5')",
     [("""            if w is None: raise Refused(f"refused: no wrapper result for the result of {ad} (LA5')")""", """            if w is None: w = ("none", "0" * 64, {"stopped": False, "utc": "99999999T999999Z"})""")], ["LA5'"]),
    ("la5p-other-address", "a wrapper result of another address accepted (LA5')", [('            ad = d["address"]; w = wr.get(ad)', '            ad = d["address"]; w = wr.get(ad) or next(iter(wr.values()), None)')], ["LA5'"]),
    ("la5p-other-limit", "a wrapper result with another limit accepted (LA5')", [('            if w.get("limit_bytes") != WRAPPER_LIMIT_BYTES: raise Refused(', "            if False: raise Refused(")], ["LA5'"]),
    ("la5p-d-e-exchanged", "the status of D and of E exchanged for a stop by the wrapper (LA5')",
     [('            else: r.update(status=D_NOT_DONE if part == "D" else E_NOT_DONE,', '            else: r.update(status=E_NOT_DONE if part == "D" else D_NOT_DONE,')], ["LA5'"]),
    ("la5p-outcome-word", "the outcome word given to a row that ended itself (LA5')", [('            r["attempt_outcome"] = None; r["wrapper_result"]', '            r["attempt_outcome"] = MEMORY_WORD; r["wrapper_result"]')], ["LA5'"]),
    ("la5p-host-as-e", "the kind host given the status of E (LA5')", [('            if st_word == HOST_WORD: r.update(status=HOST_WORD,', '            if st_word == HOST_WORD: r.update(status=E_NOT_DONE,')], ["LA5'"]),
    ("la5p-deadline-no-line", "`deadline_reached` true without the call line (LA5')", [('"deadline_reached": (_secs(cl[0], wend) >= rs[0][1]["timeout"]) if cl else None,', '"deadline_reached": (_secs(cl[0], wend) >= rs[0][1]["timeout"]) if cl else True,')], ["LA5'"]),
    ("la5p-marking-not-required", "the marking not required (LA5')",
     [("""        if not a.invalid: raise Refused("refused: --attempt-merge needs --invalid <marking result> <its SHA-256> (LA5')")\n        inv = _pinned(a.invalid[0], a.invalid[1], "the marking result")""",
       """        inv = _pinned(a.invalid[0], a.invalid[1], "the marking result") if a.invalid else {"artifact": INVALID_ARTIFACT, "verdict": "complete", "rows": []}"""),
      ("""invalid_configuration_runs={"file": os.path.basename(a.invalid[0]), "sha256": a.invalid[1].lower(), "rows": inv.get("rows")},""",
       """invalid_configuration_runs=({"file": os.path.basename(a.invalid[0]), "sha256": a.invalid[1].lower(), "rows": inv.get("rows")} if a.invalid else {"rows": []}),""")], ["LA5'"]),
    ("la5p-counts-not-added", "the counts not added up (LA5')", [('        if sum(counts.values()) != len(want): raise Stop(f"STOP: the counts by outcome add up to {sum(counts.values())}, not {len(want)} (LA5)")', "        pass")], ["LA5'"]),
    ("ch-outside-population", "an address outside the population decompiled (CH1)",
     [("        mine = [(p, ad) for p, ad in enumerate(population) if p % n == i - 1]",
       '        mine = [(p, ad) for p, ad in enumerate(population) if p % n == i - 1] + [(len(population), x.get("address")) for x in idx if x.get("status") == "written" and x.get("address") not in population][:1]')], ["CH1"]),
    ("ch-comments-not-removed", "comments not removed (CH3)",
     [('    return [("id", PLACEHOLDER) if k == "id" and m not in W else (k, m) for k, m in tokens(without_comments(prep(t)))]', '    return [("id", PLACEHOLDER) if k == "id" and m not in W else (k, m) for k, m in tokens(prep(t))]')], ["CH3"]),
    ("ch-identifiers-not-made-equal", "identifiers not made equal (CH3)",
     [('    return [("id", PLACEHOLDER) if k == "id" and m not in W else (k, m) for k, m in tokens(without_comments(prep(t)))]', '    return [(k, m) for k, m in tokens(without_comments(prep(t)))]')], ["CH3"]),
    ("ch-cast-as-operator", "a cast stretch counted as operator_punctuation (CH3)", [('                found.add("type_cast"); continue', '                found.add("operator_punctuation"); continue')], ["CH3"]),
    ("ch-semicolons-not-compared", "the count of `;` not compared (CH3)",
     [('    if sum(1 for _, m in a if m == ";") != sum(1 for _, m in b if m == ";"): found.add("statement_count")', '    if False: found.add("statement_count")')], ["CH3"]),
    ("ch-primary-order-changed", "the order of the primary kind changed (CH3)",
     [('KINDS = ("statement_count", "other", "operator_punctuation", "number", "type_cast")', 'KINDS = ("other", "statement_count", "operator_punctuation", "number", "type_cast")')], ["CH3"]),
    ("ch-sums-not-checked", "the sums not checked (CH4)", [("        if sum(primary.values()) + cc + nd != total: raise Stop(", "        if False: raise Stop(")], ["CH4"]),
]
# withdrawn, not run (HISTORY.md line 1193 (vii), on the user's words of line 1194): not catchable on the fixture project
WITHDRAWN = [{"id": "la8-started-true", "description": "`decompiler_started` always true (LA8)", "withdrawn_by": "HISTORY.md line 1193"}]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); a = ap.parse_args()
    rows = []
    for mid, desc, reps, must in M:
        t = open(TOOL, encoding="utf-8").read()
        for old, new in reps:
            n = t.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            t = t.replace(old, new)
        mp = os.path.join(GH, "_mut_" + os.path.basename(TOOL)); open(mp, "w", encoding="utf-8", newline="\n").write(t)
        only = [] if all(c.startswith("TF") for c in must) else ["--only", *must]        # the TF cases run whole, as before; LA and CH on their own
        try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--work", a.work, "--no-ledger", "--tool", mp] + only, capture_output=True, text=True, timeout=3600)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "description": desc, "must_fail_one_of": must, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "tool_sha256": sha(TOOL), "checker_sha256": sha(TEST), "fixture_state_sha256": sha(os.path.join(a.work, "state.json")),
           "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows), "withdrawn": WITHDRAWN}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_text_freshness_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
