"""Negative controls of the text gate (TG1-TG5 of HISTORY.md line 1146; TG1', TG3', TG5', TG7, TG8 of line 1151, TG3 superseded) and of
FR12 / FR13 (CLAUDE.md "Mutant runs are records"; the MUTANTS paragraphs of HISTORY.md lines 1146 and 1151, "one saved runner for the
gate with FR12 and FR13"): each mutant is one exact text replacement (or a list of them) in a copy of the code under test; the named
fixture check must FAIL the named case; a crash without a failing case is no catch; python -B. The mutant lists are Fable's; the
replacement texts are Opus's. TG3's mutant "the flow set not compared" is gone with TG3 (superseded; the flow set is TG7's). Line
1151's "TG7: the set taken from the tool's function" is built as the set taken from the tool's result: with DR2' the tool's
function gives the gate's own set, so taken literally the mutant is equivalent (a point for Fable in the batch record).
Line 1203 (ix): the mutants of TG4 on the list and the class (tg4-list-passed, tg4-other-passed) are replaced by those of TG4' and
TG12-TG19; the other mutants of TG4 now name TG4'. Where a mutant names more than one case, any of them failing is its catch.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\text_gate_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_text_gate_<UTC>.json; exit 1 if a mutant survives."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE = os.path.join(GH, "r137_text_gate.py"); GTEST = os.path.join(GH, "tests", "r137_text_gate_test.py")
WRITER = os.path.join(GH, "r137_freeze_write.py"); CHECK = os.path.join(GH, "r137_freeze_check.py"); WTEST = os.path.join(GH, "tests", "r137_freeze_write_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
F = "        if False: raise Stop("
M = [
    # TG1
    ("tg1-pin", "a pin not compared", [("    if sha(path) != str(want).lower(): raise Refused(", "    if False: raise Refused(")], ["TG1"], GATE),
    ("tg1-verdict", "the result's verdict not checked", [('        if r.get("verdict") != "written and verified": raise Stop(', F)], ["TG1"], GATE),
    ("tg1-literals-equal", "`literals_equal` not checked",
     [('            if not (le.get("old_file_vs_string_index") is True and le.get("new_text_vs_old_file") is True):', "            if False:")], ["TG1"], GATE),
    ("tg1-log-sha", "the result's `log_sha256` not compared", [('        if str(r.get("log_sha256", "")).lower() != log_sha: raise Stop(', F)], ["TG1"], GATE),
    ("tg1-scan-removed", "the Ledger scan removed", [('        rec["scan"] = scan_ledger(ledger, [p["log"] for p in pairs], a.project_dir)', '        rec["scan"] = None')], ["TG1", "TG1'"], GATE),
    ("tg1-other-committer", "a COMMIT log of another committer passed over",
     [('        if d.get("run_mode") == "READ_ONLY": over += 1; continue',
       '        if d.get("run_mode") == "READ_ONLY" or d.get("artifact_type") not in ("body_repair_log", "noreturn_fix_log"): over += 1; continue')], ["TG1"], GATE),
    # TG2
    ("tg2-file-entry", "the file not compared with the entry", [('        if e.get("sha256") != fs: raise Stop(', F)], ["TG2"], GATE),
    ("tg2-file-result", "the file not compared with the result", [('        if fs != f["new_sha256"]: raise Stop(', F)], ["TG2"], GATE),
    ("tg2-backup-required", "the backup not required", [("            if not os.path.isfile(bp): raise Stop(", "            if not os.path.isfile(bp): continue\n            if False: raise Stop(")], ["TG2"], GATE),
    ("tg2-backup-hash", "the backup's hash not compared", [('            if sha(bp) != f["old_sha256"]: raise Stop(', "            if False: raise Stop(")], ["TG2"], GATE),
    ("tg2-string-index", "the string index not compared", [("        if DR.literals(text) != listed: raise Stop(", F)], ["TG2"], GATE),
    ("tg2-chain", "the chain of two results not checked", [('            if b["old_sha256"] != a["new_sha256"]: raise Stop(', "            if False: raise Stop(")], ["TG2"], GATE),
    # TG3 -> TG3' (line 1151): "the comparison's functions not compared"; "the ranges of a flow pair's function not compared with the list"
    ("tg3-set", "the comparison's set not compared (TG3 / TG3')", [("    if differ != body_fns:", "    if False:")], ["TG3'"], GATE),
    ("tg3-ranges", "the entry's ranges not compared with the new list (TG3)", [('            if er != ints(fl[ad].get("body") or []): raise Stop(', "            if False: raise Stop(")], ["TG3'"], GATE),
    ("tg3p-flow-ranges", "the ranges of a flow pair's function not compared with the list (TG3')",
     [('            if er != ints(fl[ad].get("body") or []): raise Stop(', '            if p["kind"] == "body" and er != ints(fl[ad].get("body") or []): raise Stop(')], ["TG3'"], GATE),
    # TG1' (line 1151)
    ("tg1p-no-run-mode-passed", "a COMMIT log without `run_mode` passed over (TG1')",
     [('        if d.get("run_mode") == "READ_ONLY": over += 1; continue', '        if d.get("run_mode") in ("READ_ONLY", None): over += 1; continue')], ["TG1'"], GATE),
    ("tg1p-no-stamp-passed", "a name without a stamp passed over (TG1')",
     [("        if not m: raise Stop(f\"STOP: the COMMIT log {fn} has no time stamp in its name (TG1')\")", "        if not m: continue")], ["TG1'"], GATE),
    # TG8 (line 1151)
    ("tg8-named-passed", "a result that names a not-applicable address passed (TG8)", [("        if a in named: raise Stop(", "        if False: raise Stop(")], ["TG8"], GATE),
    ("tg8-scope-sha", "the scope file's SHA-256 not compared (TG8)",
     [("            if not os.path.isfile(a.flow_scope[0]) or sha(a.flow_scope[0]) != a.flow_scope[1].lower(): raise Refused(", "            if not os.path.isfile(a.flow_scope[0]): raise Refused(")], ["TG8"], GATE),
    ("tg8-row-not-required", "the merged row not required (TG8)",
     [('            if len(ms) != 1 or not isinstance(ms[0].get("row"), dict): raise Stop(', "            if False: raise Stop("),
      ('            row["row"] = {k: ms[0]["row"].get(k) for k in', '            row["row"] = {k: (ms[0]["row"].get(k) if ms else None) for k in')], ["TG8"], GATE),
    ("tg8-no-scope-accepted", "a flow pair accepted without `--flow-scope` (TG8)", [('        if a.mode == "refresh" and has_flow and scope is None: raise Refused(', "        if False: raise Refused(")], ["TG8"], GATE),
    # TG7 (line 1151)
    ("tg7-no-proof-function", "the set formed without the plan's `proof.function` (TG7)", [("        mine.setdefault(F, []).append(R_FLAG)\n", "")], ["TG7"], GATE),
    ("tg7-set-from-tool", "the set taken from the tool (its result; see the docstring) (TG7)",
     [("        mine = {}\n        for c in C: mine.setdefault(c, []).append(R_RESET)\n        mine.setdefault(F, []).append(R_FLAG)\n",
       '        mine = {int(f["address"], 16): list(f.get("refresh_reasons") or []) for f in p["r"]["functions"]}\n')], ["TG7"], GATE),
    ("tg7-scope-addresses", "the scope's addresses not compared (TG7)", [("    if set(sc) != set(parts):", "    if False:")], ["TG7"], GATE),
    ("tg7-reasons", "the reasons not compared (TG7)", [("        if sc[k] != sorted(parts[k]): raise Stop(", "        if False: raise Stop(")], ["TG7"], GATE),
    ("tg7-result-functions", "the result's functions not compared with the set (TG7)", [('        if got != set(p["parts"]):', "        if False:")], ["TG7"], GATE),
    ("tg7-flag-clear", "`flag_clear` not checked (TG7)",
     [('        for k in ("flag_clear", "entries_and_bodies_equal", "other_flags_equal"):', '        for k in ("entries_and_bodies_equal", "other_flags_equal"):')], ["TG7"], GATE),
    ("tg7-freeze-no-flow", "a freeze with no flow pair passed (TG7)", [('    if mode == "freeze" and not fps: raise Stop("STOP: a freeze with no flow pair (TG7)")', '    if False: raise Stop("")')], ["TG7"], GATE),
    # TG5' (line 1151)
    ("tg5p-key-not-compared", "a result's key not compared with the gate's value (TG5')",
     [('                if k in f and (sorted(f[k]) if k == "refresh_reasons" else f[k]) != want[k]:', "                if False:")], ["TG5'"], GATE),
    ("tg5p-flow-without-keys", "a flow result without the keys passed (TG5')", [('            if p["kind"] == "flow" and not all(k in f for k in REC_KEYS): raise Stop(', "            if False: raise Stop(")], ["TG5'"], GATE),
    ("tg5p-entry-names-log", "`entry_names_log` not checked (TG5')", [("                if not (lname in lim and lsha in lim): raise Stop(", "                if False: raise Stop(")], ["TG5'"], GATE),
    # TG4 -> TG4' (HISTORY.md line 1203 (ix)): the mutants of TG4 on the list and the class are replaced by those of TG4' and TG12-TG19
    ("tg4-project-hash", "the project's content hash not compared", [('    if m.get("project_content_hash") != tree_hash(project_dir): raise Stop(', "    if False: raise Stop(")], ["TG4'"], GATE),
    ("tg4-index-hash", "the index hash not compared", [('    if m.get("index_sha256") != sha(os.path.join(root, "decompile-index.json")): raise Stop(', "    if False: raise Stop(")], ["TG4'"], GATE),
    ("tg4-controls", "the controls not required", [("            if c is None: raise Stop(", "            if c is None: continue\n            if False: raise Stop(")], ["TG4'"], GATE),
    # TG4', TG12-TG19 (HISTORY.md line 1203 (ix) MUTANTS)
    ("tg4p-verdict-requirement-false", "the verdict given while one requirement is false (TG4')",
     [('        td["requirements"][key] = False; raise', '        td["requirements"][key] = False; return None'),
      ('            if not all(v is True for v in td["requirements"].values()): raise Stop(', "            if False: raise Stop(")], ["TG4'", "TG13", "TG19"], GATE),
    ("tg4p-list-pair-controls", "the list pair's functions not held to the controls (TG4')",
     [('    for p in allp:\n        for f in p["r"]["functions"]:\n            c = ctl.get(', '    for p in [q for q in allp if q["kind"] != "list"]:\n        for f in p["r"]["functions"]:\n            c = ctl.get(')], ["TG4'"], GATE),
    ("tg4p-repair-not-held", "the repair not held again (TG4')",
     [('        if a.repair: rec["repair"] = held(', '        if a.repair and a.mode == "refresh": rec["repair"] = held(')], ["TG4'"], GATE),
    ("tg12-r4-sha", "R4's SHA-256 not compared (TG12)", [('            for n_, p_, s_ in R: pinx(p_, s_, f"ruling file {n_}", "TG12")', "            for n_, p_, s_ in R: pass")], ["TG12"], GATE),
    ("tg12-line51", "the option of line 51 not read (TG12)", [('R4_LINES = {15: "r107: (a)", 51: "r108: (b)", 107: "r109: (a)"}', 'R4_LINES = {15: "r107: (a)", 107: "r109: (a)"}')], ["TG12"], GATE),
    ("tg13-beyond-b-d", "an address beyond B and D accepted in the list (TG13)",
     [("    if sorted(got) != sorted(set(B) | set(D)) or len(got) != len(set(got)):", "    if not (set(B) | set(D)) <= set(got):")], ["TG13"], GATE),
    ("tg13-missing-b", "a missing address of B accepted (TG13)",
     [("    if sorted(got) != sorted(set(B) | set(D)) or len(got) != len(set(got)):", "    if not set(got) <= (set(B) | set(D)):")], ["TG13", "TG19"], GATE),
    ("tg13-literal-change", "`literal_change` not read (TG13)",
     [('        if len(rs) != 1 or rs[0].get("literal_change") != "comments_only": raise Stop(', "        if len(rs) != 1: raise Stop(")], ["TG13"], GATE),
    ("tg14-completed", "`completed` not read (TG14)",
     [('    if at.get("completed") is not True or at.get("decompiler_completed") is not True: raise Stop(', '    if at.get("decompiler_completed") is not True: raise Stop(')], ["TG14"], GATE),
    ("tg14-body-equal", "`body_equal` not read (TG14)",
     [('    for k in ("body_equal", "literals_equal", "code_literals_equal"):', '    for k in ("literals_equal", "code_literals_equal"):')], ["TG14"], GATE),
    ("tg14-string-index", "the string index not held to the file (TG14)",
     [('    if listed != DR.literals(open(fp, encoding="utf-8", errors="replace").read()) or len(listed) != vals[0]:', "    if False:")], ["TG14"], GATE),
    ("tg14-any-class", "`text_drift_class` given for any class (TG14)", [('    if r.get("class") != "identifier_only": raise Stop(', "    if False: raise Stop(")], ["TG14"], GATE),
    ("tg14-status-key", "a key `status` written into the row (TG14)",
     [('    return {"function_entry": ad, "part": "D", "attempt_outcome": "CONFORMING_REDECOMPILE_COMPLETED",',
       '    return {"function_entry": ad, "part": "D", "status": "written", "attempt_outcome": "CONFORMING_REDECOMPILE_COMPLETED",')], ["TG14"], GATE),
    ("tg15-words-exchanged", "the two outcome words exchanged (TG15)",
     [('            row.update(attempt_outcome=W_MEM, string_items="none", retry_permitted=False, configured_memory_limit_bytes=',
       '            row.update(attempt_outcome=W_DNC, string_items="none", retry_permitted=False, configured_memory_limit_bytes='),
      ('            row.update(attempt_outcome=W_DNC, string_items="none", retry_permitted=False,\n', '            row.update(attempt_outcome=W_MEM, string_items="none", retry_permitted=False,\n')], ["TG15"], GATE),
    ("tg15-host-second-word", "the second word given to a row of the kind host (TG15)",
     [('at.get("decompiler_completed") is False and host is False and mem is False:', 'at.get("decompiler_completed") is False and mem is False:')], ["TG15"], GATE),
    ("tg15-stored-file", "a stored file for an address of E accepted (TG15)",
     [('        if os.path.exists(os.path.join(root, "functions", f"{ad}.c")) or any(', "        if False and any(")], ["TG15"], GATE),
    ("tg15-retry-true", "`retry_permitted` true (TG15)",
     [('string_items="none", retry_permitted=False, configured_memory_limit_bytes=', 'string_items="none", retry_permitted=True, configured_memory_limit_bytes=')], ["TG15"], GATE),
    ("tg15-e-without-row", "an address of E without a row accepted (TG15)",
     [('        if len(rs) != 1: raise Stop(f"STOP: {ad} of part E has', '        if not rs: continue\n        if len(rs) != 1: raise Stop(f"STOP: {ad} of part E has')], ["TG15"], GATE),
    ("tg16-final-disposition", "`final_freeze_disposition` not read (TG16)",
     [('        if r.get("attempt_status") != MARK_WORD or r.get("final_freeze_disposition") is not False: raise Stop(', '        if r.get("attempt_status") != MARK_WORD: raise Stop(')], ["TG16"], GATE),
    ("tg16-provisional-copied", "a provisional status copied into the record (TG16)",
     [('    return mk, {"count": len(rows), "marking":', '    return mk, {"provisional": [r.get("script_status_provisional") for r in rows], "count": len(rows), "marking":')], ["TG16"], GATE),
    ("tg16-marked-result-accepted", "a table formed from a marked result accepted (TG16)",
     [('    if any(str(r.get("file")) in used_f or str(r.get("sha256")).lower() in used_s for r in rows): raise Stop(', "    if False: raise Stop(")], ["TG16"], GATE),
    ("tg17-pop-merged-pin", "the population's pin of the merged result not compared (TG17)",
     [('    for k, want, what in (("second", m_sha, "merged result"), ("attempts", t_sha, "table"), ("list", disp_sha, "disposition file")):',
       '    for k, want, what in (("attempts", t_sha, "table"), ("list", disp_sha, "disposition file")):')], ["TG17"], GATE),
    ("tg17-charz-pop-pin", "the characterization's pin of the population not compared (TG17)",
     [('    if str((cp.get("population") or {}).get("sha256")).lower() != pop_sha: raise Stop(', "    if False: raise Stop(")], ["TG17"], GATE),
    ("tg17-code-literals", "`code_literals_equal` not read (TG17)",
     [('        if len(rs) != 1 or rs[0].get("code_literals_equal") is not True: raise Stop(', "        if len(rs) != 1: raise Stop(")], ["TG17"], GATE),
    ("tg17-1023-in-class", "the 1023 counted in the class (TG17)", [('    drift = {"count": n, ', '    drift = {"count": n + oic, ')], ["TG17"], GATE),
    ("tg17-sums", "the sums not checked (TG17)",
     [('    if pop.get("stale_text_metadata_total") != co + io + oic: raise Stop(', "    if False: raise Stop("),
      (' or sum(pk[k] for k in KINDS) != n: raise Stop(', ": raise Stop("),
      ('    if (m.get("counts") or {}).get("other") != oic + n: raise Stop(', "    if False: raise Stop(")], ["TG17"], GATE),
    ("tg18-script-sha", "the script's SHA-256 not compared (TG18)", [('        if d.get("script_sha256") != fs: raise Stop(', "        if False: raise Stop(")], ["TG18"], GATE),
    ("tg19-key-true-on-stop", "a requirement key true on a STOP (TG19)", [('        td["requirements"][key] = False; raise', '        td["requirements"][key] = True; raise')], ["TG19", "TG12"], GATE),
    ("tg19-literal", "a literal written into the record (TG19)",
     [('            td["host_interrupted_rows"] = []; td["host_interrupted_statement"]',
       '            td["lits"] = sorted(json.load(open(sidx, encoding="utf-8"))["strings"]); td["host_interrupted_rows"] = []; td["host_interrupted_statement"]')], ["TG19", "TG5"], GATE),
    # TG5
    ("tg5-overwrite", "an existing record overwritten",
     [("    if os.path.exists(out_path):\n", "    if False:\n"), ('    json.dump(rec, open(out_path, "x", encoding="utf-8"), indent=1)', '    json.dump(rec, open(out_path, "w", encoding="utf-8"), indent=1)')], ["TG5"], GATE),
    ("tg5-literal", "a literal written into the record",
     [('        rec["functions"] = function_rows(allp, latest, idx, a.mode)',
       '        rec["functions"] = function_rows(allp, latest, idx, a.mode); rec["lits"] = sorted(json.load(open(sidx, encoding="utf-8"))["strings"])')],
     ["TG5"], GATE),
    # TG10 (HISTORY.md line 1168 (x) MUTANTS)
    ("tg10-functions-not-part-a", "the functions not compared with part A (TG10)", [("    if sorted(fns) != sorted(A) or len(fns) != len(set(fns)):", "    if False:")], ["TG10"], GATE),
    ("tg10-sets-file-sha", "the sets file's SHA-256 not compared (TG10)",
     [('    if not os.path.isfile(sp) or sha(sp) != str(sf.get("sha256")).lower(): raise Stop(', "    if not os.path.isfile(sp): raise Stop(")], ["TG10"], GATE),
    ("tg10-relation-not-formed", "the relation not formed again (TG10)",
     [('        if relation_of(s.get("stored") or [], s.get("new") or []) != f.get("relation") or relation_of(s.get("stored_code") or [], s.get("new_code") or []) != f.get("code_set_relation"):', "        if False:")], ["TG10"], GATE),
    ("tg10-entry-names-list", "`entry_names_list` not checked (TG10)",
     [('                    if not all(str(x) in lim for x in (lname, lsha, "kind list", r0.get("file"), r0.get("sha256"))):', "                    if False:")], ["TG10"], GATE),
    ("tg10-repair-files", "the targets of the repair not held to their files (TG10)",
     [('        if fs is None or fs != x.get("file_sha256_after") or fs != es[0].get("sha256"): raise Stop(', "        if False: raise Stop(")], ["TG10"], GATE),
    # TG7s (HISTORY.md line 1164 (CASE TABLE), entered with line 1168 (x))
    ("tg7s-flow-set-from-tool", "the gate's flow set taken from the tool's function (TG7s; the withdrawn mutant of line 1151)",
     [("        mine = {}\n        for c in C: mine.setdefault(c, []).append(R_RESET)\n        mine.setdefault(F, []).append(R_FLAG)\n",
       '        mine = {k: list(v) for k, v in DR.functions_of("flow", p["lg"], p["plan"]).items()}\n')], ["TG7s"], GATE),
    ("tg7s-allow-list-widened", "the scan's allow list widened by one name (TG7s)",
     [('TG7S_ALLOWED = ("check_log", "Refused", "literals")', 'TG7S_ALLOWED = ("check_log", "Refused", "literals", "functions_of")')], ["TG7s"], GTEST),
    # FR12 (the freeze writer), FR13 (the hold check)
    ("fr12-not-required", "`--text-gate` not required", [('    if not gate_path: raise FreezeWriteStop("no --text-gate record (FR12)")', "    if not gate_path: return {}")], ["FR12'"], WRITER),
    ("fr12-verdict", "the verdict not checked", [('    if g.get("verdict") != "freeze may be written": raise FreezeWriteStop(', "    if False: raise FreezeWriteStop(")], ["FR12'"], WRITER),
    # HISTORY.md line 1214 (iii): the two checks of FR12 that no mutant held
    ("fr12-sha-not-compared", "the given SHA-256 of the gate record not compared, the test for the file kept (FR12) [Fable, line 1214]",
     [("    if not os.path.isfile(gate_path) or sha(gate_path) != str(gate_sha).lower(): raise FreezeWriteStop(", "    if not os.path.isfile(gate_path): raise FreezeWriteStop(")], ["FR12'"], WRITER),
    ("fr12-mode-not-checked", "the mode not checked, the test of the artifact kept (FR12) [Fable, line 1214]",
     [('    if g.get("artifact") != TG.ARTIFACT or g.get("mode") != "freeze": raise FreezeWriteStop(', '    if g.get("artifact") != TG.ARTIFACT: raise FreezeWriteStop(')], ["FR12'"], WRITER),
    ("fr12-function-list", "the function list not compared",
     [('    if ((g.get("freeze") or {}).get("function_list") or {}).get("file_sha256") != sha(fl_path): raise FreezeWriteStop(', "    if False: raise FreezeWriteStop(")], ["FR12'"], WRITER),
    ("fr12-not-formed-again", "the three hashes not formed again",
     [('    now = TG.store_hashes(decomp_root or TG.S.P("decomp_raw"), strings_index or TG.S.P("strings_index.json"))\n    for k in ("index_sha256", "strings_index_sha256", "store_files_sha256"):\n        if (g.get("store")',
       '    now = dict(g.get("store") or {})\n    for k in ("index_sha256", "strings_index_sha256", "store_files_sha256"):\n        if (g.get("store")')], ["FR12'"], WRITER),
    ("fr13-not-compared", "`text_store` not compared", [("        if ts.get(k) != now[k]: raise FreezeTextStop(", "        if False: raise FreezeTextStop(")], ["FR13"], CHECK),
    ("fr13-added-file", "an added file not seen",
     [('    held = []\n    for k in ("index_sha256", "strings_index_sha256", "store_files_sha256"):\n        if ts.get(k)',
       '    held = ["store_files_sha256"]\n    for k in ("index_sha256", "strings_index_sha256"):\n        if ts.get(k)')], ["FR13"], CHECK),
    # FR14 (line 1151)
    ("fr14-bar-list", "the bar list not compared (FR14)", [('        if int(r["address"], 16) not in on_bar: raise FreezeWriteStop(', "        if False: raise FreezeWriteStop(")], ["FR14"], WRITER),
    ("fr14-writer-scope-hash", "the scope file not hashed again by the writer (FR14)",
     [('    if not os.path.isfile(sp) or sha(sp) != fs["sha256"]: raise FreezeWriteStop(', "    if not os.path.isfile(sp): raise FreezeWriteStop(")], ["FR14"], WRITER),
    ("fr14-hold-scope-hash", "the scope file not hashed again at the hold (FR14)",
     [('    if not fs.get("sha256") or not os.path.isfile(sp) or sha(sp) != fs["sha256"]: raise FreezeTextStop(', '    if not fs.get("sha256") or not os.path.isfile(sp): raise FreezeTextStop(')], ["FR14"], CHECK),
    # TG13-x, TG13-y1 - TG13-y3 (HISTORY.md line 1253 (iv); the ids Fable's, the replacement texts Opus's)
    ("tg13-external-row-parsed", "the passing over of an external row taken out (TG13-x)",
     [('                if r.get("status") == "external" and ra.startswith("EXTERNAL:0x") and ra[11:] and all(c in "0123456789abcdefABCDEF" for c in ra[11:]): continue',
       "                pass")], ["TG13-x"], GATE),
    ("tg13-any-nonhex-row-passed", "every row whose address does not parse passed over (TG13-y1, TG13-y2, TG13-y3)",
     [('''                raise Stop("STOP: a row of the merged result's rows file has an address that is no hex number and is not an external row (TG13)")''', "                continue")],
     ["TG13-y1", "TG13-y2", "TG13-y3"], GATE),
    ("tg13-status-not-checked", "the form alone is enough (TG13-y1)",
     [('                if r.get("status") == "external" and ra.startswith("EXTERNAL:0x")', '                if ra.startswith("EXTERNAL:0x")')], ["TG13-y1"], GATE),
    ("tg13-form-not-checked", "the status alone is enough (TG13-y2)",
     [('                if r.get("status") == "external" and ra.startswith("EXTERNAL:0x") and ra[11:] and all(c in "0123456789abcdefABCDEF" for c in ra[11:]): continue',
       '                if r.get("status") == "external": continue')], ["TG13-y2"], GATE),
]
TESTS = {GATE: (GTEST, "--gate"), WRITER: (WTEST, "--writer"), CHECK: (WTEST, "--check"), GTEST: (None, None)}      # GTEST: the mutated check runs itself


def main():
    rows = []
    for mid, desc, reps, must, tgt in M:
        t = open(tgt, encoding="utf-8").read()
        for old, new in reps:
            n = t.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            t = t.replace(old, new)
        test, flag = TESTS[tgt]
        mp = os.path.join(os.path.dirname(tgt), "_mut_" + os.path.basename(tgt)); open(mp, "w", encoding="utf-8", newline="\n").write(t)
        cmd = [sys.executable, "-I", "-B", mp, "--no-ledger"] if test is None else [sys.executable, "-I", "-B", test, "--no-ledger", flag, mp]
        try: r = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "description": desc, "must_fail_one_of": must, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "targets": {os.path.basename(k): sha(k) for k in TESTS}, "checkers": {os.path.basename(v[0]): sha(v[0]) for v in TESTS.values() if v[0]},
           "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_text_gate_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
