"""Negative controls for tools/ghidra/decompile_repaired.py (CLAUDE.md "Mutant runs are records"; the MUTANTS paragraph of HISTORY.md
line 1127 (vii), DR1-DR8, of line 1133 (vii), DR9' and DR1', of line 1151 (viii), DR2' and DR11 (DR2 superseded by DR2'), and of
line 1168 (x), LR1-LR7 of the kind list, stored in tools/ghidra/bar_expected.json): each mutant is applied to a copy of the tool beside it
(tools\\ghidra\\_mut_decompile_repaired.py), and decompile_repaired_fixture_check.py --tool <copy> --only <case> must FAIL the named
case; a crash without a failing case is no catch. The fixture work folder is shared (built once). python -B.
    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\decompile_repaired_mutants.py --work <fixture work folder>
Writes C:\\TSW_Analysis\\Ledger\\mutants_decompile_repaired_<UTC>.json."""
import os, sys, json, hashlib, argparse, datetime, subprocess
T = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(T)
TOOL = os.path.join(GH, "decompile_repaired.py"); CHECK = os.path.join(GH, "decompile_repaired_fixture_check.py")
MOD = TOOL                                                       # the target, as next_batch\mutant_sweep_7b.py resolves it
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
F = "[Fable, line 1127]"
G = "[Fable, line 1133]"
H = "[Fable, line 1151]"
I = "[Fable, line 1168]"
M = [
    # DR1
    ("dr1-sha-not-required", f"--log-sha256 not required (DR1) {F}", [("    if not log_sha: raise Refused(", "    if not log_sha: log_sha = sha_b(open(log_path, 'rb').read())\n    if False: raise Refused(")], ["DR1"]),
    ("dr1-sha-not-compared", f"the log's SHA-256 not compared (DR1) {F}", [("    if sha_b(raw) != log_sha.lower(): raise Refused(", "    if False: raise Refused(")], ["DR1"]),
    ("dr1-readonly-accepted", f"a READ_ONLY log accepted (DR1) {F}", [('    if lg.get("run_mode") != "COMMIT": raise Refused(', "    if False: raise Refused(")], ["DR1"]),
    ("dr1-saved-not-required", f"saved not required (DR1) {F}", [('    if lg.get("saved") is not True: raise Refused(', "    if False: raise Refused(")], ["DR1"]),
    ("dr1-reopen-not-required", f"reopen_verification not required (DR1) {F}", [('    if not (lg.get("reopen_verification") or {}).get("all"): raise Refused(', "    if False: raise Refused(")], ["DR1"]),
    ("dr1-hook-accepted", f"a test_hook accepted (DR1) {F}", [('    if lg.get("test_hook") is not None: raise Refused(', "    if False: raise Refused(")], ["DR1"]),
    ("dr1-old-form-accepted", f"the form of 2026-11-11 accepted (DR1) {F}", [("    if any(k in lg for k in OLD_FORM_KEYS): raise Refused(", "    if False: raise Refused("),
                                                                          ('        if "reset_sites" not in lg: raise Refused(', "        if False: raise Refused(")], ["DR1"]),
    ("dr1-plan-sha-not-compared", f"the plan's SHA-256 not compared (DR1) {F}", [('    if sha(pp) != str(lg.get("plan_sha256", "")).lower(): raise Refused(', "    if False: raise Refused(")], ["DR1"]),
    ("dr1-fixture-project-not-compared", f"fixture_project not compared (DR1; the --project branch, so that no run reaches the live files) {F}",
     [("    elif fp is None or os.path.normcase(os.path.abspath(fp)) != os.path.normcase(os.path.abspath(fixture_project)):", "    elif False:")], ["DR1"]),
    # DR2 (superseded by DR2'; its three mutants run against DR2' and DR11)
    ("dr2-left-unchanged-refreshed", f"the caller of a site left unchanged refreshed (DR2) {F}", [('    callers = set()\n    for r in lg["reset_sites"]:', '    callers = set()\n    for r in lg["reset_sites"] + lg.get("left_unchanged_sites", []):')], ["DR2'"]),
    ("dr2-callers-not-distinct", f"the callers not made distinct (DR2) {F}", [("    callers = set()", "    callers = []"), ('        callers.add(int(s["caller"], 16))', '        callers.append(int(s["caller"], 16))')], ["DR2'", "DR11"]),
    ("dr2-missing-site-passed-over", f"a reset site missing from the plan passed over (DR2) {F}",
     [('        if s is None or not s.get("caller"): raise Stop(', '        if s is None or not s.get("caller"): continue\n        if False: raise Stop(')], ["DR2'"]),
    # DR2' (HISTORY.md line 1151 (viii) MUTANTS)
    ("dr2p-proof-function-left-out", f"the plan's proof.function left out of the targets (DR2') {H}", [('    out.setdefault(int(plan["proof"]["function"], 16), []).append(R_FLAG)\n', "")], ["DR2'"]),
    ("dr2p-flag-clear-not-checked", f"flag_clear not checked (DR2') {H}", [('        if b.get("flag_clear") is not True: raise Stop(', "        if False: raise Stop(")], ["DR2'"]),
    ("dr2p-site-lists-not-compared", f"the two site lists not compared with the plan's sites (DR2') {H}", [("    if sorted(both) != sorted(sites) or len(both) != len(set(both)):", "    if False:")], ["DR2'"]),
    ("dr2p-left-caller-stop-removed", f"the stop for a caller of a site left unchanged removed (DR2') {H}", [("        if t in left_callers: raise Stop(", "        if False: raise Stop(")], ["DR2'"]),
    # DR11 (HISTORY.md line 1151 (viii) MUTANTS)
    ("dr11-body-changed-flow", f"body_range_changed true for a flow function (DR11) {H}", [('"body_range_changed": kind == "body"', '"body_range_changed": True')], ["DR11"]),
    ("dr11-reasons-exchanged", f"the two flow reasons exchanged (DR11) {H}", [("    for c in callers: out.setdefault(c, []).append(R_RESET)", "    for c in callers: out.setdefault(c, []).append(R_FLAG)"),
                                                                           ('    out.setdefault(int(plan["proof"]["function"], 16), []).append(R_FLAG)', '    out.setdefault(int(plan["proof"]["function"], 16), []).append(R_RESET)')], ["DR11"]),
    ("dr11-entries-bodies-not-checked", f"entries_and_bodies_equal not checked (DR11) {H}", [('        if b.get("entries_and_bodies_equal") is not True: raise Stop(', "        if False: raise Stop(")], ["DR11"]),
    ("dr11-index-ranges-false", f"index_ranges_updated always false (DR11) {H}", [('"index_ranges_updated": sorted(', '"index_ranges_updated": False and sorted(')], ["DR11"]),
    # DR3
    ("dr3-body-not-compared", f"the body not compared with the old body and the added ranges (DR3) {F}", [("                    if g is None or body_of(g) != want: raise Stop(", "                    if g is None: raise Stop(")], ["DR3"]),
    ("dr3-program-sha-not-compared", f"the program's SHA-256 not compared (DR3) {F}", [('                if psha != str(lg["program_sha256"]).lower(): raise Stop(', "                if False: raise Stop(")], ["DR3"]),
    ("dr3-override-not-checked", f"the override of a reset call not checked (DR3) {F}", [('                        if ins is None or str(ins.getFlowOverride()) != "NONE": raise Stop(', "                        if ins is None: raise Stop(")], ["DR3"]),
    ("dr3-flag-not-checked", f"the flag not checked (DR3) {F}", [("                    if t is None or t.hasNoReturn(): raise Stop(", "                    if t is None: raise Stop(")], ["DR3"]),
    # DR4
    ("dr4-index-sha-not-compared", f"the index sha256 not compared with the old file (DR4) {F}", [('            if idx["functions"][ents[0]].get("sha256") != sha(p): raise Stop(', "            if False: raise Stop(")], ["DR4"]),
    ("dr4-string-index-not-compared", f"the string index not compared (DR4) {F}", [("            if lit_old != listed[hx(f)]: raise Stop(", "            if False: raise Stop(")], ["DR4"]),
    ("dr4-second-entry-accepted", f"a second index entry accepted (DR4) {F}", [("            if len(ents) != 1: raise Stop(", "            if len(ents) == 0: raise Stop(")], ["DR4"]),
    ("dr4-pseudocode-line-not-required", f"the pseudocode line not required (DR4) {F}", [("            if MARK not in text.splitlines(): raise Stop(", "            if False: raise Stop(")], ["DR4"]),
    # DR5
    ("dr5-literals-not-compared", f"the literal sets not compared (DR5) {F}", [('                        if lit_new != old[f]["literals"]:', "                        if False:")], ["DR5"]),
    ("dr5-incomplete-written", f"a decompile that did not complete written as a file (DR5) {F}", [("                        if not ok: raise Stop(", "                        if False: raise Stop(")], ["DR5"]),
    ("dr5-written-before-later-stop", f"a function written before a later function of the same log stops (DR5) {F}",
     [('                        new[f] = {"name": str(g.getName()),', '                        open(old[f]["path"], "a").write("x")\n                        new[f] = {"name": str(g.getName()),')], ["DR5"]),
    # DR6
    ("dr6-backup-overwritten", f"an existing backup overwritten (DR6) {F}", [('            if os.path.exists(bpath) and open(bpath, "rb").read() != open(old[f]["path"], "rb").read():', "            if False:"),
                                                                       ('            if not os.path.exists(bpath): shutil.copyfile(old[f]["path"], bpath)', '            if True: shutil.copyfile(old[f]["path"], bpath)')], ["DR6"]),
    ("dr6-entry-ranges-left", f"the entry's ranges left as before (DR6) {F}", [('"ranges": [{"start": hx(lo), "end": hx(hi)} for lo, hi in rng],', '"ranges": idx["functions"][old[f]["entry"]]["body"]["ranges"],')], ["DR6"]),
    ("dr6-entry-sha-not-updated", f"the entry's sha256 not updated (DR6) {F}", [('"sha256": sha_b(data), "body"', '"sha256": old[f]["sha256"], "body"')], ["DR6"]),
    ("dr6-entry-dropped", f"another entry dropped (DR6) {F}", [('        tmp = ipath + ".tmp_refresh"', '        idx["functions"] = idx["functions"][:-1]\n        tmp = ipath + ".tmp_refresh"')], ["DR6"]),
    ("dr6-range-line-first-only", f"the range line with the first range alone (DR6) {F}", [('", ".join(f"{hx(lo)}-{hx(hi)}" for lo, hi in rng) + " inclusive"', '", ".join(f"{hx(lo)}-{hx(hi)}" for lo, hi in rng[:1]) + " inclusive"')], ["DR6"]),
    ("dr6-into-before-noreturn", f"a file written into functions_before_noreturn (DR6) {F}", [('    bdir = os.path.join(root, "functions_before_refresh")', '    bdir = os.path.join(root, "functions_before_" + "noreturn")')], ["DR6"]),
    # DR7
    ("dr7-tool-first-line-skipped", f"a file with the tool's first line skipped (DR7) {F}",
     [("        parts = functions_of(kind, lg, plan); targets = list(parts)", '        parts = functions_of(kind, lg, plan); targets = [x for x in parts if not open(os.path.join(a.decomp_root or S.P("decomp_raw"), "functions", f"{x:#x}.c"), encoding="utf-8", errors="replace").readline().startswith("// tools/ghidra/decompile_repaired.py")]')], ["DR7"]),
    ("dr7-limit-honoured", f"--limit honoured (DR7) {F}", [('    ap.add_argument("--out-dir", default=S.LEDGER)', '    ap.add_argument("--limit", type=int, default=0); ap.add_argument("--out-dir", default=S.LEDGER)')], ["DR7"]),
    # DR8
    ("dr8-project-hash-not-compared", f"the project's content hash not compared (DR8) {F}", [('res["project_unchanged"] = hash_before == hash_after', 'res["project_unchanged"] = True')], ["DR8"]),
    ("dr8-literal-in-result", f"a literal written into the result (DR8) {F}",
     [("changed (old file {len(old[f]['literals'])}, new text {len(lit_new)}) (DR5)\")", "changed {sorted(old[f]['literals'])} (DR5)\")")], ["DR8"]),
    ("dr8-exit-0-on-stop", f"exit code 0 on a STOP (DR8) {F}", [('        res["verdict"] = str(e); rc = 3 if rc == 0 else rc', '        res["verdict"] = str(e); rc = 0')], ["DR8"]),
    # DR9' (HISTORY.md line 1133 (vii) MUTANTS)
    ("dr9p-word-in-comment", f"the word in a comment of the tool (DR9') {G}", [("    lg = json.loads(raw.decode(\"utf-8\"))\n", "    lg = json.loads(raw.decode(\"utf-8\"))   # count_verification\n")], ["DR9'"]),
    ("dr9p-key-read-by-literal", f"the key read from the log by the literal (DR9') {G}",
     [("    lg = json.loads(raw.decode(\"utf-8\"))\n", "    lg = json.loads(raw.decode(\"utf-8\"))\n    _cv = lg.get(\"count_verification\")\n")], ["DR9'"]),
    ("dr9p-constant-read-outside-refusal", f"OLD_FORM_KEYS read outside a refusal (DR9') {G}",
     [("    lg = json.loads(raw.decode(\"utf-8\"))\n", "    lg = json.loads(raw.decode(\"utf-8\"))\n    for _k in OLD_FORM_KEYS: lg.pop(_k + \"_unused\", None)\n")], ["DR9'"]),
    # DR1' (HISTORY.md line 1133 (vii) MUTANTS)
    ("dr1p-count-verification-dropped", f"count_verification dropped from the constant (DR1') {G}", [('OLD_FORM_KEYS = ("callers", "count_verification")', 'OLD_FORM_KEYS = ("callers",)')], ["DR1'"]),
    ("dr1p-callers-dropped", f"callers dropped from the constant (DR1') {G}", [('OLD_FORM_KEYS = ("callers", "count_verification")', 'OLD_FORM_KEYS = ("count_verification",)')], ["DR1'"]),
    ("dr1p-reset-sites-check-dropped", f"the check of reset_sites dropped (DR1') {G}", [('        if "reset_sites" not in lg: raise Refused(', "        if False: raise Refused(")], ["DR1'"]),
    ("dr1p-old-form-flow-only", f"the old-form test made for the flow kind alone (DR1') {G}",
     [("    if any(k in lg for k in OLD_FORM_KEYS): raise Refused(", "    if lg.get(\"artifact_type\") == FLOW_LOG[0] and any(k in lg for k in OLD_FORM_KEYS): raise Refused(")], ["DR1'"]),
    # LR1-LR7, the kind list (HISTORY.md line 1168 (x) MUTANTS)
    ("lr1-list-sha-not-compared", f"the list's SHA-256 not compared (LR1) {I}", [("    if sha_b(blob) != str(list_sha).lower(): raise Refused(", "    if False: raise Refused(")], ["LR1"]),
    ("lr1-ruling-not-checked", f"a ruling file not checked (LR1) {I}", [("        if not os.path.isfile(rp): raise Refused(", "        if False: raise Refused("),
                                                                     ('        if sha(rp) != str(r.get("sha256")).lower(): raise Refused(', "        if False: raise Refused(")], ["LR1"]),
    ("lr1-write-without-rehearsal", f"a write accepted without a rehearsal (LR1) {I}", [("    if a.write and not a.rehearsal: raise Refused(", "    if False: raise Refused(")], ["LR1"]),
    ("lr1-other-list-rehearsal", f"a rehearsal of another list accepted (LR1) {I}", [('    if (r.get("list") or {}).get("sha256") != list_sha: raise Refused(', "    if False: raise Refused(")], ["LR1"]),
    ("lr2-hashes-not-compared", f"the three hashes not compared (LR2) {I}", [("        if now[k] != str(meas.get(k)).lower(): raise Stop(", "        if False: raise Stop(")], ["LR2"]),
    ("lr2-row-counts-not-compared", f"the row's counts not compared (LR2) {I}", [('        if len(s_set) != rows[f]["stored"] or len(listed[ad]) != rows[f]["string_index"]:', "        if False:")], ["LR2"]),
    ("lr3-incomplete-passed-over", f"a decompile that does not complete passed over (LR3) {I}", [("                    if not complete: raise Stop(", "                    if False: raise Stop(")], ["LR3"]),
    ("lr3-new-count-not-compared", f"the count `new` not compared (LR3) {I}", [('                    if len(n_set) != rows[f]["new"]: raise Stop(', "                    if False: raise Stop(")], ["LR3"]),
    ("lr4-added-removed-exchanged", f"ADDED and REMOVED exchanged (LR4) {I}", [('"ADDED" if not removed else "REMOVED" if not added', '"REMOVED" if not removed else "ADDED" if not added')], ["LR4"]),
    ("lr4-replaced-for-superset", f"REPLACED given where N holds all of S (LR4) {I}",
     [('"UNCHANGED" if not added and not removed else "ADDED" if not removed else', '"UNCHANGED" if not added and not removed else "REPLACED" if not removed else')], ["LR4"]),
    ("lr4-same-count-always-true", f"same_count always true (LR4) {I}", [('"same_count": len(old) == len(new)}', '"same_count": True}')], ["LR4"]),
    ("lr4-totals-not-added-up", f"the totals not added up (LR4) {I}", [("    if sum(tot.values()) != n: raise Stop(", "    if False: raise Stop(")], ["LR4"]),
    ("lr4-literal-in-result", f"a literal written into the result (LR4) {I}", [('"set_sha256": {"stored": set_sha(o["S"]),', '"set_sha256": {"stored": sorted(o["S"]),')], ["LR4"]),
    ("lr5-string-index-not-copied", f"the string index not copied first (LR5) {I}", [('        open(sbak, "xb").write(sidx_raw)\n', "")], ["LR5"]),
    ("lr6-address-left", f"the address left in a literal that N lacks (LR6) {I}", [("        kept = [ad for ad in ads if ad not in new_sets or lit in new_sets[ad]]", "        kept = list(ads)")], ["LR6"]),
    ("lr6-emptied-key-kept", f"an emptied key kept (LR6) {I}", [("        if kept or not ads: out[lit] = kept", "        out[lit] = kept")], ["LR6"]),
    ("lr6-other-items-changed", f"another address's items changed (LR6) {I}",
     [("        kept = [ad for ad in ads if ad not in new_sets or lit in new_sets[ad]]", "        kept = [ad for ad in ads if ad in new_sets and lit in new_sets[ad]]")], ["LR6"]),
    ("lr6-labels-dropped", f"`labels` dropped (LR6) {I}", [('        sdoc = dict(sfull); sdoc["strings"] = new_strings', '        sdoc = {"strings": new_strings}')], ["LR6"]),
    ("lr5-entry-ranges-not-updated", f"the entry's ranges not updated (LR5) {I}",
     [('"ranges": [{"start": hx(lo), "end": hx(hi)} for lo, hi in rg],', '"ranges": idx["functions"][old[f]["entry"]]["body"]["ranges"],')], ["LR5"]),
    ("lr7-manifest-not-compared", f"the manifest not compared (LR7) {I}",
     [("    return set(before) == set(after) and {k for k in before if before[k] != after[k]} == set(changed)", "    return True")], ["LR7"]),
    ("lr7-string-index-match-not-formed", f"`string_index_matches_files` not formed (LR7) {I}", [('          "string_index_matches_files": all(', '          "_not_formed": all(')], ["LR7"]),
    ("lr7-rehearsal-hashes-not-compared", f"the rehearsal's text hashes not compared (LR7) {I}", [("        if rf[hx(f)] != sha_b(files[f]): raise Stop(", "        if False: raise Stop(")], ["LR7"]),
    ("lr7-rehearsal-writes", f"a rehearsal that writes (LR7) {I}",
     [("    if not a.write:                                                    # the rehearsal: nothing written\n",
       "    if not a.write:\n        os.makedirs(os.path.join(root, \"refresh_literal_sets\"), exist_ok=True); open(os.path.join(root, \"refresh_literal_sets\", \"rehearsal.json\"), \"w\").write(\"{}\")\n")], ["LR7"]),
]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); a = ap.parse_args()
    py = sys.executable; rows = []
    src0 = open(TOOL, encoding="utf-8").read()
    for mid, desc, reps, must in M:                        # every replacement found exactly once, before any run
        for old, new in reps:
            if src0.count(old) != 1: raise SystemExit(f"{mid}: replacement text found {src0.count(old)} times (must be once): {old[:80]}")
    for mid, desc, reps, must in M:
        t = src0
        for old, new in reps:
            n = t.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:80]}")
            t = t.replace(old, new)
        mp = os.path.join(GH, "_mut_decompile_repaired.py"); open(mp, "w", encoding="utf-8").write(t)
        try: r = subprocess.run([py, "-I", "-B", CHECK, "--work", a.work, "--tool", mp, "--only", *must, "--no-ledger"], capture_output=True, text=True, timeout=1800)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "description": desc, "must_fail_one_of": must, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "tool_sha256": sha(TOOL), "checker_sha256": sha(CHECK), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_decompile_repaired_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
