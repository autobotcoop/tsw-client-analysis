"""READ_ONLY: runs the regression suites of tools/ghidra/tests against the current tool (desc_flow.py,
describe_functions.py) and verifier (r137_verify.py). The list below is the canonical set: a file in this folder that
is missing from SUITES, or a listed suite that is missing from the folder, stops the run.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\run_suites.py [--skip-local]

Judged per suite: PASS when the exit code is 0, the last line is a passing total in the suite's own format ("N/N OK",
"N/N OK; ...", "N of N pass", "BAD: 0", "ALL OK", "PASS <ledger>", those of TOTALS;
a line after it may name the result file; r2a_test.py prints no total line: at least one OK
line), and no line starts with FAIL / FAILURES / "BAD " (the "BAD:" total line excepted).
LOCAL marks suites that read local game-derived artifacts (not in the repo; see REBUILD.md); --skip-local leaves them out
and the result says so. The fixture checks (boundary, xfer, s3c A/B/C, catch 1/2) build Ghidra projects and run
separately (tools/ghidra/README.md). Writes C:\\TSW_Analysis\\Ledger\\suites_<UTC>.json."""
from concurrent.futures import ThreadPoolExecutor
import datetime, glob, hashlib, json, os, re, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); GH = os.path.dirname(HERE); REPO = os.path.dirname(os.path.dirname(GH))
PY = sys.executable
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
CODE = ("desc_flow.py", "describe_functions.py", "r137_verify.py", "s312_fwait.py", "sop_gates.py", "r137_validation.py", "r137_strata.py", "r137_d10.py", "r137_negthis.py", "r4_figures.py", "memwatch.py", "r137_dependents.py", "r137_links_tool.py", "r137_links_ghidra.py", "links_fixture_spec.py", "r4_run.py", "r4_m1.py", "r4_gap.py", "r4_b5.py", "r4_reloc.py", "r4_summ.py", "r4_n1_check.py", "r137_sample_adjust.py", "r137_credit.py", "r137_verify_dump.py", "r137_freeze.py", "r4_cost.py")
LEDGER = r"C:\TSW_Analysis\Ledger"

# name: (side, what it covers). side: tool = desc_flow / describe_functions, verifier = r137_verify, both.
SUITES = {
    "r2a_test.py":         ("tool", "R2a position rules on the summary path (cleanup, preservation)"),
    "r2a_test2.py":        ("tool", "R2a ebp-relative slot values read back after esp changes; D7 controls 1-4"),
    "r2a_test3.py":        ("tool", "leaving a stack region: bounded alignment, exact restore, kept / dropped slots"),
    "o1_test.py":          ("both", "B-5 / r35 O1: and esp,-2^k begins a child epoch only from an entry-rooted position (tool and verifier)"),
    "r2a_test4.py":        ("tool", "D8 slots left below ESP (six required cases)"),
    "r2a_test5.py":        ("tool", "D9 direction of an exact ESP restoration (seven controls)"),
    "r2c_test.py":         ("tool", "this-at-entry: zeroing idiom, read-modify-write, negative this displacements"),
    "r2e_test.py":         ("tool", "Unknown-ESP epoch, position token, incoming argument positions"),
    "r3b_test.py":         ("verifier", "stack-position rules of the verifier tracker"),
    "r3c_test.py":         ("verifier", "leaving a stack region, slots below ESP (verifier tracker)"),
    "r3c2_test.py":        ("verifier", "rulings on the four R3c readings (verifier)"),
    "r3c2_tool_test.py":   ("tool", "rulings on the four R3c readings (tool)"),
    "r3e2a_test.py":       ("verifier", "summary cycles and proven-non-return pruning (verifier)"),
    "r3e2b_test.py":       ("tool", "summary cycles, reachable edges, proven-non-return pruning (tool)"),
    "r3e2b_vtest.py":      ("verifier", "whole-function refusals look at reached instructions only"),
    "r3f2a4_test.py":      ("both", "cause wordings, merge event, segment-register push / pop"),
    "m14_entry_test.py":   ("tool", "M1.4: analysis starts at the declared entry, not the lowest body address"),
    "entrystruct_test.py": ("tool", "declared-entry start of the structural facts; describe_functions shape"),
    "extentry_test.py":    ("tool", "M1.2 / M1.3: EXTERNAL_NON_ENTRY_ENTRYPOINT, catch-continuation records"),
    "oob_test.py":         ("tool", "out-of-body direct-transfer sources (start-list export, fail-closed loading)"),
    "gap_test.py":         ("tool", "body-range gaps: no synthetic fall-through, UNRESOLVED_FALLTHROUGH_GAP"),
    "b2a_vtest.py":        ("verifier", "external non-entry entrypoint rule and body-range gap rule (verifier)"),
    "b2b_ttest.py":        ("tool", "rulings B2B-1 to B2B-5: structure / shape, B2B-2 detail"),
    "b2b_vtest.py":        ("verifier", "structural path: declared entry and body-range gaps (verifier)"),
    "pret_test.py":        ("tool", "prefixed near returns; unclassified control transfers"),
    "loop_test.py":        ("tool", "loop / loope / loopne target edges in the summary block graph"),
    "s3a_test.py":         ("tool", "callee summary from the approved step 3 text, S3.3 - S3.10"),
    "s3a2_test.py":        ("tool", "S3.11: and esp, -2^k, prefixes and 66 widths of stack forms, switch test"),
    "s3b_vtest.py":        ("verifier", "verifier callee summary from the approved step 3 text, S3.3 - S3.10"),
    "itemA_entry_test.py": ("tool", "LOCAL: export entry point on game function 0x1657880 (recursion limit, thread stack)"),
    "r137_select2_test.py": ("validation", "check 3 selection key r137-select-2: pipeline hash, rank, metadata / input stops"),
    "r137_membership_test.py": ("validation", "check 3 (5c-1c) part 2: membership() joins the three scripts, stops, dump checks, reading lists"),
    "r137_select3_test.py": ("validation", "check 3 (5c-1c) selection: name table = DRAFT, sub-stratum / shortfall rules, r8 / r9 / r10"),
    "r137_strata_test.py": ("validation", "check 3 membership predicates part 1: record strata, event strata (Q1-Q6, Q8)"),
    "r137_d10_test.py":    ("validation", "check 3 D10 entry scan (Q7): dump-cut stops, gaps, record comparison (offline branches)"),
    "record_check_test.py": ("validation", "LOCAL: record_check.py claim parsing and verdicts (reads the Ledger)"),
    "record_check_layout_test.py": ("validation", "record_check.py records layout: HISTORY.md default, --last, frozen prefix, append-only, --state"),
    "r137_negthis_test.py": ("validation", "check 3 negative-this controls (Q9): stops, CAP / MANY, r26 flag, wrap (offline branches)"),
    "r137_bar_test.py": ("validation", "LOCAL: the bar-list loader r137_bar.py, cases L1-L8 (reads the Ledger appendix and the function list)"),
    "r137_bar_select_test.py": ("validation", "check 3 selection with the bar, cases S1-S10 (apply_bar, barred_membership, select, review_entries)"),
    "r137_bar_export_test.py": ("validation", "LOCAL: the export with the bar, cases X1, X5, X6, X7 (runs describe_functions.py; reads the Ledger appendix)"),
    "r137_bar_x_test.py": ("validation", "LOCAL: AMENDMENT X-1, cases X2, X3, X4, X8, X9 (pre-change 7252d7c8 and current describe_functions.py on a fixture part of a17c927f; reads the game files)"),
    "r137_sample_adjust_test.py": ("validation", "r74 adjustment record of a historical development sample, cases G1-G4, G5'', G6a-G6c (r137_sample_adjust.py; synthetic inputs only)"),
    "r137_credit_test.py": ("both", "LOCAL: check 4 bar and r73 closure credit, V1-V3, V4.1-V4.15, V5 (r137_verify.py, r137_credit.py; reads next_batch\\r137_verify_before_credit.py)"),
    "r4_figures_test.py": ("validation", "R4 figure kinds of r4_figures.py, cases M1, M2, M3, M5, M7a-e, M7g, M7h', M7i, M7j (synthetic inputs only)"),
    "memwatch_test.py": ("validation", "memory wrapper memwatch.py: job limit over the process tree, stop, exit code, kill-on-close, MW1-MW7 (small child processes)"),
    "r137_dependents_test.py": ("validation", "dependents record r137_dependents.py, cases DEP1-DEP7, DEP9, C11, C12 (synthetic link files only)"),
    "r137_links_tool_test.py": ("validation", "tool-side link producer r137_links_tool.py on the hand-assembled link fixture: T10 (DEP10 rule), TC, TE (no game file)"),
    "r4_reloc_test.py": ("validation", "r83 measurements r4_reloc.py, cases RL1-RL7 (synthetic relocations and pushes)"),
    "r4_scripts_test.py": ("validation", "R4 measurement copies: r4_run.py guards (M4), M1 stop of r4_m1 / r4_gap / r4_b5, figure layers (synthetic rows)"),
    "r4_gap_test.py":     ("validation", "R4 gap figures in the ruled form (r90, r91): GP1-GP8 and the case lookup IDL1-IDL5 (step 7e-1; synthetic fixture)"),
    "cast_difference_test.py": ("validation", "cast-difference record cast_difference.py: CD1, CD1', CD2-CD18, DG6 (step 7e-3b; synthetic results and records)"),
    "r137_freeze_write_test.py": ("validation", "freeze-record writer r137_freeze_write.py (FR7, FR9, FR11, FR12, FR14) and the check r137_freeze_check.py (FR8, FR10, FR13, FR14) (step 9-0, 9-1b; synthetic inputs)"),
    "r137_text_gate_test.py": ("validation", "text gate r137_text_gate.py: TG1, TG1', TG2, TG3', TG4, TG5, TG5', TG7, TG8 (step 9-1b; synthetic store, logs, results and scope file)"),
    "r137_earlier_files_test.py": ("validation", "earlier-files scan r137_earlier_files.py (EF1-EF8) and the A-5 export part r137_a5_export.py (A5e, A5f) (step 9-0 (e3); synthetic list and files)"),
    "r137_verify_dump_roots_test.py": ("validation", "dump roots r137_verify_dump.roots_from_draw, DU5, and walk() without / with a bar list (synthetic rows, no Ghidra)"),
    "r4_cost_test.py": ("validation", "R4 coverage cost r4_cost.py, cases CC1-CC7 (the tool on a hand-assembled image; no game file)"),
    "r137_freeze_test.py": ("validation", "LOCAL: the freeze record in the pipeline, FR1-FR6 (r137_freeze.py; describe_functions.py on the X fixture part of a17c927f; reads the game files)"),
    "desc_source_component_test.py": (
        "tool", "the source component of an assert text, desc_source_component.py (item 344)"),
    "describe_functions_2a_test.py": (
        "tool", "the description tool with the source component (item 344)"),
    "mutant_harness_test.py": ("validation", "the harness that runs planted defects"),
    "r118_dependents_diagnostic_test.py": (
        "validation", "dependents diagnostic r118_dependents_diagnostic.py (synthetic)"),
    "r119_input_producers_test.py": (
        "validation", "the three input producers r119_input_producers.py (synthetic)"),
    "r119_variants_test.py": ("validation", "tool variants r119_variants.py (synthetic)"),
    "r125_b1b2_compare_test.py": (
        "validation", "comparison r125_b1b2_compare.py (synthetic)"),
    "r126_hr_check_test.py": ("validation", "the check HR r126_hr_check.py (synthetic)"),
    "r137_links_tool_supplementary_test.py": (
        "validation", "supplementary link producer r137_links_tool_supplementary.py"),
    "step10_route_list_test.py": ("validation", "route list step10_route_list.py"),
    "step9_d1_dispositions_test.py": (
        "validation", "case DS1 of step9_d1_dispositions.py"),
    "step9_r116_statement_test.py": (
        "validation", "cases RF1-RF5 of step9_r116_statement.py"),
    "step9_r117_listing_test.py": ("validation", "cases RD1-RD3 of step9_r117_listing.py"),
    "test_record_check_history.py": (
        "validation", "LOCAL: committed versions found by record_check.history(); reads the "
        "whole git history (minutes)"),
}
ASIDE = {"test_record_check_history.py"}  # slow, reads only git: runs beside the others
NO_TOTAL = {"r2a_test.py"}
# helpers and mutant runners (negative controls with their own Ledger records; not regression suites)
HELPERS = {"vfake.py", "run_suites.py", "bar_mutants.py", "noreturn_mutants.py", "body_repair_mutants.py", "credit_mutants.py", "sample_adjust_mutants.py", "bar_dump_mutants.py","record_check_mutants.py", "r4_figures_mutants.py", "memwatch_mutants.py", "r137_dependents_mutants.py", "links_mutants.py", "r4_reloc_mutants.py", "r4_scripts_mutants.py", "bar_x_mutants.py", "sel3p_mutants.py", "cl1_mutants.py", "freeze_mutants.py", "cost_mutants.py", "r4_gap_mutants.py", "case_lookup.py", "override_diagnostic_mutants.py", "cast_difference_mutants.py", "freeze_write_mutants.py", "earlier_files_mutants.py", "decompile_repaired_mutants.py",
           "text_gate_mutants.py", "text_freshness_mutants.py",
           "r137_text_freshness_test.py",
           "r137_string_index_repair_test.py", "r137_string_index_repair_mutants.py", "r137_text_population_test.py", "r137_text_population_mutants.py",
           "r137_r100_disposition_test.py", "r137_r100_disposition_mutants.py",
           "r137_current_text_test.py", "current_text_mutants.py"}   # step (b4) of HISTORY.md line 1203 NEXT: the route's Ghidra fixture check (.venv313) and its runner, run separately   # the six of steps (b2), (b4) and (b6) of HISTORY.md line 1168 NEXT: checks with their own --work folder or a Ledger path as the last line, and their mutant runners, run separately; the first of the line: a Ghidra fixture check with its own --work folder, run separately like the fixture checks (step 9-1b)


# added 2026-12-23 (item 417): mutant runners, the harness and helpers of the newer tests
HELPERS |= {f"{name}.py" for name in (
    "desc_source_component_mutants", "describe_functions_2a_mutants", "ld17_mutants",
    "links_supp_fixture", "mutant_harness", "mutant_harness_all_fails",
    "mutant_harness_mutants",
    "r119_input_producers_mutants", "r119_variants_mutants", "r125_b1b2_compare_mutants",
    "r126_hr_check_mutants", "r137_links_tool_supplementary_mutants",
    "source_component_scan", "step10_route_list_mutants", "step9_d1_dispositions_mutants",
    "step9_r116_statement_mutants", "step9_r117_listing_mutants")}
HELPERS.add("r118_dependents_diagnostic_mutants.py")
# a last line that only names the result file: "[ledger: ]<path>.json <hash>"
RESULT_FILE = re.compile(r"(?:ledger: )?[A-Z]:\\\S+\.json [0-9a-f]{8}")
TOTALS = (r"(\d+)\s*/\s*(\d+) OK(?:; .*)?", r"(\d+) of (\d+) pass(?:, 0 errors)?",
          r"(\d+) of (\d+) compared values pass, cases \d+, 0 errors",
          r"(\d+) / (\d+) passed")


def judge(name, rc, out):
    lines = [l.rstrip() for l in out.splitlines() if l.strip()]
    totals = lines[:-1] if lines and RESULT_FILE.fullmatch(lines[-1]) else lines
    last = totals[-1] if totals else ""
    fails = [l for l in lines if l.startswith(("FAIL", "FAILURES")) or (l.startswith("BAD") and not l.startswith("BAD:"))]
    m = next((hit for form in TOTALS if (hit := re.fullmatch(form, last))), None)
    b = re.fullmatch(r"BAD:\s*(\d+)", last)
    total_ok = bool((m and m[1] == m[2]) or (b and b[1] == "0") or last == "ALL OK" or re.fullmatch(r"PASS \S.*", last))
    if name in NO_TOTAL:
        total_ok = any(l.startswith("OK") for l in lines); last = f"{sum(l.startswith('OK') for l in lines)} OK lines, no total line"
    return rc == 0 and not fails and total_ok, last, fails


def run_suite(name):
    """Run one suite; return what it gave and its seconds."""
    start = time.time()
    done = subprocess.run([PY, "-I", os.path.join(HERE, name)], capture_output=True, text=True,
                          cwd=REPO, timeout=3600)
    return done, round(time.time() - start, 1)


def main():
    here = {os.path.basename(p) for p in glob.glob(os.path.join(HERE, "*.py"))} - HELPERS
    if here != set(SUITES):
        raise SystemExit(f"[STOP] suite list and folder differ: unlisted {sorted(here - set(SUITES))}, missing {sorted(set(SUITES) - here)}")
    skip = "--skip-local" in sys.argv
    code0 = {n: sha(os.path.join(GH, n)) for n in CODE}
    rows, t0 = [], time.time()
    line, aside = ThreadPoolExecutor(1), ThreadPoolExecutor(1)
    jobs = {n: (aside if n in ASIDE else line).submit(run_suite, n)
            for n, (_, what) in SUITES.items() if not (skip and what.startswith("LOCAL"))}
    for n, (side, what) in SUITES.items():
        if skip and what.startswith("LOCAL"):
            rows.append({"suite": n, "skipped": "local artifacts"}); print(f"SKIP {n}"); continue
        p = os.path.join(HERE, n); r, seconds = jobs[n].result()
        ok, last, fails = judge(n, r.returncode, r.stdout)
        rows.append({"suite": n, "side": side, "sha256": sha(p), "exit": r.returncode, "last_line": last, "pass": ok,
                     "fail_lines": fails[:20], "stderr_tail": r.stderr.strip().splitlines()[-5:] if not ok else [],
                     "seconds": seconds})
        print(("PASS " if ok else "FAIL ") + f"{n:22} {last}", flush=True)
    assert code0 == {n: sha(os.path.join(GH, n)) for n in CODE}, "tool / verifier changed during the run"
    ran = [r for r in rows if "pass" in r]
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "code_sha256": code0, "listed": len(SUITES), "run": len(ran), "skipped": len(rows) - len(ran),
           "passed": sum(r["pass"] for r in ran), "failed": sum(not r["pass"] for r in ran), "rows": rows,
           "seconds": round(time.time() - t0)}
    assert res["passed"] + res["failed"] == res["run"] and res["run"] + res["skipped"] == res["listed"]
    out = os.path.join(LEDGER, f"suites_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print(f"{res['passed']}/{res['run']} suites pass ({res['skipped']} skipped); {out}")
    sys.exit(0 if res["failed"] == 0 else 1)


if __name__ == "__main__":
    main()
