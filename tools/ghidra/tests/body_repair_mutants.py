"""Negative controls for the r57 body-repair tools (CLAUDE.md "Mutant runs are records"): each mutant is a copy of
plan_body_repair.py or commit_body_repair.py with one planted defect from Fable's mutant lists (OPEN_ITEMS bullets
"r53 (ii) paper RULED" (r57, 13), "Paper on r59-r64 RULED" (r61 (i), 5) and its AMENDMENT 1 (3)); the fixture check
body_repair_fixture_check.py must FAIL on it (caught). A surviving mutant is reported, never hidden.
    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\tests\\body_repair_mutants.py --work <folder of body_repair_fixture_check.py> [--only id,id]
Each mutant copy is written next to the original (tools\\ghidra\\_mut_<name>.py, so its imports resolve) and deleted
after its run; every replacement must match exactly once. Every mutant runs in its own work folder (a copy of the
fixture), so no mutant plan reaches the work folder of the real check; planner mutants run the plan cases only. CL1 (step 7b,
HISTORY.md line 1002 (vi)): an exporter mutant's default folder is redirected into its work folder (default_out) and the
check watches that folder; nothing in C:\\TSW_Analysis\\descriptions is written or deleted, and its listing (names and
sizes) must be equal before and after the run; the runner refuses to start while the live project is open.
Writes C:\\TSW_Analysis\\Ledger\\mutants_body_repair_<UTC>.json."""
import os, sys, json, shutil, hashlib, argparse, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(GH))
PY = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
PLAN = os.path.join(GH, "plan_body_repair.py"); COMMIT = os.path.join(GH, "commit_body_repair.py")
EXPORT = os.path.join(GH, "export_function_list.py")
DESC = r"C:\TSW_Analysis\descriptions"   # CL1 (step 7b): nothing is written or deleted here; its listing is compared before / after
LOCK = os.path.join(REPO, "ghidra_project", "TSW.lock")   # CL1: no runner beside a window on the live project (Ghidra's project lock)
DEFAULT_OUT = r'OUT = r"C:\TSW_Analysis\descriptions"'   # the exporter's default folder, redirected for every exporter mutant (CL1)
CHECK = os.path.join(GH, "body_repair_fixture_check.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
OFF = "if False: stops.append("
M = [  # (id, list, description, target, [(old, new), ...])
    ("r57-p-start", "r57", "span start not checked against the function's jump targets (B2)", PLAN, [("if not srcs: stops.append(", OFF)]),
    ("r57-p-bound", "r57", "next-entry bound removed (B3)", PLAN,
     [("if nxt is not None and x >= nxt: stops.append(", OFF), ("if nxt is not None and end >= nxt: stops.append(", OFF),
      ("if nxt is None: stops.append(", OFF)]),
    ("r57-p-decode", "r57", "decode check removed (B4)", PLAN,
     [('if ins is None: stops.append(f"B4: Ghidra holds no instruction at {x:#x} [87]"); break', "if ins is None: break"),
      ("if ci is None or ci.size != ins.getLength(): stops.append(", OFF)]),
    ("r57-p-overlap", "r57", "overlap check removed (B5)", PLAN, [("if in_body: stops.append(", OFF)]),
    ("r57-p-entry", "r57", "entry / call-reference check removed (B6)", PLAN, [("if entry_like: stops.append(", OFF)]),
    ("r57-p-second", "r57", "a second jumping function accepted (B7)", PLAN,
     [("if fa.isMemoryAddress() and not fbody.contains(fa) and fa.getOffset() not in span_set:", "if False:")]),
    ("r57-p-bytematch", "r57", "the byte-match result not required (B8)", PLAN,
     [('if cover is None: stops.append("B8: the supplement-2 result has no record for F covering the span")', 'if cover is None: lib["control"] = "none"'),
      ("else: stops.append(f\"B8: supplement 2 class {rg['class']} [97]\")", 'else: lib["control"] = "none"')]),
    ("r57-p-padding", "r57", "padding added to the body (B9)", PLAN,
     [('"add_ranges": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in ranges] if action', '"add_ranges": [[f"{ranges[0][0]:#x}", f"{(nxt - 1):#x}"]] if action')]),
    ("r57-p-nonpad", "r57", "unreached non-padding bytes accepted (B10)", PLAN,
     [('else: stops.append(f"S-a: unreached non-padding bytes {cur:#x}-{lo - 1:#x} (B10)")', 'else: padding.append([f"{cur:#x}", f"{lo - 1:#x}"])')]),
    ("r57-p-leaving", "r57", "leaving jumps not checked (B11)", PLAN,
     [("else: stops.append(f\"B11: the instruction at {x:#x} leads to {t:#x}: not in the span, not in F's body, not a function entry (S-c)\")", "else: pass")]),
    ("r57-c-fixup", "r57", "the committer uses a body fix-up instead of the planned range", COMMIT,
     [("f.setBody(aset(merged(old + add)))",
       '__import__("ghidra.app.cmd.function", fromlist=["CreateFunctionCmd"]).CreateFunctionCmd.fixupFunctionBody(prog, f, __import__("ghidra.util.task", fromlist=["TaskMonitor"]).TaskMonitor.DUMMY)')]),
    ("r57-c-otherguard", "r57", "the other-function guard removed (D5)", COMMIT,
     [('c["other_entries_and_bodies_equal"] = ob == ab', 'c["other_entries_and_bodies_equal"] = True')]),
    ("r57-c-rehearsalsaves", "r57", "the rehearsal saves", COMMIT,
     [("if not (a.commit and ok): proj.rollback(prog)", "if not ok: proj.rollback(prog)"), ("if a.commit and ok: proj.save(prog)", "if ok: proj.save(prog)")]),
    ("r61-p-control", "r61 (i)", "the control is not required when the bytes stand under another symbol (B8 passes)", PLAN,
     [('if not a.ehcontrol: stops.append("B8: the bytes stand under another symbol and no exception-data result is pinned")', 'if not a.ehcontrol: lib["control"] = "none"')]),
    ("r61-p-second", "r61 (i)", "a second registering function accepted (B14)", PLAN, [('elif not ck.get("OK"): stops.append(', "elif False: stops.append(")]),
    ("r61-p-chain", "r61 (i)", "an incomplete chain accepted (B14)", PLAN, [(' or not all(l.get("holds") for l in ent.get("links", []))', "")]),
    ("r61-p-handler", "r61 (i)", "the handler address not compared with the symbol's address (B15)", PLAN,
     [('ck = next((c for c in ent.get("checks", []) if H is not None and int(c["handler"], 16) == H), None)', 'ck = next(iter(ent.get("checks", [])), None)')]),
    ("r61-p-hash", "r61 (i)", "the result hash not checked (B16)", PLAN,
     [("if sha(a.supp2) != a.supp2_sha256.lower(): refuse(", "if False: refuse("),
      ("if a.ehcontrol and (not a.ehcontrol_sha256 or sha(a.ehcontrol) != a.ehcontrol_sha256.lower()):", "if False:")]),
    ("a1-p-first", "AMENDMENT 1", "only the first handler check of F's entry is compared with H (B17 stops wrongly)", PLAN,
     [('ck = next((c for c in ent.get("checks", []) if H is not None', 'ck = next((c for c in ent.get("checks", [])[:1] if H is not None')]),
    ("a1-p-verdict", "AMENDMENT 1", "the verdict and the links are not read, only the handler check (B14 passes)", PLAN,
     [('elif ent.get("verdict") != "CONFIRMED" or ent.get("failing_links") or not all(l.get("holds") for l in ent.get("links", [])):', "elif False:")]),
    ("a1-p-missing", "AMENDMENT 1", "a missing check for H is accepted when the verdict is CONFIRMED (B15 passes)", PLAN,
     [("if ck is None: stops.append(f\"B15: F is CONFIRMED but holds no check for the handler H {lib['H']}\")",
       'if ck is None: lib["control"] = "exception-data control confirmed (B13 / B17)"')]),
    # step (6): AMENDMENT 3 (HISTORY.md line 257), Fable's five mutants of the A-1 condition
    ("a3-p-optional", "AMENDMENT 3", "the A-1 result optional under MATCH_OTHER_SYMBOL (B18)", PLAN,
     [('stops.append("B18: the class is MATCH_OTHER_SYMBOL and no A-1 result is given"); return False', "return True")]),
    ("a3-p-inputs", "AMENDMENT 3", "its inputs hash not compared (B20)", PLAN,
     [('    if sha(a.ehcontrol) not in [str(v).lower() for v in (r.get("inputs") or {}).values()]:', "    if False:")]),
    ("a3-p-verdictonly", "AMENDMENT 3", "only verdict read (B20)", PLAN,
     [('    if bad:\n        stops.append("B20: the A-1 result: "', '    bad = [b for b in bad if b.startswith("verdict")]\n    if bad:\n        stops.append("B20: the A-1 result: "')]),
    ("a3-p-targets", "AMENDMENT 3", "the targets not compared (B20)", PLAN,
     [("    if len(targets) != 1: bad.append(", "    if False: bad.append(")]),
    ("a3-p-hash", "AMENDMENT 3", "its own hash not checked (B19)", PLAN,
     [("    if a.a1 and (not a.a1_sha256 or sha(a.a1) != a.a1_sha256.lower()):", "    if False:")]),
    # step (6): AMENDMENT 2 (HISTORY.md line 257), Fable's three mutants of export_function_list.py
    ("a2-e-defaultfolder", "AMENDMENT 2", "the fixture run writes into the default folder (E1x)", EXPORT,
     [("project_dir, project_name, out_dir = os.path.abspath(a.project), a.project_name, a.out_dir",
       "project_dir, project_name, out_dir = os.path.abspath(a.project), a.project_name, OUT")]),
    ("a2-e-skiprange", "AMENDMENT 2", "the fixture run skips a function or a body range (E1x)", EXPORT,
     [("for r in f.getBody().getAddressRanges()]", "for r in list(f.getBody().getAddressRanges())[:1]]")]),
    ("a2-e-nomark", "AMENDMENT 2", "the fixture_project mark left out (E3x)", EXPORT,
     [('    if fixture: doc = {"fixture_project": project_dir, **doc}', "    pass")]),
]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--only")
    ap.add_argument("--desc", default=DESC, help="the folder whose listing must not change (CL1); the CL1 mutant run passes a temporary one"); a = ap.parse_args()
    if os.path.exists(LOCK): raise SystemExit(f"[STOP] {LOCK} exists: the live project is open (a window?); no mutant runner beside it (CL1)")
    listing = lambda: sorted((f, os.path.getsize(os.path.join(a.desc, f))) for f in os.listdir(a.desc))
    desc0 = listing()
    rows = []
    for mid, lst, desc, target, reps in M:
        if a.only and mid not in a.only.split(","): continue
        src = open(target, encoding="utf-8").read(); mut = src
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        wm = os.path.join(a.work, "mutant_runs", mid)
        dflt = os.path.join(wm, "default_out")                                # CL1: the exporter's default folder of this run
        if target == EXPORT:
            if mut.count(DEFAULT_OUT) != 1: raise SystemExit(f"{mid}: the exporter's OUT line found {mut.count(DEFAULT_OUT)} times (CL1)")
            mut = mut.replace(DEFAULT_OUT, f"OUT = {dflt!r}")
        mp = os.path.join(GH, f"_mut_{os.path.basename(target)}")
        open(mp, "w", encoding="utf-8").write(mut)
        try:
            if os.path.isdir(wm): shutil.rmtree(wm)
            shutil.copytree(os.path.join(a.work, "fixture"), os.path.join(wm, "fixture")); os.makedirs(dflt)
            cmd = [PY, "-I", "-B", CHECK, "--work", wm, "--no-ledger"] + (["--planner", mp, "--only", "plans"] if target == PLAN else
                                                                    ["--exporter", mp, "--only", "export", "--default-folder", dflt] if target == EXPORT else ["--committer", mp])
            r = subprocess.run(cmd, capture_output=True, text=True)
        finally:
            os.remove(mp)
        stray = sorted(os.listdir(dflt)) if os.path.isdir(dflt) else []           # CL1: written into the redirected default folder only
        fails = [l for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0
        rows.append({"id": mid, "list": lst, "description": desc, "tool": os.path.basename(target), "caught": caught,
                     "failing_cases": [l.split(" - ")[0].replace("FAIL ", "").strip() for l in fails], "checker_exit": r.returncode,
                     "default_folder_files": stray})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", ", ".join(rows[-1]["failing_cases"]), flush=True)
    desc1 = listing()
    if desc1 != desc0: raise SystemExit(f"[STOP] the descriptions folder changed during the run (CL1): {sorted(set(desc0) ^ set(desc1))[:10]}")
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "descriptions_listing_unchanged": True, "descriptions_files": len(desc0), "planner_sha256": sha(PLAN), "committer_sha256": sha(COMMIT), "exporter_sha256": sha(EXPORT), "checker_sha256": sha(CHECK), "mutants": rows,
           "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    if not a.only:
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_body_repair_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1); print("ledger:", out)
    print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
