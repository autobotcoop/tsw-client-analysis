"""Negative controls for the two link producers of step (5) part 5d (CLAUDE.md "Mutant runs are records"): Fable's DEP10
mutant of HISTORY.md line 970 (vi) ("every fall-through between functions dumped") on each producer, and opus-derived
mutants of the kinds and the DEP7 stop. Tool-side mutants are judged by tests/r137_links_tool_test.py (tools\\.venv),
Ghidra-side mutants by links_fixture_check.py (tools\\.venv313, a temporary fixture project per mutant, run through
memwatch.py with the 20 GB limit). A mutant is caught when its checker FAILs a case (a crash is not a catch).
Removed after the DEP8 fix: "ghidra-override-nofall" (a CALL_TERMINATOR read as not falling through) became an
equivalent mutant once the kind is taken from the instruction's own flow type, which is never CALL_TERMINATOR; its run
survived (Ledger mutants_links_20261116T062131Z.json). "ghidra-overridden-flow" covers the override path instead.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\links_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_links_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(GH))
PY = sys.executable; PY313 = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
TOOL = os.path.join(GH, "r137_links_tool.py"); GHID = os.path.join(GH, "r137_links_ghidra.py")
TTEST = os.path.join(GH, "tests", "r137_links_tool_test.py"); GTEST = os.path.join(GH, "links_fixture_check.py")
MW = os.path.join(GH, "memwatch.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("tool", "tool-all-fallthroughs", "every fall-through between functions dumped, tool side (DEP10) [Fable]",
     [("keep = not Bd.inbody(f, t) and any(f in barred or g in barred for g in Bd.owners(t) - {f})",
       "keep = not Bd.inbody(f, t) and bool(Bd.owners(t) - {f})")]),
    ("tool", "tool-unclassified-nofall", "an unclassified transfer read as not falling through (TC; cast (c10))",
     [('"UNCLASSIFIED_CONTROL_TRANSFER": "fall"', '"UNCLASSIFIED_CONTROL_TRANSFER": "nofall"')]),
    ("tool", "tool-call-nofall", "a direct call mapped to nofall (T10, TE)",
     [('KIND = {"DIRECT_CALL": "call"', 'KIND = {"DIRECT_CALL": "nofall"')]),
    ("tool", "tool-cond-as-jump", "the loop family mapped to an unconditional jump (TC: not in the dump's kinds of the fixture; caught by TC only if a class is missing)",
     [('"LOOP_FAMILY_DIRECT_JUMP": "cond", ', "")]),
    ("ghidra", "ghidra-all-fallthroughs", "every fall-through between functions dumped, Ghidra side (DEP10) [Fable]",
     [("if not Bd.inbody(e, t) and any(e in barred or g in barred for g in Bd.owners(t) - {e}): keep = True",
       "if not Bd.inbody(e, t) and bool(Bd.owners(t) - {e}): keep = True")]),
    ("ghidra", "ghidra-overridden-flow", "the kind taken from the overridden flow type, not the instruction's own (GJ; the DEP8 finding)",
     [("ft = i.getPrototype().getFlowType(i.getInstructionContext())", "ft = i.getFlowType()")]),
    ("ghidra", "ghidra-recorded-ft-for-jump", "a recorded fall-through counted for an instruction that does not fall through by class (GJ; cast (c10))",
     [("            if not keep and kind in FALLS:\n", "            if not keep and (kind in FALLS or ff is not None):\n"),
      ("            keep = bool(targets)\n            if not keep", "            keep = bool(targets) and kind != \"jump\"\n            if not keep")]),
    ("ghidra", "ghidra-bodies-not-compared", "the project's bodies not compared with the function list (G7; DEP7)",
     [("    if got != want:\n", "    if False:\n")]),
]


def main():
    rows = []
    for side, mid, desc, reps in M:
        mod = TOOL if side == "tool" else GHID
        mut = open(mod, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, f"_mut_links_{side}.py"); open(mp, "w", encoding="utf-8").write(mut)
        try:
            if side == "tool": cmd = [PY, "-I", "-B", TTEST, "--no-ledger", "--module", mp]
            else: cmd = [PY, "-I", "-B", MW, "--limit-gb", "20", "--no-ledger", "--", PY313, "-I", "-B", GTEST, "--no-ledger", "--module", mp]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, cwd=REPO)
        finally: os.remove(mp)
        fails = [l for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"side": side, "id": mid, "description": desc, "caught": caught, "failing_cases": [f[:120] for f in fails],
                     "checker_exit": r.returncode, "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), side, mid, "|", "; ".join(f[:60] for f in fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "tool_module_sha256": sha(TOOL), "ghidra_module_sha256": sha(GHID), "tool_checker_sha256": sha(TTEST), "ghidra_checker_sha256": sha(GTEST),
           "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_links_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
