"""Negative controls for the bar (Fable's mutant list in OPEN_ITEMS bullet "Supplement-3 paper RULED"; CLAUDE.md
"Mutant runs are records"). Each mutant is a copy of the tool with one planted defect; its fixture check must FAIL.
This batch: the loader r137_bar.py (checked by tests/r137_bar_test.py). The selection and export mutants of the same
list are added with their tools. Every replacement must match exactly once. Writes
C:\\TSW_Analysis\\Ledger\\mutants_bar_<UTC>.json ({"caught", "total", "mutants": [...]}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\bar_mutants.py"""
import os, sys, json, hashlib, tempfile, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(GH)); PY = os.path.join(REPO, "tools", ".venv", "Scripts", "python.exe")
BAR = os.path.join(GH, "r137_bar.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("bar-text-compare", "address compared as text (L7)", BAR,
     [("        try: a = _int(it[\"function_entry\"])", "        try: a = str(it[\"function_entry\"])"),
      ("    def __init__(self, path, sha256, entries):\n        self.path, self.sha256, self.entries = path, sha256, entries\n        self.addresses = frozenset(e for e, _, _ in entries)",
       "    def __init__(self, path, sha256, entries):\n        self.path, self.sha256, self.entries = path, sha256, entries\n        self.addresses = frozenset(e for e, _, _ in entries)\n        entries.sort(key=str)"),
      ("        if a not in entries_fl:", "        if int(a, 16) not in entries_fl:"),
      ("        if a in formal_names:", "        if int(a, 16) in formal_names:"),
      ('raise BarListError(f"{a:#x} occurs twice (L6)")', 'raise BarListError(f"{a} occurs twice (L6)")'),
      ('raise BarListError(f"{a:#x} is not the entry of a function in {os.path.basename(function_list_path)} (L4)")', 'raise BarListError(f"{a} is not an entry (L4)")'),
      ('raise BarListError(f"{a:#x} has a formal name ({formal_names[a]}) (L5)")', 'raise BarListError(f"{a} has a formal name (L5)")')]),
    ("bar-hash-unchecked", "the bar-list hash not compared with the required hash (L8)", BAR,
     [("    if required_sha256 is not None and h != required_sha256.lower():", "    if False:")]),
    ("bar-unknown-status", "an unknown status word ignored (L3)", BAR,
     [("        if st not in STATUSES: raise BarListError(", "        if False: raise BarListError(")]),
    ("bar-named-accepted", "a named function accepted on the list (L5)", BAR,
     [("        if a in formal_names: raise BarListError(", "        if False: raise BarListError(")]),
    ("bar-optional", "the bar list optional or defaulting to empty (S9, X5)", BAR,
     [('    if not path: raise BarListError("no bar list given (no default, no empty list)")', '    if not path: return BarList("", "", [])'),
      ('    if not isinstance(items, list) or not items: raise BarListError(', '    if not isinstance(items, list): raise BarListError(')]),
    ("bar-duplicate", "the same address twice accepted (L6)", BAR,
     [('        if a in seen: raise BarListError(', '        if False: raise BarListError(')]),
]
VAL = os.path.join(GH, "r137_validation.py")
KEEP = "    kept = {f: r for f, r in recs.items() if f not in bar.addresses}"
MS = [  # selection (r137_validation.py, checked by tests/r137_bar_select_test.py); copies live next to the original
    ("sel-after", "barred records removed after membership, not before; the membership of a barred record computed and then discarded (S1 trap, S5)", VAL,
     [(KEEP, "    kept = dict(recs)"),
      ("    return member_fn(kept), block, []", "    m = member_fn(kept); return {k: set(v) - bar.addresses for k, v in m.items()}, block, []")]),
    ("sel-noremove", "barred records not removed (counted in the size, toward sub-stratum coverage and before the shortfall; S2, S3, S4 -- one defect in this design, since removal precedes membership)", VAL,
     [(KEEP, "    kept = dict(recs)")]),
    # step (6) of HISTORY.md line 258 / 265 / 970: the three mutants of line 249 that line 253 merged into sel-noremove,
    # each on its own (HISTORY.md line 257 (i) (4)). Each keeps the removal for the selection and lets one computation
    # see the unfiltered membership (handed to select() under "_full:<name>" keys, which select() ignores as flags).
    ("sel-size-unfiltered", "barred removed from the selection but counted in the size (S2)", VAL,
     [("    return member_fn(kept), block, []", "    m = member_fn(kept); m.update({'_full:' + k: v for k, v in member_fn(recs).items()}); return m, block, []"),
      ('        d = {"size": len(pool),', '        d = {"size": len(set(members.get("_full:" + name, pool))),')]),
    ("sel-coverage-unfiltered", "barred counted toward a sub-stratum's coverage (S4)", VAL,
     [("    return member_fn(kept), block, []", "    m = member_fn(kept); m.update({'_full:' + k: v for k, v in member_fn(recs).items()}); return m, block, []"),
      ("            count = len(among) + len(added)\n", "            count = len(among) + len(added) + len(set(members.get('_full:' + sub, ())) - sp)\n")]),
    ("sel-shortfall-before-removal", "the shortfall decided before the removal (S3)", VAL,
     [("    return member_fn(kept), block, []", "    m = member_fn(kept); m.update({'_full:' + k: v for k, v in member_fn(recs).items()}); return m, block, []"),
      ("        if len(pool) < N:\n", "        if len(set(members.get('_full:' + name, pool))) < N:\n")]),
    ("sel-only-pending","only the status with _PENDING_REPAIR barred (S1 with E1's word)", VAL,
     [(KEEP, "    kept = {f: r for f, r in recs.items() if f not in {e for e, s, _ in bar.entries if s.endswith('PENDING_REPAIR')}}")]),
    ("sel-meta-hash", "the bar-list hash not compared with the export meta (S8)", VAL,
     [("    if mb != bar.sha256:", "    if False:")]),
    ("sel-sample-silent", "a barred review-sample member dropped silently (S7)", VAL,
     [("    for f in sorted(rs & bar.addresses):", "    for f in []:")]),
    ("sel-block-missing", "the barred block left out of the record (S6)", VAL,
     [("    block = bar.block()", '    block = {"entries": []}')]),
    ("sel-block-export-only", "the barred block lists only entries found in the export (S6)", VAL,
     [('    for e in block["entries"]: e["in_export"] = int(e["entry"], 16) in recs',
       '    block["entries"] = [e for e in block["entries"] if int(e["entry"], 16) in recs]\n    for e in block["entries"]: e["in_export"] = True')]),
    ("sel-optional", "the bar list optional (S9)", VAL,
     [('    ap.add_argument("--bar-list", required=True,', '    ap.add_argument("--bar-list", required=False,')]),
    ("sel-sheet-guard", "a barred function in the review sheet not stopped (S10)", VAL,
     [("    if bad: raise SystemExit(f\"[STOP] barred functions in the review sheet", "    if False: raise SystemExit(f\"[STOP] barred functions in the review sheet")]),
]
DFN = os.path.join(GH, "describe_functions.py")
MX = [  # export (describe_functions.py, checked by tests/r137_bar_export_test.py); copies live next to the original
    ("exp-pool-unfiltered", "the review pool of the export not filtered (X1)", DFN,
     [('        pool = [r for r in recs if r.get("lead") == kind and int(r["function"], 16) not in barred]',
       '        pool = [r for r in recs if r.get("lead") == kind]')]),
    ("exp-optional", "the bar list optional (X5)", DFN,
     [('    ap.add_argument("--bar-list", required=True,', '    ap.add_argument("--bar-list", required=False,')]),
]


def main():
    rows = []
    only = sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else None
    for mid, desc, target, reps in M + MS + MX:
        if only and mid not in only: continue
        src = open(target, encoding="utf-8").read(); mut = src
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement found {n} times: {old[:70]}")
            mut = mut.replace(old, new)
        if target == BAR:
            mp = os.path.join(tempfile.mkdtemp(prefix="barmut_"), "r137_bar.py"); checker = "r137_bar_test.py"
        elif target == VAL:
            mp = os.path.join(GH, "_mut_r137_validation.py"); checker = "r137_bar_select_test.py"
        else:
            mp = os.path.join(GH, "_mut_describe_functions.py"); checker = "r137_bar_export_test.py"
        open(mp, "w", encoding="utf-8").write(mut)
        try:
            r = subprocess.run([PY, "-I", "-B", os.path.join(GH, "tests", checker), "--module", mp, "--no-ledger"], capture_output=True, text=True)
        finally:
            if target != BAR: os.remove(mp)
        fails = [l.split(" ")[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0
        rows.append({"id": mid, "description": desc, "caught": caught, "failing_cases": fails, "exit": r.returncode})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", ", ".join(fails) or (r.stderr.strip().splitlines() or [""])[-1][:80])
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "bar_sha256": sha(BAR), "validation_sha256": sha(VAL), "describe_functions_sha256": sha(DFN), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_bar_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print(f"{res['caught']} / {res['total']} caught; ledger: {out}")


if __name__ == "__main__":
    main()
