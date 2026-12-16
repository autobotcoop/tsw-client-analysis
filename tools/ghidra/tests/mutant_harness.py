"""Shared mutant-run harness with the rules (M1)-(M4) of HISTORY.md line 1409 (iii) ("ONE Fable call on OPEN_ITEMS.md item 163 DONE"):
(M1) the copy: each copy is written at the path the caller names (beside the libraries the target loads); a copy path that exists before
     the run -> refused, nothing written or overwritten; the copy is removed after each run and the result states that it is gone.
(M2) the baseline: before the first mutant the unchanged target is written as a copy at the same path and the fixture test run on it;
     every case OK and exit code 0, else the result has `valid` false, no mutant is run, exit code 1.
(M3) completeness: a row counts as caught only when the test's output holds a line for every case the baseline printed (the expected-ids
     check among them); else the row is `incomplete` and not caught.
(M4) the cause on record: each row stores the FAIL line of each named case as the test printed it.
A crash without a failing case is no catch (the rule of every table, HISTORY.md lines 1396 and 1401 under MUTANTS).
HISTORY.md line 1424 (vii): MR5, the case list is taken from the test itself (its module-level list `DECLARED_CASES`, read from its syntax tree),
not from the baseline's output; a baseline that lacks the line of a declared case, or a test without the list, makes the run invalid. MR6, every
replacement text of every mutant is held to occur once before the baseline runs; otherwise the run stops, runs nothing and writes no copy.
Opus-derived: the module, its interface and the result layout. A fixture test prints one line per case, `OK   <id> ...` or `FAIL <id> ...`."""
import os, ast, sys, json, hashlib, datetime, subprocess
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def declared_cases(test):
    """MR5: the module-level list DECLARED_CASES of the test file (strings only) -> list, or None when the test has none."""
    for node in ast.parse(open(test, encoding="utf-8").read()).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "DECLARED_CASES" for t in node.targets):
            v = ast.literal_eval(node.value)
            if isinstance(v, (list, tuple)) and v and all(isinstance(x, str) for x in v): return list(v)
            return None
    return None


def parse(stdout):
    """-> {case id: the line as printed} for the lines that start with OK or FAIL."""
    out = {}
    for l in stdout.splitlines():
        if l.startswith("OK  ") or l.startswith("FAIL"):
            parts = l.split()
            if len(parts) >= 2: out[parts[1]] = l
    return out


def judge(stdout, rc, must, required):
    """(M3), (M4): one row's verdict from a test output."""
    lines = parse(stdout); missing = sorted(set(required) - set(lines))
    fails = [k for k, l in lines.items() if l.startswith("FAIL")]
    row = {"failing_cases": fails, "checker_exit": rc, "missing_case_lines": missing, "incomplete": bool(missing),
           "fail_lines": {c: lines[c] for c in must if c in fails}}
    row["caught"] = (not missing) and rc != 0 and any(c in fails for c in must)
    return row


def run_test(test, flag, copy, timeout):
    r = subprocess.run([sys.executable, "-I", "-B", test, "--no-ledger", flag, copy], capture_output=True, text=True, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


def run(target, test, flag, mutants, copy_path, out_prefix, out_dir=r"C:\TSW_Analysis\Ledger", timeout=600, runner_file=None, extra=None):
    """-> (exit code, result path or None). mutants: [(id, description, [(old, new), ...], [named cases])]."""
    if os.path.exists(copy_path):
        print(f"[REFUSED] the copy path exists: {copy_path} (M1); nothing written"); return 2, None
    src = open(target, encoding="utf-8").read()
    bad = [(mid, old[:70], src.count(old)) for mid, _, reps, _ in mutants for old, _ in reps if src.count(old) != 1]
    if bad:   # MR6: checked for every mutant before the baseline; nothing run, no copy written
        print(f"[STOP] replacement texts not found once (MR6): {bad}; nothing run, no copy written"); return 1, None
    declared = declared_cases(test)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(runner_file) if runner_file else None,
           "harness_sha256": sha(os.path.abspath(__file__)), "target": target, "target_sha256": sha(target), "checker": test, "checker_sha256": sha(test),
           "copy_path": copy_path, **(extra or {})}
    def once(text):
        open(copy_path, "x", encoding="utf-8", newline="\n").write(text)
        try: rc, so, se = run_test(test, flag, copy_path, timeout)
        finally:
            if os.path.exists(copy_path): os.remove(copy_path)
        return rc, so, se, not os.path.exists(copy_path)
    rc, so, se, gone = once(src); lines = parse(so)
    missing = sorted(set(declared or []) - set(lines))
    ok = rc == 0 and declared is not None and not missing and all(l.startswith("OK") for l in lines.values())
    res["baseline"] = {"checker_exit": rc, "cases": sorted(lines), "declared_cases": declared, "missing_declared": missing, "all_ok": ok,
                       "copy_removed": gone, "fail_lines": [l for l in lines.values() if l.startswith("FAIL")], "stderr_tail": se.strip().splitlines()[-3:]}
    lines = {k: None for k in (declared or [])}   # MR5: the required set of every row is the test's own list
    res["valid"] = ok and gone; rows = []
    if res["valid"]:
        for mid, desc, reps, must in mutants:
            t = src
            for old, new in reps:
                n = t.count(old)
                if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
                t = t.replace(old, new)
            rc, so, se, gone = once(t)
            row = {"id": mid, "description": desc, "must_fail_one_of": must, **judge(so, rc, must, lines), "copy_removed": gone,
                   "stderr_tail": se.strip().splitlines()[-3:] if not parse(so) else []}
            rows.append(row)
            print(("caught    " if row["caught"] else "INCOMPLETE" if row["incomplete"] else "SURVIVED  "), mid, "|", ", ".join(row["failing_cases"]))
    else:
        print("[INVALID] the baseline did not pass; no mutant run (M2)")
    res["mutants"] = rows; res["caught"] = sum(r["caught"] for r in rows); res["total"] = len(rows)
    res["incomplete"] = sum(r["incomplete"] for r in rows)
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, f"{out_prefix}_{res['utc']}.json"); k = 1
    while os.path.exists(out): out = os.path.join(out_dir, f"{out_prefix}_{res['utc']}_{k}.json"); k += 1
    json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out, sha(out)[:8]); print(f"valid {res['valid']}; {res['caught']} / {res['total']} caught; incomplete {res['incomplete']}")
    return (0 if res["valid"] and res["caught"] == res["total"] else 1), out
