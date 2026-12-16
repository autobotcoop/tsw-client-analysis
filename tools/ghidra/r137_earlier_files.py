"""READ_ONLY: the scan for the three earlier files that the ruling on r36 keeps unopened (cases EF1-EF3 of HISTORY.md line 1102
(ix), EF4-EF8 of line 1103 (vii); the reviewer's control "plan/export/draw preflight scan fails if any superseded file is
named", ruling file 53bf7e42 line 95). This script holds no name, stem, prefix or hash of the three: it reads them from the
list file tools\\ghidra\\r137_earlier_files.json, given by path with its SHA-256 (EF4).
Named is (EF4): the stem of a listed file name in any letter case (so with any extension), the 8-hex prefix of its SHA-256 in
any letter case, the full SHA-256 in any letter case; at a command also a file whose SHA-256 is a listed one under any name.
Modes (each writes C:\\TSW_Analysis\\Ledger\\earlier_files_<mode>_<UTC>.json unless --no-ledger; exit 1 on a STOP):
  --plan <plan>      EF5: the plan file's own text, the generator the plan names as its own (`generator.file`), every script a
                     command names (the first argument ending in .py, resolved to exactly one existing file), every module of
                     tools\\ghidra and next_batch in their static import closure (r137_freeze_write.import_closure, FR9), the
                     copy runner next_batch\\rerun_copy.py and every original its SPECS names; a run without a script passes
                     only when marked `no_script` with a reason, and is listed.
  --command <tok>... EF6: one command: the script, its closure and every argument (the name tested first, then the SHA-256 of
                     every argument that is a file); with --freeze-record <rec> <sha>, every file name and SHA-256 it holds.
  --order <scan> <run record> <kind>   EF7: the command scan lies before the run it guarded and names the run's script with
                     the SHA-256 the run's record carries. Which field of which record carries the time and the script's
                     hash is Opus's table (`opus-derived`, RUN_FIELDS): export (the .meta.json: stamp_utc, tool_sha256),
                     draw (utc, validation_script_sha256), check4 (utc, script_sha256), a5_export (utc, script_sha256).
  --final [--records <file> ...]       EF8: every .py and .ps1 under next_batch and tools (virtual environments left out): a
                     script that names one of the three must have the SHA-256 of a known script of the list (a byte copy under
                     another name counts as that script and is listed); the records given name none of the three, carry none
                     of their hashes and name none of the list's side outputs.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_earlier_files.py --list <list> <sha> (--plan <plan> | --command ... | --order ... | --final ...)"""
import os, sys, ast, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
NB = r"C:\TSW_Analysis\next_batch"; REPO = r"C:\TSW_Analysis\ghidra_work"
LIST = os.path.join(GH, "r137_earlier_files.json")
ROOTS = (REPO, r"C:\TSW_Analysis", NB, GH)
COPY_RUNNER = os.path.join(NB, "rerun_copy.py")
FINAL_ROOTS = (NB, os.path.join(REPO, "tools"))
RUN_FIELDS = {"export": ("stamp_utc", "tool_sha256"), "draw": ("utc", "validation_script_sha256"), "check4": ("utc", "script_sha256"),
              "a5_export": ("utc", "script_sha256")}     # opus-derived (EF7)
TFMT = "%Y%m%dT%H%M%SZ"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


class EarlierStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] earlier files: {msg}"); self.msg = msg


def load_list(path, sha256):
    """EF4: the list file, held to the SHA-256 given."""
    if not sha256 or sha(path) != sha256.lower(): raise EarlierStop(f"the list file {os.path.basename(path)} does not have the SHA-256 given (EF4)")
    d = json.load(open(path, encoding="utf-8"))
    if not d.get("files"): raise EarlierStop("the list file holds no files (EF4)")
    return d


def named(text, lst):
    """EF4: which listed file the text names, and how (stem / prefix / full hash), letter case ignored."""
    t = text.lower(); hits = []
    for f in lst["files"]:
        for how, term in (("stem", f["stem"]), ("sha256", f["sha256"]), ("prefix", f["sha256_8"])):
            if term.lower() in t: hits.append({"file_kind": f["kind"], "how": how})
    return hits


def full_hashes(lst): return {f["sha256"].lower(): f["kind"] for f in lst["files"]}


def scan_file(path, lst, scanned, what):
    txt = open(path, encoding="utf-8", errors="replace").read()
    scanned.append({"file": path, "sha256": sha(path), "what": what})
    h = named(txt, lst)
    if h: raise EarlierStop(f"{path} ({what}) names an earlier file: {h[0]}")


def resolve(tok, roots=ROOTS):
    if os.path.isabs(tok): c = {os.path.normcase(os.path.abspath(tok))} if os.path.isfile(tok) else set()
    else: c = {os.path.normcase(os.path.abspath(os.path.join(r, tok))) for r in roots if os.path.isfile(os.path.join(r, tok))}
    return sorted(c)


def tokens(command):
    """A command as a list of tokens (a string command is split as the shell would, quotes removed)."""
    if isinstance(command, str):
        import shlex; toks = shlex.split(command, posix=False)
    else: toks = [t for t in command if isinstance(t, str)]
    return [t.strip('"').strip("'") for t in toks]


def scripts_of(command, roots=ROOTS):
    """Every token of the command that ends in .py (a wrapper such as memwatch.py and the script after its `--` alike), each
    resolved to exactly one existing file."""
    out = []
    for t in [t for t in tokens(command) if t.lower().endswith(".py")]:
        c = resolve(t, roots)
        if len(c) != 1: raise EarlierStop(f"the script {t} resolves to {len(c)} files, not exactly one (EF5)")
        out.append(c[0])
    return out


def main_script(command, roots=ROOTS):
    """The guarded script of a command: the first .py token after `--` if there is one, else the first .py token."""
    toks = tokens(command); after = toks[toks.index("--") + 1:] if "--" in toks else toks
    py = [t for t in after if t.lower().endswith(".py")] or [t for t in toks if t.lower().endswith(".py")]
    return resolve(py[0], roots)[0] if py else None


def closure(files, folders):
    import r137_freeze_write as W
    try: return W.import_closure(files, folders)
    except W.FreezeWriteStop as e: raise EarlierStop(f"{e.msg} (EF5)")


def runner_originals(runner):
    tree = ast.parse(open(runner, encoding="utf-8").read())
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "SPECS" for t in n.targets) and isinstance(n.value, ast.Dict):
            return [os.path.join(os.path.dirname(runner), k.value) for k in n.value.keys if isinstance(k, ast.Constant)]
    raise EarlierStop(f"{runner}: no SPECS found (EF5)")


def scan_plan(plan_path, lst, roots=ROOTS, folders=(GH, NB), copy_runner=COPY_RUNNER):
    """EF5 (with EF1-EF3)."""
    scanned, hand = [], []
    scan_file(plan_path, lst, scanned, "the plan's own text")
    plan = json.load(open(plan_path, encoding="utf-8"))
    gen = (plan.get("generator") or {}).get("file")
    if not gen: raise EarlierStop("the plan names no generator of its own (EF5)")
    g = resolve(gen, roots)
    if len(g) != 1: raise EarlierStop(f"the generator {gen} resolves to {len(g)} files (EF5)")
    scripts = [g[0]]
    for r in plan.get("runs", []):
        s = scripts_of(r.get("command") or [], roots)
        if not s:
            if not str(r.get("no_script") or "").strip(): raise EarlierStop(f"run {r.get('id')}: no script and not marked no_script with a reason (EF5)")
            hand.append({"run": r.get("id"), "reason": r["no_script"]}); continue
        scripts += s
    for p in closure(sorted(set(scripts)), list(folders)): scan_file(p, lst, scanned, "a script of the plan or its import closure")
    scan_file(copy_runner, lst, scanned, "the copy runner (its specs)")
    for p in runner_originals(copy_runner): scan_file(p, lst, scanned, "an original of the copy runner")
    return {"plan": {"file": plan_path, "sha256": sha(plan_path)}, "scanned": scanned, "hand_steps": hand, "verdict": "passes"}


def scan_command(command, lst, freeze_record=None, roots=ROOTS, folders=(GH, NB), hashed=None):
    """EF6: one command; `hashed` collects the files whose SHA-256 was formed."""
    scanned = []; hashed = [] if hashed is None else hashed; hh = full_hashes(lst)
    for tok in tokens(command):
        h = named(tok, lst)
        if h: raise EarlierStop(f"the argument {tok!r} names an earlier file: {h[0]} (EF6)")
    ss = scripts_of(command, roots)
    if not ss: raise EarlierStop("the command names no script (EF6)")
    s = main_script(command, roots)
    for p in closure(ss, list(folders)): scan_file(p, lst, scanned, "the script or its import closure")
    for tok in tokens(command):
        for p in resolve(tok, roots):
            x = sha(p); hashed.append({"file": p, "sha256": x})
            if x in hh: raise EarlierStop(f"the argument {tok!r} is a byte copy of the earlier {hh[x]} (EF6)")
    fr = None
    if freeze_record:
        fp, fs = freeze_record
        if sha(fp) != fs.lower(): raise EarlierStop("the freeze record does not have the SHA-256 given (EF6)")
        h = named(open(fp, encoding="utf-8").read(), lst)
        if h: raise EarlierStop(f"the freeze record names an earlier file: {h[0]} (EF6)")
        fr = {"file": fp, "sha256": fs.lower()}
    return {"command": command, "script": {"file": s, "sha256": sha(s)}, "scanned": scanned, "hashed": hashed, "freeze_record": fr,
            "utc": datetime.datetime.now(datetime.timezone.utc).strftime(TFMT), "verdict": "passes"}


def order_check(scan, run_record, kind):
    """EF7: `scan` a command-scan result (dict) or None; `run_record` the guarded run's record (dict)."""
    if not scan: raise EarlierStop("no command scan result for the run (EF7)")
    if kind not in RUN_FIELDS: raise EarlierStop(f"no row for the record kind {kind!r} (EF7)")
    tk, sk = RUN_FIELDS[kind]
    try: ts, tr = datetime.datetime.strptime(scan["utc"], TFMT), datetime.datetime.strptime(run_record[tk], TFMT)
    except (KeyError, ValueError, TypeError) as e: raise EarlierStop(f"a time cannot be read ({e!r}) (EF7)")
    if not ts < tr: raise EarlierStop(f"the scan ({scan['utc']}) does not lie before the run ({run_record[tk]}) (EF7)")
    if (scan.get("script") or {}).get("sha256") != str(run_record.get(sk) or "").lower(): raise EarlierStop("the scan names another script hash than the run's record (EF7)")
    return {"kind": kind, "scan_utc": scan["utc"], "run_utc": run_record[tk], "script_sha256": run_record[sk], "verdict": "passes"}


def final_scan(lst, roots=FINAL_ROOTS, records=()):
    """EF8."""
    known = {k["sha256"].lower(): k["path"] for k in lst.get("known_scripts", [])}
    naming, copies, n = [], [], 0
    for root in roots:
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if ".venv" not in x.lower() and x != "__pycache__"]
            for f in files:
                if not f.lower().endswith((".py", ".ps1")): continue
                p = os.path.join(d, f); n += 1
                if not named(open(p, encoding="utf-8", errors="replace").read(), lst): continue
                x = sha(p)
                if x not in known: raise EarlierStop(f"{p} names an earlier file and is not a known script (EF8)")
                naming.append({"file": p, "sha256": x, "known_as": known[x]})
                if os.path.basename(p).lower() != os.path.basename(known[x]).lower(): copies.append(p)
    hh = full_hashes(lst); side = [s.lower() for s in lst.get("side_outputs", [])]; recs = []
    for rp in records:
        t = open(rp, encoding="utf-8", errors="replace").read(); tl = t.lower()
        if named(t, lst) or any(h in tl for h in hh): raise EarlierStop(f"the record {rp} names or carries an earlier file (EF8)")
        if any(s in tl for s in side): raise EarlierStop(f"the record {rp} names a side output (EF8)")
        recs.append({"file": rp, "sha256": sha(rp)})
    return {"scripts_scanned": n, "naming": naming, "byte_copies": copies, "records": recs, "verdict": "passes"}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--list", nargs=2, required=True); g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--plan"); g.add_argument("--command", nargs="+"); g.add_argument("--order", nargs=3); g.add_argument("--final", action="store_true")
    ap.add_argument("--freeze-record", nargs=2); ap.add_argument("--records", nargs="*", default=[]); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    utc = datetime.datetime.now(datetime.timezone.utc).strftime(TFMT)
    mode = "plan" if a.plan else "command" if a.command else "order" if a.order else "final"
    out = {"artifact": "r137_earlier_files", "mode": mode, "utc": utc, "script_sha256": sha(os.path.abspath(__file__)), "list": None, "result": None, "stop": None}
    rc = 0
    try:
        lst = load_list(a.list[0], a.list[1]); out["list"] = {"file": a.list[0], "sha256": a.list[1].lower()}
        if a.plan: out["result"] = scan_plan(a.plan, lst)
        elif a.command: out["result"] = scan_command(a.command, lst, a.freeze_record); out["script"] = out["result"]["script"]
        elif a.order: out["result"] = order_check(json.load(open(a.order[0], encoding="utf-8")).get("result"), json.load(open(a.order[1], encoding="utf-8")), a.order[2])
        else: out["result"] = final_scan(lst, records=a.records)
    except EarlierStop as e:
        out["stop"] = e.msg; rc = 1
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"earlier_files_{mode}_{utc}.json"); json.dump(out, open(p, "x", encoding="utf-8"), indent=1); print("ledger:", p, sha(p)[:8])
    print(f"{mode}: {'STOP ' + out['stop'] if out['stop'] else 'passes'}"); sys.exit(rc)


if __name__ == "__main__":
    main()
