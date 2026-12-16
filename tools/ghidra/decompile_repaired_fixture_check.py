"""READ_ONLY with respect to the game project (never opened): fixture check of tools/ghidra/decompile_repaired.py, cases DR1-DR8
of tools/ghidra/bar_expected.json (HISTORY.md line 1127 part (vii)), DR9' and DR1' (HISTORY.md line 1133 part (vii); DR9 is
superseded by DR9') and the opus-derived DR1a, DR1b, DR3a, DR8b (HISTORY.md line 1133 (vi) (E3)), through the lookup of IDL1;
DR10 is the run on the game. LR1-LR8 of HISTORY.md line 1168 (x) (the kind list; LR9 is the run on the game): on the committed
flow fixture project with a decomp folder of its own (three targets of part A with stored literals, one other function sharing a
literal, a string index with labels; make_list_decomp) and synthetic disposition files (make_list) whose measurement hashes are
those of that folder and of the project; LR4, LR6 and LR7 also test the tool's pure functions by import; LR8 is every earlier
case of this check again in the same run. DR9' is one function of a source text (`dr9p_scan`), run on the tool and on five changed copies
held in memory; DR1' adds four edited logs to DR1's fixture, each on its own.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\decompile_repaired_fixture_check.py --work <folder> [--tool <path>] [--only DR1 ...] [--no-ledger]

Fixtures (synthetic; layout opus-derived): the body kind on the fixture of body_repair_fixture_check.py (its spec and library
files), planned by plan_body_repair.py for scenario S1 (F 0x401000, span 0x401010) and committed by commit_body_repair.py on a
copy; the flow kind on a fixture of its own built by repair_fixture_build.py: a flagged callee at 0x401100, caller A at
0x401110 with TWO calls (0x401110 and 0x401140, body non-contiguous) whose fall-throughs are continuation-function entries,
caller B at 0x401130 with one such call, caller C at 0x401160 whose call has undecoded bytes behind it (left unchanged under
the r59 ruling), planned by plan_noreturn_fix.py and committed by commit_noreturn_fix.py on a copy. Each tool run works on a
fresh copy of a decomp folder (functions\\<addr>.c, decompile-index.json, a functions_before_noreturn file and a
decompile-index.before-noreturn- file that must stay as they are) and a string index; edited logs are written beside the
copy with their own SHA-256. A DR3 variant replaces the content of the committed project folder (the path the log names)
and restores it afterwards. Exit 0 only if every case asked for passes. Writes C:\\TSW_Analysis\\Ledger\\decompile_repaired_fixture_<UTC>.json."""
import os, sys, json, glob, shutil, hashlib, argparse, datetime, subprocess
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
REPO = os.path.dirname(os.path.dirname(GH))
PY = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
LEDGER = r"C:\TSW_Analysis\Ledger"
RULING = r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_r59_unowned_code_rulings_20261115.txt"
KEPT = r"C:\TSW_Analysis\next_batch\decompile_repaired_before_b_9b219278.py"
MARK = "// pseudocode: provider-specific; not original source"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
h = lambda v: f"{v:#x}"
CB = 0x401100                                                   # the flow fixture's base
F0, T0 = 0x401000, 0x401010                                     # the body fixture's F and span (body_repair_fixture_check S1)


def rel(op, at, to): return op + (to - (at + 5)).to_bytes(4, "little", signed=True).hex()


DR9P_WORDS = ("functions_before_noreturn", "before-noreturn", "0x40D570", "unverified_sites")
OLD_WORD = "count_verification"


def dr9p_scan(src):
    """DR9' (1)-(4) of HISTORY.md line 1133 (vii) on a source text; returns the sorted list of the conditions that fail ([] = holds).
    Stated in the code, not readings: (4) also asks for at least one read and for an `if` without an `else`."""
    import ast
    fails = set()
    if any(w in src for w in DR9P_WORDS): fails.add("1")                                     # (1)
    if src.count(OLD_WORD) != 1: fails.add("2")                                               # (2)
    try: tree = ast.parse(src)
    except SyntaxError: return ["1", "2", "3", "4"]
    # (3): the one mention is an element of the module-level tuple OLD_FORM_KEYS = ("callers", "count_verification")
    mentions = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and OLD_WORD in n.value]
    stores = [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "OLD_FORM_KEYS" and isinstance(n.ctx, ast.Store)]
    mod = [s for s in tree.body if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name) and s.targets[0].id == "OLD_FORM_KEYS"]
    ok3 = len(mentions) == 1 and len(stores) == 1 and len(mod) == 1 and stores[0] is mod[0].targets[0] and isinstance(mod[0].value, ast.Tuple)
    if ok3:
        el = mod[0].value.elts
        ok3 = len(el) == 2 and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in el) \
            and sorted(e.value for e in el) == ["callers", OLD_WORD] and any(e is mentions[0] for e in el)
    if not ok3: fails.add("3")
    # (4): every read of OLD_FORM_KEYS stands in the test of an `if` whose whole body is one `raise Refused(...)`
    def refusal_if(n):
        if not isinstance(n, ast.If) or n.orelse or len(n.body) != 1 or not isinstance(n.body[0], ast.Raise): return False
        e = n.body[0].exc; f = e.func if isinstance(e, ast.Call) else e
        return isinstance(f, ast.Name) and f.id == "Refused"
    allowed = {id(x) for n in ast.walk(tree) if refusal_if(n) for x in ast.walk(n.test)}
    reads = [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "OLD_FORM_KEYS" and isinstance(n.ctx, ast.Load)]
    reads += [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == "OLD_FORM_KEYS"]
    if not reads or any(id(r) not in allowed for r in reads): fails.add("4")
    return sorted(fails)


# DR9' fixture: five changed copies of the tool's source, each held in memory only: (name, replace-once old, new, expected failing set)
DR9P_COPIES = [
    ("the word added in a comment", None, "\n# " + OLD_WORD + "\n", ["2"]),
    ("a line that reads the key from the log by the literal", None, "\n\ndef _peek(lg):\n    return lg.get(\"" + OLD_WORD + "\")\n", ["2", "3"]),
    ("the tuple with a third string", 'OLD_FORM_KEYS = ("callers", "' + OLD_WORD + '")', 'OLD_FORM_KEYS = ("callers", "' + OLD_WORD + '", "third")', ["3"]),
    ("the constant read in a loop outside a refusal", None, "\n\nfor _k in OLD_FORM_KEYS:\n    pass\n", ["4"]),
    ("one of the four words added", None, "\n\n_X = \"" + DR9P_WORDS[0] + "\"\n", ["1"]),
]


def flow_spec():
    s = {"name": "decompile_repaired flow fixture (DR2: two reset calls in one caller, a left-unchanged site in a further caller)",
         "basis": "Fable's case DR2 of HISTORY.md line 1127; layout opus-derived", "bytes": [], "disassemble": [], "functions": [], "flow_overrides": {}}
    B = CB
    s["bytes"].append([h(B), "31c0", "c3"]); s["disassemble"].append([h(B), h(B + 2)])
    s["functions"].append({"entry": h(B), "body": [[h(B), h(B + 2)]], "name": None, "no_return": True})
    def call_cont(c, cont=True):
        s["bytes"].append([h(c), rel("e8", c, B)]); s["disassemble"].append([h(c), h(c + 4)]); s["flow_overrides"][h(c)] = "CALL_RETURN"
        ft = c + 5
        if cont:
            s["bytes"].append([h(ft), "c3"]); s["disassemble"].append([h(ft), h(ft)])
            s["functions"].append({"entry": h(ft), "body": [[h(ft), h(ft)]], "name": None, "no_return": False})
            t = ft + 3
            s["bytes"].append([h(t), rel("e8", t, ft), "c3"]); s["disassemble"].append([h(t), h(t + 5)])
            s["functions"].append({"entry": h(t), "body": [[h(t), h(t + 5)]], "name": None, "no_return": False})
        else:
            s["bytes"].append([h(ft), "c3"])                    # undecoded bytes behind the call
    call_cont(B + 0x10); call_cont(B + 0x40)
    s["functions"].append({"entry": h(B + 0x10), "body": [[h(B + 0x10), h(B + 0x14)], [h(B + 0x40), h(B + 0x44)]], "name": None, "no_return": False})
    call_cont(B + 0x30); s["functions"].append({"entry": h(B + 0x30), "body": [[h(B + 0x30), h(B + 0x34)]], "name": None, "no_return": False})
    call_cont(B + 0x60, cont=False); s["functions"].append({"entry": h(B + 0x60), "body": [[h(B + 0x60), h(B + 0x64)]], "name": None, "no_return": False})
    return s


OLD_TEXT = lambda addr, lit=None, first="// rea decompile_all": "\n".join([first, f"// name: FUN_{addr:08x}", f"// address: {h(addr)}", "// body: available",
                                                                         "// range: (fixture)", "// non_contiguous: false", "// provider: fixture",
                                                                         "// limitations: fixture text", MARK, "", "",
                                                                         "void fixture(void)", "{"] + ([f'  puts("{lit}");'] if lit else []) + ["  return;", "}", ""])


FLOW_TARGETS = [CB, CB + 0x10, CB + 0x30]                     # DR2': the plan's proof.function and the callers of the reset sites
FLOW_RANGES = {CB: [(CB, CB + 2)], CB + 0x10: [(CB + 0x10, CB + 0x14)], CB + 0x30: [(CB + 0x30, CB + 0x34)]}   # DR11: caller A one range fewer


def make_decomp(d, targets, other=0x401f00, lit=None, first="// rea decompile_all", ranges=None):
    """a decomp folder: the target files, one other file, a functions_before_noreturn file, an index, a before-noreturn index, a string index;
    `ranges` gives an entry's index ranges (default: the address and four bytes on)"""
    if os.path.isdir(d): shutil.rmtree(d)
    os.makedirs(os.path.join(d, "functions")); os.makedirs(os.path.join(d, "functions_before_noreturn"))
    ents, strings = [], {}
    for a_ in list(targets) + [other]:
        p = os.path.join(d, "functions", f"{h(a_)}.c"); t = OLD_TEXT(a_, lit if a_ in targets else None, first if a_ in targets else "// rea decompile_all")
        open(p, "w", encoding="utf-8", newline="\n").write(t)
        ents.append({"address": h(a_), "name": f"FUN_{a_:08x}", "status": "written", "relative_path": f"functions/{h(a_)}.c", "sha256": sha(p),
                     "body": {"available": True, "ranges": [{"start": h(lo), "end": h(hi)} for lo, hi in ((ranges or {}).get(a_) or [(a_, a_ + 4)])],
                              "non_contiguous": False}, "limitations": ["fixture"]})
        if lit and a_ in targets: strings.setdefault(lit, []).append(h(a_))
    open(os.path.join(d, "functions_before_noreturn", "0x401f00.c"), "w").write("kept\n")
    json.dump({"version": 1, "functions": ents}, open(os.path.join(d, "decompile-index.json"), "w", encoding="utf-8"), indent=1)
    open(os.path.join(d, "decompile-index.before-noreturn-20261111T000000Z.json"), "w").write("{}\n")
    json.dump({"labels": {}, "strings": strings}, open(os.path.join(d, "strings_index.json"), "w"), indent=1)
    return d


def tree(d): return {os.path.relpath(os.path.join(p, f), d): sha(os.path.join(p, f)) for p, _, fs in os.walk(d) for f in fs}


_started = []


def alter(project_dir, fn):
    import pyghidra
    if not _started: pyghidra.start(install_dir=GHIDRA); _started.append(1)
    from ghidra.base.project import GhidraProject
    proj = GhidraProject.openProject(project_dir, "repair_fixture", False)
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), False)
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda v: sp.getAddress(v)
        tx = prog.startTransaction("fixture alteration")
        try: fn(prog, A, prog.getFunctionManager(), prog.getListing())
        finally: prog.endTransaction(tx, True)
        proj.save(prog); proj.close(prog)
    finally:
        proj.close()


def build(work):
    """the two fixtures, their plans and COMMIT logs (cached in the work folder)"""
    import body_repair_fixture_check as BR
    st_path = os.path.join(work, "state.json")
    if os.path.isfile(st_path): return json.load(open(st_path, encoding="utf-8"))
    os.makedirs(work, exist_ok=True); st = {}
    for kind, sp_ in (("body", BR.spec()), ("flow", flow_spec())):
        fx = os.path.join(work, f"{kind}_fixture"); spf = os.path.join(work, f"{kind}_spec.json"); json.dump(sp_, open(spf, "w"), indent=1)
        r = subprocess.run([PY, "-I", os.path.join(GH, "repair_fixture_build.py"), "--spec", spf, "--work", fx], capture_output=True, text=True)
        if r.returncode: raise SystemExit(f"{kind} fixture build failed: {r.stdout[-800:]} {r.stderr[-800:]}")
        st[kind] = {"fixture": fx, "exe_sha256": json.load(open(os.path.join(fx, "manifest.json")))["exe_sha256"]}
    lib = BR.lib_files(os.path.join(work, "lib"))
    pd = os.path.join(work, "plans", "body")
    r = subprocess.run([PY, "-I", os.path.join(GH, "plan_body_repair.py"), "--function", h(F0), "--span", h(T0), "--supp2", lib["supp2_same"],
                        "--supp2-sha256", sha(lib["supp2_same"]), "--project", os.path.join(st["body"]["fixture"], "project"), "--project-name", "repair_fixture",
                        "--out-dir", pd], capture_output=True, text=True)
    pf = sorted(glob.glob(os.path.join(pd, "body_repair_plan_*.json")))
    if r.returncode or not pf: raise SystemExit(f"body plan failed: {r.stdout[-600:]}")
    st["body"]["plan"] = pf[-1]
    pd = os.path.join(work, "plans", "flow")
    r = subprocess.run([PY, "-I", os.path.join(GH, "plan_noreturn_fix.py"), "--function", h(CB), "--leave-unchanged", h(CB + 0x60), "--ruling", RULING,
                        "--project", os.path.join(st["flow"]["fixture"], "project"), "--project-name", "repair_fixture", "--out-dir", pd], capture_output=True, text=True)
    pf = sorted(glob.glob(os.path.join(pd, "noreturn_fix_plan_*.json")))
    if r.returncode or not pf: raise SystemExit(f"flow plan failed: {r.stdout[-800:]}")
    st["flow"]["plan"] = pf[-1]
    for kind, committer, pat in (("body", "commit_body_repair.py", "body_repair_log_*"), ("flow", "commit_noreturn_fix.py", "noreturn_fix_log_*")):
        cd = os.path.join(work, f"{kind}_committed"); os.makedirs(cd)
        shutil.copytree(os.path.join(st[kind]["fixture"], "project"), os.path.join(cd, "project"))
        for mode in ("rehearsal", "commit"):
            snap = os.path.join(cd, f"snapshot_{mode}")
            if os.path.isdir(snap): shutil.rmtree(snap)
            shutil.copytree(os.path.join(cd, "project"), snap)
            args = [PY, "-I", os.path.join(GH, committer), "--plan", st[kind]["plan"], "--plan-sha256", sha(st[kind]["plan"]), "--baseline-sha256", st[kind]["exe_sha256"],
                    "--snapshot", snap, "--project", os.path.join(cd, "project"), "--project-name", "repair_fixture", "--log-dir", os.path.join(cd, f"log_{mode}")]
            if mode == "commit": args.append("--commit")
            r = subprocess.run(args, capture_output=True, text=True)
            logs = sorted(glob.glob(os.path.join(cd, f"log_{mode}", pat + ".json")))
            if r.returncode or not logs: raise SystemExit(f"{kind} {mode} failed: {r.stdout[-800:]} {r.stderr[-400:]}")
            st[kind][f"log_{mode}"] = logs[-1]
        st[kind]["committed"] = os.path.join(cd, "project")
        shutil.copytree(os.path.join(cd, "project"), os.path.join(cd, "pristine_committed"))
    json.dump(st, open(st_path, "w"), indent=1)
    return st


# ---- the kind list, LR1-LR8 of HISTORY.md line 1168 (x); fixtures synthetic, layout opus-derived ----------------------------
LR_OTHER = 0x401f00
LR_LITS = {CB: ["lr lose shared"], CB + 0x10: ["lr lose alone"], CB + 0x30: []}          # the three targets of part A and their stored literals
LR_OTHER_LITS = ["lr lose shared", "lr other only"]                                       # a function outside part A shares one literal
LR_LABELS = {h(LR_OTHER): "fixture label"}
HOOK_LIT = "added by the test hook"                                                       # the tool's hook `literal`
LR_ALL_LITS = LR_LITS[CB] + LR_LITS[CB + 0x10] + LR_OTHER_LITS + [HOOK_LIT]
R_LIST = "string-literal set differs in the code (r100 A)"
RB_KEYS = ("files_match_entries", "entry_ranges_are_project", "other_entries_equal", "string_index_matches_files", "other_addresses_equal",
           "labels_equal", "store_manifest", "other_files_equal")


def lr_text(addr, lits, first="// rea decompile_all"):
    return "\n".join([first, f"// name: FUN_{addr:08x}", f"// address: {h(addr)}", "// body: available", "// range: (fixture)", "// non_contiguous: false",
                      "// provider: fixture", "// limitations: fixture text", MARK, "", "", "void fixture(void)", "{"]
                     + [f'  puts("{l}");' for l in lits] + ["  return;", "}", ""])


def make_list_decomp(d):
    """a decomp folder for the kind list: the three targets with their stored literals, one other function, an index, a string index
    with labels; byte-equal every time it is built, so that one list's measurement hashes hold for every copy"""
    if os.path.isdir(d): shutil.rmtree(d)
    os.makedirs(os.path.join(d, "functions"))
    ents, strings = [], {}
    for a_, lits in list(LR_LITS.items()) + [(LR_OTHER, LR_OTHER_LITS)]:
        p = os.path.join(d, "functions", f"{h(a_)}.c"); open(p, "w", encoding="utf-8", newline="\n").write(lr_text(a_, lits))
        ents.append({"address": h(a_), "name": f"FUN_{a_:08x}", "status": "written", "relative_path": f"functions/{h(a_)}.c", "sha256": sha(p),
                     "body": {"available": True, "ranges": [{"start": h(lo), "end": h(hi)} for lo, hi in (FLOW_RANGES.get(a_) or [(a_, a_ + 4)])],
                              "non_contiguous": False}, "limitations": ["fixture"]})
        for l in lits: strings.setdefault(l, []).append(h(a_))
    json.dump({"version": 1, "functions": ents}, open(os.path.join(d, "decompile-index.json"), "w", encoding="utf-8", newline="\n"), indent=1)
    open(os.path.join(d, "strings_index.json"), "w", newline="\n").write(json.dumps({"labels": LR_LABELS, "strings": strings}))
    return d


def lr_rulings(work):
    rd = os.path.join(work, "lr_rulings"); os.makedirs(rd, exist_ok=True)
    out = []
    for k in (1, 2):
        p = os.path.join(rd, f"fixture_ruling_{k}.txt")
        if not os.path.isfile(p): open(p, "w", newline="\n").write(f"fixture ruling file {k}\n")
        out.append({"file": os.path.basename(p), "sha256": sha(p)})
    return rd, out


def make_list(work, name, project, new=0, rows=None, change=None):
    """a synthetic disposition file (artifact r137_r100_disposition) whose part A is the three targets; the measurement hashes are
    those of a reference copy of make_list_decomp and of the fixture project as it stands; `rows` overrides the counts of a target"""
    from commit_noreturn_fix import tree_hash
    ref = make_list_decomp(os.path.join(work, "lr_ref"))
    _, rul = lr_rulings(work)
    A = []
    for a_, lits in LR_LITS.items():
        lc = {"stored": len(lits), "string_index": len(lits), "new": new}; lc.update((rows or {}).get(a_, {}))
        A.append({"address": h(a_), "literal_counts": lc})
    d = {"artifact": "r137_r100_disposition", "rulings": rul,
         "measurement": {"file": "fixture_merge.json", "sha256": "0" * 64, "rows_sha256": "0" * 64,
                         "index_sha256": sha(os.path.join(ref, "decompile-index.json")), "strings_index_sha256": sha(os.path.join(ref, "strings_index.json")),
                         "project_content_hash": tree_hash(project)},
         "parts": {"A": {"action": "refresh", "addresses": A}, "B": {"action": "keep and report", "addresses": []},
                   "C": {"action": "repair string index", "addresses": []}, "D": {"action": "longer-deadline attempt", "addresses": []},
                   "E": {"action": "longer-deadline attempt", "addresses": []}},
         "counts": {"A": 3, "B": 0, "C": 0, "D": 0, "E": 0}, "obsolete_entries": [], "long_deadline_seconds": 600}
    if change: change(d)
    p = os.path.join(work, "lr_lists", f"{name}.json"); os.makedirs(os.path.dirname(p), exist_ok=True)
    json.dump(d, open(p, "w", encoding="utf-8", newline="\n"), indent=1)
    return p


def tool_module(path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("_decompile_repaired_under_test", path); m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--tool", default=os.path.join(GH, "decompile_repaired.py"))
    ap.add_argument("--only", nargs="*"); ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    want = lambda c: not a.only or c in a.only or ("LR8" in a.only and c.startswith("DR"))   # LR8: every earlier case of the tool
    sys.path.insert(0, os.path.join(GH, "tests")); import case_lookup as CL
    rows = []
    def case(cid, ok, d=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:600]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:220])
    try:
        exp = CL.load(os.path.join(GH, "bar_expected.json"))
        CL.lookup(exp, CL.T_1127, ["DR1"] + [f"DR{i}" for i in range(3, 9)]); CL.lookup(exp, CL.T_1133, ["DR9'", "DR1'"])
        CL.lookup(exp, CL.T_1131_OPUS, ["DR1a", "DR1b", "DR3a", "DR8b"]); CL.lookup(exp, CL.T_1151, ["DR2'", "DR11", "DR10'"])
        CL.lookup(exp, CL.T_1168, [f"LR{i}" for i in range(1, 9)])
        for old, new in (("DR9", "DR9'"), ("DR2", "DR2'"), ("DR10", "DR10'")):
            c_ = [c for c in exp["cases"] if c.get("id") == old]
            if len(c_) != 1 or c_[0].get("superseded_by") != [new]: raise LookupError(f"{old} is not marked superseded by {new}")
        case("expected-ids", True, "DR1, DR3-DR8; DR9', DR1'; DR1a, DR1b, DR3a, DR8b; DR2', DR11, DR10'; LR1-LR8; DR9, DR2, DR10 superseded")
    except LookupError as e: case("expected-ids", False, str(e))
    st = build(a.work)
    runs = os.path.join(a.work, "runs"); os.makedirs(runs, exist_ok=True)
    n = [0]
    def run(kind, log=None, log_sha=None, decomp=None, hook=None, project=True, extra=(), with_sha=True):
        n[0] += 1; d = os.path.join(runs, f"r{n[0]:03d}"); os.makedirs(d, exist_ok=True)
        log = log or st[kind]["log_commit"]
        args = [PY, "-I", a.tool, "--log", log] + (["--log-sha256", log_sha or sha(log)] if with_sha else []) + ["--out-dir", os.path.join(d, "out")]
        if project:
            dec = decomp or (make_decomp(os.path.join(d, "decomp"), [F0]) if kind == "body" else make_decomp(os.path.join(d, "decomp"), FLOW_TARGETS, ranges=FLOW_RANGES))
            args += ["--project", st[kind]["committed"], "--project-name", "repair_fixture", "--decomp-root", dec, "--strings-index", os.path.join(dec, "strings_index.json")]
        else: dec = None
        if hook: args += ["--test-hook", hook]
        args += list(extra)
        before = tree(dec) if dec else None
        r = subprocess.run(args, capture_output=True, text=True)
        res = sorted(glob.glob(os.path.join(d, "out", "decompile_repaired_*.json")))
        return {"rc": r.returncode, "out": r.stdout + r.stderr, "res": json.load(open(res[-1], encoding="utf-8")) if res else None,
                "decomp": dec, "before": before, "after": tree(dec) if dec else None}
    unchanged = lambda r: r["before"] == r["after"]
    def edited(kind, name, change, src=None):
        p = os.path.join(a.work, "edited"); os.makedirs(p, exist_ok=True)
        lg = json.load(open(src or st[kind]["log_commit"], encoding="utf-8")); change(lg)
        f = os.path.join(p, f"{kind}_{name}.json"); json.dump(lg, open(f, "w", encoding="utf-8"), indent=1); return f
    def restore(kind):
        shutil.rmtree(st[kind]["committed"]); shutil.copytree(os.path.join(os.path.dirname(st[kind]["committed"]), "pristine_committed"), st[kind]["committed"])
    rb, rf = None, None
    if want("DR1") or want("DR2'") or want("DR11") or want("DR6") or want("DR8"):
        rb, rf = run("body"), run("flow")
    if want("DR1"):
        bad = []
        rs = [("no --log-sha256", run("body", with_sha=False)), ("another SHA-256", run("body", log_sha="0" * 64)), ("READ_ONLY log", run("body", log=st["body"]["log_rehearsal"]))]
        for nm, ch in (("saved false", lambda l: l.__setitem__("saved", False)), ("a failure", lambda l: l.__setitem__("failure", "x")),
                       ("reopen null", lambda l: l.__setitem__("reopen_verification", None)), ("a test hook", lambda l: l.__setitem__("test_hook", "body")),
                       ("neither kind", lambda l: l.__setitem__("artifact_type", "other_log"))):
            rs.append((nm, run("body", log=edited("body", nm.replace(" ", "_"), ch))))
        rs.append(("fixture log without --project", run("body", project=False)))
        # DR1a, DR1b (opus-derived, so that the mutants of DR1 can be caught one by one): run_mode READ_ONLY alone; fixture_project of another folder
        rs.append(("run_mode READ_ONLY alone (edited)", run("body", log=edited("body", "readonly_alone", lambda l: l.__setitem__("run_mode", "READ_ONLY")))))
        rs.append(("fixture_project of another folder", run("body", log=edited("body", "other_project", lambda l: l.__setitem__("fixture_project", os.path.join(a.work, "elsewhere"))))))
        def old_form(l):
            l.pop("reset_sites", None); l["callers"] = [{"caller": h(CB + 0x10), "fixup": True}]; l["count_verification"] = {"saved": True}
        r_old = run("flow", log=edited("flow", "form_20261111", old_form)); rs.append(("form of 2026-11-11", r_old))
        pc = os.path.join(a.work, "edited", "plan_copy.json"); shutil.copyfile(st["body"]["plan"], pc)
        lpc = edited("body", "plan_copy", lambda l: l.__setitem__("plan", pc)); open(pc, "a").write(" ")
        rs.append(("plan changed after the log", run("body", log=lpc)))
        rs.append(("plan missing", run("body", log=edited("body", "plan_missing", lambda l: l.__setitem__("plan", os.path.join(a.work, "nowhere.json"))))))
        for nm, r in rs:
            if not (r["rc"] == 2 and (r["decomp"] is None or unchanged(r))): bad.append(f"{nm}: rc {r['rc']}")
        old_named = "2026-11-11" in ((r_old["res"] or {}).get("verdict") or "")
        accepted = rb["rc"] == 0 and rf["rc"] == 0
        case("DR1", accepted and not bad and old_named, f"both kinds accepted {accepted}; refusals {len(rs) - len(bad)}/{len(rs)}; bad {bad}; old form named {old_named}")
    if want("DR1'"):
        # DR1' (HISTORY.md line 1133 (vii)): four logs, each edited from a COMMIT log of the fixture and each on its own -> refused, exit 2,
        # the message holds 2026-11-11, nothing written, the project not opened (refused in the log check: the result has no kind and
        # no program_sha256; the project folder's tree is unchanged)
        four = [("flow, count_verification added, reset_sites kept", "flow", lambda l: l.__setitem__(OLD_WORD, {"saved": True})),
                ("flow, callers added, reset_sites kept", "flow", lambda l: l.__setitem__("callers", [{"caller": h(CB + 0x10), "fixup": True}])),
                ("flow, reset_sites removed, neither key", "flow", lambda l: l.pop("reset_sites")),
                ("body, count_verification added", "body", lambda l: l.__setitem__(OLD_WORD, {"saved": True}))]
        bad1, rows1 = [], []
        for k, (nm, kind, ch) in enumerate(four):
            pt0 = tree(st[kind]["committed"])
            r = run(kind, log=edited(kind, f"dr1p_{k}", ch))
            res = r["res"] or {}
            ok = r["rc"] == 2 and "2026-11-11" in (res.get("verdict") or "") and unchanged(r) and res.get("kind") is None \
                and "program_sha256" not in res and tree(st[kind]["committed"]) == pt0
            rows1.append(f"{nm}: rc {r['rc']}"); (None if ok else bad1.append(nm))
        case("DR1'", not bad1, "; ".join(rows1) + f"; bad {bad1}")
    if want("DR2'"):
        fb = [x["address"] for x in (rb["res"] or {}).get("functions", [])]; ff = [x["address"] for x in (rf["res"] or {}).get("functions", [])]
        # the extra site is a real call instruction with the override NONE that the plan does not hold (the call at CB+0x18 in a
        # continuation caller), so that only DR2' can stop it (a mutant survived with an address that holds no instruction)
        r_miss = run("flow", log=edited("flow", "reset_missing", lambda l: l["reset_sites"].append(h(CB + 0x18))))
        r_flag = run("flow", log=edited("flow", "flag_clear_false", lambda l: l["reopen_verification"].__setitem__("flag_clear", False)))
        r_nei = run("flow", log=edited("flow", "site_in_neither", lambda l: l["reset_sites"].remove([x for x in l["reset_sites"] if int(x, 16) == CB + 0x40][0])))
        pl = json.load(open(st["flow"]["plan"], encoding="utf-8"))
        for s_ in pl["call_sites"]:
            if int(s_["call"], 16) == CB + 0x60: s_["caller"] = f"{CB + 0x10:08x}"
        pb = os.path.join(a.work, "edited", "plan_both.json"); os.makedirs(os.path.dirname(pb), exist_ok=True); json.dump(pl, open(pb, "w"), indent=1)
        r_both = run("flow", log=edited("flow", "caller_both", lambda l: (l.__setitem__("plan", pb), l.__setitem__("plan_sha256", sha(pb)))))
        # (opus-derived) a reset site that the plan holds without a caller: only the caller test can stop it
        pl2 = json.load(open(st["flow"]["plan"], encoding="utf-8"))
        for s_ in pl2["call_sites"]:
            if int(s_["call"], 16) == CB + 0x30: s_["caller"] = ""
        pn = os.path.join(a.work, "edited", "plan_no_caller.json"); json.dump(pl2, open(pn, "w"), indent=1)
        r_noc = run("flow", log=edited("flow", "no_caller", lambda l: (l.__setitem__("plan", pn), l.__setitem__("plan_sha256", sha(pn)))))
        stops = [("a reset site not in the plan", r_miss), ("flag_clear false in one block", r_flag), ("a plan site in neither list", r_nei),
                 ("a caller with a reset site and a site left unchanged", r_both), ("(opus-derived) a reset site without a caller", r_noc)]
        ok = fb == [h(F0)] and ff == [h(a_) for a_ in FLOW_TARGETS] and all(r["rc"] == 3 and unchanged(r) and "(DR2')" in ((r["res"] or {}).get("verdict") or "") for _, r in stops)
        case("DR2'", ok, f"body {fb}; flow {ff} (not {h(CB + 0x60)}); " + "; ".join(f"{nm}: rc {r['rc']}" for nm, r in stops))
    if want("DR11"):
        R_B, R_R, R_F = "body ranges changed by the body repair", "call-site flow override reset", "non-returning flow flag cleared"
        keys = lambda f: (f.get("refresh_reasons"), f.get("body_range_changed"), f.get("flow_metadata_changed"), f.get("index_ranges_updated"))
        gb = {x["address"]: keys(x) for x in (rb["res"] or {}).get("functions", [])}
        gf = {x["address"]: keys(x) for x in (rf["res"] or {}).get("functions", [])}
        want_b = {h(F0): ([R_B], True, False, True)}
        want_f = {h(CB): ([R_F], False, True, False), h(CB + 0x10): ([R_R], False, True, True), h(CB + 0x30): ([R_R], False, True, False)}
        r_eb = run("flow", log=edited("flow", "entries_bodies_false", lambda l: l["checks_inside_checkpoint"].__setitem__("entries_and_bodies_equal", False)))
        ok = gb == want_b and gf == want_f and r_eb["rc"] == 3 and unchanged(r_eb) and "(DR11)" in ((r_eb["res"] or {}).get("verdict") or "")
        case("DR11", ok, f"body {gb}; flow {gf}; entries_and_bodies_equal false in one block: rc {r_eb['rc']}")
    if want("DR3"):
        import body_repair_fixture_check as BR
        res3 = []
        bpath = st["body"]["committed"]; fpath = st["flow"]["committed"]
        try:
            shutil.rmtree(bpath); shutil.copytree(os.path.join(st["body"]["fixture"], "project"), bpath)
            res3.append(("body without the commit", run("body"))); restore("body")
            from_more = lambda prog, A, fm, l: fm.getFunctionAt(A(F0)).setBody(__import__("ghidra.program.model.address", fromlist=["AddressSet"]).AddressSet(A(F0), A(F0 + 0x20)))
            alter(bpath, from_more); res3.append(("body with a further range", run("body"))); restore("body")
            shutil.rmtree(fpath); shutil.copytree(os.path.join(st["flow"]["fixture"], "project"), fpath)
            res3.append(("flow without the commit", run("flow"))); restore("flow")
            FO = lambda: __import__("ghidra.program.model.listing", fromlist=["FlowOverride"]).FlowOverride
            alter(fpath, lambda prog, A, fm, l: l.getInstructionAt(A(CB + 0x10)).setFlowOverride(FO().CALL_RETURN)); res3.append(("flow, a reset call back to CALL_RETURN", run("flow"))); restore("flow")
            alter(fpath, lambda prog, A, fm, l: fm.getFunctionAt(A(CB)).setNoReturn(True)); res3.append(("flow, the flag set again", run("flow"))); restore("flow")
        finally:
            restore("body"); restore("flow")
        # DR3a (opus-derived, mutant "the program's SHA-256 not compared"): a log naming another program SHA-256
        res3.append(("another program SHA-256 in the log", run("body", log=edited("body", "other_program", lambda l: l.__setitem__("program_sha256", "0" * 64)))))
        good = [run("body"), run("flow")]
        ok = all(r["rc"] == 3 and unchanged(r) for _, r in res3) and all(r["rc"] == 0 for r in good)
        case("DR3", ok, "; ".join(f"{nm}: rc {r['rc']}" for nm, r in res3) + f"; as committed: {[r['rc'] for r in good]}")
    if want("DR4"):
        def variant(nm, fn):
            n[0] += 1; d = make_decomp(os.path.join(runs, f"dr4_{n[0]:03d}"), [F0]); fn(d); return nm, run("body", decomp=d)
        fpath = lambda d: os.path.join(d, "functions", f"{h(F0)}.c")
        def idx_edit(d, ch):
            p = os.path.join(d, "decompile-index.json"); x = json.load(open(p)); ch(x); json.dump(x, open(p, "w"), indent=1)
        def nomark(d):
            t = open(fpath(d)).read().replace(MARK + "\n", ""); open(fpath(d), "w", newline="\n").write(t)
            idx_edit(d, lambda x: [e.__setitem__("sha256", sha(fpath(d))) for e in x["functions"] if e["address"] == h(F0)])
        def litfile(d):
            t = open(fpath(d)).read().replace("  return;", '  puts("only in the file");\n  return;'); open(fpath(d), "w", newline="\n").write(t)
            idx_edit(d, lambda x: [e.__setitem__("sha256", sha(fpath(d))) for e in x["functions"] if e["address"] == h(F0)])
        def litindex(d):
            p = os.path.join(d, "strings_index.json"); x = json.load(open(p)); x["strings"]["only in the index"] = [h(F0)]; json.dump(x, open(p, "w"))
        vs = [variant("no old file", lambda d: os.remove(fpath(d))), variant("no pseudocode line", nomark),
              variant("no index entry", lambda d: idx_edit(d, lambda x: x.__setitem__("functions", [e for e in x["functions"] if e["address"] != h(F0)]))),
              variant("two index entries", lambda d: idx_edit(d, lambda x: x["functions"].append(dict(x["functions"][0])))),
              variant("index sha256 of another text", lambda d: idx_edit(d, lambda x: [e.__setitem__("sha256", "0" * 64) for e in x["functions"] if e["address"] == h(F0)])),
              variant("a literal in the file only", litfile), variant("a literal in the string index only", litindex)]
        ok = all(r["rc"] == 3 and unchanged(r) for _, r in vs)
        case("DR4", ok, "; ".join(f"{nm}: rc {r['rc']}" for nm, r in vs))
    if want("DR5") or want("DR8"):
        lit = "fixture literal text"
        n[0] += 1; dl = make_decomp(os.path.join(runs, f"dr5_{n[0]:03d}"), [F0], lit=lit); r_lit = run("body", decomp=dl)
        r_hook = run("body", hook="literal")
        r_fail = run("flow", hook="decompile-fail")
        no_lit = lit not in json.dumps(r_lit["res"]) and lit not in r_lit["out"]
    if want("DR5"):
        ok = r_lit["rc"] == 3 and unchanged(r_lit) and r_hook["rc"] == 3 and unchanged(r_hook) and r_fail["rc"] == 3 and unchanged(r_fail)
        case("DR5", ok, f"a literal the new text does not hold: rc {r_lit['rc']}; hook literal: rc {r_hook['rc']}; hook decompile-fail on the second function: rc {r_fail['rc']} "
                        f"(decomp unchanged {unchanged(r_fail)})")
    if want("DR6"):
        def check6(r, kind):
            res = r["res"] or {}; fns = res.get("functions", [])
            if r["rc"] != 0 or not fns: return False, f"rc {r['rc']}"
            idx = json.load(open(os.path.join(r["decomp"], "decompile-index.json"), encoding="utf-8"))
            ok = True; why = []
            for f in fns:
                e = [x for x in idx["functions"] if x["address"] == f["address"]][0]
                fp = os.path.join(r["decomp"], "functions", f"{f['address']}.c"); text = open(fp, encoding="utf-8").read().splitlines()
                rngline = [l for l in text if l.startswith("// range: ")][0]
                ranges = [[x["start"], x["end"]] for x in e["body"]["ranges"]]
                ok &= e["sha256"] == sha(fp) and ranges == f["body_ranges"] and text[0] == "// tools/ghidra/decompile_repaired.py" and MARK in text
                ok &= all(f"{lo}-{hi}" in rngline for lo, hi in f["body_ranges"]) and not any('"' in l for l in text[:text.index(MARK)])
                bk = os.path.join(r["decomp"], "functions_before_refresh", f["backup"]); ok &= os.path.isfile(bk) and sha(bk) == f["old_sha256"]
                if kind == "body": ok &= f["body_ranges"] == [[h(F0), h(F0 + 4)], [h(T0), h(T0 + 2)]] and len(ranges) == 2
                why.append(f"{f['address']} {f['body_ranges']}")
            ok &= bool(glob.glob(os.path.join(r["decomp"], "decompile-index.before-refresh-*.json"))) and res["read_back"].get("other_files_equal") is True \
                and res["read_back"].get("other_entries_equal") is True and r["before"]["functions_before_noreturn\\0x401f00.c"] == r["after"].get("functions_before_noreturn\\0x401f00.c")
            return ok, "; ".join(why)
        okb, wb = check6(rb, "body"); okf, wf = check6(rf, "flow")
        n[0] += 1; dbk = make_decomp(os.path.join(runs, f"dr6_{n[0]:03d}"), [F0])
        os.makedirs(os.path.join(dbk, "functions_before_refresh")); fpz = os.path.join(dbk, "functions", f"{h(F0)}.c")
        open(os.path.join(dbk, "functions_before_refresh", f"{h(F0)}_{sha(fpz)[:8]}.c"), "w").write("other content\n")
        r_bk = run("body", decomp=dbk)
        case("DR6", okb and okf and r_bk["rc"] == 3 and unchanged(r_bk), f"body: {okb} {wb} | flow: {okf} {wf} | backup name with other content: rc {r_bk['rc']}")
    if want("DR7"):
        n[0] += 1; d7 = make_decomp(os.path.join(runs, f"dr7_{n[0]:03d}"), [F0], first="// tools/ghidra/decompile_repaired.py")
        r1 = run("body", decomp=d7); r2 = run("body", decomp=d7)
        r_lim = run("body", extra=["--limit", "1"])
        bks = glob.glob(os.path.join(d7, "functions_before_refresh", "*.c"))
        f2 = ((r2["res"] or {}).get("functions") or [{}])[0]; f1 = ((r1["res"] or {}).get("functions") or [{}])[0]
        ok = r1["rc"] == 0 and r2["rc"] == 0 and f2.get("text_unchanged") is True and len(bks) == 2 and f2.get("backup", "").endswith(f1.get("new_sha256", "x")[:8] + ".c") \
            and r_lim["rc"] == 2 and unchanged(r_lim)
        case("DR7", ok, f"tool first line refreshed: rc {r1['rc']}; second run rc {r2['rc']} text_unchanged {f2.get('text_unchanged')}; backups {len(bks)}; --limit rc {r_lim['rc']}")
    if want("DR8"):
        res = rb["res"] or {}; f = (res.get("functions") or [{}])[0]
        fields = all(k in res for k in ("script_sha256", "log", "log_sha256", "kind", "plan", "program_sha256", "index", "project_unchanged", "verdict")) and \
            all(k in f for k in ("address", "body_ranges", "index_ranges_before", "old_sha256", "new_sha256", "backup", "literal_counts", "literals_equal", "text_unchanged")) and \
            all(k in res["index"] for k in ("sha256_before", "sha256_after", "entries_before", "entries_after", "other_entries_equal"))
        newf = os.path.join(rb["decomp"], "functions", f"{h(F0)}.c")
        code_lines = [l.strip() for l in open(newf, encoding="utf-8").read().split(MARK, 1)[-1].splitlines() if len(l.strip()) > 3] if os.path.isfile(newf) else ["<no file>"]
        js = json.dumps(res)
        no_code = bool(code_lines) and MARK not in js and not any(l in js or l in rb["out"] for l in code_lines) and "return;" not in js
        stops_have_results = all(r["res"] and r["res"].get("verdict") and r["rc"] == 3 for r in (r_lit, r_hook, r_fail))
        # DR8b (opus-derived): the project changed during the run (fixture hook) -> exit 1, project_unchanged false; the stray file removed after
        r_touch = run("body", hook="touch-project")
        stray = os.path.join(st["body"]["committed"], "touched_by_test_hook.txt")
        touched = r_touch["rc"] == 1 and (r_touch["res"] or {}).get("project_unchanged") is False
        if os.path.exists(stray): os.remove(stray)
        ok = rb["rc"] == 0 and res.get("project_unchanged") is True and fields and no_code and no_lit and stops_have_results and touched
        case("DR8", ok, f"rc {rb['rc']}; project_unchanged {res.get('project_unchanged')}; every field {fields}; no pseudocode {no_code}; no literal {no_lit}; "
                        f"STOP results with exit 3 {stops_have_results}; a changed project -> rc {r_touch['rc']} ({touched})")
    if want("DR9'"):
        src = open(a.tool, encoding="utf-8").read()
        on_tool = dr9p_scan(src)
        copies = []
        for nm, old, new, expect in DR9P_COPIES:
            if old is None: t = src + new
            else:
                if src.count(old) != 1: copies.append((nm, f"replacement found {src.count(old)} times", False)); continue
                t = src.replace(old, new)
            got = dr9p_scan(t); copies.append((nm, got, got == expect))
        kept = os.path.isfile(KEPT) and sha(KEPT).startswith("9b219278")                                   # (5)
        ok = on_tool == [] and all(c[2] for c in copies) and kept
        case("DR9'", ok, f"the tool: failing {on_tool}; copies: " + "; ".join(f"{nm} -> {got}" for nm, got, _ in copies) + f"; the kept file {kept}")
    # ---- the kind list: LR1-LR7 (HISTORY.md line 1168 (x)); LR8 below ---------------------------------------------------------
    if any(want(f"LR{i}") for i in range(1, 8)):
        from commit_noreturn_fix import tree_hash
        proj = st["flow"]["committed"]; rd, rul = lr_rulings(a.work)
        lists, cache = {}, {}
        def L(name, **kw):
            if name not in lists: lists[name] = make_list(a.work, name, proj, **kw)
            return lists[name]
        def run_list(lp, lsha=None, dec=None, write=False, reh=None, reh_sha=None, hook=None, extra=(), log=False, no_list=False):
            n[0] += 1; d = os.path.join(runs, f"l{n[0]:03d}"); os.makedirs(d, exist_ok=True)
            dec = dec or make_list_decomp(os.path.join(d, "decomp"))
            args = [PY, "-I", a.tool] + ([] if no_list else ["--list", lp, lsha or sha(lp)])
            if log: args += ["--log", st["flow"]["log_commit"], "--log-sha256", sha(st["flow"]["log_commit"])]
            args += ["--project", proj, "--project-name", "repair_fixture", "--decomp-root", dec, "--strings-index", os.path.join(dec, "strings_index.json"),
                     "--rulings-dir", rd, "--out-dir", os.path.join(d, "out")]
            if write: args.append("--write")
            if reh: args += ["--rehearsal", reh, reh_sha or sha(reh)]
            if hook: args += ["--test-hook", hook]
            args += list(extra)
            before, ph = tree(dec), tree_hash(proj)
            r = subprocess.run(args, capture_output=True, text=True)
            res = sorted(glob.glob(os.path.join(d, "out", "decompile_repaired_*.json")))
            return {"rc": r.returncode, "out": r.stdout + r.stderr, "res": json.load(open(res[-1], encoding="utf-8")) if res else None,
                    "res_path": res[-1] if res else None, "decomp": dec, "before": before, "after": tree(dec), "project_unchanged": tree_hash(proj) == ph}
        def base():                                   # the rehearsal of list0 (rows `new` 0), no hook
            if "base" not in cache: cache["base"] = run_list(L("list0"))
            return cache["base"]
        def write_main():                             # list1 (rows `new` 1): the rehearsal and the write on it, both with the hook `literal`
            if "w" not in cache:
                r1 = run_list(L("list1", new=1), hook="literal")
                cache["w"] = (r1, run_list(L("list1", new=1), dec=r1["decomp"], write=True, reh=r1["res_path"], hook="literal") if r1["res_path"] else None)
            return cache["w"]
        refused = lambda r: r["rc"] == 2 and r["before"] == r["after"]
        stopped = lambda r, tag: r["rc"] == 3 and r["before"] == r["after"] and tag in ((r["res"] or {}).get("verdict") or "")
        set_sha = lambda s: hashlib.sha256("\n".join(sorted(s)).encode("utf-8")).hexdigest()
        TG = [h(x) for x in LR_LITS]
        def edited_reh(nm, ch):
            x = json.load(open(base()["res_path"], encoding="utf-8")); ch(x)
            p = os.path.join(a.work, "lr_lists", f"rehearsal_{nm}.json"); json.dump(x, open(p, "w", encoding="utf-8"), indent=1); return p
        if want("LR1"):
            b = base(); l0 = L("list0")
            el = lambda nm, ch: make_list(a.work, nm, proj, change=ch)
            rs = [("--list and --log", run_list(l0, log=True)), ("neither --list nor --log", run_list(l0, no_list=True)),
                  ("another SHA-256", run_list(l0, lsha="0" * 64)),
                  ("another artifact", run_list(el("art", lambda d: d.__setitem__("artifact", "other_list")))),
                  ("a ruling file missing", run_list(el("rmiss", lambda d: d["rulings"][1].__setitem__("file", "missing_ruling.txt")))),
                  ("a ruling file of another SHA-256", run_list(el("rsha", lambda d: d["rulings"][0].__setitem__("sha256", "0" * 64)))),
                  ("--write without --rehearsal", run_list(l0, write=True)),
                  ("(opus-derived) --rehearsal without --write", run_list(l0, reh=b["res_path"])),
                  ("(opus-derived) --log-sha256 with --list", run_list(l0, extra=["--log-sha256", "0" * 64])),
                  ("(opus-derived) --timeout other than 60", run_list(l0, extra=["--timeout", "30"])),
                  ("an argument that drops a target (--limit)", run_list(l0, extra=["--limit", "1"]))]
            ob = run_list(L("list0b", change=lambda d: d.__setitem__("note", "another list")), dec=b["decomp"])
            rs += [("a rehearsal of another list", run_list(l0, dec=b["decomp"], write=True, reh=ob["res_path"])),
                   ("a rehearsal of another script", run_list(l0, dec=b["decomp"], write=True, reh=edited_reh("script", lambda x: x.__setitem__("script_sha256", "0" * 64)))),
                   ("a rehearsal with another verdict", run_list(l0, dec=b["decomp"], write=True, reh=edited_reh("verdict", lambda x: x.__setitem__("verdict", "STOP: x")))),
                   ("a rehearsal with other hashes", run_list(l0, dec=b["decomp"], write=True,
                                                              reh=edited_reh("hashes", lambda x: x["state_before"].__setitem__("index_sha256", "0" * 64)))),
                   ("a rehearsal given with another SHA-256", run_list(l0, dec=b["decomp"], write=True, reh=b["res_path"], reh_sha="0" * 64))]
            bad = [f"{nm}: rc {r['rc']}" for nm, r in rs if not refused(r)]
            tg = [x["address"] for x in (b["res"] or {}).get("functions", [])]
            ok = b["rc"] == 0 and (b["res"] or {}).get("verdict") == "rehearsal held" and ob["rc"] == 0 and tg == TG and not bad
            case("LR1", ok, f"rehearsal rc {b['rc']} targets {tg == TG}; another list's rehearsal rc {ob['rc']}; refusals {len(rs) - len(bad)}/{len(rs)}; bad {bad}")
        if want("LR2"):
            b = base(); l0 = L("list0")
            def var(nm, fn):
                n[0] += 1; d = make_list_decomp(os.path.join(runs, f"lr2_{n[0]:03d}")); fn(d); return nm, run_list(l0, dec=d)
            def idx_other(d):
                p = os.path.join(d, "decompile-index.json"); x = json.load(open(p))
                for e in x["functions"]:
                    if e["address"] == h(LR_OTHER): e["limitations"] = ["changed"]
                json.dump(x, open(p, "w"), indent=1)
            def file_changed(d): open(os.path.join(d, "functions", f"{h(CB)}.c"), "a", newline="\n").write("// changed\n")
            def listed_changed(d):
                p = os.path.join(d, "strings_index.json"); x = json.load(open(p)); x["strings"]["lr lose alone"].append(h(CB + 0x30)); open(p, "w").write(json.dumps(x))
            vs = [var("the index changed", idx_other), var("one target's file changed", file_changed), var("one target's listed set changed", listed_changed),
                  ("(opus-derived) a row's stored count not the store's", run_list(L("list0_counts", rows={CB: {"stored": 5}})))]
            ok = b["rc"] == 0 and all(stopped(r, "(LR2") for _, r in vs)
            case("LR2", ok, f"as measured: rc {b['rc']}; " + "; ".join(f"{nm}: rc {r['rc']}" for nm, r in vs))
        if want("LR3"):
            r_fail = run_list(L("list0"), hook="decompile-fail")
            r_new = run_list(L("list0_new", rows={CB + 0x10: {"new": 7}}))
            ok = stopped(r_fail, "(LR3)") and r_fail["project_unchanged"] and stopped(r_new, "(LR3)")
            case("LR3", ok, f"hook decompile-fail: rc {r_fail['rc']} (folder byte-equal {r_fail['before'] == r_fail['after']}); a row count `new` the text does not have: rc {r_new['rc']}")
        if want("LR4") or want("LR6") or want("LR7"):
            try: TM = tool_module(a.tool)
            except Exception as e: TM = None; print("tool module not loaded:", e)
        if want("LR4"):
            pairs = [({"a"}, {"a", "b"}, ("ADDED", 1, 0, False)), ({"a", "b"}, {"a"}, ("REMOVED", 0, 1, False)), ({"a"}, {"b"}, ("REPLACED", 1, 1, True)),
                     ({"a", "b"}, {"c"}, ("REPLACED", 1, 2, False)), ({"a", "b"}, {"a", "b"}, ("UNCHANGED", 0, 0, True)), (set(), {"a"}, ("ADDED", 1, 0, False))]
            got = [(lambda r: (r["relation"], r["added"], r["removed"], r["same_count"]))(TM.relation(o, w)) if TM else None for o, w, _ in pairs]
            pure = got == [e for _, _, e in pairs]
            try: TM.relation_totals([{"relation": "NOT A WORD"}], 1); tot_stop = False
            except Exception as e: tot_stop = TM is not None and type(e).__name__ == "Stop"
            r1, w = write_main(); wr = (w or {}).get("res") or {}
            want_rel = {h(CB): ("REPLACED", 1, 1, True), h(CB + 0x10): ("REPLACED", 1, 1, True), h(CB + 0x30): ("ADDED", 1, 0, False)}
            rel4 = lambda r: (r["relation"], r["added"], r["removed"], r["same_count"])
            fns = wr.get("functions") or []
            e2e = (w or {}).get("rc") == 0 and len(fns) == 3 and all(rel4(f["relation"]) == want_rel[f["address"]] == rel4(f["code_set_relation"]) for f in fns)
            e2e &= wr.get("totals") == {"relation": {"UNCHANGED": 0, "ADDED": 1, "REMOVED": 0, "REPLACED": 2}, "code_set_relation": {"UNCHANGED": 0, "ADDED": 1, "REMOVED": 0, "REPLACED": 2}}
            sf = (wr.get("sets_file") or {}).get("file") or ""
            in_root = bool(sf) and os.path.normcase(os.path.dirname(sf)) == os.path.normcase(os.path.join(w["decomp"], "refresh_literal_sets")) and os.path.isfile(sf)
            if in_root:
                sd = json.load(open(sf, encoding="utf-8"))["functions"]; e2e &= sha(sf) == wr["sets_file"]["sha256"]
                for f in fns:
                    s = sd[f["address"]]
                    e2e &= f["set_sha256"] == {k: set_sha(s[k]) for k in ("stored", "new", "string_index_old", "string_index_new")}
                    e2e &= f["literal_counts"] == {"stored": len(s["stored"]), "new": len(s["new"]), "string_index_old": len(s["string_index_old"]), "string_index_new": len(s["string_index_new"])}
                    e2e &= f["relation"] == TM.relation(s["stored"], s["new"]) and f["code_set_relation"] == TM.relation(s["stored_code"], s["new_code"]) if TM else False
            texts = json.dumps((r1 or {}).get("res")) + json.dumps(wr) + (r1 or {}).get("out", "") + (w or {}).get("out", "")
            no_lit = not any(l in texts for l in LR_ALL_LITS)
            case("LR4", pure and tot_stop and e2e and in_root and no_lit,
                 f"pure {pure} {got}; totals that do not add up -> STOP {tot_stop}; the write: rc {(w or {}).get('rc')}, relations and totals {e2e}; sets file under the root {in_root}; no literal {no_lit}")
        if want("LR5"):
            r1, w = write_main(); wr = (w or {}).get("res") or {}; dec = (w or {}).get("decomp") or ""; ref = os.path.join(a.work, "lr_ref")
            l1 = L("list1", new=1); fns = wr.get("functions") or []
            ok = (w or {}).get("rc") == 0 and len(fns) == 3; why = []
            ib = glob.glob(os.path.join(dec, "decompile-index.before-refresh-*.json")); sb = glob.glob(os.path.join(dec, "strings_index.before-refresh-*.json"))
            ok &= len(ib) == 1 and len(sb) == 1 and sha(ib[0]) == sha(os.path.join(ref, "decompile-index.json")) and sha(sb[0]) == sha(os.path.join(ref, "strings_index.json"))
            why.append(f"index copy {len(ib)}, string-index copy {len(sb)}")
            idx = json.load(open(os.path.join(dec, "decompile-index.json"), encoding="utf-8")) if dec else {"functions": []}
            names = (os.path.basename(l1), sha(l1), "kind list", rul[0]["file"], rul[0]["sha256"])
            upd = {h(CB): False, h(CB + 0x10): True, h(CB + 0x30): False}
            for f in fns:
                bk = os.path.join(dec, "functions_before_refresh", f.get("backup", "-")); ok &= os.path.isfile(bk) and sha(bk) == f["old_sha256"]
                text = open(os.path.join(dec, "functions", f"{f['address']}.c"), encoding="utf-8").read().splitlines()
                limline = [l for l in text if l.startswith("// limitations: ")]
                e = [x for x in idx["functions"] if x["address"] == f["address"]][0]
                ok &= text[0] == "// tools/ghidra/decompile_repaired.py" and len(limline) == 1 and all(s in limline[0] for s in names) and all(s in e["limitations"][0] for s in names)
                ok &= [[x["start"], x["end"]] for x in e["body"]["ranges"]] == f["body_ranges"] and f["index_ranges_updated"] is upd[f["address"]]
                why.append(f"{f['address']} ranges {f['body_ranges']} updated {f['index_ranges_updated']}")
            case("LR5", ok, f"rc {(w or {}).get('rc')}; " + "; ".join(why))
        if want("LR6"):
            T_, O_ = "0x1000", "0x2000"
            src_ = {"lose": [T_, O_], "keep": [T_], "alone": [T_], "other": [O_]}; keep_src = json.dumps(src_)
            got = TM.string_index_update(src_, {T_: {"keep", "gain"}}) if TM else None
            pure = got == {"lose": [O_], "keep": [T_], "other": [O_], "gain": [T_]} and list(got) == ["lose", "keep", "other", "gain"] and json.dumps(src_) == keep_src
            r1, w = write_main(); dec = (w or {}).get("decomp") or ""
            raw = open(os.path.join(dec, "strings_index.json"), encoding="utf-8").read() if dec else "{}"
            si = json.loads(raw); s_ = si.get("strings", {})
            e2e = (w or {}).get("rc") == 0 and s_.get(LR_LITS[CB][0]) == [h(LR_OTHER)] and LR_LITS[CB + 0x10][0] not in s_ and s_.get("lr other only") == [h(LR_OTHER)] \
                and s_.get(HOOK_LIT) == TG and si.get("labels") == LR_LABELS and raw == json.dumps(si)
            case("LR6", pure and e2e, f"pure {pure}; the write: the target's items N, the other function's unchanged, the shared key kept, the lone key removed, "
                                      f"the new key, labels, written as build_string_index.py writes it: {e2e}")
        if want("LR7"):
            b = base(); br = b["res"] or {}
            reh_ok = b["rc"] == 0 and br.get("verdict") == "rehearsal held" and b["before"] == b["after"] and b["project_unchanged"] \
                and br.get("state_before") == br.get("state_after") and len(br.get("functions", [])) == 3 and all(f.get("new_file_sha256") for f in br["functions"])
            r1, w = write_main(); wr = (w or {}).get("res") or {}; rb_ = wr.get("read_back") or {}
            fx = lambda f: (f.get("refresh_reasons"), f.get("body_range_changed"), f.get("flow_metadata_changed"), f.get("literals_equal"))
            fwant = ([R_LIST], False, False, {"old_file_vs_string_index": True, "new_text_vs_old_file": False})
            fb = {k: v for k, v in ((w or {}).get("before") or {}).items() if k.startswith("functions" + os.sep)}
            fa = {k: v for k, v in ((w or {}).get("after") or {}).items() if k.startswith("functions" + os.sep)}
            man = set(fb) == set(fa) and {k for k in fb if fb[k] != fa[k]} == {os.path.join("functions", f"{x}.c") for x in TG}
            wr_ok = (w or {}).get("rc") == 0 and wr.get("verdict") == "written and verified" and all(rb_.get(k) is True for k in RB_KEYS) and wr.get("project_unchanged") is True \
                and wr.get("rehearsal") == {"file": os.path.basename(r1["res_path"] or "-"), "sha256": sha(r1["res_path"]) if r1["res_path"] else None} \
                and all(fx(f) == fwant for f in wr.get("functions", [])) and len(wr.get("functions", [])) == 3 and man
            r_hook = run_list(L("list0"), dec=b["decomp"], write=True, reh=b["res_path"], hook="literal")
            r_ed = run_list(L("list0"), dec=b["decomp"], write=True, reh=edited_reh("text", lambda x: x["functions"][0].__setitem__("new_file_sha256", "0" * 64)))
            rt = run_list(L("list0")); r_touch = run_list(L("list0"), dec=rt["decomp"], write=True, reh=rt["res_path"], hook="touch-project")
            stray = os.path.join(proj, "touched_by_test_hook.txt")
            touched = r_touch["rc"] == 1 and (r_touch["res"] or {}).get("project_unchanged") is False
            if os.path.exists(stray): os.remove(stray)
            mf = {"x.c": "1", "y.c": "2"}
            pure = (TM is not None and TM.manifest_holds(mf, {"x.c": "1", "y.c": "3"}, ["y.c"]) and not TM.manifest_holds(mf, {"x.c": "1", "y.c": "3", "z.c": "4"}, ["y.c"])
                    and not TM.manifest_holds(mf, {"x.c": "0", "y.c": "3"}, ["y.c"]) and not TM.manifest_holds(mf, {"y.c": "3"}, ["y.c"]))
            ok = reh_ok and wr_ok and stopped(r_hook, "STOP") and stopped(r_ed, "(LR7)") and rt["rc"] == 0 and touched and pure
            case("LR7", ok, f"rehearsal {reh_ok}; write on its rehearsal {wr_ok} (read-back {rb_}, manifest {man}); write with the hook literal: rc {r_hook['rc']}; "
                            f"(opus-derived) write on a rehearsal with another text hash: rc {r_ed['rc']}; hook touch-project: rc {r_touch['rc']} ({touched}); manifest function {pure}")
    if want("LR8"):
        dr = [r for r in rows if r["case"].startswith("DR")]
        case("LR8", len(dr) == 11 and all(r["ok"] for r in dr), f"{sum(r['ok'] for r in dr)}/{len(dr)} earlier cases of the tool OK in this run (DR1, DR1', DR2', DR11, DR3-DR8, DR9')")
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "tool": a.tool, "tool_sha256": sha(a.tool), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "only": a.only, "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(LEDGER, f"decompile_repaired_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
