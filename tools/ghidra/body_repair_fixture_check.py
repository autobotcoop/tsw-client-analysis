"""READ_ONLY with respect to the game project (never opened): fixture check of plan_body_repair.py and
commit_body_repair.py against tools/ghidra/body_repair_expected.json (Fable's case tables r57 B1-B12 / D1-D6 and r61 (i)
B8 / B13-B16 / D7 with AMENDMENT 1: B14, B15, D7 replaced, B17 added; superseded rows skipped).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\body_repair_fixture_check.py --work <empty or earlier work folder>
        [--planner <path>] [--committer <path>] [--no-ledger]

One hand-assembled fixture (repair_fixture_build.py), one scenario per case shape at 0x401000 + 0x100 * k; every
scenario's F is `test eax,eax / jne T / ret` with T = base + 0x10. The library-match inputs are synthetic result files
written into the work folder (supplement-2 shape of next_batch\\r57_supp2.json, exception-data shape of
next_batch\\supp3c_ehowner.json r61_i). A STOP case passes only with the case's own reason among the plan's stops
(stricter than the table's "STOP"; opus-derived judgement). Committer cases run on FRESH COPIES of the fixture project.
D2 as written (step (6), AMENDMENT 2 of HISTORY.md line 257): export_function_list.py itself with its fixture options
before and after the commit (E1x), its fixture mark and the refusal by describe_functions.py (E3x). AMENDMENT 3: the
A-1 result files and cases B18-B21, the pure tool cases A3-T1 / A3-T2 (opus-derived). --only export runs the plan
cases and D2 / E1x / E3x (for the exporter mutants). Exit 0 only if every case matches. Writes
C:\\TSW_Analysis\\Ledger\\body_repair_fixture_<UTC>.json."""
import os, sys, json, glob, shutil, hashlib, argparse, datetime, subprocess
GH = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(GH))
EXPECTED = os.path.join(GH, "body_repair_expected.json")
PY = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
LEDGER = r"C:\TSW_Analysis\Ledger"
DESC = r"C:\TSW_Analysis\descriptions"                                  # E1x: a fixture export must not add a file here
PYV = os.path.join(REPO, "tools", ".venv", "Scripts", "python.exe")    # E3x: describe_functions.py runs on tools\.venv
OOB = os.path.join(DESC, "r137_oob_starts_20261115T074214Z.json"); BARL = os.path.join(LEDGER, "r137_known_input_defects.json")
sha =lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
h = lambda v: f"{v:#x}"
X = lambda k: 0x401000 + 0x100 * k
F_HEAD = ["85c0", "750c", "c3"]                     # test eax,eax / jne base+0x10 / ret


def spec():
    s = {"name": "body_repair_fixture", "basis": "Fable's case tables r57 / r61 (i) + AMENDMENT 1 (body_repair_expected.json); layout opus-derived",
         "bytes": [], "disassemble": [], "functions": [], "flow_overrides": {}}

    def f(k, off=0):
        b = X(k) + off
        s["bytes"].append([h(b)] + F_HEAD); s["disassemble"].append([h(b), h(b + 4)])
        s["functions"].append({"entry": h(b), "body": [[h(b), h(b + 4)]], "name": None, "no_return": False})

    def code(at, hexes, dis_to=None):
        s["bytes"].append([h(at)] + hexes)
        n = sum(len(bytes.fromhex(x)) for x in hexes)
        if dis_to is not False: s["disassemble"].append([h(at), h(dis_to if dis_to else at + n - 1)])

    def g(entry, body):
        s["functions"].append({"entry": h(entry), "body": [[h(lo), h(hi)] for lo, hi in body], "name": None, "no_return": False})

    B = X(0); f(0); code(B + 0x10, ["33c0", "c3"])                                     # S1: B1, B8, B13-B17, D
    B = X(1); f(1); code(B + 0x20, ["33c0", "c3"])                                     # S2: B2 (span at +0x20)
    B = X(2); f(2); code(B + 0x10, ["33c0", "90", "c3"]); g(B + 0x13, [[B + 0x13, B + 0x13]])   # S3: B3
    B = X(3); f(3); code(B + 0x10, ["33c0", "c3"], dis_to=False)                       # S4a: B4 no instruction at T
    f(3, 0x40); code(B + 0x50, ["33c0", "90", "c3"], dis_to=B + 0x51)                  # S4b: B4 none behind T
    B = X(4); f(4); code(B + 0x10, ["33c0", "90", "c3"]); code(B + 0x30, ["c3"])       # S5: B5
    g(B + 0x30, [[B + 0x10, B + 0x13], [B + 0x30, B + 0x30]])
    B = X(5); f(5); code(B + 0x10, ["33c0", "90", "c3"]); code(B + 0x30, ["e8ddffffff", "c3"]); g(B + 0x30, [[B + 0x30, B + 0x35]])  # S6: B6
    B = X(6); f(6); code(B + 0x10, ["33c0", "c3"]); code(B + 0x30, ["ebde"]); g(B + 0x30, [[B + 0x30, B + 0x31]])                  # S7: B7
    B = X(7); f(7); code(B + 0x10, ["33c0", "c3"])                                     # S9: B9
    B = X(8); f(8); code(B + 0x10, ["33c0", "c3"]); code(B + 0x13, ["b801000000"], dis_to=False)   # S10: B10
    B = X(9); f(9); code(B + 0x10, ["ebde"])                                           # S11: B11 (jmp base-0x10)
    B = X(10); f(10); code(B + 0x05, ["c3"]); g(B + 0x05, [[B + 0x05, B + 0x05]]); code(B + 0x10, ["33c0", "c3"])  # S12: B12
    # S13 (D8, opus-derived after mutant r57-c-fixup survived): F jumps to the span AND to a second chunk in no body
    # before T (je +2 -> base+8), which is not planned; a body fix-up from F's entry would take both
    B = X(11); s["bytes"].append([h(B), "85c0", "750c", "7402", "c3"]); s["disassemble"].append([h(B), h(B + 6)])
    s["functions"].append({"entry": h(B), "body": [[h(B), h(B + 6)]], "name": None, "no_return": False})
    code(B + 0x08, ["33c0", "c3"]); code(B + 0x10, ["33c0", "c3"])
    code(X(12), ["c3"]); g(X(12), [[X(12), X(12)]])                                    # closing function: every span has a next boundary
    return s


def lib_files(d):
    os.makedirs(d, exist_ok=True)
    fs = [X(k) for k in range(12)] + [X(3) + 0x40]
    same = lambda F: {"region": "fixture", "function": h(F), "ranges": [{"range": [h(F + 0x10), h(F + 0xff)], "class": "EXTENDS_SAME_SYMBOL", "covering_patterns": []}]}
    other = {"region": "fixture", "function": h(X(0)), "ranges": [{"range": [h(X(0) + 0x10), h(X(0) + 0xff)], "class": "MATCH_OTHER_SYMBOL",
             "covering_patterns": [{"va": h(X(0)), "covers_whole_range": True, "owning_symbol": "__catch$fixture$0", "owning_symbol_offset": 16}]}]}
    H, H2 = X(0) + 0x10, X(0) + 0x20
    links = lambda ok=True: [{"link": "stub address loaded only inside the function", "holds": True}, {"link": "FuncInfo loaded only in the stub", "holds": ok}]
    ent = lambda checks, verdict="CONFIRMED", failing=(), lk=True: {"r61_i": [{"function": h(X(0)), "checks": checks, "links": links(lk), "verdict": verdict, "failing_links": list(failing)}]}
    ck = lambda hd, ok=True: {"handler": h(hd), "registered_by_function": ok, "OK": ok}
    files = {
        "supp2_same": {"regions": [same(F) for F in fs]},
        "supp2_nomatch": {"regions": [same(F) for F in fs if F != X(0)] + [{"region": "fixture", "function": h(X(0)), "ranges": [{"range": [h(X(0) + 0x10), h(X(0) + 0xff)], "class": "NO_MATCH", "covering_patterns": []}]}]},
        "supp2_norecord": {"regions": [same(F) for F in fs if F != X(0)]},
        "supp2_other": {"regions": [same(F) for F in fs if F != X(0)] + [other]},
        "eh_ok": ent([ck(H)]), "eh_two": ent([ck(H2), ck(H)]),   # H second: "only the first check compared" must fail B17
        "eh_noentry": {"r61_i": [{"function": h(X(7)), "checks": [ck(H)], "links": links(), "verdict": "CONFIRMED", "failing_links": []}]},
        "eh_notconfirmed": ent([ck(H)], verdict="NOT_CONFIRMED", failing=["registered by another function"]),
        "eh_falselink": ent([ck(H)], lk=False),
        "eh_checknotok": ent([ck(H, ok=False)]),
        "eh_otherhandler": ent([ck(H2)]),
    }
    out = {}
    for n, c in files.items():
        p = os.path.join(d, n + ".json"); json.dump(c, open(p, "w"), indent=1); out[n] = p
    # AMENDMENT 3 (B18-B21): A-1 results in the format of next_batch\addA1_ehcall.json, one per exception-data file
    # (its `inputs` name that file's hash; opus-derived layout), and the five B20 variants on eh_ok
    tgt = h(X(12))
    nxt = lambda F, direct=True, t=tgt: {"function": h(F), "next_instruction": {"address": h(F + 2), "direct_call": direct, "target": t,
                                                                              "target_function": {"entry": t, "name": "fixture_target", "source": "USER_DEFINED"}}}
    a1 = lambda eh, ents=None, verdict="PASS": {"inputs": {os.path.basename(out[eh]): sha(out[eh])}, "functions": ents or [nxt(X(0))], "verdict": verdict}
    a1s = {f"a1_{eh}": a1(eh) for eh in [n for n in files if n.startswith("eh_")]}
    a1s.update({
        "a1_otherinputs": {"inputs": {os.path.basename(out["eh_two"]): sha(out["eh_two"])}, "functions": [nxt(X(0))], "verdict": "PASS"},
        "a1_noentry": a1("eh_ok", [nxt(X(7))]), "a1_nodirect": a1("eh_ok", [nxt(X(0), direct=False)]),
        "a1_notpass": a1("eh_ok", verdict="FAIL"), "a1_targetsdiffer": a1("eh_ok", [nxt(X(0)), nxt(X(7), t=h(X(10)))])})
    for n, c in a1s.items():
        p = os.path.join(d, n + ".json"); json.dump(c, open(p, "w"), indent=1); out[n] = p
    return out


# case -> (scenario F, span T, supp2 file, eh file or None, expected stop prefix or None for actionable, sha override)
# AMENDMENT 3: a MATCH_OTHER_SYMBOL case gets the A-1 result that names its exception-data file (A1 below), so that
# B13-B17 keep their own outcome and reason; B18-B21 are added
A1 = {"B13": "a1_eh_ok", "B14a": "a1_eh_noentry", "B14b": "a1_eh_notconfirmed", "B14c": "a1_eh_falselink", "B14d": "a1_eh_checknotok",
      "B15": "a1_eh_otherhandler", "B17": "a1_eh_two", "B19": "a1_eh_ok", "B20a": "a1_otherinputs", "B20b": "a1_noentry",
      "B20c": "a1_nodirect", "B20d": "a1_notpass", "B20e": "a1_targetsdiffer"}


def plan_runs():
    T = lambda k, off=0x10: X(k) + off
    return {
        "B18": (X(0), T(0), "supp2_other", "eh_ok", "B18"), "B19": (X(0), T(0), "supp2_other", "eh_ok", None),
        "B20a": (X(0), T(0), "supp2_other", "eh_ok", "B20"), "B20b": (X(0), T(0), "supp2_other", "eh_ok", "B20"),
        "B20c": (X(0), T(0), "supp2_other", "eh_ok", "B20"), "B20d": (X(0), T(0), "supp2_other", "eh_ok", "B20"),
        "B20e": (X(0), T(0), "supp2_other", "eh_ok", "B20"), "B21": (X(0), T(0), "supp2_same", None, None),
        "B1": (X(0), T(0), "supp2_same", None, None), "B2": (X(1), T(1, 0x20), "supp2_same", None, "B2"),
        "B3": (X(2), T(2), "supp2_same", None, "B3"), "B4a": (X(3), T(3), "supp2_same", None, "B4"),
        "B4b": (X(3) + 0x40, X(3) + 0x50, "supp2_same", None, "B4"), "B5": (X(4), T(4), "supp2_same", None, "B5"),
        "B6": (X(5), T(5), "supp2_same", None, "B6"), "B7": (X(6), T(6), "supp2_same", None, "B7"),
        "B8a": (X(0), T(0), "supp2_nomatch", None, "B8"), "B8b": (X(0), T(0), "supp2_norecord", None, "B8"),
        "B8c": (X(0), T(0), "supp2_other", None, "B8"),
        "B9": (X(7), T(7), "supp2_same", None, None), "B10": (X(8), T(8), "supp2_same", None, "S-a"),
        "B11": (X(9), T(9), "supp2_same", None, "B11"), "B12": (X(10), T(10), "supp2_same", None, None),
        "B13": (X(0), T(0), "supp2_other", "eh_ok", None),
        "B14a": (X(0), T(0), "supp2_other", "eh_noentry", "B14"), "B14b": (X(0), T(0), "supp2_other", "eh_notconfirmed", "B14"),
        "B14c": (X(0), T(0), "supp2_other", "eh_falselink", "B14"), "B14d": (X(0), T(0), "supp2_other", "eh_checknotok", "B14"),
        "B15": (X(0), T(0), "supp2_other", "eh_otherhandler", "B15"), "B17": (X(0), T(0), "supp2_other", "eh_two", None),
        "D8plan": (X(11), T(11), "supp2_same", None, None),                           # opus-derived: plan for D8
    }


_started = []


def ghidra():
    import pyghidra
    if not _started: pyghidra.start(install_dir=GHIDRA); _started.append(1)
    from ghidra.base.project import GhidraProject
    return GhidraProject


def alter(project_dir, fn):
    GP = ghidra(); proj = GP.openProject(project_dir, "repair_fixture", False)
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), False)
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda v: sp.getAddress(v)
        tx = prog.startTransaction("fixture alteration")
        try: fn(prog, A, prog.getFunctionManager(), prog.getListing())
        finally: prog.endTransaction(tx, True)
        proj.save(prog); proj.close(prog)
    finally:
        proj.close()


def function_list(project_dir):
    """the fields export_function_list.py writes, read read-only from a fixture project"""
    GP = ghidra(); proj = GP.openProject(project_dir, "repair_fixture", True)
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
        out = {}
        for g in prog.getFunctionManager().getFunctions(True):
            out[g.getEntryPoint().getOffset()] = {"source": str(g.getSymbol().getSource()), "thunk": bool(g.isThunk()), "external": bool(g.isExternal()),
                                                  "body": [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in g.getBody().getAddressRanges()]}
        proj.close(prog); return out
    finally:
        proj.close()


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True)
    ap.add_argument("--planner", default=os.path.join(GH, "plan_body_repair.py")); ap.add_argument("--committer", default=os.path.join(GH, "commit_body_repair.py"))
    ap.add_argument("--exporter", default=os.path.join(GH, "export_function_list.py"))
    ap.add_argument("--no-ledger", action="store_true"); ap.add_argument("--only", choices=("plans", "export", "all"), default="all")
    ap.add_argument("--default-folder", default=DESC, help="CL1 (step 7b): the exporter's default folder E1x watches; a mutant run that plants a write to the default folder passes a temporary one")
    a = ap.parse_args()
    exp = {c["id"]: c for c in json.load(open(EXPECTED, encoding="utf-8"))["cases"] if not c.get("superseded_by")}
    fx = os.path.join(a.work, "fixture")
    if not os.path.isdir(os.path.join(fx, "project")):
        os.makedirs(a.work, exist_ok=True)
        sp = os.path.join(a.work, "body_repair_fixture_spec.json"); json.dump(spec(), open(sp, "w"), indent=1)
        r = subprocess.run([PY, "-I", os.path.join(GH, "repair_fixture_build.py"), "--spec", sp, "--work", fx], capture_output=True, text=True)
        if r.returncode: print(r.stdout[-2000:], r.stderr[-2000:]); raise SystemExit("fixture build failed")
    man = json.load(open(os.path.join(fx, "manifest.json"), encoding="utf-8"))
    lib = lib_files(os.path.join(a.work, "lib"))
    rows, allok, plans = [], True, {}

    def plan(tag, F, T, s2, eh, s2sha=None, ehsha=None, a1=None, a1sha=None):
        d = os.path.join(a.work, "plans", tag)
        if os.path.isdir(d): shutil.rmtree(d)
        args = [PY, "-I", a.planner, "--function", h(F), "--span", h(T), "--supp2", lib[s2], "--supp2-sha256", s2sha or sha(lib[s2]),
                "--project", os.path.join(fx, "project"), "--project-name", "repair_fixture", "--out-dir", d]
        if eh: args += ["--ehcontrol", lib[eh], "--ehcontrol-sha256", ehsha or sha(lib[eh])]
        if a1: args += ["--a1", lib[a1], "--a1-sha256", a1sha or sha(lib[a1])]
        r = subprocess.run(args, capture_output=True, text=True)
        pf = sorted(glob.glob(os.path.join(d, "body_repair_plan_*.json")))
        return {"rc": r.returncode, "out": (r.stdout + r.stderr)[-900:], "plan_file": pf[-1] if pf else None,
                "plan": json.load(open(pf[-1], encoding="utf-8")) if pf else None}

    def record(case, ok, detail, runs):
        nonlocal allok
        allok &= bool(ok); base = case[:-1] if case[-1] in "abcde" and case[:-1] in exp else case
        e = exp.get(base, {"basis": "opus-derived", "expected": None})
        rows.append({"case": case, "table_case": base, "basis": e["basis"], "expected": e["expected"], "ok": bool(ok), "detail": detail, "runs": runs})
        print(("OK  " if ok else "FAIL"), case, "-", detail[:150])

    for case, (F, T, s2, eh, stop) in plan_runs().items():
        r = plan(case, F, T, s2, eh, a1=A1.get(case)); plans[case] = r; p = r["plan"]
        if p is None: record(case, False, "no plan: " + r["out"][-200:], [r]); continue
        if stop:
            ok = r["rc"] == 3 and p["action"] == "STOP" and not p["add_ranges"] and any(x.startswith(stop) for x in p["stops"])
            if case == "B14c": ok &= any("not holding ['FuncInfo loaded only in the stub']" in x for x in p["stops"])
            record(case, ok, f"rc {r['rc']} action {p['action']} stops {p['stops']}", [{"rc": r["rc"], "plan_file": r["plan_file"]}]); continue
        five = [p["checks"].get(k) for k in ("B2_span_begins_at_direct_jump_target", "B3_span_ends_before_next_boundary",
                                              "B4_decodable_and_decoders_agree", "B5_overlaps_no_body", "B6_no_entry_or_call_target_in_span")]
        ok = r["rc"] == 0 and p["action"] == "ADD_BODY_RANGE" and not p["stops"] and all(five) and p["checks"].get("B8_library_match_control")
        ok &= p["add_ranges"] == [[h(T), h(T + 2)]]                                    # [T, end of the last instruction]
        if case == "B9": ok &= p["padding_left_outside"] == [[h(T + 3), h(X(7) + 0xff)]]
        if case == "B12":
            mer = sorted([[int(x, 16), int(y, 16)] for x, y in p["old_body"] + p["add_ranges"]]); ok &= len(mer) == 2 and mer[0][1] + 1 < mer[1][0]
        if case in ("B13", "B17", "B19"):
            lm = p["library_match"]; ok &= bool(lm.get("supp2_sha256")) and bool(lm.get("ehcontrol_sha256")) and lm.get("H") == h(T) and "exception-data" in lm.get("control", "")
        if case == "B19":   # the three result hashes, the call target's entry and its name source
            lm = p["library_match"]
            ok &= lm.get("supp2_sha256") == sha(lib[s2]) and lm.get("ehcontrol_sha256") == sha(lib[eh]) and lm.get("a1_sha256") == sha(lib[A1[case]]) \
                and lm.get("a1_call_target") == {"entry": h(X(12)), "name_source": "USER_DEFINED"}
        if case == "B21": ok &= p["library_match"].get("a1") is None and p["library_match"].get("class") == "EXTENDS_SAME_SYMBOL"
        record(case, ok, f"rc {r['rc']} action {p['action']} add {p['add_ranges']} padding {p['padding_left_outside']} lib {p['library_match'].get('control')}",
               [{"rc": r["rc"], "plan_file": r["plan_file"]}])
    # B16 (opus-derived): a result file whose SHA-256 is not the pinned one -> refused (no plan)
    b16 = [plan("B16_supp2", X(0), X(0) + 0x10, "supp2_same", None, s2sha="0" * 64),
           plan("B16_eh", X(0), X(0) + 0x10, "supp2_other", "eh_ok", ehsha="0" * 64)]
    record("B16", all(r["rc"] == 2 and r["plan"] is None for r in b16), " | ".join(r["out"].strip().splitlines()[-1][:90] for r in b16),
           [{"rc": r["rc"]} for r in b16])
    # B19, the refusal half: the A-1 result with another hash than the pinned one -> refused (no plan), as B16
    b19r = plan("B19_refused", X(0), X(0) + 0x10, "supp2_other", "eh_ok", a1="a1_eh_ok", a1sha="0" * 64)
    record("B19b", b19r["rc"] == 2 and b19r["plan"] is None and "(B19)" in b19r["out"], b19r["out"].strip().splitlines()[-1][:120], [{"rc": b19r["rc"]}])
    # A3-T1 / A3-T2 (opus-derived pure tool cases): the plan records the planner's own SHA-256; checks hold a key for B11
    p1 = plans["B1"]["plan"] or {}; p11 = plans["B11"]["plan"] or {}
    record("A3-T1", p1.get("planner_sha256") == sha(a.planner), f"planner_sha256 {str(p1.get('planner_sha256'))[:8]}", [])
    record("A3-T2", p1.get("checks", {}).get("B11_flows_out_only_to_span_body_or_entry") is True
           and p11.get("checks", {}).get("B11_flows_out_only_to_span_body_or_entry") is False, "B11 key true on B1, false on B11", [])
    if a.only in ("all", "export"):
        def run(tag, plan_file, *, commit=False, hook=None, before=None, snap_from=None, plan_sha=None):
            d = os.path.join(a.work, "runs", tag)
            if os.path.isdir(d): shutil.rmtree(d)
            shutil.copytree(os.path.join(fx, "project"), os.path.join(d, "project"))
            if before: alter(os.path.join(d, "project"), before)
            shutil.copytree(snap_from or os.path.join(d, "project"), os.path.join(d, "snapshot"))
            args = [PY, "-I", a.committer, "--plan", plan_file, "--plan-sha256", plan_sha or sha(plan_file), "--baseline-sha256", man["exe_sha256"],
                    "--snapshot", os.path.join(d, "snapshot"), "--project", os.path.join(d, "project"), "--project-name", "repair_fixture",
                    "--log-dir", os.path.join(d, "log")]
            if commit: args.append("--commit")
            if hook: args += ["--test-hook", hook]
            r = subprocess.run(args, capture_output=True, text=True)
            logs = sorted(glob.glob(os.path.join(d, "log", "body_repair_log_*.json")))
            return {"tag": tag, "rc": r.returncode, "out": (r.stdout + r.stderr)[-600:], "log": json.load(open(logs[-1], encoding="utf-8")) if logs else None,
                    "project": os.path.join(d, "project")}
        refused = lambda r: r["rc"] == 2 and r["log"] is None
        clean = lambda r: r["rc"] == 0 and r["log"]["checks_inside_checkpoint"].get("all") and not r["log"]["saved"] and r["log"]["project_unchanged"]
        brief = lambda rs: [{"tag": r["tag"], "rc": r["rc"], "last": (r["out"].strip().splitlines() or [""])[-1][:160], "log": r["log"]} for r in rs]
        pf = lambda c: plans[c]["plan_file"]
        if a.only == "all":
            d1 = [run("D1_B1", pf("B1")), run("D1_B12", pf("B12"))]
            record("D1", all(clean(r) and r["log"]["checks_inside_checkpoint"]["F_body_is_old_plus_planned"] for r in d1), "; ".join(r["out"].strip().splitlines()[0][:110] for r in d1), brief(d1))
        # D2 as written (AMENDMENT 2): export_function_list.py itself, with the fixture options, before and after the
        # commit on a fixture copy (E1x); the list's fixture mark and hash, and describe_functions.py refusing it (E3x)
        F0, T0 = X(0), X(0) + 0x10
        desc_before = sorted(os.listdir(a.default_folder))
        def export(tag, project):
            od = os.path.join(a.work, "exports", tag)
            if os.path.isdir(od): shutil.rmtree(od)
            r = subprocess.run([PY, "-I", a.exporter, "--project", project, "--project-name", "repair_fixture", "--out-dir", od], capture_output=True, text=True)
            fl = sorted(glob.glob(os.path.join(od, "function_list_*.json")))
            return r.returncode, (fl[-1] if fl else None), (r.stdout + r.stderr).strip().splitlines()[-1:]
        e_before = export("before", os.path.join(fx, "project"))
        d2 = run("D2", pf("B1"), commit=True)
        e_after = export("after", d2["project"]) if d2["log"] else (1, None, ["no commit"])
        desc_after = sorted(os.listdir(a.default_folder))
        L = lambda p: json.load(open(p, encoding="utf-8")) if p else {"functions": []}
        lb, la = L(e_before[1]), L(e_after[1])
        ib = {x["entry"]: x for x in lb["functions"]}; ia = {x["entry"]: x for x in la["functions"]}
        diff = sorted(k for k in set(ib) | set(ia) if ib.get(k) != ia.get(k))
        fa, fb = ia.get(h(F0), {}), ib.get(h(F0), {})
        body_ok = fa.get("body") == [[h(F0), h(F0 + 4)], [h(T0), h(T0 + 2)]] and fb.get("body") == [[h(F0), h(F0 + 4)]]
        flags_ok = {k: v for k, v in fa.items() if k != "body"} == {k: v for k, v in fb.items() if k != "body"}
        ok = d2["rc"] == 0 and d2["log"]["saved"] and (d2["log"]["reopen_verification"] or {}).get("all") and e_before[0] == 0 and e_after[0] == 0 \
            and diff == [h(F0)] and body_ok and flags_ok
        record("D2", ok, f"saved {d2['log'] and d2['log']['saved']}; export_function_list.py differences {diff}; F body {fa.get('body')}", brief([d2]))
        ok = e_before[0] == 0 and e_after[0] == 0 and len(lb["functions"]) == len(la["functions"]) and diff == [h(F0)] and body_ok and flags_ok \
            and desc_before == desc_after and all(os.path.dirname(p) != a.default_folder for p in (e_before[1], e_after[1]) if p)
        record("E1x", ok, f"rc {e_before[0]}/{e_after[0]}; functions {len(lb['functions'])}/{len(la['functions'])}; differences {diff}; "
               f"descriptions folder unchanged {desc_before == desc_after}", [{"before": e_before[1], "after": e_after[1]}])
        # E3x: the mark and the hash; then describe_functions.py given the list (run with its output folder redirected,
        # through r137_bar_x_test.py --child, so the descriptions folder gets no failure record) must stop
        mark_ok = lb.get("fixture_project") == os.path.abspath(os.path.join(fx, "project")) and lb.get("exe_sha256") == man["exe_sha256"]
        st = os.path.join(a.work, "e3x_stage"); eo = os.path.join(a.work, "e3x_out")
        for p in (st, eo):
            if os.path.isdir(p): shutil.rmtree(p)
        os.makedirs(st); os.makedirs(eo); shutil.copy(os.path.join(GH, "describe_functions.py"), st)
        r3 = subprocess.run([PYV, "-I", os.path.join(GH, "tests", "r137_bar_x_test.py"), "--child", st, eo, "--",
                             "--function-list", e_before[1] or "missing", "--oob-starts", OOB, "--bar-list", BARL], capture_output=True, text=True)
        fails = sorted(glob.glob(os.path.join(eo, "*.FAILED.json")))
        why = json.load(open(fails[-1], encoding="utf-8")).get("exception_message", "") if fails else ""
        stopped = r3.returncode != 0 and not glob.glob(os.path.join(eo, "*.jsonl")) and "SCHEMA_MISMATCH" in why
        record("E3x", mark_ok and stopped, f"fixture_project and exe_sha256 as required: {mark_ok}; describe_functions.py rc {r3.returncode}: {why[:110]}",
               [{"failure_record": fails[-1] if fails else None}])
        if a.only == "all":
            d3 = [run(f"D3_{c}", pf(c)) for c in ("B2", "B3", "B4a", "B4b", "B5", "B6", "B7", "B8a", "B8b", "B8c", "B10", "B11")]
            record("D3", all(refused(r) and "(D3)" in r["out"] for r in d3), f"{sum(refused(r) for r in d3)} / {len(d3)} STOP plans refused", brief(d3))
            from_create = lambda prog, A, fm, l: fm.createFunction(None, A(T0), __import__("ghidra.program.model.address", fromlist=["AddressSet"]).AddressSet(A(T0), A(T0 + 2)),
                                                                  __import__("ghidra.program.model.symbol", fromlist=["SourceType"]).SourceType.DEFAULT)
            d4 = run("D4", pf("B1"), before=from_create)
            record("D4", refused(d4) and "(D4)" in d4["out"], d4["out"].strip().splitlines()[-1][:150], brief([d4]))
            d5 = [run(f"D5_{hk}", pf("B1"), commit=True, hook=hk) for hk in ("body", "create", "delete", "flag")]
            bad = lambda r: r["rc"] == 1 and r["log"] and r["log"]["failure"] and not r["log"]["saved"] and r["log"]["project_unchanged"]
            record("D5", all(bad(r) for r in d5), "; ".join(f"{r['tag']}: rc {r['rc']} {((r['log'] or {}).get('failure') or 'no failure')[:70]}" for r in d5), brief(d5))
            d6 = [run("D6_hash", pf("B1"), plan_sha="0" * 64), run("D6_snapshot", pf("B1"), snap_from=os.path.join(a.work, "runs", "D4", "project"))]
            record("D6", all(refused(r) and "(D6)" in r["out"] for r in d6), " | ".join(r["out"].strip().splitlines()[-1][:90] for r in d6), brief(d6))
            d7 = [run("D7_B13", pf("B13")), run("D7_B17", pf("B17"))]
            record("D7", all(clean(r) and r["log"]["checks_inside_checkpoint"]["F_body_is_old_plus_planned"] for r in d7), "; ".join(r["out"].strip().splitlines()[0][:110] for r in d7), brief(d7))
            # D8 (opus-derived, after mutant r57-c-fixup survived): F has a second unowned jump target that is not planned;
            # the rehearsal adds exactly the planned span (the second chunk stays outside F)
            d8 = run("D8", pf("D8plan"))
            record("D8", clean(d8) and d8["log"]["checks_inside_checkpoint"]["F_body_is_old_plus_planned"], d8["out"].strip().splitlines()[0][:150], brief([d8]))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "planner": a.planner, "planner_sha256": sha(a.planner), "committer": a.committer, "committer_sha256": sha(a.committer),
           "expected_sha256": sha(EXPECTED), "fixture_exe_sha256": man["exe_sha256"], "fixture_spec_sha256": man["spec_sha256"],
           "builder_sha256": man["builder_sha256"], "lib_files": {n: sha(p) for n, p in lib.items()}, "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        out = os.path.join(LEDGER, f"body_repair_fixture_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1); print("ledger:", out)
    print(f"{res['passed']} / {res['total']} OK")
    sys.exit(0 if allok else 1)


if __name__ == "__main__":
    main()
