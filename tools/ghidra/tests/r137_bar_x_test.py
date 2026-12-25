"""READ_ONLY with respect to the game project (never opened) and the descriptions folder (nothing is written there):
cases X2, X3, X4, X8, X9 of AMENDMENT X-1 (HISTORY.md line 257, "Step 6 READ; paper on carrying out the bar WRITTEN";
expected file tools/ghidra/bar_expected.json; rule = ruling 1dcf9c71 lines 45, 95). Step (6) of HISTORY.md line 970.

The comparison is between two runs on one fixture function list with the same inputs: the pre-change tool
(describe_functions.py SHA-256 prefix 7252d7c8, restored from git commit 67f7196 into
next_batch\\describe_functions_pre_change_7252d7c8.py and checked by its hash) and the changed tool (the file on disk,
or --new-module for a mutant), every other module as on disk. Each tool runs from its own staging folder holding copies
of every tools\\ghidra\\*.py (the tool's own file replaced), with the module constant OUT pointed at the staging folder,
so the descriptions folder gets no file.

Fixture function list (Opus's construction, stated, `opus-derived`): from the function list a17c927f every external
function, every USER_DEFINED function (the tool stops unless they equal the formal names; the mark is
set from today's formal names), the seven bar-list entries
E1-E7 and, for each Ei, the next --per-entry unnamed non-external functions with a body by address. The fixture
out-of-body start file is the game's file c9bf1def with the same starts and its function_list_sha256 recomputed for
the fixture bodies (desc_flow.function_list_sha256); both runs get the identical file. The pre-change run's review
sample must hold at least one barred function, else the test stops ("no such list": back to Fable).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_bar_x_test.py [--new-module <path>] [--reuse-old <dir>]
        [--per-entry 3] [--no-ledger]

Writes C:\\TSW_Analysis\\Ledger\\bar_x_fixture_<UTC>.json (cases, every input hash, the fixture list's hashes, the
work folder) unless --no-ledger; exit 1 on any failing case, 3 when the fixture cannot be built as described.
The work folder C:\\TSW_Analysis\\next_batch\\x_fixture_<UTC> holds game-derived files (local only)."""
import os, sys, json, glob, shutil, hashlib, argparse, datetime, subprocess, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(GH))
PY = os.path.join(REPO, "tools", ".venv", "Scripts", "python.exe")
MEMWATCH = os.path.join(GH, "memwatch.py")
NB = r"C:\TSW_Analysis\next_batch"
OLD = os.path.join(NB, "describe_functions_pre_change_7252d7c8.py"); OLD_SHA = "7252d7c8"
FL = r"C:\TSW_Analysis\descriptions\function_list_20261115T074120Z.json"; FL_SHA = "a17c927f"
OOB = r"C:\TSW_Analysis\descriptions\r137_oob_starts_20261115T074214Z.json"; OOB_SHA = "c9bf1def"
BAR = r"C:\TSW_Analysis\Ledger\r137_known_input_defects.json"; BAR_SHA = "37a5b41e"
EXPECTED = os.path.join(GH, "bar_expected.json")
SKIP = ("tool_sha256", "review_sample", "review_sample_member")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def child(stage, out, args):
    """Run one tool from its staging folder with OUT redirected (called in a subprocess under memwatch)."""
    # the staging folder holds only the tool's file; every other module is imported from tools\ghidra itself (the
    # modules find the game files from their own location), and the tool's module folder GH is set back to tools\ghidra
    sys.path.insert(0, GH)
    spec = importlib.util.spec_from_file_location("describe_functions", os.path.join(stage, "describe_functions.py"))
    D = importlib.util.module_from_spec(spec); sys.modules["describe_functions"] = D; spec.loader.exec_module(D)
    D.OUT = out; D.GH = GH
    sys.argv = ["describe_functions.py"] + args
    D.run()


def stage_tool(folder, tool_src):
    os.makedirs(folder)
    shutil.copy(tool_src, os.path.join(folder, "describe_functions.py"))
    return folder


def run_tool(label, stage, out, args):
    os.makedirs(out, exist_ok=True)
    cmd = [PY, "-I", MEMWATCH, "--limit-gb", "20", "--label", label, "--", PY, "-I", os.path.abspath(__file__), "--child", stage, out, "--"] + args
    r = subprocess.run(cmd, capture_output=True, text=True)
    tail = (r.stdout + r.stderr).strip().splitlines()[-6:]
    metas = sorted(glob.glob(os.path.join(out, "descriptions_*.meta.json")))
    ml = [l for l in r.stdout.splitlines() if "memwatch_" in l]
    return r.returncode, (metas[-1] if metas else None), tail, ml


def load_export(meta_path):
    m = json.load(open(meta_path, encoding="utf-8"))
    d = os.path.dirname(meta_path)
    recs = [json.loads(l) for l in open(os.path.join(d, m["export"]), encoding="utf-8")]
    return m, recs, os.path.join(d, m["summaries"])


def build_fixture(work, per_entry):
    fl = json.load(open(FL, encoding="utf-8"))
    bar = json.load(open(BAR, encoding="utf-8"))
    E = sorted(int(e["function_entry"], 16) for e in bar["entries"])
    funcs = fl["functions"]
    # the exporter compares USER_DEFINED with today's formal names, and the list is of
    # 2026-11-15: the fixture takes the mark from the names, so it does not go stale (item 417)
    sys.path.insert(0, GH); import sop_gates
    named = set(sop_gates._formal_names(sop_gates.context()))
    for x in funcs:
        marked = x["source"] == "USER_DEFINED"
        if not x["external"] and (int(x["entry"], 16) in named) != marked:
            x["source"] = "DEFAULT" if marked else "USER_DEFINED"
    unnamed = sorted(int(x["entry"], 16) for x in funcs if not x["external"] and x["body"] and x["source"] != "USER_DEFINED")
    keep = set(E)
    for e in E:
        nxt = [f for f in unnamed if f > e and f not in E][:per_entry]
        keep |= set(nxt)
    sel = [x for x in funcs if x["external"] or x["source"] == "USER_DEFINED" or int(x["entry"], 16) in keep]
    out = dict(fl); out["functions"] = sel
    out["fixture_note"] = f"r137_bar_x_test.py: part of {os.path.basename(FL)} ({FL_SHA}): externals, USER_DEFINED, E1-E7 and {per_entry} next unnamed per entry"
    flp = os.path.join(work, "function_list_fixture.json")
    json.dump(out, open(flp, "w", encoding="utf-8", newline="\n"))
    sys.path.insert(0, GH); import desc_flow as F
    body = {int(x["entry"], 16): [(int(s, 16), int(e_, 16)) for s, e_ in x["body"]] for x in sel if not x["external"] and x["body"]}
    oob = json.load(open(OOB, encoding="utf-8")); oob["function_list_sha256"] = F.function_list_sha256(body)
    oob["fixture_note"] = f"r137_bar_x_test.py: {os.path.basename(OOB)} ({OOB_SHA}) with function_list_sha256 recomputed for the fixture bodies"
    oobp = os.path.join(work, "oob_starts_fixture.json")
    json.dump(oob, open(oobp, "w", encoding="utf-8", newline="\n"))
    return flp, oobp, E, sorted(keep - set(E)), len(sel)


def strip(r): return {k: v for k, v in r.items() if k not in SKIP}


def main():
    if "--child" in sys.argv:
        i = sys.argv.index("--child"); j = sys.argv.index("--")
        return child(sys.argv[i + 1], sys.argv[i + 2], sys.argv[j + 1:])
    ap = argparse.ArgumentParser()
    ap.add_argument("--new-module", default=os.path.join(GH, "describe_functions.py"))
    ap.add_argument("--reuse-old", help="work folder of an earlier run: its fixture and pre-change export are reused")
    ap.add_argument("--per-entry", type=int, default=3); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    for p, want in ((OLD, OLD_SHA), (FL, FL_SHA), (OOB, OOB_SHA), (BAR, BAR_SHA)):
        if not sha(p).startswith(want): raise SystemExit(f"[STOP] {p}: SHA-256 is not {want}...")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail, flush=True)
    if a.reuse_old:
        work = a.reuse_old; fx = json.load(open(os.path.join(work, "fixture.json"), encoding="utf-8"))
        flp, oobp = fx["function_list"], fx["oob_starts"]
    else:
        work = os.path.join(NB, f"x_fixture_{stamp}"); os.makedirs(work)
        flp, oobp, E, extra, n = build_fixture(work, a.per_entry)
        fx = {"function_list": flp, "function_list_sha256_file": sha(flp), "oob_starts": oobp, "oob_starts_sha256": sha(oobp),
              "bar_entries": [hex(e) for e in E], "unnamed_added": [hex(e) for e in extra], "functions": n, "per_entry": a.per_entry}
        stA = stage_tool(os.path.join(work, "stage_old"), OLD)
        rc, m, tail, ml = run_tool("x_fixture_pre_change", stA, os.path.join(work, "out_old"), ["--function-list", flp, "--oob-starts", oobp])
        fx.update(old_rc=rc, old_meta=m, old_memwatch=ml)
        json.dump(fx, open(os.path.join(work, "fixture.json"), "w"), indent=1)
        if rc or not m: raise SystemExit(f"[STOP] pre-change run failed (rc {rc}): {tail}")
    old_meta, old_recs, old_summ = load_export(fx["old_meta"])
    bar_addrs = {int(x, 16) for x in fx["bar_entries"]}
    in_sample = sorted(set(int(x, 16) for x in old_meta["review_sample_members"]) & bar_addrs)
    if not in_sample:
        print(f"[STOP] the pre-change run's review sample holds no barred function (work {work}): back to Fable or another --per-entry")
        sys.exit(3)
    stB = os.path.join(work, f"stage_new_{stamp}")
    stage_tool(stB, a.new_module)
    rc, m, tail, ml = run_tool("x_fixture_changed", stB, os.path.join(work, f"out_new_{stamp}"),
                               ["--function-list", flp, "--oob-starts", oobp, "--bar-list", BAR])
    if rc or not m:
        case("RUN", False, f"changed tool run failed (rc {rc}): {tail}")
        new_meta = None
    else:
        new_meta, new_recs, new_summ = load_export(m)
    if new_meta:
        new_sha, old_sha = sha(os.path.join(stB, "describe_functions.py")), sha(OLD)
        oi = {r["function"]: r for r in old_recs}; ni = {r["function"]: r for r in new_recs}
        same_date = old_meta["generated"] == new_meta["generated"]
        case("generated", same_date, f"pre-change {old_meta['generated']}, changed {new_meta['generated']} (two dates: rerun)")
        # X2
        ok2, det = True, []
        for b in sorted(bar_addrs):
            k = f"{b:#x}"; k = next((x for x in ni if int(x, 16) == b), None)
            o = next((x for x in oi if int(x, 16) == b), None)
            if k is None or o is None: ok2 = False; det.append(f"{b:#x} missing ({'new' if k is None else 'old'})"); continue
            nr, orr = ni[k], oi[o]
            ok = strip(nr) == strip(orr) and nr.get("tool_sha256") == new_sha and orr.get("tool_sha256") == old_sha \
                and nr.get("review_sample") == new_meta["review_sample"] and orr.get("review_sample") == old_meta["review_sample"] \
                and "review_sample_member" not in nr
            if not ok: ok2 = False; det.append(f"{b:#x} differs")
        case("X2", ok2, "; ".join(det) or f"{len(bar_addrs)} barred records equal field by field (3 fields excepted), hashes and ids as required; {len(in_sample)} barred in the pre-change sample, none flagged in the changed export")
        # X3
        order_ok = [r["function"] for r in new_recs] == [r["function"] for r in old_recs]
        diff = [f for f in oi if f in ni and int(f, 16) not in bar_addrs and (strip(oi[f]) != strip(ni[f]) or oi[f].get("review_sample") != old_meta["review_sample"] or ni[f].get("review_sample") != new_meta["review_sample"])]
        summ_same = open(old_summ, "rb").read() == open(new_summ, "rb").read()
        case("X3", order_ok and not diff and summ_same, f"same functions in the same order: {order_ok}; other records differing: {len(diff)}; summaries byte-identical: {summ_same}")
        # X4
        bl = new_meta.get("barred") or {}
        ents = bl.get("entries") or []
        man = new_meta.get("manifest") or {}
        ok4 = bl.get("sha256") == sha(BAR) and bl.get("file") is not None and len(ents) == len(bar_addrs) \
            and all(e.get("input_status") and e.get("reason") for e in ents) and man.get("bar_list_sha256") == sha(BAR) \
            and new_meta["coverage"]["records"] == old_meta["coverage"]["records"] \
            and new_meta["coverage"]["unnamed_functions"] == old_meta["coverage"]["unnamed_functions"]
        case("X4", ok4, f"barred block {len(ents)} entries, hash {str(bl.get('sha256'))[:8]}; manifest hash {str(man.get('bar_list_sha256'))[:8]}; records {new_meta['coverage']['records']}/{old_meta['coverage']['records']}, unnamed {new_meta['coverage']['unnamed_functions']}/{old_meta['coverage']['unnamed_functions']}")
        # X8 / X9 through the changed tool's own review_pick
        spec = importlib.util.spec_from_file_location("df_new_x", os.path.join(stB, "describe_functions.py")); sys.path.insert(0, GH)
        D = importlib.util.module_from_spec(spec); spec.loader.exec_module(D)
        I = old_meta["review_sample"]; sample = 30
        fn = lambda p: [r["function"] for r in p]
        p_bar = fn(D.review_pick(new_recs, I, sample, frozenset(bar_addrs)))
        p_del = fn(D.review_pick([r for r in new_recs if int(r["function"], 16) not in bar_addrs], I, sample, frozenset()))
        kinds_ok = True
        for kind in D.REVIEW_KINDS:
            kr = [r for r in new_recs if r.get("lead") == kind]
            if any(int(r["function"], 16) in bar_addrs for r in kr): continue
            pk = [f for f in p_bar if f in {r["function"] for r in kr}]
            if pk != fn(D.review_pick(kr, I, sample, frozenset())): kinds_ok = False
        case("X8", p_bar == p_del and kinds_ok, f"fixed id {I}: pick with the bar list == pick with the barred records deleted ({len(p_bar)} members); kinds without a barred function equal to the unbarred pick: {kinds_ok}")
        p9 = fn(D.review_pick(old_recs, old_meta["review_sample"], sample, frozenset()))
        case("X9", p9 == old_meta["review_sample_members"], f"{len(p9)} members, in order")
    res = {"utc": stamp, "checker_sha256": sha(os.path.abspath(__file__)), "expected_sha256": sha(EXPECTED),
           "old_tool": OLD, "old_tool_sha256": sha(OLD), "new_module": a.new_module, "new_module_sha256": sha(a.new_module),
           "function_list_sha256": sha(FL), "oob_starts_sha256": sha(OOB), "bar_list_sha256": sha(BAR), "work": work,
           "fixture": fx, "new_run_memwatch": ml, "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"bar_x_fixture_{stamp}.json"); json.dump(res, open(out, "w"), indent=1); print("ledger:", out)
    print(f"{res['passed']}/{res['total']} OK; X cases"); sys.exit(0 if res["passed"] == res["total"] else 1)


if __name__ == "__main__":
    main()
