"""Fixture check of tools/ghidra/r137_text_freshness.py: cases TF1-TF9 of tools/ghidra/bar_expected.json (table of HISTORY.md line
1146 (xi), through the lookup of IDL1, tests/case_lookup.py T_1146), TF11, TF12 (line 1151) and LA1-LA5, CH1-CH5 (line 1168 (x), see la_ch);
TF10', LA6 and CH6 are runs on the game. --only <case ...> runs those cases (the TF cases need the base shards). READ_ONLY with respect to the
game project (never opened).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r137_text_freshness_test.py --work <folder> [--tool <copy>] [--no-ledger]

The fixture (synthetic; layout opus-derived): a program of eight functions built by tools/ghidra/repair_fixture_build.py (the
builder of the committers' fixture checks) from a spec of this file, cached in the work folder; a store (decompile-index.json,
functions\\*.c, a string index) whose texts are the decompiler's own output for the fixture, taken by this check with the
decompiler called as decompile_repaired.py calls it, then changed per entry so that each class of TF2-TF6 occurs:
  pos  0 A  written, the text as decompiled                         -> text_equal; the control of TF7
  pos  1 B  written, one of its two ranges                          -> text_equal, body_equal false
  pos  2 C  written, a comment with a literal added                 -> comment_only, literal_change comments_only
  pos  3 D  written, the function's name changed in the text        -> identifier_only, duplicate_entry (pos 13)
  pos  4    external                                                -> external
  pos  5 E  failed                                                  -> no_stored_text, completed, 0 literals
  pos  6 F  written, a statement added                              -> other
  pos  7 G  written, a statement with a literal added               -> other, literal_change code
  pos  8 H  written, the text as decompiled, a literal listed for it in the string index only -> text_equal, string_index
  pos  9    written, at an address with no function                 -> no_function
  pos 10-12 written: the file missing / another SHA-256 / no pseudocode line -> store_inconsistent
  pos 13 D  the second entry of D                                   -> identifier_only, duplicate_entry
The base run is three shards and the merge; further runs: the hook decompile-fail, the hook touch-project (on a copy of the
project), an entry with an unknown status, a failed control (each one shard). The classifier of TF5 is also run on synthetic
texts in this process. One row per case id. Writes C:\\TSW_Analysis\\Ledger\\text_freshness_fixture_<UTC>.json unless --no-ledger."""
import os, re, sys, json, glob, shutil, hashlib, argparse, datetime, subprocess, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH); sys.path.insert(0, os.path.join(GH, "tests"))
REPO = os.path.dirname(os.path.dirname(GH))
PY = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
MARK = "// pseudocode: provider-specific; not original source"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
h = lambda v: f"{v:#x}"
A, B, C, D, E, F, G, H = 0x401000, 0x401010, 0x401030, 0x401040, 0x401050, 0x401060, 0x4010b0, 0x4010c0
NOFN, MISS, BADSHA, NOMARK = 0x401070, 0x401080, 0x401090, 0x4010a0
SECRETS = ("lit_c_secret", "gone_secret", "phantom_secret", "named_d_secret", "FUN_0040")


def spec():
    s = {"name": "r137_text_freshness fixture", "basis": "cases TF1-TF9 of HISTORY.md line 1146 (xi); layout opus-derived",
         "bytes": [], "disassemble": [], "functions": [], "flow_overrides": {}}
    def code(at, hexes, body=None):
        n = sum(len(bytes.fromhex(x)) for x in hexes); s["bytes"].append([h(at)] + hexes); s["disassemble"].append([h(at), h(at + n - 1)])
        if body is not False: s["functions"].append({"entry": h(at), "body": body or [[h(at), h(at + n - 1)]], "name": None, "no_return": False})
    code(A, ["31c0", "c3"])
    code(B, ["eb0e"], body=[[h(B), h(B + 1)], [h(B + 0x10), h(B + 0x10)]]); code(B + 0x10, ["c3"], body=False)
    code(C, ["31c0", "40", "c3"]); code(D, ["c3"]); code(E, ["31c0", "c3"]); code(F, ["31c0", "c3"]); code(G, ["c3"]); code(H, ["c3"])
    return s


def build(work):
    st_path = os.path.join(work, "state.json")
    if os.path.isfile(st_path): return json.load(open(st_path, encoding="utf-8"))
    os.makedirs(work, exist_ok=True)
    fx = os.path.join(work, "fixture"); spf = os.path.join(work, "spec.json"); json.dump(spec(), open(spf, "w"), indent=1)
    r = subprocess.run([PY, "-I", os.path.join(GH, "repair_fixture_build.py"), "--spec", spf, "--work", fx], capture_output=True, text=True)
    if r.returncode: raise SystemExit(f"fixture build failed: {r.stdout[-800:]} {r.stderr[-800:]}")
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.util.task import ConsoleTaskMonitor
    proj = GhidraProject.openProject(os.path.join(fx, "project"), "repair_fixture", True)
    texts, bodies = {}, {}
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
        try:
            sp = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager()
            di = DecompInterface(); di.setOptions(DecompileOptions()); di.openProgram(prog); mon = ConsoleTaskMonitor()
            for a in (A, B, C, D, E, F, G, H):
                g = fm.getFunctionAt(sp.getAddress(a)); r = di.decompileFunction(g, 60, mon)
                if not (r and r.decompileCompleted() and r.getDecompiledFunction()): raise SystemExit(f"fixture decompile of {h(a)} failed")
                texts[h(a)] = r.getDecompiledFunction().getC()
                bodies[h(a)] = sorted([x.getMinAddress().getOffset(), x.getMaxAddress().getOffset()] for x in g.getBody().getAddressRanges())
            di.dispose()
        finally: proj.close(prog)
    finally: proj.close()
    st = {"fixture": fx, "project": os.path.join(fx, "project"), "exe_sha256": json.load(open(os.path.join(fx, "manifest.json")))["exe_sha256"],
          "texts": texts, "bodies": {k: [[h(lo), h(hi)] for lo, hi in v] for k, v in bodies.items()}}
    json.dump(st, open(st_path, "w"), indent=1)
    return st


def make_store(d, st, unknown_status=False, control_changed=False):
    """the store of the table above in folder d; -> paths"""
    if os.path.isdir(d): shutil.rmtree(d)
    os.makedirs(os.path.join(d, "functions"))
    T = st["texts"]; ents, strings = [], {}
    def put(addr, text, status="written", ranges=None, sha_override=None, rel=None):
        rel = rel or f"functions/{h(addr)}.c"; p = os.path.join(d, *rel.split("/"))
        if text is not None: open(p, "w", encoding="utf-8", newline="\n").write(text)
        e = {"address": h(addr), "name": "fx", "status": status, "relative_path": rel,
             "sha256": sha_override or (sha(p) if text is not None else "0" * 64),
             "body": {"available": True, "ranges": [{"start": lo, "end": hi} for lo, hi in (ranges or st["bodies"].get(h(addr), [[h(addr), h(addr)]]))]}}
        ents.append(e); return e
    head = lambda a: "\n".join(["// rea decompile_all", "// name: fx", f"// address: {h(a)}", MARK, "", ""])
    t = lambda a: T[h(a)]
    assert f"FUN_{D:08x}" in t(D), "the decompiled text of D does not hold its default name"
    put(A, head(A) + (t(A) + "/* old */\n" if control_changed else t(A)))                            # 0
    put(B, head(B) + t(B), ranges=[st["bodies"][h(B)][0]])                                            # 1
    put(C, head(C) + t(C) + '/* note "lit_c_secret" */\n'); strings.setdefault("lit_c_secret", []).append(h(C))   # 2
    put(D, head(D) + t(D).replace(f"FUN_{D:08x}", "named_d_secret"))                                 # 3
    ents.append({"address": "EXTERNAL:0x1", "name": "ext", "status": "weird" if unknown_status else "external", "body": {"available": True, "ranges": []}})   # 4
    ents.append({"address": h(E), "name": "fx", "status": "failed", "body": {"available": True, "ranges": [{"start": lo, "end": hi} for lo, hi in st["bodies"][h(E)]]},
                 "failure": {"code": "deadline"}})                                                    # 5
    put(F, head(F) + t(F) + "int x = 1;\n")                                                           # 6
    put(G, head(G) + t(G) + '  puts("gone_secret");\n'); strings.setdefault("gone_secret", []).append(h(G))      # 7
    put(H, head(H) + t(H)); strings.setdefault("phantom_secret", []).append(h(H))                    # 8
    put(NOFN, head(NOFN) + "void x(void) {}\n", ranges=[[h(NOFN), h(NOFN)]])                         # 9
    put(MISS, None, ranges=[[h(MISS), h(MISS)]])                                                      # 10
    put(BADSHA, head(BADSHA) + "void y(void) {}\n", ranges=[[h(BADSHA), h(BADSHA)]], sha_override="1" * 64)   # 11
    put(NOMARK, "// rea decompile_all\nvoid z(void) {}\n", ranges=[[h(NOMARK), h(NOMARK)]])         # 12
    ents.append(dict(ents[3]))                                                                        # 13
    json.dump({"version": 1, "functions": ents}, open(os.path.join(d, "decompile-index.json"), "w", encoding="utf-8"), indent=1)
    si = os.path.join(os.path.dirname(d), os.path.basename(d) + "_strings_index.json")
    json.dump({"labels": {}, "strings": strings}, open(si, "w", encoding="utf-8"), indent=1)
    return d, si


def tree(d): return {os.path.relpath(os.path.join(p, f), d): sha(os.path.join(p, f)) for p, _, fs in os.walk(d) for f in fs}


def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


RULINGS = [r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_r100_r101_freshness_measurement_rulings_20261117.txt",
           r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_r100_r101_attachment_disposition_rulings_20261117.txt"]
LA_SECRETS = SECRETS + ("added by the test hook", "e_listed_secret")


def la_ch(a, st, T, runs, want, case, PY):
    """LA1-LA5 and CH1-CH5 of HISTORY.md line 1168 (x) (LA6 and CH6 are the runs on the game). The store of make_store; the
    attempt's lists are synthetic disposition files (part D the written entry A or G, part E the failed entry E); the hooks
    literal and comment-literal give a new text of E with a literal in the code or in a comment alone (opus-derived); the
    population of the characterization is a synthetic population result with F, G (both of the class other) and A (text_equal)."""
    LA = [f"LA{i}" for i in range(1, 5)] + ["LA7", "LA8", "LA9", "LA5'"]; CH = [f"CH{i}" for i in range(1, 6)]
    if not any(want(c) for c in LA + CH): return
    outs, k_ = [], [0]
    store, si = make_store(os.path.join(runs, "store_la"), st)
    def mk_list(name, d_, e_=(E,)):
        p = os.path.join(runs, name)
        json.dump({"artifact": "r137_r100_disposition", "long_deadline_seconds": 600,
                   "parts": {"A": {"action": "refresh", "addresses": []}, "D": {"action": "longer-deadline attempt", "addresses": [{"address": h(x)} for x in d_]},
                             "E": {"action": "longer-deadline attempt", "addresses": [{"address": h(x)} for x in e_]}}}, open(p, "w"), indent=1)
        return p
    l_a, l_g = mk_list("list_a.json", (A,)), mk_list("list_g.json", (G,))
    def att(lp, ad, hook=None, s=None, extra=()):
        k_[0] += 1; out = os.path.join(runs, f"att{k_[0]:02d}"); os.makedirs(out)
        s_, si_ = s or (store, si)
        args = [PY, "-I", a.tool, "--attempt", lp, sha(lp), "--address", h(ad), "--project", st["project"], "--project-name", "repair_fixture",
                "--decomp-root", s_, "--strings-index", si_, "--out-dir", out] + (["--test-hook", hook] if hook else []) + list(extra)
        r = subprocess.run(args, capture_output=True, text=True, timeout=900)
        res = sorted(glob.glob(os.path.join(out, "r137_text_freshness_attempt_*.json")))
        d = json.load(open(res[-1], encoding="utf-8")) if res else None
        outs.append(r.stdout + r.stderr + (open(res[-1], encoding="utf-8").read() if res else ""))
        return {"rc": r.returncode, "res": d, "path": res[-1] if res else None, "row": (d or {}).get("row") or {}, "out": r.stdout + r.stderr}
    tm_path = [None]
    def tmerge(flag, paths, extra=()):
        k_[0] += 1; out = os.path.join(runs, f"tm{k_[0]:02d}"); os.makedirs(out)
        rc, p = T.main([flag] + paths + list(extra) + ["--out-dir", out], utc=f"20990102T{k_[0]:06d}Z"); tm_path[0] = p
        d = json.load(open(p, encoding="utf-8")) if p else None
        if p: outs.append(open(p, encoding="utf-8").read())
        return rc, d
    before = tree(store); si_before = sha(si)
    cache = {}
    def r_(name, *args, **kw):
        if name not in cache: cache[name] = att(*args, **kw)
        return cache[name]
    ruling_text = [open(p, encoding="utf-8").read() for p in RULINGS]
    lines_in = lambda ls: all(any(f"\n{l}\n" in "\n" + t.replace("\r\n", "\n") + "\n" for t in ruling_text) for l in ls)
    false3 = lambda w: w.get("new_string_fact") is False and w.get("stored_refresh") is False and w.get("new_string_index_items") is False and w.get("string_items") == "none"
    if want("LA1"):
        d, g = r_("d", l_a, A), r_("g", l_g, G)
        dr = d["row"]; pins = all(k in (d["res"] or {}) for k in ("program_sha256", "script_sha256", "index_sha256", "strings_index_sha256", "index_sha256_after",
                                                                    "strings_index_sha256_after", "project_content_hash_before", "project_content_hash_after", "ghidra_version", "timeout"))
        ok_d = d["rc"] == 0 and dr.get("class") == "text_equal" and dr.get("part") == "D" and dr.get("entry_status") == "written" and dr.get("returned_for_disposition") is False \
            and (dr.get("attempt") or {}).get("deadline_seconds") == 600 and dr["attempt"].get("completed") is True and (d["res"] or {}).get("timeout") == 600 and pins \
            and "literal_change" in dr and "body_equal" in dr
        ok_g = g["rc"] == 0 and g["row"].get("literals_equal") is False and g["row"].get("returned_for_disposition") is True
        t_ = att(l_a, A, extra=["--timeout", "60"]); o_ = att(l_a, B)
        unchanged = tree(store) == before and sha(si) == si_before
        case("LA1", ok_d and ok_g and t_["rc"] == 2 and o_["rc"] == 2 and unchanged,
             f"D completes: the row as a shard forms it with the attempt {ok_d}; literals unequal -> returned {ok_g}; --timeout -> rc {t_['rc']}; an address outside D and E -> rc {o_['rc']}; store unchanged {unchanged}")
    if want("LA2"):
        f = r_("dfail", l_a, A, hook="decompile-fail"); w = f["row"]
        ok = f["rc"] == 0 and w.get("status") == "NOT_DECOMPILED_AT_FREEZE" and false3(w) and (w.get("attempt") or {}).get("completed") is False \
            and "returned_for_disposition" not in w and w.get("ruling_lines") == ["status: NOT_DECOMPILED_AT_FREEZE", "string items: none", "no new string fact may be emitted",
                                                                             "no stored refresh", "no new string-index items", "no string fact emitted", "explicit fail-closed status retained"] \
            and lines_in(w.get("ruling_lines") or ["-"])
        case("LA2", ok, f"rc {f['rc']}; status {w.get('status')}; the lines word for word in the ruling files {lines_in(w.get('ruling_lines') or ['-'])}")
    if want("LA3"):
        e0, el, ec = r_("e", l_a, E), r_("elit", l_a, E, hook="literal"), r_("ecom", l_a, E, hook="comment-literal")
        s2, si2 = make_store(os.path.join(runs, "store_la_listed"), st)
        x = json.load(open(si2, encoding="utf-8")); x["strings"]["e_listed_secret"] = [h(E)]; json.dump(x, open(si2, "w", encoding="utf-8"), indent=1)
        es = att(l_a, E, s=(s2, si2))
        ev = lambda r: (r["row"].get("evaluation"), r["row"].get("returned_for_disposition"))
        cnt = (e0["row"].get("new_literal_count"), e0["row"].get("new_code_literal_count"), e0["row"].get("string_index_count")) == (0, 0, 0)
        got = [ev(e0), ev(el), ev(ec), ev(es)]; want_ = [("none", False), ("code", True), ("comments_only", True), ("string_index", True)]
        pure = [T.evaluate_new_text(t, n)["evaluation"] for t, n in (('x = "a";', 0), ('/* "a" */ x = 1;', 0), ("x = 1;", 0), ("x = 1;", 1))] == ["code", "comments_only", "none", "string_index"]
        ok = all(r["rc"] == 0 and r["row"].get("completed") is True and r["row"].get("part") == "E" for r in (e0, el, ec, es)) and got == want_ and cnt and pure
        case("LA3", ok, f"E completes: (evaluation, returned) {got}; counts none {cnt}; the evaluation on texts {pure}")
    if want("LA4"):
        f = r_("efail", l_a, E, hook="decompile-fail"); w = f["row"]
        ok = f["rc"] == 0 and w.get("status") == "NO_STORED_TEXT_AND_NOT_REDECOMPILED" and w.get("limitation") == "existing fail-closed limitation" and false3(w) \
            and (w.get("attempt") or {}).get("completed") is False and lines_in(w.get("ruling_lines") or ["-"]) and w.get("ruling_lines", [""])[0] == "status: NO_STORED_TEXT_AND_NOT_REDECOMPILED"
        case("LA4", ok, f"rc {f['rc']}; status {w.get('status')}; limitation {w.get('limitation')}")
    # LA7, LA8, LA9, LA5' of HISTORY.md line 1188 (ix) (LA6' is the runs on the game; LA10 is built only if the game needs it)
    cfg_want = {"deadline_seconds": 600, "max_payload_mbytes": 512, "max_instructions": 500000}
    def olds():                                      # results of the old form: the conforming results with the configuration removed
        if "olds" not in cache:
            ps = []
            for nm, x in (("d", r_("d", l_a, A)), ("e", r_("e", l_a, E))):
                j = json.load(open(x["path"], encoding="utf-8")); j["row"]["attempt"].pop("configuration"); j["row"]["attempt"].pop("configuration_sha256")
                p = os.path.join(runs, f"old_{nm}.json"); json.dump(j, open(p, "w"), indent=1); ps.append(p)
            cache["olds"] = ps
        return cache["olds"]
    def no_message(r):                               # the message's text in no output of the run (by its SHA-256)
        ms = (r["row"].get("attempt") or {}).get("message_sha256")
        vals = []
        def walk(o):
            if isinstance(o, dict): [walk(v) for v in o.values()]
            elif isinstance(o, list): [walk(v) for v in o]
            elif isinstance(o, str): vals.append(o)
        walk(r["res"] or {}); vals += (open(r["path"], encoding="utf-8").read() + "\n" + r["out"]).splitlines()
        return ms is not None and not any(hashlib.sha256(v.encode("utf-8")).hexdigest() == ms or hashlib.sha256(v.strip().encode("utf-8")).hexdigest() == ms for v in vals)
    if want("LA7"):
        d, sl = r_("d", l_a, A), r_("esl", l_a, E, hook="small-limit")
        at = d["row"].get("attempt") or {}; cfg = at.get("configuration")
        cfg_ok = cfg == cfg_want and at.get("configuration_sha256") == hashlib.sha256(json.dumps(cfg, sort_keys=True).encode("utf-8")).hexdigest() \
            and (d["res"] or {}).get("decompiler_limits") == {"max_payload_mbytes": 512, "max_instructions": 500000}
        refp = os.path.join(runs, "la7_refresh.json")
        json.dump({"artifact": "decompile_repaired", "verdict": "written and verified", "functions": [{"address": h(A)}]}, open(refp, "w"), indent=1)
        k_[0] += 1; out = os.path.join(runs, f"la7shard{k_[0]:02d}"); os.makedirs(out)
        r = subprocess.run([PY, "-I", a.tool, "--shard", "1", "1", "--refreshed", refp, sha(refp), "--project", st["project"], "--project-name", "repair_fixture",
                            "--decomp-root", store, "--strings-index", si, "--out-dir", out], capture_output=True, text=True, timeout=900)
        shp = sorted(glob.glob(os.path.join(out, "r137_text_freshness_shard_1of1_*.json"))); lim = json.load(open(shp[-1], encoding="utf-8")).get("decompiler_limits") if shp else None
        shard_ok = r.returncode == 0 and isinstance(lim, dict) and set(lim) == {"max_payload_mbytes", "max_instructions"} and lim != {"max_payload_mbytes": 512, "max_instructions": 500000}
        sat = sl["row"].get("attempt") or {}
        sl_ok = sl["rc"] == 0 and sat.get("decompiler_completed") is False and sat.get("completed") is False and (sat.get("configuration") or {}).get("max_instructions") == 1
        case("LA7", cfg_ok and shard_ok and sl_ok, f"the attempt's configuration and hash {cfg_ok} ({cfg}); a shard's limits {lim} (defaults) {shard_ok}; small-limit: the decompiler itself does not complete {sl_ok}")
    if want("LA8"):
        d, df, sl, dl = r_("d", l_a, A), r_("dfail", l_a, A, hook="decompile-fail"), r_("esl", l_a, E, hook="small-limit"), r_("edl", l_a, E, hook="deadline")
        at = d["row"].get("attempt") or {}
        keys = ("start_utc", "end_utc", "deadline_reached", "decompiler_started", "decompiler_completed", "message_present", "message_sha256", "message_bytes",
                "host_interruption", "memory_wrapper_interruption")
        line = f"attempt call {h(A)} {at.get('start_utc')} {at.get('configuration_sha256')}"
        ok_c = d["rc"] == 0 and all(k in at for k in keys) and at["decompiler_started"] is True and at["decompiler_completed"] is True and at["deadline_reached"] is False \
            and at["host_interruption"] is False and at["memory_wrapper_interruption"] is False and bool(at["start_utc"]) and bool(at["end_utc"]) and line in d["out"]
        ok_f = df["rc"] == 0 and (df["row"].get("attempt") or {}).get("completed") is False and df["row"].get("status") == "NOT_DECOMPILED_AT_FREEZE"
        sat = sl["row"].get("attempt") or {}
        ok_m = sl["rc"] == 0 and sat.get("message_present") is True and re.fullmatch(r"[0-9a-f]{64}", str(sat.get("message_sha256"))) is not None \
            and isinstance(sat.get("message_bytes"), int) and sat["message_bytes"] > 0 and no_message(sl)
        dat = dl["row"].get("attempt") or {}
        ok_d = dl["rc"] == 0 and dat.get("deadline_reached") is True and dl["row"].get("status") == "NO_STORED_TEXT_AND_NOT_REDECOMPILED"
        case("LA8", ok_c and ok_f and ok_m and ok_d, f"completing attempt: flags and the call line {ok_c}; decompile-fail {ok_f}; small-limit: message hash and length, no text {ok_m}; deadline {ok_d}")
    if want("LA9"):
        o1, o2 = olds(); d = r_("d", l_a, A); e0 = r_("e", l_a, E)
        rc, m = tmerge("--attempt-invalid", [o1, o2])
        ok = rc == 0 and (m or {}).get("count") == 2 and all(r["attempt_status"] == "ATTEMPT_INVALID_CONFIGURATION" and r["final_freeze_disposition"] is False
                                                            and "script_status_provisional" in r and len(r["sha256"]) == 64 for r in m["rows"]) \
            and [r["address"] for r in m["rows"]] == [h(A), h(E)] and m["ruling"]["lines"] == [23, 51] and m["ruling"]["sha256"].startswith("7776c8bb")
        # F1 of HISTORY.md line 1193 (vi): the conforming result of E with the old result of A
        ref = [("a conforming result among them", tmerge("--attempt-invalid", [o1, e0["path"]])[0]), ("an address twice", tmerge("--attempt-invalid", [o1, o1])[0])]
        case("LA9", ok and all(r == 2 for _, r in ref), f"two rows of the old form {ok}; refused: " + "; ".join(f"{nm} rc {r}" for nm, r in ref))
    if want("LA5'"):
        d, e0 = r_("d", l_a, A), r_("e", l_a, E); o1, o2 = olds()
        cfg_sha = d["row"]["attempt"]["configuration_sha256"]
        rc_i, mi = tmerge("--attempt-invalid", [o1, o2]); inv = tm_path[0]
        def wr_(name, ad, lp, stopped=False, exit_code=0, utc="20991231T000000Z", limit=21474836480):
            p = os.path.join(runs, name)
            json.dump({"command": [PY, "-I", a.tool, "--attempt", lp, sha(lp), "--address", ad], "limit_bytes": limit, "peak_job_memory_bytes": 1000, "exit_code": exit_code,
                       "command_exit_code": exit_code, "stopped": stopped, "seconds": 10.0, "utc": utc}, open(p, "w"), indent=1)
            return p
        def con_(name, ad, line=True):
            p = os.path.join(runs, name); open(p, "w", encoding="utf-8").write("start\n" + (f"attempt call {ad} 20990101T000005Z {cfg_sha}\n" if line else "") + "stopped\n"); return p
        def drv_(name, ad, kind, console=None):
            p = os.path.join(runs, name)
            rr = [{"id": "LA", "start": "20990101T000000Z", "exit": 97, "log": console, "log_sha256": sha(console)}] if kind == "memory" else []
            json.dump({"artifact": "step9_run", "utc": "20990101T000000Z", "fills": {"<address>": ad}, "runs": rr}, open(p, "w"), indent=1); return p
        pw = lambda p: [p, sha(p)]
        wA, wE = wr_("wA.json", h(A), l_a), wr_("wE.json", h(E), l_a)
        IV = ["--invalid", *pw(inv)]
        rc, m = tmerge("--attempt-merge", [d["path"], e0["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wE)])
        base = rc == 0 and m["counts_by_outcome"] == {"D completed": 1, "D not completed": 0, "E completed": 1, "E not completed": 0, "no attempt result": 0} \
            and all(r["attempt"].get("peak_memory_bytes") == 1000 and r["attempt"].get("memory_limit_bytes") == 21474836480 and r.get("attempt_outcome") is None for r in m["rows"]) \
            and len(m["invalid_configuration_runs"]["rows"]) == 2
        def stopE(tag, line, wutc):
            c = con_(f"c{tag}.txt", h(E), line); dr = drv_(f"d{tag}.json", h(E), "memory", c); w = wr_(f"w{tag}.json", h(E), l_a, True, 97, wutc)
            rc_, m_ = tmerge("--attempt-merge", [d["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(w), "--stopped", h(E), "memory", *pw(dr)])
            rw = [r for r in (m_ or {}).get("rows", []) if r["address"] == h(E)]
            return rc_, m_, (rw[0] if rw else {})
        r1, m1, s1 = stopE("E1", True, "20990101T000500Z"); r2, _, s2 = stopE("E2", True, "20990101T001100Z"); r3, _, s3 = stopE("E3", False, "20990101T000500Z")
        e_ok = r1 == 0 and s1.get("status") == "NO_STORED_TEXT_AND_NOT_REDECOMPILED" and s1.get("attempt_outcome") == "MEMORY_LIMIT_EXCEEDED" and s1.get("string_items") == "none" \
            and s1.get("further_retry") is False and s1["attempt"]["memory_wrapper_interruption"] is True and s1["attempt"]["host_interruption"] is False \
            and s1["attempt"]["decompiler_started"] is True and s1["attempt"]["start_utc"] == "20990101T000005Z" and s1["attempt"]["configuration_sha256"] == cfg_sha \
            and s1["attempt"]["deadline_reached"] is False and s1["attempt"]["end_utc"] == "20990101T000500Z" and s1["attempt"]["peak_memory_bytes"] == 1000 \
            and m1["counts_by_outcome"]["E not completed"] == 1 and sum(m1["counts_by_outcome"].values()) == 2
        dl_ok = r2 == 0 and s2["attempt"]["deadline_reached"] is True and r3 == 0 and s3["attempt"]["deadline_reached"] is None and s3["attempt"]["decompiler_started"] is False
        cA = con_("cA.txt", h(A)); dA = drv_("dA.json", h(A), "memory", cA); wAs = wr_("wAs.json", h(A), l_a, True, 97, "20990101T000500Z")
        r4, m4 = tmerge("--attempt-merge", [e0["path"]], IV + ["--wrapper", *pw(wE), "--wrapper", *pw(wAs), "--stopped", h(A), "memory", *pw(dA)])
        sA = [r for r in (m4 or {}).get("rows", []) if r["address"] == h(A)]
        d_ok = r4 == 0 and bool(sA) and sA[0].get("status") == "NOT_DECOMPILED_AT_FREEZE" and sA[0].get("attempt_outcome") == "MEMORY_LIMIT_EXCEEDED"
        dH = drv_("dH.json", h(E), "host")
        r5, m5 = tmerge("--attempt-merge", [d["path"]], IV + ["--wrapper", *pw(wA), "--stopped", h(E), "host", *pw(dH), "none"])
        sH = [r for r in (m5 or {}).get("rows", []) if r["address"] == h(E)]
        h_ok = r5 == 0 and bool(sH) and sH[0].get("status") == "HOST_INTERRUPTED_NO_ATTEMPT_RESULT" and sH[0].get("string_items") == "none" and sH[0].get("further_retry") is False \
            and sH[0]["attempt"]["host_interruption"] is True and m5["counts_by_outcome"]["no attempt result"] == 1 and sum(m5["counts_by_outcome"].values()) == 2
        x = json.load(open(e0["path"], encoding="utf-8")); x["row"]["attempt"]["configuration_sha256"] = "1" * 64
        xd = os.path.join(runs, "other_cfg"); os.makedirs(xd, exist_ok=True); xp = os.path.join(xd, os.path.basename(e0["path"])); json.dump(x, open(xp, "w"), indent=1)
        wB, wL = wr_("wB.json", h(B), l_a), wr_("wL.json", h(E), l_a, limit=2 * 21474836480)
        ref = [("an address of D and E missing", tmerge("--attempt-merge", [d["path"]], IV + ["--wrapper", *pw(wA)])[0]),
               ("an address in a result and in a stop", tmerge("--attempt-merge", [d["path"], e0["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wE), "--stopped", h(E), "host", *pw(dH), "none"])[0]),
               ("results of unequal configuration", tmerge("--attempt-merge", [d["path"], xp], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wE)])[0]),
               ("a result without a wrapper result", tmerge("--attempt-merge", [d["path"], e0["path"]], IV + ["--wrapper", *pw(wA)])[0]),
               ("a wrapper result of an address outside D and E", tmerge("--attempt-merge", [d["path"], e0["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wB)])[0]),
               ("a wrapper result with another limit", tmerge("--attempt-merge", [d["path"], e0["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wL)])[0]),
               ("the marking missing", tmerge("--attempt-merge", [d["path"], e0["path"]], ["--wrapper", *pw(wA), "--wrapper", *pw(wE)])[0]),
               ("the marking of another SHA-256", tmerge("--attempt-merge", [d["path"], e0["path"]], ["--invalid", inv, "0" * 64, "--wrapper", *pw(wA), "--wrapper", *pw(wE)])[0])]
        # F2 and F3 (a)-(k) of HISTORY.md line 1193 (vi): synthetic copies, no Ghidra run
        def cp_(name, src, f):
            j = json.load(open(src, encoding="utf-8")); f(j); dd = os.path.join(runs, name); os.makedirs(dd, exist_ok=True)
            p = os.path.join(dd, os.path.basename(src)); json.dump(j, open(p, "w"), indent=1); return p
        xF2 = cp_("f2_part", e0["path"], lambda j: j["row"].update(part="X"))
        rF2, mF2 = tmerge("--attempt-merge", [d["path"], xF2], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wE)])
        f2_ok = rF2 == 3 and str((mF2 or {}).get("verdict", "")).startswith("STOP")
        xa = cp_("f3a", e0["path"], lambda j: j.update(verdict="STOP: crafted"))
        xc1 = cp_("f3c1", e0["path"], lambda j: j.update(index_sha256="2" * 64)); xc2 = cp_("f3c2", e0["path"], lambda j: j.update(list={"file": "other.json", "sha256": "3" * 64}))
        wEd, wEst, wE2 = wr_("wEd.json", h(E), l_a, utc="20000101T000000Z"), wr_("wEst.json", h(E), l_a, True, 97), wr_("wE2.json", h(E), l_a)
        dE1p, wE1p, cE1p = os.path.join(runs, "dE1.json"), os.path.join(runs, "wE1.json"), os.path.join(runs, "cE1.txt")
        wEx = wr_("wEx.json", h(E), l_a, True, 98, "20990101T000500Z"); dX = drv_("dX.json", h(A), "memory", cE1p)
        kd = os.path.join(runs, "f3k"); os.makedirs(kd, exist_ok=True); kp = os.path.join(kd, os.path.basename(d["path"])); shutil.copyfile(d["path"], kp)
        open(os.path.join(kd, "r137_text_freshness_attempt_0x401050_20990101T000001Z.json"), "w").write("{}")
        W2 = ["--wrapper", *pw(wA), "--wrapper", *pw(wE)]
        ref += [("F3a a result not complete", tmerge("--attempt-merge", [d["path"], xa], IV + W2)[0]),
                ("F3b the old result of A with the conforming result of E", tmerge("--attempt-merge", [o1, e0["path"]], IV + W2)[0]),
                ("F3c a pin changed", tmerge("--attempt-merge", [d["path"], xc1], IV + W2)[0]),
                ("F3c another list", tmerge("--attempt-merge", [d["path"], xc2], IV + W2)[0]),
                ("F3d a wrapper result ending before the attempt's start", tmerge("--attempt-merge", [d["path"], e0["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wEd)])[0]),
                ("F3e a wrapper result stopped for a result", tmerge("--attempt-merge", [d["path"], e0["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wEst)])[0]),
                ("F3f two wrapper results of one address", tmerge("--attempt-merge", [d["path"], e0["path"]], IV + W2 + ["--wrapper", *pw(wE2)])[0]),
                ("F3g a stop whose wrapper result is not stopped", tmerge("--attempt-merge", [d["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wE), "--stopped", h(E), "memory", *pw(dE1p)])[0]),
                ("F3g a stop whose wrapper exit code is not the driver row's", tmerge("--attempt-merge", [d["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wEx), "--stopped", h(E), "memory", *pw(dE1p)])[0]),
                ("F3g a stop with no wrapper result", tmerge("--attempt-merge", [d["path"]], IV + ["--wrapper", *pw(wA), "--stopped", h(E), "memory", *pw(dE1p)])[0]),
                ("F3h a driver record naming another address", tmerge("--attempt-merge", [d["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wE1p), "--stopped", h(E), "memory", *pw(dX)])[0]),
                ("F3i a stop of the kind memory without a run row", tmerge("--attempt-merge", [d["path"]], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wE1p), "--stopped", h(E), "memory", *pw(dH)])[0]),
                ("F3j a stop of the kind host with a run row", tmerge("--attempt-merge", [d["path"]], IV + ["--wrapper", *pw(wA), "--stopped", h(E), "host", *pw(dE1p), "none"])[0]),
                ("F3k a result of the tool for the stopped address after the call", tmerge("--attempt-merge", [kp], IV + ["--wrapper", *pw(wA), "--wrapper", *pw(wE1p), "--stopped", h(E), "memory", *pw(dE1p)])[0])]
        # the population script as it stands on a table with a row of E stopped by the wrapper (its fixture inputs, the table in place of its own)
        PT = load("pop_test_ut", os.path.join(GH, "tests", "r137_text_population_test.py"))
        pf = PT.inputs(os.path.join(runs, "pop"))
        j = json.load(open(d["path"], encoding="utf-8"))
        j.update(address="0xd1", part="D", list={"file": "list.json", "sha256": sha(pf["list"])}, list_d_e=["0xd1", "0xe1"], list_d=["0xd1"]); j["row"].update(address="0xd1", part="D")
        pd = os.path.join(runs, "popres"); os.makedirs(pd, exist_ok=True); pr = os.path.join(pd, "r137_text_freshness_attempt_0xd1_20990101T000000Z.json"); json.dump(j, open(pr, "w"), indent=1)
        wD1 = wr_("wD1.json", "0xd1", pf["list"]); cE1 = con_("cPE.txt", "0xe1"); dE1 = drv_("dPE.json", "0xe1", "memory", cE1)
        wE1 = wr_("wPE.json", "0xe1", pf["list"], True, 97, "20990101T000500Z")
        r6, m6 = tmerge("--attempt-merge", [pr], IV + ["--wrapper", *pw(wD1), "--wrapper", *pw(wE1), "--stopped", "0xe1", "memory", *pw(dE1)]); tp = tm_path[0]
        po = os.path.join(runs, "pop_out"); args = [sys.executable, "-I", os.path.join(GH, "r137_text_population.py")]
        for kk in ("first", "second", "list", "refresh", "repair"): args += [f"--{kk}", pf[kk], sha(pf[kk])]
        rp = subprocess.run(args + ["--attempts", tp, sha(tp), "--out-dir", po], capture_output=True, text=True)
        pres = sorted(glob.glob(os.path.join(po, "r137_text_population_*.json"))); pj = json.load(open(pres[-1], encoding="utf-8")) if pres else {}
        pop_ok = r6 == 0 and rp.returncode == 0 and pj.get("verdict") == "complete" and (pj.get("final_by_part") or {}).get("E") == {"E not completed": 1}
        case("LA5'", rc_i == 0 and base and e_ok and dl_ok and d_ok and h_ok and pop_ok and f2_ok and all(r == 2 for _, r in ref),
             f"the table with peaks {base}; E stopped by the wrapper {e_ok}; deadline true / null {dl_ok}; D stopped {d_ok}; host {h_ok}; the population script {pop_ok}; F2 another part -> STOP {f2_ok}; refused: "
             + "; ".join(f"{nm} rc {r}" for nm, r in ref))
    if any(want(c) for c in CH):
        pop = os.path.join(runs, "population.json")
        json.dump({"artifact": "r137_text_population", "verdict": "complete", "substantive_class": {"count": 3, "addresses": [h(F), h(G), h(A)]}}, open(pop, "w"), indent=1)
        cst, csi = make_store(os.path.join(runs, "store_ch"), st); cbefore = tree(cst)
        def chs(i, n, hook=None, p=pop, extra=()):
            k_[0] += 1; out = os.path.join(runs, f"ch{k_[0]:02d}"); os.makedirs(out)
            args = [PY, "-I", a.tool, "--shard", str(i), str(n), "--characterize", p, sha(p), "--project", st["project"], "--project-name", "repair_fixture",
                    "--decomp-root", cst, "--strings-index", csi, "--out-dir", out] + (["--test-hook", hook] if hook else []) + list(extra)
            r = subprocess.run(args, capture_output=True, text=True, timeout=900)
            res = sorted(glob.glob(os.path.join(out, "r137_text_characterization_shard_*.json")))
            d = json.load(open(res[-1], encoding="utf-8")) if res else None
            rw = [json.loads(l) for l in open(os.path.join(out, d["rows_file"]["file"]), encoding="utf-8")] if d and d.get("rows_file") else []
            outs.append(r.stdout + r.stderr + "".join(open(os.path.join(out, f), encoding="utf-8").read() for f in os.listdir(out)))
            return {"rc": r.returncode, "res": d, "path": res[-1] if res else None, "rows": rw, "dir": out}
        c1, c2 = chs(1, 2), chs(2, 2)
        rows = sorted(c1["rows"] + c2["rows"], key=lambda r: r["pos"]); by = {r["address"]: r for r in rows}
        base_ok = c1["rc"] == 0 and c2["rc"] == 0
    if want("CH1"):
        only_pop = [r["address"] for r in rows] == [h(F), h(G), h(A)] and (c1["res"] or {}).get("decompiled") == 2 and (c2["res"] or {}).get("decompiled") == 1
        k_[0] += 1; out = os.path.join(runs, f"ch{k_[0]:02d}"); os.makedirs(out)
        r_sha = subprocess.run([PY, "-I", a.tool, "--shard", "1", "1", "--characterize", pop, "0" * 64, "--project", st["project"], "--project-name", "repair_fixture",
                                "--decomp-root", cst, "--strings-index", csi, "--out-dir", out], capture_output=True, text=True, timeout=900).returncode
        unchanged = tree(cst) == cbefore
        case("CH1", base_ok and only_pop and r_sha == 2 and unchanged, f"rows the population each once, each shard decompiling its own {only_pop}; another SHA-256 -> rc {r_sha}; store unchanged {unchanged}")
    if want("CH2"):
        fl = chs(1, 1, hook="decompile-fail")
        ok = base_ok and by[h(A)].get("recheck") == "class changed" and "kinds" not in by[h(A)] and fl["rc"] == 0 and [r.get("recheck") for r in fl["rows"]] == ["not_decompiled"] * 3
        case("CH2", ok, f"A text_equal -> {by[h(A)].get('recheck')}; decompile-fail -> {[r.get('recheck') for r in fl['rows']]}")
    if want("CH3"):
        c = T.characterize
        syn = [("int x; / uint x;", "int x;", "uint x;", ["type_cast"], "type_cast"), ("x = 1; / x = 2;", "x = 1;", "x = 2;", ["number"], "number"),
               ("a = b + c; / a = b - c;", "a = b + c;", "a = b - c;", ["operator_punctuation"], "operator_punctuation"),
               ("a = (int)b; / a = b;", "a = (int)b;", "a = b;", ["type_cast"], "type_cast"),
               ("if (a) b(); / while (a) b();", "if (a) b();", "while (a) b();", ["other"], "other"), ("x = 1; / y = 1;", "x = 1;", "y = 1;", [], None),
               ("(opus-derived) a comment beside a number", "x = 1; /* c */", "x = 2;", ["number"], "number")]
        bad = [(nm, c(s1, s2)) for nm, s1, s2, k, p in syn if (c(s1, s2)["kinds"], c(s1, s2)["primary"]) != (k, p)]
        sc = c("f(a); g(b);", "f(a);"); sc_ok = "statement_count" in sc["kinds"] and sc["primary"] == "statement_count"
        proj = all(by[h(x)].get("recheck") is None and by[h(x)].get("primary") == "statement_count" and "statement_count" in by[h(x)].get("kinds", []) for x in (F, G))
        case("CH3", base_ok and not bad and sc_ok and proj, f"texts wrong {bad}; f(a); g(b); / f(a); {sc}; F and G on the project {proj}")
    if want("CH4"):
        rc, m = tmerge("--characterize-merge", [c1["path"], c2["path"]])
        ok = rc == 0 and m["population"] == 3 and m["class_changed"] == 1 and m["not_decompiled"] == 0 and m["primary_kinds"]["statement_count"] == 2 \
            and sum(m["primary_kinds"].values()) + m["class_changed"] + m["not_decompiled"] == 3 and m["functions_per_kind"]["statement_count"] == 2
        x = json.load(open(c2["path"], encoding="utf-8")); x["index_sha256"] = "2" * 64; xp = os.path.join(c2["dir"], "other_index.json"); json.dump(x, open(xp, "w"), indent=1)
        ref = [("one shard missing", tmerge("--characterize-merge", [c1["path"]])[0]), ("a pin differs", tmerge("--characterize-merge", [c1["path"], xp])[0])]
        # (opus-derived) a row of the class with no kind: the sums do not add up -> STOP
        y = json.load(open(c1["path"], encoding="utf-8")); rp = os.path.join(c1["dir"], y["rows_file"]["file"])
        rr = [json.loads(l) for l in open(rp, encoding="utf-8")]; kk = [i for i, r in enumerate(rr) if r.get("recheck") is None][0]; rr[kk]["kinds"] = []; rr[kk]["primary"] = None
        cd = os.path.join(runs, "crafted_ch"); os.makedirs(cd, exist_ok=True); cr = os.path.join(cd, y["rows_file"]["file"])
        open(cr, "w", encoding="utf-8", newline="\n").write("".join(json.dumps(r, sort_keys=True) + "\n" for r in rr))
        y["rows_file"]["sha256"] = sha(cr); yc = os.path.join(cd, os.path.basename(c1["path"])); json.dump(y, open(yc, "w"), indent=1)
        s_rc = tmerge("--characterize-merge", [yc, c2["path"]])[0]
        case("CH4", ok and all(r == 2 for _, r in ref) and s_rc == 3, f"counts {ok} ({(m or {}).get('primary_kinds')}); refused: " + "; ".join(f"{nm} rc {r}" for nm, r in ref) + f"; (opus-derived) sums -> rc {s_rc}")
    if want("CH5"):
        leak = [x for x in LA_SECRETS if any(x in o for o in outs)]
        texty = [o for o in outs if MARK in o or "return;" in o]
        case("CH5", not leak and not texty and bool(outs), f"outputs of the attempts and the characterization holding a literal, a name or the text: {leak}, {len(texty)}")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--tool", default=os.path.join(GH, "r137_text_freshness.py"))
    ap.add_argument("--no-ledger", action="store_true"); ap.add_argument("--only", nargs="*"); a = ap.parse_args()
    want = lambda c: not a.only or c in a.only
    run_tf = not a.only or any(c.startswith("TF") for c in a.only)
    os.environ.setdefault("JAVA_HOME", os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "temurin25-jdk", "current"))
    import case_lookup as CL
    rows = []
    def case(cid, ok, d=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:900]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:240])
    try:
        exp_ = CL.load(os.path.join(GH, "bar_expected.json"))
        CL.lookup(exp_, CL.T_1146, [f"TF{i}" for i in range(1, 10)]); CL.lookup(exp_, CL.T_1151, ["TF11", "TF12", "TF10'"])
        CL.lookup(exp_, CL.T_1168, [f"LA{i}" for i in range(1, 5)] + [f"CH{i}" for i in range(1, 7)])
        CL.lookup(exp_, CL.T_1188, ["LA7", "LA8", "LA9", "LA5'", "LA6'"])
        t10 = [c for c in exp_["cases"] if c.get("id") == "TF10"]
        if len(t10) != 1 or t10[0].get("superseded_by") != ["TF10'"]: raise LookupError("TF10 is not marked superseded by TF10'")
        for o, n_ in (("LA5", "LA5'"), ("LA6", "LA6'")):
            oc = [c for c in exp_["cases"] if c.get("id") == o]
            if len(oc) != 1 or oc[0].get("superseded_by") != [n_]: raise LookupError(f"{o} is not marked superseded by {n_}")
        case("expected-ids", True, "TF1-TF9; TF11, TF12, TF10'; LA1-LA4, CH1-CH6; LA7, LA8, LA9, LA5', LA6'; TF10, LA5, LA6 superseded")
    except LookupError as e: case("expected-ids", False, str(e))
    st = build(a.work)
    T = load("freshness_ut", a.tool)
    runs = os.path.join(a.work, "runs"); shutil.rmtree(runs, ignore_errors=True); os.makedirs(runs)
    ref = os.path.join(runs, "refresh_result.json")
    json.dump({"artifact": "decompile_repaired", "verdict": "written and verified", "functions": [{"address": h(A)}]}, open(ref, "w"), indent=1)
    gap = os.path.join(runs, "gap.json"); json.dump({"index_body_functions_missing_now": 4, "unexplained": 1}, open(gap, "w"), indent=1)
    NAV = {"targeted_refresh": "not applicable", "reason": "no body or flow change in this round; barred pending repair", "full_store_freshness_measurement": "required"}
    def mk_scope(name, flow=(A,), na=(F,)):
        p = os.path.join(runs, name)
        json.dump({"artifact": "r137_r99_scope", "ruling": {"file": "fx.txt", "sha256": "0" * 64},
                   "flow_refresh": [{"address": h(x), "reasons": ["call-site flow override reset"]} for x in flow],
                   "not_applicable": [dict({"address": h(x)}, **NAV) for x in na]}, open(p, "w"), indent=1)
        return p
    scope = mk_scope("scope.json")
    n = [0]
    def shard_run(store, si, i, nn, project=None, hook=None, out=None):
        n[0] += 1; out = out or os.path.join(runs, f"out{n[0]:02d}"); os.makedirs(out, exist_ok=True)
        args = [PY, "-I", a.tool, "--shard", str(i), str(nn), "--refreshed", ref, sha(ref), "--project", project or st["project"], "--project-name", "repair_fixture",
                "--decomp-root", store, "--strings-index", si, "--out-dir", out] + (["--test-hook", hook] if hook else [])
        r = subprocess.run(args, capture_output=True, text=True, timeout=900)
        res = sorted(glob.glob(os.path.join(out, f"r137_text_freshness_shard_{i}of{nn}_*.json")))
        d = json.load(open(res[-1], encoding="utf-8")) if res else None
        rw = [json.loads(l) for l in open(os.path.join(out, d["rows_file"]["file"]), encoding="utf-8")] if d and d.get("rows_file") else []
        return {"rc": r.returncode, "out": r.stdout + r.stderr, "res": d, "path": res[-1] if res else None, "rows": rw, "dir": out}
    def merge_run(paths, gap_sha=None, sc=None, sc_sha=None, no_scope=False):
        n[0] += 1; out = os.path.join(runs, f"merge{n[0]:02d}"); os.makedirs(out)
        sc = sc or scope
        rc, p = T.main(["--merge"] + paths + ["--gap", gap, gap_sha or sha(gap)] + ([] if no_scope else ["--scope", sc, sc_sha or sha(sc)]) + ["--out-dir", out],
                       utc=f"20990101T{n[0]:06d}Z")
        d = json.load(open(p, encoding="utf-8")) if p else None
        rw = [json.loads(l) for l in open(os.path.join(out, d["rows_file"]["file"]), encoding="utf-8")] if d and d.get("rows_file") else []
        return rc, d, rw, out
    base_store, base_si = make_store(os.path.join(runs, "store"), st)
    before = tree(base_store); si_before = sha(base_si)
    sh = [shard_run(base_store, base_si, i, 3) for i in (1, 2, 3)] if run_tf else []
    after = tree(base_store)
    allrows = sorted([r for s in sh for r in s["rows"]], key=lambda r: r["pos"])
    by = {r["pos"]: r for r in allrows}
    ok_base = all(s["rc"] == 0 and s["res"] and s["res"]["verdict"] == "complete" for s in sh)
    if not ok_base: print("base shards:", [(s["rc"], (s["res"] or {}).get("verdict"), s["out"][-300:]) for s in sh])
    # TF1
    def tf1():
        r1 = sh[0]["res"]
        keys = r1 and all(k in r1 for k in ("program_sha256", "script_sha256", "i", "n", "index_sha256", "strings_index_sha256", "project_content_hash_before",
                                            "project_content_hash_after", "ghidra_version", "timeout"))
        vals = keys and r1["program_sha256"] == st["exe_sha256"] and r1["script_sha256"] == sha(a.tool) and (r1["i"], r1["n"]) == (1, 3) \
            and r1["index_sha256"] == sha(os.path.join(base_store, "decompile-index.json")) and r1["strings_index_sha256"] == si_before \
            and r1["project_content_hash_before"] == r1["project_content_hash_after"] and r1["timeout"] == 60 and r1["ghidra_version"]
        cp = os.path.join(runs, "project_copy"); shutil.copytree(st["project"], cp)
        t = shard_run(base_store, base_si, 1, 1, project=cp, hook="touch-project")
        case("TF1", ok_base and vals and t["rc"] == 1 and t["res"]["project_content_hash_before"] != t["res"]["project_content_hash_after"],
             f"base shards complete {ok_base}; every pin field {vals}; a file written into the project folder -> rc {t['rc']} ({(t['res'] or {}).get('verdict')})")
    # TF2
    def tf2():
        pos_ok = all(r["pos"] % 3 == s["res"]["i"] - 1 for s in sh for r in s["rows"]) and [r["pos"] for r in allrows] == list(range(14))
        fe = all("function_exists" in r for r in allrows)
        cls = by[4]["class"] == "external" and "body_equal" not in by[4] and by[5]["class"] == "no_stored_text" and by[5].get("completed") is True \
            and by[5].get("new_literal_count") == 0 and by[0]["class"] == "text_equal"
        dup = by[3]["duplicate_entry"] and by[13]["duplicate_entry"] and not any(r["duplicate_entry"] for r in allrows if r["pos"] not in (3, 13))
        u_store, u_si = make_store(os.path.join(runs, "store_unknown"), st, unknown_status=True)
        u = shard_run(u_store, u_si, 1, 1)
        case("TF2", ok_base and pos_ok and fe and cls and dup and u["rc"] == 3 and "(TF2)" in (u["res"] or {}).get("verdict", ""),
             f"rows of their shards, each once {pos_ok}; function_exists everywhere {fe}; external / no_stored_text {cls}; duplicate flags {dup}; unknown status -> rc {u['rc']}")
    # TF3
    def tf3():
        f = [(by[k]["class"], by[k].get("fault")) for k in (10, 11, 12)]
        ok = f == [("store_inconsistent", "file missing"), ("store_inconsistent", "file SHA-256 is not the entry's"), ("store_inconsistent", "no pseudocode line")]
        case("TF3", ok_base and ok and all("literals_equal" not in by[k] for k in (10, 11, 12)), f"{f}")
    # TF4
    def tf4():
        ok = by[9]["class"] == "no_function" and by[9]["function_exists"] is False and "body_equal" not in by[9] \
            and by[1]["body_equal"] is False and by[0]["body_equal"] is True and by[8]["body_equal"] is True
        case("TF4", ok_base and ok, f"no_function {by[9]['class']}; B body_equal {by[1].get('body_equal')}; A {by[0].get('body_equal')}")
    # TF5
    def tf5():
        c = T.classify; syn = [("equal texts", c("a = 1;\n", "a = 1;\n"), "text_equal"), ("one comment more", c("a = 1;\n", "a = 1; /* c */\n"), "comment_only"),
                               ("FUN_1 / named", c("a = FUN_1(b);", "a = named(b);"), "identifier_only"), ("x = 1 / x = 2", c("x = 1;", "x = 2;"), "other"),
                               ("int / uint", c("int x;", "uint x;"), "other"), ("f(a, b) / f(a)", c("f(a, b);", "f(a);"), "other"),
                               ("// inside a string literal is no comment", c('x = "a//b"; y = 1;', 'x = "a//b"; y = 2;'), "other"),
                               ("(opus-derived) line ends and leading breaks", c("\r\n\na = 1;\r\n", "a = 1;\n"), "text_equal"),
                               ("(opus-derived) a statement added at the end", c("a = b;", "a = b; c = d;"), "other")]
        bad = [(nm, got, want) for nm, got, want in syn if got != want]
        proj = [(by[k]["class"]) for k in (0, 1, 2, 3, 6, 7, 8, 13)]
        pok = proj == ["text_equal", "text_equal", "comment_only", "identifier_only", "other", "other", "text_equal", "identifier_only"]
        df = shard_run(base_store, base_si, 1, 1, hook="decompile-fail")
        dcls = {r["pos"]: r["class"] for r in df["rows"]}
        dok = df["rc"] == 0 and all(dcls[k] == "not_decompiled" for k in (0, 1, 2, 3, 6, 7, 8, 13)) and [r for r in df["rows"] if r["pos"] == 5][0].get("completed") is False
        st_["df"] = df
        case("TF5", ok_base and not bad and pok and dok, f"synthetic wrong {bad}; on the project {proj}; decompile-fail rc {df['rc']} classes {sorted(set(dcls.values()))}")
    # TF6
    def tf6():
        g = lambda k: (by[k].get("literal_change"), by[k].get("literals_equal"), by[k].get("code_literals_equal"))
        ok = g(7) == ("code", False, False) and g(2) == ("comments_only", False, True) and g(8) == ("string_index", False, True) and g(0) == ("none", True, True)
        cnt = by[2]["literal_counts"] == {"stored": 1, "string_index": 1, "new": 0} and by[8]["literal_counts"] == {"stored": 0, "string_index": 1, "new": 0}
        case("TF6", ok_base and ok and cnt, f"G {g(7)}; C {g(2)}; H {g(8)}; A {g(0)}; counts {cnt}")
    # TF7, TF8
    st_ = {}
    def tf7():
        ctl = [c for s in sh for c in s["res"]["controls"]]
        ok = ctl == [{"address": h(A), "pos": 0, "equal": True}] and sh[0]["res"]["controls"] == ctl
        c_store, c_si = make_store(os.path.join(runs, "store_ctl"), st, control_changed=True)
        f = shard_run(c_store, c_si, 1, 1)
        fc = f["rc"] == 0 and f["res"]["controls"] == [{"address": h(A), "pos": 0, "equal": False}]
        rc, d, _, _ = merge_run([f["path"]])
        case("TF7", ok_base and ok and fc and rc == 3 and d["verdict"] == "control failed", f"control holds {ok}; the stored file changed back: control fails {fc}, merge rc {rc}")
        return f
    def tf8(fctl):
        rc, d, rw, out = merge_run([s["path"] for s in sh])
        c = d.get("counts") or {}
        want = {"entries": 14, "external": 1, "no_stored_text": 1, "store_inconsistent": 3, "no_function": 1, "not_decompiled": 0, "compared": 8, "text_equal": 3,
                "comment_only": 1, "identifier_only": 2, "other": 2, "stale_text_metadata": 3, "body_equal_false": 1, "duplicate_entry_rows": 2,
                "literal_change": {"none": 5, "string_index": 1, "comments_only": 1, "code": 1}, "other_comment_and_identifier": 0, "other_rest": 2}
        sums = rc == 0 and d["verdict"] == "complete" and c == want
        dl = [(x["address"], x["reasons"]) for x in d.get("disposition_required", [])]
        wl = [(h(C), ["literals_equal false"]), (h(D), ["duplicate_entry"]), (h(G), ["literals_equal false"]), (h(H), ["literals_equal false"]),
              (h(MISS), ["store_inconsistent"]), (h(BADSHA), ["store_inconsistent"]), (h(NOMARK), ["store_inconsistent"])]
        gp = d.get("gap") == {"index_entries_without_function": {"now": 4, "gap_file": 4, "equal": True}, "functions_without_entry": {"now": 0, "gap_file": 1, "equal": False}}
        rows_ok = len(rw) == 14 and d["controls_all_equal"] is True and d["controls"] == [{"address": h(A), "equal": True}] \
            and d["project_content_hash"] == sh[0]["res"]["project_content_hash_after"] and d["index_sha256"] == sh[0]["res"]["index_sha256"]
        miss = merge_run([sh[0]["path"], sh[1]["path"]])[0]
        two = merge_run([sh[0]["path"], sh[0]["path"], sh[1]["path"], sh[2]["path"]])[0]
        x = json.load(open(sh[2]["path"], encoding="utf-8")); x["index_sha256"] = "2" * 64
        xp = os.path.join(sh[2]["dir"], "other_index_shard.json"); json.dump(x, open(xp, "w"), indent=1)
        oth = merge_run([sh[0]["path"], sh[1]["path"], xp])[0]
        badgap = merge_run([s["path"] for s in sh], gap_sha="0" * 64)[0]
        cf = merge_run([fctl["path"]])[0]
        # (opus-derived) a row without its literal change: the sums do not add up -> STOP; the decompile-fail shard: not_decompiled in the list
        x = json.load(open(sh[2]["path"], encoding="utf-8")); rp = os.path.join(sh[2]["dir"], x["rows_file"]["file"])
        rr = [json.loads(l) for l in open(rp, encoding="utf-8")]; k = [i for i, r in enumerate(rr) if "literal_change" in r][0]; rr[k].pop("literal_change")
        cdir = os.path.join(runs, "crafted"); os.makedirs(cdir, exist_ok=True); cr = os.path.join(cdir, x["rows_file"]["file"])
        open(cr, "w", encoding="utf-8", newline="\n").write("".join(json.dumps(r, sort_keys=True) + "\n" for r in rr))
        x["rows_file"]["sha256"] = sha(cr); xc = os.path.join(cdir, os.path.basename(sh[2]["path"])); json.dump(x, open(xc, "w"), indent=1)
        sm_rc, sm, _, _ = merge_run([sh[0]["path"], sh[1]["path"], xc])
        nd_rc, nd, _, _ = merge_run([st_["df"]["path"]])
        nd_ok = nd is not None and any("not_decompiled" in z["reasons"] and z["address"] == h(A) for z in nd.get("disposition_required", []))
        sums_stop = sm_rc == 3 and "add up" in sm["verdict"]
        case("TF8", ok_base and sums and dl == wl and gp and rows_ok and (miss, two, oth, badgap, cf) == (2, 2, 2, 2, 3) and sums_stop and nd_ok,
             f"sums {sums} ({c}); list {dl == wl}; gap {gp}; rows and controls {rows_ok}; missing / twice / other index / gap pin / failed control -> {(miss, two, oth, badgap, cf)}; "
             f"(opus-derived) a row without its literal change -> STOP {sums_stop}; not_decompiled in the list {nd_ok}")
        return d, out
    def tf9(md, mout):
        eq = before == after and si_before == sha(base_si)
        outs = []
        for s in sh: outs += [open(os.path.join(s["dir"], f), encoding="utf-8").read() for f in os.listdir(s["dir"])] + [s["out"]]
        outs += [open(os.path.join(mout, f), encoding="utf-8").read() for f in os.listdir(mout)]
        leak = [x for x in SECRETS if any(x in o for o in outs)]
        case("TF9", ok_base and eq and not leak, f"decomp root byte-equal and string index unchanged {eq}; outputs holding a literal, a name or the text: {leak}")
    def tf11():
        rc, d, _, _ = merge_run([s["path"] for s in sh])
        ent = (d or {}).get("targeted_refresh_not_applicable")
        holds = rc == 0 and d["flow_scope"] == {"file": "scope.json", "sha256": sha(scope)} and ent == [dict({"address": h(F)}, **NAV, row={
            "class": "other", "function_exists": True, "body_equal": True, "literals_equal": True, "literal_change": "none"})]
        r_ref = merge_run([s["path"] for s in sh], sc=mk_scope("scope_refreshed.json", na=(A,)))
        r_noent = merge_run([s["path"] for s in sh], sc=mk_scope("scope_noentry.json", na=(0x409999,)))
        r_ctl = merge_run([s["path"] for s in sh], sc=mk_scope("scope_noctl.json", flow=(A, B)))
        r_sha = merge_run([s["path"] for s in sh], sc_sha="0" * 64)
        r_none = merge_run([s["path"] for s in sh], no_scope=True)
        sub = [("the address among the refreshed functions -> STOP", r_ref[0] == 3 and "(TF11)" in r_ref[1]["verdict"]),
               ("the address without an index entry -> STOP", r_noent[0] == 3 and "(TF11)" in r_noent[1]["verdict"]),
               ("an address of flow_refresh that no refreshed result names -> control failed", r_ctl[0] == 3 and r_ctl[1]["verdict"] == "control failed"),
               ("refused: another SHA-256", r_sha[0] == 2), ("refused: the merge without --scope", r_none[0] == 2)]
        case("TF11", ok_base and holds and all(o for _, o in sub), f"the entry with its row {holds}; " + "; ".join(f"{nm} {o}" for nm, o in sub))
    def tf12():
        ci = T.comment_and_identifier
        syn = [("one comment more and one name changed", T.classify("a = FUN_1(b);", "a = named(b); /* c */"), ci("a = FUN_1(b);", "a = named(b); /* c */"), ("other", True)),
               ("x = 1 / x = 2 with one comment more", T.classify("x = 1;", "x = 2; /* c */"), ci("x = 1;", "x = 2; /* c */"), ("other", False))]
        bad = [nm for nm, c_, k_, want in syn if (c_, k_) != want]
        keys = all(("comment_and_identifier" in r) == (r["class"] == "other") for r in allrows) and all(r["comment_and_identifier"] is False for r in allrows if r["class"] == "other")
        # (opus-derived) a row of the class other without the key: the split does not add up -> STOP
        x = json.load(open(sh[0]["path"], encoding="utf-8")); rp = os.path.join(sh[0]["dir"], x["rows_file"]["file"])
        rr = [json.loads(l) for l in open(rp, encoding="utf-8")]; k = [i for i, r in enumerate(rr) if r["class"] == "other"]
        if not k: raise SystemExit("no row of the class other in shard 1")
        rr[k[0]].pop("comment_and_identifier")
        cdir = os.path.join(runs, "crafted12"); os.makedirs(cdir, exist_ok=True); cr = os.path.join(cdir, x["rows_file"]["file"])
        open(cr, "w", encoding="utf-8", newline="\n").write("".join(json.dumps(r, sort_keys=True) + "\n" for r in rr))
        x["rows_file"]["sha256"] = sha(cr); xc = os.path.join(cdir, os.path.basename(sh[0]["path"])); json.dump(x, open(xc, "w"), indent=1)
        s_rc, s_d, _, _ = merge_run([xc, sh[1]["path"], sh[2]["path"]])
        split = s_rc == 3 and "(TF12)" in s_d["verdict"]
        case("TF12", ok_base and not bad and keys and split, f"classifier wrong {bad}; key on the rows of class other alone {keys}; (opus-derived) a row without the key -> STOP {split}")
    for nm, fn in (("TF1", tf1), ("TF2", tf2), ("TF3", tf3), ("TF4", tf4), ("TF5", tf5), ("TF6", tf6), ("TF11", tf11), ("TF12", tf12)):
        if not run_tf: break
        try: fn()
        except BaseException as e: case(nm, False, f"crashed {e!r}")
    fctl = None
    try: fctl = tf7() if run_tf else None
    except BaseException as e: case("TF7", False, f"crashed {e!r}")
    md, mout = None, None
    try: md, mout = tf8(fctl) if run_tf else (None, None)
    except BaseException as e: case("TF8", False, f"crashed {e!r}")
    try: tf9(md, mout) if run_tf else None
    except BaseException as e: case("TF9", False, f"crashed {e!r}")
    la_ch(a, st, T, runs, want, case, PY)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)), "tool_sha256": sha(a.tool),
           "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "fixture_state_sha256": sha(os.path.join(a.work, "state.json")),
           "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"text_freshness_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
