"""Fixture check of tools/ghidra/r137_current_text.py: cases RR1-RR7 of tools/ghidra/bar_expected.json (table of HISTORY.md line 1203 (ix),
through the lookup of IDL1, tests/case_lookup.py T_1203); RR8 is the control on the game in (9-9). READ_ONLY with respect to the game
project (never opened).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r137_current_text_test.py [--work <folder>] [--route <copy>] [--no-ledger]

The fixture (synthetic; layout opus-derived): the program and the store of tools/ghidra/tests/r137_text_freshness_test.py (its build()
and make_store(), imported; the store's texts are the decompiler's own output, then changed per entry): A the text as decompiled
(outside the class), C a comment with a literal added (a difference in a comment's literal), F a statement added (a function of the
class), G a statement with a literal added (a difference in a literal of the code). A synthetic merged result holds the store's and the
project's hashes and a rows file; a synthetic population names it, its class C, F and G (RR7: "a function of the class, one outside
it, one of the class whose present text differs from the stored one in a literal of the code, one in a comment's literal"). Every run
of the route is its own process. One row per case id; sub-cases marked (opus-derived) are Opus's own. Writes
C:\\TSW_Analysis\\Ledger\\current_text_fixture_<UTC>.json unless --no-ledger."""
import os, sys, json, glob, shutil, hashlib, argparse, datetime, subprocess, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH); sys.path.insert(0, os.path.join(GH, "tests"))
import case_lookup as CL
from commit_noreturn_fix import tree_hash
REPO = os.path.dirname(os.path.dirname(GH))
PY = os.path.join(REPO, "tools", ".venv313", "Scripts", "python.exe")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
h = lambda v: f"{v:#x}"
R113 = ("ghidra_version", "application_release_name", "application_build_date", "route_script_sha256", "decompiler_options_sha256", "decompiler_executable",
        "language_id", "language_version", "compiler_spec_id", "pyghidra_version", "java_version", "provider")


def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", default=os.path.join(tempfile.gettempdir(), "r137_current_text_fx"))
    ap.add_argument("--route", default=os.path.join(GH, "r137_current_text.py")); ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    FT = load("freshness_fixture", os.path.join(GH, "tests", "r137_text_freshness_test.py"))
    A, C, F, G = FT.A, FT.C, FT.F, FT.G
    SECRETS = FT.SECRETS
    rows = []
    def case(cid, ok, d=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:1500]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:260])
    exp = CL.load(os.path.join(GH, "bar_expected.json"))
    try: CL.lookup(exp, CL.T_1203, [f"RR{i}" for i in range(1, 8)]); case("expected-ids", True, "RR1-RR7 in T_1203")
    except LookupError as e: case("expected-ids", False, str(e))
    st = FT.build(a.work)
    runs = tempfile.mkdtemp(prefix="runs_", dir=a.work)
    store, si = FT.make_store(os.path.join(runs, "store"), st)
    def world(project, name, pre=()):
        rp = os.path.join(runs, f"{name}.rows.jsonl")
        cls = {A: "text_equal", C: "comment_only", F: "other", G: "other"}
        open(rp, "w", encoding="utf-8", newline="\n").write("".join(json.dumps(x) + "\n" for x in pre)                     # RR2-x, RR2-y: rows before the fixture's own
                                                            + "".join(json.dumps({"address": h(x), "class": c}) + "\n" for x, c in cls.items()))
        mp = os.path.join(runs, f"{name}.json")
        json.dump({"artifact": "r137_text_freshness_merge", "verdict": "complete", "index_sha256": sha(os.path.join(store, "decompile-index.json")),
                   "strings_index_sha256": sha(si), "project_content_hash": tree_hash(project), "timeout": 60,
                   "rows_file": {"file": os.path.basename(rp), "sha256": sha(rp)}}, open(mp, "w"), indent=1)
        pp = os.path.join(runs, f"{name}_population.json")
        json.dump({"artifact": "r137_text_population", "verdict": "complete", "inputs": {"second": {"file": os.path.basename(mp), "sha256": sha(mp)}},
                   "substantive_class": {"count": 3, "addresses": [h(C), h(F), h(G)]}}, open(pp, "w"), indent=1)
        return mp, pp
    mp, pp = world(st["project"], "merged")
    k = [0]; outs = []
    def run(ad, purpose="validation_hand_review", text_dir=None, mp_=None, pp_=None, msha=None, psha=None, hook=None, project=None):
        k[0] += 1; out = os.path.join(runs, f"out{k[0]:02d}"); os.makedirs(out)
        td = text_dir or os.path.join(runs, f"text{k[0]:02d}")
        mp_, pp_ = mp_ or mp, pp_ or pp
        args = [PY, "-I", a.route, "--population", pp_, psha or sha(pp_), "--merged", mp_, msha or sha(mp_), "--address", h(ad), "--purpose", purpose,
                "--text-dir", td, "--out-dir", out, "--project", project or st["project"], "--project-name", "repair_fixture",
                "--decomp-root", store, "--strings-index", si] + (["--test-hook", hook] if hook else [])
        r = subprocess.run(args, capture_output=True, text=True, timeout=900)
        res = sorted(glob.glob(os.path.join(out, "r137_review_text_*.json")))
        rec = json.load(open(res[-1], encoding="utf-8")) if res else {}
        outs.append(r.stdout + r.stderr + (open(res[-1], encoding="utf-8").read() if res else ""))
        files = sorted(os.listdir(td)) if os.path.isdir(td) else []
        return {"rc": r.returncode, "rec": rec, "td": td, "files": files, "out": (r.stdout + r.stderr)[-300:]}
    def group(cid, subs):
        res = []
        for label, fn in subs:
            try: ok, d = fn(); res.append((ok, f"{label}: {d}"))
            except BaseException as e: res.append((False, f"{label}: crashed {e!r}"))
        case(cid, all(o for o, _ in res), " | ".join(("" if o else "!! ") + d for o, d in res))
        return all(o for o, _ in res)
    v_ = lambda x: str(x["rec"].get("verdict"))[:90]
    no_ghidra = lambda x: "current_decompiler_provider_version" not in x["rec"] and (x["rec"].get("pins") or {}).get("decompiler_limits") is None \
        and (x["rec"].get("pins") or {}).get("program_sha256") is None
    # RR1 the pins
    def pop_other_merged():
        p2 = os.path.join(runs, "pop_other.json"); d = json.load(open(pp)); d["inputs"]["second"]["sha256"] = "0" * 64; json.dump(d, open(p2, "w")); return run(F, pp_=p2)
    def pop_not_complete():
        p2 = os.path.join(runs, "pop_nc.json"); d = json.load(open(pp)); d["verdict"] = "control failed"; json.dump(d, open(p2, "w")); return run(F, pp_=p2)
    def stop_index():
        m2 = os.path.join(runs, "merged_idx.json"); d = json.load(open(mp)); d["index_sha256"] = "1" * 64; json.dump(d, open(m2, "w"))
        p2 = os.path.join(runs, "pop_idx.json"); q = json.load(open(pp)); q["inputs"]["second"]["sha256"] = sha(m2); json.dump(q, open(p2, "w"))
        return run(F, mp_=m2, pp_=p2)
    def stop_sidx():                                                                     # RR1-s (HISTORY.md line 1214 (iii))
        m2 = os.path.join(runs, "merged_sidx.json"); d = json.load(open(mp)); d["strings_index_sha256"] = "3" * 64; json.dump(d, open(m2, "w"))
        p2 = os.path.join(runs, "pop_sidx.json"); q = json.load(open(pp)); q["inputs"]["second"]["sha256"] = sha(m2); json.dump(q, open(p2, "w"))
        return run(F, mp_=m2, pp_=p2)
    def stop_project():
        m2 = os.path.join(runs, "merged_prj.json"); d = json.load(open(mp)); d["project_content_hash"] = "2" * 64; json.dump(d, open(m2, "w"))
        p2 = os.path.join(runs, "pop_prj.json"); q = json.load(open(pp)); q["inputs"]["second"]["sha256"] = sha(m2); json.dump(q, open(p2, "w"))
        return run(F, mp_=m2, pp_=p2)
    def chk(x, rc, tag, extra=True): return x["rc"] == rc and tag in str(x["rec"].get("verdict")) and extra, f"rc {x['rc']} {v_(x)}"
    rr1 = group("RR1", [("refused: another SHA-256 of the population", lambda: chk(run(F, psha="0" * 64), 2, "(RR1)")),
                        ("refused: another SHA-256 of the merged result", lambda: chk(run(F, msha="0" * 64), 2, "(RR1)")),
                        ("refused: a population that is not complete", lambda: chk(pop_not_complete(), 2, "(RR1)")),
                        ("refused: a population that does not name the merged result", lambda: chk(pop_other_merged(), 2, "(RR1)")),
                        ("refused: a purpose outside the four", lambda: chk(run(F, purpose="curiosity"), 2, "(RR1)")),
                        ("STOP before the project is opened: the index hash not the merged result's", lambda: (lambda x: chk(x, 3, "(RR1)", no_ghidra(x) and not x["files"]))(stop_index())),
                        ("RR1-s STOP before the project is opened: the string-index hash not the merged result's", lambda: (lambda x: chk(x, 3, "(RR1)", no_ghidra(x) and not x["files"]))(stop_sidx())),
                        ("(opus-derived) STOP before the project is opened: the project content hash not the merged result's",
                         lambda: (lambda x: chk(x, 3, "(RR1)", no_ghidra(x) and not x["files"]))(stop_project()))])
    # RR2 the class
    def outside():
        x = run(A); r = x["rec"]
        return x["rc"] == 0 and r.get("verdict") == "no current text required" and r.get("current_decompilation_required") is False \
            and r.get("measurement_class") == "text_equal" and r.get("stored_text_class") is None and no_ghidra(x) and not x["files"], f"rc {x['rc']} {v_(x)} files {x['files']}"
    xf = run(F)
    rr2 = group("RR2", [("an address outside the class: nothing decompiled, the measurement's class, current_decompilation_required false", outside),
                        ("an address of the class: SUBSTANTIVE_DRIFT", lambda: (xf["rec"].get("stored_text_class") == "SUBSTANTIVE_DRIFT"
                                                                                 and xf["rec"].get("current_decompilation_required") is True, f"rc {xf['rc']} {v_(xf)}"))])
    # RR2-x, RR2-y (HISTORY.md line 1244 (iii); in this test alone): rows before the asked one
    ext_m, ext_p = world(st["project"], "merged_ext", pre=[{"address": "EXTERNAL:0x1", "status": "external"}])
    def ext_class():
        x = run(F, mp_=ext_m, pp_=ext_p); r = x["rec"]
        return x["rc"] == 0 and r.get("verdict") == "current text given" and r.get("stored_text_class") == "SUBSTANTIVE_DRIFT", f"rc {x['rc']} {v_(x)}"
    def ext_outside():
        x = run(A, mp_=ext_m, pp_=ext_p); r = x["rec"]
        return x["rc"] == 0 and r.get("verdict") == "no current text required" and r.get("current_decompilation_required") is False and no_ghidra(x) \
            and not x["files"], f"rc {x['rc']} {v_(x)}"
    group("RR2-x", [("an external row before the row of a class address: current text given, exit 0", ext_class),
                    ("an external row before the row of an address outside the class: nothing decompiled, exit 0", ext_outside)])
    def bad_row(label, row):
        def f():
            m2, p2 = world(st["project"], f"merged_bad_{label}", pre=[row])
            x = run(F, mp_=m2, pp_=p2)
            return chk(x, 3, "(RR2)", no_ghidra(x) and not x["files"])
        return f
    group("RR2-y", [("a row whose address is no hex number and whose status is not external: STOP (RR2), exit 3, project not opened, no text",
                     bad_row("other", {"address": "NOT_AN_ADDRESS", "status": "other"})),
                    ("a row of status external whose address is not EXTERNAL:0x<hex>: STOP (RR2), exit 3, project not opened, no text",
                     bad_row("ext", {"address": "EXTERNAL:zz", "status": "external"}))])
    group("RR2-z", [("a row EXTERNAL:0x2 of status written before the row asked: STOP (RR2), exit 3, project not opened, no text (HISTORY.md line 1253)",
                     bad_row("written", {"address": "EXTERNAL:0x2", "status": "written"}))])
    # RR3 the text
    def text_ok():
        r = xf["rec"]; fn = r.get("text_file") or ""; p = os.path.join(xf["td"], fn)
        ok = xf["rc"] == 0 and xf["files"] == [fn] and os.path.isfile(p) and fn == f"{h(F)}_{sha(p)[:8]}.c" and r.get("current_decompilation_sha256") == sha(p) \
            and os.path.getsize(p) > 0
        return ok, f"rc {xf['rc']} file {fn}"
    def other_content():
        td = os.path.join(runs, "text_other"); x1 = run(F, text_dir=td); fn = x1["rec"].get("text_file")
        open(os.path.join(td, fn), "a", encoding="utf-8").write("/* changed */\n"); x2 = run(F, text_dir=td)
        return chk(x2, 3, "(RR3)")
    def not_formed():
        x = run(F, hook="decompile-fail")
        return x["rc"] == 1 and x["rec"].get("verdict") == "current text not formed" and not x["files"] and "current_decompilation_sha256" not in x["rec"], f"rc {x['rc']} {v_(x)}"
    rr3 = group("RR3", [("the text written under its address and the first 8 of its SHA-256", text_ok),
                        ("refused: a text folder in the decomp root", lambda: chk(run(F, text_dir=os.path.join(store, "texts")), 2, "(RR3)")),
                        ("(opus-derived) refused: a text folder in the repository", lambda: chk(run(F, text_dir=os.path.join(REPO, "_rr3_texts")), 2, "(RR3)")),
                        ("an existing file of that name with other content -> STOP", other_content),
                        ("the hook decompile-fail: current text not formed, exit 1", not_formed)])
    # RR4 the record
    def record():
        r = xf["rec"]; v = r.get("current_decompiler_provider_version") or {}
        ent = [e for e in json.load(open(os.path.join(store, "decompile-index.json"), encoding="utf-8"))["functions"] if e.get("address") == h(F)][0]
        ok = r.get("function_entry") == h(F) and r.get("stored_text_class") == "SUBSTANTIVE_DRIFT" and len(r.get("current_decompilation_sha256") or "") == 64 \
            and all(v.get(f_) not in (None, "", {}) for f_ in R113) and v["route_script_sha256"] == sha(a.route) and len(v["decompiler_executable"]["sha256"]) == 64 \
            and r.get("stored_and_current_string_literal_sets_equal") is True and r.get("code_level_equal") is True and r.get("purpose") == "validation_hand_review" \
            and r.get("stored_file_sha256") == ent["sha256"] and r.get("text_file") and r.get("pins", {}).get("merged_result", {}).get("sha256") == sha(mp) \
            and r.get("pins", {}).get("population", {}).get("sha256") == sha(pp) and r.get("verdict") == "current text given"
        return ok, f"fields {sorted(r)}; version fields {sorted(v)}"
    rr4 = group("RR4", [("a pass -> every field, the version fields of r113 (b)", record)])
    # RR5 the literal sets
    def code_diff():
        x = run(G); r = x["rec"]
        return x["rc"] == 1 and r.get("verdict") == "literal set differs in the code" and r.get("code_level_equal") is False \
            and r.get("stored_and_current_string_literal_sets_equal") is False, f"rc {x['rc']} {v_(x)}"
    def comment_diff():
        x = run(C); r = x["rec"]
        return x["rc"] == 0 and r.get("verdict") == "current text given" and r.get("code_level_equal") is True \
            and r.get("stored_and_current_string_literal_sets_equal") is False, f"rc {x['rc']} {v_(x)}"
    rr5 = group("RR5", [("a difference in a literal of the code -> false, exit 1", code_diff), ("a difference in a comment's literal alone -> recorded, exit 0", comment_diff)])
    # RR6 nothing rewritten
    def touched():
        cp = os.path.join(runs, "project_copy"); shutil.copytree(st["project"], cp); m2, p2 = world(cp, "merged_copy")
        x = run(F, mp_=m2, pp_=p2, hook="touch-project", project=cp)
        return x["rc"] == 1 and "CHANGED during the run" in str(x["rec"].get("verdict")) and "project" in str(x["rec"].get("verdict")), f"rc {x['rc']} {v_(x)}"
    def equal_after():
        p_ = xf["rec"].get("pins") or {}
        return p_.get("index_sha256") == p_.get("index_sha256_after") and p_.get("strings_index_sha256") == p_.get("strings_index_sha256_after") \
            and p_.get("project_content_hash_before") == p_.get("project_content_hash_after") and p_.get("store_files_sha256_before") == p_.get("store_files_sha256_after") \
            and p_.get("store_files_sha256_before"), "the four pairs of a pass"
    rr6 = group("RR6", [("(opus-derived) the project changed during the run (hook touch-project, on a copy) -> exit 1", touched),
                        ("a pass: the index, the string index, the files under functions and the project equal before and after", equal_after)])
    # RR7 the fixture's outcomes and no literal
    leak = [s for s in SECRETS if any(s in o for o in outs)] + (["pseudocode"] if any("void " in o or "return " in o for o in outs) else [])
    case("RR7", rr2 and rr3 and rr4 and rr5 and rr6 and not leak, f"the outcomes of RR2-RR6 {all((rr2, rr3, rr4, rr5, rr6))}; a literal, a name or pseudocode in a record or on the console: {leak}")
    shutil.rmtree(runs, ignore_errors=True)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)), "route_sha256": sha(a.route),
           "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "fixture_state_sha256": sha(os.path.join(a.work, "state.json")),
           "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"current_text_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
