"""Fixture check of tools/ghidra/r137_earlier_files.py (EF1-EF3 of HISTORY.md line 1102 (ix), EF4-EF8 of line 1103 (vii)) and
tools/ghidra/r137_a5_export.py (A5e, A5f of line 1103 (vii)), the cases taken through the lookup of IDL1 (tests/case_lookup.py).
Everything is synthetic: a fixture list file whose three "earlier files" are fixture files with made-up names (this file holds
no name, stem, prefix or hash of the real list), fixture plans, scripts, records, exports and freeze records in a temporary
folder. Cases a fixture adds beyond the case text are marked opus-derived in their detail.
Writes C:\\TSW_Analysis\\Ledger\\earlier_files_fixture_<UTC>.json unless --no-ledger.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r137_earlier_files_test.py [--scan <copy>] [--a5 <copy>] [--no-ledger]"""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH); sys.path.insert(0, os.path.join(GH, "tests"))
import case_lookup as CL
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
IDS_1102, IDS_1103 = ["EF1", "EF2", "EF3"], ["A5e", "A5f", "EF4", "EF5", "EF6", "EF7", "EF8"]


def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(s); sys.modules[name] = m; s.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--scan", default=os.path.join(GH, "r137_earlier_files.py")); ap.add_argument("--a5", default=os.path.join(GH, "r137_a5_export.py"))
    ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    EF = load("r137_earlier_files", a.scan); A5 = load("a5_export_ut", a.a5)
    rows = []
    def case(cid, ok, d=""): rows.append({"case": cid, "ok": bool(ok), "detail": str(d)[:400]}); print(("OK  " if ok else "FAIL"), cid, str(d)[:200])
    def stops(fn, *x, **k):
        try: fn(*x, **k); return None
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"
    def guard(cid, fn):
        try: fn()
        except BaseException as e: case(cid, False, f"crashed: {e!r}")
    exp = CL.load(os.path.join(GH, "bar_expected.json"))
    try: CL.lookup(exp, CL.T_1102, IDS_1102); CL.lookup(exp, CL.T_1103, IDS_1103); case("expected-ids", True, ", ".join(IDS_1102 + IDS_1103))
    except LookupError as e: case("expected-ids", False, str(e))
    tmp = tempfile.mkdtemp(prefix="ef_fx_")
    try:
        gh, nb = os.path.join(tmp, "gh"), os.path.join(tmp, "nb"); os.makedirs(gh); os.makedirs(nb)
        def wt(path, text): os.makedirs(os.path.dirname(path), exist_ok=True); open(path, "w", encoding="utf-8").write(text); return path
        # the three fixture "earlier files" and the fixture list
        e1 = wt(os.path.join(tmp, "data", "fxexp_20990101t000000z.jsonl"), '{"function": "0x10"}\n')
        e2 = wt(os.path.join(tmp, "data", "fxdump_a_20990101t000001z.jsonl"), "dump a\n")
        e3 = wt(os.path.join(tmp, "data", "fxdump_b_20990101t000002z.jsonl"), "dump b\n")
        files = [{"kind": k, "file": os.path.basename(p), "stem": os.path.splitext(os.path.basename(p))[0], "sha256_8": sha(p)[:8], "sha256": sha(p)}
                 for k, p in (("the export", e1), ("the D10 dump", e2), ("the full dump", e3))]
        known_reader = wt(os.path.join(nb, "old_reader.py"), f'P = r"{files[0]["file"]}"\n')
        lst_obj = {"artifact": "r137_earlier_files", "files": files, "side_outputs": ["fx_side_out.json"],
                   "known_scripts": [{"path": "nb\\old_reader.py", "sha256": sha(known_reader), "mark": "reader"}]}
        lp = os.path.join(tmp, "list.json"); json.dump(lst_obj, open(lp, "w")); lst = EF.load_list(lp, sha(lp))
        stem, pre, full = files[0]["stem"], files[1]["sha256_8"], files[2]["sha256"]
        roots = (tmp, gh, nb)
        runner = wt(os.path.join(nb, "rerun_copy.py"), 'SPECS = {"orig_a.py": {}}\n'); wt(os.path.join(nb, "orig_a.py"), "x = 1\n")
        gen = wt(os.path.join(nb, "gen.py"), "print(1)\n")
        k = [0]
        def plan(runs, extra=None, generator=gen):
            k[0] += 1; p = os.path.join(tmp, f"plan{k[0]}.json")
            json.dump(dict({"generator": {"file": generator}, "runs": runs}, **(extra or {})), open(p, "w")); return p
        def sp(p, run=runner): return EF.scan_plan(p, lst, roots=roots, folders=(gh, nb), copy_runner=run)
        clean_s = wt(os.path.join(gh, "clean_tool.py"), "import helper1\n"); wt(os.path.join(gh, "helper1.py"), "import helper2\n"); h2 = wt(os.path.join(gh, "helper2.py"), "y = 2\n")
        def ef1():
            bad = wt(os.path.join(nb, "names_file.py"), f'F = "{files[0]["file"]}"\n')
            s1 = stops(sp, plan([{"id": "r", "command": ["python", bad]}]))
            badrun = wt(os.path.join(tmp, "r2", "rerun_copy.py"), f'SPECS = {{"orig_a.py": {{"x": "{stem}.jsonl"}}}}\n'); wt(os.path.join(tmp, "r2", "orig_a.py"), "x = 1\n")
            s2 = stops(sp, plan([{"id": "r", "command": ["python", clean_s]}]), badrun)
            case("EF1", all(s and "earlier files" in s for s in (s1, s2)), f"script names a file: {s1} | a spec of the copy runner: {s2}")
        guard("EF1", ef1)
        def ef2():
            a_ = wt(os.path.join(nb, "pre_lo.py"), f'H = "{pre}"\n'); b_ = wt(os.path.join(nb, "pre_up.py"), f'H = "{pre.upper()}"\n')
            s = [stops(sp, plan([{"id": "r", "command": ["python", x]}])) for x in (a_, b_)]
            case("EF2", all(x and "earlier files" in x for x in s), f"lower {s[0]} | upper {s[1]}")
        guard("EF2", ef2)
        def ef3():
            r = sp(plan([{"id": "r", "command": ["python", clean_s]}]))
            case("EF3", r["verdict"] == "passes", f"scanned {len(r['scanned'])}")
        guard("EF3", ef3)
        def ef4():
            s1 = stops(EF.scan_command, ["python", clean_s, stem + ".txt"], lst, roots=roots, folders=(gh, nb))
            s2 = stops(EF.scan_command, ["python", clean_s, stem.upper()], lst, roots=roots, folders=(gh, nb))
            s3 = stops(EF.scan_command, ["python", clean_s, full], lst, roots=roots, folders=(gh, nb))
            s4 = stops(EF.load_list, lp, "0" * 64)
            case("EF4", all(x and "earlier files" in x for x in (s1, s2, s3, s4)) and "EF4" in s4 and "'how': 'sha256'" in s3,
                 f"other extension {s1} | upper {s2} | full hash {s3} | list hash {s4}")
        guard("EF4", ef4)
        def ef5():
            note = stops(sp, plan([{"id": "r", "command": ["python", clean_s], "note": f"see {stem}"}]))
            fixed = stops(sp, plan([{"id": "r", "command": ["python", clean_s]}], {"fixed_inputs": {"x": {"file": e1.replace(stem, stem.upper())}}}))
            badgen = wt(os.path.join(nb, "badgen.py"), f'G = "{stem}"\n'); g = stops(sp, plan([{"id": "r", "command": ["python", clean_s]}], generator=badgen))
            open(h2, "w").write(f'y = "{stem}"\n'); deep = stops(sp, plan([{"id": "r", "command": ["python", clean_s]}])); open(h2, "w").write("y = 2\n")
            miss = stops(sp, plan([{"id": "r", "command": ["python", os.path.join(gh, "not_there.py")]}]))
            hand = stops(sp, plan([{"id": "r", "command": ["hand step"]}]))
            wrap = wt(os.path.join(gh, "wrapper_fx.py"), "w = 1\n"); guarded = wt(os.path.join(nb, "guarded_fx.py"), f'G = "{stem}"\n')   # opus-derived: a wrapped string command
            wrapped = stops(sp, plan([{"id": "r", "command": f'python -I "{wrap}" --limit 20 -- python -I "{guarded}" --x 1'}]))
            miss = miss if wrapped and "guarded_fx.py" in wrapped else None
            ok = sp(plan([{"id": "r", "command": ["python", clean_s]}, {"id": "h", "command": ["by hand"], "no_script": "a hand step (fixture)"}]))
            names = {os.path.basename(x["file"]) for x in ok["scanned"]}
            okc = ok["verdict"] == "passes" and {"clean_tool.py", "helper1.py", "helper2.py", "gen.py", "rerun_copy.py", "orig_a.py"} <= names and ok["hand_steps"]
            case("EF5", all(x and "earlier files" in x for x in (note, fixed, g, deep, miss, hand)) and "resolves to" in miss and okc,
                 f"note {note} | fixed {fixed} | generator {g} | helper of a helper {deep} | missing {miss} | hand {hand} | clean scanned {sorted(names)}")
        guard("EF5", ef5)
        def ef6():
            hashed = []
            s1 = stops(EF.scan_command, ["python", clean_s, e1], lst, roots=roots, folders=(gh, nb), hashed=hashed)
            not_read = not any(os.path.normcase(h["file"]) == os.path.normcase(e1) for h in hashed)
            cp = os.path.join(tmp, "data", "innocent.jsonl"); shutil.copyfile(e2, cp)
            s2 = stops(EF.scan_command, ["python", clean_s, cp], lst, roots=roots, folders=(gh, nb))
            frp = os.path.join(tmp, "fr.json"); json.dump({"x": full}, open(frp, "w"))
            s3 = stops(EF.scan_command, ["python", clean_s], lst, (frp, sha(frp)), roots=roots, folders=(gh, nb))
            frc = os.path.join(tmp, "frc.json"); json.dump({"x": "clean"}, open(frc, "w"))
            r = EF.scan_command(["python", clean_s, gen], lst, (frc, sha(frc)), roots=roots, folders=(gh, nb))
            case("EF6", all(x and "earlier files" in x for x in (s1, s2, s3)) and not_read and r["verdict"] == "passes",
                 f"argument names a stem {s1} (file not hashed {not_read}) | byte copy {s2} | freeze record {s3} | clean passes")
        guard("EF6", ef6)
        def ef7():
            scan = {"utc": "20990101T000000Z", "script": {"file": "x", "sha256": "a" * 64}}
            ok = EF.order_check(scan, {"utc": "20990101T000100Z", "validation_script_sha256": "A" * 64}, "draw")["verdict"] == "passes"
            s1 = stops(EF.order_check, scan, {"utc": "20981231T235900Z", "validation_script_sha256": "a" * 64}, "draw")
            s2 = stops(EF.order_check, scan, {"utc": "20990101T000100Z", "validation_script_sha256": "b" * 64}, "draw")
            s3 = stops(EF.order_check, None, {"utc": "20990101T000100Z", "validation_script_sha256": "a" * 64}, "draw")
            case("EF7", ok and all(x and "EF7" in x for x in (s1, s2, s3)), f"before passes {ok} | after {s1} | other hash {s2} | none {s3}")
        guard("EF7", ef7)
        def ef8():
            nb8, t8 = os.path.join(tmp, "nb8"), os.path.join(tmp, "tools8"); os.makedirs(nb8); os.makedirs(os.path.join(t8, ".venv"))
            kr = os.path.join(nb8, "old_reader.py"); shutil.copyfile(known_reader, kr); wt(os.path.join(t8, "clean.py"), "z = 1\n")
            wt(os.path.join(t8, ".venv", "lib.py"), f'V = "{stem}"\n')                     # opus-derived: a virtual environment is left out
            fr_ = (nb8, t8)
            r = EF.final_scan(lst, roots=fr_); ok1 = r["verdict"] == "passes" and len(r["naming"]) == 1
            cp = os.path.join(nb8, "renamed_copy.py"); shutil.copyfile(kr, cp)
            r2 = EF.final_scan(lst, roots=fr_); ok2 = any(os.path.basename(c) == "renamed_copy.py" for c in r2["byte_copies"]); os.remove(cp)
            new = wt(os.path.join(nb8, "new_namer.py"), f'X = "{stem}"\n'); s1 = stops(EF.final_scan, lst, fr_); os.remove(new)
            orig = open(kr).read(); open(kr, "w").write(orig + "#\n"); s2 = stops(EF.final_scan, lst, fr_); open(kr, "w").write(orig)
            drw = os.path.join(tmp, "draw.json"); json.dump({"export_sha256": full}, open(drw, "w")); s3 = stops(EF.final_scan, lst, fr_, [drw])
            cit = os.path.join(tmp, "cited.json"); json.dump({"from": "fx_side_out.json"}, open(cit, "w")); s4 = stops(EF.final_scan, lst, fr_, [cit])
            case("EF8", ok1 and ok2 and all(x and "EF8" in x for x in (s1, s2, s3, s4)),
                 f"known only passes {ok1} | byte copy listed {ok2} | new namer {s1} | known changed {s2} | draw record {s3} | side output {s4}")
        guard("EF8", ef8)
        # A5e / A5f
        frz = os.path.join(tmp, "freeze.json")
        json.dump({"artifact": "r137_freeze_record", "bar_list": {"entries": [{"entry": hex(0x1000 + i)} for i in range(7)]}}, open(frz, "w"))
        def export(name, entries, fr_sha, meta_extra=None, body=None):
            p = os.path.join(tmp, "ex", name); os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").write(body if body is not None else "".join(json.dumps({"function": hex(e), "lead": "L", "unresolved": [], "class": "C"}) + "\n" for e in entries))
            m = dict({"export_sha256": sha(p), "freeze_record": {"file": "freeze.json", "sha256": fr_sha} if fr_sha else None}, **(meta_extra or {}))
            json.dump(m, open(p[:-6] + ".meta.json", "w")); return p
        def a5e():
            seven = [0x1000 + i for i in range(7)]
            p = export("d1.jsonl", seven, sha(frz)); r = A5.form(p, sha(p), frz, sha(frz), lst)
            ok = len(r["rows"]) == 7 and all(x["record"] for x in r["rows"]) and not r["missing"] and r["source"] == "designated post-freeze export"
            p2 = export("d2.jsonl", seven[:6], sha(frz)); r2 = A5.form(p2, sha(p2), frz, sha(frz), lst); miss = r2["stop"] and r2["missing"] == [hex(seven[6])]
            p3 = export("d3.jsonl", seven, None); s3 = stops(A5.form, p3, sha(p3), frz, sha(frz), lst)
            p4 = export("d4.jsonl", seven, "f" * 64); s4 = stops(A5.form, p4, sha(p4), frz, sha(frz), lst)
            s5 = stops(A5.form, p, "0" * 64, frz, sha(frz), lst)
            case("A5e", ok and miss and all(x and "A5e" in x for x in (s3, s4, s5)),
                 f"seven rows {ok} | one missing -> stop {bool(miss)} | no freeze_record {s3} | another freeze record {s4} | another export hash {s5}")
        guard("A5e", a5e)
        def a5f():
            p = export(stem + ".jsonl", [0x1000], sha(frz)); s1 = stops(A5.form, p, sha(p), frz, sha(frz), lst)
            q = os.path.join(tmp, "ex", "renamed.jsonl"); shutil.copyfile(e1, q); json.dump({"export_sha256": sha(q), "freeze_record": {"sha256": sha(frz)}}, open(q[:-6] + ".meta.json", "w"))
            s2 = stops(A5.form, q, sha(q), frz, sha(frz), lst)
            case("A5f", all(x and "A5f" in x for x in (s1, s2)), f"listed stem {s1} | byte copy {s2}")
        guard("A5f", a5f)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "scan_sha256": sha(a.scan), "a5_sha256": sha(a.a5), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")),
           "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"earlier_files_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK"); sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
