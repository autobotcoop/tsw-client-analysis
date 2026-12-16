"""READ_ONLY with respect to the game project (it is not opened): the r92 override diagnostic r137_override_diagnostic.py
on fixtures (step (7e-3c); cases DG1-DG5 of tools/ghidra/bar_expected.json, HISTORY.md line 1080, taken through the
lookup of IDL1, tests/case_lookup.py). Each run writes the PE32 images of override_fixture_spec.py into new temporary
folders, imports each into a new Ghidra project there WITHOUT auto-analysis (the method of links_fixture_check.py:
disassembly inside each function's own body, the flow overrides, the functions with their explicit bodies) and deletes
the folders afterwards.
  DG1  on "ext": the listing holds exactly J, JB (jump -> call) and L (call under CALL_RETURN, kind unchanged, both rows
       equal); each row_decoded equals the producer's row (the real link_rows on the same program); a link file whose row
       for J has another kind -> STOP; a lock file, another program SHA-256, another body -> STOP; the listing's mark.
  DG2  the retype on a synthetic listing: a row changed in kind, a row that appears, a row that vanishes, an entry with
       kind_changes false; every other row equal; the parts add up.
  DG3  on "jb": the record (artifact, DIAGNOSTIC_ONLY = ruling lines 61-69, the dependents record nested, difference,
       difference_count, historical); a builder of another SHA-256 and an approved record of another Ghidra link file
       -> STOP; no temporary folder and no link or dependents file left by the script.
  DG4  the reviewer's fixture ("jb": an unconditional jump, a CALL override, the adjacent entry of A): the approved record
       built again after the pass equals the one before but for `utc`; A dependent in neither and no fall-through link
       from the jump; the approved link file, the three producers / builder and the approved record file unchanged; the
       difference exactly A (diagnostic only), difference_count -1, historical false, true in a copy with A as
       0x9013a0; on "base" (J): the difference is J, the approved record unchanged.
  DG5  the scan of every tool under tools that takes a dependents record or a link file; each, given the diagnostic
       record in that argument (with its true SHA-256 where asked), stops with a [STOP] message and writes no result;
       the names of the diagnostic artifacts read by no other file.
    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I -B tools\\ghidra\\override_diagnostic_fixture_check.py [--module <copy>] [--no-ledger]
Writes C:\\TSW_Analysis\\Ledger\\override_diagnostic_fixture_<UTC>.json ({"passed", "total", "cases", "facts"})."""
import os, sys, re, glob, json, copy, shutil, hashlib, argparse, datetime, tempfile, subprocess, importlib.util
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH); sys.path.insert(0, os.path.join(GH, "tests"))
REPO = os.path.dirname(os.path.dirname(GH)); PY = os.path.join(REPO, "tools", ".venv", "Scripts", "python.exe")
import override_fixture_spec as OS_, links_fixture_spec as SP, r137_bar, r137_dependents as DEP, r137_links_ghidra as LG, case_lookup as CL
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"
# DG5: every tool under tools that takes a dependents record or a link file, with the arguments that carry one
DG5_TOOLS = {"r137_dependents.py": ["--tool-links", "--ghidra-links"], "r4_gap.py": ["--dependents", "--tool-links"], "r4_m1.py": ["--dependents"],
             "r4_b5.py": ["--dependents"], "r137_sample_adjust.py": ["--dependents"], "r4_cost.py": ["--dependents"],
             "r4_reloc.py": ["--tool-links", "--ghidra-links"]}
DIAG_NAMES = ("override_typed_diagnostic", "override_typed_listing", "diagnostic_dependents_record")
DIAG_FILES_ALLOWED = ("r137_override_diagnostic.py", "override_diagnostic_fixture_check.py", "override_diagnostic_mutants.py",
                      "cast_difference.py", "cast_difference_test.py", "cast_difference_mutants.py")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r137_override_diagnostic.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r137_override_diagnostic_ut", a.module); D = importlib.util.module_from_spec(spec); spec.loader.exec_module(D)
    work = tempfile.mkdtemp(prefix="override_diag_fx_"); cases, facts = [], {}
    def case(name, cond, detail=""): cases.append({"case": name, "ok": bool(cond), "detail": str(detail)[:500]}); print(("OK   " if cond else "FAIL ") + name + (f"  [{str(detail)[:220]}]" if detail else ""), flush=True)
    def stops(fn, *x, **k):
        try: fn(*x, **k); return None
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"
    def guard(name, fn):
        try: fn()
        except BaseException as e: case(name, False, f"crashed: {e!r}")
    try:
        exp = CL.load(os.path.join(GH, "bar_expected.json"))
        try: CL.file_id_map(exp); CL.lookup(exp, CL.T_1080, ["DG1", "DG2", "DG3", "DG4", "DG5"]); case("expected-ids-1080", True, "DG1-DG5 found once, live")
        except LookupError as e: case("expected-ids-1080", False, str(e))
        import pyghidra
        pyghidra.start(install_dir=LG.GHIDRA)
        from java.io import File
        from ghidra.base.project import GhidraProject
        from ghidra.program.model.listing import FlowOverride
        from ghidra.program.model.symbol import SourceType
        from ghidra.program.model.address import AddressSet
        from ghidra.app.cmd.function import CreateFunctionCmd
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.util.task import TaskMonitor

        def fixture(kind):
            """a fixture project, its program, and the function list, bar list, approved link files and record on disk"""
            s = OS_.SPECS[kind]; d = os.path.join(work, kind); os.makedirs(os.path.join(d, "project"))
            exe = os.path.join(d, "fixture.exe"); open(exe, "wb").write(OS_.build_pe(s["code"]))
            flp = os.path.join(d, "function_list.json"); json.dump(OS_.function_list(s), open(flp, "w"))
            barp = os.path.join(d, "bar.json"); json.dump(OS_.bar_list(s), open(barp, "w"))
            bar = r137_bar.load(barp, flp, {}); body = {e: [tuple(r) for r in rs] for e, rs in s["bodies"].items()}
            proj = GhidraProject.createProject(os.path.join(d, "project"), f"fx_{kind}", True)
            prog = proj.importProgram(File(exe)); sp = prog.getAddressFactory().getDefaultAddressSpace(); Ad = lambda x: sp.getAddress(x)
            lst = prog.getListing(); tx = prog.startTransaction("override fixture setup")
            try:
                for e, rs in sorted(s["bodies"].items()):
                    st = AddressSet()
                    for lo, hi in rs: st.add(Ad(lo), Ad(hi))
                    DisassembleCommand(Ad(e), st, True).applyTo(prog, TaskMonitor.DUMMY)
                    for at, ov in s["overrides"].items():
                        if lo <= at <= hi: lst.getInstructionAt(Ad(at)).setFlowOverride(getattr(FlowOverride, ov))
                    CreateFunctionCmd(s["names"][e], Ad(e), st, SourceType.DEFAULT).applyTo(prog, TaskMonitor.DUMMY)
            finally:
                prog.endTransaction(tx, True)
            rows = LG.link_rows(prog, body, set(bar.addresses))
            gp = os.path.join(d, "ghidra_links.json"); json.dump(LG.link_file(rows, flp, body, bar, "Ghidra fixture", {}), open(gp, "w"))
            tp = os.path.join(d, "tool_links.json")
            json.dump(dict(json.load(open(gp)), side="tool", decoder="fixture: the Ghidra rows as the tool side"), open(tp, "w"))
            rec = DEP.build(flp, barp, tp, gp); dp = os.path.join(d, "dependents.json"); json.dump(rec, open(dp, "w"), indent=1)
            return {"spec": s, "dir": d, "proj": proj, "prog": prog, "fl": flp, "bar_path": barp, "bar": bar, "body": body,
                    "rows": rows, "ghidra": gp, "tool": tp, "dep": dp, "rec": rec, "exe_sha": prog.getExecutableSHA256()}

        def close(fx):
            try: fx["proj"].close(fx["prog"])
            finally: fx["proj"].close()

        def meta(fx):
            return {"function_list_sha256": DEP.function_list_sha256(fx["body"]), "bar_list_sha256": fx["bar"].sha256, "name": "listing (fixture)", "sha256": None}

        ext = fixture("ext"); jb = fixture("jb"); base = fixture("base")
        try:
            # ---- DG1
            def dg1():
                ents = D.listing(ext["prog"], ext["body"], set(ext["bar"].addresses))
                by = {x["instruction"]: x for x in ents}
                facts["ext_listing"] = [{k: (hx(v) if k in ("function", "instruction") else v) for k, v in x.items()} for x in ents]
                j, b, l = by.get(SP.J), by.get(OS_.JB), by.get(SP.L)
                ok = set(by) == {SP.J, OS_.JB, SP.L}
                for x, at in ((j, SP.J), (b, OS_.JB)):
                    ok = ok and x["decoded_kind"] == "jump" and x["project_kind"] == "call" and x["kind_changes"] is True \
                         and x["row_decoded"][3] == "jump" and x["row_project"][3] == "call" and x["row_decoded"][4] == x["row_project"][4] == [OS_.C]
                ok = ok and l["kind_changes"] is False and l["decoded_kind"] == l["project_kind"] == "call" and l["row_decoded"] == l["row_project"]
                ok = ok and D.check_listing_against_approved(ents, ext["rows"])
                bad_rows = [list(r) for r in ext["rows"]]; [r.__setitem__(3, "call") for r in bad_rows if r[1] == SP.J]
                s_row = stops(D.check_listing_against_approved, ents, bad_rows)
                lockdir = os.path.join(work, "lockcheck"); os.makedirs(lockdir); open(os.path.join(lockdir, "P.lock"), "w").close()
                s_lock = stops(D.open_checks, lockdir, "P", "a" * 64, "a" * 64); s_sha = stops(D.open_checks, work, "nolock", "a" * 64, "b" * 64)
                bad_body = dict(ext["body"]); bad_body[SP.G] = [(SP.G, SP.G + 4)]
                s_body = stops(D.listing, ext["prog"], bad_body, set(ext["bar"].addresses))
                lf = D.listing_file(ents, "fixture", ext["exe_sha"], ext["fl"], ext["body"], ext["bar"], "u")
                case("DG1", ok and all(s and "DG1" in s for s in (s_row, s_lock, s_sha, s_body)) and lf["artifact"] == "override_typed_listing"
                     and lf["mark"] == "DIAGNOSTIC_ONLY" and lf["counts"]["entries"] == 3 and lf["counts"]["kind_changes"] == 2,
                     f"listed {[hx(x) for x in sorted(by)]}; stops {s_row} | {s_lock} | {s_sha} | {s_body}")
            guard("DG1", dg1)
            # ---- DG2 (pure; synthetic listing)
            def dg2():
                appr = [[5, 5, 5, "call", [60], 10], [10, 10, 5, "jump", [50], 15], [30, 30, 1, "fall", [], None], [40, 40, 5, "call", [60], None], [70, 70, 5, "jump", [80], None]]
                ent = lambda f, d, p, kc: {"function": f, "instruction": f, "length": 5, "decoded_kind": d[3] if d else "jump", "project_kind": p[3] if p else "call",
                                           "kind_changes": kc, "row_decoded": d, "row_project": p}
                ents = [ent(10, appr[1], [10, 10, 5, "call", [50], 15], True), ent(20, None, [20, 20, 1, "fall", [], None], True),
                        ent(30, appr[2], None, True), ent(40, appr[3], list(appr[3]), False)]
                rows, parts = D.retype(appr, ents)
                want = [[5, 5, 5, "call", [60], 10], [10, 10, 5, "call", [50], 15], [20, 20, 1, "fall", [], None], [40, 40, 5, "call", [60], None], [70, 70, 5, "jump", [80], None]]
                n = {k: len(v) for k, v in parts.items()}
                case("DG2", rows == want and n == {"changed_in_kind": 1, "added": 1, "removed": 1, "unchanged": 1} and sum(n.values()) == len(ents),
                     f"parts {n}; rows {rows}")
            guard("DG2", dg2)
            # ---- DG3 and DG4 on "jb"
            state = {}
            def dg34():
                h0 = {p: sha(p) for p in (jb["ghidra"], jb["tool"], jb["dep"], LG.__file__, DEP.__file__, os.path.join(GH, "r137_links_tool.py"))}
                files0 = set(glob.glob(os.path.join(jb["dir"], "*")))
                ents = D.listing(jb["prog"], jb["body"], set(jb["bar"].addresses))
                rec = D.second_build(jb["fl"], jb["bar_path"], jb["tool"], jb["ghidra"], jb["dep"], ents, meta(jb))
                state["rec"] = rec
                files1 = set(glob.glob(os.path.join(jb["dir"], "*")))
                rebuilt = DEP.build(jb["fl"], jb["bar_path"], jb["tool"], jb["ghidra"])
                h1 = {p: sha(p) for p in h0}
                strip = lambda r: {k: v for k, v in r.items() if k != "utc"}
                du = rec["DIAGNOSTIC_ONLY"]
                ok3 = (rec["artifact"] == "override_typed_diagnostic" and du["sha256"].startswith("552aaa18") and du["lines"] == "61-69"
                       and du["text"][0] == "diagnostic only" and du["text"][-1] == "not used for naming"
                       and rec["diagnostic_dependents_record"]["artifact"] == "r137_dependents" and "dependents" not in rec and "total" not in rec
                       and not os.path.exists(rec["temporary_folder"]) and files1 == files0 and len(rec["rows_changed_in_kind"]) == 1
                       and rec["listing_counts"]["entries"] == 1)
                bad_b = os.path.join(work, "dep_bad_builder.json"); json.dump(dict(jb["rec"], script_sha256="0" * 64), open(bad_b, "w"))
                s_b = stops(D.second_build, jb["fl"], jb["bar_path"], jb["tool"], jb["ghidra"], bad_b, ents, meta(jb))
                bad_g = os.path.join(work, "dep_bad_ghidra.json"); json.dump(dict(jb["rec"], ghidra_links_sha256="0" * 64), open(bad_g, "w"))
                s_g = stops(D.second_build, jb["fl"], jb["bar_path"], jb["tool"], jb["ghidra"], bad_g, ents, meta(jb))
                case("DG3", ok3 and all(s and "DG3" in s for s in (s_b, s_g)),
                     f"temporary folder left {os.path.exists(rec['temporary_folder'])}; new files {sorted(files1 - files0)}; stops {s_b} | {s_g}")
                A = OS_.A; JBa = OS_.JB
                appr_entries = {d["entry"] for d in jb["rec"]["dependents"]}
                ft_from_jump = [l for l in jb["rec"]["fall_through_links"] if int(l["source_instruction"], 16) == JBa]
                syn_a, syn_d = copy.deepcopy(jb["rec"]), copy.deepcopy(rec["diagnostic_dependents_record"])
                for r in (syn_a, syn_d):
                    for d in r["dependents"]:
                        if d["entry"] == hx(A): d["entry"] = hx(0x9013a0)
                _, _, hist_syn = D.compare(syn_a, syn_d)
                _, _, hist_swapped = D.compare(syn_d, syn_a)          # 0x9013a0 dependent in the approved record only -> not historical
                ents_b = D.listing(base["prog"], base["body"], set(base["bar"].addresses))
                rec_b = D.second_build(base["fl"], base["bar_path"], base["tool"], base["ghidra"], base["dep"], ents_b, meta(base))
                rebuilt_b = DEP.build(base["fl"], base["bar_path"], base["tool"], base["ghidra"])
                ok4 = (strip(rebuilt) == strip(jb["rec"]) and hx(A) not in appr_entries and not ft_from_jump and h1 == h0
                       and rec["difference"] == [{"entry": hx(A), "held_by": "diagnostic", "class": rec["difference"][0]["class"] if rec["difference"] else None,
                                                  "group": "with_record", "barred": [hx(JBa)]}]
                       and rec["difference_count"] == -1 and rec["historical"] is False and hist_syn is True and hist_swapped is False
                       and [d["entry"] for d in rec_b["difference"]] == [hx(SP.J)] and rec_b["difference"][0]["held_by"] == "diagnostic"
                       and strip(rebuilt_b) == strip(base["rec"]))
                facts["jb_difference"] = rec["difference"]; facts["base_difference"] = rec_b["difference"]
                case("DG4", ok4, f"jb difference {rec['difference']}; count {rec['difference_count']}; historical {rec['historical']} / synthetic {hist_syn}; "
                                 f"base difference {[d['entry'] for d in rec_b['difference']]}; hashes unchanged {h1 == h0}")
            guard("DG3", dg34)
            # ---- DG5
            def dg5():
                rec = state.get("rec")
                if rec is None: case("DG5", False, "no diagnostic record from DG3"); return
                rp = os.path.join(work, "override_typed_diagnostic_fixture.json"); json.dump(dict(rec, utc="fixture"), open(rp, "w"), indent=1)
                tools_dir = os.path.dirname(GH)
                found = {}
                for p in glob.glob(os.path.join(tools_dir, "**", "*.py"), recursive=True):
                    b = os.path.basename(p)
                    if os.sep + "tests" + os.sep in p or b.startswith("_mut_") or b in DIAG_FILES_ALLOWED or ".venv" in p: continue
                    src = open(p, encoding="utf-8", errors="replace").read()
                    if '__name__ == "__main__"' not in src: continue
                    args = [x for x in ("--dependents", "--ghidra-links", "--tool-links") if f'"{x}"' in src]
                    if "RR.common_args(ap)" in src and "--dependents" not in args: args.append("--dependents")
                    if args: found[b] = sorted(args)
                facts["dg5_found"] = found
                list_ok = found == {k: sorted(v) for k, v in DG5_TOOLS.items()}
                # step (7e-4), HISTORY.md line 1089 (iii) (2): the second part of the scan, the files that read the artifact name of a
                # dependents record or a link file (a comparison of the record's `artifact` with the name); each must be a listed tool or
                # a library without a main that only listed tools import
                name_readers = {}
                for p in glob.glob(os.path.join(tools_dir, "**", "*.py"), recursive=True):
                    b = os.path.basename(p)
                    if os.sep + "tests" + os.sep in p or b.startswith("_mut_") or b in DIAG_FILES_ALLOWED or ".venv" in p: continue
                    src = open(p, encoding="utf-8", errors="replace").read()
                    if re.search(r'get\("artifact"\)\s*!=\s*("r137_(dependents|links)"|DEP_ARTIFACT)', src):
                        name_readers[b] = "tool" if '__name__ == "__main__"' in src else "library"
                facts["dg5_name_readers"] = name_readers
                names_ok = all(k in DG5_TOOLS or v == "library" for k, v in name_readers.items())
                dummy = os.path.join(work, "dummy.json"); json.dump({}, open(dummy, "w"))
                outcomes = {}
                for tool, args in sorted(DG5_TOOLS.items()):
                    for arg in args:
                        od = os.path.join(work, f"out_{tool}_{arg.strip('-')}"); os.makedirs(od)
                        dep, dsha, tl, gl = jb["dep"], sha(jb["dep"]), jb["tool"], jb["ghidra"]
                        if arg == "--dependents": dep, dsha = rp, sha(rp)
                        if arg == "--tool-links": tl = rp
                        if arg == "--ghidra-links": gl = rp
                        common = ["--function-list", jb["fl"], "--bar-list", jb["bar_path"]]
                        cmd = {"r137_dependents.py": common + ["--tool-links", tl, "--ghidra-links", gl, "--out-dir", od],
                               "r4_gap.py": common + ["--dependents", dep, "--dependents-sha256", dsha, "--oob", dummy, "--summary-dump", dummy,
                                                      "--tool-links", tl, "--tool-links-sha256", sha(tl), "--out-dir", od],
                               "r4_m1.py": common + ["--dependents", dep, "--dependents-sha256", dsha, "--summary-dump", dummy, "--out-dir", od],
                               "r4_b5.py": common + ["--dependents", dep, "--dependents-sha256", dsha, "--oob", dummy, "--summary-dump", dummy,
                                                     "--verify-dump", dummy, "--inbound", dummy, "--catch", dummy, "--out-dir", od],
                               "r137_sample_adjust.py": common + ["--dependents", dep, "--dependents-sha256", dsha, "--sample", dummy, "--population", dummy, "--out-dir", od],
                               "r4_cost.py": common + ["--dependents", dep, "--dependents-sha256", dsha, "--oob-starts", dummy, "--out-dir", od],
                               "r4_reloc.py": common + ["--tool-links", tl, "--ghidra-links", gl, "--catch", dummy, "--out-dir", od]}[tool]
                        r = subprocess.run([PY, "-I", "-B", os.path.join(GH, tool)] + cmd, capture_output=True, text=True, timeout=600, cwd=REPO)
                        msg = (r.stdout + r.stderr).strip().splitlines()
                        stop = next((l for l in msg if "[STOP]" in l), None)
                        outcomes[f"{tool} {arg}"] = {"exit": r.returncode, "stop": stop, "files_written": os.listdir(od)}
                od = os.path.join(work, "out_cast_difference"); os.makedirs(od)                  # (7e-4): the cast-difference script given it too
                r = subprocess.run([PY, "-I", "-B", os.path.join(GH, "cast_difference.py"), "--dependents", rp, sha(rp), "--run", "9", "--out-dir", od],
                                   capture_output=True, text=True, timeout=600, cwd=REPO)
                msg = (r.stdout + r.stderr).strip().splitlines()
                outcomes["cast_difference.py --dependents"] = {"exit": r.returncode, "stop": next((l for l in msg if "[STOP]" in l), None), "files_written": os.listdir(od)}
                facts["dg5_outcomes"] = outcomes
                runs_ok = all(o["exit"] != 0 and o["stop"] and not o["files_written"] for o in outcomes.values())
                readers = []
                for p in glob.glob(os.path.join(tools_dir, "**", "*.py"), recursive=True):
                    b = os.path.basename(p)
                    if b in DIAG_FILES_ALLOWED or b.startswith("_mut_") or ".venv" in p: continue
                    src = open(p, encoding="utf-8", errors="replace").read()
                    if any(n in src for n in DIAG_NAMES): readers.append(os.path.relpath(p, tools_dir))
                facts["dg5_readers"] = readers
                case("DG5", list_ok and names_ok and runs_ok and not readers,
                     f"tools {sorted(found)}; name readers {name_readers}; outcomes {[(k, v['exit'], (v['stop'] or '')[:50]) for k, v in outcomes.items() if not (v['exit'] and v['stop'] and not v['files_written'])] or 'all stop, none writes'}; readers {readers}")
            guard("DG5", dg5)
        finally:
            for fx in (ext, jb, base): close(fx)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    passed = sum(c["ok"] for c in cases)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "check_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(a.module), "spec_sha256": sha(os.path.join(GH, "override_fixture_spec.py")),
           "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "passed": passed, "total": len(cases), "cases": cases, "facts": facts}
    if not a.no_ledger:
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"override_diagnostic_fixture_{res['utc']}.json"); json.dump(res, open(out, "x", encoding="utf-8"), indent=1); print("ledger:", out)
    print(f"{passed}/{len(cases)} OK")
    sys.exit(0 if passed == len(cases) else 1)


if __name__ == "__main__":
    main()
