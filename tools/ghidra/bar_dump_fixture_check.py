"""READ_ONLY with respect to the game project (it is not opened): DU2 and DU3 of check 4 on a hand-assembled Ghidra
fixture (step (3a) of HISTORY.md line 970; cases in tools/ghidra/bar_expected.json: DU2 Fable-derived, from HISTORY.md
line 265 (vi); DU3 `opus-derived`, from line 968 (iv)). Each run writes a minimal PE32 into a new temporary folder,
imports it into a new Ghidra project there WITHOUT auto-analysis, creates the functions below with CreateFunctionCmd,
and runs the real r137_verify_dump.dump_program with and without the bar list. The folder is deleted afterwards.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\bar_dump_fixture_check.py [--module <copy of r137_verify_dump.py>] [--no-ledger]

Code (image base 0x400000):
  0x401000 R   call A; ret                        root
  0x401010 A   call B; ret
  0x401020 X   call Y; ret                        BARRED, in no closure (its callee Y is reached only through X)
  0x40102b L   call C   [flow override CALL_RETURN]   root; the call is L's last instruction and the next address is
                                                  B's entry (the shape of the two r85 fall-throughs of the game)
  0x401030 B   call C; ret                        BARRED, in the closure (through A): DU1, dumped with it
  0x401040 Y   ret
  0x401050 C   ret
Roots R and L. Bar list: X and B (an appendix in the loader's format; the function list lists the seven entries).
Cases: DU2-1 entries, functions, closure_complete, callers and datarefs equal with and without the bar list;
DU2-2 barred_bodies holds exactly X and B; DU2-3 their rows are in the row format of `functions` (B's equal its
`functions` rows; X's body is its own); DU2-4 neither X nor Y is dumped in `functions` (not a root, callees not followed
for it), B and C are (DU1); DU2-5 the dump names the bar list's file and SHA-256; DU2-6 without the bar list neither key
is written. opus-derived: O1 a bar list whose SHA-256 is not the required one stops; O2 a bar-list entry with no
function in the program stops; DU3-1 every row of `functions` and `barred_bodies` holds a, n, m, ft, ff and fl;
DU3-2 L's last row is the call, its next address a + n is B's entry; its ft and ff as Ghidra gives them under the
override are recorded as facts (not cases). Step (7d) (HISTORY.md line 1048 (iv), Fable-derived): DU2'-1 to DU2'-3,
DU2's equality of `functions` and `closure_complete` narrowed to the functions reached through the listed joins (on
the DU2 run, the DU4 run and a third run on the DU2 fixture with root R only, where no join is listed). Writes C:\\TSW_Analysis\\Ledger\\bar_fixture_dump_<UTC>.json
({"passed", "total", "cases", "facts"}) unless --no-ledger; exit 1 on any failing case."""
import os, sys, json, struct, shutil, hashlib, argparse, datetime, tempfile, importlib.util
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
LEDGER = r"C:\TSW_Analysis\Ledger"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
call = lambda at, to: b"\xe8" + struct.pack("<i", to - (at + 5))
R, A_, X, L, B, Y, C = 0x401000, 0x401010, 0x401020, 0x40102b, 0x401030, 0x401040, 0x401050
CODE = {R: call(R, A_) + b"\xc3", A_: call(A_, B) + b"\xc3", X: call(X, Y) + b"\xc3", L: call(L, C),
        B: call(B, C) + b"\xc3", Y: b"\xc3", C: b"\xc3"}
FUNCTIONS = {R: [[R, R + 5]], A_: [[A_, A_ + 5]], X: [[X, X + 5]], L: [[L, L + 4]], B: [[B, B + 5]], Y: [[Y, Y]], C: [[C, C]]}
ROOTS = {R, L}; BARRED = {X, B}
# DU4 (step 7b, HISTORY.md line 1002 (vi); cast (c17)): a second run on added functions with its own bar list {P, Q, S, T};
# DU2 keeps its own run above (roots R, L; bar list X, B). The calls of F, G, H and S carry the CALL_RETURN override (as L).
#   0x401100 F  call C [override]   root; next address P's entry          -> P joined, P's callee Z walked
#   0x401105 P  call Z; ret         BARRED
#   0x401110 Z  ret
#   0x401120 G  call C [override]   root; next address N's entry (N not barred) -> not followed: N, W not dumped
#   0x401125 N  call W; ret
#   0x401130 W  ret
#   0x401140 H  call C [override]   root; next address 0x401145, inside barred Q's body, not its entry -> not followed
#   0x401145 Q  ret | entry 0x401146: call V; jmp 0x401145     BARRED (body 0x401145-0x40114c)
#   0x401150 V  ret
#   0x401160 S  call C [override]   BARRED, reached from K over an E-link; next address T's entry: out of a barred body,
#   0x401165 T  call U; ret         BARRED                                              not followed: T, U not dumped
#   0x401170 U  ret
#   0x401178 K  call S; ret         root
F4, P4, Z4, G4, N4, W4, H4, Q4, QE4, V4, S4, T4, U4, K4 = (0x401100, 0x401105, 0x401110, 0x401120, 0x401125, 0x401130, 0x401140,
                                                          0x401145, 0x401146, 0x401150, 0x401160, 0x401165, 0x401170, 0x401178)
CODE.update({F4: call(F4, C), P4: call(P4, Z4) + b"\xc3", Z4: b"\xc3", G4: call(G4, C), N4: call(N4, W4) + b"\xc3", W4: b"\xc3",
             H4: call(H4, C), Q4: b"\xc3" + call(QE4, V4) + b"\xeb\xf8", V4: b"\xc3", S4: call(S4, C), T4: call(T4, U4) + b"\xc3",
             U4: b"\xc3", K4: call(K4, S4) + b"\xc3"})
FUNCTIONS.update({F4: [[F4, F4 + 4]], P4: [[P4, P4 + 5]], Z4: [[Z4, Z4]], G4: [[G4, G4 + 4]], N4: [[N4, N4 + 5]], W4: [[W4, W4]],
                  H4: [[H4, H4 + 4]], QE4: [[Q4, Q4 + 7]], V4: [[V4, V4]], S4: [[S4, S4 + 4]], T4: [[T4, T4 + 5]], U4: [[U4, U4]],
                  K4: [[K4, K4 + 5]]})
ROOTS4 = {F4, G4, H4, K4}; BARRED4 = {P4, QE4, S4, T4}
OLD_MODULE = r"C:\TSW_Analysis\next_batch\r137_verify_dump_before_7b_18d0560b.py"     # the tool before DU4 ("unchanged")


def build_pe():
    text = bytearray(b"\xcc" * 0x400)
    for a, b in CODE.items(): text[a - 0x401000:a - 0x401000 + len(b)] = b
    dos = bytearray(0x40); dos[:2] = b"MZ"; struct.pack_into("<I", dos, 0x3c, 0x40)
    coff = struct.pack("<HHIIIHH", 0x14c, 2, 0, 0, 0, 0xe0, 0x0102)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10b, 10, 0, 0x400, 0x200, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000,
                      0x200, 5, 1, 0, 0, 5, 1, 0, 0x3000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(16 * 8)
    sec = lambda name, vsz, va, rsz, raw, ch: name.ljust(8, b"\0") + struct.pack("<IIIIIIHHI", vsz, va, rsz, raw, 0, 0, 0, 0, ch)
    secs = sec(b".text", 0x400, 0x1000, 0x400, 0x200, 0x60000020) + sec(b".rdata", 0x200, 0x2000, 0x200, 0x600, 0x40000040)
    head = bytes(dos) + b"PE\0\0" + coff + opt + bytes(dirs) + secs
    assert len(opt) == 96 and len(head) <= 0x200
    return head.ljust(0x200, b"\0") + bytes(text) + bytes(0x200)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r137_verify_dump.py"))
    ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r137_verify_dump_ut", a.module); D = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(D)
    work = tempfile.mkdtemp(prefix="bar_dump_fixture_")
    cases, facts = [], {}
    ok = lambda name, basis, cond: cases.append({"case": name, "basis": basis, "ok": bool(cond)})
    try:
        exe_path = os.path.join(work, "fixture.exe"); open(exe_path, "wb").write(build_pe())
        fl_path = os.path.join(work, "function_list.json")
        json.dump({"functions": [{"entry": f"{e:#x}"} for e in sorted(FUNCTIONS)]}, open(fl_path, "w"))
        bar_path = os.path.join(work, "bar.json")
        json.dump({"entries": [{"function_entry": f"{e:#x}", "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "fixture"}
                               for e in sorted(BARRED)]}, open(bar_path, "w"))
        fl2_path = os.path.join(work, "function_list_extra.json")              # O2: the list names a function the program lacks
        json.dump({"functions": [{"entry": f"{e:#x}"} for e in sorted(FUNCTIONS)] + [{"entry": "0x401060"}]}, open(fl2_path, "w"))
        bar4_path = os.path.join(work, "bar_du4.json")
        json.dump({"entries": [{"function_entry": f"{e:#x}", "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "fixture"}
                               for e in sorted(BARRED4)]}, open(bar4_path, "w"))
        bar2_path = os.path.join(work, "bar_extra.json")
        json.dump({"entries": [{"function_entry": "0x401060", "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "fixture"}]},
                  open(bar2_path, "w"))
        import pyghidra
        pyghidra.start(install_dir=GHIDRA)
        from java.io import File
        from ghidra.base.project import GhidraProject
        from ghidra.program.model.lang import Register
        from ghidra.program.model.listing import FlowOverride
        from ghidra.app.cmd.function import CreateFunctionCmd
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.util.task import TaskMonitor
        os.makedirs(os.path.join(work, "project"))
        proj = GhidraProject.createProject(os.path.join(work, "project"), "bar_dump_fixture", True)
        try:
            prog = proj.importProgram(File(exe_path))                          # no analyze()
            fm = prog.getFunctionManager(); listing = prog.getListing()
            sp = prog.getAddressFactory().getDefaultAddressSpace(); Ad = lambda x: sp.getAddress(x)
            tx = prog.startTransaction("bar dump fixture setup")
            try:
                for e in (C, Y, B, X, A_, R):
                    DisassembleCommand(Ad(e), None, True).applyTo(prog, TaskMonitor.DUMMY)
                    CreateFunctionCmd(Ad(e)).applyTo(prog, TaskMonitor.DUMMY)
                DisassembleCommand(Ad(L), None, True).applyTo(prog, TaskMonitor.DUMMY)
                listing.getInstructionAt(Ad(L)).setFlowOverride(FlowOverride.CALL_RETURN)
                CreateFunctionCmd(Ad(L)).applyTo(prog, TaskMonitor.DUMMY)
                for e in (Z4, P4, W4, N4, V4, QE4, U4, T4):                       # DU4 functions (step 7b)
                    DisassembleCommand(Ad(e), None, True).applyTo(prog, TaskMonitor.DUMMY)
                    CreateFunctionCmd(Ad(e)).applyTo(prog, TaskMonitor.DUMMY)
                for e in (F4, G4, H4, S4):
                    DisassembleCommand(Ad(e), None, True).applyTo(prog, TaskMonitor.DUMMY)
                    listing.getInstructionAt(Ad(e)).setFlowOverride(FlowOverride.CALL_RETURN)
                    CreateFunctionCmd(Ad(e)).applyTo(prog, TaskMonitor.DUMMY)
                DisassembleCommand(Ad(K4), None, True).applyTo(prog, TaskMonitor.DUMMY)
                CreateFunctionCmd(Ad(K4)).applyTo(prog, TaskMonitor.DUMMY)
            finally:
                prog.endTransaction(tx, True)
            got = {f.getEntryPoint().getOffset(): [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()]
                                                   for r in f.getBody().getAddressRanges()] for f in fm.getFunctions(True) if not f.isExternal()}
            if got != FUNCTIONS:
                raise SystemExit(f"[STOP] Ghidra's functions / bodies differ from the fixture's: {json.dumps({hex(k): v for k, v in got.items()})}")
            base = lambda: {"exe_sha256": sha(exe_path), "roots": sorted(f"{e:#x}" for e in ROOTS)}
            plain = base(); D.dump_program(prog, Register, set(ROOTS), plain)
            withb = base(); D.dump_program(prog, Register, set(ROOTS), withb, bar_args=(bar_path, fl_path, None))
            withr = base(); D.dump_program(prog, Register, set(ROOTS), withr, bar_args=(bar_path, fl_path, sha(bar_path)))
            o1, o1_out = None, base()
            try: D.dump_program(prog, Register, set(ROOTS), o1_out, bar_args=(bar_path, fl_path, "0" * 64))
            except (SystemExit, Exception) as e: o1 = str(e) if isinstance(e, SystemExit) else repr(e)   # any other error fails O1
            o2, o2_out = None, base()
            try: D.dump_program(prog, Register, set(ROOTS), o2_out, bar_args=(bar2_path, fl2_path, None))
            except (SystemExit, Exception) as e: o2 = str(e) if isinstance(e, SystemExit) else repr(e)   # any other error fails O2
            base4 = lambda: {"exe_sha256": sha(exe_path), "roots": sorted(f"{e:#x}" for e in ROOTS4)}       # DU4 (step 7b)
            plain4 = base4(); D.dump_program(prog, Register, set(ROOTS4), plain4)
            withb4 = base4(); D.dump_program(prog, Register, set(ROOTS4), withb4, bar_args=(bar4_path, fl_path, None))
            keep_path = list(sys.path)
            spec0 = importlib.util.spec_from_file_location("r137_verify_dump_before_7b", OLD_MODULE); D0 = importlib.util.module_from_spec(spec0)
            spec0.loader.exec_module(D0); sys.path[:] = keep_path                 # the old copy puts next_batch on sys.path
            old4 = base4(); D0.dump_program(prog, Register, set(ROOTS4), old4)
            baseR = lambda: {"exe_sha256": sha(exe_path), "roots": [f"{R:#x}"]}               # DU2' (step 7d): no join listed
            plainR = baseR(); D.dump_program(prog, Register, {R}, plainR)
            withbR = baseR(); D.dump_program(prog, Register, {R}, withbR, bar_args=(bar_path, fl_path, None))
            proj.close(prog)
        finally:
            proj.close()
        same = ("entries", "functions", "closure_complete", "callers", "datarefs")
        ok("DU2-1 entries, functions, closure_complete, callers, datarefs equal with and without the bar list", "Fable-derived",
           all(json.dumps(plain[k], sort_keys=True) == json.dumps(withb[k], sort_keys=True) for k in same))
        bb = withb.get("barred_bodies", {})
        ok("DU2-2 barred_bodies holds exactly the bar-list entries X and B", "Fable-derived", sorted(bb) == sorted(f"{e:#x}" for e in BARRED))
        rowkeys = lambda d: {tuple(sorted(r)) for r in d["ins"]}
        fk = set().union(*(rowkeys(d) for d in withb["functions"].values()))
        ok("DU2-3 barred rows in the row format of `functions`: B's equal its `functions` entry; X's body is its own", "Fable-derived",
           bb.get(f"{B:#x}") == withb["functions"].get(f"{B:#x}") and bb.get(f"{X:#x}", {}).get("body") == FUNCTIONS[X]
           and rowkeys(bb.get(f"{X:#x}", {"ins": []})) <= fk and set(bb.get(f"{X:#x}", {})) == {"body", "ins"})
        fns = set(withb["functions"])
        ok("DU2-4 X and Y not in `functions` (not a root, callees not followed for it); B and C are (DU1)", "Fable-derived",
           f"{X:#x}" not in fns and f"{Y:#x}" not in fns and f"{B:#x}" in fns and f"{C:#x}" in fns)
        ok("DU2-5 the dump names the bar list's file and SHA-256", "Fable-derived",
           withb.get("bar_list") == {"file": "bar.json", "sha256": sha(bar_path)} and withr.get("bar_list") == withb.get("bar_list"))
        ok("DU2-6 without the bar list neither barred_bodies nor bar_list is written", "Fable-derived",
           "barred_bodies" not in plain and "bar_list" not in plain)
        ok("O1 a bar list whose SHA-256 is not the required one stops, nothing barred written", "opus-derived",
           o1 is not None and "[STOP]" in o1 and "barred_bodies" not in o1_out)
        ok("O2 a bar-list entry with no function in the program stops", "opus-derived",
           o2 is not None and "[STOP]" in o2 and "no function in the program" in o2 and "barred_bodies" not in o2_out)
        need = {"a", "n", "m", "ft", "ff", "fl"}
        allrows = [r for d in list(withb["functions"].values()) + list(bb.values()) for r in d["ins"]]
        ok("DU3-1 every row of `functions` and `barred_bodies` holds a, n, m, ft, ff and fl", "opus-derived",
           allrows and all(need <= set(r) for r in allrows))
        lr = withb["functions"].get(f"{L:#x}", {"ins": [{}]})["ins"][-1]
        ok("DU3-2 L's last row is the call; its next address a + n is B's entry", "opus-derived",
           str(lr.get("m", "")).upper() == "CALL" and lr.get("a", 0) + lr.get("n", 0) == B)
        # ---- DU4 (Fable-derived, HISTORY.md line 1002 (vi)): expected outcomes from the case text
        hx4 = lambda x: f"{x:#x}"
        f4 = set(withb4["functions"])
        ok("DU4-1 the one join F -> P is listed under fall_through_joins {source_function, source_instruction, barred_function}; "
           "G (into a function that is not barred), H (into a barred body at a non-entry address) and S (out of a barred body) are not",
           "Fable-derived", withb4.get("fall_through_joins") == [{"source_function": hx4(F4), "source_instruction": hx4(F4), "barred_function": hx4(P4)}])
        ok("DU4-2 the joined P is walked as if reached over an E-link: P's rows in `functions`, its callee Z followed, closure_complete true",
           "Fable-derived", hx4(P4) in f4 and hx4(Z4) in f4 and withb4.get("closure_complete") is True
           and withb4["functions"][hx4(P4)] == withb4["barred_bodies"].get(hx4(P4)))
        ok("DU4-3 not followed: N, W (not barred), Q, V (non-entry), T, U (out of barred S); S itself is walked (E-link from K)", "Fable-derived",
           not ({hx4(x) for x in (N4, W4, QE4, V4, T4, U4)} & f4) and {hx4(x) for x in (F4, G4, H4, K4, S4, C)} <= f4)
        same4 = all(json.dumps(plain4.get(k), sort_keys=True) == json.dumps(old4.get(k), sort_keys=True) for k in set(plain4) | set(old4))
        ok("DU4-4 a run without --bar-list is unchanged: every key equal to the tool before DU4 (18d0560b) on the same fixture; no fall_through_joins",
           "Fable-derived", same4 and "fall_through_joins" not in plain4 and hx4(P4) not in plain4["functions"])
        import inspect
        wsrc = inspect.getsource(D.walk)
        ok("DU4-5 the falls-through rule is the credit module's (imported: walk() calls r137_credit.falls_through; no rule of its own)",
           "Fable-derived", "CR.falls_through(i)" in wsrc and "import r137_credit as CR" in wsrc and "NO_FALL" not in open(a.module, encoding="utf-8").read())
        ok("DU4-6 on the DU2 run: L's fall-through into B's entry is listed; B was reached through A, so `functions` is unchanged (DU2-1 holds)",
           "opus-derived", withb.get("fall_through_joins") == [{"source_function": hx4(L), "source_instruction": hx4(L), "barred_function": hx4(B)}])
        # ---- DU2' (Fable-derived, HISTORY.md line 1048 (iv); narrows DU2's equality of functions / closure_complete)
        def du2p(pl, wb):
            """entries, callers, datarefs equal; every function of the run without the bar list present with equal rows;
            beyond them exactly what the walk (the tool's own walk(), no bar list) reaches from the joined barred functions
            listed in fall_through_joins; with no join listed, functions and closure_complete equal."""
            eq = lambda k: json.dumps(pl.get(k), sort_keys=True) == json.dumps(wb.get(k), sort_keys=True)
            if not all(eq(k) for k in ("entries", "callers", "datarefs")): return False, "entries / callers / datarefs differ"
            pf, wf = pl["functions"], wb["functions"]
            if any(k not in wf or wf[k] != v for k, v in pf.items()): return False, "a function of the run without the bar list missing or changed"
            joins = wb.get("fall_through_joins") or []
            if not joins:
                return (eq("functions") and eq("closure_complete")), "no join listed"
            ent = {int(e, 16) for e in wb["entries"]}
            def rows(e):
                if f"{e:#x}" not in wf: raise KeyError(f"{e:#x}")
                return wf[f"{e:#x}"]
            try: reach, _, _ = D.walk({int(j["barred_function"], 16) for j in joins}, ent, rows, None)
            except KeyError as e: return False, f"a function reached from a join is not dumped: {e}"
            want = {f"{e:#x}" for e in reach} - set(pf); extra = set(wf) - set(pf)
            return extra == want, f"beyond the run without the bar list {sorted(extra)}; reached through the listed joins {sorted(want)}"
        r1, d1 = du2p(plain, withb); r2, d2 = du2p(plain4, withb4); r3, d3 = du2p(plainR, withbR)
        ok("DU2'-1 DU2 run (join L -> B listed, B reached anyway): functions beyond the run without the bar list = those reached "
           "through the listed joins (none); entries, callers, datarefs equal", "Fable-derived", r1)
        ok("DU2'-2 DU4 run (join F -> P listed): beyond the run without the bar list exactly P and its callee Z, reached through "
           "the join; every other function with equal rows; entries, callers, datarefs equal", "Fable-derived",
           r2 and set(withb4["functions"]) - set(plain4["functions"]) == {hx4(P4), hx4(Z4)})
        ok("DU2'-3 a run with no join listed (DU2 fixture, root R only): functions and closure_complete equal", "Fable-derived",
           r3 and not withbR.get("fall_through_joins"))
        facts = {"du2p": {"1": d1, "2": d2, "3": d3},
                 "L_call_row": {k: lr.get(k) for k in ("a", "n", "m", "ft", "ff", "fl")},
                 "B_ret_row": {k: withb["functions"][f"{B:#x}"]["ins"][-1].get(k) for k in ("a", "n", "m", "ft", "ff")},
                 "o1_message": o1, "o2_message": o2}
    finally:
        shutil.rmtree(work, ignore_errors=True)
    passed = sum(c["ok"] for c in cases)
    for c in cases: print(("OK   " if c["ok"] else "FAIL ") + c["case"])
    print("facts:", json.dumps(facts["L_call_row"]), json.dumps(facts["B_ret_row"]))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "check_sha256": sha(os.path.abspath(__file__)),
           "module": os.path.basename(a.module), "module_sha256": sha(a.module),
           "expected": "bar_expected.json", "expected_sha256": sha(os.path.join(GH, "bar_expected.json")),
           "passed": passed, "total": len(cases), "cases": cases, "facts": facts}
    if not a.no_ledger:
        out = os.path.join(LEDGER, f"bar_fixture_dump_{res['utc']}.json"); json.dump(res, open(out, "x", encoding="utf-8"), indent=1)
        print("ledger:", out)
    print(f"{passed}/{len(cases)} OK")
    sys.exit(0 if passed == len(cases) else 1)


if __name__ == "__main__":
    main()
