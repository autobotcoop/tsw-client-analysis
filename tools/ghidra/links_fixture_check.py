"""READ_ONLY with respect to the game project (it is not opened): the Ghidra link producer r137_links_ghidra.py on the
hand-assembled fixture of tools/ghidra/links_fixture_spec.py (step (5) part 5d of HISTORY.md line 970's NEXT). Each
run writes the PE32 into a new temporary folder, imports it into a new Ghidra project there WITHOUT auto-analysis,
disassembles each function inside its own body only, sets the CALL_RETURN override on L's call, creates the functions
with their explicit bodies, and runs the real link_rows. The folder is deleted afterwards.
Cases: DEP10 (Fable-derived, bar_expected.json): the rows equal the spec's (the rows of A-6c plus the fall-through rows
where one side is barred), and N1's fall-through between two non-barred functions has no row; opus-derived: G9 the
override call row is kind call with no recorded fall-through (DEP9 in the dump), Gff a plain call row carries Ghidra's
recorded fall-through, G7 a function list whose body differs stops (DEP7), GE end to end: the builder over this link
file and the spec's rows as the tool side gives the spec's dependents, all `both`, and C2 in the at-entry-only list.
    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\links_fixture_check.py [--module <copy of r137_links_ghidra.py>] [--no-ledger]
Writes C:\\TSW_Analysis\\Ledger\\links_fixture_<UTC>.json ({"passed", "total", "cases", "facts"})."""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, importlib.util
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import links_fixture_spec as SP, r137_bar, r137_dependents as DEP
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r137_links_ghidra.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r137_links_ghidra_ut", a.module); M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
    work = tempfile.mkdtemp(prefix="links_fixture_"); cases, facts = [], {}
    ok = lambda name, basis, cond, detail="": cases.append({"case": name, "basis": basis, "ok": bool(cond), "detail": detail})
    try:
        exe = os.path.join(work, "fixture.exe"); open(exe, "wb").write(SP.build_pe())
        flp = os.path.join(work, "function_list.json"); json.dump(SP.function_list(), open(flp, "w"))
        barp = os.path.join(work, "bar.json"); json.dump(SP.bar_list(), open(barp, "w"))
        bar = r137_bar.load(barp, flp, {})
        body = {e: [tuple(r) for r in rs] for e, rs in SP.BODIES.items()}
        bad_body = dict(body); bad_body[SP.G] = [(SP.G, SP.G + 4)]
        import pyghidra
        pyghidra.start(install_dir=GHIDRA)
        from java.io import File
        from ghidra.base.project import GhidraProject
        from ghidra.program.model.listing import FlowOverride
        from ghidra.program.model.symbol import SourceType
        from ghidra.program.model.address import AddressSet
        from ghidra.app.cmd.function import CreateFunctionCmd
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.util.task import TaskMonitor
        os.makedirs(os.path.join(work, "project"))
        proj = GhidraProject.createProject(os.path.join(work, "project"), "links_fixture", True)
        try:
            prog = proj.importProgram(File(exe))                                   # no analyze()
            sp = prog.getAddressFactory().getDefaultAddressSpace(); Ad = lambda x: sp.getAddress(x)
            listing = prog.getListing()
            tx = prog.startTransaction("links fixture setup")
            try:
                for e, rs in sorted(SP.BODIES.items()):
                    s = AddressSet()
                    for lo, hi in rs: s.add(Ad(lo), Ad(hi))
                    DisassembleCommand(Ad(e), s, True).applyTo(prog, TaskMonitor.DUMMY)
                    if e == SP.OVERRIDE_CALL_RETURN: listing.getInstructionAt(Ad(e)).setFlowOverride(FlowOverride.CALL_RETURN)
                    if e == SP.OVERRIDE_CALL: listing.getInstructionAt(Ad(e)).setFlowOverride(FlowOverride.CALL)
                    CreateFunctionCmd(SP.NAMES[e], Ad(e), s, SourceType.DEFAULT).applyTo(prog, TaskMonitor.DUMMY)
            finally:
                prog.endTransaction(tx, True)
            rows = M.link_rows(prog, body, set(bar.addresses))
            g7 = None
            try: M.link_rows(prog, bad_body, set(bar.addresses))
            except SystemExit as e: g7 = str(e)
            lrow = next((r for r in rows if r[1] == SP.L), None)
            li = listing.getInstructionAt(Ad(SP.L))
            facts = {"L_call": {"flow_type": str(li.getFlowType()), "fall_through": None if li.getFallThrough() is None else hex(li.getFallThrough().getOffset())},
                     "J_flow_type": str(listing.getInstructionAt(Ad(SP.J)).getFlowType()),
                     "rows": [[hex(r[0]), hex(r[1]), r[2], r[3], [hex(t) for t in r[4]], None if r[5] is None else hex(r[5])] for r in rows]}
            lf = M.link_file(rows, flp, body, bar, "Ghidra fixture", {})
            proj.close(prog)
        finally:
            proj.close()
        core = sorted((r[0], r[1], r[2], r[3], r[4]) for r in rows)
        ok("DEP10 the rows equal the spec's: A-6c's transfer rows and the fall-through rows where one side is barred", "Fable-derived",
           core == SP.EXPECTED_ROWS, f"{len(core)} rows; differ: {sorted(set(map(str, core)) ^ set(map(str, SP.EXPECTED_ROWS)))[:4]}")
        ok("DEP10 no row for N1 (a fall-through between two non-barred functions)", "Fable-derived", not any(r[0] == SP.N1 for r in rows))
        ok("G9 L's override call: kind call, no recorded fall-through (DEP9 in the dump)", "opus-derived",
           lrow is not None and lrow[3] == "call" and lrow[5] is None and lrow[1] + lrow[2] == SP.B, f"{facts['L_call']}")
        frow = next((r for r in rows if r[1] == SP.F), None)
        ok("Gff a plain call row carries Ghidra's recorded fall-through", "opus-derived", frow is not None and frow[5] == SP.F + 5)
        ok("G7 a function list whose body differs stops (DEP7)", "opus-derived", bool(g7 and "DEP7" in g7))
        jrow = next((r for r in rows if r[1] == SP.J), None)
        ok("GJ a jmp under a CALL override is kind jump (its own class), so it does not fall into the barred X", "opus-derived",
           jrow is not None and jrow[3] == "jump" and facts.get("J_flow_type", "").find("CALL") >= 0, f"{jrow}; overridden flow {facts.get('J_flow_type')}")
        # GE: end to end through the builder (the tool side given by the spec's rows; r137_links_tool_test.py proves the
        # tool producer writes exactly those)
        gp = os.path.join(work, "g.json"); json.dump(lf, open(gp, "w"))
        tp = os.path.join(work, "t.json")
        json.dump(dict(lf, side="tool", decoder="spec rows", rows=[[f, a_, n, k, t, None] for f, a_, n, k, t in SP.EXPECTED_ROWS]), open(tp, "w"))
        rec = DEP.build(flp, barp, tp, gp)
        got = {int(d["entry"], 16): d["class"] for d in rec["dependents"]}
        ok("GE the builder over these links: the spec's dependents, all both; C2 in the at-entry-only list", "opus-derived",
           got == SP.EXPECTED_DEPENDENTS and [int(x, 16) for x in rec["dependent_by_out_of_barred_fall_through_at_entry_only"]] == SP.EXPECTED_AT_ENTRY_ONLY,
           f"{ {hex(k): v for k, v in got.items()} }")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for c in cases: print(("OK   " if c["ok"] else "FAIL ") + c["case"] + (f"  [{c['detail']}]" if c["detail"] else ""))
    passed = sum(c["ok"] for c in cases)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "check_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(a.module), "spec_sha256": sha(os.path.join(GH, "links_fixture_spec.py")),
           "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "passed": passed, "total": len(cases), "cases": cases, "facts": facts}
    if not a.no_ledger:
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"links_fixture_{res['utc']}.json"); json.dump(res, open(out, "x", encoding="utf-8"), indent=1); print("ledger:", out)
    print(f"{passed}/{len(cases)} OK")
    sys.exit(0 if passed == len(cases) else 1)


if __name__ == "__main__":
    main()
