"""Fixture check of tools/ghidra/r137_links_tool.py (step (5) part 5d of HISTORY.md line 970's NEXT) on the image of
tools/ghidra/links_fixture_spec.py, decoded by the real desc_flow.decode (no game file is read):
  T10 (DEP10 on the tool side, Fable-derived rule) the rows equal the spec's, the rows the Ghidra producer gives on the
      same bytes (links_fixture_check.py, case DEP10); no row for N1
  TC  (opus-derived) every canonical class desc_flow.xclass can return has a kind; UNCLASSIFIED_CONTROL_TRANSFER -> fall
      (cast (c10) names three classes that do not fall through; the harder side, a note for Fable)
  TE  (opus-derived) end to end: the builder over this producer's link file and the spec's rows as the Ghidra side
      (with Ghidra's recorded fall-throughs) gives the spec's dependents, all `both`
Writes C:\\TSW_Analysis\\Ledger\\links_tool_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_links_tool_test.py [--module <path>] [--no-ledger]"""
import os, re, sys, json, hashlib, argparse, datetime, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, GH)
import links_fixture_spec as SP, r137_bar, r137_dependents as DEP, desc_flow as F
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
GFF = {SP.F: SP.F + 5, SP.L: None, SP.B: SP.B + 5, SP.K: None, SP.X: SP.X + 1, SP.G: SP.G + 5, SP.J: SP.J + 5}    # Ghidra's recorded fall-throughs (facts of links_fixture_check.py)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r137_links_tool.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r137_links_tool_ut", a.module); M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    tmp = tempfile.mkdtemp(prefix="links_tool_fx_")
    pe = SP.build_pe(); img = bytearray(0x3000); img[0x1000:0x1400] = pe[0x200:0x600]
    body = {e: [tuple(r) for r in rs] for e, rs in SP.BODIES.items()}
    ctx = {"img": img, "B": 0x400000, "body": body}
    try:
        got = M.link_rows(F, ctx, body, set(SP.BARRED))
        core = sorted((r[0], r[1], r[2], r[3], r[4]) for r in got)
        case("T10", core == SP.EXPECTED_ROWS and not any(r[0] == SP.N1 for r in got) and all(r[5] is None for r in got),
             f"{len(core)} rows; differ {sorted(set(map(str, core)) ^ set(map(str, SP.EXPECTED_ROWS)))[:4]}")
    except BaseException as e:
        got = []; case("T10", False, f"error {e!r}")
    src = open(F.__file__, encoding="utf-8").read()
    xc_src = src[src.index("def xclass"):src.index("CALL_CLASSES =")] if "def xclass" in src else ""
    names = set(re.findall(r'"([A-Z_]+)"', xc_src)) | set(F.COND_CLASSES)
    names = {n for n in names if n.endswith(("CALL", "JUMP", "RET", "CLEANUP", "TRAP", "TRANSFER"))}
    case("TC", bool(names) and names <= set(M.KIND) and M.KIND.get("UNCLASSIFIED_CONTROL_TRANSFER") == "fall",
         f"classes in xclass {sorted(names)}; missing {sorted(names - set(M.KIND))}")
    flp = os.path.join(tmp, "function_list.json"); json.dump(SP.function_list(), open(flp, "w"))
    barp = os.path.join(tmp, "bar.json"); json.dump(SP.bar_list(), open(barp, "w"))
    bar = r137_bar.load(barp, flp, {})
    base = {"artifact": "r137_links", "function_list_sha256": DEP.function_list_sha256(body), "function_list_file_sha256": sha(flp),
            "bar_list_sha256": bar.sha256, "producer_sha256": sha(a.module)}
    tp = os.path.join(tmp, "t.json"); json.dump(dict(base, side="tool", decoder="desc_flow.py " + sha(F.__file__), rows=got), open(tp, "w"))
    gp = os.path.join(tmp, "g.json"); json.dump(dict(base, side="ghidra", decoder="spec rows", rows=[[f, a_, n, k, t, GFF[a_]] for f, a_, n, k, t in SP.EXPECTED_ROWS]), open(gp, "w"))
    try:
        rec = DEP.build(flp, barp, tp, gp); cls = {int(d["entry"], 16): d["class"] for d in rec["dependents"]}
        case("TE", cls == SP.EXPECTED_DEPENDENTS and [int(x, 16) for x in rec["dependent_by_out_of_barred_fall_through_at_entry_only"]] == SP.EXPECTED_AT_ENTRY_ONLY,
             f"{ {hex(k): v for k, v in cls.items()} }")
    except BaseException as e:
        case("TE", False, f"error {e!r}")
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(a.module), "spec_sha256": sha(os.path.join(GH, "links_fixture_spec.py")), "decoder_sha256": sha(F.__file__),
           "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"links_tool_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
