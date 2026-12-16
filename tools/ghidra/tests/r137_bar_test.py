"""Fixture check of tools/ghidra/r137_bar.py against the L cases of tools/ghidra/bar_expected.json (Fable's CASE TABLE L,
verbatim). L1 runs on the real appendix (Ledger\\r137_known_input_defects.json after table K); L2-L8 on variants of it
written into a temporary folder (one change each). The function list is the real one (a17c927f); formal names from
sop_gates._formal_names. Writes C:\\TSW_Analysis\\Ledger\\bar_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_bar_test.py [--module <path>] [--no-ledger]"""
import os, sys, json, copy, hashlib, tempfile, argparse, datetime, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, GH)
import sop_gates as S
APPX = r"C:\TSW_Analysis\Ledger\r137_known_input_defects.json"; APPX_PIN = "37a5b41e"
FL = r"C:\TSW_Analysis\descriptions\function_list_20261115T074120Z.json"; FL_PIN = "a17c927f"
EXPECTED = os.path.join(GH, "bar_expected.json")
E17 = [0x8417F0, 0x901280, 0x9013D1, 0xC62210, 0xC62530, 0x1110DA8, 0x16252DD]
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r137_bar.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    assert sha(APPX).startswith(APPX_PIN) and sha(FL).startswith(FL_PIN)
    spec = importlib.util.spec_from_file_location("r137_bar_ut", a.module); B = importlib.util.module_from_spec(spec); spec.loader.exec_module(B)
    formal = S._formal_names({}); base = json.load(open(APPX, encoding="utf-8"))
    tmp = tempfile.mkdtemp(prefix="bar_fx_")
    def variant(name, change):
        d = copy.deepcopy(base); change(d); p = os.path.join(tmp, name + ".json"); json.dump(d, open(p, "w", encoding="utf-8"), indent=1); return p
    def stops(fn):
        try: fn(); return False
        except SystemExit as e: return "[STOP]" in str(e)
    named = next(iter(sorted(formal)))                       # an address with a formal name (a function entry too)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    bar = B.load(APPX, FL, formal)
    case("L1", [e for e, _, _ in bar.entries] == sorted(E17) and bar.sha256 == sha(APPX) and all(s and r for _, s, r in bar.entries),
         f"{len(bar.entries)} entries")
    p2 = variant("L2", lambda d: d["named_known_limits"]["entries"].append({"function_entry": "0x401000", "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT"}))
    case("L2", 0x401000 not in B.load(p2, FL, formal).addresses and 0xE0053C not in bar.addresses, "named limits / candidate classes not on the list")
    p3a = variant("L3a", lambda d: d["entries"][0].pop("input_status")); p3b = variant("L3b", lambda d: d["entries"][0].__setitem__("input_status", "SOMETHING_ELSE"))
    case("L3", stops(lambda: B.load(p3a, FL, formal)) and stops(lambda: B.load(p3b, FL, formal)), "missing / unknown status word")
    p4 = variant("L4", lambda d: d["entries"].append({"function_entry": "0x401001", "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "x"}))
    case("L4", stops(lambda: B.load(p4, FL, formal)), "0x401001 is no function entry")
    p5 = variant("L5", lambda d: d["entries"].append({"function_entry": f"{named:#x}", "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "x"}))
    case("L5", stops(lambda: B.load(p5, FL, formal)), f"{named:#x} has a formal name")
    p6 = variant("L6", lambda d: d["entries"].append({"function_entry": "0x8417f0", "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "x"}))
    case("L6", stops(lambda: B.load(p6, FL, formal)), "0x8417F0 and 0x8417f0")
    case("L7", int("0x8417f0", 16) in bar.addresses, "export spelling 0x8417f0 is barred")
    case("L8", stops(lambda: B.load(APPX, FL, formal, required_sha256="0" * 64)) and B.load(APPX, FL, formal, required_sha256=sha(APPX)).sha256 == sha(APPX),
         "wrong required hash stops, right one loads")
    nob = stops(lambda: B.load(None, FL, formal)); emp = variant("empty", lambda d: d.__setitem__("entries", []))
    case("L-none (S9 / X5 basis, opus-derived)", nob and stops(lambda: B.load(emp, FL, formal)), "no path / empty list stop")
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "module": a.module, "module_sha256": sha(a.module),
           "checker_sha256": sha(os.path.abspath(__file__)), "expected_sha256": sha(EXPECTED), "appendix_sha256": sha(APPX),
           "cases": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"bar_fixture_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1); print("ledger:", out)
    print(f"{res['passed']}/{res['total']} OK; loader cases"); sys.exit(0 if res["passed"] == res["total"] else 1)


if __name__ == "__main__":
    main()
