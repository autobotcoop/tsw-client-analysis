"""Fixture check of tools/ghidra/r137_dependents.py (step (5) part 5c of HISTORY.md line 970's NEXT) against
tools/ghidra/bar_expected.json TABLE r81-r85 (dependents record): DEP1-DEP7 and DEP9 (Fable's case texts, verbatim
there; every id must be present and not superseded), and two opus-derived cases: C11 (an out-of-barred fall-through at
the entered function's entry makes its holders dependent and is listed apart, cast (c11)) and C12 (a fall-through
between two non-barred functions is no link, cast (c12)). DEP8 (the control on the game) and DEP10 (the Ghidra dump)
are not fixture cases of this script. Synthetic function list, bar list and link files; no game file is read.
Writes C:\\TSW_Analysis\\Ledger\\dependents_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r137_dependents_test.py [--module <path>] [--no-ledger]"""
import os, sys, json, hashlib, argparse, datetime, tempfile, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, GH)
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
ST = "FUNCTION_BOUNDARY_INPUT_DEFECT"
L, B, C, F, G, K, P, H, Y, D = 0x0f00, 0x1000, 0x1100, 0x2000, 0x3000, 0x4000, 0x5000, 0x6000, 0x6100, 0x7000
IDS = ["DEP1", "DEP2", "DEP3", "DEP4", "DEP5", "DEP6", "DEP7", "DEP9"]
hx = lambda a: f"{a:#x}"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r137_dependents.py")); ap.add_argument("--no-ledger", action="store_true")
    a = ap.parse_args()
    spec = importlib.util.spec_from_file_location("r137_dependents_ut", a.module); M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)
    exp = json.load(open(os.path.join(GH, "bar_expected.json"), encoding="utf-8"))
    byid = {}
    for c in exp["cases"]: byid.setdefault(c["id"], []).append(c)
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail)
    def stops(fn, *args, **kw):
        try: fn(*args, **kw); return None
        except SystemExit as e: return str(e)
    live = [i for i in IDS if byid.get(i) and not any(c.get("superseded_by") for c in byid[i])]
    case("expected-ids", live == IDS, f"present and not superseded: {len(live)} of {len(IDS)}")
    tmp = tempfile.mkdtemp(prefix="deps_fx_")
    def w(name, obj):
        p = os.path.join(tmp, name); json.dump(obj, open(p, "w"), indent=1); return p
    funcs = {L: "DEFAULT", B: "DEFAULT", C: "DEFAULT", F: "DEFAULT", G: "DEFAULT", K: "DEFAULT", P: "USER_DEFINED", H: "DEFAULT", Y: "DEFAULT", D: "DEFAULT"}
    body = {e: [(e, e + 0xff)] for e in funcs}
    fl = w("function_list.json", {"functions": [{"entry": hx(e), "source": s, "external": False, "body": [[hx(lo), hx(hi)] for lo, hi in body[e]]}
                                                 for e, s in funcs.items()]})
    barp = w("bar.json", {"entries": [{"function_entry": hx(B), "input_status": ST, "reason": "fixture"}]})
    barsha = sha(barp); flc = M.function_list_sha256(body); flf = sha(fl)
    def links(name, side, rws, **over):
        d = {"artifact": "r137_links", "side": side, "function_list_sha256": flc, "function_list_file_sha256": flf, "bar_list_sha256": barsha,
             "producer_sha256": "p" * 64, "decoder": f"{side}-fixture", "rows": rws}
        d.update(over); return w(name, d)
    rF = [F, F + 0x10, 5, "call", [B], None]; rG = [G, G + 0x10, 5, "call", [F], None]
    rK = [K, K + 0x10, 2, "jump", [B + 0x10], None]; rL = [L, L + 0xfb, 5, "call", [H], None]; rP = [P, P + 0x10, 5, "call", [L], None]
    base = [rF, rG, rK, rL, rP]
    def run(tool_rows, ghidra_rows, tag):
        return M.build(fl, barp, links(f"t_{tag}.json", "tool", tool_rows), links(f"g_{tag}.json", "ghidra", ghidra_rows))
    cls = lambda r: {d["entry"]: d["class"] for d in r["dependents"]}
    # DEP1: F, G, K, L, P dependent, all `both`; the other three classes empty
    r1 = run(base, base, "dep1")
    c1 = cls(r1)
    case("DEP1", c1 == {hx(x): "both" for x in (F, G, K, L, P)} and all(r1["counts"][g][k] == 0 for g in r1["counts"] for k in ("tool_only", "ghidra_only", "union_only")),
         f"{c1}")
    # DEP2 / DEP3: the link F -> B in one set only
    r2 = run(base, [rG, rK, rL, rP], "dep2"); c2 = cls(r2)
    case("DEP2", c2.get(hx(F)) == "tool_only" and c2.get(hx(G)) == "tool_only" and all(c2.get(hx(x)) == "both" for x in (K, L, P)), f"{c2}")
    r3 = run([rG, rK, rL, rP], base, "dep3"); c3 = cls(r3)
    case("DEP3", c3.get(hx(F)) == "ghidra_only" and c3.get(hx(G)) == "ghidra_only" and all(c3.get(hx(x)) == "both" for x in (K, L, P)), f"{c3}")
    # DEP4: G -> F in the tool's set only, F -> B in the Ghidra set only: F ghidra_only, G union_only
    r4 = run([rG, rK, rL, rP], [rF, rK, rL, rP], "dep4"); c4 = cls(r4)
    case("DEP4", c4.get(hx(F)) == "ghidra_only" and c4.get(hx(G)) == "union_only", f"F {c4.get(hx(F))}, G {c4.get(hx(G))}")
    # DEP5: the classes are disjoint and add up to the total, per group; a barred function is in no class
    ok5 = True
    for r in (r1, r2, r3, r4):
        for g, cnt in r["counts"].items():
            ok5 &= sum(cnt[k] for k in ("both", "tool_only", "ghidra_only", "union_only")) == cnt["total"] == sum(1 for d in r["dependents"] if d["group"] == g)
        ok5 &= hx(B) not in cls(r) and r["counts"]["named"]["total"] == 1 and r["total"] == len(r["dependents"])
    case("DEP5", ok5, f"DEP4 counts {r4['counts']}")
    # DEP6: the record names the hashes; each dependent has its class and barred functions; each FALL_THROUGH link
    # has the six fields
    import desc_flow
    six = {"source_function", "source_instruction", "barred_function", "target_address", "kind", "at_entry"}
    fts = r1["fall_through_links"]
    ok6 = (r1["function_list_sha256"] == desc_flow.function_list_sha256(body) and r1["function_list_file_sha256"] == flf
           and r1["bar_list_sha256"] == barsha and r1["tool_decoder"] == "tool-fixture" and len(r1["ghidra_links_sha256"]) == 64
           and len(r1["tool_links_sha256"]) == 64 and r1["script_sha256"] == sha(a.module)
           and all(d["barred"] == [hx(B)] and d["class"] for d in r1["dependents"])
           and len(fts) == 2 and all(six <= set(x) and x["kind"] == "FALL_THROUGH" for x in fts)
           and {(x["side"], x["source_function"], x["target_address"], x["at_entry"]) for x in fts} == {("tool", hx(L), hx(B), True), ("ghidra", hx(L), hx(B), True)})
    case("DEP6", ok6, f"fall-through links {[(x['side'], x['source_function'], x['target_address']) for x in fts]}")
    # DEP7: a link file of another function list (content or file hash), of another bar list, or of the wrong side -> STOP
    g_ok = links("g_ok.json", "ghidra", base)
    s7 = [stops(M.build, fl, barp, links("t_c.json", "tool", base, function_list_sha256="0" * 64), g_ok),
          stops(M.build, fl, barp, links("t_f.json", "tool", base, function_list_file_sha256="0" * 64), g_ok),
          stops(M.build, fl, barp, links("t_b.json", "tool", base, bar_list_sha256="0" * 64), g_ok),
          stops(M.build, fl, barp, links("t_s.json", "ghidra", base), g_ok)]
    case("DEP7", all(x and "DEP7" in x for x in s7), "content hash / file hash / bar list / side: all stop")
    # DEP9: a call under a no-return override followed by B's entry: no recorded fall-through, the class says it falls
    # through -> the link is in the Ghidra set (here only there: L and P are ghidra_only)
    r9 = run([rF, rG, rK, rP], base, "dep9"); c9 = cls(r9)
    case("DEP9", c9.get(hx(L)) == "ghidra_only" and c9.get(hx(P)) == "ghidra_only"
         and any(x["side"] == "ghidra" and x["source_function"] == hx(L) and x["at_entry"] for x in r9["fall_through_links"]), f"L {c9.get(hx(L))}, P {c9.get(hx(P))}")
    # C11 (opus-derived, cast (c11)): B's last instruction falls through into C's entry; D calls C -> C and D dependent,
    # listed under dependent_by_out_of_barred_fall_through_at_entry_only
    rB = [B, B + 0xfe, 2, "fall", [], None]; rD = [D, D + 0x10, 5, "call", [C], None]
    r11 = run(base + [rB, rD], base + [rB, rD], "c11"); c11 = cls(r11)
    case("C11", c11.get(hx(C)) == "both" and c11.get(hx(D)) == "both" and r11["dependent_by_out_of_barred_fall_through_at_entry_only"] == [hx(C), hx(D)]
         and any(x["direction"] == "out_of_barred" and x["at_entry"] and x["target_function"] == hx(C) for x in r11["fall_through_links"]),
         f"C {c11.get(hx(C))}, D {c11.get(hx(D))}; at-entry-only list {r11['dependent_by_out_of_barred_fall_through_at_entry_only']}")
    # C12 (opus-derived, cast (c12)): H falls through into Y's entry, Y calls B -> Y dependent, H not
    rH = [H, H + 0xfe, 2, "fall", [], None]; rY = [Y, Y + 0x10, 5, "call", [B], None]
    r12 = run(base + [rH, rY], base + [rH, rY], "c12"); c12 = cls(r12)
    case("C12", c12.get(hx(Y)) == "both" and hx(H) not in c12 and not any(x["source_function"] == hx(H) for x in r12["fall_through_links"]),
         f"Y {c12.get(hx(Y))}, H {c12.get(hx(H))}")
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(a.module), "expected_sha256": sha(os.path.join(GH, "bar_expected.json")), "cases": rows,
           "passed": sum(r["ok"] for r in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"dependents_fixture_{out['utc']}.json"); json.dump(out, open(p, "w"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
