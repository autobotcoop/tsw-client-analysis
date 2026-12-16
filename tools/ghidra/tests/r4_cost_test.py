"""Fixture check of tools/ghidra/r4_cost.py against CC1-CC7 of tools/ghidra/bar_expected.json (HISTORY.md line 1007 (ix),
Fable-derived; CC8 is a rule of the report). The tool (desc_flow.py) runs on a hand-assembled image (image base 0x400000,
no game file):
  C  0x401000  ret                              callee with a proven cleanup (0)
  U  0x401010  mov esp, eax; ret                callee without a proven cleanup
  F1 0x401020  call C; mov eax, [esp+4]; mov ecx, [eax+8]; ret   reads through an incoming argument only after a call
                                                with proven cleanup (an access is a read through a tracked value)
  F2 0x401030  call U; mov eax, [esp+4]; mov ecx, [eax+8]; ret   the same after a callee without proven cleanup
  F3 0x401040  mov eax, [esp+4]; mov ecx, [eax+8]; ret           no call
  G  0x401050  push ebx; call C; pop ebx; ret   saves ebx across such a call
  X  0x401070  ret                              barred (the bar list's one entry)
Writes C:\\TSW_Analysis\\Ledger\\r4_cost_fixture_<UTC>.json ({"passed", "total"}).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r4_cost_test.py [--module <copy>] [--no-ledger] [--fresh <out.json>]"""
import os, sys, re, json, struct, hashlib, argparse, datetime, tempfile, subprocess, importlib.util
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, GH)
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
BASE = 0x400000
C, U, F1, F2, F3, G, X = 0x401000, 0x401010, 0x401020, 0x401030, 0x401040, 0x401050, 0x401070
call = lambda at, to: b"\xe8" + struct.pack("<i", to - (at + 5))
CODE = {C: b"\xc3", U: b"\x89\xc4\xc3", F1: call(F1, C) + b"\x8b\x44\x24\x04\x8b\x48\x08\xc3", F2: call(F2, U) + b"\x8b\x44\x24\x04\x8b\x48\x08\xc3",
        F3: b"\x8b\x44\x24\x04\x8b\x48\x08\xc3", G: b"\x53" + call(G + 1, C) + b"\x5b\xc3", X: b"\xc3"}


def ctx_fixture():
    img = bytearray(0x10000)
    for a, b in CODE.items(): img[a - BASE:a - BASE + len(b)] = b
    return {"img": img, "B": BASE, "body": {a: [(a, a + len(b) - 1)] for a, b in CODE.items()}}


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--module", default=os.path.join(GH, "r4_cost.py")); ap.add_argument("--no-ledger", action="store_true")
    ap.add_argument("--fresh", help="(internal) the simple_call_rule elements of the unpatched tool, written by a fresh process")
    a = ap.parse_args()
    import desc_flow as F
    if a.fresh:                                                      # CC7: a fresh process that never replaced the call handling
        summ_el = load("r4_cost_fresh", a.module).measure(F, ctx_fixture(), sorted(CODE), "simple_call_rule")
        json.dump({k: [list(x) for x in v] for k, v in summ_el.items()}, open(a.fresh, "w")); return
    M = load("r4_cost_ut", a.module)
    import r137_dependents as DEP, r4_figures as R
    rows = []
    def case(cid, ok, detail=""): rows.append({"case": cid, "ok": bool(ok), "detail": detail}); print(("OK  " if ok else "FAIL"), cid, detail, flush=True)
    def stops(fn, *x, **k):
        try: fn(*x, **k); return None
        except SystemExit as e: return str(e)
        except Exception as e: return f"not a stop: {e!r}"
    tmp = tempfile.mkdtemp(prefix="r4cost_fx_")
    def w(name, obj):
        p = os.path.join(tmp, name); json.dump(obj, open(p, "w")); return p
    body = {a_: [(a_, a_ + len(b) - 1)] for a_, b in CODE.items()}
    fl = w("fl.json", {"functions": [{"entry": hex(e), "source": "DEFAULT", "external": False, "body": [[hex(s), hex(t)] for s, t in body[e]]} for e in sorted(CODE)]})
    barp = w("bar.json", {"entries": [{"function_entry": hex(X), "input_status": "FUNCTION_BOUNDARY_INPUT_DEFECT", "reason": "fixture"}]})
    oob = w("oob.json", {"fixture": True})
    bar = R.load_bar(barp, fl, {})
    def deprec(entries, flc=None, name="deps.json"):
        return w(name, {"artifact": "r137_dependents", "function_list_sha256": flc or DEP.function_list_sha256(body), "function_list_file_sha256": sha(fl),
                        "bar_list_sha256": bar.sha256, "dependents": [{"entry": hex(e)} for e in entries]})
    dp = deprec([F1])
    ctx = ctx_fixture(); uni = sorted(CODE)
    tool0, own0 = sha(F.__file__), F.Machine.call
    keep = M.measure(F, ctx, uni, "keep_all_bound")
    simple = M.measure(F, ctx_fixture(), uni, "simple_call_rule")                     # after the keep run: no residue (CC7)
    after = F.Machine.call is own0
    has = lambda el, name, f: any(x[0] == f for x in el[name])
    # CC1
    s1 = stops(lambda: M.call_rule(F, "third").__enter__())
    src = open(a.module, encoding="utf-8").read()
    code_only = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
    doc_end = code_only.index('"""', code_only.index('"""') + 3) + 3; code_only = code_only[doc_end:]
    case("CC1", M.VARIANTS == ("simple_call_rule", "keep_all_bound") and bool(s1 and "CC1" in s1)
         and not re.search(r"prologue|\bv3\b|heuristic", code_only, re.I), f"{s1}; no prologue-end value or v3 code in the script")
    # CC5 (and CC3 on its fixture)
    deps = R.load_dependents(dp, sha(dp), DEP.function_list_sha256(body), sha(fl), bar.sha256)
    fk, fs = M.figures(keep, bar, deps), M.figures(simple, bar, deps)
    c = M.cost(fs, fk)
    case("CC5", has(keep, "accesses: argument", F1) and not has(simple, "accesses: argument", F1)
         and has(keep, "accesses: argument", F2) == has(simple, "accesses: argument", F2) and has(keep, "accesses: argument", F3) and has(simple, "accesses: argument", F3)
         and has(keep, "preservation: ebx", G) and not has(simple, "preservation: ebx", G)
         and c["accesses: argument"]["raw"]["numerator"] == 1 and c["accesses: argument"]["barred_dependent"]["numerator"] == 1 and c["accesses: argument"]["credited"]["numerator"] == 0
         and c["functions_with_fact: argument"]["raw"]["numerator"] == 1,
         f"argument accesses keep / simple {fk['accesses: argument']['raw']} / {fs['accesses: argument']['raw']}; cost {c['accesses: argument']}; G ebx keep {has(keep, 'preservation: ebx', G)}")
    ok3 = all(v["raw"] == v["barred"] + v["barred_dependent"] + v["credited"] for f in (fk, fs) for v in f.values()) \
        and all(sum(f[f"accesses: {k}"][p] for k in M.KINDS) == f["accesses: total"][p] for f in (fk, fs) for p in M.PARTS) \
        and set(fk) >= {"accesses: total", "summaries_with_proven_cleanup", "preservation: ebx", "preservation: esi", "preservation: edi", "preservation: ebp"} \
        and fk["summaries_with_proven_cleanup"]["barred"] == 1 and all(isinstance(x["numerator"], int) and isinstance(x["simple_call_rule"], int) for v in c.values() for x in v.values())
    case("CC3", ok3, f"figures {sorted(fk)[:4]}...; barred X in the cleanup figure {fk['summaries_with_proven_cleanup']['barred']}")
    # CC6
    s6 = stops(M.cost, fk, fs)
    case("CC6", bool(s6 and "CC6" in s6), s6 or "no stop")
    # CC2 (prepare, check_result) and CC4
    body_, formal_, bar_, deps_, inputs, prov, frz = M.prepare(fl, barp, dp, sha(dp), oob)
    hist = M.historical_context()
    res = {"variants": list(M.VARIANTS), "figures": {"simple_call_rule": fs, "keep_all_bound": fk}, "inputs": inputs, "validation_provenance": prov,
           "designated": False, "freeze_record": None, "historical_context": hist}
    other = deprec([F1], flc="0" * 64, name="deps_other.json")
    s2 = {"other list": stops(M.prepare, fl, barp, other, sha(other), oob), "not pinned": stops(M.prepare, fl, barp, dp, "0" * 64, oob),
          "no verifier hash": stops(M.check_result, dict(res, validation_provenance={"note": M.VERIFIER_NOTE})),
          "an input missing": stops(M.check_result, dict(res, inputs={k: v for k, v in inputs.items() if k != "dependents_sha256"})),
          "designated without a freeze record": stops(M.check_result, dict(res, designated=True)),
          "a third variant": stops(M.check_result, dict(res, variants=list(M.VARIANTS) + ["v"], figures=dict(res["figures"], v={})))}
    frp = w("freeze.json", {"artifact": "r137_freeze_record", "bar_list": {"sha256": bar.sha256}, "function_list": {"file_sha256": sha(fl)}})
    *_, frz2 = M.prepare(fl, barp, dp, sha(dp), oob, frp, sha(frp))
    case("CC2", M.check_result(res) and prov == {"verifier_sha256": sha(os.path.join(GH, "r137_verify.py")), "note": "provenance only: the verifier executes no coverage variant"}
         and all(s2.values()) and frz2 == {"file": "freeze.json", "sha256": sha(frp)} and not re.search(r"import\s+r137_verify|r137_verify\s+as|r137_verify\.(?!py)", code_only)
         and '"designated": bool(frz) and not a.control' in src, "; ".join(f"{k}: {'stop' if v else 'NO STOP'}" for k, v in s2.items()))
    ruling = open(M.RULING, encoding="utf-8").read().splitlines()
    case("CC4", hist == [l.strip() for l in ruling[86:90]] and hist[0] == "pre-adoption v3-heuristic comparison" and "frontier_measure" not in code_only
         and stops(M.check_result, dict(res, historical_context=hist[:3])) is not None, f"{hist}")
    # CC7
    try:
        with M.call_rule(F, "keep_all_bound"): raise ValueError("inside")
    except ValueError: pass
    fresh_p = os.path.join(tmp, "fresh.json")
    r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--module", a.module, "--fresh", fresh_p], capture_output=True, text=True)
    fresh = json.load(open(fresh_p)) if os.path.exists(fresh_p) else {}
    case("CC7", sha(F.__file__) == tool0 and after and F.Machine.call is own0 and fresh == {k: [list(x) for x in v] for k, v in simple.items()},
         f"tool file unchanged; call handling restored after the run and after an exception; simple figures equal a fresh process: {fresh == {k: [list(x) for x in v] for k, v in simple.items()}} (rc {r.returncode})")
    out = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "checker_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(a.module), "tool_sha256": tool0, "expected_sha256": sha(os.path.join(GH, "bar_expected.json")),
           "cases": rows, "passed": sum(x["ok"] for x in rows), "total": len(rows)}
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"r4_cost_fixture_{out['utc']}.json"); json.dump(out, open(p, "x"), indent=1); print("ledger:", p)
    print(f"{out['passed']}/{out['total']} OK")
    sys.exit(0 if out["passed"] == out["total"] else 1)


if __name__ == "__main__":
    main()
