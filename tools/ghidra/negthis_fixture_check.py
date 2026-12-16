"""READ_ONLY: judges r137_negthis.py on the Ghidra-decoded negative-`this` fixture (negthis_fixture_build.py) against
the hand-derived tools/ghidra/negthis_fixture_expected.json.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\negthis_fixture_check.py --work <fixture folder> [--no-ledger]

Per case: the three reason lists, the dropped list, the r27 list, the S1 / Q-A1 lists, the P2 flags where the case
states them (batch B-2b; the r26 counts are gone), or the stop; and, where the case states it, the sub-stratum result
of r137_negthis.substrata (batch B-3, r33 / P1), judged apart from the control strata. Built-in negative
controls: case 4 with the record stating no `this` at entry gives no member; case 0 with the access left out of the
reached set gives no member and one dropped entry; case 7 with every instruction reached but the jz path removed from
the graph would be unproven -- checked as case 3. The dump's trailer must hold the function list hash of the
manifest's bodies. Writes C:\\TSW_Analysis\\Ledger\\negthis_fixture_<UTC>.json unless --no-ledger (scratch runs)."""
import os, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_negthis as N, r137_negthis_dump as ND, r137_d10_dump as DD
F = lambda n: 0x401000 + 0x40 * n
LEDGER = r"C:\TSW_Analysis\Ledger"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
SHORT = dict(zip(("adj", "clob", "unp"), N.STRATA))


def record(this, facts, e):
    return {"signature": {"this_at_entry": this},
            "facts": [{"kind": "this_fields", "text": t, "addresses": [f"{e + o:#x}" for o in offs]} for t, offs in facts]}


DEFAULT_STATUS = {"tool": {"0x401000": "MAY_RETURN"}, "verifier": {"0x401000": "MAY_RETURN"}}


def pruner(x):
    """B-4 (r34): the two status inputs of a case (default: the fixture's only callee 0x401000 returns, both sides)."""
    st = x.get("status") or DEFAULT_STATUS
    return N.Pruner({int(k, 16): v for k, v in st["tool"].items()}, {int(k, 16): v for k, v in st["verifier"].items()})


def run_sub(fn, rec, reached, pr):
    """B-3 (r33 / P1): the sub-stratum result, judged apart from the control strata."""
    try:
        s = N.substrata(fn, rec, reached, pr)
    except N.StopList:
        return {"stop": True}
    e = fn["e"]
    return {"direct": [a - e for a in s["direct"]], "copied": [a - e for a in s["copied_register"]],
            "decided": [[a - e, t, res] for a, t, res in s["decided"]]}


def run(fn, rec, reached, pr=None):
    pr = pr or N.Pruner({0x401000: "MAY_RETURN"}, {0x401000: "MAY_RETURN"})
    try:
        r = N.evaluate(fn, rec, reached, pr)
    except N.StopList as s:
        return {"stop": True, "stoplist": [str(v) for v in s.args]}
    e = fn["e"]
    out = {k: [a - e for a in r["members"][s]] for k, s in SHORT.items()}
    out.update({"dropped": [[d["a"] - e, d["why"]] + (["mixed"] if d.get("mixed") else []) for d in r["dropped"]],
                "hint": [h["a"] - e for h in r["hint_excluded"]], "stop": False,
                "flags": [[c["a"] - e, c["base"], c["call_on_path"], c["call_since_copy"]] for c in r["candidates"] if c["derived"]],
                "seg": [h["a"] - e for h in r["seg_excluded"]], "x3b": [a - e for a in r["r29"]["excluded_3b"]],
                "c3c": [a - e for a in r["r29"]["candidate_3c"]],
                "pruned": [[a - e, f"{t:#x}"] for a, t in r["pruned_edges"]]})
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--no-ledger", action="store_true")
    ap.add_argument("--expected", default=os.path.join(GH, "negthis_fixture_expected.json")); a = ap.parse_args()
    man = json.load(open(os.path.join(a.work, "manifest.json")))
    dump = os.path.join(a.work, man["dump"])
    if sha(dump) != man["dump_sha256"]: raise SystemExit("[STOP] dump hash differs from the manifest")
    fns, tr = ND.load(dump)
    bodies = {int(e, 16): [tuple(r) for r in rs] for e, rs in man["functions"].items()}
    out = {"expected": a.expected, "expected_sha256": sha(a.expected), "dump_sha256": man["dump_sha256"],
           "script_sha256": sha(N.__file__), "dumper_sha256": tr["dumper_sha256"], "cases": {}, "controls": {}}
    bad = []
    if tr["function_list_sha256"] != DD.function_list_sha256(bodies): bad.append("trailer function_list_sha256")
    exp = json.load(open(a.expected))["cases"]
    if set(map(int, exp)) != {(e - 0x401000) // 0x40 for e in fns}: bad.append("case set differs from the dump")
    allr = lambda fn: {x[0] for x in fn["ins"]}
    for n, x in sorted(exp.items(), key=lambda t: int(t[0])):
        e = F(int(n)); fn = fns[e]
        reached = allr(fn) if x["reached"] is None else {e + o for o in x["reached"]}
        got = run(fn, record(x["this"], x["facts"], e), reached, pruner(x))
        want = {"stop": True} if x["stop"] else {**{k: x[k] for k in ("adj", "clob", "unp", "dropped", "hint", "stop")},
                                                 **{k: x.get(k, []) for k in ("seg", "x3b", "c3c")}}
        # B-2b (P2) "flags" and B-4 (r34) "pruned": compared exactly when the case states them; otherwise not compared
        cmp = dict(got)
        for key in ("flags", "pruned"):
            if x.get(key) is not None and not x["stop"]: want[key] = x[key]
            elif not got.get("stop"): cmp.pop(key, None)
        ok = got["stop"] if x["stop"] else cmp == want
        if "sub" in x:                                     # B-3: the sub-stratum result, when the case states it
            gs = run_sub(fn, record(x["this"], x["facts"], e), reached, pruner(x)); got["sub"] = gs
            ok = ok and gs == x["sub"]
        out["cases"][n] = {"ok": ok, "got": got}
        print(("OK  " if ok else "FAIL") + f" case {n}: {x['why']}" + ("" if ok else f" -> {got}"))
        if not ok: bad.append(f"case {n}")
    controls = {
        "4_no_this": (run(fns[F(4)], record(False, [], F(4)), allr(fns[F(4)])),
                      lambda g: not g["stop"] and not (g["adj"] or g["clob"] or g["unp"])),
        "0_unreached": (run(fns[F(0)], record(True, [], F(0)), allr(fns[F(0)]) - {F(0)}),
                        lambda g: not g["stop"] and not g["unp"] and g["dropped"] == [[0, "unreached access"]]),
        "8_load_path_cut": (run(fns[F(8)], record(True, [], F(8)), allr(fns[F(8)]) - {F(8) + 4}),
                            lambda g: not g["stop"] and g["unp"] == [6] and not g["clob"]),
        # Fable's built-in control of the r29 case table: [2] with the fact "+0x4" alone gives the same member through (1)
        "40_fact_positive_only": (run(fns[F(40)], record(True, [["reads this +0x4", [3]]], F(40)), allr(fns[F(40)])),
                                  lambda g: not g["stop"] and g["adj"] == [3] and g["c3c"] == []),
    }
    for k, (g, test) in controls.items():
        ok = test(g); out["controls"][k] = {"ok": ok, "got": g}
        print(("OK  " if ok else "FAIL") + f" control {k}" + ("" if ok else f" -> {g}"))
        if not ok: bad.append(f"control {k}")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out["bad"] = bad; out["utc"] = stamp
    total = len(exp) + len(controls)
    path = "(scratch: no ledger)"
    if not a.no_ledger:
        path = os.path.join(LEDGER, f"negthis_fixture_{stamp}.json"); k = 1
        while os.path.exists(path):                # never over an existing ledger (as record_check.py, 2026-11-15)
            k += 1; path = os.path.join(LEDGER, f"negthis_fixture_{stamp}_{k}.json")
        json.dump(out, open(path, "x"), indent=1)
    print(f"{total - len([b for b in bad if b.startswith(('case', 'control'))])}/{total} OK; ledger {path}")
    if bad: print("FAILURES: " + ", ".join(bad)); sys.exit(1)


if __name__ == "__main__":
    main()
