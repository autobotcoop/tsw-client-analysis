"""READ_ONLY: judges r137_d10.py on the Ghidra-decoded D10 fixture (d10_fixture_build.py) against the hand-derived
tools/ghidra/d10_fixture_expected.json.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\d10_fixture_check.py --work <fixture folder>

Per case: the scan's this / at / end / end_at, and evaluate()'s names (D10 names + _rmw_literal) for a record that
states the expected result, with no difference reported. Built-in negative controls: a record stating the opposite
result (case 0, case 2) and a record stating a different read address (case 1) must each give a difference. The
dump's trailer must hold the function list hash of the manifest's bodies. Writes
C:\\TSW_Analysis\\Ledger\\d10_fixture_<UTC>.json unless --no-ledger (mutant runs, mutants.py)."""
import os, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_d10 as D, r137_d10_dump as DD
F = lambda n: 0x401000 + 0x40 * n
LEDGER = r"C:\TSW_Analysis\Ledger"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def record(this, at):
    facts = [{"kind": "signature", "text": D.THIS_FACT, "addresses": [f"{at:#x}"]}] if this else []
    return {"signature": {"this_at_entry": this}, "facts": facts}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True); ap.add_argument("--no-ledger", action="store_true")
    ap.add_argument("--expected", default=os.path.join(GH, "d10_fixture_expected.json")); a = ap.parse_args()
    man = json.load(open(os.path.join(a.work, "manifest.json")))
    dump = os.path.join(a.work, man["dump"])
    if sha(dump) != man["dump_sha256"]: raise SystemExit("[STOP] dump hash differs from the manifest")
    fns, tr = DD.load(dump)
    bodies = {int(e, 16): [tuple(r) for r in rs] for e, rs in man["functions"].items()}
    out = {"expected": a.expected, "expected_sha256": sha(a.expected), "dump_sha256": man["dump_sha256"],
           "scan_sha256": sha(D.__file__), "dumper_sha256": tr["dumper_sha256"], "cases": {}, "controls": {}}
    bad = []
    if tr["function_list_sha256"] != DD.function_list_sha256(bodies): bad.append("trailer function_list_sha256")
    exp = json.load(open(a.expected))["cases"]
    if set(map(int, exp)) != {(e - 0x401000) // 0x40 for e in fns}: bad.append("case set differs from the dump")
    for n, x in sorted(exp.items(), key=lambda t: int(t[0])):
        e = F(int(n)); fn = fns[e]
        want = {"this": x["this"], "at": None if x["at"] is None else e + x["at"], "end": x["end"], "end_at": e + x["end_at"]}
        try:
            got = D.scan(fn)
            names, diff = D.evaluate(fn, record(x["this"], e + x["at"] if x["this"] else None))
            ok = got == want and names == set(x["names"]) and diff is None
            res = {"scan": got, "names": sorted(names), "diff": diff}
        except D.StopList as s:
            ok, res = False, {"stoplist": [str(v) for v in s.args]}
        out["cases"][n] = {"ok": ok, **res}
        print(("OK  " if ok else "FAIL") + f" case {n}: {x['why']}" + ("" if ok else f" -> {res}"))
        if not ok: bad.append(f"case {n}")
    for n, rec in (("0", record(False, None)), ("2", record(True, F(2))), ("1", record(True, F(1)))):
        _, diff = D.evaluate(fns[F(int(n))], rec)
        out["controls"][n] = diff is not None
        print(("OK  " if diff is not None else "FAIL") + f" negative control case {n}: a wrong record gives a difference")
        if diff is None: bad.append(f"control {n}")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out["bad"] = bad; out["utc"] = stamp
    path = "(scratch: no ledger)"
    if not a.no_ledger:
        path = os.path.join(LEDGER, f"d10_fixture_{stamp}.json"); json.dump(out, open(path, "w"), indent=1)
    total = len(exp) + 3
    print(f"{total - len([b for b in bad if b.startswith(('case', 'control'))])}/{total} OK; ledger {path}")
    if bad: print("FAILURES: " + ", ".join(bad)); sys.exit(1)


if __name__ == "__main__":
    main()
