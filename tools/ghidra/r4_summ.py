"""READ_ONLY: the tool's callee summaries of every game function, the input of the R4 measurement copies of step (5)
(parts 5f-5i of HISTORY.md line 970's NEXT). Copy of next_batch\\step3_summ.py 8aab4657 with the inputs as arguments
(function list, out-of-body start list) instead of the pinned function list 20261113T040230Z; the layout is unchanged
(`s` rows: cleanup, four preservation, returns, reason[, unavailable callees]; `d`: every other key of each summary;
`external`, `catch_counts`, `oob_counts`, `proven_no_return`, `cycle`), plus the inputs' hashes.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r4_summ.py --function-list <fl> --oob <starts> [--out-dir C:\\TSW_Analysis\\descriptions]
Writes <out-dir>\\r4_summ_<UTC>.json (never overwrites)."""
import os, sys, json, time, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH); sys.setrecursionlimit(100000)
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--function-list", required=True); ap.add_argument("--oob", required=True)
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions"); a = ap.parse_args()
    import sop_gates as S, desc_flow as F
    t0 = time.time(); tool0 = sha(F.__file__)
    fl = json.load(open(a.function_list, encoding="utf-8"))
    ctx = S.context()
    ctx["body"] = {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in fl["functions"] if x["body"] and not x["external"]}
    F.add_relocations(ctx, S.P("TheSecretWorldDX11.exe")); F.add_oob_starts(ctx, a.oob, S.LOCKED_SHA256)
    sm = F.Summaries(ctx, set(ctx["body"]))
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = {"desc_flow_sha256": tool0, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc,
           "function_list": os.path.basename(a.function_list), "function_list_file_sha256": sha(a.function_list),
           "function_list_sha256": F.function_list_sha256(ctx["body"]), "oob_file_sha256": sha(a.oob),
           "rounds": sm.rounds, "proven_no_return": sorted(hex(f) for f in sm.nr), "cycle_members": len(sm.cycle),
           "cycle": sorted(hex(f) for f in sm.cycle), "catch_counts": sm.catch_counts, "oob_counts": sm.oob_counts,
           "external": {hex(f): v for f, v in sorted(sm.external.items())}, "s": {}, "d": {}}
    for f in sorted(ctx["body"]):
        s = sm.get(f)
        out["s"][hex(f)] = [s["cleanup"]] + [bool(s["pres"][r]) for r in F.SAVED] + [s["returns"], s.get("reason")] + \
            ([s.get("unavailable_callees")] if "unavailable_callees" in s else [])
        d = {k: v for k, v in s.items() if k not in ("pres", "cleanup", "returns", "reason", "unavailable_callees", "external_entrypoints")}
        if d: out["d"][hex(f)] = d
    assert sha(F.__file__) == tool0, "the tool changed during the run"
    p = os.path.join(a.out_dir, f"r4_summ_{utc}.json")
    if os.path.exists(p): raise SystemExit(f"[STOP] {p} exists")
    json.dump(out, open(p, "w"))
    print(len(out["s"]), "functions; rounds", out["rounds"], "cycle", out["cycle_members"], "nr", len(out["proven_no_return"]), f"{time.time() - t0:.0f}s", "tool", tool0[:8])
    print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
