"""READ_ONLY: check of the compiled catch-continuation fixture (Rev 1.37 amendment 14; ruling 2026-11-15 on the step 5b
paper, Q2). Fixture built by catch_fixture_build.py; expectations in catch_fixture_expected.json (from the compiler
listing and linker map only, next_batch\\catch_expected_gen.py).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\catch_fixture_check.py --work <folder> [--expected <file>]
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\catch_fixture_check.py --compare <folder A> <folder B>

    fixture_kind: COMPILED_CATCH_CONTINUATION_FIXTURE

Both sides read through their canonical exports (desc_flow.Summaries.export, r137_verify.export_function); nothing is
converted. JUDGED AGAINST THE EXPECTED FILE, per side: external_entrypoints on the contractual fields (address,
entry_kind, handler_address; direct-transfer records: their six fields) in exported order (S3.9, amendment 14); its
schema (contractual fields present, beside them only the named diagnostic fields of drafting note n12: the tool's
source_address, the verifier's owning_funcinfo_address / parse_status; addresses as hex text); primary reason
EXTERNAL_NON_ENTRY_ENTRYPOINT exactly when records are expected; all four preservations NO_PASS under it.
JUDGED CROSS-SIDE (tool against verifier): return summary, cleanup, preservation, status, primary and contributing
reasons, every S3.9 detail list in exported order (external_entrypoints on contractual fields; unclassified_transfers
on instruction_address / instruction_bytes, follow-up ruling Q7), the instruction level (address, bytes, canonical
class, successors, entry-reachable list, ret count) with the S3.12 FWAIT normalization (s312_fwait; every use listed).
GHIDRA SETUP (judged): every start decoded, no body byte without an instruction.
Reported, not judged: the catch-parse counts of both sides.
Writes C:\\TSW_Analysis\\Ledger\\catch_fixture_<UTC>.json; exit 0 only when every judgment passes.
--compare: two builder runs in two empty folders must agree on the manifest (but the run id) and on the SHA-256 of
every artifact file. Writes C:\\TSW_Analysis\\Ledger\\catch_fixture_compare_<UTC>.json; exit 2 on a difference."""
import os, sys, json, re, hashlib, argparse, datetime
import pefile
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH); sys.setrecursionlimit(100000)
import desc_flow as F
import r137_verify as V
from s312_fwait import fwait_normalize
KIND, SUITE = "COMPILED_CATCH_CONTINUATION_FIXTURE", "COMPILED_CATCH_CONTINUATION_CASES"
# fixture kind -> suite; the hand-assembled order fixture (ruling B-H4, catch_order_fixture_build.py) is judged the same way
KINDS = {KIND: SUITE, "HAND_ASSEMBLED_CATCH_ORDER_FIXTURE": "HAND_ASSEMBLED_CATCH_ORDER_CASES"}
EXPECTED = os.path.join(GH, "catch_fixture_expected.json")
EXT = "EXTERNAL_NON_ENTRY_ENTRYPOINT"
EE_CATCH = ["address", "entry_kind", "handler_address"]
EE_DIRECT = ["address", "entry_kind", "source_address", "source_function", "source_body_status", "source_location_context"]
EE_DIAG = {"source_address", "owning_funcinfo_address", "parse_status"}        # n12: named diagnostic fields (catch records)
EE_ADDR = {"address", "handler_address", "source_address", "source_function", "owning_funcinfo_address"}
SUMMARY = ("return_summary", "cleanup", "preservation", "normal_return_status", "primary_reason", "contributing_reasons")
ARTIFACTS = ("build_log", "exe", "function_list", "oob_starts", "inbound_index", "catch_index", "verifier_dump")
HEX = re.compile(r"0x[0-9a-f]+")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def contract(recs):
    return [{k: r.get(k) for k in (EE_CATCH if r.get("entry_kind") == "CATCH_CONTINUATION" else EE_DIRECT)} for r in recs or []]


def ee_schema(recs):
    bad = []
    for r in recs or []:
        fields = EE_CATCH if r.get("entry_kind") == "CATCH_CONTINUATION" else EE_DIRECT
        if not set(fields) <= set(r): bad.append(f"{r.get('address')}: contractual field missing")
        extra = set(r) - set(fields) - (EE_DIAG if fields is EE_CATCH else set())
        if extra: bad.append(f"{r.get('address')}: fields outside contract / named diagnostics {sorted(extra)}")
        for q in EE_ADDR & set(r):
            if r[q] is not None and not (isinstance(r[q], str) and HEX.fullmatch(r[q])): bad.append(f"{r.get('address')}: {q} not hex text")
    return bad


def judge(x, e):
    """Differences of one side's export from the expected record."""
    d = []
    ee = x.get("external_entrypoints") or []
    d += [f"schema: {b}" for b in ee_schema(ee)]
    if contract(ee) != e["external_entrypoints"]: d.append(f"external_entrypoints {contract(ee)} != {e['external_entrypoints']}")
    if (x["primary_reason"] == EXT) != e["external_reason"]: d.append(f"primary reason {x['primary_reason']} (external expected: {e['external_reason']})")
    if e["preservation_all_no_pass"] and any(v != "NO_PASS" for v in x["preservation"].values()): d.append(f"preservation {x['preservation']}")
    return d


def cross(t, v):
    d = [k for k in SUMMARY if t.get(k) != v.get(k)]
    for k in sorted((set(t) | set(v)) & set(V.DETAIL_KEYS)):
        a, b = t.get(k), v.get(k)
        if k == "unclassified_transfers":
            a = [[r["instruction_address"], r["instruction_bytes"]] for r in a or []]; b = [[r["instruction_address"], r["instruction_bytes"]] for r in b or []]
        elif k == "external_entrypoints": a, b = contract(a), contract(b)
        if a != b: d.append(f"detail {k}")
    tn, treach, uses, refused = fwait_normalize(t["instructions"], v["instructions"], t["entry_reachable_instructions"])
    cut = lambda L: [(i["address"], i["bytes"], i["canonical_control_transfer_classification"],
                      sorted((e["successor_instruction_address"] or "", e["successor_kind"]) for e in i["successors"])) for i in L]
    if cut(tn) != cut(v["instructions"]): d.append("instruction level (address, bytes, class, successors)")
    if treach != v["entry_reachable_instructions"]: d.append("entry-reachable instructions")
    if t["ret_count"] != v["ret_count"]: d.append("ret count")
    d += [f"S3.12 candidate refused: {r}" for r in refused]
    return d, uses


def compare(wa, wb):
    D = []; L = lambda w, n: json.load(open(os.path.join(w, n), encoding="utf-8"))
    ma, mb = L(wa, "manifest.json"), L(wb, "manifest.json")
    if not ma.get("run_id") or ma.get("run_id") == mb.get("run_id") or os.path.abspath(wa) == os.path.abspath(wb):
        D.append("not two independent runs (run_id / work folder)")
    for k in sorted((set(ma) | set(mb)) - {"run_id"}):
        if ma.get(k) != mb.get(k): D.append(f"manifest: {k} differs")
    files = lambda w, m: {k: {"file": m[k], "sha256": sha(os.path.join(w, m[k]))} for k in ARTIFACTS}
    art = [files(wa, ma), files(wb, mb)]
    D += [f"artifact file {k} differs" for k in ARTIFACTS if art[0][k]["sha256"] != art[1][k]["sha256"]]
    res = {"suite": SUITE, "check": "reproducibility of the Ghidra export of the compiled fixture (two runs, two new projects)",
           "work_folders": [os.path.abspath(wa), os.path.abspath(wb)], "run_ids": [ma.get("run_id"), mb.get("run_id")],
           "artifacts": art, "differences": D, "identical": not D, "utc": now(), "checker_sha256": sha(os.path.abspath(__file__))}
    path = os.path.join(r"C:\TSW_Analysis\Ledger", f"catch_fixture_compare_{res['utc']}.json"); json.dump(res, open(path, "w"), indent=1)
    for d in D: print("  DIFFERENCE", d)
    print(("IDENTICAL " if not D else "[DIFFERENT] ") + path)
    return 0 if not D else 2


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work"); ap.add_argument("--compare", nargs=2)
    ap.add_argument("--expected", default=EXPECTED); ap.add_argument("--no-ledger", action="store_true"); args = ap.parse_args()
    if args.compare: sys.exit(compare(*args.compare))
    W = lambda n: os.path.join(args.work, n)
    spec = json.load(open(args.expected, encoding="utf-8"))
    if KINDS.get(spec["_fixture_kind"]) != spec["_suite"]: raise SystemExit("[STOP] expected file of another suite")
    man = json.load(open(W("manifest.json")))
    if man.get("fixture_kind") != spec["_fixture_kind"]: raise SystemExit("[STOP] the work folder holds another fixture")
    exe_sha = sha(W(man["exe"]))
    if exe_sha != man["exe_sha256"] or exe_sha != spec["_exe_sha256"]: raise SystemExit("[STOP] exe differs from manifest / expected file")
    fl = json.load(open(W(man["function_list"])))
    body = {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in fl["functions"]}
    if fl.get("exe_sha256") != exe_sha or fl.get("function_list_sha256") != F.function_list_sha256(body):
        raise SystemExit("[STOP] function-list artifact not of this fixture")
    cases = {int(c["function"], 16): c for c in spec["cases"]}
    if set(cases) != set(body): raise SystemExit("[STOP] the expected file does not cover the fixture's functions exactly")
    setup_bad = [r["address"] for r in man["ghidra_decode"] if not r["decoded_by_ghidra"]] + man["body_bytes_not_decoded"]
    pe = pefile.PE(W(man["exe"]), fast_load=True)
    ctx = {"img": bytearray(pe.get_memory_mapped_image()), "B": pe.OPTIONAL_HEADER.ImageBase, "body": body}
    F.add_relocations(ctx, W(man["exe"])); F.add_oob_starts(ctx, W(man["oob_starts"]), exe_sha)
    ts = F.Summaries(ctx, set(body))
    dump = json.load(open(W(man["verifier_dump"])))
    fns = {int(e, 16): V.Fn(int(e, 16), d) for e, d in dump["functions"].items()}
    ia = json.load(open(W(man["inbound_index"]))); ib = json.load(open(W(man["catch_index"])))
    if any(ix.get("closure_dump_sha256") != sha(W(man["verifier_dump"])) for ix in (ia, ib)):
        raise SystemExit("[STOP] an index is not of this verifier dump")
    ext, vcounts = V.external_entrypoints(ia, ib, fns, dump["exe_sha256"])
    vs = V.Summaries(fns, {int(e, 16) for e in dump["entries"]}, ext)
    rows, bad, fw = [], 0, []
    for f in sorted(body):
        c = cases[f]; e = c["expected"]
        t, v = ts.export(f), V.export_function(fns[f], vs)
        dt, dv = judge(t, e), judge(v, e)
        dx, uses = cross(t, v); fw += [dict(u, function=hex(f)) for u in uses]
        ok = not (dt or dv or dx); bad += not ok
        rows.append({"function": hex(f), "symbol": c["symbol"], "ok": ok, "records_expected": len(e["external_entrypoints"]),
                     "tool_vs_expected": dt, "verifier_vs_expected": dv, "tool_vs_verifier": dx,
                     "tool": {k: t.get(k) for k in SUMMARY + ("external_entrypoints",)},
                     "verifier": {k: v.get(k) for k in SUMMARY + ("external_entrypoints",)}})
        print(f"{'OK  ' if ok else 'FAIL'} {hex(f)} {c['symbol']:22} records {len(e['external_entrypoints'])}"
              f" | tool {t['primary_reason']} | ver {v['primary_reason']}" + ("" if ok else f"\n     tool{dt} ver{dv} cross{dx}"))
    utc = now()
    rec = {"suite": spec["_suite"], "utc": utc, "work": os.path.abspath(args.work), "exe_sha256": exe_sha,
           "expected": os.path.abspath(args.expected), "expected_sha256": sha(args.expected),
           "checker_sha256": sha(os.path.abspath(__file__)), "desc_flow_sha256": sha(F.__file__), "r137_verify_sha256": sha(V.__file__),
           "ghidra_release": man["ghidra_release"], "builder_sha256": man["builder_sha256"], "ghidra_setup_failures": setup_bad,
           "catch_parse_counts": {"tool": ts.catch_counts, "verifier": vcounts}, "s312_fwait_normalized": fw,
           "functions": len(rows), "failing": bad, "rows": rows,
           "checker_normalization": "none on either side; cross-side S3.12 FWAIT only (listed)"}
    out = "(scratch: no ledger)"
    if not args.no_ledger:
        # the fixture's suite name in the file name, and never over an existing ledger (Fable's record check of
        # 2026-11-15, point 3: two fixtures checked in one second overwrote each other)
        tag = "".join(ch if ch.isalnum() else "_" for ch in str(spec["_suite"]))
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"catch_fixture_{tag}_{utc}.json"); k = 1
        while os.path.exists(out):
            k += 1; out = os.path.join(r"C:\TSW_Analysis\Ledger", f"catch_fixture_{tag}_{utc}_{k}.json")
        json.dump(rec, open(out, "x"), indent=1)
    print(f"functions {len(rows)}, failing {bad}; Ghidra setup failures {len(setup_bad)}; S3.12 uses {len(fw)}")
    print(f"catch-parse counts: tool {ts.catch_counts}\n                   verifier {vcounts}\n{out}")
    sys.exit(0 if not bad and not setup_bad else 1)


if __name__ == "__main__":
    main()
