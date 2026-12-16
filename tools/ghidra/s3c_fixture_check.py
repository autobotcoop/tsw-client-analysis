"""READ_ONLY: Rev 1.37 step 3c two-sided fixture check (ruling 2026-11-15 on the step 6 paper, Q4: every new fixture run by
both tool and verifier, the expected result derived from the text, every tool / verifier difference resolved before
final validation). Fixture built by s3c_fixture_build.py; expectations in s3c_fixture_expected.json (hand-derived from
the amendment 12 text).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\s3c_fixture_check.py --work <the builder's work folder>

    fixture_kind: HAND_ASSEMBLED_STEP3C_POSITION_FIXTURE

Judged per case and side: primary reason, contributing reasons, normal-return status, cleanup, the four preservation
summaries, and every S3.9 detail list that is present (as a set of records; a missing or extra list is a mismatch).
TOOL: desc_flow.Summaries on fixture.exe with the export's function list and out-of-body start list, read through its
canonical export desc_flow.Summaries.export (ruling order step 5; before it this checker wrote the tool's True / False /
None as the status word, the interim normalization of ruling Q4 on step 1). VERIFIER: r137_verify.Summaries on the
Ghidra export of the same image, read through r137_verify.export_function. Nothing is converted on either side. GHIDRA DECODE: every table start decoded with the table's length and bytes.
CROSS-SIDE: tool and verifier equal on every judged field. ORDER (reported, not judged): whether both sides list the
records of each detail list in the same order (S3.9 ordering; the canonical export is ruling order step 5).
Writes C:\\TSW_Analysis\\Ledger\\s3c_fixture_<UTC>.json; exit 0 only when every judgment passes.

Amendment 13 (fixture B, s3c13_fixture_build.py): --expected <file> selects another expected file; its "_suite" and
"_fixture_kind" must be a known pair (fixture A: STEP3C_TWO_SIDED_POSITION_CASES with
HAND_ASSEMBLED_STEP3C_POSITION_FIXTURE, the default; fixture B: STEP3C_A13_TWO_SIDED_POSITION_CASES with
HAND_ASSEMBLED_STEP3C_A13_POSITION_FIXTURE). --judge-order: the S3.9 order is ruled (amendment 13, Q5) and both sides
implement it, so a cross-side order difference fails the case (without the flag it is reported only, as before).
Amendment 14 (fixture C, s3c14_fixture_build.py): STEP3C_A14_TWO_SIDED_ESCAPE_CASES with
HAND_ASSEMBLED_STEP3C_A14_ESCAPE_FIXTURE (Q4: T10 write with ESP destination and EBP source, no escape)."""
import os, sys, json, hashlib, argparse, datetime
import pefile
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH); sys.setrecursionlimit(100000)
import desc_flow as F
import r137_verify as V
KIND = "HAND_ASSEMBLED_STEP3C_POSITION_FIXTURE"; SUITE = "STEP3C_TWO_SIDED_POSITION_CASES"
EXPECTED = os.path.join(GH, "s3c_fixture_expected.json")
SUITES = {(SUITE, KIND), ("STEP3C_A13_TWO_SIDED_POSITION_CASES", "HAND_ASSEMBLED_STEP3C_A13_POSITION_FIXTURE"),
          ("STEP3C_A14_TWO_SIDED_ESCAPE_CASES", "HAND_ASSEMBLED_STEP3C_A14_ESCAPE_FIXTURE")}   # fixture C (amendment 14, Q4)
STATUS = {True: "MAY_RETURN", False: "PROVEN_NO_NORMAL_RETURN", None: "UNKNOWN"}
NOT_DETAIL = {"pres", "cleanup", "returns", "reason", "contributing_reasons", "normal_return_status"}
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda v: None if v is None else (v if isinstance(v, str) else f"{v:#x}")


def norm_detail(key, recs):
    """A detail list as a sorted list of comparable items (addresses as hex text)."""
    if key == "normal_end_position_causes":
        return sorted([hx(r["normal_end_address"]), r["root_cause"], hx(r["origin_address_or_null"]), r["position_state"]] for r in recs)
    if key == "position_merges": return sorted(hx(a) for a in recs)
    return sorted(json.dumps({k: hx(v) if k in V.ADDRESS_FIELDS else v for k, v in r.items()}, sort_keys=True) for r in recs)


def norm(x, who):
    """One side's result read from its own canonical export (ruling order step 5): the status word and PASS / NO_PASS
    as exported (their vocabulary is checked, nothing converted), the S3.9 detail lists as exported (hex addresses)."""
    if x["normal_return_status"] not in STATUS.values() or any(v not in ("PASS", "NO_PASS") for v in x["preservation"].values()) \
            or x["return_summary"] != ("NO_PASS" if x["cleanup"] is None else "PASS"):
        raise SystemExit(f"[STOP] the {who}'s export does not use the adopted vocabulary ({x['function']})")
    det = {k: x[k] for k in V.DETAIL_KEYS if k in x}
    return {"reason": x["primary_reason"], "contributing": list(x["contributing_reasons"]), "status": x["normal_return_status"],
            "cleanup": x["cleanup"], "pres": "".join("Y" if x["preservation"][r] == "PASS" else "-" for r in F.SAVED),
            "details": {k: norm_detail(k, v) if isinstance(v, list) else v for k, v in det.items()}}, det


def norm_exp(e):
    d = {}
    for k, v in e["details"].items():
        if k == "normal_end_position_causes": d[k] = sorted(v)
        elif k == "position_merges": d[k] = sorted(v)
        else: d[k] = sorted(json.dumps(r, sort_keys=True) for r in v)
    return {"reason": e["reason"], "contributing": e["contributing"], "status": e["status"], "cleanup": e["cleanup"],
            "pres": e["pres"], "details": d}


def diff(a, b):
    return [k for k in ("reason", "contributing", "status", "cleanup", "pres") if a[k] != b[k]] + \
        [f"details.{k}" for k in sorted(set(a["details"]) | set(b["details"])) if a["details"].get(k) != b["details"].get(k)]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work", required=True)
    ap.add_argument("--expected", default=EXPECTED); ap.add_argument("--judge-order", action="store_true")
    args = ap.parse_args()
    W = lambda n: os.path.join(args.work, n)
    expected_path = os.path.abspath(args.expected)
    spec = json.load(open(expected_path, encoding="utf-8"))
    kind = spec.get("_fixture_kind", KIND)
    if (spec["_suite"], kind) not in SUITES: raise SystemExit("[STOP] expected file of an unknown suite / fixture kind")
    man = json.load(open(W("manifest.json")))
    if man.get("fixture_kind") != kind: raise SystemExit("[STOP] the work folder holds another fixture")
    exe_sha = sha(W(man["exe"]))
    if exe_sha != man["exe_sha256"]: raise SystemExit("[STOP] fixture.exe differs from the manifest")
    fl = json.load(open(W(man["function_list"])))
    body = {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in fl["functions"]}
    if fl.get("exe_sha256") != exe_sha or fl.get("function_list_sha256") != F.function_list_sha256(body):
        raise SystemExit("[STOP] function-list artifact not of this fixture")
    cases = {int(c["function"], 16): c for c in spec["cases"]}
    if set(cases) != set(body): raise SystemExit("[STOP] the expected file does not cover the fixture's functions exactly")
    # Ghidra decode
    dec_bad = [r["address"] for r in man["ghidra_decode"]
               if not r["decoded_by_ghidra"] or r["bytes"] != r["table_bytes"] or r["length"] != len(r["table_bytes"]) // 2]
    # tool
    pe = pefile.PE(W(man["exe"]), fast_load=True)
    ctx = {"img": bytearray(pe.get_memory_mapped_image()), "B": pe.OPTIONAL_HEADER.ImageBase, "body": body}
    F.add_relocations(ctx, W(man["exe"])); F.add_oob_starts(ctx, W(man["oob_starts"]), exe_sha)
    ts = F.Summaries(ctx, set(body))
    # verifier
    dump = json.load(open(W(man["verifier_dump"])))
    fns = {int(e, 16): V.Fn(int(e, 16), d) for e, d in dump["functions"].items()}
    ia = json.load(open(W(man["inbound_index"]))); ib = json.load(open(W(man["catch_index"])))
    if any(ix.get("closure_dump_sha256") != sha(W(man["verifier_dump"])) for ix in (ia, ib)):
        raise SystemExit("[STOP] an index is not of this verifier dump")
    ext, _ = V.external_entrypoints(ia, ib, fns, dump["exe_sha256"])
    vs = V.Summaries(fns, {int(e, 16) for e in dump["entries"]}, ext)
    rows = []; bad = 0
    for f in sorted(body):
        c = cases[f]; e = norm_exp(c["expected"])
        t, tdet = norm(ts.export(f), "tool")                     # desc_flow.Summaries.export (step 5)
        v, vdet = norm(V.export_function(fns[f], vs), "verifier")
        dt, dv, dx = diff(t, e), diff(v, e), diff(t, v)
        order = sorted(k for k in set(tdet) & set(vdet) if isinstance(tdet[k], list) and isinstance(vdet[k], list)
                       and len(tdet[k]) > 1 and [json.dumps(x, sort_keys=True, default=str) for x in tdet[k]]
                       != [json.dumps(x, sort_keys=True, default=str) for x in vdet[k]])
        ok = not (dt or dv or dx or (args.judge_order and order)); bad += not ok
        rows.append({"n": c["n"], "function": hx(f), "reading": c["reading"], "ok": ok, "tool_vs_expected": dt,
                     "verifier_vs_expected": dv, "tool_vs_verifier": dx, "order_differs": order,
                     **({} if ok else {"tool": t, "verifier": v, "expected": e})})
        print(f"{'OK  ' if ok else 'FAIL'} {c['n']:2} {hx(f)} {c['reading']:22}" + ("" if ok else f" tool{dt} ver{dv} cross{dx}")
              + (f"  (order differs: {order})" if order else ""))
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rec = {"suite": spec["_suite"], "utc": utc, "work": args.work, "exe_sha256": exe_sha, "expected": expected_path,
           "expected_sha256": sha(expected_path), "order_judged": args.judge_order,
           "checker_sha256": sha(os.path.abspath(__file__)), "desc_flow_sha256": sha(F.__file__), "r137_verify_sha256": sha(V.__file__),
           "ghidra_release": man["ghidra_release"], "builder_sha256": man["builder_sha256"],
           "ghidra_decode_not_as_table": dec_bad, "cases": len(rows), "failing": bad,
           "order_differs_cases": [r["n"] for r in rows if r["order_differs"]],
           "checker_normalization": "none: both sides read from their own canonical exports (desc_flow.Summaries.export, "
                                    "r137_verify.export_function; ruling order step 5)", "rows": rows}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"s3c_fixture_{utc}.json"); json.dump(rec, open(out, "w"), indent=1)
    print(f"cases {len(rows)}, failing {bad}; Ghidra decode not as table: {len(dec_bad)}; order differs in {len(rec['order_differs_cases'])} cases\n{out}")
    sys.exit(0 if not bad and not dec_bad else 1)


if __name__ == "__main__":
    main()
