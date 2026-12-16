"""READ_ONLY: SOP Rev 1.37 DRAFT, check 2 sub-suite CHECK2_GHIDRA_BOUNDARY_RULE_CASES (reviewer's ruling of 2026-11-13)
on the hand-assembled Ghidra boundary fixture (boundary_fixture_build.py; reviewer's decision of 2026-11-13, Q3).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\boundary_fixture_check.py --work <the builder's work folder>
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\boundary_fixture_check.py --compare <work folder A> <work folder B>

    fixture_kind: HAND_ASSEMBLED_GHIDRA_BOUNDARY_FIXTURE
    truth_basis:  hand-derived machine-code execution plus fixed Ghidra body/export setup

A rule-conformance test, not a second source of truth for machine semantics: the trigger of the out-of-body source of
*External non-entry entrypoint* depends on Ghidra's body membership, so the inputs are Ghidra-generated artifacts of
the fixture: (1) the function list (declared entries, body ranges, provenance), (2) the out-of-body instruction-start
list, (3) the verifier's inbound-control index (with the catch index and the verifier dump). The tool
(desc_flow.Summaries: its own decoder on the image, bodies from (1), starts from (2) through add_oob_starts) and the
verifier (r137_verify.Summaries: Ghidra's instructions from the dump, records from (3) through external_entrypoints)
are run separately; neither sees the other's input. Expected results: boundary_fixture_expected.json (hand-derived;
each case states the semantic execution behavior and the adopted-rule result).

Judged per side and case, as check 2 judges: a passing cleanup where the expectation is NO_PASS is a wrong
return-summary pass, a passing preservation where it is NO_PASS a wrong preservation pass; a cleanup value that
differs from a passing expectation is a wrong return-summary pass too; every other difference (reason, records,
return status, a non-pass where a pass is expected) is a rule mismatch. In this sub-suite any expected-rule mismatch
blocks adoption (reviewer's confirmation of 2026-11-13; the general check-2 policy for other rule mismatches is not
changed). Ruling case 4, judged per start (each of the exported non-transfer starts is its own negative control and
its record is kept): the start is outside every recognized function body, the tool decodes an instruction at the
exported address, the tool does not classify it as a direct call or direct jump, and it produces no
EXTERNAL_NON_ENTRY_ENTRYPOINT result (no record names it as a source on either side, no index A row). Ruling case 6 (fail closed): add_oob_starts must stop with
[STOP] and leave no start list in the context for a missing, unreadable, malformed, provenance-mismatched, unsorted,
duplicate-holding, miscounted or in-body start list; a run without a start list is not accepted here either.
The eight controls of the fixture decision:
  1 the source instruction directly jumps or calls to an interior instruction of F
  2 the source is decoded by Ghidra
  3 the source appears in the out-of-body-start export
  4 the source is absent from every recognized function body
  5 the target is inside F's body and is not F's declared entry
  6 tool and verifier both give F EXTERNAL_NON_ENTRY_ENTRYPOINT, return summary NO_PASS, preservation NO_PASS
  7 the same direct transfer to F's declared entry does not trigger the rule
  8 a stored address alone does not trigger the rule
Pass: zero wrong passes, zero rule mismatches, every control and every fail-closed stop. Writes
C:\\TSW_Analysis\\Ledger\\boundary_fixture_<UTC>.json; exit code 1 unless the suite passes.

--compare (reproducibility): two builder runs in two empty work folders (two new projects) must agree on the
function-list SHA-256, the body ranges, the out-of-body start list and the inbound-control rows (and on the fixture
image, the catch index rows and the verifier dump's functions). Writes
C:\\TSW_Analysis\\Ledger\\boundary_fixture_compare_<UTC>.json; exit code 2 on any difference (the fixture is then
invalid for check 2 until the cause is resolved)."""
import os, sys, json, copy, hashlib, argparse, datetime, tempfile
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import pefile
import desc_flow as F
import r137_verify as V
LEDGER = r"C:\TSW_Analysis\Ledger"
SUITE = "CHECK2_GHIDRA_BOUNDARY_RULE_CASES"
EXPECTED = os.path.join(GH, "boundary_fixture_expected.json")
EXT = "EXTERNAL_NON_ENTRY_ENTRYPOINT"
RULE = (0x401010, 0x401011, 0x401100)          # controls 1-6: F1, target F1+1, loose source
ENTRY_CONTROL = (0x401020, 0x401110)           # control 7: F2, loose `jmp F2`
STORED_CONTROL = 0x401030                      # control 8: F3, F3+1 stored in .rdata
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def load_bodies(fl):
    return {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in fl["functions"]}


def judge(exp, got):
    """(wrong passes [(kind, why)], rule mismatches [why]) of one side's result against one expected entry.
    got: (pres text, cleanup, reason, returns, records)."""
    wrong, mism = [], []
    if got is None: return wrong, ["no summary"]
    pres, cleanup, reason, returns, recs = got
    if cleanup is not None and exp["cleanup"] is None: wrong.append(("return", f"return summary passes (cleanup {cleanup}), expected NO_PASS"))
    elif cleanup is not None and cleanup != exp["cleanup"]: wrong.append(("return", f"cleanup {cleanup} != {exp['cleanup']}"))
    elif cleanup is None and exp["cleanup"] is not None: mism.append(f"return summary does not pass, expected cleanup {exp['cleanup']}")
    for r, g, e in zip(F.SAVED, pres, exp["pres"]):
        if g == "Y" and e == "-": wrong.append(("preservation", f"{r} preservation passes, expected NO_PASS"))
        elif g != e: mism.append(f"{r} preservation does not pass, expected PASS")
    if reason != exp["reason"]: mism.append(f"reason {reason} != {exp['reason']}")
    if returns is not exp["returns"]: mism.append(f"return status {returns} != {exp['returns']}")
    want = [(k, int(t, 16), int(s, 16), st, cx) for k, t, s, st, cx in exp["records"]]
    if recs != want: mism.append(f"records {recs} != {want}")
    return wrong, mism


def fail_closed(ctx0, oob_path, exe_sha):
    """Ruling case 6: every broken start list must stop add_oob_starts and leave the context without a list."""
    good = json.load(open(oob_path, encoding="utf-8")); body = ctx0["body"]
    inside = min(lo for r in body.values() for lo, hi in r)

    def variant(**kw):
        x = copy.deepcopy(good)
        for k, v in kw.items():
            if v is None: x.pop(k, None)
            else: x[k] = v
        return x
    st = good["instruction_start"]
    cases = [("missing file", None),
             ("unreadable (not JSON)", "not json"),
             ("target_sha256 of another target", variant(target_sha256="0" * 64)),
             ("function_list_sha256 of another function list", variant(function_list_sha256="0" * 64)),
             ("unknown schema_version", variant(schema_version="r137-oob-starts-0")),
             ("provenance field missing (ghidra_release)", variant(ghidra_release=None)),
             ("provenance field missing (exporter_sha256)", variant(exporter_sha256=None)),
             ("instruction_start missing", variant(instruction_start=None)),
             ("count differs from the list", variant(instruction_start_count=len(st) + 1)),
             ("unsorted starts", variant(instruction_start=st[1:] + st[:1])),
             ("duplicate start", variant(instruction_start=sorted(st + st[:1]), instruction_start_count=len(st) + 1)),
             ("a start inside a function body", variant(instruction_start=sorted(st + [inside]), instruction_start_count=len(st) + 1))]
    out = []
    with tempfile.TemporaryDirectory() as td:
        for n, (what, x) in enumerate(cases):
            p = os.path.join(td, f"oob_{n}.json")
            if x is not None:
                with open(p, "w", encoding="utf-8") as fh: fh.write(x if isinstance(x, str) else json.dumps(x))
            ctx = dict(ctx0); msg = None
            try: F.add_oob_starts(ctx, p, exe_sha)
            except SystemExit as e: msg = str(e)
            ok = msg is not None and msg.startswith("[STOP]") and "oob" not in ctx
            out.append({"broken_input": what, "stopped": ok, "message": msg})
        # the unbroken list must load (the stops above are caused by the breakage, not by the test)
        ctx = dict(ctx0); F.add_oob_starts(ctx, oob_path, exe_sha)
        out.append({"broken_input": "none (control: the unchanged list loads)", "stopped": False, "loaded": ctx.get("oob") == st})
    # no start list at all: the summaries report the sources as not evaluated, which this suite does not accept
    ts = F.Summaries(dict(ctx0), set(body))
    out.append({"broken_input": "no start list supplied to the run", "stopped": ts.oob_counts is None,
                "message": "Summaries.oob_counts is None (not evaluated): the suite stops on it"})
    return out


def compare(wa, wb):
    D = []; res = {"suite": SUITE, "check": "reproducibility of the Ghidra fixture export (two runs, two new projects)",
                   "work_folders": [os.path.abspath(wa), os.path.abspath(wb)], "differences": D}
    L = lambda w, n: json.load(open(os.path.join(w, n), encoding="utf-8"))
    ma, mb = L(wa, "manifest.json"), L(wb, "manifest.json")
    res["run_ids"] = [ma.get("run_id"), mb.get("run_id")]
    if not ma.get("run_id") or ma.get("run_id") == mb.get("run_id") or os.path.abspath(wa) == os.path.abspath(wb):
        D.append("not two independent runs (run_id / work folder)")
    for k in ("exe_sha256", "builder_sha256", "functions", "loose_sources", "oob_starts_content_sha256", "ghidra_release",
              "setup_options"):
        if ma.get(k) != mb.get(k): D.append(f"manifest: {k} differs")
    # reviewer's confirmation of 2026-11-13: both project-build logs, the script hash, the Ghidra release and the
    # resulting artifact hashes are recorded
    res["builder_script_sha256"] = [ma.get("builder_sha256"), mb.get("builder_sha256")]
    res["ghidra_release"] = [ma.get("ghidra_release"), mb.get("ghidra_release")]
    files = lambda w, m: {k: {"file": m[k], "sha256": sha(os.path.join(w, m[k]))} for k in
                          ("build_log", "exe", "function_list", "oob_starts", "inbound_index", "catch_index", "verifier_dump")}
    res["artifacts"] = [files(wa, ma), files(wb, mb)]
    for k in ("build_log", "exe", "function_list", "oob_starts", "inbound_index", "catch_index", "verifier_dump"):
        if res["artifacts"][0][k]["sha256"] != res["artifacts"][1][k]["sha256"]: D.append(f"artifact file {k} differs")
    fa, fb = L(wa, ma["function_list"]), L(wb, mb["function_list"])
    ba, bb = load_bodies(fa), load_bodies(fb)
    ha, hb = F.function_list_sha256(ba), F.function_list_sha256(bb)
    res["function_list_sha256"] = [ha, hb]
    if ha != hb or fa.get("function_list_sha256") != ha or fb.get("function_list_sha256") != hb: D.append("function-list SHA-256 differs")
    if ba != bb: D.append("body-range membership differs")
    for k in ("ghidra_release", "processor_language", "compiler_specification"):
        if fa.get(k) != fb.get(k): D.append(f"function list: {k} differs")
    oa, ob = L(wa, ma["oob_starts"]), L(wb, mb["oob_starts"])
    res["oob_starts"] = [oa["instruction_start_count"], ob["instruction_start_count"]]
    res["oob_starts_content_sha256"] = [oa["content_sha256"], ob["content_sha256"]]
    if oa["instruction_start"] != ob["instruction_start"] or oa["content_sha256"] != ob["content_sha256"]: D.append("out-of-body start lists differ")
    if oa["function_list_sha256"] != ha or ob["function_list_sha256"] != hb: D.append("a start list is not of its function list")
    for tag in ("inbound_index", "catch_index"):
        xa, xb = L(wa, ma[tag]), L(wb, mb[tag])
        res[tag + "_rows"] = [len(xa["rows"]), len(xb["rows"])]
        for k in sorted((set(xa) | set(xb)) - {"utc", "content_sha256", "closure_dump_sha256"}):
            if xa.get(k) != xb.get(k): D.append(f"{tag}: {k} differs")
    da, db = L(wa, ma["verifier_dump"]), L(wb, mb["verifier_dump"])
    for k in ("functions", "entries"):
        if da[k] != db[k]: D.append(f"verifier dump: {k} differ")
    res["identical"] = not D; res["utc"] = now(); res["checker_sha256"] = sha(os.path.abspath(__file__))
    path = os.path.join(LEDGER, f"boundary_fixture_compare_{res['utc']}.json")
    json.dump(res, open(path, "w"), indent=1)
    for d in D: print("  DIFFERENCE", d)
    print(f"function-list SHA-256 {ha[:8]}... / {hb[:8]}...; out-of-body starts {res['oob_starts']}; "
          f"inbound rows {res['inbound_index_rows']}")
    print(("IDENTICAL " if not D else "[DIFFERENT] ") + path)
    return 0 if not D else 2


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work"); ap.add_argument("--compare", nargs=2); a = ap.parse_args()
    if a.compare: sys.exit(compare(*a.compare))
    if not a.work: raise SystemExit("--work <the builder's work folder> or --compare <A> <B>")
    W = lambda n: os.path.join(a.work, n)
    man = json.load(open(W("manifest.json")))
    exe_sha = sha(W(man["exe"]))
    if exe_sha != man["exe_sha256"]: raise SystemExit("[STOP] fixture.exe differs from the manifest")
    spec = json.load(open(EXPECTED, encoding="utf-8"))
    if spec["_suite"] != SUITE: raise SystemExit("[STOP] expected file is of another suite")
    fl = json.load(open(W(man["function_list"])))
    body = load_bodies(fl)
    if fl.get("exe_sha256") != exe_sha or fl.get("function_list_sha256") != F.function_list_sha256(body) \
            or any(not fl.get(k) for k in ("ghidra_release", "processor_language", "compiler_specification", "exporter_sha256")):
        raise SystemExit("[STOP] function-list artifact: provenance missing or not of this fixture")
    # ---------------------------------------------------------------- tool: function list + out-of-body starts
    pe = pefile.PE(W(man["exe"]), fast_load=True)
    ctx0 = {"img": bytearray(pe.get_memory_mapped_image()), "B": pe.OPTIONAL_HEADER.ImageBase, "body": body}
    F.add_relocations(ctx0, W(man["exe"]))
    closed = fail_closed(ctx0, W(man["oob_starts"]), exe_sha)
    ctx = dict(ctx0)
    F.add_oob_starts(ctx, W(man["oob_starts"]), exe_sha)
    ts = F.Summaries(ctx, set(body))
    if ts.catch_counts is None or ts.oob_counts is None: raise SystemExit("[STOP] tool: sources not evaluated")
    rk = lambda r: (r["entry_kind"], r["address"], r["source_address"], r["source_body_status"], r["source_location_context"])
    tool = {}
    for f in body:
        s = ts.get(f)
        tool[f] = ("".join("Y" if s["pres"][r] else "-" for r in F.SAVED), s["cleanup"], s["reason"], s["returns"],
                   [rk(r) for r in s.get("external_entrypoints", [])])
    # ---------------------------------------------------------------- verifier: dump + inbound-control index
    dump = json.load(open(W(man["verifier_dump"])))
    fns = {int(e, 16): V.Fn(int(e, 16), d) for e, d in dump["functions"].items()}
    if {f: [tuple(x) for x in fn.body] for f, fn in fns.items()} != body:
        raise SystemExit("[STOP] the verifier dump's bodies are not the function list's (function-boundary provenance)")
    ia = json.load(open(W(man["inbound_index"]))); ib = json.load(open(W(man["catch_index"])))
    if any(ix.get("closure_dump_sha256") != sha(W(man["verifier_dump"])) for ix in (ia, ib)):
        raise SystemExit("[STOP] an index is not of this verifier dump")
    ext, ext_counts = V.external_entrypoints(ia, ib, fns, dump["exe_sha256"])
    vs = V.Summaries(fns, {int(e, 16) for e in dump["entries"]}, ext)
    ver = {}
    for f in fns:
        s = vs(f)
        ver[f] = ("".join("Y" if s["pres"][r] else "-" for r in V.SAVED), s["cleanup"], s.get("reason"), s["returns"],
                  [rk(r) for r in s.get("external_entrypoints", [])])
    # ---------------------------------------------------------------- the cases
    rows = []; wrong_all = []; mism_all = []
    judged = {int(c["function"], 16) for c in spec["cases"]} | {int(f, 16) for f in spec["not_judged"]}
    if judged != set(body): raise SystemExit("[STOP] the expected file does not cover the fixture's functions exactly")
    for c in spec["cases"]:
        f = int(c["function"], 16)
        if "hand-derived" not in c["semantic_execution_behavior"] or not c["adopted_rule_result"]:
            raise SystemExit(f"[STOP] case {c['case']}: the expected record must state both the behavior and the rule result")
        if c["expected"]["records"] and EXT not in c["adopted_rule_result"]:
            raise SystemExit(f"[STOP] case {c['case']}: positive case without the adopted-rule statement")
        for who, got in (("tool", tool.get(f)), ("verifier", ver.get(f))):
            w, m = judge(c["expected"], got)
            wrong_all += [{"case": c["case"], "function": c["function"], "side": who, "kind": k, "why": why} for k, why in w]
            mism_all += [{"case": c["case"], "function": c["function"], "side": who, "why": why} for why in m]
            rows.append({"case": c["case"], "ruling_case": c["ruling_case"], "function": c["function"], "side": who,
                         "ok": not w and not m, "preservation": got and got[0], "cleanup": got and got[1],
                         "reason": got and got[2], "returns": got and got[3], "records": got and got[4]})
    for f in spec["not_judged"]:
        for who, x in (("tool", tool), ("verifier", ver)):
            if x[int(f, 16)][4]: mism_all.append({"case": "not_judged", "function": f, "side": who, "why": "carries an external record"})
    same = {hex(f): tool[f][:2] + (tool[f][4],) == ver[f][:2] + (ver[f][4],) for f in sorted(body)}
    # ruling case 4: out-of-body starts that are no direct transfer
    starts = json.load(open(W(man["oob_starts"])))["instruction_start"]
    owners = F._owners(body); dec = {}
    for s in starts:
        dec[s] = F.Ins(next(F._MD.disasm(bytes(ctx["img"][s - ctx["B"]:s - ctx["B"] + 16]), s, 1)))
    want_t = [int(x, 16) for x in spec["out_of_body_starts"]["direct_transfers"]]
    want_n = [int(x, 16) for x in spec["out_of_body_starts"]["not_direct_transfers"]]
    all_src = {r[2] for x in (tool, ver) for v in x.values() for r in v[4]}
    loose0 = {x["address"]: x for x in man["loose_sources"]}
    ext_src = {who: {r[2] for v in x.values() if v[2] == EXT for r in v[4]} for who, x in (("tool", tool), ("verifier", ver))}
    case4_starts = []
    for s in want_n:
        i = dec.get(s)
        rec = {"start": hex(s), "in_export": s in starts,
               "outside_every_recognized_function_body": not owners(s) and loose0.get(s, {}).get("in_a_function_body") is False,
               "decoded_by_tool_at_exported_address": i is not None and i.a == s,
               "tool_instruction": None if i is None else f"{i.mn} {i.op}".strip(),
               "not_classified_as_direct_transfer_by_tool": i is not None and not F._direct_transfer(i),
               "no_external_entry_result_tool": s not in ext_src["tool"],
               "no_external_entry_result_verifier": s not in ext_src["verifier"],
               "no_index_a_row": not any(r[3] == s for r in ia["rows"])}
        rec["pass"] = all(v for k, v in rec.items() if k not in ("start", "tool_instruction"))
        case4_starts.append(rec)
    case4 = {"exported starts are exactly the expected ones": starts == sorted(want_t + want_n),
             "the tool's decoder finds a direct transfer at exactly the expected starts":
                 sorted(s for s in starts if F._direct_transfer(dec[s])) == want_t,
             "tool count of direct transfers": ts.oob_counts.get("direct_transfers") == len(want_t),
             "every non-transfer start passes its own negative control":
                 len(case4_starts) == len(want_n) and all(r["pass"] for r in case4_starts)}
    # ---------------------------------------------------------------- the eight controls
    F1, T1, S1 = RULE
    loose = {x["address"]: x for x in man["loose_sources"]}
    ti = dec[S1]
    arow = [r for r in ia["rows"] if r[3] == S1]
    in_f1 = any(lo <= T1 <= hi for lo, hi in body[F1])
    C = {
        "1 source directly transfers to an interior instruction of F (tool decoder and Ghidra reference)":
            F._direct_transfer(ti) and ti.target == T1 and len(arow) == 1 and arow[0][1] == T1 and arow[0][4] == "DIRECT_JUMP",
        "2 source decoded by Ghidra": loose[S1]["decoded_by_ghidra"] is True,
        "3 source in the out-of-body-start export": S1 in starts and starts == sorted(loose),
        "4 source absent from every recognized function body": loose[S1]["in_a_function_body"] is False and not owners(S1)
            and arow[0][2] is None,
        "5 target inside F's body and not F's declared entry": in_f1 and T1 != F1 and T1 in fns[F1].at,
        "6 tool and verifier: EXTERNAL_NON_ENTRY_ENTRYPOINT, return NO_PASS, preservation NO_PASS":
            all(x[F1][0] == "----" and x[F1][1] is None and x[F1][2] == EXT for x in (tool, ver)),
        "7 the same transfer to the declared entry does not trigger the rule":
            all(x[ENTRY_CONTROL[0]][:3] == ("YYYY", 8, None) and not x[ENTRY_CONTROL[0]][4] for x in (tool, ver))
            and ENTRY_CONTROL[1] in starts and any(r[3] == ENTRY_CONTROL[1] and r[6] is True for r in ia["rows"]),
        "8 a stored address alone does not trigger the rule":
            all(x[STORED_CONTROL][:3] == ("YYYY", 8, None) and not x[STORED_CONTROL][4] for x in (tool, ver))
            and man["stored_address"]["value"] == STORED_CONTROL + 1
            and ctx["rel"].get(man["stored_address"]["at"]) == STORED_CONTROL + 1
            and ctx["rel"].get(man["pushed_address"]["at"] + 1) == man["pushed_address"]["value"],
    }
    closed_ok = all(x["stopped"] for x in closed if not x["broken_input"].startswith("none")) and \
        all(x.get("loaded") for x in closed if x["broken_input"].startswith("none"))
    for k, v in C.items(): print(("OK   " if v else "FAIL ") + k)
    for k, v in case4.items(): print(("OK   " if v else "FAIL ") + "case 4: " + k)
    for r in case4_starts: print(("OK   " if r["pass"] else "FAIL ") + f"case 4 start {r['start']}: {r['tool_instruction']}")
    for x in closed:
        if x["broken_input"].startswith("none"): continue
        print(("OK   " if x["stopped"] else "FAIL ") + "case 6 stops: " + x["broken_input"])
    for w in wrong_all: print("WRONG PASS", json.dumps(w))
    for m in mism_all: print("RULE MISMATCH", json.dumps(m))
    n_wr = sum(1 for w in wrong_all if w["kind"] == "return"); n_wp = len(wrong_all) - n_wr
    print(f"{SUITE}: cases {len(spec['cases'])} x 2 sides, conform {sum(r['ok'] for r in rows)}/{len(rows)}; "
          f"wrong_return_summary_passes {n_wr}, wrong_preservation_passes {n_wp}, rule mismatches {len(mism_all)}; "
          f"tool = verifier on summary and records: {sum(same.values())}/{len(same)}")
    ok = all(C.values()) and all(case4.values()) and closed_ok and not wrong_all and not mism_all and all(same.values())
    stamp = now()
    out = {"suite": SUITE, "fixture_kind": man["fixture_kind"], "truth_basis": man["truth_basis"], "utc": stamp, "pass": ok,
           "exe_sha256": exe_sha, "builder_sha256": man["builder_sha256"], "builder_run_id": man.get("run_id"),
           "checker_sha256": sha(os.path.abspath(__file__)), "expected_sha256": sha(EXPECTED),
           "tool_sha256": sha(F.__file__), "verifier_sha256": sha(V.__file__),
           "function_list_sha256": fl["function_list_sha256"],
           "oob_starts_content_sha256": man["oob_starts_content_sha256"], "inbound_index_content_sha256": ia["content_sha256"],
           "catch_index_content_sha256": ib["content_sha256"], "tool_oob_counts": ts.oob_counts,
           "verifier_external_counts": ext_counts,
           "wrong_return_summary_passes": n_wr, "wrong_preservation_passes": n_wp, "wrong_passes": wrong_all,
           "rule_mismatch": mism_all, "results": rows, "case_4_non_transfer_starts": case4, "case_4_per_start": case4_starts, "case_6_fail_closed": closed,
           "controls": C, "tool_equals_verifier": same}
    path = os.path.join(LEDGER, f"boundary_fixture_{stamp}.json")
    if os.path.exists(path): raise SystemExit(f"[STOP] {path} exists (a run in the same second); rerun")
    json.dump(out, open(path, "w"), indent=1)
    print(("PASS " if ok else "FAIL ") + path)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
