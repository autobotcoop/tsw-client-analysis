"""READ_ONLY: SOP Rev 1.37 DRAFT, check 2 sub-suite CHECK2_CONTROL_TRANSFER_CLASSIFICATION_CASES (reviewer's rulings of
2026-11-13 on the prefixed near return and its follow-up, Q9 / Q10) on the hand-assembled control-transfer fixture
(xfer_fixture_build.py).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\xfer_fixture_check.py --work <the builder's work folder>
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\xfer_fixture_check.py --compare <work folder A> <work folder B>

    fixture_kind: HAND_ASSEMBLED_CONTROL_TRANSFER_FIXTURE

Expected records: xfer_fixture_expected.json (hand-derived; per fixture byte sequence the canonical classification
from the approved mapping, per function the summary results). Three things are examined:

  TOOL (judged): desc_flow on the image with the function list and the out-of-body start list of the Ghidra export,
    read through its own canonical export (desc_flow.Summaries.export; ruling order step 5 of the step 3c ruling):
    per instruction the tool's canonical class and successor edges, per function primary reason, contributing
    reasons, cleanup, PASS / NO_PASS preservation, the status word, the unclassified detail records with their six
    fields, the S3.9 detail lists and the near returns in the body, all as the tool emits them. Judged as check 2 judges: a passing cleanup or preservation where the expectation
    is NO_PASS is a wrong pass; a cleanup value that differs from a passing expectation is a wrong return-summary
    pass; every other difference is a rule mismatch. Every expected key is judged and every case must carry all of
    them (reviewer's rulings on step 1, 2026-11-13: Q7 values, Q8 the whole-body and the entry-reachable instruction
    counts). A trap-only case also carries no_normal_return_end_details and no_normal_return_basis (S3.9; they replace
    the retired trap_detail, expected-file amendment of ruling order step 5). The interim normalization of token and
    status (ruling Q4) is removed: both exports emit the canonical class and the three status words themselves.

  GHIDRA DECODE (judged): every table instruction must be decoded by Ghidra at its address with the table's length
    and bytes, the verifier dump must hold exactly these instructions, and the tool's decoder must cut the body into
    the same instructions. Any difference is DECODER_CLASSIFICATION_DIFFERENCE: unresolved and blocking until
    reviewed. Ghidra's mnemonic, flow type, flows and fall-through of every instruction are recorded as found.

  VERIFIER (judged since completion step 2): r137_verify on the Ghidra dump and the two indexes of the work folder,
    read through its own export (r137_verify.export_function): the canonical class of every instruction, the summary
    results as PASS / NO_PASS, the status word, reasons, detail records, ret count and both instruction counts are
    the verifier's own output; this checker normalizes nothing on that side. Judged against the same expected
    records by the same rules as the tool.

  Amendment of 2026-11-13 (reviewer's ruling Q4 on LOOP_FAMILY_EDGE_MISSING): a case may carry the further expected
    keys contributing_reasons, entry_reachable_instructions, successor_edges and structure (kind, blocks, cyclomatic
    complexity); they are judged on both sides where present. The structure of every function is compared cross-side.

  CROSS-SIDE (judged): tool and verifier must agree per instruction on address, bytes and canonical class, and per
    function on the return summary, the four preservation summaries, the status, the primary reason, the
    reason set (primary + contributing reasons), the unclassified records (address, bytes), the ret count, both instruction counts, the
    set of entry-reachable instruction addresses (an aggregate control) and, edge by edge, the successors of every
    instruction: source address, successor address, successor kind (FALL_THROUGH, DIRECT_BRANCH_TARGET,
    CONDITIONAL_TAKEN, CONDITIONAL_FALLTHROUGH, DIRECT_CALL_FALLTHROUGH, INDIRECT_CALL_FALLTHROUGH, TERMINAL;
    reviewer's ruling Q9 on step 2). The decoder-specific detail fields are not compared.

Writes C:\\TSW_Analysis\\Ledger\\xfer_fixture_<UTC>.json. Exit code 0: tool side, verifier side, cross-side and
Ghidra decode all pass; 1: a wrong pass, a rule mismatch, a cross-side difference or a decoder difference. (Before
ruling order step 5, exit 3 meant "all pass, tool export vocabulary pending".)

--compare (reproducibility): two builder runs in two empty work folders (two new projects) must agree on the manifest
(but the run id) and on the SHA-256 of every artifact file (build log, image, function list, out-of-body starts, both
indexes, verifier dump). Writes C:\\TSW_Analysis\\Ledger\\xfer_fixture_compare_<UTC>.json; exit code 2 on a difference.

Amendment 14 (ruling 2026-11-15 on the step 5b paper, Q3; S3.12; drafting note n13): a case may carry
`representation_difference` {rule "S3.12 FWAIT", tool_instructions, tool_expected}: `instructions` is the Ghidra form
(one instruction per FWAIT span; judged for the Ghidra decode and the verifier), `tool_instructions` the tool's
decoder form (WAIT + the unprefixed instruction) and `tool_expected` the tool-side values that differ by that cut
(instruction counts, entry-reachable list, successor edges). Each side is judged raw against its own form. Only the
CROSS-SIDE comparison applies the S3.12 normalization (s312_fwait.fwait_normalize, the function the export comparison
uses) to every case: the tool's instructions, successor edges, instruction count, entry-reachable list and count are
compared in their normalized form. Every use is counted and listed in the ledger; a use in a case without the
declaration, a declared case without a use, and every refused candidate are cross-side differences."""
import os, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import pefile
import desc_flow as F
from s312_fwait import fwait_normalize
import describe_functions as DF
import r137_verify as V
LEDGER = r"C:\TSW_Analysis\Ledger"
SUITE = "CHECK2_CONTROL_TRANSFER_CLASSIFICATION_CASES"
KIND = "HAND_ASSEMBLED_CONTROL_TRANSFER_FIXTURE"
EXPECTED = os.path.join(GH, "xfer_fixture_expected.json")
UNC = "UNCLASSIFIED_CONTROL_TRANSFER"
DIFF = "DECODER_CLASSIFICATION_DIFFERENCE"
STATUS_WORDS = ("MAY_RETURN", "PROVEN_NO_NORMAL_RETURN", "UNKNOWN")
DETAIL = ("instruction_address", "instruction_bytes", "decoder_instruction_id", "decoder_instruction_name",
          "decoder_groups", "rendered_mnemonic")
REQUIRED = ("reason", "cleanup", "pres", "status", "unclassified", "near_returns_in_body", "instructions_in_body",
            "entry_reachable_instruction_count")
ARTIFACTS = ("build_log", "exe", "function_list", "oob_starts", "inbound_index", "catch_index", "verifier_dump")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
now = lambda: datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def check_vocabulary(x, who):
    """The adopted words in an export (S3.2, *Status vocabulary*): PASS / NO_PASS, the three status words, no True /
    False / None for a status or summary result. Applied alike to the tool's and the verifier's export."""
    if x["normal_return_status"] not in STATUS_WORDS or any(v not in ("PASS", "NO_PASS") for v in x["preservation"].values()) \
            or x["return_summary"] != ("NO_PASS" if x["cleanup"] is None else "PASS"):
        raise ValueError(f"the {who}'s export does not use the adopted vocabulary")


def export_edges(x):
    """{(source, successor or None, kind)} of an export's instruction-level successors."""
    return {(int(i["address"], 16), int(e["successor_instruction_address"], 16) if e["successor_instruction_address"] else None,
             e["successor_kind"]) for i in x["instructions"] for e in i["successors"]}


def nnr(x):
    """no_normal_return_end_details of an export as [[address, end_kind, target_entry_or_null, trap_form_or_null]], None
    when absent (S3.9)."""
    d = x.get("no_normal_return_end_details")
    return None if not d else [[r["address"], r["end_kind"], r["target_entry_or_null"], r["trap_form_or_null"]] for r in d]


def judge(exp, got):
    """(wrong passes [(kind, why)], rule mismatches [why]) of one result against one expected record; absent expected
    keys are not judged. got: {pres, cleanup, reason, status, unclassified, near_returns_in_body}."""
    wrong, mism = [], []
    if "cleanup" in exp:
        c, e = got["cleanup"], exp["cleanup"]
        if c is not None and e is None: wrong.append(("return", f"return summary passes (cleanup {c}), expected NO_PASS"))
        elif c is not None and c != e: wrong.append(("return", f"cleanup {c} != {e}"))
        elif c is None and e is not None: mism.append(f"return summary does not pass, expected cleanup {e}")
    if "pres" in exp:
        for r, g, e in zip(F.SAVED, got["pres"], exp["pres"]):
            if g == "Y" and e == "-": wrong.append(("preservation", f"{r} preservation passes, expected NO_PASS"))
            elif g != e: mism.append(f"{r} preservation does not pass, expected PASS")
    for k in ("reason", "status", "near_returns_in_body", "instructions_in_body", "entry_reachable_instruction_count"):
        if k in exp and got[k] != exp[k]: mism.append(f"{k} {got[k]} != {exp[k]}")
    if "unclassified" in exp:
        want = [[int(a, 16), b] for a, b in exp["unclassified"]]
        if got["unclassified"] != want:
            h = lambda rs: [[hex(x), b] for x, b in rs]
            mism.append(f"unclassified records {h(got['unclassified'])} != {h(want)}")
    # keys of the amendment of 2026-11-13 (LOOP_FAMILY_EDGE_MISSING regression coverage), judged where a case has them
    if "contributing_reasons" in exp and sorted(got.get("contributing_reasons") or []) != sorted(exp["contributing_reasons"]):
        mism.append(f"contributing reasons {got.get('contributing_reasons')} != {exp['contributing_reasons']}")
    if "entry_reachable_instructions" in exp and got.get("entry_reachable_instructions") != exp["entry_reachable_instructions"]:
        mism.append(f"entry-reachable instructions {got.get('entry_reachable_instructions')} != {exp['entry_reachable_instructions']}")
    if "successor_edges" in exp and got.get("successor_edges") != sorted(exp["successor_edges"], key=str):
        mism.append(f"successor edges {got.get('successor_edges')} != {sorted(exp['successor_edges'], key=str)}")
    if "structure" in exp:
        for k, v in exp["structure"].items():
            if (got.get("structure") or {}).get(k) != v: mism.append(f"structure {k} {(got.get('structure') or {}).get(k)} != {v}")
    # S3.9 (amendment 7): trap_detail is retired; a trap-only case carries no_normal_return_end_details and
    # no_normal_return_basis (expected-file amendment of ruling order step 5)
    if "no_normal_return_end_details" in exp and got.get("no_normal_return_end_details") != exp["no_normal_return_end_details"]:
        mism.append(f"no_normal_return_end_details {got.get('no_normal_return_end_details')} != {exp['no_normal_return_end_details']}")
    if "no_normal_return_basis" in exp and got.get("no_normal_return_basis") != exp["no_normal_return_basis"]:
        mism.append(f"no_normal_return_basis {got.get('no_normal_return_basis')} != {exp['no_normal_return_basis']}")
    return wrong, mism


def compare(wa, wb):
    D = []; L = lambda w, n: json.load(open(os.path.join(w, n), encoding="utf-8"))
    ma, mb = L(wa, "manifest.json"), L(wb, "manifest.json")
    res = {"suite": SUITE, "check": "reproducibility of the Ghidra fixture export (two runs, two new projects)",
           "work_folders": [os.path.abspath(wa), os.path.abspath(wb)], "run_ids": [ma.get("run_id"), mb.get("run_id")],
           "differences": D}
    if not ma.get("run_id") or ma.get("run_id") == mb.get("run_id") or os.path.abspath(wa) == os.path.abspath(wb):
        D.append("not two independent runs (run_id / work folder)")
    for k in sorted((set(ma) | set(mb)) - {"run_id"}):
        if ma.get(k) != mb.get(k): D.append(f"manifest: {k} differs")
    res["builder_script_sha256"] = [ma.get("builder_sha256"), mb.get("builder_sha256")]
    res["ghidra_release"] = [ma.get("ghidra_release"), mb.get("ghidra_release")]
    files = lambda w, m: {k: {"file": m[k], "sha256": sha(os.path.join(w, m[k]))} for k in ARTIFACTS}
    res["artifacts"] = [files(wa, ma), files(wb, mb)]
    for k in ARTIFACTS:
        if res["artifacts"][0][k]["sha256"] != res["artifacts"][1][k]["sha256"]: D.append(f"artifact file {k} differs")
    res["identical"] = not D; res["utc"] = now(); res["checker_sha256"] = sha(os.path.abspath(__file__))
    path = os.path.join(LEDGER, f"xfer_fixture_compare_{res['utc']}.json")
    json.dump(res, open(path, "w"), indent=1)
    for d in D: print("  DIFFERENCE", d)
    print(("IDENTICAL " if not D else "[DIFFERENT] ") + path)
    return 0 if not D else 2


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--work"); ap.add_argument("--compare", nargs=2); args = ap.parse_args()
    if args.compare: sys.exit(compare(*args.compare))
    if not args.work: raise SystemExit("--work <the builder's work folder> or --compare <A> <B>")
    W = lambda n: os.path.join(args.work, n)
    man = json.load(open(W("manifest.json")))
    if man.get("fixture_kind") != KIND: raise SystemExit("[STOP] the work folder holds another fixture")
    exe_sha = sha(W(man["exe"]))
    if exe_sha != man["exe_sha256"]: raise SystemExit("[STOP] fixture.exe differs from the manifest")
    spec = json.load(open(EXPECTED, encoding="utf-8"))
    if spec["_suite"] != SUITE: raise SystemExit("[STOP] expected file is of another suite")
    fl = json.load(open(W(man["function_list"])))
    body = {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]] for x in fl["functions"]}
    if fl.get("exe_sha256") != exe_sha or fl.get("function_list_sha256") != F.function_list_sha256(body) \
            or any(not fl.get(k) for k in ("ghidra_release", "processor_language", "compiler_specification", "exporter_sha256")):
        raise SystemExit("[STOP] function-list artifact: provenance missing or not of this fixture")
    cases = {int(c["function"], 16): c for c in spec["cases"]}
    if len(cases) != len(spec["cases"]) or set(cases) != set(body):
        raise SystemExit("[STOP] the expected file does not cover the fixture's functions exactly")
    pe = pefile.PE(W(man["exe"]), fast_load=True)
    ctx = {"img": bytearray(pe.get_memory_mapped_image()), "B": pe.OPTIONAL_HEADER.ImageBase, "body": body}
    img, B = ctx["img"], ctx["B"]
    for f, c in cases.items():                       # the expected record describes the image's bytes, the whole body
        if "hand-derived" not in c["semantic_execution_behavior"] or not c["adopted_rule_result"]:
            raise SystemExit(f"[STOP] case {c['case']}: the expected record must state both the behavior and the rule result")
        rd = c.get("representation_difference")
        if rd is not None and (rd.get("rule") != "S3.12 FWAIT" or set(rd) != {"rule", "tool_instructions", "tool_expected"}):
            raise SystemExit(f"[STOP] case {c['case']}: representation_difference is not the S3.12 FWAIT record")
        for lst in [c["instructions"]] + ([rd["tool_instructions"]] if rd else []):
            at = f
            for adr, hx, cl in lst:
                b = bytes.fromhex(hx)
                if int(adr, 16) != at or bytes(img[at - B:at - B + len(b)]) != b or cl not in spec["_canonical_classification"]:
                    raise SystemExit(f"[STOP] case {c['case']}: instruction {adr} of the expected record is not the image's / not canonical")
                at += len(b)
            if body[f] != [(f, at - 1)]: raise SystemExit(f"[STOP] case {c['case']}: the expected instructions do not fill the body")
        if any(k not in c["expected"] for k in REQUIRED): raise SystemExit(f"[STOP] case {c['case']}: an expected key of {REQUIRED} is absent")
    # ------------------------------------------------------------------------------------------------ tool
    F.add_relocations(ctx, W(man["exe"])); F.add_oob_starts(ctx, W(man["oob_starts"]), exe_sha)
    ts = F.Summaries(ctx, set(body))
    if ts.catch_counts is None or ts.oob_counts is None: raise SystemExit("[STOP] tool: sources not evaluated")
    ctx["_seh"] = set()                               # no SEH prolog helper in the fixture (libsig.seh_prologs)
    EL = lambda es: sorted(([hex(a), hex(b) if b is not None else None, k] for a, b, k in es), key=str)
    # kind, basic blocks, cyclomatic complexity (the tool names the last `cyclomatic`, the verifier `cc`)
    SK = lambda st: {"kind": st.get("kind"), "blocks": st.get("blocks"), "cc": st.get("cc", st.get("cyclomatic"))}
    hexint = lambda v: int(v, 16) if isinstance(v, str) else v
    tool, tool_ins, tool_reach, tool_edge, ver_edge = {}, {}, {}, {}, {}
    for f in body:
        # ruling order step 5: the tool side is read from the tool's own canonical export (desc_flow.Summaries.export):
        # canonical class, successor edges, PASS / NO_PASS and the status word come from the tool; nothing is
        # normalized here (before step 5 this checker derived the class from flow_token, the edges from the block
        # graph and the status word from the tool's True / False / None: the interim normalization of ruling Q4)
        x = ts.export(f); check_vocabulary(x, "tool")
        tool_ins[f] = [(int(i["address"], 16), i["bytes"], i["canonical_control_transfer_classification"], i["rendered_mnemonic"])
                       for i in x["instructions"]]
        tool_reach[f] = sorted(int(a, 16) for a in x["entry_reachable_instructions"]); tool_edge[f] = export_edges(x)
        d = x.get("unclassified_transfers", [])
        (lo, hi), = body[f]
        cs = list(F._MD.disasm(bytes(img[lo - B:hi - B + 1]), lo))       # for the description structure only
        tool[f] = {"pres": "".join("Y" if x["preservation"][r] == "PASS" else "-" for r in F.SAVED), "cleanup": x["cleanup"],
                   "reason": x["primary_reason"], "status": x["normal_return_status"],
                   "unclassified": [[hexint(r["instruction_address"]), r["instruction_bytes"]] for r in d],
                   "near_returns_in_body": x["ret_count"], "instructions_in_body": x["instructions_in_body"],
                   "entry_reachable_instruction_count": x["entry_reachable_instruction_count"],
                   "no_normal_return_end_details": nnr(x), "no_normal_return_basis": x.get("no_normal_return_basis"),
                   "entry_reachable_instructions": [hex(a) for a in tool_reach[f]], "successor_edges": EL(tool_edge[f]),
                   "structure": SK(DF.structure(ctx, f, cs, set(body), {})),
                   "contributing_reasons": x["contributing_reasons"] or None, "detail_records": d,
                   "external_records": len(x.get("external_entrypoints", [])), "export": x}
    # ------------------------------------------------------------------------------------------------ Ghidra decode
    dump = json.load(open(W(man["verifier_dump"])))
    gd = {r["address"]: r for r in man["ghidra_decode"]}
    # ------------------------------------------------------------------------------------------------ verifier
    ver, ver_error, ver_ins, ver_reach = {}, None, {}, {}
    try:
        fns = {int(e, 16): V.Fn(int(e, 16), d) for e, d in dump["functions"].items()}
        ia = json.load(open(W(man["inbound_index"]))); ib = json.load(open(W(man["catch_index"])))
        if any(ix.get("closure_dump_sha256") != sha(W(man["verifier_dump"])) for ix in (ia, ib)):
            raise SystemExit("[STOP] an index is not of this verifier dump")
        ext, _ = V.external_entrypoints(ia, ib, fns, dump["exe_sha256"])
        vs = V.Summaries(fns, {int(e, 16) for e in dump["entries"]}, ext)
    except Exception as e: ver_error = f"{type(e).__name__}: {e}"
    for f in body:
        if ver_error: break
        try:
            x = V.export_function(fns[f], vs)             # the verifier's own exported words; nothing normalized here
            check_vocabulary(x, "verifier")
            ver_ins[f] = [(int(i["address"], 16), i["bytes"], i["canonical_control_transfer_classification"]) for i in x["instructions"]]
            ver_reach[f] = sorted(int(a, 16) for a in x["entry_reachable_instructions"])
            ver_edge[f] = export_edges(x)
            # S3.2 / S3.9 (amendment 7): detail lists present only when not empty, addresses as hex text in the export;
            # trap_detail is retired (no_normal_return_end_details, no_normal_return_basis)
            d = x.get("unclassified_transfers", [])
            ver[f] = {"pres": "".join("Y" if x["preservation"][r] == "PASS" else "-" for r in V.SAVED), "cleanup": x["cleanup"],
                      "reason": x["primary_reason"], "status": x["normal_return_status"],
                      "unclassified": [[hexint(r["instruction_address"]), r["instruction_bytes"]] for r in d],
                      "near_returns_in_body": x["ret_count"], "instructions_in_body": x["instructions_in_body"],
                      "entry_reachable_instruction_count": x["entry_reachable_instruction_count"],
                      "no_normal_return_end_details": nnr(x), "no_normal_return_basis": x.get("no_normal_return_basis"),
                      "contributing_reasons": x["contributing_reasons"] or None,
                      "entry_reachable_instructions": [hex(a) for a in ver_reach[f]], "successor_edges": EL(ver_edge[f]),
                      "structure": SK(V.structure(fns[f], {int(e, 16) for e in dump["entries"]}, {})),
                      "detail_records": d, "export": x}
        except Exception as e: ver[f] = {"error": f"{type(e).__name__}: {e}"}
    # ------------------------------------------------------------------------------------------------ judging
    rows, wrong_all, mism_all, diffs, ver_rows, cross, fw_uses = [], [], [], [], [], [], []
    for f, c in sorted(cases.items()):
        exp_ins = [(int(adr, 16), hx, cl) for adr, hx, cl in c["instructions"]]
        rd = c.get("representation_difference")         # S3.12: the tool side is judged against its own decoder form
        exp_ins_t = [(int(adr, 16), hx, cl) for adr, hx, cl in rd["tool_instructions"]] if rd else exp_ins
        got_ins = [x[:3] for x in tool_ins[f]]
        w, m = judge(dict(c["expected"], **rd["tool_expected"]) if rd else c["expected"], tool[f])
        if [x[:2] for x in got_ins] != [x[:2] for x in exp_ins_t]:
            diffs.append({"case": c["case"], "function": c["function"], "side": "tool",
                          "why": f"the tool's decoder cuts the body into {[x[:2] for x in got_ins]}"})
        else:
            m += [f"instruction {a:#x} ({hx}) classified {g}, canonical {e}"
                  for (a, hx, e), (_, _, g) in zip(exp_ins_t, got_ins) if g != e]
        for x in tool[f]["detail_records"]:
            if any(k not in x for k in DETAIL): m.append(f"detail record of {x.get('instruction_address')} lacks a field of {DETAIL}")
        if tool[f]["external_records"]: m.append("carries an external record")
        dump_ins = [(i["a"], i["b"]) for i in dump["functions"][c["function"]]["ins"]]
        ghidra = []
        for a, hx, _ in exp_ins:
            g = gd.get(a)
            ok = bool(g) and g["decoded_by_ghidra"] and g["length"] == len(hx) // 2 and g["bytes"] == hx
            if not ok: diffs.append({"case": c["case"], "function": c["function"], "side": "ghidra",
                                     "why": f"{a:#x} ({hx}) is not decoded by Ghidra with the table's length and bytes"})
            ghidra.append({"address": hex(a), "bytes": hx, "decoded_as_the_table": ok,
                           **({k: g.get(k) for k in ("mnemonic", "text", "flow_type", "flows", "fall_through")} if g else {})})
        if dump_ins != [x[:2] for x in exp_ins]:
            diffs.append({"case": c["case"], "function": c["function"], "side": "ghidra",
                          "why": f"the verifier dump holds {dump_ins}"})
        wrong_all += [{"case": c["case"], "function": c["function"], "side": "tool", "kind": k, "why": why} for k, why in w]
        mism_all += [{"case": c["case"], "function": c["function"], "side": "tool", "why": why} for why in m]
        rows.append({"case": c["case"], "function": c["function"], "side": "tool", "ok": not w and not m,
                     "instructions": [{"address": hex(x[0]), "bytes": x[1], "classification": x[2], "rendered_mnemonic": x[3]}
                                      for x in tool_ins[f]],
                     "not_judged": [],
                     **{k: tool[f][k] for k in ("pres", "cleanup", "reason", "status", "unclassified", "near_returns_in_body",
                                                "instructions_in_body", "entry_reachable_instruction_count",
                                                "no_normal_return_end_details", "no_normal_return_basis",
                                                "contributing_reasons", "detail_records")}, "ghidra_decode": ghidra})
        v = ver.get(f)
        if v is None or "error" in v: ver_rows.append({"case": c["case"], "function": c["function"], "error": ver_error or v["error"]})
        else:
            vw, vm = judge(c["expected"], v)
            if [x[:2] for x in ver_ins[f]] != [x[:2] for x in exp_ins]:
                diffs.append({"case": c["case"], "function": c["function"], "side": "verifier",
                              "why": f"the verifier's export holds {[x[:2] for x in ver_ins[f]]}"})
            else:
                vm += [f"instruction {a:#x} ({hx}) classified {g}, canonical {e}"
                       for (a, hx, e), (_, _, g) in zip(exp_ins, ver_ins[f]) if g != e]
            for x in v["detail_records"]:
                if any(k not in x for k in DETAIL): vm.append(f"detail record of {x.get('instruction_address')} lacks a field of {DETAIL}")
            wrong_all += [{"case": c["case"], "function": c["function"], "side": "verifier", "kind": k, "why": why} for k, why in vw]
            mism_all += [{"case": c["case"], "function": c["function"], "side": "verifier", "why": why} for why in vm]
            ver_rows.append({"case": c["case"], "function": c["function"], "side": "verifier", "ok": not vw and not vm, **v,
                             "differs_from_expected": [why for _, why in vw] + vm})
            # cross-side: the normalized conclusions of tool and verifier; S3.12 FWAIT normalization of the tool's
            # instruction level (amendment 14, n13), counted and listed
            t = tool[f]; x = []
            tn, trn, uses, refused = fwait_normalize(t["export"]["instructions"], v["export"]["instructions"],
                                                     t["export"]["entry_reachable_instructions"])
            fw_uses += [dict(u, case=c["case"], function=c["function"]) for u in uses]
            if uses and not rd: x.append(f"S3.12 normalization used in a case without a declared representation difference: {uses}")
            if rd and not uses: x.append("declared S3.12 representation difference not normalized")
            for r in refused: x.append(f"S3.12 candidate refused: {r}")
            got_ins_n = [(int(i["address"], 16), i["bytes"], i["canonical_control_transfer_classification"]) for i in tn]
            tool_edge_n = export_edges({"instructions": tn}); tool_reach_n = sorted(int(a, 16) for a in trn)
            tn_count = {"instructions_in_body": len(tn), "entry_reachable_instruction_count": len(trn)}
            if got_ins_n != ver_ins[f]: x.append("instructions (address, bytes, canonical class)")
            for k in ("cleanup", "pres", "status", "reason", "unclassified", "near_returns_in_body", "instructions_in_body",
                      "entry_reachable_instruction_count", "no_normal_return_end_details", "no_normal_return_basis"):
                tv = tn_count.get(k, t[k])
                if tv != v[k]: x.append(f"{k}: tool {tv}, verifier {v[k]}")
            # contributing reasons as exported (S3.2: a lone primary cause is never repeated; both exports follow it, so
            # the earlier reason-set comparison, which absorbed a tool-side repetition, is no longer needed)
            if (t["contributing_reasons"] or []) != (v["contributing_reasons"] or []):
                x.append(f"contributing reasons: tool {t['contributing_reasons']}, verifier {v['contributing_reasons']}")
            # every S3.9 detail list of the two exports, in the exported order (S3.9 order, amendment 13 Q5); the
            # decoder-specific fields of unclassified_transfers are per implementation (follow-up ruling Q7) and not compared
            for k in sorted(set(t["export"]) | set(v["export"])):
                if k in ("function", "instructions", "unclassified_transfers") or not isinstance(t["export"].get(k, v["export"].get(k)), list): continue
                if k in ("entry_reachable_instructions", "contributing_reasons"): continue
                if t["export"].get(k) != v["export"].get(k): x.append(f"detail list {k}: tool {t['export'].get(k)}, verifier {v['export'].get(k)}")
            if tool_reach_n != ver_reach[f]: x.append("entry-reachable instruction addresses")
            if t["structure"] != v["structure"]: x.append(f"structure (kind, blocks, cc): tool {t['structure']}, verifier {v['structure']}")
            # edge by edge (ruling Q9 on step 2): source, successor, successor kind
            E = lambda es: sorted((hex(a), hex(b) if b is not None else None, k) for a, b, k in es)
            if tool_edge_n != ver_edge[f]:
                x.append(f"successor edges: tool only {E(tool_edge_n - ver_edge[f])}, verifier only {E(ver_edge[f] - tool_edge_n)}")
            cross += [{"case": c["case"], "function": c["function"], "why": why} for why in x]
    n_ins = sum(len(c["instructions"]) for c in cases.values())
    side = lambda L, s: [x for x in L if x["side"] == s]
    cnt = lambda s: (sum(1 for w in side(wrong_all, s) if w["kind"] == "return"), sum(1 for w in side(wrong_all, s) if w["kind"] != "return"),
                     len(side(mism_all, s)))
    ver_err = [r for r in ver_rows if r.get("error")]
    tool_ok = not side(wrong_all, "tool") and not side(mism_all, "tool") and not side(diffs, "tool")
    ver_ok = not ver_err and not side(wrong_all, "verifier") and not side(mism_all, "verifier") and not side(diffs, "verifier")
    cross_ok = not cross and not ver_err
    decode_ok = not diffs
    for w in wrong_all: print("WRONG PASS", json.dumps(w))
    for m in mism_all: print("RULE MISMATCH", json.dumps(m))
    for x in cross: print("CROSS-SIDE DIFFERENCE", json.dumps(x))
    for d in diffs: print(DIFF, json.dumps(d))
    for r in ver_err: print(f"VERIFIER ERROR {r['function']} {r['case']}: {r['error']}")
    print(f"{SUITE}: {len(cases)} functions, {n_ins} instructions")
    for nm, rs in (("tool", rows), ("verifier", ver_rows)):
        a, b, m = cnt(nm)
        print(f"  {nm}: conform {sum(bool(r.get('ok')) for r in rs)}/{len(rs)}; wrong_return_summary_passes {a}, "
              f"wrong_preservation_passes {b}, rule mismatches {m}")
    print(f"  cross-side differences: {len(cross)} in {len({x['function'] for x in cross})} functions")
    print(f"  Ghidra decode: {DIFF} {len(diffs)}")
    print(f"  S3.12 FWAIT normalized (cross-side only): {len(fw_uses)} " + ", ".join(f"{u['address']} {u['form']}" for u in fw_uses))
    n_wr, n_wp, _ = cnt("tool")
    stamp = now()
    out = {"suite": SUITE, "fixture_kind": man["fixture_kind"], "truth_basis": man["truth_basis"], "utc": stamp,
           "pass": tool_ok and ver_ok and cross_ok and decode_ok, "tool_side_pass": tool_ok, "verifier_side_pass": ver_ok,
           "cross_side_pass": cross_ok, "ghidra_decode_agrees": decode_ok,
           "checker_normalization": "none on either side's judgment: both sides are read from their own canonical exports "
                                    "(desc_flow.Summaries.export, r137_verify.export_function); ruling order step 5 removed the "
                                    "interim tool-side normalization. Cross-side only: the S3.12 FWAIT representation difference "
                                    "(amendment 14), every use listed in s312_fwait_normalized",
           "s312_fwait_normalized": {"uses": len(fw_uses), "list": fw_uses},
           "verifier_side": "JUDGED (completion step 2: closed classification and status words in r137_verify)",
           "verifier_wrong_return_summary_passes": cnt("verifier")[0], "verifier_wrong_preservation_passes": cnt("verifier")[1],
           "cross_side_differences": cross,
           "exe_sha256": exe_sha, "builder_sha256": man["builder_sha256"], "builder_run_id": man.get("run_id"),
           "checker_sha256": sha(os.path.abspath(__file__)), "expected_sha256": sha(EXPECTED),
           "tool_sha256": sha(F.__file__), "verifier_sha256": sha(V.__file__),
           "function_list_sha256": fl["function_list_sha256"], "verifier_dump_sha256": sha(W(man["verifier_dump"])),
           "oob_starts_content_sha256": man["oob_starts_content_sha256"], "ghidra_release": man["ghidra_release"],
           "functions": len(cases), "instructions": n_ins,
           "wrong_return_summary_passes": n_wr, "wrong_preservation_passes": n_wp, "wrong_passes": wrong_all,
           "rule_mismatch": mism_all, "decoder_classification_difference": diffs, "results": rows,
           "verifier_results": ver_rows}
    path = os.path.join(LEDGER, f"xfer_fixture_{stamp}.json")
    if os.path.exists(path): raise SystemExit(f"[STOP] {path} exists (a run in the same second); rerun")
    json.dump(out, open(path, "w"), indent=1)
    ok = tool_ok and ver_ok and cross_ok and decode_ok
    print(("PASS " if ok else "FAIL ") + path)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
