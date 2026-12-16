"""Negative controls for the bar and the r73 closure credit in check 4 (CLAUDE.md "Mutant runs are records"): each mutant
is a copy of r137_credit.py or r137_verify.py with one planted defect from Fable's mutant list (bar_expected.json,
amendment "TABLE O AS CAST + TABLE G", "Check 4 / credit"); r137_credit_test.py must FAIL on it (caught).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\credit_mutants.py [--only id,id]
Each copy is written next to the original (tools\\ghidra\\_mut_<name>.py, so its imports resolve) and deleted after its
run; every replacement must match exactly once. Writes C:\\TSW_Analysis\\Ledger\\mutants_credit_<UTC>.json."""
import os, sys, json, hashlib, argparse, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
CR = os.path.join(GH, "r137_credit.py"); VER = os.path.join(GH, "r137_verify.py"); TEST = os.path.join(GH, "tests", "r137_credit_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("closure-one-level", "the closure walked one level only (V4.2)", CR,
     [("if t not in parent: parent[t] = x; queue.append(t)", "if t not in parent: parent[t] = x; queue.append(t) if False else None")]),   # only d's own links
    ("jumps-not-followed", "jumps to entries not followed (V4.3)", CR,
     [('LINK_FT = ("UNCONDITIONAL_CALL", "CONDITIONAL_CALL", "UNCONDITIONAL_JUMP", "CONDITIONAL_JUMP", "CALL_TERMINATOR", "JUMP_TERMINATOR")',
       'LINK_FT = ("UNCONDITIONAL_CALL", "CONDITIONAL_CALL", "CALL_TERMINATOR")')]),
    ("credit-from-status", "credit decided from B's status, unknown -> credited (V4.4)", CR,
     [("            if b not in parent and not mine: continue\n",
       '            if b not in parent and not mine: continue\n            if fb[b][1][0]["ft"] == "TERMINATOR": continue\n')]),
    ("d-counted-twice", "D counted twice (V4.6)", CR,
     [("lost = [f for f in sel if f in without]", 'lost = [int(r["drawn"], 16) for r in rows if int(r["drawn"], 16) in sel]')]),
    ("path-not-links", "a path whose pairs are not links (V4.7)", CR, [("        return p[::-1]\n", "        return [d, b] if len(p) > 2 else p[::-1]\n")]),
    ("nocredit-comparison-skipped", "the comparison of the member without credit skipped (V4.10)", CR,
     [('        c = r["function"] not in without\n', '        c = r["function"] not in without\n        if not c: continue\n')]),
    ("nocredit-counted-credited", "its results counted in the credited figures (V4.10)", CR, [("if c: cred[", "if True: cred[")]),
    ("shortfall-not-raised", "the shortfall not raised (V4.9)", CR, [('        if lost and credited < dd["N"]:', "        if False:")]),
    ("member-replaced", "the member replaced by the next-ranked one (V4.14)", CR,
     [("        raw = len(sel); credited = raw - len(lost)\n",
       '        if lost: dd["selected"] = [x for x in dd["selected"] if int(x["entry"], 16) not in without] + [{"entry": "0x7fff0000"}]\n'
       "        raw = len(sel); credited = raw - len(lost)\n")]),
    ("barred-forced-unknown", "the barred summary forced to unknown (V4.11)", CR,
     [("    status = {e: s for e, s, _ in bar.entries}\n",
       "    status = {e: s for e, s, _ in bar.entries}\n"
       '    for b in bar.addresses: dump["functions"].get(hx(b), {})["ins"] = [{"a": b, "n": 1, "m": "RET", "ft": "TERMINATOR", "fl": []}]\n')]),
    ("incomplete-closure-accepted", "an incomplete closure accepted (V4.12)", CR,
     [('    if dump.get("closure_complete") is not True: raise CreditStop("the dump\'s closure is not complete (V4.12)")\n', ""),
      ('        if x not in adj: raise CreditStop(f"closure function {hx(x)} is absent from the dump (V4.12)")\n', "        if x not in adj: continue\n")]),
    ("row-without-status", "the row without input_status (V4.1)", CR, [('"input_status": status[b], ', "")]),
    # ---- step (3b) of HISTORY.md line 970: V4.16a-j (Fable's list, line 265 MUTANTS), V4.16k'-V4.16v (Fable's list, line 970
    # MUTANTS, "Credit"), and three opus-derived (marked)
    ("v416a-no-transfer", "non-entry transfers into B not looked for (V4.16a)", CR,
     [('                if g in bar.addresses: out.append({**base, "barred": g, "direction": "into_barred"})',
       '                if g in bar.addresses and kind != "direct": out.append({**base, "barred": g, "direction": "into_barred"})')]),
    ("v416b-d-only", "looked for in D only, not in closure functions (V4.16b)", CR,
     [('(l["direction"] == "into_barred" and l["source"] in clo and l["source"] != b)', '(l["direction"] == "into_barred" and l["source"] == d and l["source"] != b)')]),
    ("v416c-no-out", "the out-of-barred direction left out (V4.16c)", CR,
     [('                if f in bar.addresses: out.append({**base, "barred": f, "direction": "out_of_barred"})', "                pass")]),
    ("v416f-followed", "a transfer into a non-barred body followed (V4.16f)", CR,
     [("    adj = {f: sorted(ts) for f, ts in adj.items()}",
       '    for o in other:\n        if o["target"] is not None: adj[o["source"]].add(o["target"])\n    adj = {f: sorted(ts) for f, ts in adj.items()}')]),
    ("v416e-entry-as-transfer", "a transfer to B's entry counted as a non-entry transfer (V4.16e)", CR,
     [('                if kind == "direct" and t in entries: continue', '                if kind == "direct" and t in entries and t not in bar.addresses: continue')]),
    ("v416g-exception-links", "exception-data links added (V4.16g)", CR,
     [("    tl, other = transfer_links(fb, bar, entries)\n",
       "    tl, other = transfer_links(fb, bar, entries)\n"
       '    tl += [{"kind": "direct", "source": int(s, 16), "target": b, "at": r[0], "t": r[1], "ft": r[2], "at_entry": False, "barred": b, '
       '"direction": "into_barred"} for s, rs in dump.get("datarefs", {}).items() for r in rs for b in bar.addresses if fb[b][0][0][0] <= r[1] <= fb[b][0][-1][1]]\n')]),
    ("v416h-accepted", "barred_bodies missing accepted (V4.16h)", CR,
     [('    if not isinstance(dump.get("barred_bodies"), dict): raise CreditStop("the dump holds no barred_bodies (V4.16h)")',
       '    if not isinstance(dump.get("barred_bodies"), dict): dump["barred_bodies"] = {}'),
      ('    if miss: raise CreditStop(f"barred_bodies lacks bar-list entries {[hx(b) for b in miss]} (V4.16h)")',
       '    if miss: dump["barred_bodies"].update({hx(b): dump["functions"].get(hx(b), {"body": [], "ins": []}) for b in miss})')]),
    ("v416a-no-source-instruction", "the transfer row without source_instruction (V4.16a)", CR,
     [('    return {"source_function": hx(l["source"]), "source_instruction": hx(l["at"]), "target_function": hx(l["target"]),',
       '    return {"source_function": hx(l["source"]), "target_function": hx(l["target"]),')]),
    ("v416k-no-fall", "the fall-through into B's entry not looked for (V4.16k')", CR,
     [('            if falls_through(i): cand.append(("fall_through", i["a"] + i["n"]))', "            pass")]),
    ("v416k-d-only", "the fall-through looked for in D only (V4.16k')", CR,
     [('if l["kind"] == "fall_through" and l["at_entry"] and l["direction"] == "into_barred": adj[l["source"]].add(l["target"])',
       'if l["kind"] == "fall_through" and l["at_entry"] and l["direction"] == "into_barred" and l["source"] in drawn: adj[l["source"]].add(l["target"])')]),
    ("v416k-as-transfer", "the fall-through at the entry given via non_entry_transfer (V4.16k')", CR,
     [('if l["kind"] == "fall_through" and l["at_entry"] and l["direction"] == "into_barred": adj[l["source"]].add(l["target"])', "pass"),
      ('            trs = [link_record(l) for l in mine if not (l["kind"] == "fall_through" and l["at_entry"])]', "            trs = [link_record(l) for l in mine]")]),
    ("v416m-flow-type-kind", "the kind written as the dump's flow type (V4.16m)", CR,
     [('"transfer_kind": "FALL_THROUGH" if l["kind"] == "fall_through" else l["ft"]', '"transfer_kind": l["ft"]')]),
    ("v416n-no-out-fall", "the out-of-barred fall-through left out (V4.16n)", CR,
     [('                if f in bar.addresses: out.append({**base, "barred": f, "direction": "out_of_barred"})',
       '                if f in bar.addresses and kind == "direct": out.append({**base, "barred": f, "direction": "out_of_barred"})')]),
    ("v416o-dropped-at-entry", "the out-of-barred fall-through dropped at the entry (V4.16o)", CR,
     [('                if f in bar.addresses: out.append({**base, "barred": f, "direction": "out_of_barred"})',
       '                if f in bar.addresses and not (kind == "fall_through" and t == g): out.append({**base, "barred": f, "direction": "out_of_barred"})')]),
    ("v416p-nonbarred-followed", "a fall-through into a non-barred function followed (V4.16p)", CR,
     [('                    if kind == "direct": other.append({"source": f, "at": i["a"], "target": g, "t": t})',
       '                    other.append({"source": f, "at": i["a"], "target": g, "t": t, "kind": kind})'),
      ("    adj = {f: sorted(ts) for f, ts in adj.items()}",
       '    for o in other:\n        if o.get("kind") == "fall_through" and o["target"] == o["t"]: adj[o["source"]].add(o["t"])\n'
       "    adj = {f: sorted(ts) for f, ts in adj.items()}")]),
    ("v416q-override-no-fall", "a call under a no-return override not counted as falling through (V4.16q)", CR,
     [('    return str(i["m"]).upper().split(".")[0] not in NO_FALL', '    return str(i["m"]).upper().split(".")[0] not in NO_FALL and i["ft"] != "CALL_TERMINATOR"')]),
    ("v416r-ret-falls", "a return counted as falling through (V4.16r)", CR, [('NO_FALL = {"JMP", "RET", "RETN",', 'NO_FALL = {"JMP", "RETN",')]),
    ("v416s-twice", "the record counted twice (V4.16s)", CR,
     [("        if drows and all(", '        drows += [dict(x, via="fall_through") for x in drows if x["fall_throughs"] and x["via"] == "entry"]\n        if drows and all(')]),
    ("v416k-no-at-entry", "at_entry left out of the link (V4.16k')", CR, [('"at_entry": True, "direction": l["direction"]}', '"direction": l["direction"]}')]),
    ("v416v-block-by-fall", "the block set by a fall-through row (V4.16v)", CR,
     [('"check3_pass_blocked": bool(shortfalls)', '"check3_pass_blocked": bool(shortfalls) or any(r["fall_throughs"] for r in rows)')]),
    ("du3-rows-unchecked", "a row without a, n, m, ft or fl accepted (DU3; opus-derived)", CR,
     [("            if any(k not in i for k in ROW_KEYS): raise CreditStop", "            if False: raise CreditStop")]),
    ("overlap-unchecked", "overlapping bodies accepted (opus-derived)", CR,
     [("        if rng[k][0] <= rng[k - 1][1] and rng[k][2] != rng[k - 1][2]:", "        if False:")]),
    ("not-followed-unlisted", "transfers into non-barred bodies not listed (V4.16f; opus-derived)", CR,
     [('            if o["source"] in clo: not_followed.add((o["at"], o["t"], o["source"], o["target"]))', "            pass")]),
    # ---- step (3c): V4.17-V4.19 and V4.20c / V4.20d' (Fable's lists, line 265 and line 970 MUTANTS; opus-derived marked)
    ("v417a-raw", "sub-stratum counted on raw members (V4.17a)", CR,
     [("            slost = [f for f in mem if f in without]; sraw = len(mem); scred = sraw - len(slost)",
       "            slost = [f for f in mem if f in without]; sraw = len(mem); scred = sraw")]),
    ("v417c-first-only", "only the first of two sub-strata reduced (V4.17c)", CR,
     [("            slost = [f for f in mem if f in without]; sraw", "            slost = [f for f in mem if f in without and f not in _red]; _red.update(slost); sraw"),
      ("    strata, sub_strata, shortfalls = {}, {}, []", "    strata, sub_strata, shortfalls = {}, {}, []; _red = set()")]),
    ("v417e-no-loss", "a credited shortfall for a sub-stratum that lost nothing (V4.17e)", CR,
     [('            if slost and scred < sd["M"]:', '            if scred < sd["M"]:')]),
    ("v418b-size", "credited_size = raw_size (V4.18b)", CR, [('"credited_size": len(sample) - len(dep)', '"credited_size": len(sample)')]),
    ("v418a-no-path", "the path left out (V4.18a)", CR,
     [('"barred_dependency_path": {"via": x["via"], "path": x["path"], "transfers": x["transfers"], "fall_throughs": x["fall_throughs"]}',
       '"barred_dependency_path": None')]),
    ("v419b-awf-never", "AWF stratum never returned (V4.19b)", CR, [('        if lost and credited < dd["N"]:', '        if lost and credited < dd["N"] and not dd["awf"]:')]),
    ("v419a-awf-no-loss", "AWF stratum returned without a loss (V4.19a)", CR, [('        if lost and credited < dd["N"]:', '        if (lost or dd["awf"]) and credited < dd["N"]:')]),
    ("v419d-short-not-returned", "the non-AWF short stratum not returned on a loss (V4.19d)", CR,
     [('        if lost and credited < dd["N"]:', '        if lost and credited < dd["N"] and (dd["awf"] or raw >= dd["N"]):')]),
    *[(f"v420c-left-out-{k}", f"one binding left out: {k} (V4.20c)", CR, [(frag, "")]) for k, frag in (
        ("draw_record_sha256", '"draw_record_sha256": sha(draw_path), '), ("selection_pipeline_sha256", '"selection_pipeline_sha256": pipe, '),
        ("appendix_bar_list_sha256", '"appendix_bar_list_sha256": bar.sha256,'), ("function_list_sha256", '"function_list_sha256": content, '),
        ("function_list_file_sha256", '"function_list_file_sha256": flf, '), ("verifier_sha256", '"verifier_sha256": sha(os.path.join(gh, "r137_verify.py")),'),
        ("verifier_dump_tool_sha256", '"verifier_dump_tool_sha256": dump.get("tool_sha256"), '), ("dump_sha256", '"dump_sha256": sha(dump_path), '),
        ("summary_tool_sha256", '"summary_tool_sha256": a,'), ("exporter_sha256", '"exporter_sha256": b, '),
        ("credit_script_sha256", ', "credit_script_sha256": sha(script_path or os.path.abspath(__file__))'))],
    ("v420c-pipeline-copied", "the pipeline hash copied, not recomputed (V4.20c)", CR,
     [("    pipe = V.pipeline_sha(a, b)", '    pipe = draw.get("selection_pipeline_sha256")')]),
    ("v417g-missing-empty", "a missing key read as an empty list (V4.17g)", CR,
     [('            if "members_among_selected_entries" not in sd or "added" not in sd:', '            if "added" not in sd:'),
      ('[int(x["entry"], 16) for x in sd["members_among_selected_entries"]]', '[int(x["entry"], 16) for x in sd.get("members_among_selected_entries", [])]')]),
    ("v417g-count-accepted", "a count that differs accepted (V4.17g)", CR,
     [('            if len(mem) != sd.get("counted") or len(set(mem)) != len(mem):', "            if len(set(mem)) != len(mem):")]),
    ("v420d-content-left-out", "the function-list content comparison left out (V4.20d')", CR,
     [('"equal": len(set(trailers.values())) == 1 and all(v == content for v in trailers.values())}', '"equal": True}')]),
    ("v420d-export-left-out", "the export comparison left out (V4.20d')", CR, [('"equal": ex == draw.get("export_sha256")}', '"equal": True}')]),
    ("v420d-file-left-out", "the function-list file comparison left out (V4.20d')", CR, [('"equal": flf == mf}', '"equal": True}')]),
    ("v420d-one-trailer", "one trailer compared only (V4.20d')", CR,
     [('"equal": len(set(trailers.values())) == 1 and all(v == content for v in trailers.values())}', '"equal": trailers["d10"] == content}')]),
    ("v420d-bar-left-out", "the bar-list comparison left out (V4.20d'; opus-derived)", CR, [('"equal": bar.sha256 == want_bar}', '"equal": True}')]),
    ("v420d-trailer-missing-ok", "a trailer without the hash accepted (V4.20d'; opus-derived)", CR,
     [("    if missing: raise CreditStop(f\"draw record dump trailer(s) {missing} without function_list_sha256 (V4.20d')\")", "    pass")]),
    ("v417b-added-skipped", "records added for a sub-stratum left out of the stratum records (V4.17b; opus-derived)", CR,
     [('            for x in sd.get("added", []): out.setdefault(int(x["entry"], 16), s)', "            pass")]),
    # ---- step (3d): the check-4 record and the comparison (Fable's list, line 265 MUTANTS; opus-derived marked)
    ("v418a-sample-skipped", "the review-sample member skipped in the comparison (V4.18a)", VER,
     [('    return want | {int(x, 16) for x in draw["review_sample_members"]}', "    return want")]),
    ("v420b-block-left-out", "the credit block left out of the check-4 record (V4.20b)", VER,
     [('    return {**base, "barred": barred, "credit": block, "bindings": binds,', '    return {**base, "barred": barred, "bindings": binds,')]),
    ("v420b-not-compared", "the two blocks not compared (V4.20b)", CR,
     [('    if diff: raise CreditStop(f"the credit blocks of the two records differ in {diff} (V4.20b)")', "    pass")]),
    ("v415-guard-kept", "the guard kept after the batch (V4.15')", CR,
     [("def credit(draw, dump, bar):\n", 'def credit(draw, dump, bar):\n    if draw.get("fixture") is not True: raise CreditStop("fixture draws only (V4.15)")\n')]),
    ("v415-no-binding-stop", "the guard removed without the binding stop (V4.15'; the barred_bodies stop: v416h-accepted)", CR,
     [('    res["bindings"], res["binding_checks"] = bindings(draw, a.draw, dump, a.dump, bar, a.function_list, a.export)',
       '    res["bindings"], res["binding_checks"] = ver_b if False else (json.load(open(a.verify, encoding="utf-8")).get("bindings"), {})')]),
    ("v5a-no-dependent", "barred_dependent left out of the split (V5a)", CR, [("                elif isd: dt[k] += 1", "                elif False: dt[k] += 1")]),
    ("ex1-exit-zero", "the stop wrapper returning 0 (EX1)", VER,
     [("        sys.exit(failed[0] if isinstance(failed[0], int) else 1)", "        sys.exit(0)")]),
    ("v420e-not-compared", "the bindings of the two records not compared (V4.20e; opus-derived)", CR,
     [('    if diff: raise CreditStop(f"the bindings of the two records differ in {diff} (V4.20e\')")', "    pass")]),
    ("v420e-exception-wide", "a binding other than the own script hashes allowed to differ (V4.20e; opus-derived; since 7b: no exemption at all)", CR,
     [("OWN_SCRIPT = ()", 'OWN_SCRIPT = ("dump_sha256",)')]),
    # ---- step (7b): Fable's list, HISTORY.md line 1002 (vi) MUTANTS, "Dump and credit" (credit side) and V4.20e'
    ("v416x-missing-callee", "the credit accepting a joined barred function's missing callee (V4.16x)", CR,
     [('        if x not in adj: raise CreditStop(f"closure function {hx(x)} is absent from the dump (V4.12)")\n', "        if x not in adj: continue\n")]),
    ("v416w-second-row", "the second row not written (V4.16w)", CR,
     [("            if b in parent: via, p = \"entry\", path(b)\n",
       "            if b in parent and any(x in bar.addresses for x in path(b)[1:-1]): continue\n            if b in parent: via, p = \"entry\", path(b)\n")]),
    ("v416o2-sample-left-out", "review-sample members left out of the list (V4.16o')", CR,
     [('        if all(x["via"] == "fall_through_at_entry" for x in drows): rs_ft_entry_only.append(hx(r))   # V4.16o\'', "        pass")]),
    ("v420e2-credit-script-exempt", "credit_script_sha256 exempt (V4.20e')", CR, [("OWN_SCRIPT = ()", 'OWN_SCRIPT = ("credit_script_sha256",)')]),
    ("v420e2-verifier-exempt", "verifier_sha256 exempt (V4.20e')", CR, [("OWN_SCRIPT = ()", 'OWN_SCRIPT = ("verifier_sha256",)')]),
    ("v5a-not-compared", "the tallies of the two records not compared (V5a; opus-derived)", CR,
     [("        if ver.get(k) != sp[name]: raise CreditStop(", "        if False: raise CreditStop(")]),
    ("v417b-added-not-compared", "a record added for a sub-stratum not compared by the verifier (V4.17b; opus-derived)", VER,
     [('        for sd in d.get("sub_strata", []): want |= {int(x["entry"], 16) for x in sd.get("added", [])}', "        pass")]),
    ("hash-not-compared", "the hash not compared with the draw's (V1)", VER,
     [("bar = BR.load(bar_path, function_list_path, names, required_sha256=want_sha)", "bar = BR.load(bar_path, function_list_path, names, required_sha256=None)")]),
    ("barred-drawn-skipped", "a barred drawn record skipped instead of stopped (V2)", VER,
     [('if on: raise SystemExit(f"[STOP] drawn record(s) on the bar list: {[hx(x) for x in on]} (V2)")', "if on: drawn = drawn - set(on)")]),
]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--only"); a = ap.parse_args()
    rows = []
    for mid, desc, target, reps in M:
        if a.only and mid not in a.only.split(","): continue
        mut = open(target, encoding="utf-8").read()
        for old, new in reps:
            n = mut.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            mut = mut.replace(old, new)
        mp = os.path.join(GH, f"_mut_{os.path.basename(target)}"); open(mp, "w", encoding="utf-8").write(mut)
        try:
            r = subprocess.run([PY, "-I", "-B", TEST, "--no-ledger", "--credit" if target == CR else "--verifier", mp], capture_output=True, text=True, timeout=1800)
        finally:
            os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)              # a crash without a failing case is not a catch
        rows.append({"id": mid, "description": desc, "tool": os.path.basename(target), "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "-", desc, "|", ", ".join(fails), flush=True)
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "credit_sha256": sha(CR), "verifier_sha256": sha(VER), "checker_sha256": sha(TEST), "mutants": rows,
           "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    if not a.only:
        out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_credit_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1); print("ledger:", out)
    print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
