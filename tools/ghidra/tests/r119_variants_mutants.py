"""Negative controls of tools\\ghidra\\r119_variants.py (the VB mutants of HISTORY.md lines 1386 (x), 1389 (ix), 1396 (viii) and 1401 (viii);
the ids and descriptions Fable's, the replacement texts Opus's). Each mutant is one exact text replacement in a copy; the fixture test
tools\\ghidra\\tests\\r119_variants_test.py run on the copy must FAIL a named case; a crash without a failing case is no catch.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\r119_variants_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_r119_variants_<UTC>.json; exit 1 if a mutant survives."""
import os, sys, json, hashlib, datetime, subprocess
HERE = os.path.dirname(os.path.abspath(__file__)); TGT = os.path.join(os.path.dirname(HERE), "r119_variants.py"); TEST = os.path.join(HERE, "r119_variants_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
VAR = '    var = {"none": [], "alignment": sp["variants"]["alignment"], "lea_esp": sp["variants"]["lea_esp"]}'
CLS = '        cls = "BOTH" if a and l else "ALIGNMENT" if a else "LEA_ESP" if l else "OTHER_CAUSE"'
CRED = "    credited = sorted(b1 - barred - bdep)"
M = [
    # line 1386 (x)
    ("vb-reversion-changes-nothing", "a reversion that changes nothing", [(VAR, '    var = {"none": [], "alignment": [dict(r, new=r["old"]) for r in sp["variants"]["alignment"]], "lea_esp": sp["variants"]["lea_esp"]}')], ["VB10"]),
    ("vb-reversions-exchanged", "the two reversions exchanged", [(VAR, '    var = {"none": [], "alignment": sp["variants"]["lea_esp"], "lea_esp": sp["variants"]["alignment"]}')], ["VB10"]),
    ("vb-callee-summaries-not-formed-again", "the callee summaries not formed again",
     [('        outs = {k: os.path.join(od, sp["outputs"][k]) for k in ("records", "summaries")}', '        outs = {"records": os.path.join(od, sp["outputs"]["records"]), "summaries": sp["final"]["summaries"][0]}')], ["VB10"]),
    ("vb-record-alone", "the comparison made on the record alone",
     [('        out.setdefault(k, [None, None])[1] = [s.get("s", {}).get(k), s.get("d", {}).get(k)]', "        out.setdefault(k, [None, None])[1] = None")], ["VB4"]),
    ("vb-other-as-both", "the other-cause class counted as BOTH", [(CLS, '        cls = "BOTH" if a and l else "ALIGNMENT" if a else "LEA_ESP" if l else "BOTH"')], ["VB6", "VB6c", "VB15"]),
    ("vb-barred-in-credited", "barred functions left in the credited population", [(CRED, "    credited = sorted(b1)")], ["VB8"]),
    ("vb-unmatched-dropped", "an unmatched entry dropped", [('"v3_only": sorted(set(v3) - set(final))', '"v3_only": []')], ["VB7"]),
    ("vb-sum-not-checked", "the sum not checked",
     [('    if F["raw_changed"] != F["alignment_only"] + F["lea_only"] + F["both"] + F["other_cause"] or F["raw_changed"] != len(fn): p.append("VB9-sum")', "    pass")], ["VB9"]),
    # line 1389 (ix)
    ("vb-class-from-restoration", "the class taken from the restoration in place of the effect",
     [("        a, l, b = al.get(k) != final[k], le.get(k) != final[k], bo.get(k) != final[k]", "        a, l, b = al.get(k) == v3[k], le.get(k) == v3[k], bo.get(k) == v3[k]")], ["VB3b"]),
    ("vb-both-on-one", "BOTH given on one reversion", [('"BOTH" if a and l else', '"BOTH" if a or l else')], ["VB1"]),
    ("vb-fourth-field-set", "the fourth field set where a variant restores", [("        f[REST[3]] = not (f[REST[0]] or f[REST[1]] or f[REST[2]])", "        f[REST[3]] = True")], ["VB1"]),
    ("vb-mark-every-other", "the mark of r124 given to every OTHER_CAUSE",
     [("classification_note=(NOTE_RESTORES if second else NOTE_JOINT) if first else None)", "classification_note=(NOTE_RESTORES if second else NOTE_JOINT))")], ["VB6c"]),
    ("vb-unchanged-classed", "an unchanged function classed", [("        if v3[k] == final[k]:", "        if False:")], ["VB13"]),
    ("vb-other-in-population", "OTHER_CAUSE left in the review population",
     [('    b1 = {k for k, f in fn.items() if f["class"] in CLASSES[:3]}', '    b1 = {k for k, f in fn.items() if f["class"] in CLASSES}')], ["VB6", "VB8"]),
    # line 1396 (viii)
    ("vb-review-required-every-other", "`review_required` true for every OTHER_CAUSE", [("review_required=first,", "review_required=True,")], ["VB6c"]),
    ("vb-subclass-into-both", "the subclass counted into BOTH",
     [(CLS, '        cls = "BOTH" if (a and l) or (not a and not l and b) else "ALIGNMENT" if a else "LEA_ESP" if l else "OTHER_CAUSE"')], ["VB6b"]),
    ("vb-subclass-left-out-of-list", "the subclass left out of the review list", [('"subclass_apart": sub,', '"subclass_apart": [],')], ["VB14"]),
    ("vb-restores-from-change", "the field of R123 75 taken from a change in place of the restoration", [("            first, second = b, bo.get(k) == v3[k]", "            first, second = b, b")], ["VB6d"]),
    ("vb-subclass-in-credited", "the subclass added to the credited figure", [(CRED, "    credited = sorted((b1 | set(sub)) - barred - bdep)")], ["VB14", "VB8"]),
    # line 1401 (viii)
    ("vb-review-required-from-restoration", "`review_required` taken from the restoration in place of the change", [("review_required=first,", "review_required=second,")], ["VB6d"]),
    ("vb-note-restores-unrestored", "the note of R126 75 given to a function that is not restored", [("(NOTE_RESTORES if second else NOTE_JOINT)", "(NOTE_RESTORES if True else NOTE_JOINT)")], ["VB6d"]),
    ("vb-vb6d-left-out", "the function of VB6d left out of the review list",
     [('"subclass_apart": sub,', '"subclass_apart": [k for k in sub if fn[k]["classification_note"] != NOTE_JOINT],')], ["VB6d", "VB14"]),
    ("vb-barred-out-of-raw", "a barred member left out of raw",
     [('res["subclass_figures"] = {"raw": len(sub),', 'res["subclass_figures"] = {"raw": len([k for k in sub if k not in barred]),')], ["VB14"]),
    ("vb-vb6f-into-other", "the function of VB6f counted into OTHER_CAUSE",
     [("                effect_equal.append(e)",
       '                effect_equal.append(e)\n                if e.get("r132"): res["functions"][k] = {"class": "OTHER_CAUSE", "alignment_changes_final": a, "lea_changes_final": l, REST[0]: False, REST[1]: False, REST[2]: False, REST[3]: True, "both_rule_variant_changes_final": True, "both_rule_variant_restores_v3": False, "review_required": True, "classification_note": NOTE_JOINT}')], ["VB6f"]),
]


def main():
    rows = []
    for mid, desc, reps, must in M:
        t = open(TGT, encoding="utf-8").read()
        for old, new in reps:
            n = t.count(old)
            if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
            t = t.replace(old, new)
        mp = os.path.join(HERE, "_mut_r119_variants.py"); open(mp, "w", encoding="utf-8", newline="\n").write(t)
        try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", "--variants", mp], capture_output=True, text=True, timeout=600)
        finally:
            if os.path.exists(mp): os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and any(c in fails for c in must)
        rows.append({"id": mid, "description": desc, "must_fail_one_of": must, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "target_sha256": sha(TGT), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_r119_variants_{res['utc']}.json"); json.dump(res, open(out, "x"), indent=1)
    print("ledger:", out, sha(out)[:8]); print(f"{res['caught']} / {res['total']} caught"); sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
