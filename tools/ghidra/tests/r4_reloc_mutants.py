"""Negative controls for tools/ghidra/r4_reloc.py (CLAUDE.md "Mutant runs are records"; Fable's r83 mutants of HISTORY.md
line 970 (vi); since step (7b) those of line 1002 (vi) "r83" and line 1007 (ix) "r86"): r4_reloc_test.py must FAIL on each
with a failing case. rl17-second-reader plants a reader file tools\\ghidra\\_probe_reader_rl17.py (deleted after its run).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r4_reloc_mutants.py
Writes C:\\TSW_Analysis\\Ledger\\mutants_r4_reloc_<UTC>.json."""
import os, sys, json, hashlib, datetime, subprocess
GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(GH, "r4_reloc.py"); TEST = os.path.join(GH, "tests", "r4_reloc_test.py")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
M = [
    ("validated-counted", "a validated slot counted (RL2) [Fable]",
     [("        if not tg or slot in push_slots or v in validated_targets or slot in validated_slots: continue",
       "        if not tg or slot in push_slots: continue")]),
    ("entry-counted", "an entry address counted (RL3) [Fable]",
     [("    def nonentry_owner(v): return sorted(g for g in owners(v) if g != v)", "    def nonentry_owner(v): return sorted(owners(v))")]),
    ("push-in-both", "a push counted in both classes (RL4) [Fable]",
     [("        if not tg or slot in push_slots or v in", "        if not tg or v in")]),
    ("marks-left-out", "the marks left out (RL6) [Fable]",
     [('"figure_kind": "code_location", "marks": list(MARKS),', '"figure_kind": "code_location",')]),
    ("barred-dependent-on", "barred_dependent put on the figure (RL5) [Fable]",
     [('                "credited": len(rows) - len(barred_ids), "sub_counts"', '                "credited": len(rows) - len(barred_ids), "barred_dependent": [], "sub_counts"')]),
    ("holder-not-barred", "a slot held by a barred function not counted as barred (RL5)",
     [("        b = any(g in barred for g in tg) or any(h in barred for h in holder)", "        b = any(g in barred for g in tg)")]),
    # ---- step (7b): Fable's lists, HISTORY.md line 1002 (vi) MUTANTS "r83" and line 1007 (ix) MUTANTS "r86". The key of
    # RL17 is never spelled in this file (built as "table" + "_shaped"), so the RL17 scan of tools stays strict.
    ("rl8-other-program", "an index of another program accepted (RL8) [Fable]",
     [('    if catch_meta.get("target_sha256") != exe_sha256:', "    if False:")]),
    ("rl8-other-list", "a link file of another list accepted (RL8) [Fable]",
     [('        if meta.get("function_list_sha256") != flc:', "        if False:")]),
    ("rl9-one-file", "a target validated by one file (RL9) [Fable]",
     [("    vt = (set(tool_targets) & set(ghidra_targets)) | set(handlers)", "    vt = (set(tool_targets) | set(ghidra_targets)) | set(handlers)")]),
    ("rl10-outside-as-inside", "a slot in code outside an instruction counted as inside one (RL10) [Fable]",
     [("        return k >= 0 and slot + 4 <= ins_ranges[k][1]", "        return in_exec(slot)")]),
    ("rl11-left-out", "a table-shaped slot left out of the primary count (RL11) [Fable]",
     [("        st.append(row)\n", '        if not row.get("table" + "_shaped"): st.append(row)\n')]),
    ("rl13-call-counted", "a run addressed only by an indirect call counted (RL13) [Fable]",
     [('        if kind != "jmp_mem" or disp is None', '        if kind not in ("jmp_mem", "call_mem") or disp is None')]),
    ("rl13-single-slot", "a single slot counted as a run (RL13) [Fable]", [("        if j > k:", "        if j >= k:")]),
    ("rl13-disp-no-reloc", "a displacement in no relocation slot accepted (RL13) [Fable]",
     [("        if not any(rel.get(s) == d for s in range(a, a + size - 3)): continue", "        pass")]),
    ("rl14-mark-accepted", "a result without the mark accepted by the check (RL14) [Fable]",
     [('            if ts.get("mark") != TABLE_MARK or ts.get("does_not_become") != DOES_NOT_BECOME:', "            if False:")]),
    ("rl15-not-adding-up", "sub-classes that do not add up accepted (RL15) [Fable]",
     [("                if ts[k] + nts[k] != prim[k]: raise", "                if False: raise")]),
    ("rl15-no-body-as-body", "a slot in an executable section in no body counted as inside a body (RL15) [Fable]",
     [('"inside_function_body" if holder else "executable_section_no_function_body")}', '"inside_function_body")}')]),
    ("rl16-jump-barred-in-primary", "the addressing jump's barred function entering the primary barred (RL16) [Fable]",
     [("        b = any(g in barred for g in tg) or any(h in barred for h in holder)\n",
       "        b = any(g in barred for g in tg) or any(h in barred for h in holder)\n"
       "        b = b or any(x[1] in barred for x in addr.get((runs.get(slot) or (None,))[0], []))\n")]),
    ("rl17-second-reader", "a second reader of the key not found by the scan (RL17) [Fable]: a planted reader file under tools",
     [], "probe"),
    # ---- step (7e-2): Fable's list, HISTORY.md line 1049 (vi) MUTANTS "RL18"
    ("rl18-unmarked-line-accepted", "a table-shaped number printed without the mark accepted (RL18) [Fable]",
     [('            raise RelocStop(f"a table-shaped number printed without {TABLE_MARK} (RL18): {l[:80]}")', "            pass")]),
    # ---- step (7e-3a): Fable's list, HISTORY.md line 1079 (vi) MUTANTS "Reloc" (RL19, RL20)
    ("rl19-barred-slot-in-elements", "a slot barred through its target function listed in elements_c25 (RL19) [Fable]",
     [('if r["addressed_by_barred_function"] and not r["barred"]', 'if r["addressed_by_barred_function"]')]),
    ("rl19-row-check-taken-out", "the row check behind primary_formed_without_matcher taken out, on a fixture row barred through the addressing function (RL19) [Fable]",
     [('        if r["barred"] != want:', "        if False:")]),
    # ---- HISTORY.md line 1089 (iii) (1): the two earlier mutants again, each with the row check of RL19 taken out, so that RL5 and RL16 are reached
    ("holder-not-barred-without-rl19", "a slot held by a barred function not counted as barred, the row check of RL19 taken out (RL5) [Fable]",
     [("        b = any(g in barred for g in tg) or any(h in barred for h in holder)\n", "        b = any(g in barred for g in tg)\n"),
      ('        if r["barred"] != want:', "        if False:")]),
    ("rl16-jump-barred-in-primary-without-rl19", "the addressing jump's barred function entering the primary barred, the row check of RL19 taken out (RL16) [Fable]",
     [("        b = any(g in barred for g in tg) or any(h in barred for h in holder)\n",
       "        b = any(g in barred for g in tg) or any(h in barred for h in holder)\n"
       "        b = b or any(x[1] in barred for x in addr.get((runs.get(slot) or (None,))[0], []))\n"),
      ('        if r["barred"] != want:', "        if False:")]),
    ("rl20-unmarked-other-line-accepted", "an unmarked line on not_table" + "_shaped accepted (RL20) [Fable]",
     [('        if ("table' + '_shaped" in l or "cast_c24_c25" in l) and TABLE_MARK not in l:',
       '        if (__import__("re").search(r"(?<!not_)table' + '_shaped", l) or "cast_c24_c25" in l) and TABLE_MARK not in l:')]),
]


def main():
    rows = []
    for m in M:
        mid, desc, reps = m[:3]
        if len(m) > 3 and m[3] == "probe":                     # RL17: the unchanged checker on the real module, a reader planted
            pp = os.path.join(GH, "_probe_reader_rl17.py")
            if os.path.exists(pp): raise SystemExit(f"[STOP] {pp} exists")
            open(pp, "w", encoding="utf-8").write("def read(d):\n    return d[" + repr("table" + "_shaped") + "]\n")
            try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger"], capture_output=True, text=True, timeout=600)
            finally: os.remove(pp)
        else:
            mut = open(MOD, encoding="utf-8").read()
            for old, new in reps:
                n = mut.count(old)
                if n != 1: raise SystemExit(f"{mid}: replacement text found {n} times (must be once): {old[:70]}")
                mut = mut.replace(old, new)
            mp = os.path.join(GH, "_mut_r4_reloc.py"); open(mp, "w", encoding="utf-8").write(mut)
            try: r = subprocess.run([sys.executable, "-I", "-B", TEST, "--no-ledger", "--module", mp], capture_output=True, text=True, timeout=600)
            finally: os.remove(mp)
        fails = [l.split()[1] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        caught = r.returncode != 0 and bool(fails)
        rows.append({"id": mid, "description": desc, "caught": caught, "failing_cases": fails, "checker_exit": r.returncode,
                     "stderr_tail": r.stderr.strip().splitlines()[-3:] if not fails else []})
        print(("caught  " if caught else "SURVIVED"), mid, "|", ", ".join(fails))
    res = {"utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "runner_sha256": sha(os.path.abspath(__file__)),
           "module_sha256": sha(MOD), "checker_sha256": sha(TEST), "mutants": rows, "caught": sum(r["caught"] for r in rows), "total": len(rows)}
    out = os.path.join(r"C:\TSW_Analysis\Ledger", f"mutants_r4_reloc_{res['utc']}.json"); json.dump(res, open(out, "w"), indent=1)
    print("ledger:", out); print(f"{res['caught']} / {res['total']} caught")
    sys.exit(0 if res["caught"] == res["total"] else 1)


if __name__ == "__main__":
    main()
