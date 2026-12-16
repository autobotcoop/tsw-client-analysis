"""Negative controls of the tool-side producer copy, its generator and its fixture module.

Purpose: the LD mutants of HISTORY.md lines 1424, 1432, 1438, 1441 (MUTANTS) that bear on the
tool side, the three added on the word on part (ix) of line 1451, two for LD48 of line 1456, and
M01-M10 of the MF mutants of line 1485 (vii) ((c223); MF2's link-file mutant named under MF3),
each on its own, run through the shared harness tests/mutant_harness.py under (M1)-(M4) with MR5
and MR6; the fixture test r137_links_tool_supplementary_test.py must FAIL a named case on each (a
survivor is a handoff to Fable before any change). Three targets, three harness runs and three
result files: the copy (flag --script), the generator (--generator), the fixture module
(--fixture). Replacement texts and named cases are opus-derived. Mutants of those lines that bear
on the Ghidra side alone, on the classifier or on the comparison script are not run here (their
copies are not built); the duplicate "an added row written into rows" of line 1432 is the same
change as "the added mark left out" of line 1424 and is run once. Before any mutant every named
case must be declared by the test and not superseded (NC1-NC3 of HISTORY.md line 1463).

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library and the project's harness; nothing newer than 3.13.

Inputs: the copy, the generator, the fixture module, the fixture test, the harness.
Output: three new files C:/TSW_Analysis/Ledger/r137_links_tool_supplementary_mutants_<target>_<UTC>
.json (the harness's results with run_manifest). Exit 0 when every baseline is valid and every
mutant caught.

Command line:
    tools/.venv/Scripts/python.exe -I -B
        tools/ghidra/tests/r137_links_tool_supplementary_mutants.py
"""

import json
import os
import platform
import re
import sys

NB = r"C:\TSW_Analysis\next_batch"
HERE = os.path.dirname(os.path.abspath(__file__))
GH = os.path.dirname(HERE)
TEST = os.path.join(HERE, "r137_links_tool_supplementary_test.py")
TARGETS = {
    "copy": (os.path.join(GH, "r137_links_tool_supplementary.py"), "--script",
             os.path.join(GH, "_mut_r137_links_tool_supplementary.py")),
    "generator": (os.path.join(NB, "r137_links_tool_supplementary_gen.py"), "--generator",
                  os.path.join(NB, "_mut_r137_links_tool_supplementary_gen.py")),
    "fixture": (os.path.join(HERE, "links_supp_fixture.py"), "--fixture",
                os.path.join(HERE, "_mut_links_supp_fixture.py"))}
UNCL_BRANCH = "            if i.xc == UNCLASSIFIED:\n                targets ="
LINK_KIND = '"instruction_kind": i.xc,'
SIX_SKIP = "            if i.xc not in SIX_KINDS:"
ROWS_CHECK = '    if rows != own["rows"]:'
CONTEXT_END = (" " * 59 + "all(g in barred for g in every))})\n"
               "                continue")
TYPE_FIELD = '"artifact_type": artifact_type}],'
OUT_ENTRY = ('"outputs": [{"filename": path, "sha256": sha(path),\n'
             '                                ' + TYPE_FIELD)
NATIVE_CHECK = "    if capstone is None or not library or not os.path.isfile(library):"
COPY_MUTANTS = [
    ("L01", "line 1424: the filter not lifted (only rows of the approved rule followed)",
     [(SIX_SKIP + "\n                continue",
       SIX_SKIP[:-1] + " or (f, i.a) not in approved_at:\n                continue")], ["LD1"]),
    ("L02", "line 1424: indirect calls left out of the added rows",
     [('            if source == "added":',
       '            if source == "added" and i.xc != "NEAR_INDIRECT_CALL":')], ["LD2"]),
    ("L03", "line 1424: the added mark left out (line 1432: an added row written into rows)",
     [('"fall_through_rows_complete": True, "rows": rows,',
       '"fall_through_rows_complete": True, "rows": rows + parts["added_rows"],')], ["LD1"]),
    ("L04", "line 1424: the control comparing the number of rows alone",
     [(ROWS_CHECK, '    if len(rows) != len(own["rows"]):')], ["LD9"]),
    ("L05", "line 1424: the control not held to the order",
     [(ROWS_CHECK, '    if sorted(rows) != sorted(own["rows"]):')], ["LD9"]),
    ("L06", "line 1424: the artifact kind left as r137_links",
     [('SUPPLEMENT = "r137_links_supplementary"', 'SUPPLEMENT = "r137_links"')], ["LD11"]),
    ("L07", "line 1424: the decoder identity not compared",
     [("        if own.get(key) != want:",
       '        if own.get(key) != want and key != "decoder":')], ["LD10"]),
    ("L08", "line 1424: an added row for a next address inside the function's own body",
     [("            if bodies.inbody(f, t):\n                continue\n", "")], ["LD5"]),
    ("L09", "line 1424: an added row where one function is barred",
     [("            if f in barred or not free:", "            if not free:")], ["LD6"]),
    ("L10", "line 1432: instruction_kind formed from the coarse kind of the row",
     [(LINK_KIND, '"instruction_kind": KIND[i.xc],')], ["LD18"]),
    ("L11", "line 1432: a jump of the loop family written as CONDITIONAL_DIRECT_JUMP",
     [(LINK_KIND, '"instruction_kind": "CONDITIONAL_DIRECT_JUMP" if i.xc == '
       '"LOOP_FAMILY_DIRECT_JUMP" else i.xc,')], ["LD18"]),
    ("L12", "line 1432: target_is_entry always true",
     [('"target_function_entry": g, "target_is_entry": t == g,',
       '"target_function_entry": g, "target_is_entry": True,')], ["LD19"]),
    ("L13", "line 1432: target_function_entry holding the falling function",
     [('"target_function_entry": g, "target_is_entry": t == g,',
       '"target_function_entry": f, "target_is_entry": t == g,')], ["LD19"]),
    ("L14", "line 1432: the table formed from the added rows alone",
     [('            links.extend({"function": f,',
       '            if source == "approved":\n                continue\n'
       '            links.extend({"function": f,')], ["LD20"]),
    ("L16", "line 1432: the byte comparison replaced by a comparison of parsed rows after sorting",
     [('    if rows_serialised(rows) != rows_serialised(own["rows"]):',
       '    if sorted(rows) != sorted(own["rows"]):')], ["LD14"]),
    ("L17", "line 1432: the other side's approved link file not named",
     [("for s in SIDES}}", 'for s in ("tool",)}}')], ["LD16"]),
    ("L18", "line 1432: the control of the added rows left out",
     [('            raise CopyStop(f"the added row at {a:#x} is not a row of (c138) (c147)")',
       "            pass")], ["LD15"]),
    ("L19", "line 1438: an unclassified transfer written as an added row with a table entry",
     [(UNCL_BRANCH, "            if False:\n                targets ="),
      (SIX_SKIP, "            if i.xc not in (*SIX_KINDS, UNCLASSIFIED):")], ["LD25b"]),
    ("L20", "line 1438: an unclassified transfer recorded as NOT_A_CONTROL_TRANSFER",
     [(UNCL_BRANCH, "            if False:\n                targets ="),
      (SIX_SKIP, "            if i.xc not in (*SIX_KINDS, UNCLASSIFIED):"),
      (LINK_KIND, '"instruction_kind": SIX_KINDS[0] if i.xc == UNCLASSIFIED else i.xc,')],
     ["LD25b"]),
    ("L21", "line 1438: an unclassified transfer passed over with exit code 0 and a file written",
     [('    if parts["conflicts"]:', "    if False:")], ["LD25b"]),
    ("L22", "line 1438: the conflict report holding the first conflict alone",
     [('"entries": parts["conflicts"]}', '"entries": parts["conflicts"][:1]}')], ["LD25b"]),
    ("L23", "line 1438: the conflict report without the bytes",
     [(', "instruction_bytes": data,', ",")], ["LD25b"]),
    ("L24", "line 1438: body_end_instructions holding the six kinds alone",
     [("            body_end.append(",
       "            if i.xc in SIX_KINDS:\n                body_end.append(")], ["LD31"]),
    ("L25", "line 1438: approved_fall_rows_unclassified always empty",
     [('if r[3] == "fall" and (r[0], r[1]) in unclassified_at]',
       'if r[3] == "fall" and (r[0], r[1]) in unclassified_at and False]')], ["LD26"]),
    ("L26", "line 1441: the stop made where the source function is barred",
     [("                if f not in barred and free:", "                if free:")], ["LD33"]),
    ("L27", "line 1441: the stop made where the target function is barred",
     [("                if f not in barred and free:", "                if f not in barred:")],
     ["LD33"]),
    ("L28", "line 1441: a barred-source instruction given no context entry",
     [("                else:\n                    context.append(",
       "                elif f not in barred:\n                    context.append(")], ["LD33"]),
    ("L29", "line 1441: a context entry written without the bytes",
     [('                                    "bytes": data, "canonical_class": i.xc,',
       '                                    "canonical_class": i.xc,')], ["LD33"]),
    ("L30", "line 1441: a context entry written as a table entry with an added row",
     [(CONTEXT_END, CONTEXT_END[:-len("\n                continue")]
       + '\n                added.append([f, i.a, i.size, "fall", [], None])'
       + '\n                links.append({"function": f, "instruction": i.a})'
       + "\n                continue")], ["LD33"]),
    ("L31", "line 1451 (ix): a form replacement that changes the keep rule of the approved rows",
     [("            keep = bool(targets)", "            keep = False")], ["LD9"]),
    ("L32", "line 1456: a conflict naming the non-barred owner alone",
     [('targets = [{"target_function_entry": g, "target_is_entry": t == g} for g in every]',
       'targets = [{"target_function_entry": g, "target_is_entry": t == g} for g in free]')],
     ["LD48"]),
    ("L33", "line 1456: a link to the barred owner",
     [('"architectural_fallthrough_address": t} for g in free)',
       '"architectural_fallthrough_address": t} for g in every)')], ["LD48"]),
    # (c223), MF3-MF6 of HISTORY.md line 1485 (vii): its mutant list; texts opus-derived
    ("M01", "line 1485 (vii): artifact_type left out of the outputs entry",
     [(OUT_ENTRY, OUT_ENTRY.replace(TYPE_FIELD, "}],"))], ["MF3"]),
    ("M02", "line 1485 (vii): artifact_type set to json_result",
     [(TYPE_FIELD, '"artifact_type": "json_result"}],')], ["MF3"]),
    ("M03", "line 1485 (vii): the key order of the entry changed (read from the result's text)",
     [(OUT_ENTRY, '"outputs": [{"artifact_type": artifact_type, "filename": path,\n'
                  '                                "sha256": sha(path)}],')], ["MF3"]),
    ("M04", "line 1485 (vii): the run result listing itself",
     [(TYPE_FIELD, '"artifact_type": artifact_type},\n'
                   '                               {"filename": run_path, "sha256": "",\n'
                   '                                "artifact_type": artifact_type}],')],
     ["MF3"]),
    ("M05", "line 1485 (vii): artifact_type added to the link file",
     [("    manifest = run_manifest(F)\n",
       '    manifest = run_manifest(F)\n    data["artifact_type"] = artifact_type\n')], ["MF3"]),
    ("M06", "line 1485 (vii): the check of the registered names removed",
     [('    if artifact_type not in REGISTERED or "artifact_type" in data:', "    if False:")],
     ["MF5"]),
    ("M07", "line 1485 (vii): project_modules left out",
     [('            "project_modules": [{"name": decoder.__name__, "path": module,\n'
       '                                 "sha256": sha(module)}],\n', "")], ["MF6"]),
    ("M08", "line 1485 (vii): the hash of another file stated for the module",
     [('"sha256": sha(module)}],', '"sha256": sha(os.path.abspath(__file__))}],')], ["MF6"]),
    ("M09", "line 1485 (vii): capstone left out of third_party_packages",
     [('            "third_party_packages": {"capstone": {\n'
       '                "distribution": "capstone",\n'
       '                "version": importlib.metadata.version("capstone")}},\n',
       '            "third_party_packages": {},\n')], ["MF6"]),
    ("M11", "line 1492 (vi): the look for the second name field removed (MF7)",
     [('    if artifact_type not in REGISTERED or "artifact_type" in data:',
       "    if artifact_type not in REGISTERED:")], ["MF7", "MF7b"]),
    ("M10", "line 1485 (vii): a null native hash accepted",
     [(NATIVE_CHECK, "    if False:"),
      ('"sha256": sha(library)}},', '"sha256": sha(library) if library else None}},')],
     ["MF6"]),
]
GENERATOR_MUTANTS = [
    ("G01", "line 1451 (ix): a replacement stated without its group",
     [('GROUPS = {"BEHAVIOUR": BEHAVIOUR, "FORM": FORM}',
       'GROUPS = {"BEHAVIOUR": BEHAVIOUR, "FORM": FORM[1:], "NONE": FORM[:1]}')], ["LD12b"]),
    ("G02", "line 1424 (LD12): a replacement matching another number of times not stopped",
     [("        if found != count:", "        if False:")], ["LD12"]),
]
FIXTURE_MUTANTS = [
    ("X01", "line 1451 (ix): the approved link file of a fixture written by hand",
     [("        self.rows = approved_producer().link_rows(desc_flow, self.ctx, self.body, "
       "self.barred)", "        self.rows = []")], ["LD12b"]),
]
MUTANTS = {"copy": COPY_MUTANTS, "generator": GENERATOR_MUTANTS, "fixture": FIXTURE_MUTANTS}


def superseded_ids() -> set[str]:
    """The case ids marked `superseded_by` in the expected files under next_batch."""
    out = set()
    for name in os.listdir(NB):
        if re.fullmatch(r"expected_cases_line[\d_]+\.json", name):
            with open(os.path.join(NB, name), encoding="utf-8") as handle:
                out |= {c["id"] for c in json.load(handle)["cases"] if c.get("superseded_by")}
    return out


def named_case_misses(mutants: list, declared: list[str] | None,
                      superseded: set[str]) -> list[str]:
    """NC1-NC3 (opus-derived, HISTORY.md line 1463): every case a mutant names is declared by
    the test and not superseded; returns the misses."""
    misses = []
    for mid, _desc, _reps, must in mutants:
        for case in must:
            if declared is None or case not in declared:
                misses.append(f"{mid}: {case} is not declared by the test (NC1)")
            elif case in superseded:
                misses.append(f"{mid}: {case} is superseded (NC2)")
    return misses


def run_manifest() -> dict:
    """The run manifest of this run (P14.4 of tools/PYTHON_STYLE.md)."""
    import hashlib
    with open(os.path.abspath(__file__), "rb") as handle:
        own = hashlib.sha256(handle.read()).hexdigest()
    with open(sys.executable, "rb") as handle:
        interpreter = hashlib.sha256(handle.read()).hexdigest()
    return {"python_version": platform.python_version(), "python_minimum": "3.13",
            "execution_environment": "analysis", "version_specific_dependencies": [],
            "script_sha256": own, "third_party_packages": {}, "native_identities": {},
            "external_executables": [{"path": sys.executable,
                                      "version": platform.python_version(),
                                      "sha256": interpreter}]}


def main() -> int:
    """Check the named cases, then run each target's mutants through the harness."""
    sys.path.insert(0, HERE)
    import mutant_harness
    every = [m for ms in MUTANTS.values() for m in ms]
    misses = named_case_misses(every, mutant_harness.declared_cases(TEST), superseded_ids())
    if misses:
        print(f"[STOP] named cases: {misses}; no mutant run")
        return 1
    codes = []
    for name, (target, flag, copy_path) in TARGETS.items():
        code, _ = mutant_harness.run(
            target, TEST, flag, MUTANTS[name], copy_path,
            f"r137_links_tool_supplementary_mutants_{name}",
            runner_file=os.path.abspath(__file__),
            extra={"basis": "Fable-derived mutant lists of HISTORY.md lines 1424, 1432, 1438, "
                            "1441, 1451 (ix) and 1456 as they bear on the tool side; replacement "
                            "texts and named cases opus-derived; named cases checked before the "
                            "run (NC1-NC3, line 1463)",
                   "target_name": name, "outputs": [], "run_manifest": run_manifest()})
        codes.append(code)
    return 0 if all(c == 0 for c in codes) else 1


if __name__ == "__main__":
    sys.exit(main())
