"""Negative controls of tools/ghidra/r118_dependents_diagnostic.py, step (c4).

Purpose: the BD mutants of HISTORY.md lines 1386 (x), 1424 (vii), 1432 (vi), 1438 (vii) and
1441 (vii), each on its own, run through the shared harness tests/mutant_harness.py under
(M1)-(M4) with MR5 and MR6; the fixture test r118_dependents_diagnostic_test.py must FAIL a named
case on each (a crash without a failing case is no catch; a survivor is a handoff to Fable before
any change). Replacement texts are opus-derived. Adapted: M02 (the script reads no flow type; the
closest form is a jump's class taken as falling through). With HISTORY.md lines 1456 (MUTANTS)
and 1459 (ix): M10, M40 and M41 withdrawn; M10b, M10c, M12b, M39, M40b-M40d, M41b-M41h,
M42-M44 added; M13 and M19 carry new replacement texts for the changed code. HISTORY.md line
1463: M15 names BD18e; before any mutant every named case must be declared by the test and not
superseded (NC1-NC3, opus-derived); --self-check runs NC1-NC3 on synthetic lists; --override
ID=CASE names another case (the negative control: --override M15=BD18 must stop the run). With
HISTORY.md lines 1466 (xi), 1469 (xi) and 1472 (viii): M45-M69 added; carried to the successor of
a superseded named case: M13 and M14 to BD14g, M15 to BD18i, M41b and M41f to BD22h; M24 carries
a new old text for the changed code; the superseded ids are read also from the one file of
lines 1466-1472.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library and the project's harness; nothing newer than 3.13.

Inputs: the script, the fixture test, the harness.
Output: one new file C:/TSW_Analysis/Ledger/r118_dependents_diagnostic_mutants_<UTC>.json (the
harness's result with run_manifest). Exit 0 when the baseline is valid and every mutant caught.

Command line:
    tools/.venv/Scripts/python.exe -I -B tools/ghidra/tests/r118_dependents_diagnostic_mutants.py
"""

import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import sys

NB = r"C:\TSW_Analysis\next_batch"
LEDGER = r"C:\TSW_Analysis\Ledger"
HERE = os.path.dirname(os.path.abspath(__file__))
GH = os.path.dirname(HERE)
TARGET = os.path.join(GH, "r118_dependents_diagnostic.py")
TEST = os.path.join(HERE, "r118_dependents_diagnostic_test.py")
COPY = os.path.join(GH, "_mut_r118_dependents_diagnostic.py")
FT_EDGES = "for k, val in values[s].items() if val == v]"
SOFTER = "    softer = blocked or bool(added)"
ONE_SIDED_OPEN = '"other_side_instruction_status": "NO_MATCHING_SPAN", "open": True,'
ONE_SIDED_APPEND = "            one_sided.append(one_sided_row(side, span, entry, other))"
COMPARE = ('        comparison = compare_spans(supplements["tool"]["body_end"],\n'
           '                                   supplements["ghidra"]["body_end"])')
EDGES_END = "for v in SIDE_VALUES} for s in SIDES}"
FOLLOW = ('\n        ft_edges["ghidra"]["both"] += [(int(e["source_function"], 16), int(g, 16)) '
          'for e in supplements["ghidra"]["disagreements"] for g in e["{}"]]')
NOT_GIVEN = '            supplements[side] = {"state": "not_given"}'
AS_EMPTY = ('            supplements[side] = {"state": "supplementary_file", "table": {}, '
            '"body_end": {}, "disagreements": [], "data": {"approved_fall_rows_unclassified": '
            '[], "unclassified_transfer_barred_context": []}}')
ROW_HELD = ("        if row is not None and (expected.get((f, a, n)) is None "
            "or row[5] != reported):")
FROM_LINKS = ('        comparison = compare_spans(*[{k[:3]: {**e, "canonical_class": '
              'e["instruction_kind"], "next_address": e["target_address"], "owners": '
              '[e["target_function_entry"]]} for k, e in tables[s].items()} for s in SIDES])')
HELD_BACK = "        held_back = [e for k, e in tool_table.items() if k[1] in entries_at]"
TOOL_FOLLOWED = ('        tables = {"tool": {k: e for k, e in tool_table.items() '
                 "if k[1] not in entries_at},")
MUTANTS = [
    ("M01", "line 1386: non-entry transfers followed into barred bodies only",
     [("if t != g and f not in frame.barred and g not in frame.barred)",
       "if t != g and f not in frame.barred and g in frame.barred)")], ["BD1"]),
    ("M02", "line 1386: the fall-through taken from the override type (adapted: a jump's class "
     "taken as falling through)", [("FALL_KINDS = CLASSES[:6]", "FALL_KINDS = CLASSES[:7]")],
     ["BD4"]),
    ("M03", "line 1386: the target's function taken from an instruction start in place of the "
     "body range", [("        return sorted(self.bodies.owners(address) - {function})",
                     "        return sorted({max(e for e in self.body if e <= address)} - "
                     "{function})")], ["BD11"]),
    ("M04", "line 1386: the added list formed against the diagnostic build itself",
     [("        added = found - builder.approved", "        added = found - found")], ["BD1"]),
    ("M05", "line 1386: direction none on a difference", [(SOFTER, "    softer = blocked")],
     ["BD7"]),
    ("M06", "line 1386: the joint build left out",
     [("    for name, cast in CAST_IDS.items():",
       "    for name, cast in list(CAST_IDS.items())[:2]:")], ["BD5"]),
    ("M07", "line 1386: the diagnostic mark left out",
     [('    return {"artifact": ARTIFACT, MARK: cut_lines(R9, R9_PIN, *R9_LINES),',
       '    return {"artifact": ARTIFACT, "r9_lines": cut_lines(R9, R9_PIN, *R9_LINES),')],
     ["BD9"]),
    ("M08", "line 1424: the fall-throughs taken from the added rows alone",
     [(FT_EDGES, 'for k, val in values[s].items() if val == v and tables[s][k]["row_source"] '
       '== "added"]')], ["BD12b"]),
    ("M09", "line 1424: a fall-through counted at an entry alone",
     [(FT_EDGES, "for k, val in values[s].items() if val == v and k[1] + k[2] == k[3]]")],
     ["BD11"]),
    ("M11", "line 1424: the approved link file's hash in the diagnostic link file not checked",
     [('        if not isinstance(named, Mapping) or named.get("sha256") != '
       'approved[name]["sha256"]:', "        if not isinstance(named, Mapping):")], ["BD16"]),
    ("M12", "line 1424: the kind of the instruction not listed",
     [('            "by_instruction_kind": counts([e["instruction_kind"] for e in entries], '
       'FALL_KINDS),', '            "by_instruction_kind_left_out": 0,')], ["BD12b", "BD19"]),
    ("M13", "line 1432: a disagreement entry followed as a link (the reported address)",
     [(EDGES_END, EDGES_END + FOLLOW.format("project_reported_target_owner_or_owners"))],
     ["BD14g"]),
    ("M14", "line 1432: a build with open rows given direction none",
     [(SOFTER, "    softer = bool(added)")], ["BD14g"]),
    ("M15", "line 1432: a link of one side reported as both",
     [('                values[side][key] = f"{side}_only"',
       '                values[side][key] = "both"')], ["BD18i"]),
    ("M16", "line 1432: approved_dependency_total taken from the build of (c12)",
     [('"total": built["total"]}},',
       '"total": len(builds["c12"]["added_dependents"]) + built["total"]}},')], ["BD17"]),
    ("M17", "line 1432: changes_credited_figure always false",
     [('                 "changes_credited_figure": any(',
       '                 "changes_credited_figure": False and any(')], ["BD20"]),
    ("M18", "line 1432: the statement of the limit left out",
     [('            "call_derived_limit": {"statement": call_limit,',
       '            "call_derived_limit": {"statement": {},')], ["BD21"]),
    ("M19", "line 1432: the script's own derivation from the rows left out",
     [("    if set(expected_links) != set(table):", "    if False:")], ["BD22"]),
    ("M20", "line 1432: the counts by target_is_entry exchanged",
     [('counts([str(e["target_is_entry"]).lower() for e in entries],',
       'counts([str(not e["target_is_entry"]).lower() for e in entries],')], ["BD11"]),
    ("M21", "line 1438: a class disagreement not recorded",
     [('        elif t["canonical_class"] != g["canonical_class"]:', "        elif False:")],
     ["BD28"]),
    ("M22", "line 1438: a class disagreement recorded with open false",
     [('"project_class": g["project_class"], "open": True})',
       '"project_class": g["project_class"], "open": False})')], ["BD28"]),
    ("M23", "line 1438: the class comparison made over fallthrough_links alone",
     [(COMPARE, FROM_LINKS)], ["BD29"]),
    ("M24", "line 1438: a build formed although a conflict report is given",
     [('    build = {"cast_identifier": cast, "formed": False, "status": "STOPPED",',
       '    build = {"cast_identifier": cast, "formed": True, "status": "FORMED",')], ["BD32"]),
    ("M25", "line 1438: an ABSENT link counted as an open row",
     [('    reasons = (["fallthrough_address_disagreement"] * len(disagreements)',
       '    reasons = (["fallthrough_address_disagreement"] * (len(disagreements) + '
       'len(absent))')], ["BD30"]),
    ("M26", "line 1438: an ABSENT link not followed",
     [(FT_EDGES, 'for k, val in values[s].items() if val == v and tables[s][k].get('
       '"project_fallthrough_status") != "ABSENT"]')], ["BD30"]),
    ("M27", "line 1438: differing bytes at one span taken as reconciled",
     [('        if t["bytes"] != g["bytes"]:', "        if False:")], ["BD35"]),
    ("M28", "line 1438: the ABSENT counts left out",
     [('            "absent_links_by_instruction_kind": counts(absent, FALL_KINDS),',
       '            "absent_left_out": 0,')], ["BD36"]),
    ("M29", "line 1438 (r147): a one-sided span not recorded as open",
     [(ONE_SIDED_OPEN, '"other_side_instruction_status": "NO_MATCHING_SPAN", "open": False,')],
     ["BD38"]),
    ("M30", "line 1438 (r147): a one-sided span recorded as a class disagreement",
     [(ONE_SIDED_APPEND, "            class_dis.append(one_sided_row(side, span, entry, other))")],
     ["BD38"]),
    ("M31", "line 1441: a one-sided span listed under tool_only",
     [('                values[side][key] = "one_sided_span"',
       '                values[side][key] = f"{side}_only"')], ["BD38"]),
    ("M32", "line 1441: holding_side exchanged",
     [('HOLDING = {"tool": "TOOL", "ghidra": "GHIDRA"}',
       'HOLDING = {"tool": "GHIDRA", "ghidra": "TOOL"}')], ["BD38"]),
    ("M33", "line 1441: other_side_instruction_status left out",
     [(ONE_SIDED_OPEN, '"open": True,')], ["BD38"]),
    ("M34", "line 1441: a row written only for the six kinds",
     [(ONE_SIDED_APPEND, '            if entry["canonical_class"] in FALL_KINDS:\n'
       "                one_sided.append(one_sided_row(side, span, entry, other))")], ["BD39"]),
    ("M35", "line 1441: a link at a one-sided span not followed on its side",
     [(FT_EDGES, 'for k, val in values[s].items() if val == v and v != "one_sided_span"]')],
     ["BD38"]),
    ("M36", "line 1441: the refinement setting open false where an overlap is found",
     [(ONE_SIDED_OPEN, '"other_side_instruction_status": "NO_MATCHING_SPAN", '
       '"open": not overlaps,')], ["BD40"]),
    ("M37", "line 1441: the refinement left out",
     [('            "overlap_refinement": {"statement": OVERLAP if overlaps else NO_OVERLAP,\n'
       '                                   "entries": overlaps}}',
       '            "overlap_left_out": None}')], ["BD40"]),
    ("M38", "line 1441: a context entry counted as an open row",
     [('               + ["one_sided_span"] * len(comparison["unreconciled_spans"]))',
       '               + ["one_sided_span"] * (len(comparison["unreconciled_spans"]) + '
       'len(supplements["tool"]["data"]["unclassified_transfer_barred_context"])))')],
     ["BD41"]),
    ("M10b", "line 1456: a build stopped for an input not given given direction none",
     [("    \"seven_fields\": seven_fields(cast, approved_total, None, [], True)}",
       "    \"seven_fields\": seven_fields(cast, approved_total, None, [], False)}")],
     ["BD32b"]),
    ("M10c", "line 1456: an input not given taken as an empty supplementary file",
     [(NOT_GIVEN, AS_EMPTY)], ["BD32b"]),
    ("M12b", "line 1456: every followed link counted under NOT_A_CONTROL_TRANSFER",
     [('counts([e["instruction_kind"] for e in entries], FALL_KINDS)',
       'counts(["NOT_A_CONTROL_TRANSFER" for e in entries], FALL_KINDS)')], ["BD12b", "BD19"]),
    ("M39", "line 1456: the open state taken from the Ghidra-side disagreement entries alone",
     [('            open_total = build["open_rows"]["total"]',
       '            open_total = build["open_rows"]["by_reason"]'
       '["fallthrough_address_disagreement"]')], ["BD23b"]),
    ("M40b", "line 1459: a function that no side build adds given both",
     [('            values[x] = "union_only"', '            values[x] = "both"')], ["BD18f"]),
    ("M40c", "line 1459: union_only given to a function a one-sided link alone adds",
     [("        elif x in without_one_sided:", "        elif True:")], ["BD18h"]),
    ("M40d", "line 1459: the function heading spelled one_sided_span",
     [('            values[x] = "one_sided_span_only"',
       '            values[x] = "one_sided_span"')], ["BD38b"]),
    ("M41b", "line 1459: an entry at an instruction without an approved row refused",
     [("        has_row.append(row is not None)",
       "        if row is None:\n            raise DiagnosticStop(\"no approved row\")\n"
       "        has_row.append(True)")], ["BD22h"]),
    ("M41c", "line 1459: a disagreement the approved rows give not required in the list",
     [("    missing = sorted(set(expected) - set(spans))", "    missing = []")], ["BD22e"]),
    ("M41d", "line 1459: an entry's reported address not held to its approved row's",
     [(ROW_HELD, "        if row is not None and expected.get((f, a, n)) is None:")],
     ["BD22e"]),
    ("M41e", "line 1459: the inventory control dropped",
     [('        "5": (held is not None', '        "5": True or (held is not None')],
     ["BD22f"]),
    ("M41f", "line 1459: the architectural address of an entry followed on the Ghidra side",
     [(EDGES_END, EDGES_END + FOLLOW.format("architectural_target_owner_or_owners"))],
     ["BD22h"]),
    ("M41g", "line 1459: the two hash fields not held",
     [('                 and entry["bar_list_hash"] == frame.bar_sha256',
       "                 and True")], ["BD22f"]),
    ("M41h", "line 1459: a link or an added row at the instruction of an entry accepted",
     [("        if (f, a) in added_at or (f, a) in linked_at:", "        if False:")],
     ["BD22f"]),
    ("M42", "line 1456: a context entry accepted as soon as one owner is barred",
     [("all(g in frame.barred for g in owners)", "any(g in frame.barred for g in owners)")],
     ["BD41b"]),
    ("M43", "line 1456: the side build formed without the other side's approved links",
     [("        sides = [augmented(self.links[s], edges.get(s, ())) for s in SIDES]",
       "        sides = [augmented(self.links[s], edges.get(s, ())) for s in SIDES "
       "if s in edges]")], ["BD18c"]),
    ("M44", "line 1456: a barred owner required under owners of a body-end entry",
     [("    owners = [g for g in frame.other_owners(f, a + n) if g not in frame.barred]",
       "    owners = frame.other_owners(f, a + n)")], ["BD33b"]),
    ("M45", "line 1466: a link at a span of differing bytes given both or its side's value",
     [("            elif key[:3] in differing:", "            elif False:")], ["BD35b"]),
    ("M46", "line 1466: such a link left in its side's build",
     [('SIDE_BUILD_LEFT_OUT = ("one_sided_span", "bytes_not_reconciled")',
       'SIDE_BUILD_LEFT_OUT = ("one_sided_span",)')], ["BD35c"]),
    ("M47", "line 1466: the test for such a span placed after union_only and "
     "one_sided_span_only",
     [("        elif x not in less_differing:\n"
       '            values[x] = "bytes_not_reconciled_only"\n'
       "        elif x in without_one_sided:", "        elif x in without_one_sided:")],
     ["BD35d"]),
    ("M48", "line 1466: the mark false on a bytes_not_reconciled_only function",
     [("                       MARK_FIELD: marks[x],",
       "                       MARK_FIELD: False,")], ["BD35b"]),
    ("M49", "line 1466: the mark taken from the heading alone",
     [('        marks[x] = values[x] == "bytes_not_reconciled_only" or any(',
       '        marks[x] = values[x] == "bytes_not_reconciled_only" or False and any(')],
     ["BD35e"]),
    ("M50", "line 1466: such links not followed in the build over both sides",
     [("        found = builder.build(pick_edges(edges, SIDES, ()))",
       '        found = builder.build(pick_edges(edges, SIDES, ("bytes_not_reconciled",)))')],
     ["BD35b"]),
    ("M51", "line 1466: the tool side's link at an entry's instruction followed",
     [(HELD_BACK, "        held_back = []"),
      (TOOL_FOLLOWED, '        tables = {"tool": dict(tool_table),')], ["BD14e"]),
    ("M52", "line 1466: the withheld candidate listed without the reported address",
     [('                      "ghidra_reported_fallthrough_address":',
       '                      "ghidra_reported_left_out":')], ["BD14e"]),
    ("M53", "line 1466: the withholding matched by the span's length too",
     [(HELD_BACK, HELD_BACK[:-1] + ' and k[2] == entries_at[k[1]]["instruction_length"]]'),
      (TOOL_FOLLOWED,
       TOOL_FOLLOWED[:-2] + ' or k[2] != entries_at[k[1]]["instruction_length"]},')],
     ["BD14f"]),
    ("M54", "line 1466: the scope test taken wide again",
     [("    free = [g for g in arch_owners if g not in frame.barred]",
       "    free = [g for g in arch_owners + reported_owners if g not in frame.barred]"),
      ('        "5": (held is not None and held["bytes"]',
       '        "5": (not [g for g in arch_owners if g not in frame.barred] or held is not None '
       'and held["bytes"]')], ["BD22g"]),
    ("M55", "line 1466: a disagreement still required of a row whose reported address alone "
     "lies in a non-barred body",
     [("            if arch:",
       "            if arch or [g for g in frame.other_owners(f, ff) if g not in frame.barred]:")],
     ["BD22g"]),
    ("M56", "line 1466: a heading with the count zero left out of added_by_side",
     [('                 "added_by_side": counts([d["side"] for d in added_list], '
       'FUNCTION_VALUES),',
       '                 "added_by_side": {k: v for k, v in counts([d["side"] for d in '
       'added_list], FUNCTION_VALUES).items() if v},')], ["BD18i"]),
    ("M57", "line 1466: the disagreement entries of a loaded Ghidra-side file left out of a "
     "stopped build", [("    if disagreements is not None:", "    if False:")], ["BD32c"]),
    ("M58", "line 1469: a link of value bytes_not_reconciled followed in the build of (c3)",
     [('            edges[s]["both"] += c3_edges[s]',
       '            edges[s]["both"] += c3_edges[s] + ft_edges[s].get("bytes_not_reconciled", '
       "[])")], ["BD35f"]),
    ("M59", "line 1469: the withholding applied at the start of a record outside the scope",
     [('        entries_at = {int(e["source_instruction_address"], 16): e',
       '        entries_at = {int(e["source_instruction_address"], 16): e for e in '
       'supplements["ghidra"]["outside"]} | {int(e["source_instruction_address"], 16): e')],
     ["BD14h"]),
    ("M60", "line 1469: a record outside the scope counted in open_rows",
     [('    reasons = (["fallthrough_address_disagreement"] * len(disagreements)',
       '    reasons = (["fallthrough_address_disagreement"] * (len(disagreements) + '
       'len(supplements["ghidra"]["outside"]))')], ["BD22i"]),
    ("M61", "line 1469: the reported address of a record outside the scope followed",
     [(EDGES_END, EDGES_END + '\n        ft_edges["ghidra"]["both"] += [(int(e["source_function"]'
       ', 16), int(g, 16)) for e in supplements["ghidra"]["outside"] for g in '
       'e["project_reported_target_owner_or_owners"]]')], ["BD22i"]),
    ("M62", "line 1469: a record outside the scope accepted with open true",
     [('    ok = (entry["scope_status"] == OUTSIDE_STATUS and entry["open"] is False',
       "    ok = (True")], ["BD22j"]),
    ("M63", "line 1469: a record outside the scope that is in truth in scope accepted",
     [("    if any(g not in frame.barred for g in arch_owners):", "    if False:")], ["BD22j"]),
    ("M64", "line 1469: the list left out of the record where no build is formed",
     [('    outside = supplements["ghidra"].get("outside", [])',
       '    outside = supplements["ghidra"].get("outside", []) if supplements["tool"]["state"] '
       '== "supplementary_file" else []')], ["BD22i"]),
    ("M65", "line 1469: the file accepted without the list",
     [('    need_fields(f"{side} supplementary file", data, TOP_FIELDS + TOP_FIELDS_SIDE[side])',
       '    need_fields(f"{side} supplementary file", data, [k for k in TOP_FIELDS + '
       "TOP_FIELDS_SIDE[side] if k in data or k != OUTSIDE_LIST])")], ["BD22j"]),
    ("M66", "line 1472: a record whose reported owners are all barred refused",
     [("    if not reported_owners:",
       "    if not [g for g in reported_owners if g not in frame.barred]:")], ["BD22k"]),
    ("M67", "line 1472: a record whose reported address has no owner other than the holder "
     "accepted", [("    if not reported_owners:", "    if False:")], ["BD22k"]),
    ("M68", "line 1472: the approved builder's links of a row left out at an in-scope entry's "
     "instruction",
     [('    builder = Builder(frame, data["tool_links"]["rows"], data["ghidra_links"]["rows"])',
       '    builder = Builder(frame, data["tool_links"]["rows"], [r for r in '
       'data["ghidra_links"]["rows"] if int(r[1]) not in {int(e["source_instruction_address"], '
       '16) for e in supplements["ghidra"].get("disagreements", [])}])')], ["BD14i"]),
    ("M69", "line 1472: approved_fall_through_link_records stated zero",
     [('        entry["approved_fall_through_link_records"] = approved_ft[',
       '        entry["approved_fall_through_link_records"] = 0 * approved_ft[')], ["BD14i"]),
]
NOT_RUN = [{"id": i, "description": d, "reason": "withdrawn by HISTORY.md line " + line}
           for i, d, line in (
               ("M10", "a build on incomplete inputs given direction none", "1456"),
               ("M40", "the STOP for a function no side build adds replaced by both", "1459"),
               ("M41", "the disagreement list not held to the rows", "1459"))]


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def run_manifest() -> dict:
    """The run manifest of this run (P14.4 of tools/PYTHON_STYLE.md)."""
    return {"python_version": platform.python_version(), "python_minimum": "3.13",
            "execution_environment": "analysis", "version_specific_dependencies": [],
            "script_sha256": sha256_file(os.path.abspath(__file__)), "third_party_packages": {},
            "native_identities": {}, "external_executables": [
                {"path": sys.executable, "version": platform.python_version(),
                 "sha256": sha256_file(sys.executable)}]}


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
    """NC1-NC3 (opus-derived, HISTORY.md line 1463): every case a mutant line names is declared
    by the test and not superseded; returns the misses."""
    misses = []
    for mid, _desc, _reps, must in mutants:
        for case in must:
            if declared is None or case not in declared:
                misses.append(f"{mid}: {case} is not declared by the test (NC1)")
            elif case in superseded:
                misses.append(f"{mid}: {case} is superseded (NC2)")
    return misses


def self_check() -> dict:
    """NC1-NC3 on synthetic lists."""
    line = [("MX", "x", [], ["BD1"])]
    return {"NC1": bool(named_case_misses(line, ["BD2"], set())),
            "NC2": bool(named_case_misses(line, ["BD1"], {"BD1"})),
            "NC3": not named_case_misses(line, ["BD1"], {"BD9"})}


def write_result(name: str, data: dict) -> str:
    """Write a new result file under the Ledger."""
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(LEDGER, f"{name}_{stamp}.json")
    with open(path, "x", encoding="utf-8") as handle:
        json.dump({**data, "utc": stamp, "outputs": [], "run_manifest": run_manifest()},
                  handle, indent=1)
    print("ledger:", path, sha256_file(path)[:8])
    return path


def main() -> int:
    """Check the named cases, then run every mutant through the harness; return the code."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--override", action="append", default=[],
                        help="ID=CASE: name another case for a mutant (the negative control)")
    args = parser.parse_args()
    sys.path.insert(0, HERE)
    import mutant_harness
    if args.self_check:
        cases = self_check()
        write_result("r118_dependents_diagnostic_mutants_selfcheck",
                     {"basis": "opus-derived (HISTORY.md line 1463)", "cases": cases,
                      "passed": all(cases.values())})
        return 0 if all(cases.values()) else 1
    overrides = dict(item.split("=", 1) for item in args.override)
    mutants = [(m, d, r, [overrides[m]] if m in overrides else must)
               for m, d, r, must in MUTANTS]
    misses = named_case_misses(mutants, mutant_harness.declared_cases(TEST), superseded_ids())
    if misses:
        print(f"[STOP] named cases: {misses}; no mutant run")
        write_result("r118_dependents_diagnostic_mutants",
                     {"valid": False, "stop": misses, "overrides": overrides,
                      "target_sha256": sha256_file(TARGET), "checker_sha256": sha256_file(TEST)})
        return 1
    code, _ = mutant_harness.run(
        TARGET, TEST, "--script", mutants, COPY, "r118_dependents_diagnostic_mutants",
        runner_file=os.path.abspath(__file__),
        extra={"basis": "Fable-derived mutant list of HISTORY.md lines 1386, 1424, 1432, 1438, "
                        "1441, 1456 and 1459; replacement texts and named cases opus-derived "
                        "where a line names none; named cases checked before the run "
                        "(NC1-NC3, line 1463)",
               "not_run": NOT_RUN, "of_lines_1456_1459": of_new_lines(mutants),
               "of_lines_1466_1469_1472": of_new_lines(mutants, ("line 1466", "line 1469",
                                                                 "line 1472")),
               "outputs": [], "run_manifest": run_manifest()})
    return code


def of_new_lines(mutants: list, lines: tuple[str, ...] = ("line 1456", "line 1459")) -> dict:
    """The mutants of the named HISTORY.md lines (by their description), with the count
    (line 1463 (iii) (P1))."""
    ids = [m for m, desc, _r, _c in mutants if desc.startswith(lines)]
    return {"ids": ids, "count": len(ids)}


if __name__ == "__main__":
    sys.exit(main())
