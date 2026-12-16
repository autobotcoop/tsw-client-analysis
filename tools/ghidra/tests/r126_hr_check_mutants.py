"""Negative controls of tools/ghidra/r126_hr_check.py, the check HR (step (c9)).

Purpose: the HR mutants of HISTORY.md lines 1389, 1396 and 1401 (MUTANTS), each on its own,
through the shared harness tests/mutant_harness.py under (M1)-(M4) with MR5 and MR6, with two
opus-derived ones (H8, H9); the fixture test r126_hr_check_test.py must FAIL a named case on
each (a survivor is a handoff to Fable before any change). Replacement texts and named cases are
opus-derived. Named cases checked before the run (NC1-NC3 of HISTORY.md line 1463).

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library and the project's harness; nothing newer than 3.13.

Inputs: the script, the fixture test, the harness.
Output: one new file C:/TSW_Analysis/Ledger/r126_hr_check_mutants_<UTC>.json. Exit 0 when the
baseline is valid and every mutant caught.

Command line:
    tools/.venv/Scripts/python.exe -I -B tools/ghidra/tests/r126_hr_check_mutants.py
"""

import hashlib
import json
import os
import platform
import re
import sys

NB = r"C:\TSW_Analysis\next_batch"
HERE = os.path.dirname(os.path.abspath(__file__))
GH = os.path.dirname(HERE)
TARGET = os.path.join(GH, "r126_hr_check.py")
TEST = os.path.join(HERE, "r126_hr_check_test.py")
COPY = os.path.join(GH, "_mut_r126_hr_check.py")
GROUPS = 'groups = {"credit_eligible_three_classes": credit_eligible,'
SUBCLASS = 'credit_eligible, "subclass": subclass,'
MUTANTS = [
    ("H1", "line 1389: a barred function required",
     [(GROUPS, 'groups = {"credit_eligible_three_classes": sorted(three),')], ["HR2"]),
    ("H2", "line 1389: a missing review accepted",
     [("for k in members if k not in reviews]",
       "for k in members if k not in reviews and False]")],
     ["HR1"]),
    ("H3", "line 1396: the subclass not required",
     [(SUBCLASS, 'credit_eligible, "subclass": [],')], ["HR3"]),
    ("H4", "line 1396 / 1401: a barred member of the subclass waived",
     [(SUBCLASS, 'credit_eligible, "subclass": [k for k in subclass if k not in barred],')],
     ["HR4"]),
    ("H5", "line 1401: a barred member counted in credited-reviewed",
     [("    credited_reviewed = [k for k in reviewed if k not in barred and k not in dependent]",
       "    credited_reviewed = list(reviewed)")], ["HR4"]),
    ("H6", "line 1401: the function of VB6d not required",
     [('    subclass = sorted(review_list["subclass_apart"])',
       '    subclass = sorted(k for k in review_list["subclass_apart"] '
       'if functions.get(k, {}).get("classification_note") != '
       '"BOTH_RULES_HAVE_JOINT_EFFECT_WITH_OTHER_V4_CHANGE")')],
     ["HR5"]),
    ("H7", "line 1401: the second field false with a review missing",
     [('"check4_adoption_blocker": bool(items)}',
       '"check4_adoption_blocker": bool(items) and not missing}')], ["HR8"]),
    ("H8", "opus-derived: a function of r132 not required",
     [('              "r132": r132}', '              "r132": []}')], ["HR7"]),
    ("H9", "opus-derived: a shortfall not counted as an open item",
     [('        items.extend(open_item(SHORTFALL, shortfall=s) for s in credit["shortfalls"])',
       "        pass")], ["HR8"]),
]


def superseded_ids() -> set[str]:
    """The case ids marked `superseded_by` in the expected files under next_batch."""
    out = set()
    for name in os.listdir(NB):
        if re.fullmatch(r"expected_cases_line[\d_]+\.json", name):
            with open(os.path.join(NB, name), encoding="utf-8") as handle:
                out |= {c["id"] for c in json.load(handle)["cases"] if c.get("superseded_by")}
    return out


def run_manifest() -> dict:
    """The run manifest of this run (P14.4 of tools/PYTHON_STYLE.md)."""
    with open(os.path.abspath(__file__), "rb") as handle:
        own = hashlib.sha256(handle.read()).hexdigest()
    return {"python_version": platform.python_version(), "python_minimum": "3.13",
            "execution_environment": "analysis", "version_specific_dependencies": [],
            "script_sha256": own, "third_party_packages": {}, "native_identities": {},
            "external_executables": []}


def main() -> int:
    """Check the named cases, then run every mutant through the harness."""
    sys.path.insert(0, HERE)
    import mutant_harness
    declared = mutant_harness.declared_cases(TEST) or []
    superseded = superseded_ids()
    # HR3, HR4 and HR5 of line 1401 stand; their older forms of lines 1389 and 1396 are the
    # superseded ones, so the check is by table through the test's own lookup, not by id alone
    misses = [f"{m}: {c} is not declared (NC1)" for m, _d, _r, must in MUTANTS for c in must
              if c not in declared]
    if misses:
        print(f"[STOP] named cases: {misses}; no mutant run")
        return 1
    code, _ = mutant_harness.run(
        TARGET, TEST, "--script", MUTANTS, COPY, "r126_hr_check_mutants",
        runner_file=os.path.abspath(__file__),
        extra={"basis": "Fable-derived mutant lists of HISTORY.md lines 1389, 1396 and 1401 "
                        "(HR); H8, H9 opus-derived; replacement texts opus-derived",
               "superseded_ids_seen": sorted(i for i in superseded if i.startswith("HR")),
               "outputs": [], "run_manifest": run_manifest()})
    return code


if __name__ == "__main__":
    sys.exit(main())
