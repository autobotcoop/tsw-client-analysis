"""Negative controls of tools/ghidra/r119_input_producers.py, the three producers of item 164.

Purpose: the mutants of TABLE item 164 (HISTORY.md line 1484 (vi)), of TABLE item 164 (U50)
(line 1485 (vi)) and the mutant of NI13 (line 1492 (vi)), each on its own, run through the shared
harness tests/mutant_harness.py; the fixture test r119_input_producers_test.py must FAIL a named
case on each (a survivor is a handoff to Fable before any change). Replacement texts and named
cases are opus-derived; "the form test replaced by the dataflow's acceptance" is formed as a skip
of every instruction after an esp write that is no form (what the dataflow holds unknown). The
mutant "a jump row counted as a call" of line 1484 is run as written; "the jump rows left out" of
line 1485 as the jump branch adding nothing. N05 takes out both hash holds, N05a the hold before
the decode alone, N05b the hold after it alone (line 1495 (ii), the repair of the survivor of
line 1494). Before any mutant every named case must be declared
by the test (NC1 of HISTORY.md line 1463).

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library and the project's harness; nothing newer than 3.13.

Inputs: the producers script, the fixture test, the harness.
Output: one new file C:/TSW_Analysis/Ledger/r119_input_producers_mutants_<UTC>.json (the
harness's result with run_manifest). Exit 0 when the baseline is valid and every mutant caught.

Command line:
    tools/.venv/Scripts/python.exe -I -B tools/ghidra/tests/r119_input_producers_mutants.py
"""

import hashlib
import os
import platform
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GH = os.path.dirname(HERE)
TEST = os.path.join(HERE, "r119_input_producers_test.py")
TARGET = os.path.join(GH, "r119_input_producers.py")
COPY = os.path.join(GH, "_mut_r119_input_producers.py")
DECODE_LOOP = ("        for i in F.decode(ctx, f):\n"
               "            if alignment_form(i):")
HOLD_BEFORE = ("    if sha(F.__file__) != want:\n"
               "        raise ProducerStop(\"desc_flow.py does not have the freeze record's hash "
               "(NI9)\")")
HOLD_AFTER = ("    if sha(F.__file__) != want:\n"
              "        raise ProducerStop(\"desc_flow.py changed during the run (NI9)\")")
HOLD_BEFORE_OFF = HOLD_BEFORE.replace("    if sha(F.__file__) != want:", "    if False:")
HOLD_AFTER_OFF = HOLD_AFTER.replace("    if sha(F.__file__) != want:", "    if False:")
MUTANTS = [
    ("N01", "line 1484 (vi): the dependents taken as barred",
     [('    barred = sorted(record["barred"], key=lambda k: int(k, 16))',
       '    barred = sorted((d["entry"] for d in record["dependents"]), '
       "key=lambda k: int(k, 16))")], ["NI1"]),
    ("N02", "line 1484 (vi): a jump row counted as a call",
     [('            if kind == "call":', '            if kind in ("call", "jump"):')], ["NI10"]),
    ("N03", "line 1484 (vi): the mask test loosened to any immediate",
     [("    return shift != 0xffffffff and (shift & (shift + 1)) == 0", "    return True")],
     ["NI6"]),
    ("N04", "line 1484 (vi): the form test replaced by the dataflow's acceptance",
     [(DECODE_LOOP,
       "        unknown = False\n"
       "        for i in F.decode(ctx, f):\n"
       '            if "esp" in i.wr and not (alignment_form(i) or lea_form(F, i)):\n'
       "                unknown = True\n"
       "            if unknown:\n"
       "                continue\n"
       "            if alignment_form(i):")], ["NI8"]),
    ("N05", "line 1484 (vi) as line 1495 (ii) forms it: the hash hold removed, both holds",
     [(HOLD_BEFORE, HOLD_BEFORE_OFF), (HOLD_AFTER, HOLD_AFTER_OFF)], ["NI9"]),
    ("N05a", "line 1495 (ii): the hold before the decode alone removed",
     [(HOLD_BEFORE, HOLD_BEFORE_OFF)], ["NI14"]),
    ("N05b", "line 1495 (ii): the hold after the decode alone removed",
     [(HOLD_AFTER, HOLD_AFTER_OFF)], ["NI15"]),
    ("N06", "line 1485 (vi): the jump rows left out",
     [("                    by_jump.setdefault(f, set()).add(t)\n"
       "                else:\n"
       '                    left["jump_target_not_entry"] += 1',
       '                    left["jump_target_not_entry"] += 0\n'
       "                else:\n"
       '                    left["jump_target_not_entry"] += 1')], ["NI10"]),
    ("N07", "line 1485 (vi): a jump inside the own body taken",
     [("                if own:\n", "                if False:\n")], ["NI11"]),
    ("N08", "line 1485 (vi): a cond row taken",
     [('            elif kind == "cond" and t in body:\n'
       '                left["cond_target_entry"] += 1',
       '            elif kind == "cond" and t in body:\n'
       "                by_jump.setdefault(f, set()).add(t)")], ["NI11"]),
    ("N09", "line 1485 (vi): a jump target that is no entry taken",
     [("                else:\n"
       '                    left["jump_target_not_entry"] += 1',
       "                else:\n"
       "                    by_jump.setdefault(f, set()).add(t)")], ["NI11"]),
    ("N10", "line 1485 (vi): the two headings not held to the merged list",
     [("sorted(by_call.get(f, set()) | by_jump.get(f, set()))",
       "sorted(by_call.get(f, set()))")], ["NI10", "NI12"]),
    ("N11", "line 1492 (vi): the look for the second field removed (NI13)",
     [("    if named is not None and typed is not None and named != typed:", "    if False:")],
     ["NI13"]),
]


def run_manifest() -> dict:
    """The run manifest of this run (P14.4 of tools/PYTHON_STYLE.md)."""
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
    """Check the named cases, then run the mutants through the harness."""
    sys.path.insert(0, HERE)
    import mutant_harness
    declared = mutant_harness.declared_cases(TEST) or []
    misses = [f"{mid}: {c}" for mid, _d, _r, must in MUTANTS for c in must if c not in declared]
    if misses:
        print(f"[STOP] named cases not declared (NC1): {misses}; no mutant run")
        return 1
    code, _ = mutant_harness.run(
        TARGET, TEST, "--script", MUTANTS, COPY, "r119_input_producers_mutants",
        runner_file=os.path.abspath(__file__),
        extra={"basis": "Fable-derived mutant lists of HISTORY.md lines 1484 (vi), 1485 (vi) and "
                        "1492 (vi); replacement texts and named cases opus-derived",
               "outputs": [], "run_manifest": run_manifest()})
    return code


if __name__ == "__main__":
    sys.exit(main())
