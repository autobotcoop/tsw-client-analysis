"""Negative controls of the LD17 fix (HISTORY.md line 1498 (vi)): three mutants of Fable's and one
of Opus's, each run on its own against the named test, with a Ledger result.

Purpose: MLD17p-1 (the producer without the artifact part of its link-file check) must be caught
by LD17 of the tool-side copy's test (its LD17p-b run); MLD17p-2 (the producer without the hash
comparison of `held`) is Fable's EXPECTED SURVIVOR against LD17 (the artifact check still
refuses) and is run against the producers' own test as well, naming the case that catches it;
MLD17t-1 (Fable's: the test with the producer moved to `not_loaders` and its two runs removed)
must be caught by the check that every `known` name has a run; MLD17t-2 (opus-derived: the two
runs removed, the producer kept in `known`) must be caught by the same check. With HISTORY.md line
1501 (v): MLD17t-1 is an expected survivor against LD17 and must be caught by LD17L (the lists
pinned in an expected file); MLD17t-2 survives LD17L; Fable's MLD17t-3 (the producer moved to
`not_loaders`, its runs kept) survives LD17 and is caught by LD17L; MLD17t-4 (the copy dropped
from `not_loaders`) is caught by both. Each mutated file
is a copy beside its original (`_mut_` prefix), removed after its run; every replacement text
must occur once. The verdict of each row is held against its stated expectation.
Opus-derived: the runner, MLD17t-2, the replacement texts.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses only the standard library; nothing newer than 3.13.

Inputs: the producers script, the copy's test, the producers' test.
Output: one new file C:/TSW_Analysis/Ledger/ld17_mutants_<UTC>.json with run_manifest. Exit 0
when every row meets its expectation.

Command line:
    tools/.venv/Scripts/python.exe -I -B tools/ghidra/tests/ld17_mutants.py
"""

import datetime
import hashlib
import json
import os
import platform
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GH = os.path.dirname(HERE)
LEDGER = r"C:\TSW_Analysis\Ledger"
PRODUCER = os.path.join(GH, "r119_input_producers.py")
COPY_TEST = os.path.join(HERE, "r137_links_tool_supplementary_test.py")
PRODUCER_TEST = os.path.join(HERE, "r119_input_producers_test.py")
RUNS = ('                                      "--artifacts", sp, "--no-ledger"]),\n'
        '            ("r119_input_producers.py LD17p-a", [*producer, "--freeze-record", '
        'freezes["a"],\n'
        '                                                 sha256_file(freezes["a"])]),\n'
        '            ("r119_input_producers.py LD17p-b", [*producer, "--freeze-record", '
        'freezes["b"],\n'
        '                                                 sha256_file(freezes["b"])])):')
RUNS_OFF = '                                      "--artifacts", sp, "--no-ledger"])):'
KNOWN = ('LD17_KNOWN = {"r137_dependents.py", "r4_gap.py", "r4_reloc.py", '
         '"r137_freeze_check.py",\n              "r119_input_producers.py"}\n'
         'LD17_NOT_LOADERS = {"r137_links_tool.py", "r137_links_ghidra.py",\n'
         '                    "r137_links_tool_supplementary.py"}')
KNOWN_MOVED = ('LD17_KNOWN = {"r137_dependents.py", "r4_gap.py", "r4_reloc.py", '
               '"r137_freeze_check.py"}\n'
               'LD17_NOT_LOADERS = {"r137_links_tool.py", "r137_links_ghidra.py",\n'
               '                    "r137_links_tool_supplementary.py", '
               '"r119_input_producers.py"}')
NOT_LOADERS = ('LD17_NOT_LOADERS = {"r137_links_tool.py", "r137_links_ghidra.py",\n'
               '                    "r137_links_tool_supplementary.py"}')
NOT_LOADERS_DROPPED = 'LD17_NOT_LOADERS = {"r137_links_tool.py", "r137_links_ghidra.py"}'
MUTANTS = [
    {"id": "MLD17p-1", "target": PRODUCER, "kind": "producer",
     "replace": [('    if links.get("artifact") != "r137_links" or links.get("side") != "tool":',
                  '    if links.get("side") != "tool":')],
     "runs": [("copy test", "LD17", "caught")]},
    {"id": "MLD17p-2", "target": PRODUCER, "kind": "producer",
     "replace": [("    if not os.path.isfile(path) or sha(path) != want:",
                  "    if not os.path.isfile(path):")],
     "runs": [("copy test", "LD17", "survives"), ("producer test", "NI2", "caught")]},
    {"id": "MLD17t-1", "target": COPY_TEST, "kind": "test",
     "replace": [(KNOWN, KNOWN_MOVED), (RUNS, RUNS_OFF)],
     "runs": [("copy test", "LD17", "survives"), ("copy test", "LD17L", "caught")]},
    {"id": "MLD17t-2", "target": COPY_TEST, "kind": "test",
     "replace": [(RUNS, RUNS_OFF)],
     "runs": [("copy test", "LD17", "caught"), ("copy test", "LD17L", "survives")]},
    {"id": "MLD17t-3", "target": COPY_TEST, "kind": "test",
     "replace": [(KNOWN, KNOWN_MOVED)],
     "runs": [("copy test", "LD17", "survives"), ("copy test", "LD17L", "caught")]},
    {"id": "MLD17t-4", "target": COPY_TEST, "kind": "test",
     "replace": [(NOT_LOADERS, NOT_LOADERS_DROPPED)],
     "runs": [("copy test", "LD17", "caught"), ("copy test", "LD17L", "caught")]},
]


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def mutated(target: str, replace: list[tuple[str, str]]) -> str:
    """Write the mutant copy beside the target; every replacement text must occur once."""
    with open(target, encoding="utf-8") as handle:
        text = handle.read()
    for old, new in replace:
        if text.count(old) != 1:
            raise SystemExit(f"[STOP] {os.path.basename(target)}: a replacement text occurs "
                             f"{text.count(old)} times; nothing run")
        text = text.replace(old, new)
    path = os.path.join(os.path.dirname(target), "_mut_" + os.path.basename(target))
    if os.path.exists(path):
        raise SystemExit(f"[STOP] {path} exists; nothing run")
    with open(path, "x", encoding="utf-8") as handle:
        handle.write(text)
    return path


def case_line(output: str, case: str) -> str:
    """The test's OK or FAIL line of a case, or '' when the case printed none."""
    m = re.search(rf"^(OK  |FAIL) {re.escape(case)} .*$", output, re.MULTILINE)
    return m.group(0) if m else ""


def run(mutant: dict, test_name: str, mut_path: str) -> str:
    """Run the named test with the mutant; return its output."""
    if mutant["kind"] == "test":
        cmd = [sys.executable, "-I", "-B", mut_path, "--no-ledger"]
    elif test_name == "copy test":
        cmd = [sys.executable, "-I", "-B", COPY_TEST, "--producer", mut_path, "--no-ledger"]
    else:
        cmd = [sys.executable, "-I", "-B", PRODUCER_TEST, "--script", mut_path, "--no-ledger"]
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=1200, check=False)
    return done.stdout + done.stderr


def main() -> int:
    """Run every mutant against its named tests; write the result."""
    rows = []
    for mutant in MUTANTS:
        before = sha256_file(mutant["target"])
        path = mutated(mutant["target"], mutant["replace"])
        try:
            for test_name, case, expect in mutant["runs"]:
                line = case_line(run(mutant, test_name, path), case)
                got = ("caught" if line.startswith("FAIL") else
                       "survives" if line.startswith("OK") else "incomplete")
                rows.append({"id": mutant["id"], "test": test_name, "case": case,
                             "expected": expect, "got": got, "line": line[:300],
                             "meets_expectation": got == expect})
                print(f"{mutant['id']:9} {test_name:13} {case:5} expected {expect:8} got {got}")
        finally:
            os.remove(path)
        if sha256_file(mutant["target"]) != before:
            raise SystemExit(f"[STOP] {mutant['target']} changed during the run")
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    result = {"artifact": "ld17_mutants", "utc": stamp,
              "targets": {p: sha256_file(p) for p in (PRODUCER, COPY_TEST, PRODUCER_TEST)},
              "rows": rows, "met": sum(r["meets_expectation"] for r in rows), "total": len(rows),
              "run_manifest": {"python_version": platform.python_version(),
                               "python_minimum": "3.13", "execution_environment": "analysis",
                               "version_specific_dependencies": [],
                               "script_sha256": sha256_file(os.path.abspath(__file__)),
                               "third_party_packages": {}, "native_identities": {},
                               "external_executables": []},
              "outputs": []}
    out = os.path.join(LEDGER, f"ld17_mutants_{stamp}.json")
    with open(out, "x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    print(f"{result['met']} / {result['total']} rows meet their expectation")
    print(out, sha256_file(out)[:8])
    return 0 if result["met"] == result["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
