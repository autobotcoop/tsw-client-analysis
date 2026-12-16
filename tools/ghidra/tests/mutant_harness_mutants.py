"""Negative controls of tools\\ghidra\\tests\\mutant_harness.py (the two harness mutants of HISTORY.md line 1424 (vii); the ids and descriptions
Fable's, the replacement texts Opus's), run through the harness itself under (M1)-(M4), MR5 and MR6: the copy written beside the harness in
tools\\ghidra\\tests and loaded by the harness test with --harness; a baseline run of the unchanged copy first.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\tests\\mutant_harness_mutants.py [--out-dir <dir>]
Writes C:\\TSW_Analysis\\Ledger\\mutants_mutant_harness_<UTC>.json; exit 0 when the baseline holds and every mutant is caught, 1 else, 2 when the
copy path exists."""
import os, sys, argparse
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE); import mutant_harness as MH
TGT = os.path.join(HERE, "mutant_harness.py"); TEST = os.path.join(HERE, "mutant_harness_test.py"); COPY_NAME = "_mut_mutant_harness.py"
M = [
    ("mh-case-list-from-baseline", "the case list taken from the baseline's output (MR5)",
     [("    missing = sorted(set(declared or []) - set(lines))", "    missing = []"),
      ("    ok = rc == 0 and declared is not None and not missing and all(", "    ok = rc == 0 and bool(lines) and all("),
      ("    lines = {k: None for k in (declared or [])}   # MR5: the required set of every row is the test's own list", "    pass")], ["MR5"]),
    ("mh-counts-checked-late", "the replacement counts checked only when a mutant's turn comes (MR6)", [("    if bad:   # MR6:", "    if False:   # MR6:")], ["MR6"]),
]


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args(argv)
    return MH.run(TGT, TEST, "--harness", M, os.path.join(HERE, COPY_NAME), "mutants_mutant_harness", a.out_dir, runner_file=os.path.abspath(__file__))


if __name__ == "__main__":
    sys.exit(main()[0])
