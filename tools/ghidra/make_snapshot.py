"""Take a verified snapshot of the Ghidra project before a committer runs (SOP-REV-001 Section 0, rule 5).

  python -I tools/ghidra/make_snapshot.py

Copies ghidra_project (lock files excluded) to C:\\TSW_Analysis\\ghidra_project_backup_<UTC timestamp>, checks that
the copy has the same files and byte total as the live project, and prints the snapshot name to pass to a committer
as --snapshot. Close the Ghidra GUI first so the project is not being written while it is copied.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

if __name__ == "__main__":
    name, sig = S.make_snapshot()
    print(f"snapshot {name} verified: {sig[0]} files, {sig[1]:,} bytes (same as the live project)")
    print(f"pass to a committer as: --snapshot {name}")
