"""READ_ONLY check that the style-guide index scripts give the same rows as the old ones.

Purpose: runs `next_batch/script_index.py` and `tools/script_index.py`, then
`next_batch/json_index.py`, `tools/json_index.py --no-cache` (cold, builds the cache) and
`tools/json_index.py` (warm, from the cache), on the same state of the files, and compares the
TSV outputs row by row (header and every column). A row that differs, or is in one output only,
is explained only when its file was written after the check started (the index outputs of the
check's own runs, or any other file written meanwhile); every other difference fails the check.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses only the standard library; no feature newer than Python 3.13.

Inputs: the four index scripts named above (their SHA-256 in the result) and the files they read.
Outputs: one new JSON result C:/TSW_Analysis/Ledger/index_equality_check_<UTC>.json with
run_manifest, the scripts and their hashes, every output TSV with its hash, the run times, and per
comparison the row counts, the equal rows, and each differing path with its reason. The index
outputs of the five runs are written by the index scripts themselves (next_batch). Exit 0 when no
difference is left unexplained, 1 otherwise.

Command line:
    tools/.venv/Scripts/python.exe -I tools/index_equality_check.py
"""

import datetime
import hashlib
import json
import os
import platform
import subprocess
import sys
import time

ROOT = r"C:\TSW_Analysis"
PYTHON = sys.executable
SCRIPTS = {
    "script_old": ROOT + r"\next_batch\script_index.py",
    "script_new": ROOT + r"\ghidra_work\tools\script_index.py",
    "json_old": ROOT + r"\next_batch\json_index.py",
    "json_new": ROOT + r"\ghidra_work\tools\json_index.py",
}
RUNS = [  # (run name, script key, extra arguments); script runs first, so the json runs see one
    ("script_old", "script_old", []),  # fixed newest script index
    ("script_new", "script_new", []),
    ("json_old", "json_old", []),
    ("json_new_cold", "json_new", ["--no-cache"]),
    ("json_new_warm", "json_new", []),
]
PAIRS = [("script_old", "script_new"), ("json_old", "json_new_cold"),
         ("json_new_cold", "json_new_warm")]


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file, read in 4 MB blocks."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 22), b""):
            digest.update(block)
    return digest.hexdigest()


def run_index(script: str, arguments: list[str]) -> dict:
    """Run one index script; return its TSV path, exit code and run time."""
    started = time.perf_counter()
    done = subprocess.run([PYTHON, "-I", script, *arguments], capture_output=True, text=True,
                          check=False)
    seconds = round(time.perf_counter() - started, 1)
    tsv = ""
    for line in done.stdout.splitlines():
        first = line.split(" ")[0]
        if first.lower().endswith(".tsv"):
            tsv = first
            break
    return {"script": script, "arguments": arguments, "exit_code": done.returncode,
            "seconds": seconds, "tsv": tsv, "stderr_tail": done.stderr[-400:]}


def read_rows(tsv: str) -> tuple[str, dict[str, str]]:
    """Return the header and a map path -> whole row line of a TSV index."""
    with open(tsv, encoding="utf-8", newline="\n") as handle:
        lines = handle.read().split("\n")
    rows = {}
    for line in lines[1:]:
        if line:
            rows[line.split("\t", 1)[0]] = line
    return lines[0], rows


def written_after(rel: str, start_ns: int) -> bool:
    """Return True when the file does not exist now or was written after the check started."""
    path = os.path.join(ROOT, rel)
    return not os.path.exists(path) or os.stat(path).st_mtime_ns >= start_ns


def compare(left: str, right: str, start_ns: int) -> dict:
    """Compare two TSV indexes row by row."""
    header_left, rows_left = read_rows(left)
    header_right, rows_right = read_rows(right)
    explained, unexplained = [], []
    for rel in sorted(set(rows_left) | set(rows_right), key=str.lower):
        a, b = rows_left.get(rel), rows_right.get(rel)
        if a == b:
            continue
        reason = "only left" if b is None else "only right" if a is None else "row differs"
        entry = {"path": rel, "reason": reason}
        (explained if written_after(rel, start_ns) else unexplained).append(entry)
    equal = sum(1 for rel, line in rows_left.items() if rows_right.get(rel) == line)
    return {"left": left, "right": right, "header_equal": header_left == header_right,
            "rows_left": len(rows_left), "rows_right": len(rows_right), "rows_equal": equal,
            "explained_written_during_check": explained, "unexplained": unexplained}


def run_manifest() -> dict:
    """Return the run manifest of this run (P14.4 of tools/PYTHON_STYLE.md)."""
    return {
        "python_version": platform.python_version(),
        "python_minimum": "3.13",
        "execution_environment": "analysis",
        "version_specific_dependencies": [],
        "script_sha256": sha256_file(os.path.abspath(__file__)),
        "third_party_packages": {},
        "native_identities": {},
        "external_executables": [{  # the interpreter started for every index run (RUNS)
            "name": "python", "path": PYTHON, "version": platform.python_version(),
            "sha256": sha256_file(PYTHON)}],
    }


def main() -> int:
    """Run the five index runs and the three comparisons; return the exit code."""
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    result_path = ROOT + rf"\Ledger\index_equality_check_{stamp}.json"
    if os.path.exists(result_path):
        print("[STOP] output exists")
        return 1
    start_ns = time.time_ns()
    scripts = {key: {"path": path, "sha256": sha256_file(path)} for key, path in SCRIPTS.items()}
    runs = {}
    for name, key, arguments in RUNS:
        runs[name] = run_index(SCRIPTS[key], arguments)
        print(f"{name}: exit {runs[name]['exit_code']}, {runs[name]['seconds']} s")
        if runs[name]["exit_code"] != 0 or not runs[name]["tsv"]:
            print(f"[STOP] run {name} failed: {runs[name]['stderr_tail']}")
            return 1
        runs[name]["tsv_sha256"] = sha256_file(runs[name]["tsv"])
    comparisons = [compare(runs[a]["tsv"], runs[b]["tsv"], start_ns) | {"pair": f"{a} vs {b}"}
                   for a, b in PAIRS]
    passed = all(c["header_equal"] and not c["unexplained"] for c in comparisons)
    result = {
        "artifact": "index_equality_check", "utc": stamp, "passed": passed,
        "scripts": scripts, "runs": runs, "comparisons": comparisons,
        "run_manifest": run_manifest(),
    }
    with open(result_path, "x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    for c in comparisons:
        print(f"{c['pair']}: header {'equal' if c['header_equal'] else 'DIFFERS'}, rows "
              f"{c['rows_left']}/{c['rows_right']}, equal {c['rows_equal']}, written during "
              f"check {len(c['explained_written_during_check'])}, unexplained "
              f"{len(c['unexplained'])}")
    print(f"result {result_path} {sha256_file(result_path)[:8]} passed={passed}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
