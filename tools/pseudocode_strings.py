"""Collect the string literals of the decompiled functions: all of them, or source paths.

Takes the place of build_string_index.py and collect_src_paths.py for new work.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Inputs: decomp_raw/functions/*.c and, for "index", library_tags.json. Writes two new files,
refused if one exists: OUT with the data, and OUT's name with _run.json for the run
manifest, which names OUT with its hash. It never writes strings_index.json by itself.
  index  {"labels": {address: label}, "strings": {literal: [addresses]}}
  paths  {address: [source paths]}, and prints the most common leading folders
A file that is not UTF-8 or has no pseudocode marker stops the run. The output holds texts
of the game and stays local.

Usage: python -I pseudocode_strings.py index OUT
       python -I pseudocode_strings.py paths OUT
"""

from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import os
import platform
import re
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
FUNCTIONS = PROJECT / "decomp_raw" / "functions"
TAGS = PROJECT / "library_tags.json"
MARKER = "// pseudocode: provider-specific; not original source"
PATTERNS = {
    "index": re.compile(r'"((?:[^"\\\n]|\\.){1,400})"'),
    "paths": re.compile(r'"([^"\n]{2,200}?\.(?:cpp|cc|c|h|hpp|inl|cxx))"', re.IGNORECASE),
}
TOP_FOLDERS = 45


def literals(kind: str, path: Path) -> tuple[str, list[str]]:
    """Return the address of one function file and its literals, sorted, each once."""
    _, marker, body = path.read_text(encoding="utf-8").partition(MARKER)
    if not marker:
        raise ValueError(f"{path.name}: no pseudocode marker")
    return path.stem, sorted(set(PATTERNS[kind].findall(body)))


def collect(kind: str, folder: Path = FUNCTIONS) -> dict[str, list[str]]:
    """Return the literals of every function that has one, in the order of the files."""
    files = sorted(folder.glob("*.c"))
    if not files:
        raise ValueError(f"{folder}: no function files")
    workers = max(1, (os.cpu_count() or 2) // 2)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        found = pool.map(partial(literals, kind), files, chunksize=500)
        return {address: texts for address, texts in found if texts}


def string_index(by_function: dict[str, list[str]]) -> dict[str, list[str]]:
    """Turn function -> literals into literal -> functions."""
    index: dict[str, list[str]] = {}
    for address, texts in by_function.items():
        for text in texts:
            index.setdefault(text, []).append(address)
    return index


def leading_folders(path: str, depth: int) -> str:
    """Return the first folders of a source path, without leading '..'."""
    parts = re.split(r"[\\/]+", path.replace("..\\", "").replace("../", ""))
    if len(parts) == 1:
        return "(file only)"
    return "\\".join(parts[:depth] if len(parts) > depth else parts[:-1])


def describe_paths(by_function: dict[str, list[str]]) -> list[str]:
    """Return the report on the most common leading folders."""
    distinct = {path for paths in by_function.values() for path in paths}
    lines = [f"functions with path strings: {len(by_function)}; "
             f"distinct paths: {len(distinct)}"]
    for depth in (1, 2):
        counts = collections.Counter(
            folder for paths in by_function.values()
            for folder in {leading_folders(path, depth) for path in paths})
        lines.append(f"--- top dirs (depth {depth}), by number of functions:")
        ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        lines += [f"  {count:6}  {folder}" for folder, count in ranked[:TOP_FOLDERS]]
    return lines


def write_new(path: Path, value: object, indent: int | None) -> str:
    """Write a new JSON file and return its SHA-256."""
    data = json.dumps(value, indent=indent).encode("utf-8")
    with path.open("xb") as handle:
        handle.write(data)
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    """Collect, write the data and the run manifest, print the report."""
    parser = argparse.ArgumentParser(description="Collect string literals.")
    parser.add_argument("kind", choices=sorted(PATTERNS))
    parser.add_argument("out", type=Path)
    options = parser.parse_args()
    record = options.out.with_name(f"{options.out.stem}_run.json")
    for path in (options.out, record):
        if path.exists():
            parser.error(f"{path} exists; nothing is overwritten")
    by_function = collect(options.kind)
    if options.kind == "index":
        tags = json.loads(TAGS.read_text(encoding="utf-8"))
        strings = string_index(by_function)
        data = {"labels": {tag["addr"]: tag["label"] for tag in tags}, "strings": strings}
        digest, report = write_new(options.out, data, None), [
            f"{len(strings)} distinct literals"]
    else:
        digest = write_new(options.out, by_function, 0)
        report = describe_paths(by_function)
    write_new(record, {
        "run_manifest": {
            "python_version": platform.python_version(), "python_minimum": "3.13",
            "execution_environment": "analysis", "version_specific_dependencies": [],
            "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "third_party_packages": {}, "native_identities": {}, "external_executables": []},
        "outputs": [{"filename": options.out.name, "sha256": digest,
                     "artifact_type": "json_result"}],
        "kind": options.kind, "functions_with_literals": len(by_function),
        "utc": datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")}, 1)
    print("\n".join(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
