"""Check the library-candidate ledger and write its derived counts.

Takes the place of library_ledger.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

LIBRARY_LEDGER.json is a working convention outside the SOP status words (see its field
`convention`). Nothing here names a function. The check covers fields, labels, rules, and
whether the `derived` blocks are current. These counts come from the library COMMIT logs
(the latest entry of an address decides its state) and from the object column of
tools/ghidra/libmatch_candidates.tsv.

Usage: python -I source_ledger.py [--feed] [--update] [--ledger FILE]
  --feed    list the entries that may feed a naming workflow (VERIFIED_FUNCTION_MATCH)
  --update  write the derived blocks into the ledger, the one change this tool makes
Exit 1 if the ledger has a problem.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
LEDGER = PROJECT / "LIBRARY_LEDGER.json"
CANDIDATES = PROJECT / "tools" / "ghidra" / "libmatch_candidates.tsv"
LOGS = PROJECT.parent / "Ledger"
PATCH, VERIFIED = "LOCAL_PATCH_HYPOTHESIS", "VERIFIED_FUNCTION_MATCH"
LABELS = ("SCREENED_COMPONENT", "SOURCE_CANDIDATE", "BUILD_CANDIDATE",
          "REJECTED_SOURCE_OR_BUILD", "VERIFIED_OBJECT_PLACEMENT", VERIFIED, PATCH,
          "FAMILY_CONFIRMED_VERSION_UNRESOLVED")
REQUIRED = ("component_id", "component_family", "candidate_version_or_range", "claim",
            "label", "naming_workflow", "log_labels", "linkage",
            "candidate_source_location", "evidence_observed", "compiler_build_assumptions",
            "candidate_confidence", "source_archive_sha256", "build_recipe", "rejected",
            "patch_hypotheses", "notes_on_local_modifications")
PATCH_REQUIRED = ("label", "candidate_source", "difference_location", "target_behavior",
                  "candidate_behavior", "patch_hypothesis", "evidence", "in_build_recipe")
WORKFLOWS = ("library_match", "generated_protobuf")
HEADERS = "_headers"  # code of a library's headers stands under the library's own label
STAMP = re.compile(r"_(\d{8}T\d{6}Z)_")

Entry = dict[str, Any]


def log_state() -> tuple[dict[int, tuple[str, str | None]], int]:
    """Return state and library label by address, and the number of COMMIT logs."""
    logs = sorted(LOGS.glob("library_*_COMMIT.json"),
                  key=lambda path: STAMP.findall(path.name)[0])
    if not logs:
        raise SystemExit(f"[STOP] no library commit logs in {LOGS}")
    state: dict[int, tuple[str, str | None]] = {}
    for path in logs:
        for entry in json.loads(path.read_text(encoding="utf-8"))["entries"]:
            address = int(entry["function_entry"], 16)
            if "quarantine" in path.name:
                state[address] = "QUARANTINED", state.get(address, ("", None))[1]
            elif entry.get("result") == "PROMOTED":
                state[address] = "NAMED", entry["library"]
    return state, len(logs)


def candidate_objects() -> dict[tuple[int, str], str]:
    """Return the object of each address and library label in the candidates file."""
    objects = {}
    for line in CANDIDATES.read_text(encoding="utf-8").splitlines():
        if line.startswith(("#", "address\t")):
            continue
        address, _, labels, names = line.split("\t")[:4]
        for label, name in zip(labels.split(","), names.split(","), strict=False):
            objects[int(address, 16), label] = name
    return objects


def derive(entries: list[Entry]) -> tuple[dict[str, Entry], Entry]:
    """Return the derived block of every entry, and the block about their sources."""
    state, log_count = log_state()
    objects = candidate_objects()
    addresses = defaultdict(list)
    for address, key in state.items():
        addresses[key].append(address)
    blocks = {}
    for entry in entries:
        named = [(address, label) for label in entry["log_labels"]
                 for address in addresses["NAMED", label]]
        found = Counter(objects.get((address, label)) or objects.get(
            (address, label.removesuffix(HEADERS))) for address, label in named)
        without = found.pop(None, 0)
        blocks[entry["component_id"]] = {
            "verified_function_count": len(named),
            "quarantined_count": sum(len(addresses["QUARANTINED", label])
                                     for label in entry["log_labels"]),
            "matched_object_count": len(found),
            "verified_objects": dict(sorted(found.items())),
            "functions_without_candidate_object": without}
    known = {label for entry in entries for label in entry["log_labels"]}
    return blocks, {
        "commit_logs": log_count,
        "candidates_tsv_sha256": hashlib.sha256(CANDIDATES.read_bytes()).hexdigest(),
        "log_labels_without_entry": sorted({label for _, label in state.values()
                                            if label not in known}, key=str)}


def verified_problems(entry: Entry) -> Iterator[str]:
    """Yield what a verified function match lacks."""
    if entry.get("naming_workflow") not in WORKFLOWS:
        yield f"{VERIFIED} needs a naming_workflow of {WORKFLOWS}"
    if not entry.get("log_labels"):
        yield f"{VERIFIED} needs log_labels"
    if not entry.get("build_recipe"):
        yield f"{VERIFIED} needs a build_recipe"
    if (entry.get("naming_workflow") == "library_match"
            and entry.get("source_archive_sha256") is None
            and not entry.get("source_inputs_sha256")):
        yield "a library match needs source_archive_sha256 or source_inputs_sha256"
    if (entry.get("derived") or {}).get("verified_function_count", 0) <= 0:
        yield "no verified function in the logs"


def entry_problems(entry: Entry, seen: set[str]) -> Iterator[str]:
    """Yield the problems of one entry; `seen` collects the log labels of all entries."""
    yield from (f"missing {field}" for field in REQUIRED if field not in entry)
    label = entry.get("label")
    if label not in LABELS or label == PATCH:
        yield f"label {label!r} not an entry label"
        return
    for log_label in entry.get("log_labels", []):
        if log_label in seen:
            yield f"log label {log_label} also in another entry"
        seen.add(log_label)
    digest = entry.get("source_archive_sha256")
    if digest is not None and not re.fullmatch(r"[0-9A-Fa-f]{64}", digest):
        yield "source_archive_sha256 is not a SHA-256"
    if label == VERIFIED:
        yield from verified_problems(entry)
    else:
        if entry.get("naming_workflow") is not None:
            yield f"only {VERIFIED} may carry a naming_workflow"
        if entry.get("log_labels"):
            yield f"only {VERIFIED} may carry log_labels"
    if (label == "FAMILY_CONFIRMED_VERSION_UNRESOLVED"
            and not entry.get("reason_version_unresolved")):
        yield f"{label} needs reason_version_unresolved"
    if label == "REJECTED_SOURCE_OR_BUILD" and not entry.get("rejection_reason"):
        yield "rejected entry needs rejection_reason"
    for rejected in entry.get("rejected", []):
        if not rejected.get("candidate") or not rejected.get("reason"):
            yield "rejected item needs candidate and reason"
    for patch in entry.get("patch_hypotheses", []):
        if missing := [field for field in PATCH_REQUIRED if field not in patch]:
            yield f"patch hypothesis missing {missing}"
        if patch.get("label") != PATCH:
            yield f"patch hypothesis label must be {PATCH}"
        if not isinstance(patch.get("in_build_recipe"), bool):
            yield "in_build_recipe must be true or false"


def ledger_problems(ledger: Entry) -> Iterator[str]:
    """Yield the problems of the whole ledger, the derived blocks apart."""
    if tuple(ledger.get("labels", ())) != LABELS:
        yield "labels list differs from the convention"
    names = [entry.get("component_id") for entry in ledger["entries"]]
    if len(names) != len(set(names)):
        yield "duplicate component_id"
    seen: set[str] = set()
    for entry in ledger["entries"]:
        for problem in entry_problems(entry, seen):
            yield f"{entry.get('component_id', '?')}: {problem}"


def write_ledger(path: Path, ledger: Entry) -> None:
    """Write the ledger beside its place first, then put it there in one step."""
    part = path.with_suffix(".json.part")
    with part.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(ledger, handle, indent=1, ensure_ascii=False)
        handle.write("\n")
    os.replace(part, path)


def main() -> int:
    """Check the ledger, after an update when asked for."""
    parser = argparse.ArgumentParser(description="Check the library-candidate ledger.")
    parser.add_argument("--feed", action="store_true", help="list what may feed a workflow")
    parser.add_argument("--update", action="store_true", help="write the derived blocks")
    parser.add_argument("--ledger", type=Path, default=LEDGER, metavar="FILE")
    options = parser.parse_args()
    ledger = json.loads(options.ledger.read_text(encoding="utf-8"))
    entries = ledger["entries"]
    blocks, sources = derive(entries)
    if options.update:
        for entry in entries:
            entry["derived"] = blocks[entry["component_id"]]
        ledger["derived_meta"] = sources
        write_ledger(options.ledger, ledger)
        print("derived blocks written")
    problems = list(ledger_problems(ledger))
    stale = [entry["component_id"] for entry in entries
             if entry.get("derived") != blocks[entry["component_id"]]]
    if ledger.get("derived_meta") != sources:
        stale.append("derived_meta")
    problems += [f"derived block not current: {name} (run --update)" for name in stale]
    if unclaimed := sources["log_labels_without_entry"]:
        problems.append(f"log labels without a ledger entry: {unclaimed}")
    print("entries", len(entries),
          dict(sorted(Counter(entry["label"] for entry in entries).items())))
    functions, quarantined, objects = (
        sum(block[field] for block in blocks.values()) for field in (
            "verified_function_count", "quarantined_count", "matched_object_count"))
    print(f"verified functions {functions} | quarantined {quarantined} | verified objects "
          f"{objects}")
    if options.feed:
        for entry in entries:
            if entry["label"] == VERIFIED:
                print(f"  FEED {entry['component_id']:<20} {entry['naming_workflow']:<19} "
                      f"{', '.join(entry['log_labels'])}")
    for problem in problems:
        print("PROBLEM", problem)
    print(f"{len(problems)} problem(s)" if problems else "OK")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
