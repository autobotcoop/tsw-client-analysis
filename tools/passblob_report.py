"""Report on lists of PassBlobs: what decodes exactly, what does not, samples. READ_ONLY.

Takes the place of pb_coverage.py (coverage), remaining.py (remaining) and pbsamples.py
(samples) for new work; those files stay unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: the output of capture_reader.py, one JSON object with "dir" and "args_hex" a line.
Writes no file.
coverage   per class the number of messages by result: exact, mismatch, error, unhandled;
           --fail CLASS adds the first message of that class that is not exact.
remaining  the messages that are not exact, counted by class, result and reason.
samples    for each class the body sizes and up to N bodies (first 80 bytes) of different
           size. It prints captured bytes: keep the output local.
PassBlobs under 17 bytes have no full header; they are left out and counted on stderr.

Usage: python -I passblob_report.py coverage BLOBS.jsonl [--fail CLASS]
       python -I passblob_report.py remaining BLOBS.jsonl [BLOBS.jsonl ...]
       python -I passblob_report.py samples BLOBS.jsonl CLASS [CLASS ...] [--count N]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent))

import tsw_decoders

NAMES = Path(__file__).resolve().parent.parent / "protocol" / "passblob_names.json"
HEADER_SIZE = 17
RESULTS = ("exact", "mismatch", "error", "unhandled")
SIZES_SHOWN = 12


def read_blobs(paths: Iterable[Path]) -> Iterator[tuple[str, bytes]]:
    """Yield direction and bytes of every PassBlob with a full header."""
    short = 0
    for path in paths:
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                record = json.loads(line)
                data = bytes.fromhex(record["args_hex"])
                if len(data) < HEADER_SIZE:
                    short += 1
                else:
                    yield record["dir"], data
    if short:
        print(f"left out: {short} PassBlobs under {HEADER_SIZE} bytes", file=sys.stderr)


def share(part: int, total: int) -> str:
    """Return a part of a total in percent."""
    return f"{100 * part / total:.1f}%" if total else "no messages"


def show_coverage(path: Path, wanted: str | None) -> None:
    """Print the results per class, the most frequent class first."""
    classes: defaultdict[str, Counter[str]] = defaultdict(Counter)
    first_failure = None
    for _, data in read_blobs([path]):
        head, fields, status = tsw_decoders.decode_passblob(data)
        result = status.split(" ")[0]
        if result not in RESULTS:
            raise ValueError(f"unknown result {result!r}")
        classes[head["class"]][result] += 1
        if result != "exact" and head["class"] == wanted and first_failure is None:
            body = data[HEADER_SIZE:HEADER_SIZE + 64].hex(" ")
            first_failure = (status, body, fields)
    total: Counter[str] = Counter()
    print(f"{'class':34} {'count':>6} {'exact':>6} {'mism':>5} {'err':>4} {'unhand':>6}")
    for name, counts in sorted(classes.items(), key=lambda item: -item[1].total()):
        total.update(counts)
        print(f"{name:34} {counts.total():6} {counts['exact']:6} {counts['mismatch']:5} "
              f"{counts['error']:4} {counts['unhandled']:6}")
    number = total.total()
    print(f"\nTOTAL {number} messages: exact {total['exact']} "
          f"({share(total['exact'], number)}), mismatch {total['mismatch']}, "
          f"error {total['error']}, unhandled {total['unhandled']} "
          f"({share(total['unhandled'], number)})")
    if wanted:
        print(wanted, first_failure)


def show_remaining(paths: Iterable[Path]) -> None:
    """Print what is not exact, the most frequent first."""
    counts: Counter[tuple[str, str, str]] = Counter()
    total = 0
    for _, data in read_blobs(paths):
        total += 1
        head, fields, status = tsw_decoders.decode_passblob(data)
        if status != "exact":
            known = fields or {}
            reason = known.get("unhandled") or known.get("error") or status
            counts[head["class"], status.split(" ")[0], reason] += 1
    exact = total - counts.total()
    print(f"total {total}, exact {exact} ({share(exact, total)}), remaining {total - exact}")
    for (name, result, reason), number in counts.most_common():
        print(f"  {number:5}  {name:32} {result:9} {reason}")


def show_samples(path: Path, classes: list[str], count: int) -> None:
    """Print the body sizes and some bodies of each class."""
    table = json.loads(NAMES.read_text(encoding="utf-8"))["names"]
    blobs: defaultdict[str, list[tuple[str, bytes]]] = defaultdict(list)
    for direction, data in read_blobs([path]):
        opcode = f"{int.from_bytes(data[4:8]):#010x}"
        found = table.get(opcode)
        blobs[found[0]["name"] if found else opcode].append((direction, data))
    for name in classes:
        sizes = Counter(len(data) - HEADER_SIZE for _, data in blobs[name])
        more = " …" if len(sizes) > SIZES_SHOWN else ""
        print(f"== {name}: {len(blobs[name])} instances; body sizes "
              f"{sorted(sizes.items())[:SIZES_SHOWN]}{more}")
        shown: set[int] = set()
        for direction, data in blobs[name]:
            if len(shown) >= count:
                break
            if len(data) not in shown:
                shown.add(len(data))
                body = data[HEADER_SIZE:]
                print(f"   {direction} flag={data[HEADER_SIZE - 1]:02x} body[{len(body)}]: "
                      f"{body[:80].hex(' ')}")


def main() -> int:
    """Print the chosen report."""
    parser = argparse.ArgumentParser(description="Report on lists of PassBlobs.")
    reports = parser.add_subparsers(dest="report", required=True)
    coverage = reports.add_parser("coverage", help="results per class")
    coverage.add_argument("blobs", type=Path)
    coverage.add_argument("--fail", metavar="CLASS")
    remaining = reports.add_parser("remaining", help="what is not exact")
    remaining.add_argument("blobs", type=Path, nargs="+")
    samples = reports.add_parser("samples", help="sizes and bodies of classes")
    samples.add_argument("blobs", type=Path)
    samples.add_argument("classes", nargs="+", metavar="CLASS")
    samples.add_argument("--count", type=int, default=3, metavar="N")
    options = parser.parse_args()
    if options.report == "coverage":
        show_coverage(options.blobs, options.fail)
    elif options.report == "remaining":
        show_remaining(options.blobs)
    else:
        show_samples(options.blobs, options.classes, options.count)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
