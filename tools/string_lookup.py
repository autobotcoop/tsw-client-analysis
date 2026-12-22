"""Find string literals of the client and the functions that use them. READ_ONLY.

Takes the place of strq.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: strings_index.json (string literals of the decompiled code by function, with the
library label of each function). Writes no file. Prints one line per literal that fits the
regular expression: its first 110 characters and up to 6 functions, with the label of those
that are not Funcom's. Says on stderr when the limit cut the list.

Usage: python -I string_lookup.py REGEX [-i] [--label LABEL] [--max N]
       Exit 1 if nothing fits.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path

INDEX = Path(__file__).resolve().parent.parent / "strings_index.json"
TEXT_SHOWN, FUNCTIONS_SHOWN = 110, 6
OWN = "Funcom"


def find_strings(index: dict, pattern: re.Pattern[str], label: str | None) -> Iterator[str]:
    """Yield a line for every literal that fits, in the order of the literals."""
    labels = index["labels"]
    for literal, functions in sorted(index["strings"].items()):
        if not pattern.search(literal):
            continue
        users = [(function, labels.get(function, "?")) for function in functions]
        if label:
            users = [user for user in users if user[1] == label]
            if not users:
                continue
        shown = " ".join(function + ("" if owner == OWN else f"[{owner[:10]}]")
                         for function, owner in users[:FUNCTIONS_SHOWN])
        more = " …" if len(users) > FUNCTIONS_SHOWN else ""
        yield f"{literal[:TEXT_SHOWN]!r:115} {shown}{more}"


def main() -> int:
    """Print the literals that fit."""
    parser = argparse.ArgumentParser(description="Find string literals and their users.")
    parser.add_argument("regex")
    parser.add_argument("-i", action="store_true", help="ignore the case")
    parser.add_argument("--label", help="only functions with this library label")
    parser.add_argument("--max", type=int, default=60, metavar="N")
    options = parser.parse_args()
    pattern = re.compile(options.regex, re.IGNORECASE if options.i else 0)
    index = json.loads(INDEX.read_text(encoding="utf-8"))
    lines = list(find_strings(index, pattern, options.label))
    for line in lines[:options.max]:
        print(line)
    if len(lines) > options.max:
        print(f"{options.max} of {len(lines)} shown", file=sys.stderr)
    return 0 if lines else 1


if __name__ == "__main__":
    raise SystemExit(main())
