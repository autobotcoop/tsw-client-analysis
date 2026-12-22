"""Reduce a decompiled reader function to its stream reads, loops and calls. READ_ONLY.

Takes the place of read_trace.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: decomp_raw/functions/<address>.c. Writes no file.
Known calls of the client: FUN_00896020(&x, N) reads N bytes, FUN_00442820() a u32,
FUN_004581e0() a u64. Lines of logging, assertions and string handling are dropped. This is
a reading aid over decompiled text: a read through any other function is shown only with
--calls, and a line it does not know is not shown at all. A layout is proven by a decoder
that consumes every message, not by this output.

Usage: python -I stream_reads.py ADDRESS [--calls]
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Iterator
from pathlib import Path

FUNCTIONS = Path(__file__).resolve().parent.parent / "decomp_raw" / "functions"
BANNER_END = "not original source"
DROPPED = re.compile(
    r"FUN_0040(ce70|b730|b430|d0b0|2300|b980|cdf0|cd70)|FUN_0046(ee80|5fd0|6040)|"
    r"FUN_00883070|FUN_010f5cc7|FUN_004643f0|vftable|FUN_00402890|FUN_00882d10|__security")
READ_BYTES = re.compile(r"FUN_00896020\(([^,]+),(0x[0-9a-f]+|\d+)\)")
CONTROL = re.compile(r"(do \{|while|for \(|if \(0 < |\} while)")
CALL = re.compile(r"FUN_[0-9a-f]{8}\(")
LIMIT_CHECK = re.compile(r"(0x64|100 <)")


def describe_line(line: str, *, calls: bool) -> str | None:
    """Return what a line of code does to the stream, None when it is not shown."""
    if match := READ_BYTES.search(line):
        return f"read {int(match.group(2), 0)}B -> {match.group(1).strip()}"
    if "FUN_00442820()" in line:
        return f"read u32  ({line[:60]})"
    if "FUN_004581e0()" in line:
        return f"read u64  ({line[:60]})"
    if CONTROL.match(line):
        return line[:90]
    if calls and CALL.search(line):
        return f"call {line[:90]}"
    if LIMIT_CHECK.search(line) and "if" in line:
        return line[:90]
    return None


def trace(text: str, *, calls: bool) -> Iterator[str]:
    """Yield the reads, loops and calls; a repeated line is shown once unless it reads."""
    depth = 0
    previous = None
    for raw in text.split(BANNER_END, 1)[-1].splitlines():
        line = raw.strip()
        if not line or DROPPED.search(line):
            continue
        shown = describe_line(line, calls=calls)
        if shown is not None:
            shown = "  " * max(0, depth) + shown
            if shown != previous or shown.lstrip().startswith("read"):
                yield shown
            previous = shown
        depth += line.count("{") - line.count("}")


def main() -> int:
    """Print the trace of one function."""
    parser = argparse.ArgumentParser(description="Show the stream reads of a function.")
    parser.add_argument("address", type=lambda text: int(text, 16))
    parser.add_argument("--calls", action="store_true")
    options = parser.parse_args()
    path = FUNCTIONS / f"{options.address:#x}.c"
    for line in trace(path.read_text(encoding="utf-8"), calls=options.calls):
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
