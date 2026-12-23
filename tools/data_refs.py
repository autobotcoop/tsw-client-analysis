"""Print where an address stands in the game client and what is done there. READ_ONLY.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Looks for the four bytes of the address in the whole image, code and data, so it also finds
what function_callers.py does not: references from data and from outside every known function.
Kinds: read; write (a plain 32-bit mov); wide write (more than 4 bytes); other write; used
with an index; address used as a number; same bytes only (the instruction does not name the
address, the bytes match by chance); in data; in code outside every known function. The last
two can also be such a chance match.
Not found: relative calls and jumps to the address, and an access through a computed pointer.

Inputs: those of function_code.py. Writes no file; the output holds code of the game and stays
local.

Usage: python -I data_refs.py ADDRESS [ADDRESS ...]
"""

from __future__ import annotations

import argparse
import bisect
import collections
import re
import sys
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import function_code
import pefile

READING = {"cmp", "test", "push", "call", "jmp", "mul", "imul", "div", "idiv", "bt",
           "comiss", "comisd", "ucomiss", "ucomisd", "ldmxcsr"}
X87_STORES = ("fst", "fist", "fnst", "fbst", "fnsave", "fxsave")  # the other x87 ones read
WIDE = re.compile(r"(qword|xmmword|ymmword)")
NUMBER = "address used as a number"
CHANCE = "same bytes only"


class Use(NamedTuple):
    """One place where the address stands."""

    place: int
    function: int | None
    kind: str
    instruction: str


def kind_of(mnemonic: str, operands: str, address: int) -> str:
    """What an instruction that holds the address does with it."""
    if not re.search(rf"{address:#x}\b", operands):
        return CHANCE
    parts = operands.split(", ")
    exact = [n for n, part in enumerate(parts) if part.endswith(f"[{address:#x}]")]
    if not exact:
        text = re.search(r"\[([^\]]*)\]", operands)
        return "used with an index" if text and f"{address:#x}" in text[1] else NUMBER
    if mnemonic == "lea":
        return NUMBER
    if exact[0] > 0 or mnemonic in READING or (
            mnemonic.startswith("f") and not mnemonic.startswith(X87_STORES)):
        return "read"
    if mnemonic == "mov" and parts[0].startswith("dword ptr"):
        return "write"
    return "wide write" if WIDE.match(parts[0]) else "other write"


class Finder:
    """The program image, its function ranges and its code sections."""

    def __init__(self, program: function_code.Program) -> None:
        """Sort the ranges and read the section table."""
        self.program = program
        self.spans = sorted((low, high, address)
                            for address, ranges in program.ranges.items()
                            for low, high in ranges)
        self.lows = [span[0] for span in self.spans]
        with pefile.PE(data=function_code.PROGRAM.read_bytes(), fast_load=True) as portable:
            self.sections = [
                (program.base + part.VirtualAddress, part.Misc_VirtualSize,
                 part.Name.rstrip(b"\0").decode(), bool(part.Characteristics & 0x20000000))
                for part in portable.sections]

    def use(self, place: int, address: int) -> Use:
        """What stands at a place that holds the four bytes."""
        n = bisect.bisect_right(self.lows, place) - 1
        if n >= 0 and place <= self.spans[n][1]:
            low, high, function = self.spans[n]
            code = self.program.image[low - self.program.base:high - self.program.base + 1]
            for where, size, mnemonic, operands in self.program.decoder.disasm_lite(code, low):
                if where <= place < where + size:
                    return Use(where, function, kind_of(mnemonic, operands, address),
                               f"{mnemonic} {operands}")
        for low, size, name, runs in self.sections:
            if low <= place < low + size:
                return Use(place, None, "in code outside every known function" if runs
                           else "in data", name)
        return Use(place, None, "in data", "header")

    def uses(self, address: int) -> list[Use]:
        """Every place where the address stands, in order."""
        found, pattern = [], address.to_bytes(4, "little")
        start = self.program.image.find(pattern)
        while start >= 0:
            found.append(self.use(self.program.base + start, address))
            start = self.program.image.find(pattern, start + 1)
        return found


def listing(finder: Finder, names: dict[int, str], address: int) -> str:
    """Return the text for one address."""
    uses = finder.uses(address)
    kinds = collections.Counter(use.kind for use in uses)
    lines = [f"{'=' * 30} {address:#x} {len(uses)} places: "
             + (", ".join(f"{kind} {count}" for kind, count in kinds.most_common()) or "none")]
    for use in sorted(uses, key=lambda one: (one.kind == "read", one.place)):
        owner = (f"in {use.function:#x} {names.get(use.function) or '-'}"
                 if use.function else "")
        lines.append(f"{use.place:08x}  {use.kind:12} {use.instruction}  {owner}".rstrip())
    return "\n".join(lines)


def main() -> int:
    """Print every address asked for; the reads stand last."""
    parser = argparse.ArgumentParser(description="Print where addresses stand in the program.")
    parser.add_argument("address", nargs="+", type=lambda text: int(text, 16))
    options = parser.parse_args()
    finder, names = Finder(function_code.Program()), function_code.formal_names()
    for address in options.address:
        print(listing(finder, names, address))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
