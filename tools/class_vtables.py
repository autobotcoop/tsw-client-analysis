"""Show the vtables of a C++ class of the client, by its RTTI name. READ_ONLY.

Takes the place of vtable_of.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Inputs: TheSecretWorldDX11.exe and decomp_raw/functions/*.c. Writes no file.
MSVC x86 RTTI: the type descriptor holds ".?AVName@@" at +8; a complete object locator
{signature 0, offset, constructor offset, type descriptor, hierarchy} points to it; the
vtable follows a pointer to its locator. For each slot up to the first value outside .text
the function is printed with its calls that read (0x896020) or write (0x895f90) a stream
and its first string literal. The end of a vtable is not marked in the file: the last slots
shown can belong to what follows it.

Usage: python -I class_vtables.py CLASS [--slots N]. Exit 1 if the name is not found.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import pefile

sys.path.append(str(Path(__file__).resolve().parent))

import passblob_class_index as index

READ, WRITE = "FUN_00896020(", "FUN_00895f90("
LITERAL = re.compile(r'"([^"]{6,60})"')
BANNER_END = "not original source"


def code_range(path: Path = index.PROGRAM) -> range:
    """Return the addresses of the .text section."""
    with pefile.PE(str(path), fast_load=True) as parsed:
        section = next(part for part in parsed.sections
                       if part.Name.rstrip(b"\0") == b".text")
        start = parsed.OPTIONAL_HEADER.ImageBase + section.VirtualAddress
        return range(start, start + section.Misc_VirtualSize)


def type_descriptor(program: index.Program, name: str) -> int | None:
    """Return the address of a class's type descriptor."""
    for prefix in (b".?AV", b".?AU"):
        start = program.image.find(prefix + name.encode() + b"@@\0")
        if start != -1:
            return program.base + start - 8
    return None


def find_vtables(program: index.Program, descriptor: int) -> list[tuple[int, int, int]]:
    """Return locator, this-offset and vtable for every vtable of a type."""
    found = []
    for position in index.find_all(program.image, index.POINTER.pack(descriptor)):
        place = position - 12
        if place < 0 or program.pointer(place):
            continue
        locator, offset = program.base + place, program.pointer(place + 4)
        found += [(locator, offset, program.base + where + 4)
                  for where in index.find_all(program.image, index.POINTER.pack(locator))]
    return found


def describe_slot(number: int, address: int) -> str:
    """Return the line on one slot."""
    path = index.FUNCTIONS / f"{address:#x}.c"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    reads, writes = text.count(READ), text.count(WRITE)
    literal = LITERAL.search(text.split(BANNER_END, 1)[-1])
    flag = ("  <-- reads stream" if reads >= 2
            else "  <-- writes stream" if writes >= 2 else "")
    return (f"   [{number:2}] {address:#x}  reads={reads:3} writes={writes:3}{flag}  "
            f"{literal.group(1)[:50] if literal else ''}")


def main() -> int:
    """Print the vtables of one class."""
    parser = argparse.ArgumentParser(description="Show the vtables of a class.")
    parser.add_argument("name", metavar="CLASS")
    parser.add_argument("--slots", type=int, default=24, metavar="N")
    options = parser.parse_args()
    program, code = index.Program(), code_range()
    descriptor = type_descriptor(program, options.name)
    if descriptor is None:
        print(f"no RTTI name {options.name}")
        return 1
    print(f"TypeDescriptor {descriptor:#x}")
    for locator, offset, vtable in find_vtables(program, descriptor):
        print(f"COL {locator:#x} (this-offset {offset}) -> vtable {vtable:#x}")
        for number in range(options.slots):
            address = program.slot(vtable, number)
            if address not in code:
                break
            print(describe_slot(number, address))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
