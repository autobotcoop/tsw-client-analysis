"""Find the vtable, reader and writer of PassBlob classes in the client. READ_ONLY.

Takes the place of iir_index.py for new work; that file stays unchanged, and so does
protocol/iir_index.json, which it wrote.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Inputs: TheSecretWorldDX11.exe, protocol/passblob_names.json, decomp_raw/functions/*.c.
Writes no file. For each class the MSVC type descriptor, the complete object locator at
offset 0 and its vtable are looked up; slot 8 is taken as ReadSubClass and slot 9 as
WriteSubClass, the layout first seen for QuestFullUpdateIIR. read_ok and write_ok say
whether the decompiled text of the slot shows it: the method name, or a known call that
reads or writes the stream. They are a hint, no proof, and no result is SOP evidence.
Classes: those named on the command line, else every class of passblob_names.json whose
name comes from RTTI; with --observed only those whose opcode a list of PassBlobs holds
(the output of capture_reader.py).
stdout: a table, or with --json the index in the form of protocol/iir_index.json.
stderr: classes with more than one vtable at offset 0 (the first is taken) and slots
without a decompiled file.

Usage: python -I passblob_class_index.py [--observed BLOBS.jsonl] [--json] [CLASS ...]
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from collections.abc import Iterator
from pathlib import Path

import pefile

PROJECT = Path(__file__).resolve().parent.parent
PROGRAM = PROJECT / "TheSecretWorldDX11.exe"
NAMES = PROJECT / "protocol" / "passblob_names.json"
FUNCTIONS = PROJECT / "decomp_raw" / "functions"
POINTER = struct.Struct("<I")
READ_SLOT, WRITE_SLOT = 8, 9
READ_U32 = "FUN_00442820("
READERS = (READ_U32, "FUN_00896020(")
WRITERS = ("FUN_00895f90(",)
SOURCE_FILE = re.compile(r'"([^"]*\.cpp)"')


def find_all(image: bytes, wanted: bytes) -> Iterator[int]:
    """Yield every position of some bytes."""
    position = image.find(wanted)
    while position != -1:
        yield position
        position = image.find(wanted, position + 1)


class Program:
    """The client as it lies in memory."""

    def __init__(self, path: Path = PROGRAM) -> None:
        """Map the sections of the file."""
        with pefile.PE(str(path), fast_load=True) as parsed:
            self.base: int = parsed.OPTIONAL_HEADER.ImageBase
            self.image: bytes = parsed.get_memory_mapped_image()

    def pointer(self, position: int) -> int:
        """Return the 32-bit value at a position of the image."""
        return POINTER.unpack_from(self.image, position)[0]

    def primary_vtables(self, name: str) -> list[int]:
        """Return the addresses of the vtables at offset 0 of a class."""
        for prefix in (b".?AV", b".?AU"):
            start = self.image.find(prefix + name.encode() + b"@@\0")
            if start != -1:
                break
        else:
            return []
        descriptor = POINTER.pack(self.base + start - 8)
        found = []
        for position in find_all(self.image, descriptor):
            locator = position - 12
            if locator < 0 or self.pointer(locator) or self.pointer(locator + 4):
                continue  # signature and offset of a primary locator are both 0
            found += [self.base + place + 4
                      for place in find_all(self.image, POINTER.pack(self.base + locator))]
        return found

    def slot(self, vtable: int, number: int) -> int:
        """Return the function a vtable slot points to."""
        return self.pointer(vtable - self.base + 4 * number)


def opcode_of(name: str) -> int:
    """Return the opcode of a class: the Java string hash of its name, signed bytes."""
    value = 0
    for byte in name.encode("latin-1"):
        value = value * 31 + (byte - 256 if byte >= 128 else byte) & 0xFFFFFFFF
    return value


def observed_opcodes(path: Path) -> set[str]:
    """Return the opcodes of a list of PassBlobs, in the form of the name table."""
    found = set()
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            arguments = bytes.fromhex(json.loads(line)["args_hex"])
            if len(arguments) >= 8:
                found.add(f"{int.from_bytes(arguments[4:8]):#010x}")
    if not found:
        raise ValueError(f"{path}: no PassBlob with an opcode")
    return found


def named_classes(observed: set[str] | None) -> list[str]:
    """Return the classes whose names come from RTTI, all or the observed ones."""
    table = json.loads(NAMES.read_text(encoding="utf-8"))["names"]
    classes = []
    for opcode, candidates in table.items():
        names = [item["name"] for item in candidates if item["source"] == "rtti"]
        if names and (observed is None or opcode in observed):
            classes.append(names[0])
    return classes


def decompiled(address: int) -> str:
    """Return the decompiled text of a function, empty when there is no file."""
    path = FUNCTIONS / f"{address:#x}.c"
    if not path.exists():
        print(f"no decompiled file: {address:#x}", file=sys.stderr)
        return ""
    return path.read_text(encoding="utf-8")


def describe(program: Program, name: str) -> dict[str, object]:
    """Return the index entry of one class."""
    vtables = program.primary_vtables(name)
    if not vtables:
        return {"error": "no vtable"}
    if len(vtables) > 1:
        print(f"{name}: {len(vtables)} vtables at offset 0, the first is taken",
              file=sys.stderr)
    vtable = vtables[0]
    reader, writer = (program.slot(vtable, number) for number in (READ_SLOT, WRITE_SLOT))
    read_text, write_text = decompiled(reader), decompiled(writer)
    source = SOURCE_FILE.search(read_text + write_text)
    return {
        "opcode": f"{opcode_of(name):#010x}", "vtable": f"{vtable:#x}",
        "read": f"{reader:#x}", "write": f"{writer:#x}",
        "read_ok": "ReadSubClass" in read_text or any(call in read_text for call in READERS),
        "write_ok": ("WriteSubClass" in write_text
                     or any(call in write_text for call in WRITERS)),
        "source": source.group(1) if source else None,
        "read_u32s": read_text.count(READ_U32)}


def show(index: dict[str, dict[str, object]]) -> None:
    """Print the index as a table."""
    good = sum(bool(entry.get("read_ok") and entry.get("write_ok"))
               for entry in index.values())
    print(f"classes: {len(index)}; read+write slots validated: {good}")
    for name, entry in index.items():
        if "error" in entry:
            print(f"  {name:34} {entry['error']}")
            continue
        flag = "" if entry["read_ok"] and entry["write_ok"] else "  ?? check slots"
        print(f"  {name:34} {entry['opcode']} read={entry['read']} write={entry['write']} "
              f"u32reads={entry['read_u32s']:2} {entry['source'] or ''}{flag}")


def main() -> int:
    """Print the index of the chosen classes."""
    parser = argparse.ArgumentParser(description="Find readers and writers of PassBlobs.")
    parser.add_argument("classes", nargs="*", metavar="CLASS")
    parser.add_argument("--observed", type=Path, metavar="BLOBS")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    if options.classes and options.observed:
        parser.error("name classes or give --observed, not both")
    observed = observed_opcodes(options.observed) if options.observed else None
    program = Program()
    index = {name: describe(program, name)
             for name in sorted(set(options.classes or named_classes(observed)))}
    if options.json:
        print(json.dumps(index, indent=1))
    else:
        show(index)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
