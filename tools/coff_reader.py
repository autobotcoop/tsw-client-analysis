"""Read the code sections of compiled objects: COFF object files and the members of a .lib.

Takes the place of ar_members and coff_sections of libmatch.py for new work; that file stays
unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

READ_ONLY; a module without a command line. It reads objects for 32-bit x86, in the standard
form and in the /bigobj form. Other members of a library (import entries, objects for link-time
code generation, other processors) have no code sections to read: the reason is returned in
place of "coff". Anything cut short or not understood is an error.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from typing import NamedTuple

ARCHIVE_START = b"!<arch>\n"
MEMBER_HEADER = 60
I386 = 0x14C
BIG_START = b"\0\0\xff\xff"
BIG_CLASS = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")
SECTION_HEADER, RELOCATION = 40, 10
HOLDS_CODE, MANY_RELOCATIONS = 0x20, 0x01000000
EXTERNAL, STATIC = 2, 3  # storage classes


class Relocation(NamedTuple):
    """A place the linker fills in; the name of a static symbol is "object:name"."""

    offset: int
    symbol: str
    kind: int


class Symbol(NamedTuple):
    """A symbol that lies in a section."""

    offset: int
    name: str
    storage: int


class CodeSection(NamedTuple):
    """A section with code, its relocations and the symbols in it, by offset."""

    name: str
    data: bytes
    relocations: list[Relocation]
    symbols: list[Symbol]


class _Entry(NamedTuple):
    """One entry of the symbol table."""

    name: str
    value: int
    section: int
    storage: int
    extra: int


def cut(data: bytes, start: int, size: int, what: str) -> bytes:
    """Return `size` bytes from `start`; fewer are an error."""
    part = data[start:start + size]
    if len(part) != size:
        raise ValueError(f"{what} at {start:#x}: {len(part)} of {size} bytes")
    return part


def text_at(table: bytes, start: int) -> str:
    """Return the text at `start` of a string table, up to its zero byte."""
    return table[start:table.index(b"\0", start)].decode("latin-1")


def archive_members(data: bytes) -> Iterator[tuple[str, bytes]]:
    """Yield name and bytes of each member of a .lib, without the linker's own members."""
    if not data.startswith(ARCHIVE_START):
        raise ValueError("not an archive")
    position, long_names = len(ARCHIVE_START), b""
    while position < len(data):
        header = cut(data, position, MEMBER_HEADER, "member header")
        size = int(header[48:58].decode("ascii"))
        name = header[:16].decode("latin-1").rstrip()
        body = cut(data, position + MEMBER_HEADER, size, f"member {name}")
        if name == "//":
            long_names = body
        elif name != "/":
            if name.startswith("/"):
                name = text_at(long_names, int(name[1:]))
            yield name.rstrip("/"), body
        position += MEMBER_HEADER + size + size % 2


def short_name(raw: bytes, strings: bytes) -> str:
    """Return the name in an 8-byte field, or the one it points to in the string table."""
    if raw[:4] == b"\0\0\0\0":
        return text_at(strings, int.from_bytes(raw[4:], "little"))
    return raw.rstrip(b"\0").decode("latin-1")


def read_symbols(data: bytes, start: int, number: int, is_big: bool,
                 strings: bytes) -> list[_Entry | None]:
    """Return the symbol table; the extra records after a symbol are None."""
    form = struct.Struct("<8sIiHBB" if is_big else "<8sIhHBB")
    table: list[_Entry | None] = []
    while len(table) < number:
        raw, value, section, _, storage, extra = form.unpack_from(
            data, start + len(table) * form.size)
        table.append(_Entry(short_name(raw, strings), value, section, storage, extra))
        table += [None] * extra
    return table


def read_relocations(data: bytes, start: int, number: int, has_more: bool,
                     table: list[_Entry | None], object_name: str) -> list[Relocation]:
    """Return the relocations of one section."""
    if has_more and number == 0xFFFF:  # the first record holds the number, itself included
        number = struct.unpack_from("<I", data, start)[0] - 1
        start += RELOCATION
    found = []
    for offset, index, kind in struct.iter_unpack(
            "<IIH", cut(data, start, number * RELOCATION, "relocations")):
        entry = table[index]
        if entry is None:
            raise ValueError(f"{object_name}: a relocation names no symbol ({index})")
        is_local = entry.storage == STATIC
        found.append(Relocation(
            offset, f"{object_name}:{entry.name}" if is_local else entry.name, kind))
    return found


def symbols_of(table: list[_Entry | None], section: int) -> list[Symbol]:
    """Return the symbols in a section, without the one that stands for the section."""
    return sorted(
        Symbol(entry.value, entry.name, entry.storage) for entry in table
        if entry and entry.section == section and entry.storage in (EXTERNAL, STATIC)
        and not (entry.storage == STATIC and entry.extra and entry.value == 0
                 and entry.name.startswith(".")))


def code_sections(data: bytes, object_name: str) -> tuple[str, list[CodeSection]]:
    """Return "coff" and the code sections of an object, or the reason why there are none."""
    is_big = data.startswith(BIG_START)
    if is_big:
        if int.from_bytes(data[4:6], "little") < 2 or data[12:28] != BIG_CLASS:
            return "import or IL object", []
        machine, = struct.unpack_from("<H", data, 6)
        sections, symbol_start, symbol_number = struct.unpack_from("<III", data, 44)
        position, entry_size = 56, 20
    else:
        machine, sections, _, symbol_start, symbol_number, optional, _ = struct.unpack_from(
            "<HHIIIHH", data)
        position, entry_size = 20 + optional, 18
    if machine != I386:
        return "not i386", []
    strings = data[symbol_start + symbol_number * entry_size:]
    table = read_symbols(data, symbol_start, symbol_number, is_big, strings)
    found = []
    for number in range(1, sections + 1):
        raw, _, _, size, start, relocation_start, _, relocations, _, flags = (
            struct.unpack_from("<8sIIIIIIHHI", data, position))
        position += SECTION_HEADER
        if not flags & HOLDS_CODE or size == 0 or start == 0:
            continue
        name = raw.rstrip(b"\0").decode("latin-1")
        if name.startswith("/"):
            name = text_at(strings, int(name[1:]))
        found.append(CodeSection(
            name, cut(data, start, size, f"section {name}"),
            read_relocations(data, relocation_start, relocations,
                             bool(flags & MANY_RELOCATIONS), table, object_name),
            symbols_of(table, number)))
    return "coff", found
