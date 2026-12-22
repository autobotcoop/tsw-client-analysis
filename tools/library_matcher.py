"""Find the code of compiled library objects in the client's .text.

Takes the place of libmatch.py for new work; that file stays unchanged. coff_reader.py reads
the objects.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Every code section of every object is a pattern: its bytes, without those the linker fills in
(the relocations). Sections with the same pattern form one group, because the linker may fold
them into one copy. The longest run of fixed bytes is searched for in .text, and each place
is checked against all fixed bytes. The result of a group:
  unique    one place
  multiple  several places: the code cannot be attributed
  absent    no place; "referenced by an identified match" if an identified section uses one
            of its symbols, so that it must be in the client in another form
  skipped   too short (a run below 6 or a pattern below 8 bytes), or more than 2000 places
For a unique place the targets of the relocations are read back from the client. Places with
one possible identity vote on the address of each symbol; a symbol with more than one address
is a conflict. Where several symbols share a pattern, the one whose targets agree with the
votes is taken, if there is exactly one.

Inputs: TheSecretWorldDX11.exe and the named .lib and .obj files. Writes only the result, JSON
with symbol names, addresses and counts and no game data; a standing file is an error. A match
names no function; the gates of the SOP do that.
Usage: python -I library_matcher.py --out RESULT.json LIB_OR_OBJ [...]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

import pefile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import coff_reader
import run_manifest

PROJECT = Path(__file__).resolve().parents[1]
PROGRAM = PROJECT / "TheSecretWorldDX11.exe"
PROGRAM_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
ABSOLUTE, RELATIVE = 0x06, 0x14
FILLED_BYTES = {ABSOLUTE: 4, 0x07: 4, 0x0A: 2, 0x0B: 4, RELATIVE: 4}  # by relocation kind
MIN_RUN, MIN_PATTERN, MAX_PLACES = 6, 8, 2000
FIXED_RUN = re.compile(rb"\x01+")
COMPILER_LABELS = ("$", ".", "#")


class Code(NamedTuple):
    """The client's .text and the address it starts at."""

    data: bytes
    start: int


@dataclass
class Member:
    """One section of one object, and what its relocations say at the place found."""

    library: str
    object_name: str
    section: coff_reader.CodeSection
    votes: dict[str, Any] = field(default_factory=dict)

    @property
    def identity(self) -> tuple[str, ...]:
        """The names of the symbols in the section."""
        return tuple(symbol.name for symbol in self.section.symbols)

    @property
    def linker_names(self) -> set[str]:
        """The names as relocations give them."""
        return {f"{self.object_name}:{symbol.name}" if symbol.storage == coff_reader.STATIC
                else symbol.name for symbol in self.section.symbols}


@dataclass
class Group:
    """The sections with one pattern, and what was found for it."""

    data: bytes
    mask: bytes  # 1 = fixed, 0 = filled in by the linker
    members: list[Member] = field(default_factory=list)
    status: str = ""
    address: int | None = None
    places: int | None = None
    identity: str | None = None
    resolved: list[str] | None = None
    absent_kind: str | None = None


def make_pattern(section: coff_reader.CodeSection) -> tuple[bytes, bytes]:
    """Return the bytes of a section with those the linker fills in as zero, and the mask."""
    data, mask = bytearray(section.data), bytearray(b"\1" * len(section.data))
    for relocation in section.relocations:
        size = FILLED_BYTES.get(relocation.kind)
        if size is None or relocation.offset + size > len(data):
            raise ValueError(f"section {section.name}: not understood: {relocation}")
        data[relocation.offset:relocation.offset + size] = bytes(size)
        mask[relocation.offset:relocation.offset + size] = bytes(size)
    return bytes(data), bytes(mask)


def read_inputs(paths: Iterable[Path]) -> tuple[list[Group], Counter[str], dict[str, str]]:
    """Return the groups, the members without code by reason, and the hashes of the files."""
    groups: dict[tuple[bytes, bytes], Group] = {}
    skipped: Counter[str] = Counter()
    hashes = {}
    for path in paths:
        content = path.read_bytes()
        hashes[path.name] = hashlib.sha256(content).hexdigest()
        is_archive = content.startswith(coff_reader.ARCHIVE_START)
        members = (coff_reader.archive_members(content) if is_archive
                   else [(path.name, content)])
        for object_name, data in members:
            kind, sections = coff_reader.code_sections(data, object_name)
            if kind != "coff":
                skipped[kind] += 1
            for section in sections:
                pattern = make_pattern(section)
                groups.setdefault(pattern, Group(*pattern)).members.append(
                    Member(path.name, object_name, section))
    return list(groups.values()), skipped, hashes


def find_places(group: Group, code: Code) -> Iterator[int]:
    """Yield the offsets in .text where all fixed bytes of a pattern stand."""
    runs = [(found.start(), group.data[found.start():found.end()])
            for found in FIXED_RUN.finditer(group.mask)]
    offset, longest = max(runs, key=lambda run: len(run[1]))
    position = code.data.find(longest, offset)
    while position != -1:
        place = position - offset
        if place + len(group.data) <= len(code.data) and all(
                code.data.startswith(run, place + start) for start, run in runs):
            yield place
        position = code.data.find(longest, position + 1)


def search(group: Group, code: Code) -> None:
    """Put the status of a group into it, with the address or the number of places."""
    longest = max(map(len, FIXED_RUN.findall(group.mask)), default=0)
    if longest < MIN_RUN or len(group.data) < MIN_PATTERN:
        group.status = "skipped: too short"
        return
    places = []
    for place in find_places(group, code):
        places.append(place)
        if len(places) > MAX_PLACES:
            group.status = "skipped: too many hits"
            return
    if not places:
        group.status = "absent"
    elif len(places) > 1:
        group.status, group.places = "multiple", len(places)
    else:
        group.status, group.address = "unique", code.start + places[0]


def read_targets(group: Group, member: Member, code: Code) -> list[tuple[str, int]]:
    """Return symbol and address for each relocation, as the client has them."""
    found = []
    for offset, symbol, kind in member.section.relocations:
        if (symbol.split(":")[-1].startswith(COMPILER_LABELS)
                or kind not in (ABSOLUTE, RELATIVE)):
            continue
        place = group.address + offset
        value, = struct.unpack_from("<I", code.data, place - code.start)
        added, = struct.unpack_from("<I", member.section.data, offset)
        after = place + 4 if kind == RELATIVE else 0
        found.append((symbol, (after + value - added) & 0xFFFFFFFF))
    return found


def collect_votes(matches: Iterable[Group], code: Code) -> dict[str, Counter[int]]:
    """Return the addresses of each symbol, from the places with one possible identity."""
    votes: defaultdict[str, Counter[int]] = defaultdict(Counter)
    for group in matches:
        if len({member.identity for member in group.members}) == 1:
            for symbol, address in read_targets(group, group.members[0], code):
                votes[symbol][address] += 1
    return dict(votes)


def identify(group: Group, code: Code, chosen: dict[str, int]) -> None:
    """Compare the targets with the chosen addresses and settle the group's identity."""
    for member in group.members:
        targets = read_targets(group, member, code)
        count = Counter("unknown" if symbol not in chosen
                        else "agree" if chosen[symbol] == address else "disagree"
                        for symbol, address in targets)
        member.votes = {
            **{f"reloc_{kind}": count[kind] for kind in ("agree", "disagree", "unknown")},
            "targets": [[symbol, f"{address:#x}"] for symbol, address in targets]}
    identities = {member.identity for member in group.members}
    agreeing = {member.identity for member in group.members
                if member.votes["reloc_agree"] and not member.votes["reloc_disagree"]}
    if len(identities) == 1:
        group.identity, group.resolved = "single", list(identities.pop())
    elif len(agreeing) == 1:
        group.identity, group.resolved = "resolved by relocations", list(agreeing.pop())
    else:
        group.identity = "ambiguous identical code"


def explain_absent(groups: Iterable[Group]) -> None:
    """Say of each absent group whether an identified section refers to it."""
    referenced = {relocation.symbol for group in groups if group.resolved
                  for member in group.members if list(member.identity) == group.resolved
                  for relocation in member.section.relocations}
    for group in groups:
        if group.status == "absent":
            is_used = any(member.linker_names & referenced for member in group.members)
            group.absent_kind = ("referenced by an identified match" if is_used
                                 else "no identified caller")


def describe(group: Group) -> dict[str, Any]:
    """Return a group in the form of the result file."""
    return {
        "status": group.status, "va": None if group.address is None else hex(group.address),
        "places": group.places, "length": len(group.data),
        "masked_bytes": group.mask.count(0),
        "names": sorted({name for member in group.members for name in member.identity}),
        "identity": group.identity, "resolved": group.resolved,
        "absent_kind": group.absent_kind,
        "members": [{
            "lib": member.library, "obj": member.object_name, "section": member.section.name,
            "symbols": [[symbol.offset, symbol.name] for symbol in member.section.symbols],
            **member.votes} for member in group.members]}


def read_code() -> Code:
    """Return the .text of the client, the locked file only."""
    content = PROGRAM.read_bytes()
    if hashlib.sha256(content).hexdigest() != PROGRAM_SHA256:
        raise SystemExit(f"{PROGRAM} is not the locked file")
    with pefile.PE(data=content, fast_load=True) as portable:
        part = next(part for part in portable.sections
                    if part.Name.rstrip(b"\0") == b".text")
        return Code(part.get_data(), portable.OPTIONAL_HEADER.ImageBase + part.VirtualAddress)


def main() -> int:
    """Match the inputs and write the result."""
    parser = argparse.ArgumentParser(description="Find library code in the client.")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("inputs", nargs="+", type=Path)
    options = parser.parse_args()
    names = [path.name for path in options.inputs]
    if len(set(names)) != len(names):
        parser.error("two inputs have the same file name")
    if options.out.exists():
        parser.error(f"this file stands already: {options.out}")
    code = read_code()
    begin = time.monotonic()
    groups, skipped, hashes = read_inputs(options.inputs)
    sections = sum(len(group.members) for group in groups)
    print(f"code sections {sections:,}; distinct patterns {len(groups):,}; "
          f"skipped members {dict(skipped)}", flush=True)
    for group in groups:
        search(group, code)
    results = Counter(group.status for group in groups)
    print(f"search done in {time.monotonic() - begin:.0f} s: {dict(results)}", flush=True)
    matches = [group for group in groups if group.address is not None]
    votes = collect_votes(matches, code)
    chosen = {symbol: count.most_common(1)[0][0] for symbol, count in votes.items()}
    for group in matches:
        identify(group, code, chosen)
    explain_absent(groups)
    identities = Counter(group.identity for group in matches)
    absent = Counter(group.absent_kind for group in groups if group.absent_kind)
    conflicts = {symbol: {hex(address): number for address, number in count.items()}
                 for symbol, count in votes.items() if len(count) > 1}
    result = {
        "artifact_type": "library_byte_match", "script": "tools/library_matcher.py",
        "run_mode": "READ_ONLY",
        "run_manifest": run_manifest.make_manifest(__file__, ("pefile",)),
        "program": PROGRAM.name, "sha256": PROGRAM_SHA256, "inputs": names,
        "input_sha256": hashes,
        "rules": {"min_anchor": MIN_RUN, "min_len": MIN_PATTERN, "max_hits": MAX_PLACES,
                  "masked_reloc_types": sorted(FILLED_BYTES)},
        "code_sections": sections, "distinct_patterns": len(groups),
        "skipped_members": dict(skipped), "results": dict(results),
        "unique_by_identity": dict(identities), "absent_by_kind": dict(absent),
        "symbol_target_conflicts": conflicts,
        "patterns": [describe(group) for group in groups]}
    with options.out.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=0)
    print(f"unique by identity: {dict(identities)}; absent: {dict(absent)}; "
          f"symbols with conflicting targets: {len(conflicts)}; wrote {options.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
