"""The fact kind "assert source-file component" of SOP-REV-001 Section 2A (item 344).

One rule, no command line: from the decoded instructions of a function, the string values and
base relocations of the program, the address of the assert handler and the direct targets of
the other functions it returns the fact, the coverage holds, nothing, or FAILED where a
comparison the entry guard needs could not be made. The rule is that of Rev 1.44: Section 2A
"Assert source-file component" and Phase 3 "String value, recognized" and "Assert call form";
the cases are next_batch item344_expected_20261222.txt and item344_expected_2_20261222.txt.

The module reads no file and loads nothing but the Python library. describe_functions_2a.py
holds its SHA-256, so a change here needs the new hash there.
"""
import bisect
import re
import struct
from typing import NamedTuple

KIND = "assert_source_component"
TEXT = "calls the assert handler with a path whose source-file component is "
HOLDS = ("UNRESOLVED_BOUNDARY", "WIDE_VALUE", "CALL_FORM", "OPERAND_FORM")
ENDING = re.compile(rb"\.(?:cpp|cc|cxx|c|hpp|hxx|h|inl)(?![A-Za-z0-9_])", re.IGNORECASE)
HEADERS = {b".h", b".hpp", b".hxx", b".inl"}
PRINTABLE = re.compile(rb"[\t\n\r\x20-\x7e]{3,}(?=\x00)")
WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}(?=\x00\x00)")
CONSTANT = re.compile(r"0x[0-9a-f]+")
NUMBER = re.compile(r"0x[0-9a-f]+|[0-9]+")
RELOCATED_CELL = 3
BLOCK_HEAD = 8
PUSH_OF_32_BITS = 5


class Body(NamedTuple):
    """A function: its instructions, and the strings of its decompiled text (never read)."""

    instructions: list
    text_strings: tuple = ()


class RelocationError(ValueError):
    """The base relocation table of the program cannot be read."""


class Values(NamedTuple):
    """The recognized string values of the program, its other runs, its base relocations."""

    strings: dict      # first byte -> recognized value
    owner: dict        # address of each byte of a source-path string -> its first byte
    unresolved: dict   # first byte of a run with an unresolved boundary -> (end, ending?)
    starts: list       # the first bytes of these runs, in rising order
    wide: set          # addresses of the bytes of UTF-16 values that are no header path
    relocated: dict    # address of a relocated cell -> the address it holds
    goals: frozenset   # the relocated addresses


class Carrying(NamedTuple):
    """An operand constant that resolves to a byte of a value."""

    instruction: int
    target: int
    start: int
    direct: bool       # relocated and beside no register


class Result(NamedTuple):
    """What the rule gives for a function: FACT, NONE, WITHHELD or FAILED."""

    state: str
    holds: tuple = ()
    fact: dict | None = None


def read_program(data):
    """Return (sections, relocated) of the bytes of a 32-bit exe.

    A section is (address of its first byte, its bytes in the file, executable or not).
    """
    head = struct.unpack_from("<I", data, 0x3c)[0]
    number, size = struct.unpack_from("<H", data, head + 6)[0], struct.unpack_from(
        "<H", data, head + 20)[0]
    base = struct.unpack_from("<I", data, head + 24 + 28)[0]
    table, length = struct.unpack_from("<II", data, head + 24 + 96 + 5 * 8)
    sections = []
    for place in range(number):
        row = head + 24 + size + 40 * place
        first, held, raw = struct.unpack_from("<III", data, row + 12)
        flags = struct.unpack_from("<I", data, row + 36)[0]
        sections.append((base + first, data[raw:raw + held], bool(flags & 0x20000000)))

    try:
        return sections, read_relocations(sections, base, base + table, length)
    except (ValueError, struct.error) as error:
        raise RelocationError(str(error)) from error


def read_relocations(sections, base, table, length):
    """Return {address of a relocated cell: the address it holds}, or raise an error."""
    def at(address, count):
        """Return bytes at an address, all of them from the section that holds them."""
        for first, held, _ in sections:
            if first <= address and address + count <= first + len(held):
                return held[address - first:address - first + count]
        raise ValueError(f"no section holds {count} bytes at {address:#x}")

    if not length:
        raise ValueError("the table is empty")
    blocks, relocated, place = at(table, length), {}, 0
    while place < length:
        page, count = struct.unpack_from("<II", blocks, place)
        if not count and not any(blocks[place:]):
            break
        if count < BLOCK_HEAD or place + count > length:
            raise ValueError(f"a block of {count} bytes at {place:#x} of the table")
        for (entry,) in struct.iter_unpack("<H", blocks[place + BLOCK_HEAD:place + count]):
            if entry >> 12 == RELOCATED_CELL:
                cell = base + page + (entry & 0xfff)
                relocated[cell] = int.from_bytes(at(cell, 4), "little")
        place += count
    return relocated


def find_values(sections, relocated):
    """Return the Values of a program, by "String value, recognized" of Phase 3."""
    goals = frozenset(relocated.values())
    targets = sorted(goals)
    found = Values({}, {}, {}, [], set(), relocated, goals)
    for first, data, executable in sections:
        if executable:
            continue
        for hit in PRINTABLE.finditer(data):
            run, end = first + hit.start(), first + hit.end()
            place = bisect.bisect_left(targets, run)
            lowest = targets[place] if place < len(targets) and targets[place] < end else None
            before = data[hit.start() - 1] if hit.start() else 0
            if before == 0 and lowest == run:
                found.strings[run] = hit[0]
                if ENDING.search(hit[0]):
                    found.owner.update(dict.fromkeys(range(run, end), run))
            else:
                found.unresolved[run] = (end, ENDING.search(hit[0]) is not None)
        for hit in WIDE.finditer(data):
            value = hit[0][::2]
            if ENDING.search(value) and not is_header(value):
                found.wide.update(range(first + hit.start(), first + hit.end()))
    found.starts.extend(sorted(found.unresolved))
    return found


def is_unresolved(target, values):
    """Return whether an address lies in an unresolved run that holds an ending occurrence."""
    place = bisect.bisect_right(values.starts, target)
    if not place:
        return False
    end, ending = values.unresolved[values.starts[place - 1]]
    return target < end and ending

def component(value):
    """Return the source-file component, or None when there is not one ending occurrence."""
    hits = list(ENDING.finditer(value))
    if len(hits) != 1:
        return None
    before = value[:hits[-1].start()]
    return value[max(before.rfind(b"/"), before.rfind(b"\\")) + 1:hits[-1].end()]


def is_header(value):
    """Return whether a value is a header path: one ending occurrence, a header ending."""
    hits = ENDING.findall(value)
    return len(hits) == 1 and hits[-1].lower() in HEADERS


def ends_in_source(value):
    """Return whether the last bytes of a value are a source ending (r617 (a))."""
    last = list(ENDING.finditer(value))[-1]
    return last.end() == len(value) and last[0].lower() not in HEADERS


def number(text):
    """Return the number an operand text is, or None."""
    return int(text, 0) if NUMBER.fullmatch(text) else None


def direct_targets(ins):
    """Return the targets of the direct jump, branch and call instructions among some."""
    return {number(one.op_str) for one in ins
            if one.mnemonic == "call" or one.mnemonic.startswith(("j", "loop"))} - {None}


def path_push(ins, place, values, entries):
    """Return the push of the path of the call at a place, or None: the form, (i) to (g2).

    entries are the sets of addresses in which none of the last three pushes and the call
    may be.
    """
    window = ins[max(0, place - 4):place]
    if len(window) != 4 or any(one.mnemonic != "push" for one in window):
        return None
    chain = [*window, ins[place]]
    if any(chain[at].address + chain[at].size != chain[at + 1].address for at in range(4)):
        return None
    if any(one.address in held for one in chain[1:] for held in entries):
        return None
    push = window[2]
    if push.size != PUSH_OF_32_BITS or number(push.op_str) is None:
        return None
    cell = values.relocated.get(push.address + 1)
    if cell not in values.strings:
        return None
    return push


def carryings(ins, values):
    """Return the Carryings of a function, in the order of its instructions."""
    found = []
    for one in ins:
        hits = [(hit, int(hit[0], 16)) for hit in CONSTANT.finditer(one.op_str)]
        for hit, target in hits:
            start = values.owner.get(target)
            if start is None:
                continue
            left = one.op_str.rfind("[", 0, hit.start())
            right = one.op_str.find("]", hit.end())
            inner = one.op_str[left + 1:right] if left >= 0 and right >= 0 else hit[0]
            alone = CONSTANT.fullmatch(inner) is not None
            # a field of its own for each operand that holds the constant
            fixed = (sum(values.relocated.get(cell) == target
                         for cell in range(one.address, one.address + one.size - 3))
                     >= sum(other == target for _, other in hits))
            found.append(Carrying(one.address, target, start, alone and fixed))
    return found


def examine(body, values, handler, others):
    """Return the Result of the rule for a function.

    others are the direct targets of the other functions of the function list, or None where
    they could not be made: then a function with a call of the handler gives FAILED.
    """
    ins = sorted(body.instructions, key=lambda one: one.address)
    calls = [place for place, one in enumerate(ins)
             if one.mnemonic == "call" and number(one.op_str) == handler]
    if calls and others is None:
        return Result("FAILED")
    entries = (others, direct_targets(ins), values.goals)
    indirect = any(one.mnemonic == "jmp" and number(one.op_str) is None for one in ins)
    pushes, holds = set(), set()
    for place in calls:
        push = path_push(ins, place, values, entries)
        if push is None or indirect:
            holds.add("CALL_FORM")
        else:
            pushes.add(push.address)
    constants = [int(hit, 16) for one in ins for hit in CONSTANT.findall(one.op_str)]
    if any(is_unresolved(one, values) for one in constants):
        holds.add("UNRESOLVED_BOUNDARY")
    if any(one in values.wide for one in constants):
        holds.add("WIDE_VALUE")
    carried = carryings(ins, values)
    plain = [one for one in carried if not is_header(values.strings[one.start])]
    if any(not one.direct for one in plain):
        holds.add("OPERAND_FORM")
    if holds:
        return Result("WITHHELD", tuple(name for name in HOLDS if name in holds))
    given = [one for one in plain if one.instruction in pushes
             and ends_in_source(values.strings[one.start])]
    parts = {component(values.strings[one.start]) for one in plain}
    if not given or None in parts or len({part.lower() for part in parts}) != 1:
        return Result("NONE")
    name = component(values.strings[min(one.start for one in given)]).decode("latin-1")
    rows = [{"role": "ASSERT_PATH" if one in given else "OTHER_CARRIED_PATH",
             "instruction": f"{one.instruction:#x}", "string_address": f"{one.start:#x}",
             "string": values.strings[one.start].decode("latin-1")} for one in plain]
    places = {one.instruction for one in plain} | {one.start for one in plain}
    return Result("FACT", (), {
        "kind": KIND, "text": TEXT + name, "component": name, "support": rows,
        "addresses": [f"{place:#x}" for place in sorted(places)]})
