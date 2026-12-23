"""Read the enums the client registers for its user interface: group, name, number. READ_ONLY.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Two functions, 0xf4b850 and 0xbbafe0, fill one map of the interface object (0x2488728 +
0x94): group -> name -> number. In their code, in this order:
  group   a text made a string by 0x40cf40 (text and length pushed) or 0x977200 (text in eax);
  name    push 0x3a; push <text>; call 0x11073a0 - only what follows the last ":" is stored,
          the part before it is the C++ scope and is kept here as `scope`;
  number  mov [eax], <number> after 0x411830, or esi at a call of 0xbbafa0.
Registers are followed in a straight line; a value written on two ways, one of them a jump
back, is not known. A name whose number is not a constant gets null. A number from 0x80000000
up is written as the negative one.
The 16 names of LoginState come from two functions: a prefix (0xf5cee0) and, by the jump
table of 0x426810, one text per number.
Refused (exit 1, nothing written): a name without exactly one number after it, a number
without a name (but the one of the loop over LoginState, whose names come from a function),
or a name before any group.

Inputs: those of function_code.py. With OUT it writes that new file (JSON); without, it only
prints the counts. The names are the game's; no SOP evidence, no name of the SOP.

Usage: python -I ui_enums.py [OUT]
"""

from __future__ import annotations

import argparse
import collections
import itertools
import json
import re
import sys
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import function_code

FUNCTIONS = (0xF4B850, 0xBBAFE0)
FROM_PUSHES, FROM_EAX, LAST_COLON = 0x40CF40, 0x977200, 0x11073A0
SLOT, REGISTER = 0x411830, 0xBBAFA0
LOOP_GROUP = "LoginState"
LOOP_PREFIX, LOOP_TABLE, LOOP_COUNT = 0xF5CEE0, 0x426A14, 16
MINUS_ONE = 0xFFFFFFFF
NUMBER = re.compile(r"0x[0-9a-f]+|\d+")
STORE = re.compile(r"dword ptr \[eax\], (\w+)")
REGISTERS = ("eax", "ebx", "ecx", "edx", "esi", "edi")
CLOBBERED = ("eax", "ecx", "edx")


class Value(NamedTuple):
    """One registered value."""

    group: str
    scope: str
    name: str
    number: int | None
    at: int


def text_at(program: function_code.Program, address: int | None) -> str:
    """The text at an address of the image, empty when there is none."""
    start = (address or 0) - program.base
    if not 0x1000 <= start < len(program.image):
        return ""
    raw = program.image[start:program.image.index(b"\0", start)]
    return raw.decode("ascii") if raw and raw.isascii() and raw.decode(
        "ascii").isprintable() else ""


def step(known: dict[str, int | None], mnemonic: str, operands: str) -> None:
    """Carry the constants in the registers over one instruction."""
    parts = operands.split(", ")
    target = parts[0]
    if mnemonic == "call":
        known.update(dict.fromkeys(CLOBBERED))
    elif target in REGISTERS and mnemonic not in ("push", "cmp", "test"):
        old, source = known[target], parts[-1]
        value = known.get(source, int(source, 0) if NUMBER.fullmatch(source) else None)
        if mnemonic == "mov":
            known[target] = value
        elif mnemonic == "xor" and source == target:
            known[target] = 0
        elif mnemonic == "or" and value == MINUS_ONE:
            known[target] = MINUS_ONE
        elif mnemonic in ("add", "sub", "or", "and") and None not in (old, value):
            known[target] = {"add": old + value, "sub": old - value, "or": old | value,
                             "and": old & value}[mnemonic] & 0xFFFFFFFF
        elif mnemonic in ("inc", "dec") and old is not None:
            known[target] = (old + (1 if mnemonic == "inc" else -1)) & 0xFFFFFFFF
        else:
            known[target] = None
    else:
        for register in REGISTERS:  # an 8 or 16 bit write
            if target in (register[1:], f"{register[1]}l", f"{register[1]}h"):
                known[register] = None


def read(program: function_code.Program, function: int) -> list[Value]:
    """The values one function registers; ValueError when names and numbers do not pair."""
    values: list[Value] = []
    known: dict[str, int | None] = dict.fromkeys(REGISTERS)
    pushed: list[int | None] = []
    group, pending, slot = "", "", False
    code = program.instructions(function)
    back = {int(one.operands, 16) for one in code if one.mnemonic.startswith("j")
            and one.operands.startswith("0x") and int(one.operands, 16) <= one.address}

    def number(value: int | None, at: int) -> None:
        nonlocal pending
        if not pending:
            if group == LOOP_GROUP:
                return
            raise ValueError(f"{at:#x}: a number without a name")
        scope, _, name = pending.rpartition("::")
        if value is not None and value > MINUS_ONE // 2:
            value -= MINUS_ONE + 1
        values.append(Value(group, scope, name, value, at))
        pending = ""

    for at, mnemonic, operands in code:
        if at in back:
            known = dict.fromkeys(REGISTERS)
        if mnemonic == "push":
            pushed.append(known.get(operands, int(operands, 0) if NUMBER.fullmatch(operands)
                                    else None))
        elif mnemonic == "call" and NUMBER.fullmatch(operands):
            goal = int(operands, 16)
            slot = goal == SLOT
            if goal == LAST_COLON:
                text = text_at(program, pushed[-1])
                if pending or not text or not group:
                    raise ValueError(f"{at:#x}: {pending or 'no text or group'}: "
                                     "a name without a number")
                pending = text
            elif goal in (FROM_PUSHES, FROM_EAX):
                text = text_at(program, known["eax"] if goal == FROM_EAX else pushed[-1])
                if text and not pending:
                    group = text
            elif goal == REGISTER:
                number(known["esi"], at)
            pushed.clear()
        elif slot and mnemonic == "mov" and (match := STORE.fullmatch(operands)):
            source = match[1]
            number(known[source] if source in REGISTERS else int(source, 0), at)
            slot = False
        step(known, mnemonic, operands)
    if pending:
        raise ValueError(f"{pending}: a name without a number")
    return values


def login_states(program: function_code.Program) -> list[Value]:
    """The values of the loop; ValueError when a text is missing."""
    def only_text(address: int) -> str:
        code = program.instructions(address)
        texts = [text for one, after in itertools.pairwise(code)
                 if one.mnemonic == "push" and NUMBER.fullmatch(one.operands)
                 and after.mnemonic == "mov" and after.operands.startswith("ecx, ")
                 and (text := text_at(program, int(one.operands, 0)))]
        if len(texts) != 1:
            raise ValueError(f"{address:#x}: {len(texts)} texts")
        return texts[0]

    prefix, values = only_text(LOOP_PREFIX), []
    for number in range(LOOP_COUNT):
        start = LOOP_TABLE + 4 * number - program.base
        case = int.from_bytes(program.image[start:start + 4], "little")
        code = program.image[case - program.base:case - program.base + 5]
        one = next(program.decoder.disasm_lite(code, case))
        values.append(Value(LOOP_GROUP, "", prefix + only_text(int(one[3], 16)), number, case))
    return values


def is_flags(numbers: list[int | None]) -> bool:
    """Whether a group looks like flags: three or more, single bits, not just 1 and 2."""
    known = {number for number in numbers if number}
    return len(known) > 2 and max(known) > 4 and all(n & (n - 1) == 0 for n in known)


def main() -> int:
    """Read both functions, print the counts and, if asked, write the file."""
    parser = argparse.ArgumentParser(description="Read the interface's enums.")
    parser.add_argument("out", nargs="?", type=Path, metavar="OUT")
    options = parser.parse_args()
    program = function_code.Program()
    found = {function: read(program, function) for function in FUNCTIONS}
    groups: dict[str, list[Value]] = collections.defaultdict(list)
    found[LOOP_TABLE] = login_states(program)
    for function, values in found.items():
        print(f"{function:#x}: {len(values)} values")
        for value in values:
            groups[value.group].append(value)
    unknown = [v for values in found.values() for v in values if v.number is None]
    double = {name: sorted(twice) for name, values in groups.items() if (twice := {
        one.name for one in values for other in values
        if one.name == other.name and one.number != other.number})}
    print(f"groups {len(groups)}; numbers not constant {len(unknown)}; names with two numbers "
          f"in a group {double or 0}")
    flags = [name for name, values in groups.items() if is_flags([v.number for v in values])]
    print(f"groups of single bits: {flags}")
    for name, values in groups.items():
        print(f"  {name}: {len(values)}, scopes {sorted({v.scope for v in values})[:4]}")
    if options.out:
        with options.out.open("x", encoding="utf-8", newline="\n") as handle:
            json.dump({"functions": [hex(one) for one in FUNCTIONS], "flags": flags,
                       "groups": {name: [{"name": v.name, "number": v.number,
                                          "scope": v.scope, "at": hex(v.at)} for v in values]
                                  for name, values in groups.items()}}, handle, indent=1)
        print(f"written: {options.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
