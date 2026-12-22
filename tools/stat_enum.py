"""Extract the client's stat numbers and names from its machine code.

Takes the place of stat_names.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Inputs: TheSecretWorldDX11.exe and decomp_raw/decompile-index.json (the end of a function).
Writes OUT/stat_names.json {number: name} and OUT/stat_labels.tsv (address of each stat
object, for labels in Ghidra: candidates, no names of the SOP). A standing file is an error.
Two sources in the code:
  the function 0xf4b850 fills the enum of the user interface: push "stats::e_<Name>" ...
      mov esi, <number> ... call 0xbbafa0;
  one initializer per stat object: push "<Name>"; mov eax, <object + 8>;
      mov [object], <number>; mov [object + 4], ...; call 0x9838c0.
Where both name a number the object's name is taken; the enum fills the gaps.

Usage: python -I stat_enum.py OUT
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_32, Cs, CsInsn
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_REG_ESI

sys.path.append(str(Path(__file__).resolve().parent))

import class_vtables
import passblob_class_index as index

FUNCTION_INDEX = index.PROJECT / "decomp_raw" / "decompile-index.json"
ENUM_FUNCTION, ENUM_CALL = 0xF4B850, 0xBBAFA0
OBJECT_CALL = 0x9838C0
ENUM_PREFIX = "stats::"
TEXT_ADDRESSES = range(0x1000000, 0x2000000)  # .rdata and .data of this client
OBJECT = re.compile(rb"\x68(.{4})\xb8(.{4})\xc7\x05(.{4})(.{4})", re.DOTALL)
CALL_WITHIN = 24


def text_at(program: index.Program, address: int) -> str:
    """Return the zero-terminated text at an address."""
    start = address - program.base
    return program.image[start:program.image.index(b"\0", start)].decode("latin-1")


def function_end(address: int) -> int:
    """Return the last address of a function."""
    functions = json.loads(FUNCTION_INDEX.read_text(encoding="utf-8"))["functions"]
    return next(max(int(part["end"], 16) for part in function["body"]["ranges"])
                for function in functions if function["address"] == hex(address))


def number_in_esi(instruction: CsInsn, known: int | None) -> int | None:
    """Return the number esi holds after an instruction, None when it is not known."""
    operands = instruction.operands
    if (instruction.mnemonic not in ("mov", "lea", "xor") or len(operands) != 2
            or operands[0].type != X86_OP_REG or operands[0].reg != X86_REG_ESI):
        return known
    if instruction.mnemonic == "mov" and operands[1].type == X86_OP_IMM:
        return operands[1].imm & 0xFFFFFFFF
    if (instruction.mnemonic == "xor" and operands[1].type == X86_OP_REG
            and operands[1].reg == X86_REG_ESI):
        return 0
    return known if instruction.mnemonic == "xor" else None


def read_enum(program: index.Program) -> dict[int, str]:
    """Return the numbers and names the user interface registers."""
    start = ENUM_FUNCTION - program.base
    code = program.image[start:function_end(ENUM_FUNCTION) - program.base + 1]
    machine = Cs(CS_ARCH_X86, CS_MODE_32)
    machine.detail = True
    names: dict[int, str] = {}
    pending = number = None
    for instruction in machine.disasm(code, ENUM_FUNCTION):
        operands = instruction.operands
        value = (operands[0].imm & 0xFFFFFFFF
                 if operands and operands[0].type == X86_OP_IMM else None)
        if (instruction.mnemonic == "push" and value is not None  # None: a slow search
                and value in TEXT_ADDRESSES):
            text = text_at(program, value)
            if text.startswith(f"{ENUM_PREFIX}e_"):
                pending = text.removeprefix(ENUM_PREFIX)
        elif instruction.mnemonic == "call" and value == ENUM_CALL:
            if pending is not None and number is not None:
                names.setdefault(number, pending)
            pending = number = None
        else:
            number = number_in_esi(instruction, number)
    return names


def read_objects(program: index.Program) -> dict[int, tuple[int, str]]:
    """Return the number and name of every stat object, by its address."""
    code = class_vtables.code_range()
    found: dict[int, tuple[int, str]] = {}
    for match in OBJECT.finditer(program.image, code.start - program.base,
                                 code.stop - program.base):
        name_at, after, place, number = (int.from_bytes(part, "little")
                                         for part in match.groups())
        if place != after - 8 or name_at not in TEXT_ADDRESSES:
            continue
        tail = program.image[match.end():match.end() + CALL_WITHIN]
        call = tail.find(b"\xe8")
        if call < 0:
            continue
        distance = int.from_bytes(tail[call + 1:call + 5], "little", signed=True)
        if program.base + match.end() + call + 5 + distance != OBJECT_CALL:
            continue
        name = text_at(program, name_at)
        if name.replace("_", "").isalnum():
            found.setdefault(place, (number, name))
    return found


def main() -> int:
    """Write the stat names and the labels."""
    parser = argparse.ArgumentParser(description="Extract stat numbers and names.")
    parser.add_argument("out", type=Path, metavar="OUT")
    options = parser.parse_args()
    names_file, labels_file = (options.out / name
                               for name in ("stat_names.json", "stat_labels.tsv"))
    if standing := [str(path) for path in (names_file, labels_file) if path.exists()]:
        parser.error(f"these files stand already: {standing}")
    program = index.Program()
    enum, objects = read_enum(program), read_objects(program)
    by_number: dict[int, str] = {}
    for number, name in objects.values():
        by_number.setdefault(number, f"e_{name}")
    agreeing = sum(by_number.get(number, "").lower() == name.lower()
                   for number, name in enum.items())
    names = enum | by_number
    labels = "# address\tnamespace\tname\tcomment\n" + "".join(
        f"{place:#x}\tStat\te_{name}\tStat object, id {number} ({number:#x}).\n"
        for place, (number, name) in sorted(objects.items()))
    options.out.mkdir(parents=True, exist_ok=True)
    for path, content in (
            (names_file, json.dumps({str(key): names[key] for key in sorted(names)},
                                    indent=1)), (labels_file, labels)):
        with path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    print(f"{len(objects)} stat objects with {len(by_number)} numbers; {len(enum)} in the "
          f"enum, {agreeing} of them with the same name; {len(names)} stats")
    print(f"written: {names_file}, {labels_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
