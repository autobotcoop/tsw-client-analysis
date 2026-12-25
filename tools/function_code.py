"""Print the instructions of game client functions and the functions they call. READ_ONLY.

Takes the place of next_batch/dis.py. Does not load rtti_names.py or sop_gates.py and reads
no vtable: a call through a register or memory is printed as it stands and not followed.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Inputs: game_src/TheSecretWorldDX11.exe (hash checked), decomp_raw/decompile-index.json for
the address ranges of each function, the *_log_*_COMMIT.json files of the Ledger for the
formal names, register_args.tsv, the register screen (HISTORY.md line 2720), for the registers a
function takes arguments in: a screen, no proof, "unsure" where its callers do not bear it out.
Writes no file; the output holds code of the game and stays local.

Usage: python -I function_code.py ADDRESS [ADDRESS ...]
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

import capstone
import pefile

PROJECT = Path(__file__).resolve().parent.parent
LEDGER = PROJECT.parent / "Ledger"
PROGRAM = PROJECT / "game_src" / "TheSecretWorldDX11.exe"
PROGRAM_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
INDEX = PROJECT / "decomp_raw" / "decompile-index.json"
REGISTERS = PROJECT / "tools" / "register_args.tsv"
LOG_NAME = re.compile(r"_log_(\d{8}T\d{6}Z)_COMMIT\.json$")
REMOVING_LOGS = ("library_quarantine_log_", "fold_quarantine_log_")
RESET_LOGS = ("override_reset_log_", "name_removal_log_", "library_withdrawal_log_")


class Instruction(NamedTuple):
    """One decoded instruction."""

    address: int
    mnemonic: str
    operands: str


class Program:
    """The program image with the recorded ranges of its functions."""

    def __init__(self, program: Path = PROGRAM, index: Path = INDEX) -> None:
        """Read the program and the index; raise ValueError for another program."""
        data = program.read_bytes()
        if hashlib.sha256(data).hexdigest() != PROGRAM_SHA256:
            raise ValueError(f"{program.name} is not the program this project describes")
        with pefile.PE(data=data, fast_load=True) as portable:
            self.base = portable.OPTIONAL_HEADER.ImageBase
            self.image = bytes(portable.get_memory_mapped_image())
        functions = json.loads(index.read_text(encoding="utf-8-sig"))["functions"]
        self.ranges = {
            int(function["address"], 16): [
                (int(part["start"], 16), int(part["end"], 16))
                for part in function["body"]["ranges"]]
            for function in functions if (function.get("body") or {}).get("ranges")}
        self.decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    def instructions(self, address: int) -> list[Instruction]:
        """Return a function's instructions; raise ValueError if a range is not all code."""
        if address not in self.ranges:
            raise ValueError(f"{address:#x}: no function with recorded ranges")
        found = []
        for start, end in self.ranges[address]:
            code = self.image[start - self.base:end - self.base + 1]
            decoded = list(self.decoder.disasm_lite(code, start))
            size = sum(length for _, length, _, _ in decoded)
            if size != end - start + 1:
                raise ValueError(f"{address:#x}: {size} of {end - start + 1} bytes decoded "
                                 f"in the range at {start:#x}")
            found += [Instruction(where, mnemonic, operands)
                      for where, _, mnemonic, operands in decoded]
        return found


def formal_names(ledger: Path = LEDGER) -> dict[int, str]:
    """Return the committed names: the COMMIT logs applied in the order of their time."""
    logs = [(match.group(1), path) for path in ledger.glob("*_log_*_COMMIT.json")
            if (match := LOG_NAME.search(path.name))]
    names: dict[int, str] = {}
    for _, path in sorted(logs, key=lambda item: (item[0], str(item[1]))):
        for entry in json.loads(path.read_text(encoding="utf-8")).get("entries", []):
            if not entry.get("function_entry"):
                continue
            address = int(entry["function_entry"], 16)
            outcome = str(entry.get("result", "")).upper()
            if outcome == "PROMOTED":
                names[address] = entry.get("proposed_name") or entry["name"]
            elif ((outcome == "QUARANTINED" and path.name.startswith(REMOVING_LOGS))
                    or (outcome == "RESET" and path.name.startswith(RESET_LOGS))):
                names.pop(address, None)
    return names


def argument_registers(table: Path = REGISTERS) -> dict[int, str]:
    """Return per function the text on its argument registers; empty without the table."""
    if not table.is_file():
        return {}
    found = {}
    with table.open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            text = row["registers"]
            if row["ecx?"]:
                text += "; ecx is pushed, perhaps only to make room"
            if row["places lost"] != "0":
                text += (f"; unsure, not set at {row['places lost']} of "
                         f"{row['call places']} call places")
            elif row["call places"] == "0" and re.search("eax|ebx|esi|edi", row["registers"]):
                text += "; unsure, no direct call"
            found[int(row["address"], 16)] = text
    return found


def direct_callees(instructions: Iterable[Instruction]) -> list[int]:
    """Return the targets of the calls that name an address, sorted, each once."""
    return sorted({int(item.operands, 16) for item in instructions
                   if item.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", item.operands)})


def listing(program: Program, names: dict[int, str], registers: dict[int, str],
            address: int) -> str:
    """Return the text for one function."""
    instructions = program.instructions(address)
    lines = [f"{'=' * 30} {address:#x} {names.get(address) or '(no formal name)'} "
             f"{len(instructions)} instructions",
             f"argument registers (screen): {registers.get(address, 'not known')}"]
    lines += [f"{item.address:08x}  {item.mnemonic:6} {item.operands}"
              for item in instructions]
    callees = ", ".join(f"{target:#x} {names.get(target) or '-'}"
                        for target in direct_callees(instructions))
    lines.append(f"callees: {callees or 'none'}")
    return "\n".join(lines)


def main() -> int:
    """Print every function asked for."""
    parser = argparse.ArgumentParser(description="Print the instructions of functions.")
    parser.add_argument("address", nargs="+", type=lambda text: int(text, 16))
    options = parser.parse_args()
    program, names, registers = Program(), formal_names(), argument_registers()
    for address in options.address:
        print(listing(program, names, registers, address))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
