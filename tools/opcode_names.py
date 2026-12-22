"""Extract the PassBlob classes and the names that fit a PassBlob opcode from the client.

Takes the place of passblob_classes.py for new work; that file stays unchanged. Its two
comparisons (--ref, --observed) are not carried over.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Inputs: TheSecretWorldDX11.exe, strings_index.json, decomp_raw/functions/*.c.
The base constructor of n3InfoItem (0x52acb0) takes the class name; the opcode is the hash
h = h*31 + (signed char)c of it. Two files are written to OUT, a standing one is an error:
  passblob_classes.json  every class whose constructor passes its name as a literal
  passblob_names.json    per opcode every identifier of the client with that hash, its source
                         rtti, literal (strings_index.json) or raw (between two zero bytes);
                         RTTI names first, then names with IIR
A name in the second file only fits the hash: two names can have the same one.
The opcodes are written in rising order; the old tool's order changed with every run.

Usage: python -I opcode_names.py OUT
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent))

import passblob_class_index as index

STRINGS = index.PROJECT / "strings_index.json"
CONSTRUCTOR = re.compile(r'FUN_0052acb0\("([^"]+)"\)')
VFTABLE = re.compile(r"(\w+)::vftable")
VFTABLE_WITHIN = 200
IDENTIFIER = re.compile(r"[A-Za-z_]\w{2,80}")
RTTI_NAME = re.compile(rb"\.\?A[VU]([A-Za-z_]\w{1,120}?)@")
RAW_NAME = re.compile(rb"\x00([A-Za-z_]\w{3,80})\x00")


def read_classes(strings: dict[str, list[str]], rtti: set[str]) -> dict[str, dict]:
    """Return the classes whose constructor gives its name to the base constructor."""
    functions = {function for text, users in strings.items()
                 if re.fullmatch(r"\w+", text) for function in users}
    classes: dict[str, dict] = {}
    for function in sorted(functions):
        code = (index.FUNCTIONS / f"{function}.c").read_text(encoding="utf-8")
        for match in CONSTRUCTOR.finditer(code):
            name = match[1]
            table = VFTABLE.search(code, match.end(), match.end() + VFTABLE_WITHIN)
            classes.setdefault(name, {
                "opcode": f"{index.opcode_of(name):#010x}", "ctor": function,
                "cpp_vftable": table[1] if table else None, "rtti": name in rtti})
    return classes


def names_by_opcode(literals: set[str], rtti: set[str],
                    raw: set[str]) -> dict[str, list[dict[str, str]]]:
    """Return the identifiers of every opcode with their source, the best first."""
    found = defaultdict(list)
    for name in literals | rtti | raw:
        source = "rtti" if name in rtti else "literal" if name in literals else "raw"
        found[index.opcode_of(name)].append({"name": name, "source": source})
    return {f"{opcode:#010x}": sorted(names, key=lambda item: (
        item["source"] != "rtti", "IIR" not in item["name"], item["name"]))
        for opcode, names in sorted(found.items())}


def main() -> int:
    """Write both files."""
    parser = argparse.ArgumentParser(description="Extract PassBlob classes and names.")
    parser.add_argument("out", type=Path, metavar="OUT")
    options = parser.parse_args()
    classes_file, names_file = (options.out / name for name in (
        "passblob_classes.json", "passblob_names.json"))
    if standing := [str(path) for path in (classes_file, names_file) if path.exists()]:
        parser.error(f"these files stand already: {standing}")
    strings = json.loads(STRINGS.read_text(encoding="utf-8-sig"))["strings"]
    image = index.Program().image
    rtti = {name.decode() for name in RTTI_NAME.findall(image)}
    raw = {name.decode() for name in RAW_NAME.findall(image)}
    classes = read_classes(strings, rtti)
    names = names_by_opcode({text for text in strings if IDENTIFIER.fullmatch(text)},
                            rtti, raw)
    options.out.mkdir(parents=True, exist_ok=True)
    for path, content in (
            (classes_file, json.dumps({
                "hash": "h = h*31 + (signed char)c, from 0x52acb0 (n3InfoItem ctor)",
                "classes": classes}, indent=1)),
            (names_file, json.dumps({"hash": "h = h*31 + (signed char)c",
                                     "names": names}))):
        with path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    shared = sum(len(found) > 1 for found in names.values())
    print(f"{len(classes)} classes; {len(names)} opcodes with a name, {shared} of them with "
          f"more than one")
    print(f"written: {classes_file}, {names_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
