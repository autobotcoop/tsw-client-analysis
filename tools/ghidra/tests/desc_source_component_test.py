"""The [unit] cases ST353 to ST387, ST394, ST395 and ST399 to ST404 (item 344).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\desc_source_component_test.py
        [--module <file>] [--no-ledger]

They are cases of desc_source_component.py. The expected results are those of next_batch
item344_expected_20261222.txt and item344_expected_2_20261222.txt (Fable's; the second holds
where they differ); this script puts them into data and must match them, never the other way
round. The fixtures are made-up bytes assembled here and decoded with capstone; nothing of
the program is read. The targets of the other functions are handed over and empty unless a
case says otherwise.
A row of an expected fact is (role, number of the reference in the function, value): the
references to data values other than E0 are counted from 0 in the order of the blocks.
Printed: "FAIL <case> <expected> | <got>" for a compared value, "ERROR <case>" for an
exception, then the totals. Written: Ledger\\desc_source_component_test_<UTC>.json, unless
--no-ledger. Exit code 0 when every case passes.
"""
import argparse
import collections
import datetime
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve()
CODE, DATA, HANDLER, OTHER = 0x401000, 0x500000, 0x400100, 0x400200
VALUES = {
    "E0": b"n != 0", "A1": b"src\\alpha\\Unit1.cpp", "A2": b"src/beta/UNIT1.CPP",
    "A3": b"Unit1.cpp", "B1": b"src\\alpha\\Unit2.cc", "B2": b"src\\alpha\\Unit3.cxx",
    "B3": b"src\\alpha\\Unit4.c", "B5": b"src\\alpha\\Unit6.cPp", "H1": b"inc\\Head1.h",
    "H2": b"inc\\Head2.hpp", "H3": b"inc\\Head3.hxx", "H4": b"inc\\Head4.inl",
    "H5": b"inc\\Unit9.H", "T1": b"src\\alpha\\Unit1.cpp(41)", "T2": b"src\\alpha\\Unit1.cpp2",
    "T3": b"src\\alpha\\Unit1.cpp_", "T4": b"src\\alpha\\Unit1.cppx",
    "M1": b"src\\alpha\\Unit1.cpp;src\\alpha\\Unit1.cpp",
    "M2": b"src\\alpha\\Unit1.h\\Unit1.cpp",
    "M3": b"src\\alpha\\Unit1.cpp.h", "N1": b"src\\gamma\\Other9.cpp",
    "W1": "src\\gamma\\Other9.cpp".encode("utf-16-le") + b"\0", "P1": b"Unit7.cpp",
    "R1": b"Unit8.cpp", "R2": b"Unit10.cpp", "S1": b"src\\alpha\\Unit11.cpp",
    "P2": b"Unit13.cpp", "P3": b"Unit14.cpp;tail", "P4": b"plain text",
    "S2": b"src\\alpha\\Unit15.cpp", "Z1": b"Unit12.cpp"}
BEFORE = {"P1": b"ABCD", "R1": b"\x01", "R2": b"\xff", "P2": b"WXYZ", "P4": b"\x01"}
TAIL = VALUES["P3"].index(b"tail")
# relocated cells: (value, bytes into it), or (function, number of its instruction)
CELLS = {"Q1": [("N1", 0)], "Q2": [("P2", 0)], "Q3": [("P3", TAIL)]}
CODE_CELLS = {"J1": [("ST401a", 0), ("ST401a", 9)], "J2": [("ST401b", 0), ("ST401b", 5)],
              "Q5": [("ST400b", 6)], "Q6": [("ST400c", 2)]}
# what is handed over as the targets of the other functions: instruction numbers, or None
HANDED = {"ST400a": (3,), "ST400c": (2,), "ST400d": None, "ST400e": None}


def reference(value, *, how="mov", at=0, fixed=True):
    """Return the block that refers to a value: mov, cell (through memory) or lea."""
    return [(how, value, at, fixed)]


def assertion(value, *, at=0, between=(), call="call", fixed=True):
    """Return the block ASSERT(value), with blocks between the path push and the next push."""
    return [("push1",), ("line",), ("push", value, at, fixed), *between,
            ("push", "E0", 0, True), (call,), ("clean",)]


def guarded(place, *, how="jz"):
    """Return GUARDED(L), L the instruction of that number in the block ASSERT(A1)."""
    block = assertion("A1")
    return [("test",), (how, "L"), ("nop",), *block[:place], ("label", "L"), *block[place:]]


def assemble(ops, address, places):
    """Return (bytes, relocated cells, addresses of the references) of a function."""
    sizes = {"push1": 2, "line": 5, "push": 5, "mov": 5, "lea": 6, "cell": 5, "call": 5,
             "other": 5, "jmph": 5, "clean": 3, "jmp": 2, "nop": 1, "label": 0, "esi": 1,
             "copy": 2, "load": 5, "in": 3, "out": 2, "test": 2, "jz": 2, "callin": 5,
             "table": 7, "jreg": 2, "creg": 2, "odd": 5}
    steps, here, labels = [("in",), *ops, ("out",)], address, {}
    for op in steps:
        if op[0] == "label":
            labels[op[1]] = here
        here += sizes[op[0]]
    plain = {"push1": b"\x6a\x01", "line": b"\x68\x64\0\0\0", "clean": b"\x83\xc4\x10",
             "nop": b"\x90", "esi": b"\x56", "copy": b"\x8b\xce", "in": b"\x55\x8b\xec",
             "out": b"\x5d\xc3", "label": b"", "test": b"\x85\xc0", "jreg": b"\xff\xe0",
             "creg": b"\xff\xd0", "odd": b"\x68\x78\x56\x34\x12"}
    codes = {"push": b"\x68", "mov": b"\xb8", "lea": b"\x8d\x83", "cell": b"\xa1",
             "load": b"\xbe", "table": b"\xff\x24\x85"}
    data, cells, sites = b"", {}, []
    for op in steps:
        here = address + len(data)
        if op[0] in plain:
            data += plain[op[0]]
        elif op[0] in codes:
            target = places[op[1]] + op[2]
            if op[3]:
                cells[here + len(codes[op[0]])] = target
            if op[1] != "E0":
                sites.append(here)
            data += codes[op[0]] + struct.pack("<I", target)
        elif op[0] in ("jmp", "jz"):
            data += (b"\xeb" if op[0] == "jmp" else b"\x74") + struct.pack(
                "<b", labels[op[1]] - here - 2)
        elif op[0] == "callin":
            data += b"\xe8" + struct.pack("<i", labels[op[1]] - here - 5)
        else:
            goal = OTHER if op[0] == "other" else HANDLER
            data += (b"\xe9" if op[0] == "jmph" else b"\xe8") + struct.pack(
                "<i", goal - here - 5)
    return data, cells, sites


class Image:
    """One made-up program: its values in the data section, its functions in the code."""

    def __init__(self, module, order, functions, *, head=b"\0"):
        """Lay the values out in the order given, assemble the functions, find the values."""
        data, self.places, relocated = bytearray(head), {}, {}
        held = {**CELLS, **CODE_CELLS}
        for name in order:
            data += BEFORE.get(name, b"")
            self.places[name] = DATA + len(data)
            data += bytes(4 * len(held[name])) if name in held else VALUES[name] + b"\0"
            data += b"\0" * (4 - len(data) % 4)
        code, self.functions = b"", {}
        decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        for name, ops in functions.items():
            body, cells, sites = assemble(ops, CODE + len(code), self.places)
            relocated.update(cells)
            ins = list(decoder.disasm(body, CODE + len(code)))
            if sum(one.size for one in ins) != len(body):
                raise SystemExit(f"{name}: the fixture does not decode")
            self.functions[name] = (ins, sites)
            code += body + b"\xcc" * 4
        for name in set(order) & set(held):
            for number, (goal, at) in enumerate(held[name]):
                cell = self.places[name] + 4 * number
                relocated[cell] = (self.functions[goal][0][at].address if name in CODE_CELLS
                                   else self.places[goal] + at)
                struct.pack_into("<I", data, cell - DATA, relocated[cell])
        self.values = module.find_values(
            [(CODE, code, True), (DATA, bytes(data), False)], relocated)

    def others(self, name):
        """Return the targets handed over for a function: a set, or None."""
        given = HANDED.get(name, ())
        return None if given is None else {self.functions[name][0][at].address for at in given}


def cases():
    """Return the functions of the three images and what each case expects of them."""
    jump_in = [("push1",), ("line",), ("push", "A1", 0, True), ("jmp", "L"), ("nop",),
               ("label", "L"), ("push", "E0", 0, True), ("call",)]
    jump_past = [("push1",), ("line",), ("push", "A2", 0, True), ("jmp", "L"), ("push1",),
                 ("line",), ("push", "A1", 0, True), ("label", "L"), ("push", "E0", 0, True),
                 ("call",), ("clean",)]
    register = [("push1",), ("line",), ("esi",), ("push", "E0", 0, True), ("call",)]
    one, carry = assertion, reference
    path, more = "ASSERT_PATH", "OTHER_CARRIED_PATH"
    call, bound = ("WITHHELD", "CALL_FORM"), ("WITHHELD", "UNRESOLVED_BOUNDARY")
    operand, two = ("WITHHELD", "OPERAND_FORM"), (*bound, "CALL_FORM")
    only = ("FACT", "Unit1.cpp", [(path, 0, "A1")])
    none, both = ("NONE",), ("FACT", "Unit1.cpp", [(path, 0, "A1"), (path, 1, "A2")])
    first = {
        "ST353": (one("A1"), only),
        "ST354": (one("B1"), ("FACT", "Unit2.cc", [(path, 0, "B1")])),
        "ST355": (one("B2"), ("FACT", "Unit3.cxx", [(path, 0, "B2")])),
        "ST356": (one("B3"), ("FACT", "Unit4.c", [(path, 0, "B3")])),
        "ST357a": (one("H1"), none), "ST357b": (one("H2"), none),
        "ST357c": (one("H3"), none), "ST357d": (one("H4"), none),
        "ST358": (one("A1") + one("H1") + carry("H2"), only),
        "ST359": (one("B5"), ("FACT", "Unit6.cPp", [(path, 0, "B5")])),
        "ST360": (one("A1") + one("A2"), both), "ST362": (one("H5"), none),
        "ST363": (one("T1"), none),
        "ST364": (one("A1") + one("T1"),
                  ("FACT", "Unit1.cpp", [(path, 0, "A1"), (more, 1, "T1")])),
        "ST365a": (one("A1") + carry("T2"), only), "ST365b": (one("A1") + carry("T3"), only),
        "ST365c": (one("A1") + carry("T4"), only), "ST366": (one("N1") + one("T1"), none),
        "ST367a": (one("M1"), none), "ST367b": (one("A1") + carry("M1"), none),
        "ST368a": (one("A1") + carry("M2"), none), "ST368b": (one("A1") + carry("M3"), none),
        "ST369a": (one("A3"), ("FACT", "Unit1.cpp", [(path, 0, "A3")])),
        "ST369b": (one("A1") + one("A3"),
                   ("FACT", "Unit1.cpp", [(path, 0, "A1"), (path, 1, "A3")])),
        "ST370": (one("A1") + carry("A2"),
                  ("FACT", "Unit1.cpp", [(path, 0, "A1"), (more, 1, "A2")])),
        "ST371": (one("A1") + carry("A1"),
                  ("FACT", "Unit1.cpp", [(path, 0, "A1"), (more, 1, "A1")])),
        "ST372": (carry("A1"), none),
        "ST373": (one("A1") + one("A1"),
                  ("FACT", "Unit1.cpp", [(path, 0, "A1"), (path, 1, "A1")])),
        "ST374a": (one("A1") + carry("A2", at=4),
                   ("FACT", "Unit1.cpp", [(path, 0, "A1"), (more, 1, "A2")])),
        "ST374b": (one("A1", at=4), call), "ST375a": (one("A1") + one("N1"), none),
        "ST375b": (one("A1") + carry("N1"), none), "ST376a": (one("A1"), only),
        "ST376b": ([], none), "ST376c": (one("A1") + carry("Q1", how="cell"), only),
        "ST377": (one("A1", between=[("copy",)]), call),
        "ST378": (jump_in, call), "ST379": (jump_past, call),
        "ST380a": (register, call),
        "ST380b": (carry("A1", how="load") + register, call),
        "ST381a": (carry("A1") + one("A1", call="jmph")[:-1], none),
        "ST381b": (one("A1", call="other"), none), "ST381c": (one("E0") + carry("A1"), none),
        "ST382a": (one("P1"), two),
        "ST382b": (one("A1") + carry("P1"), bound),
        "ST383": (one("A1") + carry("W1"), ("WITHHELD", "WIDE_VALUE")),
        "ST384a": (one("A1") + carry("N1", fixed=False), operand),
        "ST384b": (one("A1") + carry("N1", how="lea"), operand),
        "ST385": (one("A1") + carry("H1", fixed=False), only),
        "ST394a": (one("R1"), two),
        "ST394b": (one("A1") + carry("R1"), bound),
        "ST394c": (one("R2"), two),
        "ST395b": (one("A1") + carry("S1", at=4), bound),
        "ST399a": (guarded(0), only), "ST399b": (guarded(1), call),
        "ST399c": (guarded(2), call), "ST399d": (guarded(4), call),
        "ST399e": (guarded(1, how="callin"), call),
        "ST400a": (one("A1"), call), "ST400b": (one("A1"), call), "ST400c": (one("A1"), only),
        "ST400d": (one("A1"), ("FAILED",)), "ST400e": (carry("A1"), none),
        "ST401a": (carry("J1", how="table") + one("A1"), call),
        "ST401b": (carry("J2", how="table") + one("A1"), call),
        "ST401c": ([("jreg",), *one("A1")], call), "ST401d": ([("creg",), *one("A1")], only),
        "ST401e": ([("jreg",), *carry("A1")], none), "ST402a": (one("Q1"), call),
        "ST402b": ([("odd",) if op[:2] == ("push", "A1") else op for op in one("A1")], call),
        "ST402c": (one("A1", fixed=False), (*call, "OPERAND_FORM")),
        "ST403a": (one("A1") + carry("P2", at=-4, fixed=False), bound),
        "ST403b": (one("A1") + carry("P3", fixed=False), bound),
        "ST403c": (one("A1") + carry("P3", at=TAIL), bound),
        "ST403d": (one("A1") + carry("P4"), only),
        "ST403e": (one("A1") + carry("S2", fixed=False), bound),
        "ST404a": (one("A1", between=[("copy",)]) + carry("R1"), two),
        "ST404b": (one("R1"), two)}
    second = {"ST361": (one("A1") + one("A2"), (
        "FACT", "UNIT1.CPP", [(path, 0, "A1"), (path, 1, "A2")]))}
    third = {"ST395a": (one("Z1"), ("FACT", "Unit12.cpp", [(path, 0, "Z1")]))}
    order = [*(one for one in VALUES if one != "Z1"), *CELLS]
    turned = ["E0", "A2", "A1", *order[3:]]
    return [(first, [*order, *CODE_CELLS], b"\0"), (second, turned, b"\0"),
            (third, ["Z1", "E0"], b"")]


def wanted_fact(image, name, wanted):
    """Return the fact an expected FACT means, by the form of PART B 7."""
    sites, places = image.functions[name][1], image.places
    rows = [{"role": role, "instruction": hex(sites[at]), "string_address": hex(places[value]),
             "string": VALUES[value].decode("ascii")} for role, at, value in wanted[2]]
    numbers = {sites[at] for _, at, _ in wanted[2]} | {places[one] for _, _, one in wanted[2]}
    return {"kind": "assert_source_component",
            "text": "calls the assert handler with a path whose source-file component is "
                    + wanted[1],
            "component": wanted[1], "support": rows,
            "addresses": [hex(one) for one in sorted(numbers)]}


def form_faults(fact, calls):
    """Return what of ST386 a fact breaks: fields, text, folder, order, addresses."""
    rows = fact["support"]
    places = [int(one, 16) for one in fact["addresses"]]
    held = {int(one[key], 16) for one in rows for key in ("instruction", "string_address")}
    order = [int(one["instruction"], 16) for one in rows]
    checks = {
        "fields": set(fact) == {"kind", "text", "component", "support", "addresses"}
        and all(set(one) == {"role", "instruction", "string_address", "string"}
                for one in rows),
        "text": fact["text"] == ("calls the assert handler with a path whose source-file "
                                 "component is " + fact["component"]),
        "folder": not set("/\\") & set(fact["component"]), "row order": order == sorted(order),
        "addresses": places == sorted(held), "no call": not set(places) & calls}
    return [name for name, passed in checks.items() if not passed]


def run(module):
    """Run every case; return [(case, passed, expected, got)] and the exceptions."""
    rows, errors, faults, spare = [], [], collections.defaultdict(list), []
    for group, order, head in cases():
        image = Image(module, order, {name: one[0] for name, one in group.items()}, head=head)
        texts = {"ST376a": (VALUES["N1"].decode(),), "ST376b": (VALUES["A1"].decode(),)}
        for name, (_, wanted) in group.items():
            ins = image.functions[name][0]
            try:
                got = module.examine(module.Body(ins, texts.get(name, ())), image.values,
                                     HANDLER, image.others(name))
            except Exception as error:  # noqa: BLE001 - a mutant may raise anything
                errors.append((name, repr(error)))
                continue
            if wanted[0] == "FACT":
                expected = ["FACT", [], wanted_fact(image, name, wanted)]
                calls = {one.address for one in ins if one.mnemonic == "call"}
                if got.state != "FACT":
                    faults["ST386"].append(f"{name}: no fact")
                elif bad := form_faults(got.fact, calls):
                    faults["ST386"].append(f"{name}: {', '.join(bad)}")
            else:
                expected = [wanted[0], list(wanted[1:]), None]
                spare.append(name)
                if got.fact is not None or list(got.holds) != expected[1]:
                    faults["ST387"].append(f"{name}: {list(got.holds)}")
            rows.append((name, list(got) == [expected[0], tuple(expected[1]), expected[2]],
                         expected, [got.state, list(got.holds), got.fact]))
    rows += [(name, not faults[name], [], faults[name]) for name in ("ST386", "ST387")]
    return rows, errors


def main():
    """Load the module, run the cases, print and write."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", default=str(HERE.parents[1] / "desc_source_component.py"))
    parser.add_argument("--no-ledger", action="store_true")
    given = parser.parse_args()
    spec = importlib.util.spec_from_file_location("source_component", given.module)
    module = importlib.util.module_from_spec(spec)
    sys.modules["source_component"] = module
    spec.loader.exec_module(module)
    rows, errors = run(module)
    for name, passed, expected, got in rows:
        if not passed:
            print(f"FAIL {name} {json.dumps(expected)} | {json.dumps(got)}")
    for name, error in errors:
        print(f"ERROR {name} {error}")
    good = sum(passed for _, passed, _, _ in rows)
    print(f"{good} of {len(rows) + len(errors)} pass, {len(errors)} errors")
    if not given.no_ledger:
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
        path = Path(r"C:\TSW_Analysis\Ledger") / f"desc_source_component_test_{stamp}.json"
        hashes = {name: hashlib.sha256(Path(one).read_bytes()).hexdigest()
                  for name, one in (("module", given.module), ("test", HERE))}
        with path.open("x", encoding="utf-8") as handle:
            json.dump({"sha256": hashes, "rows": rows, "errors": errors}, handle, indent=1)
        print(f"{path} {hashlib.sha256(path.read_bytes()).hexdigest()[:8]}")
    return 0 if good == len(rows) and not errors else 1


if __name__ == "__main__":
    sys.exit(main())
