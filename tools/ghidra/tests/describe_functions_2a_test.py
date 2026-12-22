"""The [tool] cases ST388 to ST390, ST396 to ST398 and ST405 to ST409 (item 344).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\describe_functions_2a_test.py
        [--tool <file>] [--module <file>] [--scan <file>] [--no-ledger]

They are cases of describe_functions_2a.py. The expected results are those of next_batch
item344_expected_20261222.txt and item344_expected_2_20261222.txt (Fable's; the second holds
where they differ). A made-up record goes through the seam of the tool with the results the
module gives for the made-up functions of desc_source_component_test.py (the kind
"assert_source_component"); the scan runs on a made-up tree and on the tools folder; the
loader of the module runs with the module, with a copy one byte longer and with a copy beside
a stored byte-code file of other content; the tally, the metadata, the stops, the targets and
the relocation table run on made-up input, with an empty output folder that must stay empty.
"control" rows are opus-derived. The tool is loaded and its main function is not called: no
record of the program, no export.
Printed: "FAIL <case> <expected> | <got>" for a compared value, "ERROR <case>" for an
exception, then the totals. Written: Ledger\\describe_functions_2a_test_<UTC>.json, unless
--no-ledger. Exit code 0 when every case passes.
"""
import argparse
import collections
import datetime
import hashlib
import importlib
import importlib.util
import json
import py_compile
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve()
GHIDRA = HERE.parents[1]
sys.path[:0] = [str(HERE.parent), str(GHIDRA)]
import desc_source_component_test as units  # noqa: E402

BUILD = ["ghidra\\desc_source_component.py", "ghidra\\describe_functions_2a.py",
         *(f"ghidra\\tests\\{name}.py" for name in (
             "desc_source_component_test", "desc_source_component_mutants",
             "describe_functions_2a_test", "describe_functions_2a_mutants",
             "source_component_scan"))]
LATER = "ghidra\\tests\\source_component_validation.py"
READERS = ["ghidra\\describe_functions.py", "ghidra\\r137_credit.py",
           "ghidra\\r137_validation.py", "ghidra\\r137_verify.py"]
INDEX, GET = '["fa' + 'cts"]', 'get("fa' + 'cts"'
TREE = {"plan_x.py": 'kind = "assert_source_component"\n',
        "screen_y.py": f'name = "descriptions_"\nrows = record{INDEX}\n',
        "packet_z.py": f'name = "descriptions_"\nrows = record.{GET}, [])\n',
        "commit_w.py": 'head = "[Description' + ' Only]"\n',
        "clean_v.py": 'name = "descriptions_"\n'}
NAMES = ["UNRESOLVED_BOUNDARY", "WIDE_VALUE", "CALL_FORM", "OPERAND_FORM"]
LIMITS = [
    "The assert source-file component is withheld for a function to which a coverage hold of "
    "Section 2A applies (UNRESOLVED_BOUNDARY, WIDE_VALUE, CALL_FORM, OPERAND_FORM); such a "
    "function has no fact of the kind.",
    "The entry guard of the assert call form does not see an entry that is only computed "
    "while the program runs."]
OLD_LIMIT = "a held reading (r614, r615, r616, r618) applies"
PLAIN_IMPORT = ("import sys; sys.path.insert(0, sys.argv[1]); "
                "import desc_source_component as made; print(made.KIND)")
Step = collections.namedtuple("Step", "address size mnemonic op_str")


def record():
    """Return the made-up record R0, in the form the copy builds one."""
    return {"function": "0x401000", "signature": {"rets": [4], "this_at_entry": True},
            "instructions": 9, "roles": [{"role": "made-up role", "rule": "made-up rule"}],
            "lead": "strings", "summary": "made-up summary; refs 'n != 0'",
            "facts": [{"n": 1, "kind": "strings", "text": "made-up strings", "addresses": []},
                      {"n": 2, "kind": "structure", "text": "made-up structure",
                       "addresses": ["0x401000"]}],
            "unresolved": [{"item": "made-up item", "text": "made-up text"}]}


def load(path, name):
    """Load a file as a module under a name."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def results(module):
    """Return {case: the module's result} for the functions the seam cases use."""
    group, order, head = units.cases()[0]
    chosen = {name: group[name][0] for name in ("ST353", "ST375a", "ST377", "ST376b",
                                               "ST400d")}
    # the values N1 and A2 need the relocations of the other functions of the image
    image = units.Image(module, order, {name: one[0] for name, one in group.items()},
                        head=head)
    return {name: module.examine(module.Body(image.functions[name][0]), image.values,
                                 units.HANDLER, image.others(name)) for name in chosen}


def seam_cases(tool, given):
    """Yield (case, expected, got) of ST388 to ST390."""
    after = tool.add_component(record(), given["ST353"])
    kinds = [one["kind"] for one in after["facts"]]
    yield "ST388", ["strings", "structure", "assert_source_component"], kinds
    yield "ST388", [1, 2, 3], [one["n"] for one in after["facts"]]
    without = {**after, "facts": [one for one in after["facts"]
                                  if one["kind"] != "assert_source_component"]}
    yield "ST388", json.dumps(record()), json.dumps(without)
    for field in ("summary", "lead", "roles"):
        yield "ST389", json.dumps(record()[field]), json.dumps(after[field])
    for name in ("ST375a", "ST377", "ST376b"):
        same = tool.add_component(record(), given[name])
        yield "ST390", json.dumps(record()), json.dumps(same)


def made_run(tool):
    """Return the six made-up results of ST405, by function."""
    make = tool.SC.Result
    rows = [make("FACT", (), {}), make("NONE"), make("WITHHELD", ("CALL_FORM",)),
            make("WITHHELD", ("UNRESOLVED_BOUNDARY", "CALL_FORM")),
            make("WITHHELD", ("CALL_FORM",)), None]
    return {hex(0x401000 + 16 * place): one for place, one in enumerate(rows)}


def count_cases(tool):
    """Yield (case, expected, got) of ST405 and ST406."""
    entry = {"scope": 6, "eligible": 1, "determinate_no_fact": 1, "withheld": 3,
             "not_described": 1, "reasons": dict(zip(NAMES, (1, 0, 3, 0), strict=True)),
             "combinations": {"UNRESOLVED_BOUNDARY+CALL_FORM": 1}}
    yield "ST405", json.dumps(entry), json.dumps(tool.tally(made_run(tool)))
    meta = tool.component_metadata(made_run(tool))
    yield "ST406", LIMITS, meta["known_limits"][-2:]
    yield "ST406", False, OLD_LIMIT in " ".join(meta["known_limits"])
    yield "ST406", list(entry), list(meta["assert_source_component"])
    yield "ST406", NAMES, list(tool.withheld_functions(made_run(tool)))


def program(table):
    """Return a made-up 32-bit exe of one data section, its relocation table at an address."""
    data = bytearray(0x400)
    struct.pack_into("<I", data, 0x3c, 0x40)
    struct.pack_into("<HH", data, 0x46, 1, 0)
    struct.pack_into("<H", data, 0x54, 0xe0)
    struct.pack_into("<I", data, 0x40 + 24 + 28, 0x400000)
    struct.pack_into("<II", data, 0x40 + 24 + 96 + 40, table, 12)
    struct.pack_into("<III", data, 0x40 + 24 + 0xe0 + 12, 0x1000, 0x200, 0x200)
    struct.pack_into("<IIHH", data, 0x200, 0x1000, 12, 0x3020, 0)
    struct.pack_into("<I", data, 0x220, 0x401030)
    data[0x230:0x23b] = b"Unit1.cpp\0\0"
    return bytes(data)


def stopped(tool, call):
    """Return (the line of the stop, or "no stop"; the files written) of a call."""
    with tempfile.TemporaryDirectory() as folder:
        tool.OUT = folder
        try:
            call()
            line = "no stop"
        except SystemExit as stop:
            line = str(stop)
        return line, [one.name for one in Path(folder).iterdir()]


def stop_cases(tool, given):
    """Yield (case, expected, got) of ST407 to ST409."""
    line, files = stopped(tool, lambda: tool.take_result("0x401230", given["ST400d"]))
    yield "ST407", [True, True, []], [line.startswith("[STOP]"), "0x401230" in line, files]
    whole = {0x401000: [(0x401000, 0x401004)], 0x401100: [(0x401100, 0x401101)]}
    ins = {0x401000: [Step(0x401000, 5, "call", "0x401100")],
           0x401100: [Step(0x401100, 2, "jne", "0x401180")]}
    bodies = {**whole, 0x401200: [(0x401200, 0x401204)]}
    line, files = stopped(tool, lambda: tool.make_targets(bodies, lambda f: ins.get(f, [])))
    yield "ST408", [True, True, []], [line.startswith("[STOP]"), "0x401200" in line, files]
    yield "ST408", [0x401100, 0x401180], sorted(tool.make_targets(whole, ins.get))
    line, files = stopped(tool, lambda: tool.read_values(program(0x9000)))
    yield "ST409", [True, True, []], [line.startswith("[STOP]"), "relocation table" in line,
                                      files]
    values = tool.read_values(program(0x1000))
    yield "control", [[0x401030, "Unit1.cpp"]], [
        [first, value.decode("ascii")] for first, value in values.strings.items()]


def scan_cases(scan):
    """Yield (case, expected, got) of ST396 and ST397."""
    with tempfile.TemporaryDirectory() as folder:
        for name, text in TREE.items():
            Path(folder, name).write_text(text, encoding="utf-8")
        found = scan.scan(folder)
    yield "ST396i", {"KIND": ["plan_x.py"], "READS": ["packet_z.py", "screen_y.py"],
                     "PLATE": ["commit_w.py"]}, found
    tools = GHIDRA.parent
    found = scan.scan(tools)
    build = [*BUILD, *([LATER] if (tools / LATER).exists() else [])]
    yield "ST396ii", sorted(build), found["KIND"]
    yield "ST396ii", READERS, [one for one in found["READS"] if one not in build]
    yield "ST396ii", [], [one for one in {*found["KIND"], *found["READS"]} - set(build)
                          if any(word in one for word in ("plan_", "commit_", "screen",
                                                          "packet"))]
    yield "ST397", [], found["PLATE"]


def hash_cases(tool):
    """Yield (case, expected, got) of ST398."""
    kind = "assert_source_component"
    yield "ST398a", kind, tool.load_component(tool.COMPONENT_MODULE).KIND
    data = Path(tool.COMPONENT_MODULE).read_bytes()
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder, Path(tool.COMPONENT_MODULE).name)
        copy.write_bytes(data + b"\n")
        line, files = stopped(tool, lambda: tool.load_component(str(copy)))
        yield "ST398b", [True, True, []], [line.startswith("[STOP]"), copy.name in line, files]
        yield "ST398b", [copy.name], [one.name for one in Path(folder).iterdir()]
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder, Path(tool.COMPONENT_MODULE).name)
        copy.write_bytes(data.replace(f'"{kind}"'.encode(), b'"changed"'))
        py_compile.compile(str(copy), doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        copy.write_bytes(data)
        control = subprocess.run([sys.executable, "-I", "-B", "-c", PLAIN_IMPORT, folder],
                                 capture_output=True, text=True, timeout=60, check=False)
        yield "ST398c", "changed", control.stdout.strip()
        yield "ST398c", kind, tool.load_component(str(copy)).KIND

def main():
    """Load the files, run the cases, print and write."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--tool", default=str(GHIDRA / "describe_functions_2a.py"))
    parser.add_argument("--module", default=str(GHIDRA / "desc_source_component.py"))
    parser.add_argument("--scan", default=str(HERE.with_name("source_component_scan.py")))
    parser.add_argument("--no-ledger", action="store_true")
    given = parser.parse_args()
    sys.dont_write_bytecode = True
    tool = load(given.tool, "tool_under_test")
    made = results(load(given.module, "module_under_test"))
    rows, errors = [], []
    for name, cases in (("seam", seam_cases(tool, made)), ("count", count_cases(tool)),
                        ("stop", stop_cases(tool, made)),
                        ("scan", scan_cases(load(given.scan, "scan_under_test"))),
                        ("hash", hash_cases(tool))):
        try:
            rows += [(case, wanted == got, wanted, got) for case, wanted, got in cases]
        except Exception as error:  # noqa: BLE001 - a mutant may raise anything
            errors.append((name, repr(error)))
    for name, passed, wanted, got in rows:
        if not passed:
            print(f"FAIL {name} {json.dumps(wanted)} | {json.dumps(got)}")
    for name, error in errors:
        print(f"ERROR {name} {error}")
    good = sum(passed for _, passed, _, _ in rows)
    print(f"{good} of {len(rows)} compared values pass, cases "
          f"{len({name for name, *_ in rows})}, {len(errors)} errors")
    if not given.no_ledger:
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
        path = Path(r"C:\TSW_Analysis\Ledger") / f"describe_functions_2a_test_{stamp}.json"
        hashes = {Path(one).name: hashlib.sha256(Path(one).read_bytes()).hexdigest()
                  for one in (given.tool, given.module, given.scan, HERE)}
        with path.open("x", encoding="utf-8") as handle:
            json.dump({"sha256": hashes, "rows": rows, "errors": errors}, handle, indent=1)
        print(f"{path} {hashlib.sha256(path.read_bytes()).hexdigest()[:8]}")
    return 0 if good == len(rows) and not errors else 1


if __name__ == "__main__":
    sys.exit(main())
