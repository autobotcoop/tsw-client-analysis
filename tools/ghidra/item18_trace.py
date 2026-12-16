# @runtime PyGhidra
"""READ_ONLY (opus-derived; OPEN_ITEMS item 18, HISTORY.md line 932): where do the three functions 0xb91c80, 0xb91d50,
0xb91e20 come from? Each project is opened read-only; nothing is written to any project. Backups are checked on a COPY
made beforehand (lock files excluded), never in place.

Per project (argument LABEL=PROJECT_DIR, project name TSW):
  function_count, as_names_created_present (how many of the 120 as_names-created functions of next_batch\\gap105.json
  are functions there; the list is rebuilt from gap105.json's inputs: the unexplained 123 minus the three)
  per address: function (entry, body size, source, thunk, name), instruction at the address, label count,
               references to the address (count by reference type, with the from-addresses and the function holding each)
With --pointers (live project only): every 4-byte little-endian occurrence of each address in initialized memory
(block name and address), and the functions just before and after each of the three.
Writes facts only (addresses, counts, sources, types, names Ghidra gives); no code, no strings.
  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\item18_trace.py --out OUT.json [--pointers live] LABEL=DIR ...
"""
import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S  # noqa: E402

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
TARGETS = ["0xb91c80", "0xb91d50", "0xb91e20"]
GAP105 = r"C:\TSW_Analysis\next_batch\gap105.json"


def as_names_created():
    """The 120 unexplained functions that are as_names.tsv rows: gap105.json keeps only the 3 others by address, so
    the 120 are rebuilt with next_batch\\gap105.py's own rule (its lines 23-33): function list minus the first index's
    entries with a body minus the CREATED entries of the two logs, minus the three. Addresses compared as integers."""
    with open(GAP105, encoding="utf-8") as handle:
        gap = json.load(handle)
    inputs = gap["inputs"]
    first_index = next(path for path in inputs if "before-created-20261109" in path)
    function_list = next(path for path in inputs if "function_list_" in path)
    logs = [path for path in inputs if "function_creation_log_" in path]
    with open(first_index, encoding="utf-8") as handle:
        index = json.load(handle)["functions"]
    in_memory = {int(entry["address"], 16): entry for entry in index if not entry["address"].startswith("EXTERNAL:")}
    with_body = {address for address, entry in in_memory.items() if (entry.get("body") or {}).get("available")}
    created = set()
    for path in logs:
        with open(path, encoding="utf-8") as handle:
            for entry in json.load(handle)["entries"]:
                if entry.get("result") == "CREATED":
                    created.add(int(entry["entry"], 16))
    with open(function_list, encoding="utf-8") as handle:
        current = {int(row["entry"], 16) for row in json.load(handle)["functions"]}
    unexplained = current - with_body - created
    targets = {int(target, 16) for target in TARGETS}
    return ["0x%x" % address for address in sorted(unexplained - targets)], len(unexplained)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--pointers", default=None, help="LABEL of the project to search for pointers")
    parser.add_argument("--missing18", action="store_true",
                        help="also report, per project, gap105.json's 18 'missing_now' first-export functions: a "
                             "function at the address, or the entry of the function containing it")
    parser.add_argument("projects", nargs="+", help="LABEL=PROJECT_DIR")
    arguments = parser.parse_args()
    as_created, unexplained_count = as_names_created()

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject

    output = {"artifact_type": "item18_trace", "script_name": "tools/ghidra/item18_trace.py", "run_mode": "READ_ONLY",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "generated_utc": S.utc_stamp(), "targets": TARGETS,
              "as_names_created_rebuilt": len(as_created), "unexplained_rebuilt": unexplained_count, "projects": {}}
    for item in arguments.projects:
        label, project_dir = item.split("=", 1)
        project = GhidraProject.openProject(project_dir, "TSW", True)
        try:
            program = project.openProgram("/", list(project.getRootFolder().getFiles())[0].getName(), True)
            space = program.getAddressFactory().getDefaultAddressSpace()
            functions = program.getFunctionManager()
            listing = program.getListing()
            references = program.getReferenceManager()
            symbols = program.getSymbolTable()
            record = {"project_dir_name": os.path.basename(project_dir.rstrip("\\/")),
                      "program_sha256": (program.getExecutableSHA256() or "").lower(),
                      "function_count": functions.getFunctionCount(),
                      "as_names_created_present": sum(
                          1 for address in as_created if functions.getFunctionAt(space.getAddress(address)) is not None),
                      "targets": {}}
            for target in TARGETS:
                address = space.getAddress(target)
                function = functions.getFunctionAt(address)
                refs = []
                for reference in references.getReferencesTo(address):
                    source = reference.getFromAddress()
                    holder = functions.getFunctionContaining(source)
                    refs.append({"from": "0x%x" % source.getOffset(), "type": str(reference.getReferenceType()),
                                 "from_function": ("0x%x" % holder.getEntryPoint().getOffset()) if holder else None})
                record["targets"][target] = {
                    "function": None if function is None else {
                        "body_bytes": function.getBody().getNumAddresses(),
                        "source": str(function.getSymbol().getSource()), "thunk": function.isThunk(),
                        "name": function.getName()},
                    "instruction": listing.getInstructionAt(address) is not None,
                    "labels": len(list(symbols.getSymbols(address))),
                    "references_to": refs,
                }
            if arguments.missing18:
                with open(GAP105, encoding="utf-8") as handle:
                    missing_now = json.load(handle)["missing_now"]
                report = {}
                for missing in missing_now:
                    address = space.getAddress(missing)
                    at = functions.getFunctionAt(address)
                    containing = functions.getFunctionContaining(address)
                    report[missing] = {"function_at": at is not None,
                                       "contained_in": ("0x%x" % containing.getEntryPoint().getOffset())
                                       if containing is not None and at is None else None}
                record["missing18"] = report
                record["missing18_function_at"] = sum(1 for value in report.values() if value["function_at"])
            if arguments.pointers == label:
                memory = program.getMemory()
                pointer_hits = {}
                for target in TARGETS:
                    value = int(target, 16)
                    pattern = bytes([value & 0xFF, (value >> 8) & 0xFF, (value >> 16) & 0xFF, (value >> 24) & 0xFF])
                    hits = []
                    for block in memory.getBlocks():
                        if not block.isInitialized():
                            continue
                        start, end = block.getStart(), block.getEnd()
                        found = memory.findBytes(start, end, pattern, None, True, None)
                        while found is not None and len(hits) < 200:
                            holder = functions.getFunctionContaining(found)
                            hits.append({"block": block.getName(), "at": "0x%x" % found.getOffset(),
                                         "in_function": ("0x%x" % holder.getEntryPoint().getOffset()) if holder else None})
                            if found.compareTo(end) >= 0:
                                break
                            found = memory.findBytes(found.add(1), end, pattern, None, True, None)
                    pointer_hits[target] = hits
                    backward = functions.getFunctions(space.getAddress(target).subtract(1), False)
                    forward = functions.getFunctions(space.getAddress(target).add(1), True)
                    before = backward.next() if backward.hasNext() else None
                    after = forward.next() if forward.hasNext() else None
                    record["targets"][target]["function_before"] = None if before is None else {
                        "entry": "0x%x" % before.getEntryPoint().getOffset(),
                        "end": "0x%x" % before.getBody().getMaxAddress().getOffset(),
                        "source": str(before.getSymbol().getSource())}
                    record["targets"][target]["function_after"] = None if after is None else {
                        "entry": "0x%x" % after.getEntryPoint().getOffset(),
                        "source": str(after.getSymbol().getSource())}
                record["pointer_hits"] = pointer_hits
        finally:
            project.close()
        output["projects"][label] = record
    with open(arguments.out, "w", encoding="utf-8") as handle:
        json.dump(output, handle, indent=1)
    print(json.dumps({label: {"function_count": rec["function_count"],
                              "as_names_created_present": rec["as_names_created_present"],
                              "targets_present": sum(1 for t in rec["targets"].values() if t["function"])}
                      for label, rec in output["projects"].items()}))
    print("sha256", hashlib.sha256(open(arguments.out, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
