"""READ_ONLY (opus-derived; OPEN_ITEMS item 18): where do the callers of the three functions come from?
item18_trace.py found each of 0xb91c80, 0xb91d50, 0xb91e20 called by the function right after it (0xb91cf0, 0xb91dc0,
0xb91e80). For each caller: in the first export's index (with a body)? one of the 120 functions created by
ApplyASNames.java (rebuilt by item18_trace.as_names_created)? a row of tools\\ghidra\\as_names.tsv (current file)?
No Ghidra needed.  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\item18_callers.py OUT.json
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
CALLERS = {"0xb91cf0": "0xb91c80", "0xb91dc0": "0xb91d50", "0xb91e80": "0xb91e20"}
AS_NAMES = os.path.join(HERE, "as_names.tsv")


def main():
    import item18_trace  # its module top imports only sop_gates and the standard library
    as_created, _ = item18_trace.as_names_created()
    as_created = {int(address, 16) for address in as_created}
    with open(item18_trace.GAP105, encoding="utf-8") as handle:
        inputs = json.load(handle)["inputs"]
    first_index = next(path for path in inputs if "before-created-20261109" in path)
    with open(first_index, encoding="utf-8") as handle:
        index = json.load(handle)["functions"]
    with_body = {int(entry["address"], 16) for entry in index
                 if not entry["address"].startswith("EXTERNAL:") and (entry.get("body") or {}).get("available")}
    as_rows = set()
    with open(AS_NAMES, encoding="utf-8") as handle:
        for line in handle:
            first = line.split("\t", 1)[0].strip()
            if first.lower().startswith("0x"):
                as_rows.add(int(first, 16))
    result = {"script": "tools/ghidra/item18_callers.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "as_names_tsv_sha256_8": hashlib.sha256(open(AS_NAMES, "rb").read()).hexdigest()[:8],
              "as_names_created": len(as_created), "callers": {}}
    for caller, callee in CALLERS.items():
        address = int(caller, 16)
        result["callers"][caller] = {"callee": callee, "in_first_index_with_body": address in with_body,
                                     "among_the_120_as_names_created": address in as_created,
                                     "as_names_tsv_row": address in as_rows}
    with open(sys.argv[1], "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    print(json.dumps(result["callers"]))
    print("sha256", hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
