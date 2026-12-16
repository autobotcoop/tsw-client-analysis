"""READ_ONLY (opus-derived; claims audit item (b) of HISTORY.md line 1348, the user's words "audit b"): does the
dissector's load_bctgroup_csv read tsw_bctgroup_actions.csv as a CSV reader does? The Lua pattern
^(%d+),([^,]*),([^,]*),([^,]*), is reproduced as a Python regular expression and applied to every line; the label it
stores (Display_Label, else "Action_Name [BCT_Group]") is compared with csv.DictReader's row. Also: how many embedded
bctgroup_actions ids the CSV overwrites at start-up. Counts only. Usage: python -I check_bct_parse.py OUT.json
"""
import csv
import hashlib
import json
import os
import re
import sys

PLUGINS = os.path.expandvars(r"%USERPROFILE%\scoop\persist\wireshark\Data\plugins")
CSV_PATH = os.path.join(PLUGINS, "tsw_bctgroup_actions.csv")
DISSECTOR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                         "tools", "wireshark", "tsw_dissector.lua")
LUA_LINE = re.compile(r"^(\d+),([^,]*),([^,]*),([^,]*),")


def main():
    out_path = sys.argv[1]
    lua_labels = {}
    lines = open(CSV_PATH, encoding="utf-8-sig", errors="replace").read().split("\n")
    for line in lines:
        m = LUA_LINE.match(line.rstrip("\r"))
        if m:
            label = m.group(4) if m.group(4) else f"{m.group(2)} [{m.group(3)}]"
            lua_labels[int(m.group(1))] = label
    rows = list(csv.DictReader(open(CSV_PATH, encoding="utf-8-sig", errors="replace", newline="")))
    csv_labels = {int(r["Action_ID"]): (r["Display_Label"] or f"{r['Action_Name']} [{r['BCT_Group']}]") for r in rows}
    quoted_rows = sum(1 for line in lines if '"' in line)
    text = open(DISSECTOR, encoding="utf-8", errors="replace").read()
    block = re.search(r"local\s+bctgroup_actions\s*=\s*\{(.*?)\n\}", text, re.S).group(1)
    embedded = {int(k) for k in re.findall(r"\[\s*(\d+)\s*\]\s*=", block)}
    result = {"script": "tools/wireshark/check_bct_parse.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "csv_sha256_8": hashlib.sha256(open(CSV_PATH, "rb").read()).hexdigest()[:8],
              "dissector_sha256_8": hashlib.sha256(open(DISSECTOR, "rb").read()).hexdigest()[:8],
              "csv_rows": len(rows), "lines_with_a_quote": quoted_rows,
              "lua_pattern_rows": len(lua_labels),
              "lua_label_equals_csv_label": sum(1 for k, v in lua_labels.items() if csv_labels.get(k) == v),
              "lua_label_differs": sum(1 for k, v in lua_labels.items() if k in csv_labels and csv_labels[k] != v),
              "csv_ids_missed_by_lua_pattern": sum(1 for k in csv_labels if k not in lua_labels),
              "embedded_entries": len(embedded),
              "embedded_ids_overwritten_by_csv": sum(1 for k in embedded if k in lua_labels)}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    print(json.dumps(result))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
