"""READ_ONLY (opus-derived; claims audit, remaining scopes, the user's words "Start remaining scopes"; OPEN_ITEMS item
150). Changes nothing. Writes C:\\TSW_Analysis\\Ledger\\audit_scope2_<UTC>.json.

A  Dissector data tables (tools\\wireshark\\tsw_dissector.lua):
   A1 bctgroup_actions: entries; equal to the installed tsw_bctgroup_actions.csv (Action_ID -> Display_Label)?;
      the CSV's RDB_File sources (RDB1010202_<id>): distinct, and present as (1010202, id) in a COPY of le.idx
   A2 ldb_strings: entries; for each id, in which LDB categories of protocol\\ldb\\ldb_en.tsv the id has text, and
      whether the text equals the label's name part (before " [")
B  RPC catalog (protocol\\rpc_catalog.json, written by tools\\extract_rpc.py from log strings):
   B1 client->server: "<Proxy>_t::<Method>(<params>)" searched verbatim in the exe's bytes
   B2 server->client: each field name searched as "'<field>'" in the exe's bytes (the dispatchers' "stream bad after
      '<field>'" texts); messages from the method-name tables (no log string) are counted apart
C  Decoder field names (tools\\tsw_decoders.py, keys written as d["name"] = ...): placeholder names (head, flag<N>,
   list_<hex>, map_<hex>, items_<hex>, u<N>, tail_*, block, unknown*) apart; every other name searched in the exe's
   bytes (case-insensitive, also with "_" removed, also as CamelCase) and in the field names of protocol\\proto\\*.proto;
   names found nowhere are listed (no source in the exe or the schemas; not thereby wrong)
Usage: python -I audit_scope2.py LE_IDX_DIR
"""
import csv
import datetime
import glob
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(ROOT, "TheSecretWorldDX11.exe")
DISSECTOR = os.path.join(ROOT, "tools", "wireshark", "tsw_dissector.lua")
CSV_PATH = os.path.expandvars(r"%USERPROFILE%\scoop\persist\wireshark\Data\plugins\tsw_bctgroup_actions.csv")
LDB = os.path.join(ROOT, "protocol", "ldb", "ldb_en.tsv")
CATALOG = os.path.join(ROOT, "protocol", "rpc_catalog.json")
DECODERS = os.path.join(ROOT, "tools", "tsw_decoders.py")
LEDGER = r"C:\TSW_Analysis\Ledger"
PLACEHOLDER = re.compile(r"^(head\d*|flag\d*|list_?\w*|map_\w+|items_\w+|u\d+|tail\w*|block\w*|unknown\w*|raw\w*|"
                         r"extra\w*|rest|n\d*|count\d*|values?|entries|kind|mode|version|status|len\w*)$")


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def lua_table(text, name):
    block = re.search(r"local\s+" + name + r"\s*=\s*\{(.*?)\n\}", text, re.S).group(1)
    return {int(k, 0): v for k, v in re.findall(r"\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]\s*=\s*\"([^\"]*)\"", block)}


def part_a(lua, index_dir):
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    from rdb import RDB
    rdb = RDB(root=index_dir)
    bct = lua_table(lua, "bctgroup_actions")
    rows = list(csv.DictReader(open(CSV_PATH, encoding="utf-8-sig", errors="replace", newline="")))
    csv_map = {int(r["Action_ID"]): r["Display_Label"] for r in rows}
    sources = {r["RDB_File"] for r in rows}
    ids = set()
    for s in sources:
        m = re.fullmatch(r"RDB1010202_(\d+)", s)
        if m:
            ids.add(int(m.group(1)))
    present = sum(1 for i in ids if (1010202, i) in rdb.entries)
    labels_by_id = {}
    for r in rows:
        labels_by_id.setdefault(int(r["Action_ID"]), set()).add(r["Display_Label"])
    first_label = {}
    for r in rows:
        first_label.setdefault(int(r["Action_ID"]), r["Display_Label"])
    a1 = {"entries": len(bct), "csv_rows": len(rows), "equal_to_csv": bct == csv_map,
          "differences": sum(1 for k in set(bct) | set(csv_map) if bct.get(k) != csv_map.get(k)),
          "csv_distinct_action_ids": len(labels_by_id),
          "csv_action_ids_with_more_than_one_label": sum(1 for v in labels_by_id.values() if len(v) > 1),
          "table_ids_not_in_csv": sum(1 for k in bct if k not in labels_by_id),
          "table_label_is_one_of_the_csv_labels": sum(1 for k, v in bct.items() if v in labels_by_id.get(k, ())),
          "table_label_equals_first_csv_row": sum(1 for k, v in bct.items() if first_label.get(k) == v),
          "rdb_sources_distinct": len(sources), "rdb_sources_of_type_1010202": len(ids),
          "rdb_sources_present_in_le_idx": present,
          "other_source_names_first_10": sorted(s for s in sources if not re.fullmatch(r"RDB1010202_\d+", s))[:10]}
    ldb = {}
    for row in csv.reader(open(LDB, encoding="utf-8"), delimiter="\t"):
        if len(row) >= 3 and row[0].isdigit() and row[1].isdigit():
            ldb.setdefault(int(row[1]), []).append((int(row[0]), row[2]))
    strings = lua_table(lua, "ldb_strings")
    a2 = []
    for key, label in sorted(strings.items()):
        name = label.split(" [", 1)[0]
        hits = ldb.get(key, [])
        a2.append({"id": key, "label": label, "ldb_categories_with_text": sorted({c for c, _ in hits}),
                   "ldb_text_equals_name": any(t == name for _, t in hits),
                   "label_is_a_bctgroup_csv_label_of_this_id": label in labels_by_id.get(key, ())})
    return {"A1_bctgroup_actions": a1,
            "A2_ldb_strings": {"entries": len(strings), "with_any_ldb_text": sum(1 for x in a2 if x["ldb_categories_with_text"]),
                               "ldb_text_equals_name": sum(1 for x in a2 if x["ldb_text_equals_name"]),
                               "label_is_a_bctgroup_csv_label_of_this_id":
                                   sum(1 for x in a2 if x["label_is_a_bctgroup_csv_label_of_this_id"]), "rows": a2}}


def part_b(exe):
    catalog = json.load(open(CATALOG, encoding="utf-8"))
    b1 = {"methods": 0, "found": 0, "not_found": []}
    for proxy, methods in catalog.get("client_to_server", {}).items():
        for method, info in methods.items():
            if "params" not in info:
                continue
            b1["methods"] += 1
            text = f"{proxy}_t::{method}({info['params']})".encode("latin-1", "replace")
            if text in exe:
                b1["found"] += 1
            else:
                b1["not_found"].append(f"{proxy}.{method}")
    b2 = {"messages": 0, "with_fields": 0, "fields": 0, "fields_found": 0, "fields_not_found": []}
    for dispatcher, messages in catalog.get("server_to_client", {}).items():
        for message, info in messages.items():
            b2["messages"] += 1
            fields = info.get("fields") or []
            if fields:
                b2["with_fields"] += 1
            for field in fields:
                name = field if isinstance(field, str) else (field.get("name") if isinstance(field, dict) else None)
                if not name:
                    continue
                b2["fields"] += 1
                if f"'{name}'".encode("latin-1", "replace") in exe:
                    b2["fields_found"] += 1
                else:
                    b2["fields_not_found"].append(f"{dispatcher}.{message}.{name}")
    b1["not_found"] = b1["not_found"][:50]
    b2["fields_not_found"] = b2["fields_not_found"][:50]
    return {"B1_client_to_server": b1, "B2_server_to_client": b2,
            "catalog_top_keys": sorted(catalog.keys())}


def part_c(exe_lower):
    text = open(DECODERS, encoding="utf-8").read()
    keys = sorted(set(re.findall(r'd\["([a-z_0-9]+)"\]\s*=', text)))
    proto_fields = set()
    for path in glob.glob(os.path.join(ROOT, "protocol", "proto", "*.proto")):
        for name in re.findall(r"^\s*(?:optional|required|repeated)\s+\S+\s+(\w+)\s*=", open(path, encoding="utf-8").read(), re.M):
            proto_fields.add(name.lower())
    placeholders, found, not_found = [], [], []
    for key in keys:
        if PLACEHOLDER.match(key):
            placeholders.append(key)
            continue
        camel = "".join(part.capitalize() for part in key.split("_"))
        forms = {key.lower(), key.replace("_", "").lower(), camel.lower()}
        if any(form.encode() in exe_lower for form in forms) or key.lower() in proto_fields:
            found.append(key)
        else:
            not_found.append(key)
    return {"C_decoder_keys": {"keys": len(keys), "placeholders": len(placeholders), "named": len(found) + len(not_found),
                               "named_found_in_exe_or_schema": len(found), "named_found_nowhere": len(not_found),
                               "found_nowhere": not_found, "placeholders_list": placeholders}}


def main():
    index_dir = sys.argv[1]
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = os.path.join(LEDGER, f"audit_scope2_{stamp}.json")
    exe = open(EXE, "rb").read()
    lua = open(DISSECTOR, encoding="utf-8", errors="replace").read()
    result = {"script": "tools/audit_scope2.py", "script_sha256_8": sha(os.path.abspath(__file__))[:8],
              "inputs": {"exe": sha(EXE)[:8], "dissector": sha(DISSECTOR)[:8], "bctgroup_csv": sha(CSV_PATH)[:8],
                         "ldb_en": sha(LDB)[:8], "rpc_catalog": sha(CATALOG)[:8], "decoders": sha(DECODERS)[:8],
                         "le_idx": sha(os.path.join(index_dir, "le.idx"))[:8]}}
    result.update(part_a(lua, index_dir))
    result.update(part_b(exe))
    result.update(part_c(exe.lower()))
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    summary = {
        "A1": result["A1_bctgroup_actions"],
        "A2": {k: v for k, v in result["A2_ldb_strings"].items() if k != "rows"},
        "B1": {k: (v if k != "not_found" else len(v)) for k, v in result["B1_client_to_server"].items()},
        "B2": {k: (v if k != "fields_not_found" else len(v)) for k, v in result["B2_server_to_client"].items()},
        "catalog_top_keys": result["catalog_top_keys"],
        "C": {k: v for k, v in result["C_decoder_keys"].items() if k not in ("found_nowhere", "placeholders_list")}}
    print(json.dumps(summary))
    print("C found nowhere:", ", ".join(result["C_decoder_keys"]["found_nowhere"]))
    print(out_path, sha(out_path)[:8])


if __name__ == "__main__":
    main()
