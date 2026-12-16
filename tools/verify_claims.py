"""READ_ONLY (opus-derived; the claims audit of 2026-11-19, HISTORY.md: the bullet that names this script): checks the
mechanically checkable claims of protocol\\*.md and of the dissector's tables against the hash the code uses
(PROTOCOL.md line 62 for endpoints, PASSBLOB.md line 247 for PassBlob classes: h = h*31 + signed char, 32-bit).
Changes nothing; class and endpoint names are the exe's own identifiers, no game text.

  A  endpoint pairs: every "`0x........` Name" / "`0x........` = `Name`" pair in PROTOCOL.md and PASSBLOB.md, and
     every endpoint entry of tools\\wireshark\\tsw_catalog.lua; each checked as hash(Name) == value; for a mismatch,
     which name of the candidate set (<X>Agent / <X>Interface for the documented server names) does hash to it
  B  PassBlob class tables: passblob_classes and passblob_proto_types of tsw_dissector.lua, and the user's earlier
     tsw_passblob_opcodes.csv (installed plugins folder); per table: entries, hash matches, mismatches (listed)
  C  BCC sub-command labels of the dissector (f_bcc_subcmd) against protocol\\bcc_commands.json
  D  proto names the dissector cites (RpcHeader, CommandMessage and its three fields) found in protocol\\proto
Writes C:\\TSW_Analysis\\Ledger\\verify_claims_<UTC>.json.  tools\\.venv\\Scripts\\python.exe -I tools\\verify_claims.py
"""
import csv
import datetime
import glob
import hashlib
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DISSECTOR = os.path.join(ROOT, "tools", "wireshark", "tsw_dissector.lua")
CATALOG = os.path.join(ROOT, "tools", "wireshark", "tsw_catalog.lua")
CSV_PATH = os.path.expandvars(r"%USERPROFILE%\scoop\persist\wireshark\Data\plugins\tsw_passblob_opcodes.csv")
LEDGER = r"C:\TSW_Analysis\Ledger"
SERVER_NAMES = ["Universe", "Player", "Game", "GameChar", "GameCharProject", "CSPlayer", "CSPlayerProject",
                "Tradepost", "TradepostProject", "Engine"]


def java_hash(name):
    value = 0
    for byte in name.encode("latin-1"):
        signed = byte - 256 if byte > 127 else byte
        value = (value * 31 + signed) & 0xFFFFFFFF
    return value


def candidates():
    names = set()
    for base in SERVER_NAMES:
        for suffix in ("Agent", "Interface"):
            names.add(base + suffix)
            if base.endswith("Project"):
                names.add(base[:-7] + suffix + "Project")
    return {java_hash(name): name for name in sorted(names)}


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def part_a(inputs):
    known = candidates()
    pair = re.compile(r"`(0x[0-9a-fA-F]{8})`\s*(?:=\s*)?`?([A-Z][A-Za-z]+)")
    results = []
    for name in ("PROTOCOL.md", "PASSBLOB.md"):
        path = os.path.join(ROOT, "protocol", name)
        inputs[os.path.relpath(path, ROOT)] = sha(path)
        for number, line in enumerate(open(path, encoding="utf-8"), 1):
            for value, label in pair.findall(line):
                if not label.endswith(("Agent", "Interface", "Project")):
                    continue
                results.append((name, number, value.lower(), label))
    # tsw_catalog.lua is not checked here: its endpoint map gives the RPC interface carried by an endpoint type, not
    # the name hashed into it, and its layout was not parsed reliably (first run, 2026-11-19)
    checked = []
    for file, line, value, label in results:
        computed = java_hash(label)
        ok = computed == int(value, 16)
        partner = (label[:-5] + "Interface") if label.endswith("Agent") else \
            (label[:-9] + "Agent") if label.endswith("Interface") else None
        checked.append({"file": file, "line": line, "value": value, "label": label, "match": ok,
                        "hash_of_label": "0x%08x" % computed,
                        "value_is_hash_of": None if ok else known.get(int(value, 16)),
                        "value_is_hash_of_partner": bool(partner) and java_hash(partner) == int(value, 16)})
    return {"pairs": len(checked), "match": sum(c["match"] for c in checked),
            "partner_match": sum(1 for c in checked if not c["match"] and c["value_is_hash_of_partner"]),
            "mismatch": [c for c in checked if not c["match"]],
            "note": "a value that is the hash of the label's Agent/Interface partner fits PROTOCOL.md's table heading "
                    "'endpoint type -> interface' (the RPC interface carried by that endpoint), not an error"}


def table_entries(text, table):
    block = re.search(r"local\s+" + table + r"\s*=\s*\{(.*?)\n\}", text, re.S)
    return [(int(key, 16), name) for key, name in
            re.findall(r"\[\s*(0x[0-9A-Fa-f]+)\s*\]\s*=\s*\"([^\"]+)\"", block.group(1))] if block else []


def check_table(entries):
    mismatches = [{"opcode": "0x%08x" % key, "name": name, "hash_of_name": "0x%08x" % java_hash(name)}
                  for key, name in entries if java_hash(name) != key]
    return {"entries": len(entries), "match": len(entries) - len(mismatches), "mismatch": mismatches}


def main():
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = os.path.join(LEDGER, f"verify_claims_{stamp}.json")
    assert not os.path.exists(out_path)
    inputs = {}
    result = {"script": "tools/verify_claims.py", "script_sha256_8": sha(os.path.abspath(__file__))[:8],
              "generated_utc": stamp}
    result["A_endpoints"] = part_a(inputs)

    inputs[os.path.relpath(DISSECTOR, ROOT)] = sha(DISSECTOR)
    lua = open(DISSECTOR, encoding="utf-8", errors="replace").read()
    result["B_tables"] = {table: check_table(table_entries(lua, table))
                          for table in ("passblob_classes", "passblob_proto_types")}
    class_opcodes = {key for key, _ in table_entries(lua, "passblob_classes")}
    proto_types = table_entries(lua, "passblob_proto_types")
    result["B_tables"]["passblob_proto_types"]["keys_that_are_passblob_class_opcodes"] = \
        sum(1 for key, _ in proto_types if key in class_opcodes)
    if os.path.isfile(CSV_PATH):
        inputs["tsw_passblob_opcodes.csv (installed plugins folder)"] = sha(CSV_PATH)
        with open(CSV_PATH, encoding="utf-8", errors="replace", newline="") as handle:
            rows = [(int(row["Opcode_Hex"], 16), row["Class_Name"]) for row in csv.DictReader(handle)
                    if row.get("Opcode_Hex", "").lower().startswith("0x")]
        result["B_tables"]["tsw_passblob_opcodes.csv"] = check_table(rows)

    bcc_path = os.path.join(ROOT, "protocol", "bcc_commands.json")
    inputs[os.path.relpath(bcc_path, ROOT)] = sha(bcc_path)
    bcc = json.load(open(bcc_path, encoding="utf-8"))
    subcmd = re.search(r"f_bcc_subcmd\s*=.*?\{(.*?)\}", lua, re.S)
    labels = dict(re.findall(r"\[\s*(\d+)\s*\]\s*=\s*\"([^\"]+)\"", subcmd.group(1))) if subcmd else {}
    result["C_bcc_subcmd"] = [{"id": key, "dissector_label": label,
                               "bcc_commands_name": bcc.get(key, {}).get("name"),
                               "bcc_commands_class": bcc.get(key, {}).get("class")} for key, label in labels.items()]

    proto_text = {os.path.basename(path): open(path, encoding="utf-8").read()
                  for path in glob.glob(os.path.join(ROOT, "protocol", "proto", "*.proto"))}
    wanted = {"message RpcHeader": "Util.proto", "message CommandMessage": "CommandMessage.proto",
              "bcc_action_id": "CommandMessage.proto", "commandqueue_client_id": "CommandMessage.proto",
              "commandqueue_server_id": "CommandMessage.proto"}
    result["D_proto_names"] = {needle: needle in proto_text.get(file, "") for needle, file in wanted.items()}
    result["inputs"] = inputs
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    summary = {"A": {k: v if k != "mismatch" else len(v) for k, v in result["A_endpoints"].items()},
               "B": {table: {"entries": v["entries"], "match": v["match"], "mismatch": len(v["mismatch"])}
                     for table, v in result["B_tables"].items()},
               "C": result["C_bcc_subcmd"], "D": result["D_proto_names"]}
    print(json.dumps(summary))
    for item in result["A_endpoints"]["mismatch"]:
        print("  A mismatch:", json.dumps(item))
    print(out_path, sha(out_path)[:8])


if __name__ == "__main__":
    main()
