"""READ_ONLY (opus-derived; the user's words of 2026-11-19 "Start with the protocol and dissector labels"): inventory
of the claim units in protocol\\*.md and of the labels in tools\\wireshark\\tsw_dissector.lua, each tagged by the
evidence it carries in its own text, so the units with no evidence can be read one by one. Changes nothing.

Units:
  *.md   every non-empty line that is not a heading, a table separator, a table header or inside a code fence
         (a table row, a list item, or a paragraph line); RPC_CATALOG.md is tagged "generated" (render_rpc_md.py)
  .lua   ProtoField labels (with their abbreviation), value-table entries ([n] = "text"), Info-column texts
         (pinfo.cols.info = "..." or string.format("...")), and literal tree texts (:add(..., "...")); a -- comment
         on the same line or within the 3 lines above counts as part of the unit's text for tagging
Tags (regular expressions on the unit's text, several may apply):
  addr     a code address (0x followed by 5 to 8 hex digits)
  script   a named script or result (a .py / .java / .lua file, or "Ledger")
  capture  capture, traffic, observed, seen, in the login capture
  confirm  confirmed / verified
  hedge    probably, likely, inferred, presumably, seems, guess, assume, may be, might, unknown, unclear, "?"
  none     none of addr, script, capture, confirm (hedge alone counts as none)
Writes C:\\TSW_Analysis\\Ledger\\claims_inventory_<UTC>.tsv (file, line, kind, tags, text up to 300 characters) and
claims_inventory_<UTC>_summary.json (units per file and kind, per tag, "none" per file; the per-file counts add up
to the total; the SHA-256 of every input). Never overwrites.
    tools\\.venv\\Scripts\\python.exe -I tools\\audit_claims.py
"""
import collections
import datetime
import hashlib
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = ["README.md", "PROTOCOL.md", "LOGIN_FLOW.md", "PASSBLOB.md", "RDB_ENCRYPTION.md", "RPC_CATALOG.md"]
GENERATED = {"RPC_CATALOG.md"}
DISSECTOR = os.path.join(ROOT, "tools", "wireshark", "tsw_dissector.lua")
LEDGER = r"C:\TSW_Analysis\Ledger"
TAGS = [
    ("addr", re.compile(r"0x[0-9a-fA-F]{5,8}\b")),
    ("script", re.compile(r"\.(py|java|lua)\b|Ledger", re.I)),
    ("capture", re.compile(r"captur|traffic|observed|\bseen\b", re.I)),
    ("confirm", re.compile(r"confirm|verified", re.I)),
    ("hedge", re.compile(r"probabl|likely|inferred|presumabl|seems|guess|assum|\bmay be\b|\bmight\b|unknown|unclear|\?",
                         re.I)),
]
EVIDENCE = {"addr", "script", "capture", "confirm"}


def tag(text):
    tags = [name for name, pattern in TAGS if pattern.search(text)]
    if not EVIDENCE.intersection(tags):
        tags.append("none")
    return tags


def doc_units(name):
    path = os.path.join(ROOT, "protocol", name)
    units, in_fence, previous_table = [], False, False
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().split("\n")
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if line.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence or not line or line.startswith("#"):
            previous_table = False
            continue
        if re.fullmatch(r"\|?[\s:\-|]+\|?", line):
            continue
        if line.startswith("|"):
            following = lines[number].strip() if number < len(lines) else ""
            if not previous_table and re.fullmatch(r"\|?[\s:\-|]+\|?", following):
                previous_table = True
                continue
            previous_table = True
            kind = "table"
        else:
            previous_table = False
            kind = "list" if re.match(r"^([-*]|\d+\.)\s", line) else "para"
        if name in GENERATED:
            kind = "generated-" + kind
        units.append((name, number, kind, line))
    return path, units


LUA_PATTERNS = [
    ("field", re.compile(r'ProtoField\.\w+\(\s*"([^"]+)"\s*,\s*"([^"]+)"')),
    ("value", re.compile(r'\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]\s*=\s*"([^"]+)"')),
    ("info", re.compile(r'cols\.info\s*=\s*(?:string\.format\()?\s*"([^"]+)"')),
    ("tree", re.compile(r':add\([^"\n]*"([^"]{4,})"')),
]


def lua_units():
    with open(DISSECTOR, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().split("\n")
    units = []
    for index, raw in enumerate(lines):
        code = raw.split("--", 1)[0] if not raw.strip().startswith("--") else ""
        if not code.strip():
            continue
        context = " ".join(line.strip() for line in lines[max(0, index - 3):index] if line.strip().startswith("--"))
        comment = raw.split("--", 1)[1] if "--" in raw else ""
        for kind, pattern in LUA_PATTERNS:
            for match in pattern.finditer(code):
                text = " = ".join(match.groups())
                units.append(("tsw_dissector.lua", index + 1, kind, text, (comment + " " + context).strip()))
    return units


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main():
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_tsv = os.path.join(LEDGER, f"claims_inventory_{stamp}.tsv")
    out_json = os.path.join(LEDGER, f"claims_inventory_{stamp}_summary.json")
    assert not os.path.exists(out_tsv) and not os.path.exists(out_json)
    rows, inputs = [], {}
    for name in DOCS:
        path, units = doc_units(name)
        inputs[os.path.relpath(path, ROOT)] = sha(path)
        rows += [(file, line, kind, tag(text), text) for file, line, kind, text in units]
    inputs[os.path.relpath(DISSECTOR, ROOT)] = sha(DISSECTOR)
    rows += [(file, line, kind, tag(text + " " + context), text) for file, line, kind, text, context in lua_units()]
    by_file_kind = collections.defaultdict(collections.Counter)
    by_tag = collections.Counter()
    none_by_file = collections.Counter()
    for file, _, kind, tags, _ in rows:
        by_file_kind[file][kind] += 1
        by_tag.update(tags)
        if "none" in tags:
            none_by_file[file] += 1
    with open(out_tsv, "w", encoding="utf-8", newline="") as handle:
        handle.write("file\tline\tkind\ttags\ttext\n")
        for file, line, kind, tags, text in rows:
            handle.write(f"{file}\t{line}\t{kind}\t{','.join(tags)}\t{text[:300].replace(chr(9), ' ')}\n")
    summary = {"script": "tools/audit_claims.py", "script_sha256_8": sha(os.path.abspath(__file__))[:8],
               "generated_utc": stamp, "inputs": inputs, "units": len(rows),
               "units_by_file": {file: sum(kinds.values()) for file, kinds in by_file_kind.items()},
               "units_by_file_and_kind": {file: dict(kinds) for file, kinds in by_file_kind.items()},
               "units_by_tag": dict(by_tag), "none_by_file": dict(none_by_file),
               "tsv": os.path.basename(out_tsv), "tsv_sha256_8": sha(out_tsv)[:8]}
    assert sum(summary["units_by_file"].values()) == summary["units"]
    with open(out_json, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=1)
    print(json.dumps({key: summary[key] for key in ("units", "units_by_file", "units_by_tag", "none_by_file")}))
    print(out_tsv, summary["tsv_sha256_8"])
    print(out_json, sha(out_json)[:8])


if __name__ == "__main__":
    main()
