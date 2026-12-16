"""READ_ONLY (opus-derived; claims audit fix (c) of HISTORY.md line 1348, the user's words "go with c"): for each
decoder field name that audit_scope2.py found in neither the exe's strings nor the recovered schemas, print where
tools\\tsw_decoders.py assigns it: line, enclosing def, the assignment line, its trailing comment, and up to three
comment lines above it; also every 0x address cited in that window. Source code only (no game data).
Usage: python -I decoder_name_context.py AUDIT_SCOPE2_RESULT.json OUT.json
"""
import hashlib
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DECODERS = os.path.join(ROOT, "tools", "tsw_decoders.py")


def main():
    audit_path, out_path = sys.argv[1:3]
    names = json.load(open(audit_path, encoding="utf-8"))["C_decoder_keys"]["found_nowhere"]
    lines = open(DECODERS, encoding="utf-8").read().split("\n")
    rows = []
    for name in names:
        pattern = re.compile(r'd\["' + re.escape(name) + r'"\]\s*=')
        hits = [i for i, line in enumerate(lines) if pattern.search(line)]
        if not hits:
            rows.append({"name": name, "assignments": 0})
            continue
        first = hits[0]
        enclosing = next((lines[j].strip() for j in range(first, -1, -1) if lines[j].lstrip().startswith("def ")), None)
        above = [lines[j].strip() for j in range(max(0, first - 3), first) if lines[j].strip().startswith("#")]
        code, _, comment = lines[first].partition("#")
        window = " ".join(above + [lines[first]])
        rows.append({"name": name, "assignments": len(hits), "line": first + 1,
                     "def": enclosing[:100] if enclosing else None, "code": code.strip()[:160],
                     "comment": comment.strip()[:200], "comments_above": [c[:200] for c in above],
                     "addresses": sorted(set(re.findall(r"0x[0-9a-fA-F]{5,8}", window)))})
    result = {"script": "tools/decoder_name_context.py",
              "script_sha256_8": hashlib.sha256(open(__file__, "rb").read()).hexdigest()[:8],
              "decoders_sha256_8": hashlib.sha256(open(DECODERS, "rb").read()).hexdigest()[:8],
              "audit": os.path.basename(audit_path), "rows": rows}
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=1)
    for row in rows:
        print(json.dumps(row))
    print("sha256", hashlib.sha256(open(out_path, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
