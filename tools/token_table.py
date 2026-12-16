"""Parse the client's token (currency) definitions: RDB type 1000520 ("Tokens"), resource 0, read-only.

Layout (little-endian): u32 type, u32 id, u32 version(1), u8, u8 count, then per token:
  u8 id, u16 len + internal name, u8 (flags/category), u32 LDB name key, u32 LDB description key,
  u16 len + cap tweak name, u16 len + weekly-cap tweak name
LDB keys are in category 10028 ("Tokens"). Writes protocol/token_names.json {id: {name, display, description, cap, weekly_cap}}.
Usage: python -I tools/token_table.py
"""
import os, sys, struct, json, csv
HERE = os.path.dirname(os.path.abspath(__file__)); PROJ = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from rdb import RDB

b = RDB().get(1000520, 0)
ldb = {}
p = os.path.join(PROJ, "protocol", "ldb", "ldb_en.tsv")
if os.path.exists(p):
    for row in csv.reader(open(p, encoding="utf-8"), delimiter="\t"):
        if len(row) >= 3 and row[0] == "10028" and row[1].isdigit(): ldb[int(row[1])] = row[2]
o = 12
unk, count = b[o], b[o + 1]; o += 2
def s16():
    global o
    n = struct.unpack_from("<H", b, o)[0]; o += 2
    v = b[o:o + n].decode("latin1"); o += n
    return v
tokens = {}
while o < len(b):
    tid = b[o]; o += 1
    name = s16()
    flag = b[o]; o += 1
    kname, kdesc = struct.unpack_from("<II", b, o); o += 8
    cap, wcap = s16(), s16()
    tokens[tid] = {"name": name, "flag": flag, "display": ldb.get(kname), "description": ldb.get(kdesc),
                   "cap": cap, "weekly_cap": wcap, "ldb_name_key": kname, "ldb_desc_key": kdesc}
assert o == len(b), (o, len(b))
out = os.path.join(PROJ, "protocol", "token_names.json")
json.dump({str(k): v for k, v in sorted(tokens.items())}, open(out, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print(f"{len(tokens)} tokens (header count {count}) -> {out}")
for k, v in sorted(tokens.items()):
    print(f"  {k:3d}  {v['name']:28s} {str(v['display'])[:34]:34s} cap={v['cap'] or '-'} weekly={v['weekly_cap'] or '-'}")
