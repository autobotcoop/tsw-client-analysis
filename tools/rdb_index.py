"""Parse RDB/le.idx (read-only) and summarize resource types.

Observed layout (version 7):
  "IBDR" u32 version, 16-byte hash, u32 count
  count x (u32 type, u32 id)
  count x <per-entry location record>   (layout inferred below from the remaining size)
Usage: python -I rdb_index.py [--peek TYPE]
"""
import os, sys, struct, collections

RDB = r"C:\Program Files (x86)\Funcom\The Secret World\RDB"
data = open(os.path.join(RDB, "le.idx"), "rb").read()
magic, ver = data[:4], struct.unpack_from("<I", data, 4)[0]
count = struct.unpack_from("<I", data, 24)[0]
keys_off = 28
keys = [struct.unpack_from("<II", data, keys_off + 8 * i) for i in range(count)]
rest_off = keys_off + 8 * count
rest = len(data) - rest_off
print(f"magic={magic} version={ver} count={count} rest={rest} bytes = {rest / count:.3f} per entry")
rec = rest // count
print(f"assumed location record size: {rec}")
for i in range(3):
    o = rest_off + rec * i
    print(f"  entry {i} key={keys[i]} loc={data[o:o + rec].hex(' ')}")

types = collections.Counter(t for t, _ in keys)
print(f"distinct types: {len(types)}")
for t, n in types.most_common(40):
    print(f"  type {t}: {n}")
