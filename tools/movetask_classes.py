"""Recover move-task types: u8 type -> factory (table DAT_024d42c4, filled at 0x81a790 and 0x9f4950)
-> class (vftable set in ctor) -> Read = vtable +0x3c. Writes protocol/movetask_types.json and prints
the type distribution in a passblobs jsonl (MoveTaskIIR_c body: bool, vec3, u8 type, task...).
Usage: python -I movetask_classes.py [passblobs.jsonl ...]
"""
import os, re, sys, json, struct, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib.util
spec = importlib.util.spec_from_file_location("cc", os.path.join(os.path.dirname(os.path.abspath(__file__)), "cmd_classes.py"))
src_cc = open(spec.origin, encoding="utf-8").read().split("cmds = {}")[0]
ns = {"__file__": spec.origin}; exec(src_cc, ns)
src, img, B = ns["src"], ns["img"], ns["B"]
exec(open(spec.origin, encoding="utf-8").read().split("VFT = re.compile")[1].split("for cid, c in sorted")[0].join(["VFT = re.compile", ""]), ns)
find_vtable_class, vtable_addr = ns["find_vtable_class"], ns["vtable_addr"]

types = {}
for m in re.finditer(r"DAT_024d42c4\[(0x[0-9a-f]+|\d+)\] = FUN_([0-9a-f]{8});", src(0x81a790)):
    types[int(m.group(1), 0)] = int(m.group(2), 16)
types[0] = int(re.search(r"\*DAT_024d42c4 = FUN_([0-9a-f]{8});", src(0x81a790)).group(1), 16)
for m in re.finditer(r"DAT_024d42c4 \+ (0x[0-9a-f]+)\) = FUN_([0-9a-f]{8});", src(0x9f4950)):
    types[int(m.group(1), 16) // 4] = int(m.group(2), 16)
out = {}
for t, fac in sorted(types.items()):
    cls = find_vtable_class(fac)
    vt = vtable_addr(cls) if cls else None
    rd = struct.unpack_from("<I", img, vt - B + 0x3c)[0] if vt else None
    out[t] = {"factory": hex(fac), "class": cls, "read": hex(rd) if rd else None}
json.dump(out, open(os.path.join(ns["PROJ"], "protocol", "movetask_types.json"), "w"), indent=1)
dist = collections.Counter()
from tsw_decoders import class_of
for jl in sys.argv[1:]:
    for line in open(jl):
        a = bytes.fromhex(json.loads(line)["args_hex"])
        if len(a) > 31 and class_of(struct.unpack_from(">I", a, 4)[0]) == "MoveTaskIIR_c":
            dist[a[17 + 13]] += 1
for t, v in out.items():
    print(f"  type {t:2} n={dist.get(t, 0):5} {v['class'] or '?':40} read={v['read']}")
print("other types seen:", {k: n for k, n in dist.items() if k not in out})
