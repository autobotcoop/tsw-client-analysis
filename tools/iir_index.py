"""Build an index of PassBlob (n3InfoItem) classes -> vtable, ReadSubClass and WriteSubClass functions.

For each class name (default: every opcode seen in protocol/passblob_names.json that has an RTTI name,
or names given on the command line), locate the vtable via MSVC RTTI and take vtable slot 8 (read)
and slot 9 (write) -- the layout seen for QuestFullUpdateIIR (slot 8 asserts in ReadSubClass).
Validation per class: slot 8 body mentions "ReadSubClass" or calls stream readers; slot 9 writes.
Writes protocol/iir_index.json.  Usage: python -I iir_index.py [--observed blobs.jsonl] [Class ...]
"""
import os, sys, re, json, struct
import pefile

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = os.path.join(PROJ, "decomp_raw", "functions")
pe = pefile.PE(os.path.join(PROJ, "TheSecretWorldDX11.exe"), fast_load=True)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
names = json.load(open(os.path.join(PROJ, "protocol", "passblob_names.json")))["names"]

def body(f):
    p = os.path.join(FUNCS, f"{f:#x}.c")
    return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""

READERS = ("FUN_00442820(", "FUN_00896020(")      # read u32 (seen in Read funcs), raw read
WRITERS = ("FUN_00895f90(",)

def vtables(cls):
    for prefix in (b".?AV", b".?AU"):
        o = img.find(prefix + cls.encode() + b"@@\0")
        if o != -1:
            break
    else:
        return []
    td = (B + o - 8).to_bytes(4, "little")
    out = []
    p = img.find(td)
    while p != -1:
        if p >= 12 and struct.unpack_from("<I", img, p - 12)[0] == 0:
            col = B + p - 12
            q = img.find(col.to_bytes(4, "little"))
            while q != -1:
                out.append((struct.unpack_from("<I", img, p - 8)[0], B + q + 4))
                q = img.find(col.to_bytes(4, "little"), q + 1)
        p = img.find(td, p + 1)
    return out

classes = [a for a in sys.argv[1:] if not a.startswith("--") and not a.endswith(".jsonl")]
if not classes:
    seen = set()
    if "--observed" in sys.argv:
        for line in open(sys.argv[sys.argv.index("--observed") + 1]):
            a = bytes.fromhex(json.loads(line)["args_hex"])
            if len(a) >= 8:
                seen.add(f"{struct.unpack_from('>I', a, 4)[0]:#010x}")
    for op, cands in names.items():
        if seen and op not in seen:
            continue
        rt = [c["name"] for c in cands if c["source"] == "rtti"]
        if rt:
            classes.append(rt[0])

index = {}
for cls in sorted(set(classes)):
    vts = [vt for off, vt in vtables(cls) if off == 0]
    if not vts:
        index[cls] = {"error": "no vtable"}; continue
    vt = vts[0]
    rd, wr = (struct.unpack_from("<I", img, vt - B + 4 * s)[0] for s in (8, 9))
    rb, wb = body(rd), body(wr)
    ok_r = "ReadSubClass" in rb or sum(rb.count(x) for x in READERS) >= 1
    ok_w = sum(wb.count(x) for x in WRITERS) >= 1 or "WriteSubClass" in wb
    m = re.search(r'"([^"]*\.cpp)"', rb + wb)
    index[cls] = {"opcode": f"{sum(0 for _ in ()):#x}" if False else None,
                  "vtable": f"{vt:#x}", "read": f"{rd:#x}", "write": f"{wr:#x}",
                  "read_ok": ok_r, "write_ok": ok_w, "source": m.group(1) if m else None,
                  "read_u32s": rb.count("FUN_00442820(")}
    # compute opcode from name
    h = 0
    for b in cls.encode("latin-1"):
        h = (h * 31 + (b - 256 if b >= 128 else b)) & 0xffffffff
    index[cls]["opcode"] = f"{h:#010x}"

json.dump(index, open(os.path.join(PROJ, "protocol", "iir_index.json"), "w"), indent=1)
ok = sum(1 for v in index.values() if v.get("read_ok") and v.get("write_ok"))
print(f"classes: {len(index)}; read+write slots validated: {ok}")
for cls, v in sorted(index.items()):
    if "error" in v:
        print(f"  {cls:34} {v['error']}")
    else:
        flag = "" if v["read_ok"] and v["write_ok"] else "  ?? check slots"
        print(f"  {cls:34} {v['opcode']} read={v['read']} write={v['write']} u32reads={v['read_u32s']:2} {v['source'] or ''}{flag}")
