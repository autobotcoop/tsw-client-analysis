"""Recover PassBlob (n3InfoItem) message classes and their opcodes from the exe.

The n3InfoItem base constructor (0x52acb0) takes the class name and stores
    opcode = h where h = h*31 + (signed char)c over the name   (Java String.hashCode style)
Every message class constructor calls FUN_0052acb0("<ClassName>").

Outputs protocol/passblob_classes.json and prints a comparison with an optional reference
CSV (the user's tsw_passblob_opcodes.csv) and with opcodes observed in a passblobs jsonl.
Usage: python -I passblob_classes.py [--ref ref.csv] [--observed blobs.jsonl]
"""
import os, re, sys, json, csv, struct, collections

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = os.path.join(PROJ, "decomp_raw", "functions")
si = json.load(open(os.path.join(PROJ, "strings_index.json")))

def h31(s):
    h = 0
    for b in s.encode("latin-1"):
        c = b - 256 if b >= 128 else b
        h = (h * 31 + c) & 0xffffffff
    return h

# 1. classes: string literal passed to FUN_0052acb0 (also catch other ctors via vftable on next lines)
CALL = re.compile(r'FUN_0052acb0\("([^"]+)"\)')
VFT = re.compile(r"(\w+)::vftable")
classes = {}
cand = set()
for lit, fns in si["strings"].items():
    if re.fullmatch(r"\w+", lit):
        cand.update(fns)
for f in sorted(cand):
    body = open(os.path.join(FUNCS, f + ".c"), encoding="utf-8", errors="replace").read()
    for m in CALL.finditer(body):
        name = m.group(1)
        tail = body[m.end():m.end() + 200]
        v = VFT.search(tail)
        classes.setdefault(name, {"opcode": f"{h31(name):#010x}", "ctor": f,
                                  "cpp_vftable": v.group(1) if v else None})
by_op = {int(v["opcode"], 16): k for k, v in classes.items()}

# 2. other names: decompiled string literals, RTTI type names (.?AVName@@ / .?AUName@@) and every
#    NUL-terminated identifier in the image, to name opcodes not covered by ctor calls
import pefile
img = pefile.PE(os.path.join(PROJ, "TheSecretWorldDX11.exe"), fast_load=True).get_memory_mapped_image()
all_ids = {lit for lit in si["strings"] if re.fullmatch(r"[A-Za-z_]\w{2,80}", lit)}
rtti = set()
for m in re.finditer(rb"\.\?A[VU]([A-Za-z_]\w{1,120}?)@", img):
    rtti.add(m.group(1).decode())
raw = {m.group(1).decode() for m in re.finditer(rb"\x00([A-Za-z_]\w{3,80})\x00", img)}
ident_by_hash = collections.defaultdict(set)
source = {}
for s in all_ids | rtti | raw:
    ident_by_hash[h31(s)].add(s)
    source.setdefault(s, "rtti" if s in rtti else "literal" if s in all_ids else "raw")
# classes whose name is an RTTI type deriving from n3InfoItem cannot be checked for inheritance here;
# record RTTI presence for every class name we report
for k, v in classes.items():
    v["rtti"] = k in rtti

json.dump({"hash": "h = h*31 + (signed char)c, from 0x52acb0 (n3InfoItem ctor)", "classes": classes},
          open(os.path.join(PROJ, "protocol", "passblob_classes.json"), "w"), indent=1)
# Lookup table for decoders: opcode -> candidate names from the exe (RTTI first)
lookup = {}
for op, names in ident_by_hash.items():
    ordered = sorted(names, key=lambda n: (source.get(n) != "rtti", "IIR" not in n, n))
    lookup[f"{op:#010x}"] = [{"name": n, "source": source.get(n)} for n in ordered]
json.dump({"hash": "h = h*31 + (signed char)c", "names": lookup},
          open(os.path.join(PROJ, "protocol", "passblob_names.json"), "w"))
print(f"classes registered via n3InfoItem ctor: {len(classes)}")

if "--ref" in sys.argv:
    ref = {int(r["Opcode_Hex"], 16): r["Class_Name"].strip()
           for r in csv.DictReader(open(sys.argv[sys.argv.index("--ref") + 1], encoding="utf-8", errors="replace"))}
    ok_name = sum(1 for op, n in ref.items() if h31(n) == op)
    in_exe = sum(1 for op in ref if op in by_op)
    agree = sum(1 for op, n in ref.items() if by_op.get(op) == n)
    print(f"reference table: {len(ref)} rows; hash(name)==opcode: {ok_name}; opcode is an exe class: {in_exe}; "
          f"same name as exe: {agree}")
    bad = [(hex(op), n, by_op.get(op) or "/".join(sorted(ident_by_hash.get(op, [])))) for op, n in ref.items() if h31(n) != op]
    print(f"rows whose name does not hash to its opcode: {len(bad)}; first few:", bad[:6])
    print(f"exe classes missing from reference: {len(set(by_op) - set(ref))}")
    src_count = collections.Counter()
    for op, n in ref.items():
        src_count[source.get(n, "NOT IN EXE")] += 1
    print(f"reference names found in exe as: {dict(src_count)}")
    missing = [n for op, n in ref.items() if n not in source]
    print(f"   examples not in exe: {missing[:10]}")

if "--observed" in sys.argv:
    seen = collections.Counter()
    for line in open(sys.argv[sys.argv.index("--observed") + 1]):
        a = bytes.fromhex(json.loads(line)["args_hex"])
        if len(a) >= 8:
            seen[struct.unpack_from(">I", a, 4)[0]] += 1
    named = sum(1 for o in seen if o in by_op)
    print(f"observed opcodes: {len(seen)}; named by exe classes: {named}")
    for o, n in seen.most_common():
        if o not in by_op:
            print(f"   unnamed {o:#010x} x{n}: string-hash candidates {sorted(ident_by_hash.get(o, []))}")
