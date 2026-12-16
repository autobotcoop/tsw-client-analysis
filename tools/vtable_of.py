"""Find a C++ class's vtable(s) via MSVC RTTI, and flag methods that read from a BinaryStream.

MSVC x86 RTTI: TypeDescriptor = {pVFTable, spare, ".?AVName@@"}; CompleteObjectLocator =
{sig, offset, cdOffset, pTypeDescriptor, pClassHierarchy}; the vtable is preceded by a pointer
to its COL. Reads of BinaryStream data go through FUN_00896020 (read bytes) in the client.
Usage: python -I vtable_of.py <ClassName> [--slots N]
"""
import os, sys, re, struct
import pefile

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = os.path.join(PROJ, "decomp_raw", "functions")
pe = pefile.PE(os.path.join(PROJ, "TheSecretWorldDX11.exe"), fast_load=True)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t0, t1 = B + text.VirtualAddress, B + text.VirtualAddress + text.Misc_VirtualSize

name = sys.argv[1]
slots = int(sys.argv[sys.argv.index("--slots") + 1]) if "--slots" in sys.argv else 24
mangled = f".?AV{name}@@".encode()
o = img.find(mangled + b"\0")
if o == -1:
    mangled = f".?AU{name}@@".encode(); o = img.find(mangled + b"\0")
assert o != -1, "RTTI name not found"
td = B + o - 8
print(f"TypeDescriptor {td:#x}")
cols = []
k = td.to_bytes(4, "little"); p = img.find(k)
while p != -1:
    sig, off, cd = struct.unpack_from("<III", img, p - 12) if p >= 12 else (9, 0, 0)
    if sig == 0 and p - 12 >= 0:
        cols.append((B + p - 12, off))
    p = img.find(k, p + 1)
for col, off in cols:
    kc = col.to_bytes(4, "little"); q = img.find(kc)
    while q != -1:
        vt = B + q + 4
        print(f"COL {col:#x} (this-offset {off}) -> vtable {vt:#x}")
        for i in range(slots):
            f = struct.unpack_from("<I", img, vt - B + 4 * i)[0]
            if not (t0 <= f < t1):
                break
            path = os.path.join(FUNCS, f"{f:#x}.c")
            reads = writes = 0; hint = ""
            if os.path.exists(path):
                body = open(path, encoding="utf-8", errors="replace").read()
                reads = body.count("FUN_00896020(")
                writes = body.count("FUN_00895f90(")
                m = re.search(r'"([^"]{6,60})"', body.split("not original source", 1)[-1])
                hint = m.group(1) if m else ""
            flag = "  <-- reads stream" if reads >= 2 else ("  <-- writes stream" if writes >= 2 else "")
            print(f"   [{i:2}] {f:#x}  reads={reads:3} writes={writes:3}{flag}  {hint[:50]}")
        q = img.find(kc, q + 1)
