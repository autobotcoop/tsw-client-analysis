"""Recover the BCC command class map: id -> (name, factory, C++ class, Read function).

Registrations (0x60fb60, 0x9b8740):  FUN_0040cf40("<name>") ; local_2c = <id> ; *FUN_00664df0() = <factory>
Factory -> constructor sets <Class>::vftable; command Read = vtable slot 36 (offset 0x90, called from
the BCC reader 0x540a00). Writes protocol/bcc_commands.json.
Usage: python -I cmd_classes.py
"""
import os, re, json, struct, subprocess, sys
import pefile

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = os.path.join(PROJ, "decomp_raw", "functions")
img = pefile.PE(os.path.join(PROJ, "TheSecretWorldDX11.exe"), fast_load=True).get_memory_mapped_image()
B = 0x400000
def src(a):
    p = os.path.join(FUNCS, f"{a:#x}.c")
    return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""

ENTRY = re.compile(r'FUN_0040cf40\("([^"]+)",(?:0x[0-9a-f]+|\d+)\);\s*local_\w+ = (0x[0-9a-f]+|\d+);\s*'
                   r'\w+ = \(undefined4 \*\)FUN_00664df0\(\);\s*\*\w+ = (?:&)?(?:FUN|LAB)_([0-9a-f]{8});', re.S)
cmds = {}
for reg in (0x60fb60, 0x9b8740):
    for name, cid, fac in ENTRY.findall(src(reg)):
        cmds[int(cid, 0)] = {"name": name, "factory": int(fac, 16)}

VFT = re.compile(r"(\w+(?:::\w+)*)::vftable")
CALL = re.compile(r"FUN_([0-9a-f]{8})\(")
def find_vtable_class(fn, depth=0):
    s = src(fn)
    m = VFT.findall(s.split("not original source", 1)[-1])
    if m:
        return m[-1]          # last vftable assignment = most-derived class in a ctor
    if depth < 2:
        for c in CALL.findall(s.split("not original source", 1)[-1])[:6]:
            r = find_vtable_class(int(c, 16), depth + 1)
            if r: return r
    return None

def vtable_addr(cls):
    parts = cls.split("::")
    mangled = ".?AV" + "@".join(reversed(parts)) + "@@"
    o = img.find(mangled.encode() + b"\0")
    if o == -1: return None
    td = (B + o - 8).to_bytes(4, "little"); p = img.find(td)
    while p != -1:
        if struct.unpack_from("<I", img, p - 12)[0] == 0 and struct.unpack_from("<I", img, p - 8)[0] == 0:
            q = img.find((B + p - 12).to_bytes(4, "little"))
            if q != -1: return B + q + 4
        p = img.find(td, p + 1)
    return None

for cid, c in sorted(cmds.items()):
    cls = find_vtable_class(c["factory"])
    c["class"] = cls
    vt = vtable_addr(cls) if cls else None
    c["vtable"] = hex(vt) if vt else None
    c["read"] = hex(struct.unpack_from("<I", img, vt - B + 0x90)[0]) if vt else None
    c["factory"] = hex(c["factory"])
json.dump({str(k): v for k, v in sorted(cmds.items())}, open(os.path.join(PROJ, "protocol", "bcc_commands.json"), "w"), indent=1)
print(f"{len(cmds)} command classes")
for cid, c in sorted(cmds.items()):
    print(f"  {cid:4} {c['name']:34} {c['class'] or '?':38} read={c['read']}")
