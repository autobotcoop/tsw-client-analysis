"""Name virtual functions by their class, from MSVC RTTI (vtables + class hierarchy), static analysis of the exe.

Run (main venv):  python -I tools/ghidra/rtti_names.py
- Finds every vtable through its CompleteObjectLocator (signature 0, TypeDescriptor ".?AV"/".?AU", CHD).
- Class names are demangled from the TypeDescriptor (".?AVPlayerAgentProxy_t@BassiNet_n@@" ->
  BassiNet_n::PlayerAgentProxy_t); template classes get their base name plus a short hash.
- A function that appears only in one class's vtables is named <Class>::vf<slot> (slot in the primary vtable, or
  vf<slot>_at<offset> if it only appears in a secondary vtable). A function shared by several classes goes to the
  class that is a base of all the others (inherited, not overridden); otherwise it is skipped.
- Only still-default-named functions that are not in our other name lists. Generic stubs used by many unrelated
  classes (no common base) are skipped.
Writes tools/ghidra/rtti_names.tsv (as_names.tsv format) and prints statistics and a sample.
"""
import os, json, struct, re, zlib, collections, random
import pefile
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
P = lambda *a: os.path.join(PROJ, *a)
pe = pefile.PE(P("TheSecretWorldDX11.exe"), fast_load=True)
img = bytes(pe.get_memory_mapped_image()); B = pe.OPTIONAL_HEADER.ImageBase
u = lambda va: struct.unpack_from("<I", img, va - B)[0] if 0 <= va - B <= len(img) - 4 else None

idx = json.load(open(P("decomp_raw", "decompile-index.json"), encoding="utf-8"))["functions"]
fnames = {int(f["address"], 16): f["name"] for f in idx if f["status"] in ("written", "failed")}
ours = set()
for fn in ("as_names.tsv", "net_names.tsv", "as_impl_names.tsv", "debug_names.tsv"):
    p = P("tools", "ghidra", fn)
    if os.path.exists(p):
        ours |= {int(l.split("\t", 1)[0], 16) for l in open(p, encoding="utf-8") if l.strip() and not l.startswith("#")}

def td_name(td):
    raw = img[td + 8 - B: td + 8 - B + 512].split(b"\0", 1)[0].decode("latin1")
    return raw if raw.startswith((".?AV", ".?AU")) else None
# type names whose 4-digit short name another type name shares: these get 8 digits
LONG = set()
def demangle(m):
    body = m[4:]
    if body.endswith("@@"): body = body[:-2]
    if "?$" in body or "?A" in body:                       # templates / anonymous namespaces: keep it readable
        base = re.search(r"\?\$([A-Za-z_]\w*)", body)
        crc = zlib.crc32(m.encode())
        digits = f"{crc:08x}" if m in LONG else f"{crc & 0xffff:04x}"
        name = (base.group(1) if base else "anon") + "_T" + digits
        return name
    parts = [x for x in body.split("@") if x]
    return "::".join(re.sub(r"\W", "_", x) for x in reversed(parts))
def shared_names(image):
    """The type names of an image (cut at 512 characters as in td_name) that share a
    short name with another."""
    seen = collections.defaultdict(set)
    for t in re.findall(rb"\.\?A[VU][^\0]{1,508}", image):
        seen[demangle(t.decode("latin1"))].add(t.decode("latin1"))
    return {m for ms in seen.values() if len(ms) > 1 for m in ms}
LONG |= shared_names(img)

rdata = [s for s in pe.sections if s.Name.rstrip(b"\0") == b".rdata"][0]
r0, r1 = B + rdata.VirtualAddress, B + rdata.VirtualAddress + rdata.Misc_VirtualSize
vt_slots = collections.defaultdict(list)       # func -> [(class, offset, slot)]
bases = {}                                      # class -> set of base classes (incl. itself)
first_base = {}                                 # class -> primary base class (BaseClassArray[1])
prim_vt = {}                                    # class -> [func per slot] of its primary vtable (object offset 0)
nvt = 0
for off in range(r0, r1 - 4, 4):
    col = u(off)
    if col is None or not (r0 <= col < r1) or u(col) != 0: continue
    td = u(col + 12); chd = u(col + 16)
    if td is None or chd is None: continue
    try:
        m = td_name(td)
    except Exception:
        continue
    if not m: continue
    cls = demangle(m); obj_off = u(col + 4)
    if cls not in bases:
        bs = {cls}
        try:
            n, bca = u(chd + 8), u(chd + 12)
            if n and n < 200 and bca:
                for i in range(n):
                    bcd = u(bca + 4 * i); btd = u(bcd)
                    bm = td_name(btd)
                    if bm:
                        bs.add(demangle(bm))
                        if i == 1: first_base[cls] = demangle(bm)
        except Exception:
            pass
        bases[cls] = bs
    vt = off + 4; nvt += 1
    slots = []
    for s in range(1024):
        f = u(vt + 4 * s)
        if f not in fnames: break
        vt_slots[f].append((cls, obj_off, s)); slots.append(f)
    if obj_off == 0 and cls not in prim_vt: prim_vt[cls] = slots

def owner_of(f):
    """Class owning function f: its single class, or the one class that is a base of all classes using it."""
    classes = {c for c, _, _ in vt_slots.get(f, ())}
    if len(classes) == 1: return next(iter(classes))
    common = [c for c in classes if all(c in bases.get(o, {o}) for o in classes)]
    return common[0] if len(common) == 1 else None


def main():
    rows, stats = [], collections.Counter()
    for f, occ in vt_slots.items():
        if not fnames[f].startswith("FUN_") or f in ours:
            stats["already named"] += 1; continue
        classes = {c for c, _, _ in occ}
        owner = owner_of(f)
        if owner is None:
            stats["shared, no common base (skipped)"] += 1; continue
        if len(classes) > 1: stats["shared -> common base"] += 1
        prim = sorted(s for c, o, s in occ if c == owner and o == 0)
        if prim:
            name = f"vf{prim[0]}"
        else:
            sec = sorted((o, s) for c, o, s in occ if c == owner)
            name = f"vf{sec[0][1]}_at{sec[0][0]:x}" if sec else None
        if not name: stats["owner slot not found"] += 1; continue
        rows.append((f, owner, name, f"Virtual function of {owner} (vtable slot {name[2:]}); named from MSVC RTTI "
                                  f"(tools/ghidra/rtti_names.py). In {len(classes)} class vtable(s)."))
        stats["named"] += 1
    rows.sort()
    with open(P("tools", "ghidra", "rtti_names.tsv"), "w", encoding="utf-8") as fh:
        fh.write("# address\tnamespace\tname\tcomment\n")
        for a, ns, n, c in rows: fh.write(f"{a:#x}\t{ns}\t{n}\t{c}\n")
    print(f"vtables {nvt}, classes {len(bases)}, functions in vtables {len(vt_slots)}")
    print(dict(stats))
    funcom = sum(1 for a, *_ in rows if 0x401000 <= a < 0x10a0e20)
    print(f"names proposed: {len(rows)} (in the Funcom range: {funcom}) -> tools/ghidra/rtti_names.tsv")
    random.seed(5)
    for a, ns, n, c in random.sample(rows, min(12, len(rows))): print(f"   {a:#x}  {ns}::{n}")

if __name__ == "__main__":       # imported by ctor_dtor_names.py and name_anchors.py for the vtable data only
    main()