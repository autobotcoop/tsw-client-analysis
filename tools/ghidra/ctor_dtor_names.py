"""Name constructors and destructors from the vtable stores they contain (static analysis of the exe).

Run (main venv, after rtti_names.py):  python -I tools/ghidra/ctor_dtor_names.py
A constructor stores its class's vtable into the object last (after its bases'); a destructor stores it first
(then its bases'). Scans .text for "mov dword ptr [reg], imm32" (C7 /0, mod 00) and "mov dword ptr [reg+disp8], imm32"
where imm32 is a vtable start found through RTTI, groups the stores per function, and:
  - keeps functions whose offset-0 stores all belong to one inheritance chain (each class a base of the next or
    the previous) and that are small (< MAX_SIZE bytes; big functions are usually factories inlining a new object);
  - ctor: the chain goes base -> derived (owner = last class); dtor: derived -> base (owner = first class);
    a single store: Class::ctor_or_dtor.
Only still-default-named functions not in other name lists. Validated against functions whose debug strings name
them as a constructor/destructor (Class::Class / Class::~Class). Writes tools/ghidra/ctor_names.tsv.
"""
import os, re, json, struct, bisect, collections, importlib.util, io, contextlib
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
P = lambda *a: os.path.join(PROJ, *a)
MAX_SIZE = 0x400

spec = importlib.util.spec_from_file_location("rn", P("tools", "ghidra", "rtti_names.py"))
rn = importlib.util.module_from_spec(spec)
with contextlib.redirect_stdout(io.StringIO()):
    spec.loader.exec_module(rn)                          # also rewrites rtti_names.tsv (same content)
img, B, u, pe = rn.img, rn.B, rn.u, rn.pe

# vtable start -> (class, object offset)
vtables = {}
r0, r1 = rn.r0, rn.r1
for off in range(r0, r1 - 4, 4):
    col = u(off)
    if col is None or not (r0 <= col < r1) or u(col) != 0: continue
    td = u(col + 12)
    try:
        m = rn.td_name(td) if td else None
    except Exception:
        m = None
    if m: vtables[off + 4] = (rn.demangle(m), u(col + 4))

idx = json.load(open(P("decomp_raw", "decompile-index.json"), encoding="utf-8"))["functions"]
fr = sorted((int(f["address"], 16), max(int(r["end"], 16) for r in f["body"]["ranges"]), f["name"])
            for f in idx if (f.get("body") or {}).get("ranges"))
starts = [a for a, _, _ in fr]
def func_of(va):
    i = bisect.bisect_right(starts, va) - 1
    return fr[i] if i >= 0 and fr[i][0] <= va <= fr[i][1] else None

text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
stores = collections.defaultdict(list)          # function start -> [(insn va, class, obj offset, field disp)]
o = t0
while True:
    o = img.find(b"\xc7", o, t1)
    if o == -1: break
    modrm = img[o + 1]; mod, reg, rm = modrm >> 6, (modrm >> 3) & 7, modrm & 7
    imm = None; disp = 0
    if reg == 0 and mod == 0 and rm not in (4, 5): imm = struct.unpack_from("<I", img, o + 2)[0]
    elif reg == 0 and mod == 1 and rm != 4: disp = img[o + 2]; imm = struct.unpack_from("<I", img, o + 3)[0]
    if imm in vtables:
        f = func_of(B + o)
        if f: stores[f[0]].append((B + o, *vtables[imm], disp))
    o += 1

taken = set()
for fn in ("as_names.tsv", "net_names.tsv", "as_impl_names.tsv", "debug_names.tsv", "rtti_names.tsv", "source_names.tsv"):
    p = P("tools", "ghidra", fn)
    if os.path.exists(p):
        taken |= {int(l.split("\t", 1)[0], 16) for l in open(p, encoding="utf-8") if l.strip() and not l.startswith("#")}
size = {a: e - a + 1 for a, e, _ in fr}; fname = {a: n for a, _, n in fr}

def classify(seq):
    """seq: classes stored at object offset 0, in code order. Returns (kind, owner) or None."""
    chain = [c for i, c in enumerate(seq) if i == 0 or c != seq[i - 1]]
    if len(chain) == 1: return ("ctor_or_dtor", chain[0])
    isbase = lambda b, d: b in rn.bases.get(d, {d}) and b != d
    if all(isbase(chain[i], chain[i + 1]) for i in range(len(chain) - 1)): return ("ctor", chain[-1])
    if all(isbase(chain[i + 1], chain[i]) for i in range(len(chain) - 1)): return ("dtor", chain[0])
    return None

# call graph from direct calls (E8 rel32) -> callers of each function
ALLOCS = {0x40d550, 0x882d10}                    # operator new / aligned allocation
callers = collections.defaultdict(set); calls_alloc = set()
o = t0
while True:
    o = img.find(b"\xe8", o, t1)
    if o == -1: break
    tgt = B + o + 5 + struct.unpack_from("<i", img, o + 1)[0]
    if tgt in size:
        f = func_of(B + o)
        if f:
            callers[tgt].add(f[0])
            if tgt in ALLOCS: calls_alloc.add(f[0])
    o += 1
def evidence(fa, owner):
    """'dtor' if the class's slot-0 function (scalar deleting destructor) calls it; 'ctor' if a caller also allocates."""
    vf0 = (rn.prim_vt.get(owner) or [None])[0]
    if vf0 is not None and vf0 in callers[fa]: return "dtor"
    if callers[fa] & calls_alloc: return "ctor"
    return None

# per function with vtable stores: kind from the store order (body evidence) and from callers (call-graph evidence)
order_kind, call_kind, too_large = {}, {}, set()
for fa, st in stores.items():
    seq = [c for _, c, objoff, disp in sorted(st) if objoff == 0 and disp == 0]
    if not seq: continue
    if size.get(fa, 0) > MAX_SIZE: too_large.add(fa); continue
    res = classify(seq)
    if not res: continue
    order_kind[fa] = res
    call_kind[fa] = evidence(fa, res[1])

def main():
    rows, stats = [], collections.Counter()
    predictions = {}
    for fa, st in stores.items():
        seq = [c for _, c, objoff, disp in sorted(st) if objoff == 0 and disp == 0]
        if not seq: stats["only secondary-vtable stores"] += 1; continue
        if fa in too_large: stats["too large (likely factory)"] += 1; continue
        if fa not in order_kind: stats["stores of unrelated classes"] += 1; continue
        res, ev = order_kind[fa], call_kind[fa]
        if res[0] == "ctor_or_dtor" and ev:
            res = (ev, res[1]); stats[f"ctor_or_dtor resolved to {ev} by call evidence"] += 1
        elif res[0] in ("ctor", "dtor") and ev:
            stats["store order and call evidence " + ("agree" if ev == res[0] else "disagree")] += 1
            if ev != res[0]: res = ("ctor_or_dtor", res[1])
        predictions[fa] = res
        if not fname.get(fa, "").startswith("FUN_") or fa in taken: stats["already named"] += 1; continue
        kind, owner = res
        rows.append((fa, owner, kind, f"{kind.replace('_', ' ')} of {owner}, from the order of its vtable stores "
                                       f"(tools/ghidra/ctor_dtor_names.py)."))
        stats[kind] += 1

    # validation against debug-string names Class::Class / Class::~Class
    check = collections.Counter()
    for l in open(P("tools", "ghidra", "debug_names.tsv"), encoding="utf-8"):
        if l.startswith("#") or not l.strip(): continue
        a, ns, n, _ = l.rstrip("\n").split("\t", 3); a = int(a, 16)
        cls = ns.split("::")[-1]
        truth = "ctor" if n == cls else "dtor" if n == "~" + cls else None
        if truth and a in predictions:
            kind, owner = predictions[a]
            ok_cls = owner.split("::")[-1] == cls
            ok_kind = kind == truth or kind == "ctor_or_dtor"
            check["class+kind ok" if ok_cls and ok_kind else "class ok, kind wrong" if ok_cls else "class wrong"] += 1
    rows.sort()
    with open(P("tools", "ghidra", "ctor_names.tsv"), "w", encoding="utf-8") as fh:
        fh.write("# address\tnamespace\tname\tcomment\n")
        for r in rows: fh.write(f"{r[0]:#x}\t{r[1]}\t{r[2]}\t{r[3]}\n")
    print(f"vtables {len(vtables)}; functions with vtable stores {len(stores)}")
    print(dict(stats))
    print(f"validation against debug-string ctor/dtor names: {dict(check)}")
    print(f"names proposed: {len(rows)} -> tools/ghidra/ctor_names.tsv")
    for r in rows[::max(1, len(rows) // 10)][:10]: print(f"   {r[0]:#x}  {r[1]}::{r[2]}")

if __name__ == "__main__":       # imported by name_anchors.py for order_kind / call_kind only
    main()