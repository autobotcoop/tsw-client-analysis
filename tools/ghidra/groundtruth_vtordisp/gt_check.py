"""Ground-truth check of the RPC handler owner rule (Rev 1.29) and the thunk-adjustment check with tie rule (Rev 1.30
draft) on a VC++ 2010 test binary. Same algorithms as sop_gates (RTTI scan as rtti_names.py, _handler_owner, _vtordisp
shape, blocked folded thunks, vtable-less intermediates) applied to every slot of the handler base's table; the answer
key is the linker map: the class qualifier of the symbol at each handler address (and of each $4 vtordisp thunk symbol).
Usage: python -I gt_check.py <exe> <map>"""
import sys, re, struct, collections
import pefile, capstone

exe, mapf = sys.argv[1], sys.argv[2]
pe = pefile.PE(exe, fast_load=True); img = bytes(pe.get_memory_mapped_image()); B0 = pe.OPTIONAL_HEADER.ImageBase
u = lambda va: struct.unpack_from("<I", img, va - B0)[0] if 0 <= va - B0 <= len(img) - 4 else None
s32 = lambda v: v - (1 << 32) if v >= 1 << 31 else v
sec = {s.Name.rstrip(b"\0"): (B0 + s.VirtualAddress, B0 + s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections}
t0, t1 = sec[b".text"]; r0, r1 = sec[b".rdata"]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

def ins_at(va, n=4):
    return list(md.disasm(img[va - B0: va - B0 + 32], va))[:n]

def vtordisp(va):                                    # sop_gates._vtordisp, same exact shapes
    ins = ins_at(va, 3)
    k = next((i for i, x in enumerate(ins) if x.mnemonic == "jmp"), None)
    if k is None: return None
    ins = ins[:k + 1]
    if len(ins) not in (2, 3) or ins[0].mnemonic != "sub" or ins[0].op_str != "ecx, dword ptr [ecx - 4]": return None
    if not re.fullmatch(r"0x[0-9a-f]+", ins[-1].op_str): return None
    if len(ins) == 3 and not (ins[1].mnemonic == "sub" and re.fullmatch(r"ecx, (0x[0-9a-f]+|\d+)", ins[1].op_str)): return None
    return int(ins[-1].op_str, 16), (int(ins[1].op_str.split(", ")[1], 0) if len(ins) == 3 else 0)

def td_name(td):
    raw = img[td + 8 - B0: td + 8 - B0 + 256].split(b"\0", 1)[0].decode("latin1")
    return raw if raw.startswith((".?AV", ".?AU")) else None

def demangle(m):                                     # rtti_names.demangle for plain (non-template) names
    body = m[4:]
    if body.endswith("@@"): body = body[:-2]
    return "::".join(reversed([x for x in body.split("@") if x]))

# --- RTTI scan (as rtti_names.py) ---
vts, bases, pmd, chd_names = {}, {}, {}, {}
for off in range(r0, r1 - 4, 4):
    col = u(off)
    if col is None or not (r0 <= col < r1) or u(col) != 0: continue
    td, chd = u(col + 12), u(col + 16)
    if td is None or chd is None or not (r0 <= td or True): continue
    try: m = td_name(td)
    except Exception: continue
    if not m: continue
    cls = demangle(m); oo = u(col + 4)
    if cls not in bases:
        n, bca = u(chd + 8), u(chd + 12); lst = []; d = {}
        for i in range(n):
            bcd = u(bca + 4 * i); bn = demangle(td_name(u(bcd)))
            lst.append((bn, u(bcd + 4))); d.setdefault(bn, (s32(u(bcd + 8)), s32(u(bcd + 12)), s32(u(bcd + 16))))
        bases[cls] = {x for x, _ in lst}; pmd[cls] = d; chd_names[cls] = lst
    slots = []
    va = off + 4
    while True:
        f = u(va + 4 * len(slots))
        if f is None or not (t0 <= f < t1): break
        slots.append(f)
    vts[(cls, oo)] = slots
bycls = collections.defaultdict(list)
for (c, o), sl in vts.items(): bycls[c].append((o, len(sl)))
bindings = collections.defaultdict(list)
for (c, o), sl in vts.items():
    for k, f in enumerate(sl): bindings[f].append((c, o, k))

# --- answer key from the map ---
sym_at = collections.defaultdict(list)
for line in open(mapf, encoding="latin1"):
    m = re.match(r"\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s", line, re.I)
    if m: sym_at[int(m.group(2), 16)].append(m.group(1))
def sym_class(s):
    m = re.match(r"\?{1,2}[\w$]+@((?:[\w]+@)+)@", s)
    return "::".join(reversed(m.group(1).split("@")[:-1])) if m else None

B = "tns::Iface_i"; D = "tns::Dispatch_t"
nB = len(vts[(B, 0)]); print(f"handler base {B}: {nB} slots; classes deriving from it:",
                              sorted(c for c in bases if B in bases[c] and c != B))

def owner_of(classes):                               # sop_gates._handler_owner
    if len(classes) == 1: return classes[0]
    return next((c for c in classes if all(c in bases.get(o, {o}) for o in classes)), None)

paths, blocked, notthunk = collections.defaultdict(list), collections.defaultdict(set), collections.Counter()
for k in range(nB):
    for C in sorted(bases):
        if B not in bases[C] or C in (B, D): continue
        tabs = [o for o, n in bycls[C] if n == nB]
        if len(tabs) != 1: continue
        e = vts[(C, tabs[0])][k]
        vt = vtordisp(e)
        if any(s != k or len(vts[(c2, o2)]) != nB for c2, o2, s in bindings[e]):
            if vt: blocked[vt[0]].add(C)
            continue
        if not vt: notthunk[C] += 1; continue
        paths[vt[0]].append({"class": C, "slot": k, "T": tabs[0], "adjust": vt[1], "thunk": e})

res = collections.Counter(); rows = []
for X, ps in sorted(paths.items()):
    truth = sorted({sym_class(s) for s in sym_at.get(X, []) if sym_class(s)})
    slots = {p["slot"] for p in ps}; classes = sorted({p["class"] for p in ps})
    owner = owner_of(classes)
    if len(slots) > 1: decision = "QUARANTINED_SHARED_ICF (several slots)"
    elif blocked.get(X): decision = "[UNRESOLVED] folded-thunk reacher"
    elif owner is None: decision = "[UNRESOLVED] owner not determined"
    else:
        hidden = [p for i, (p, n) in enumerate(chd_names[owner]) if i and p != B and
                  B in {q for q, _ in chd_names[owner][i + 1:i + 1 + n]} and p not in bases]
        if hidden: decision = "[UNRESOLVED] hidden intermediate"
        else:
            def fits(P):
                tP = [o for o, n in bycls[P] if n == nB]
                return len(tP) == 1 and all(P in pmd[p["class"]] and pmd[p["class"]][P][1] == -1 and
                                            p["T"] - p["adjust"] == pmd[p["class"]][P][0] + tP[0] for p in ps)
            if not fits(owner): decision = "[UNRESOLVED] thunk check fails"
            else:
                cands = {q for p in ps for q in bases[p["class"]] if q != B and B in bases.get(q, ())}
                others = [P for P in sorted(cands) if P != owner and fits(P)]
                k = next(iter(slots))
                defines = [P for P in others if (lambda e: e == X or (vtordisp(e) or (None,))[0] == X)(
                           vts[(P, [o for o, n in bycls[P] if n == nB][0])][k])]
                decision = "[UNRESOLVED] tie not resolved" if defines else f"NAMED {owner}"
    if decision.startswith("NAMED"):
        r = "agree" if truth == [decision[6:]] else f"DISAGREE (truth {truth})"
    else:
        r = "refused" + (" (truth folded/multiple: " + ",".join(truth) + ")" if len(truth) != 1 else f" (truth {truth[0]})")
    res[decision.split(" ")[0] + " / " + r.split(" ")[0]] += 1
    rows.append((hex(X), sorted(slots), classes, decision, r))
# answer-key consistency: each $4 thunk symbol names the same class as its target's symbol
tk = collections.Counter()
for X, ps in paths.items():
    tx = {sym_class(s) for s in sym_at.get(X, [])}
    for p in ps:
        for s in sym_at.get(p["thunk"], []):
            if "$4" in s: tk["thunk symbol class matches target" if sym_class(s) in tx else "thunk symbol class differs"] += 1
print("paths", sum(len(v) for v in paths.values()), "| handlers", len(paths), "| non-thunk entries skipped", dict(notthunk))
print("results:", dict(res)); print("answer key ($4 symbols vs targets):", dict(tk))
for r_ in rows: print("  ", r_)
