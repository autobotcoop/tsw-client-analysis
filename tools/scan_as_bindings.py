"""Scan TheSecretWorldDX11.exe for Scaleform ActionScript native bindings.

Pattern (MSVC, observed at 0xb9dd30):
    6a LL | 68 LL 00 00 00     push len
    68 SS SS SS SS             push offset "Name"     (len(Name) == LL)
    ...                        lea ecx, [...]
    e8 ....                    call make_string
    [5x | 6a xx]               optional push
    b8 HH HH HH HH             mov eax, handler        <- native implementation
    ...
    e8 ....                    call register_helper (type depends on signature)

Class names come from functions that push "com.*"/"GUI.*" strings and set an
ActionScriptClassDecl<asc::X> vftable; the registration function calls them.

Outputs JSON: {classes: [...], bindings: [...]}.
"""
import json, re, sys, bisect
import pefile

EXE = r"C:\TSW_Analysis\ghidra_work\TheSecretWorldDX11.exe"
INDEX = r"C:\TSW_Analysis\ghidra_work\decomp_raw\decompile-index.json"
FUNCS = r"C:\TSW_Analysis\ghidra_work\decomp_raw\functions"
OUT = sys.argv[1]

pe = pefile.PE(EXE, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
TEXT = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t_va = BASE + TEXT.VirtualAddress
code = TEXT.get_data()
img = pe.get_memory_mapped_image()

def cstr(va, maxlen=200):
    off = va - BASE
    if off < 0 or off >= len(img):
        return None
    end = img.find(b"\0", off, off + maxlen)
    if end < 0:
        return None
    try:
        return img[off:end].decode("ascii")
    except UnicodeDecodeError:
        return None

# function ranges from the decompile index
idx = json.load(open(INDEX, encoding="utf-8"))
starts, ends, names = [], [], {}
for f in idx["functions"]:
    if not f["address"].startswith("0x"):
        continue  # EXTERNAL:... imports
    a = int(f["address"], 16)
    names[a] = f["name"]
    rng = (f.get("body") or {}).get("ranges") or []
    if rng:
        starts.append(int(rng[0]["start"], 16))
        ends.append(max(int(r["end"], 16) for r in rng))
order = sorted(range(len(starts)), key=lambda i: starts[i])
starts = [starts[i] for i in order]
ends = [ends[i] for i in order]
func_starts = set(names)

def containing(va):
    i = bisect.bisect_right(starts, va) - 1
    if i >= 0 and starts[i] <= va <= ends[i]:
        return starts[i]
    return None

def entry_like(va):
    """True if va looks like an MSVC function entry: known function, 16-byte
    aligned, or preceded by int3/nop padding or a ret."""
    if va in func_starts or va % 16 == 0:
        return True
    o = va - t_va
    if not (0 < o < len(code)):
        return False
    return code[o-1] in (0xCC, 0x90, 0xC3)

IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
CLASSNAME = re.compile(r"^(com|GUI|GUIFramework)\.[A-Za-z0-9_.]+$")

def rel_call(pos):
    if code[pos] == 0xE8:
        rel = int.from_bytes(code[pos+1:pos+5], "little", signed=True)
        return t_va + pos + 5 + rel
    return None

bindings = []
class_pushes = []  # (va, classname)
n = len(code)
for p in range(n - 10):
    if code[p] == 0xB8:
        # Pattern D (e.g. CharacterCreation @0xa4dd8a):
        #   b8 <str>  mov eax, "Name" ; 8d 75 xx lea esi ; bf <h> mov edi, handler ; call
        sva = int.from_bytes(code[p+1:p+5], "little")
        s = cstr(sva) if not (t_va <= sva < t_va + len(code)) else None
        if not s:
            continue
        va = t_va + p
        if CLASSNAME.match(s):
            class_pushes.append((va, s))
            continue
        if not IDENT.match(s) or len(s) < 3:
            continue
        handler = None
        # D1: handler loaded right before the name (bf <h> b8 <str>)
        if p >= 5 and 0xB9 <= code[p-5] <= 0xBF:
            imm = int.from_bytes(code[p-4:p], "little")
            if t_va <= imm < t_va + len(code) and entry_like(imm):
                handler = imm
        # D2: handler after the name, up to the register-helper call
        if handler is None:
            q = next((q for q in range(p + 5, min(p + 20, n - 5)) if rel_call(q) in func_starts), None)
            limit = p + 16
            if q is not None:
                r_call = next((r for r in range(q + 5, min(q + 24, n - 5)) if rel_call(r) in func_starts), None)
                limit = r_call if r_call else q + 12
            for r in range(p + 5, min(limit, n - 5)):
                if 0xB8 <= code[r] <= 0xBF and (q is None or not (q <= r < q + 5)):
                    imm = int.from_bytes(code[r+1:r+5], "little")
                    if t_va <= imm < t_va + len(code) and entry_like(imm):
                        handler = imm
                        break
        if handler is None:
            continue
        bindings.append({"site": hex(va), "function": hex(containing(va)) if containing(va) else None,
                         "name": s, "handler": hex(handler), "register_helper": None,
                         "pattern": "D", "handler_is_function": handler in func_starts})
        continue
    if code[p] != 0x68:
        continue
    sva = int.from_bytes(code[p+1:p+5], "little")
    s = cstr(sva)
    if not s:
        continue
    va = t_va + p
    if CLASSNAME.match(s):
        class_pushes.append((va, s))
        continue
    if not IDENT.match(s):
        continue
    # length push immediately before
    ln = None
    if p >= 2 and code[p-2] == 0x6A:
        ln = code[p-1]
    elif p >= 5 and code[p-5] == 0x68:
        ln = int.from_bytes(code[p-4:p], "little")
    if ln != len(s):
        continue
    # Locate make_string call (first E8 after the push) and the register-helper
    # call (next E8 after that). The handler is a `mov r32, imm32` (B8..BF) that
    # points into .text, either after make_string (pattern A, mov eax) or in
    # the bytes before the length push, after the previous call (pattern B, mov edi).
    handler = None
    helper = None
    pattern = None
    # Calls must target a known function: an imm32 like 0x00fae890 contains an
    # E8 byte that would otherwise be mistaken for a call opcode.
    q = next((q for q in range(p + 5, min(p + 30, n - 5)) if rel_call(q) in func_starts), None)
    if q is not None:
        r_call = next((r for r in range(q + 5, min(q + 40, n - 5)) if rel_call(r) in func_starts), None)
        if r_call is not None:
            helper = rel_call(r_call)
            for r in range(q + 5, r_call - 4):
                if 0xB8 <= code[r] <= 0xBF:
                    imm = int.from_bytes(code[r+1:r+5], "little")
                    if t_va <= imm < t_va + len(code) and entry_like(imm):
                        handler, pattern = imm, "A"
                        break
        if handler is None:
            lp = p - 2 if code[p-2] == 0x6A else p - 5
            # walk back to the previous call boundary (max 40 bytes)
            lo = max(lp - 40, 0)
            for back in range(lp - 5, lo, -1):
                if (code[back] == 0xE8 and rel_call(back) in func_starts
                        and rel_call(back) != 0x4022B0 and back + 5 <= lp):
                    lo = back + 5
                    break
            for r in range(lo, lp - 4):
                if 0xB8 <= code[r] <= 0xBF:
                    imm = int.from_bytes(code[r+1:r+5], "little")
                    if t_va <= imm < t_va + len(code) and entry_like(imm):
                        handler, pattern = imm, "B"
                        break
    if handler is None:
        helper = None
    bindings.append({
        "site": hex(va),
        "function": hex(containing(va)) if containing(va) else None,
        "name": s,
        "handler": hex(handler) if handler else None,
        "register_helper": hex(helper) if helper else None,
        "pattern": pattern,
        "handler_is_function": (handler in func_starts) if handler else None,
    })

# Pattern C: no immediate handler; the helper is a dedicated template
# instantiation (SFStaticFunctionObject<...>) whose ctor stores the native
# function at [obj+0x30] via `C7 4r 30 imm32`. Follow callees up to depth 3.
def callees(fstart):
    i = bisect.bisect_left(starts, fstart)
    if i >= len(starts) or starts[i] != fstart:
        return []
    out = []
    for p2 in range(fstart - t_va, ends[i] - t_va - 3):
        t = rel_call(p2)
        if t in func_starts:
            out.append(t)
    return out

def stored_fnptr(fstart):
    i = bisect.bisect_left(starts, fstart)
    if i >= len(starts) or starts[i] != fstart:
        return None
    for p2 in range(fstart - t_va, ends[i] - t_va - 6):
        if code[p2] == 0xC7 and (code[p2+1] & 0xF8) == 0x40 and code[p2+1] != 0x44 and code[p2+2] in (0x30, 0x2C):
            # +0x30: SFStaticFunctionObject (static AS methods)
            # +0x2c: SFMethodObject (instance AS methods)
            imm = int.from_bytes(code[p2+3:p2+7], "little")
            if t_va <= imm < t_va + len(code) and entry_like(imm):
                return imm
    return None

_cache = {}
def find_c(helper):
    if helper in _cache:
        return _cache[helper]
    seen, frontier, res = {helper}, [helper], None
    for _ in range(4):
        nxt = []
        for f in frontier:
            r = stored_fnptr(f)
            if r:
                res = r
                break
            for c in callees(f):
                if c not in seen and c != 0x4022B0:
                    seen.add(c); nxt.append(c)
        if res:
            break
        frontier = nxt
    _cache[helper] = res
    return res

for b in bindings:
    if b["handler"]:
        continue
    va = int(b["site"], 16); p = va - t_va
    q = next((q for q in range(p + 5, min(p + 30, n - 5)) if rel_call(q) in func_starts), None)
    if q is None:
        continue
    r_call = next((r for r in range(q + 5, min(q + 40, n - 5)) if rel_call(r) in func_starts), None)
    if r_call is None:
        continue
    helper = rel_call(r_call)
    if helper in func_starts:
        h = find_c(helper)
        if h:
            b.update(handler=hex(h), register_helper=hex(helper), pattern="C", handler_is_function=h in func_starts)

for b in bindings:
    b["handler_entry_like"] = entry_like(int(b["handler"], 16)) if b["handler"] else None

# class-decl functions: function containing a class-name push
classdecl = {}
for va, s in class_pushes:
    f = containing(va)
    if f:
        classdecl.setdefault(f, set()).add(s)

# asc:: C++ name from the decompiled file of the class-decl function
VT = re.compile(r"ActionScriptClassDecl<asc::(\w+)>")
asc_name = {}
for f in classdecl:
    try:
        txt = open(f"{FUNCS}\\{f:#x}.c", encoding="utf-8", errors="replace").read()
        m = VT.search(txt)
        if m:
            asc_name[f] = m.group(1)
    except FileNotFoundError:
        pass

# For each registration function, find which class-decl function(s) it calls.
reg_funcs = {b["function"] for b in bindings if b["function"]}
reg_class = {}
for rf in reg_funcs:
    a = int(rf, 16)
    if a in classdecl:
        reg_class.setdefault(rf, []).append(a)
    i = bisect.bisect_left(starts, a)
    e = ends[i]
    for p in range(a - t_va, e - t_va + 1):
        t = rel_call(p)
        if t in classdecl:
            reg_class.setdefault(rf, []).append(t)

classes = []
for f, ss in sorted(classdecl.items()):
    classes.append({"decl_function": hex(f), "as_class": sorted(ss),
                    "cpp_class": asc_name.get(f)})
for b in bindings:
    cds = reg_class.get(b["function"], [])
    b["as_class"] = sorted({c for cd in cds for c in classdecl[cd]})
    b["cpp_class"] = sorted({asc_name[cd] for cd in cds if cd in asc_name})

json.dump({"classes": classes, "bindings": bindings}, open(OUT, "w"), indent=1)
with_h = [b for b in bindings if b["handler"]]
print(f"class decls: {len(classes)}  identifier pushes: {len(bindings)}  "
      f"with handler: {len(with_h)}  with class: {sum(1 for b in with_h if b['as_class'])}")
