"""Extract the stat enum (Enums.Stat, "stats::e_<Name>" -> id) from the client's registration function 0xf4b850.

Pattern per entry: push 0x3a; push <"stats::e_Name">; call strrchr ... mov esi, <id>; call 0xbbafa0.
Writes protocol/stat_names.json {id: name}. Run with the project venv (capstone, pefile).
"""
import os, json, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pe = pefile.PE(os.path.join(PROJ, "TheSecretWorldDX11.exe"), fast_load=True)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
FUNC, CALL_REG = 0xf4b850, 0xbbafa0

idx = json.load(open(os.path.join(PROJ, "decomp_raw", "decompile-index.json"), encoding="utf-8"))["functions"]
end = next(max(int(r["end"], 16) for r in f["body"]["ranges"]) for f in idx if f["address"] == hex(FUNC))

def cstr(va):
    o = va - B; e = img.find(b"\0", o)
    return bytes(img[o:e]).decode("latin1")

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
names, pending, esi = {}, None, None
for ins in md.disasm(bytes(img[FUNC - B:end - B + 1]), FUNC):
    ops = ins.operands
    if ins.mnemonic == "push" and ops and ops[0].type == X86_OP_IMM:
        v = ops[0].imm & 0xffffffff
        if 0x1000000 <= v < 0x2000000:
            try:
                s = cstr(v)
                if s.startswith("stats::e_"): pending = s[len("stats::"):]
            except Exception:
                pass
    elif ins.mnemonic == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG and ins.reg_name(ops[0].reg) == "esi":
        esi = (ops[1].imm & 0xffffffff) if ops[1].type == X86_OP_IMM else None
    elif ins.mnemonic == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG and ins.reg_name(ops[0].reg) == "esi":
        esi = None
    elif ins.mnemonic == "xor" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG \
            and ops[0].reg == ops[1].reg and ins.reg_name(ops[0].reg) == "esi":
        esi = 0                                   # value 0 is loaded with xor esi, esi
    elif ins.mnemonic == "call" and ops and ops[0].type == X86_OP_IMM and (ops[0].imm & 0xffffffff) == CALL_REG:
        if pending is not None and esi is not None:
            names.setdefault(esi, pending)
        pending, esi = None, None

# Second source: one static initializer per stat object (all stats, not just the UI enum):
#   push <"Name">; mov eax, <obj+8>; mov dword [obj], <id>; mov dword [obj+4], ...; call 0x9838c0
INIT = 0x9838c0
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
raw = bytes(img)
import re
full = {}
labels = {}                                  # stat object address -> name (for Ghidra data labels)
PAT = re.compile(rb"\x68(.{4})\xb8(.{4})\xc7\x05(.{4})(.{4})", re.S)
for m in PAT.finditer(raw, t0, t1):
    sva, eax, obj, sid = (int.from_bytes(g, "little") for g in m.groups())
    if obj != eax - 8 or not (0x1000000 <= sva < 0x2000000): continue
    # the INIT call must follow within the next few instructions
    tail = raw[m.end():m.end() + 24]
    k = tail.find(b"\xe8")
    if k < 0 or B + m.end() + k + 5 + int.from_bytes(tail[k + 1:k + 5], "little", signed=True) != INIT: continue
    try: name = cstr(sva)
    except Exception: continue
    if name and name.replace("_", "").isalnum():
        full.setdefault(sid, name)
        labels.setdefault(obj, (name, sid))
print(f"static stat objects: {len(full)}; UI enum: {len(names)}")
agree = sum(1 for k, v in names.items() if full.get(k) and ("e_" + full[k]).lower() == v.lower())
print(f"UI enum entries whose id has the same name in the static table: {agree}/{len(names)}")
for k, v in full.items():                     # the static stat objects are authoritative; the UI enum only fills gaps
    names[k] = "e_" + v

lab = os.path.join(PROJ, "tools", "ghidra", "stat_labels.tsv")
with open(lab, "w", encoding="utf-8") as f:
    f.write("# address\tnamespace\tname\tcomment\n")
    for a in sorted(labels):
        n, sid = labels[a]
        f.write(f"{a:#x}\tStat\te_{n}\tStat object, id {sid} ({sid:#x}).\n")
print(f"{len(labels)} stat object labels -> {lab}")

out = os.path.join(PROJ, "protocol", "stat_names.json")
json.dump({str(k): v for k, v in sorted(names.items())}, open(out, "w"), indent=1)
print(f"{len(names)} stats -> {out}")
for k in (27, 0x1b, 54, 1372, 1334, 2000477):
    print(k, names.get(k))
