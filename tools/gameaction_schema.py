"""Rebuild per-type GameActionData stat schemas by symbolically stepping the client's static initializers.

Schema table (filled at startup): entry for type T at E = 0x1e65a68 + (T - 0xcf09) * 0x104:
  [E+0x08] = type, [E+0x0c + 4k] = stat kind k (0xff terminates), [E+0x5c+4k], [E+0xac+4k] = per-stat params.
Registrations are either CALL 0x705280 (ECX = type) + inline/CALL 0x7052c0 appends, or fully inlined
absolute stores. We step every function that writes into the table with capstone, tracking register
constants (mov/xor/or/add/inc/dec, plus the effects of 0x705280/0x7052c0), and record all stores.
Read side (0x6f4890): stat = statTable[kind] (from 0x6f2db0); stat 0x4d9/0x4da -> string, else u32.
Writes protocol/gameaction_schemas.json. Run with the project venv (capstone).
"""
import os, re, json, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pe = pefile.PE(os.path.join(PROJ, "TheSecretWorldDX11.exe"), fast_load=True)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
T0, T1 = 0x1e65a68, 0x1e65a68 + 0x11d * 0x104
TYPE0 = 0xcf09

# stat table from 0x6f2db0
src = open(os.path.join(PROJ, "decomp_raw", "functions", "0x6f2db0.c"), encoding="utf-8").read()
stat_table = {}
for a, v in re.findall(r"_?DAT_(01e65[0-9a-f]{3}) = (0x[0-9a-f]+|\d+);", src):
    idx = (int(a, 16) - 0x1e65660) // 4
    if 0 <= idx < 255: stat_table[idx] = int(v, 0)

# function ranges
idx = json.load(open(os.path.join(PROJ, "decomp_raw", "decompile-index.json"), encoding="utf-8"))["functions"]
fr = sorted((int(f["address"], 16), max(int(r["end"], 16) for r in f["body"]["ranges"]))
            for f in idx if f["address"].startswith("0x") and (f.get("body") or {}).get("ranges"))
starts = [a for a, _ in fr]
def func_of(va):
    i = bisect.bisect_right(starts, va) - 1
    return fr[i] if i >= 0 and fr[i][0] <= va <= fr[i][1] else None

text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
# candidate functions: contain a call to 0x705280 or an absolute store into the table range
cands = set()
o = t0
while True:
    o = img.find(b"\xe8", o, t1)
    if o == -1: break
    if B + o + 5 + int.from_bytes(img[o + 1:o + 5], "little", signed=True) == 0x705280:
        f = func_of(B + o)
        if f: cands.add(f)
    o += 1
for k in range(T0, T1, 4):
    kb = k.to_bytes(4, "little"); p = img.find(kb, t0, t1)
    while p != -1:
        f = func_of(B + p)
        if f: cands.add(f)
        p = img.find(kb, p + 1, t1)

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mem = {}                                    # absolute address -> value written
unresolved = set()                          # types with an append whose kind register was not tracked
REGS32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"}
for (fs, fe) in sorted(cands):
    regs = {}
    g_list = None; g_count = 0              # emulate DAT_0248846c (list base) and DAT_01e65a60 (count)
    for ins in md.disasm(bytes(img[fs - B:fe - B + 1]), fs):
        ops = ins.operands; m = ins.mnemonic
        def val(op):
            if op.type == X86_OP_IMM: return op.imm & 0xffffffff
            if op.type == X86_OP_REG: return regs.get(ins.reg_name(op.reg))
            return None
        if m == "call" and ops and ops[0].type == X86_OP_IMM:
            tgt = ops[0].imm & 0xffffffff
            if tgt == 0x705280 and regs.get("ecx") is not None:
                t = regs["ecx"]; e = T0 + (t - TYPE0) * 0x104
                mem[e + 8] = t; mem[e + 0xc] = 0xff
                g_list, g_count = e, 0
            elif tgt == 0x7052c0 and g_list is not None and regs.get("edx") is not None:
                mem[g_list + 0xc + 4 * g_count] = regs["edx"]; g_count += 1
                mem[g_list + 0xc + 4 * g_count] = 0xff
            elif tgt == 0x7052c0 and g_list is not None:
                unresolved.add(mem.get(g_list + 8))     # an append with an untracked kind: never drop it silently
            # 0x705280 writes only eax and ecx (it reads edx and stores it at entry +4), so edx survives it; every other
            # call (0x7052c0 reloads edx from its stack argument) leaves eax / ecx / edx unknown
            for r in (("eax", "ecx") if tgt == 0x705280 else ("eax", "ecx", "edx")): regs.pop(r, None)
            continue
        if m in ("mov",) and len(ops) == 2:
            dst, s = ops
            if dst.type == X86_OP_REG and ins.reg_name(dst.reg) in REGS32:
                rn = ins.reg_name(dst.reg)
                if s.type == X86_OP_MEM and s.mem.base == 0 and s.mem.index == 0:
                    a = s.mem.disp & 0xffffffff
                    if a == 0x248846c: regs[rn] = ("LIST",)
                    elif a == 0x1e65a60: regs[rn] = ("COUNT",)
                    else: regs[rn] = mem.get(a)
                else:
                    regs[rn] = val(s)
            elif dst.type == X86_OP_MEM:
                v = val(s)
                if dst.mem.base == 0 and dst.mem.index == 0:
                    a = dst.mem.disp & 0xffffffff
                    if T0 <= a < T1 and isinstance(v, int): mem[a] = v
                    if a == 0x1e65a60 and isinstance(v, int): g_count = v
                else:
                    # [list + count*4 + disp] form used by inline appends after CALL 0x705280
                    b = ins.reg_name(dst.mem.base) if dst.mem.base else None
                    ix = ins.reg_name(dst.mem.index) if dst.mem.index else None
                    if g_list is not None and regs.get(b) == ("LIST",) and regs.get(ix) == ("COUNT",) and dst.mem.scale == 4:
                        if isinstance(v, int): mem[g_list + g_count * 4 + dst.mem.disp] = v
            continue
        if m == "xor" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
            regs[ins.reg_name(ops[0].reg)] = 0; continue
        if m == "or" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_IMM and (ops[1].imm & 0xffffffff) == 0xffffffff:
            regs[ins.reg_name(ops[0].reg)] = 0xffffffff; continue
        if m in ("add", "sub") and len(ops) == 2 and ops[0].type == X86_OP_REG:
            rn = ins.reg_name(ops[0].reg); a, b = regs.get(rn), val(ops[1])
            if a == ("COUNT",) and isinstance(b, int) and m == "add":
                g_count += b; continue
            regs[rn] = ((a + b) if m == "add" else (a - b)) & 0xffffffff if isinstance(a, int) and isinstance(b, int) else None
            continue
        if m in ("inc", "dec") and ops and ops[0].type == X86_OP_REG:
            rn = ins.reg_name(ops[0].reg); a = regs.get(rn)
            regs[rn] = ((a + (1 if m == "inc" else -1)) & 0xffffffff) if isinstance(a, int) else None
            continue
        if m == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG:
            # lea reg, [base + index*scale + disp] with tracked constant registers (2026-11-14: the init function
            # 0x705300 appends kinds as `lea edx, [esi - d]` with esi = 0xff; treating every lea as unknown dropped them)
            s = ops[1]; v = None
            if s.type == X86_OP_MEM and s.mem.segment == 0:
                b = regs.get(ins.reg_name(s.mem.base)) if s.mem.base else 0
                ix = regs.get(ins.reg_name(s.mem.index)) if s.mem.index else 0
                if isinstance(b, int) and isinstance(ix, int):
                    v = (b + ix * s.mem.scale + s.mem.disp) & 0xffffffff
            regs[ins.reg_name(ops[0].reg)] = v; continue
        if m in ("ret", "jmp"):
            pass

schemas = {}
for ti in range(0x11d):
    e = T0 + ti * 0x104
    t = mem.get(e + 8)
    if t != TYPE0 + ti: continue
    lst = []
    for k in range(20):
        kind = mem.get(e + 0xc + 4 * k)
        if kind is None or kind == 0xff: break
        stat = stat_table.get(kind & 0xff)
        lst.append({"kind": kind, "stat": stat, "string": stat in (0x4d9, 0x4da)})
    schemas[t] = lst
json.dump({str(k): v for k, v in sorted(schemas.items())}, open(os.path.join(PROJ, "protocol", "gameaction_schemas.json"), "w"), indent=1)
print(f"candidate functions {len(cands)}, stat table {len(stat_table)}, types with schema {len(schemas)}")
print(f"types with an untracked append (schema incomplete): {sorted(hex(t) for t in unresolved if t is not None)}"
      + (f"; appends outside a known type: {sum(1 for t in unresolved if t is None)}" if None in unresolved else ""))
for t in (0xd00c, 0xd00d, 0xcf4e):
    print(hex(t), [(hex(x['kind']), 'str' if x['string'] else 'u32') for x in schemas.get(t, [])])
