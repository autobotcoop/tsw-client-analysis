"""Read the stat tables from the two static initializers the decompiler cannot handle (0x1657880, 0x1694b70).

  tools\\.venv\\Scripts\\python.exe -I tools\\stat_tables.py [--out protocol\\stat_table.json]

Both functions are straight-line code that fills a static array of 0x20-byte records:
  +0x00 u32  stat id
  +0x04 u32  field index (0 = the stat's name; the meaning of the other indices is not known: kept as numbers)
  +0x08      a typed value (type, size, 16-byte inline buffer), filled by one of three setters:
             0x9838c0  string (type 9): record+8 in EAX, the C string pushed (ret 4)
             0x983750  integer (type 4): record+8 in EAX, the value in EDX
             0x987f40  integer (type 4): record+8 in ESI, the value read through EDI (a stack slot)
The id and field are stored right before each setter call; for a record whose stores are absent the values are those
of the image (initialized .data, or 0 in uninitialized data).

Exact or unhandled: a small emulator follows every instruction (register and memory constants, the stack slot); any
instruction outside the known forms, any value it cannot determine, or a record written twice stops the run. The
setters' own code was read (2026-11-09): 0x983750 writes only ECX and the record; 0x987f40 writes EAX, ECX and the
record; 0x9838c0 is called like a normal function (EAX, ECX, EDX lost). Memory: reads only the two function bodies,
the strings and the record defaults from the exe (no full image, no Ghidra, no decompile index).
Cross-check: the names in field 0 against protocol/stat_names.json (read by tools/stat_names.py from other code).
"""
import os, sys, json, argparse, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = (0x1657880, 0x1694b70)
SET_STR, SET_INT_EAX, SET_INT_ESI, ATEXIT = 0x9838c0, 0x983750, 0x987f40, 0x1106590
MAX_BODY = 0x40000


class Unhandled(Exception):
    pass


class Image:
    """Reads from the exe file by virtual address without mapping the whole image."""
    def __init__(self, path):
        self.pe = pefile.PE(path, fast_load=True)
        self.B = self.pe.OPTIONAL_HEADER.ImageBase

    def read(self, va, n):
        rva = va - self.B
        for s in self.pe.sections:
            if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                raw = s.get_data(rva, n) if rva - s.VirtualAddress < s.SizeOfRawData else b""
                return raw + bytes(n - len(raw))          # beyond the raw data: uninitialized, zero
        raise Unhandled(f"address {va:#x} outside every section")

    def u32(self, va):
        return int.from_bytes(self.read(va, 4), "little")

    def cstr(self, va):
        out = b""
        while b"\0" not in out:
            out += self.read(va + len(out), 64)
        s = out.split(b"\0", 1)[0]
        if not s or not all(32 <= c < 127 for c in s): raise Unhandled(f"no printable string at {va:#x}")
        return s.decode("ascii")


def s32(v):
    v &= 0xffffffff
    return v - (1 << 32) if v & 0x80000000 else v


def run(img, start):
    """Emulate one initializer; returns (records, stats about the run)."""
    md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
    reg = dict.fromkeys(("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp", "esp"))
    reg["esp"] = ("stack", 0)
    mem, stack, pushed, records = {}, {}, [], {}
    atexit = []
    n = 0

    def val(op, ins):
        if op.type == X86_OP_IMM: return op.imm & 0xffffffff
        if op.type == X86_OP_REG: return reg[ins.reg_name(op.reg)]
        raise Unhandled("operand")

    def load(va):
        return mem[va] if va in mem else img.u32(va)

    def record(rec, kind, value, ins):
        if rec in records: raise Unhandled(f"record {rec:#x} written twice (at {ins.address:#x})")
        records[rec] = {"record": f"{rec:#x}", "stat": load(rec), "field": load(rec + 4), "type": kind, "value": value,
                        "code": f"{ins.address:#x}"}

    def stream(code, base, step=64):
        """Decode `step` instructions at a time: capstone's disasm() decodes the whole buffer with full detail at once
        (~85 MB for one of these functions); this keeps memory flat."""
        off = 0
        while off < len(code):
            got = list(md.disasm(code[off:off + 16 * step], base + off, step))
            if not got: return
            for i in got: yield i
            off = got[-1].address + got[-1].size - base

    for ins in stream(img.read(start, MAX_BODY), start):
        n += 1
        m, ops = ins.mnemonic, ins.operands
        r0 = ins.reg_name(ops[0].reg) if ops and ops[0].type == X86_OP_REG else None
        if m == "push":
            pushed.append(val(ops[0], ins))
        elif m == "pop":
            pushed.pop(); reg[r0] = None                      # epilogue: restores callee-saved registers
        elif m == "ret":
            break
        elif m == "mov" and r0 == "ebp" and ops[1].type == X86_OP_REG and ins.reg_name(ops[1].reg) == "esp":
            reg["ebp"] = ("frame", 0)
        elif m == "mov" and r0 == "esp" and ops[1].type == X86_OP_REG and ins.reg_name(ops[1].reg) == "ebp":
            reg["esp"] = ("stack", 0)
        elif m == "mov" and r0 and r0 not in ("esp", "ebp"):
            reg[r0] = val(ops[1], ins)
        elif m == "xor" and r0 and ops[1].type == X86_OP_REG and ops[1].reg == ops[0].reg:
            reg[r0] = 0
        elif m == "or" and r0 and ops[1].type == X86_OP_IMM and isinstance(reg[r0], int):
            reg[r0] = (reg[r0] | ops[1].imm) & 0xffffffff
        elif m == "add" and r0 == "esp" and ops[1].type == X86_OP_IMM:
            for _ in range(ops[1].imm // 4): pushed.pop()
        elif m == "lea" and r0 and ops[1].type == X86_OP_MEM and not ops[1].mem.index:
            base = ins.reg_name(ops[1].mem.base); b = reg[base]
            if base == "ebp" and b == ("frame", 0):
                reg[r0] = ("slot", ops[1].mem.disp)
            elif isinstance(b, int):
                reg[r0] = (b + ops[1].mem.disp) & 0xffffffff
            else:
                raise Unhandled(f"lea from unknown {base} at {ins.address:#x}")
        elif m == "mov" and ops[0].type == X86_OP_MEM:
            v = val(ops[1], ins)
            if v is None or not isinstance(v, int): raise Unhandled(f"store of an unknown value at {ins.address:#x}")
            mm = ops[0].mem
            if not mm.base and not mm.index:
                mem[mm.disp & 0xffffffff] = v
            elif ins.reg_name(mm.base) == "ebp" and not mm.index and reg["ebp"] == ("frame", 0):
                stack[mm.disp] = v
            else:
                raise Unhandled(f"store form at {ins.address:#x}: {ins.mnemonic} {ins.op_str}")
        elif m == "call" and ops[0].type == X86_OP_IMM:
            t = ops[0].imm & 0xffffffff
            if t == SET_INT_EAX:
                if not isinstance(reg["eax"], int) or not isinstance(reg["edx"], int):
                    raise Unhandled(f"integer setter with unknown EAX/EDX at {ins.address:#x}")
                record(reg["eax"] - 8, "int", s32(reg["edx"]), ins); reg["ecx"] = None
            elif t == SET_INT_ESI:
                if not isinstance(reg["esi"], int) or reg["edi"] is None or reg["edi"][0] != "slot" \
                        or reg["edi"][1] not in stack:
                    raise Unhandled(f"integer setter (ESI/EDI) with unknown operands at {ins.address:#x}")
                record(reg["esi"] - 8, "int", s32(stack[reg["edi"][1]]), ins); reg["eax"] = reg["ecx"] = None
            elif t == SET_STR:
                if not isinstance(reg["eax"], int) or not pushed: raise Unhandled(f"string setter at {ins.address:#x}")
                record(reg["eax"] - 8, "string", img.cstr(pushed.pop()), ins)   # ret 4: the callee pops its argument
                reg["eax"] = reg["ecx"] = reg["edx"] = None
            elif t == ATEXIT:
                atexit.append(f"{pushed[-1]:#x}"); reg["eax"] = reg["ecx"] = reg["edx"] = None   # cdecl: add esp follows
            else:
                raise Unhandled(f"call to {t:#x} at {ins.address:#x}")
        else:
            raise Unhandled(f"instruction at {ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    else:
        raise Unhandled("no ret within the scanned range")
    return list(records.values()), {"function": f"{start:#x}", "instructions": n, "end": f"{ins.address:#x}",
                                    "atexit": atexit}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(PROJ, "protocol", "stat_table.json"))
    a = ap.parse_args()
    img = Image(os.path.join(PROJ, "TheSecretWorldDX11.exe"))
    all_records, runs = [], []
    for f in FUNCS:
        try:
            recs, info = run(img, f)
        except Unhandled as e:
            raise SystemExit(f"UNHANDLED in {f:#x}: {e}")
        info["records"] = len(recs); info["types"] = dict(collections.Counter(r["type"] for r in recs))
        runs.append(info); all_records += recs
        print(f"{f:#x}: {info['instructions']} instructions to {info['end']}, all handled; {len(recs)} records {info['types']}")
    stats = collections.defaultdict(dict)
    dup = 0
    for r in all_records:
        if r["field"] in stats[r["stat"]]: dup += 1
        stats[r["stat"]][r["field"]] = r["value"]
    known = json.load(open(os.path.join(PROJ, "protocol", "stat_names.json"), encoding="utf-8"))
    named = {k: v.get(0) for k, v in stats.items() if isinstance(v.get(0), str)}
    agree = sum(1 for k, v in named.items() if known.get(str(k), "").lower() == "e_" + v.lower())
    differ = [(k, v, known.get(str(k))) for k, v in named.items() if str(k) in known and known[str(k)].lower() != "e_" + v.lower()]
    fields = collections.Counter(f for v in stats.values() for f in v)
    print(f"stats: {len(stats)}; with a name (field 0): {len(named)}; (stat, field) set twice: {dup}")
    print(f"names agreeing with protocol/stat_names.json: {agree}; differing: {len(differ)}; "
          f"not in it: {sum(1 for k in named if str(k) not in known)}")
    for d in differ[:10]: print("   differs:", d)
    print("field indices (number of stats):", dict(sorted(fields.items())))
    json.dump({"artifact_type": "stat_table", "source": "tools/stat_tables.py (linear emulation of the static "
               "initializers; exact or unhandled)", "runs": runs,
               "record_layout": {"0x00": "stat id", "0x04": "field index (0 = name; others unnamed)",
                                 "0x08": "typed value (string type 9 / integer type 4)"},
               "field_counts": {str(k): v for k, v in sorted(fields.items())},
               "stats": {str(k): {str(f): v for f, v in sorted(fs.items())} for k, fs in sorted(stats.items())}},
              open(a.out, "w", encoding="utf-8"), indent=1)
    print(f"-> {a.out}")


if __name__ == "__main__":
    main()
