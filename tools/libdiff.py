"""READ_ONLY: aligned instruction diff of one library function (a COFF object's code section, compiled from a known
source) against one exe function, for patch hypotheses (LIBRARY_LEDGER.json). Relocated operands and direct branch
targets are normalized: a branch inside the function becomes its offset from the function start, any other relocated or
absolute address becomes ADDR. Prints facts only; names nothing.
    tools\\.venv\\Scripts\\python.exe -I tools\\libdiff.py <object.obj> <symbol> <exe entry hex> [--json out.json]"""
import os, re, sys, json, difflib
import capstone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import libmatch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FL = r"C:\TSW_Analysis\descriptions\function_list_20261113T040230Z.json"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)


def lib_function(obj_path, symbol):
    kind, secs = libmatch.coff_sections(open(obj_path, "rb").read(), os.path.basename(obj_path))
    for s in secs:
        for off, name, _ in s["syms"]:
            if name == symbol:
                nxt = min([o for o, _, _ in s["syms"] if o > off] + [len(s["data"])])
                return s["data"][off:nxt], {r[0] - off: r[1] for r in s["relocs"] if off <= r[0] < nxt}, 0
    raise SystemExit(f"[STOP] symbol {symbol} not in {obj_path}")


def exe_function(entry):
    import pefile
    pe = pefile.PE(os.path.join(ROOT, "game_src", "TheSecretWorldDX11.exe"), fast_load=True)
    img, B = pe.get_memory_mapped_image(), pe.OPTIONAL_HEADER.ImageBase
    fl = json.load(open(FL, encoding="utf-8"))
    x = next((x for x in fl["functions"] if int(x["entry"], 16) == entry), None)
    if x is None: raise SystemExit(f"[STOP] no function at {entry:#x}")
    rs = sorted((int(s, 16), int(e, 16)) for s, e in x["body"])
    if rs[0][0] != entry: raise SystemExit(f"[STOP] body of {entry:#x} does not start at the entry: {rs}")
    # the exe's base relocation sites inside the body (HIGHLOW): the operands the library object relocates as DIR32
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    sites = {B + e.rva for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) for e in blk.entries if e.type == 3}
    relocs = {a - entry: "base" for a in sites if rs[0][0] <= a <= rs[-1][1]}
    return [(bytes(img[lo - B:hi - B + 1]), lo) for lo, hi in rs], entry, rs[-1][1] + 1 - entry, relocs


def norm(chunks, base, span, relocs=None):
    """[(offset, text)] with normalized operands; chunks [(bytes, address)], offsets from `base`. An operand covered by a
    relocation becomes ADDR (a relative call / jump out of the function too); a branch inside the function becomes the
    index of its target instruction (@k), so that a length change earlier in the code does not shift every target."""
    relocs = relocs or {}; ins = []
    for code, at in chunks: ins += list(MD.disasm(code, at))
    index = {i.address - base: k for k, i in enumerate(ins)}
    out = []
    for i in ins:
        off = i.address - base
        rs = [relocs[r] for r in relocs if off <= r < off + i.size]
        op = i.op_str; tgt = None; raw = f"{i.mnemonic} {i.op_str}".strip()
        if i.mnemonic.startswith("j") or i.mnemonic in ("call", "loop", "loope", "loopne"):
            m = re.fullmatch(r"0x([0-9a-f]+)", op)
            if m and not rs:
                t = int(m.group(1), 16) - base
                if t in index: op, tgt = "@", index[t]
                else: op = "@?" if 0 <= t < span else "ADDR"
            elif rs: op = "ADDR"
        elif rs:                                  # the relocated operand: hex, or a decimal value such as an unrelocated 0
            op = re.sub(r"0x[0-9a-f]+|(?:(?<=[\s,\[+-])|^)\d+(?=$|[\],\s])", "ADDR", op)
        out.append((off, f"{i.mnemonic} {op}".strip(), tgt, raw + (f"   ; reloc {rs[0]}" if rs and rs[0] != "base" else "")))
    return out


def main():
    obj, sym, entry = sys.argv[1], sys.argv[2], int(sys.argv[3], 16)
    code, relocs, _ = lib_function(obj, sym)
    a = norm([(code, 0)], 0, len(code), relocs)
    chunks, base, span, erel = exe_function(entry); b = norm(chunks, base, span, erel)
    sm = difflib.SequenceMatcher(a=[x[1] for x in a], b=[x[1] for x in b], autojunk=False)
    blocks = sm.get_opcodes(); ops = [op for op in blocks if op[0] != "equal"]
    amap = {i1 + k: j1 + k for tag, i1, i2, j1, j2 in blocks if tag == "equal" for k in range(i2 - i1)}
    # aligned branches whose targets are not aligned to each other
    tdiff = [(k, amap[k]) for k in amap if a[k][2] is not None and amap.get(a[k][2], -1) != b[amap[k]][2]]
    print(f"library {os.path.basename(obj)} {sym}: {len(a)} instructions | exe {entry:#x}: {len(b)} instructions | "
          f"similarity {sm.ratio():.3f} | differing blocks {len(ops)} | aligned branches with unaligned targets {len(tdiff)}")
    rec = []
    for tag, i1, i2, j1, j2 in ops:
        la = [f"{a[k][0]:#06x} {a[k][3]}" for k in range(i1, i2)]; lb = [f"{b[k][0]:#06x} {b[k][3]}" for k in range(j1, j2)]
        rec.append({"tag": tag, "library": la, "exe": lb})
        print(f"--- {tag}: library {i1}-{i2} / exe {j1}-{j2}")
        for x in la[:14]: print("  L", x)
        for x in lb[:14]: print("  E", x)
    for k, j in tdiff:
        print(f"--- branch target: library {a[k][0]:#06x} {a[k][3]} -> @{a[k][2]} | exe {b[j][0]:#06x} {b[j][3]} -> @{b[j][2]}")
    if "--json" in sys.argv:
        json.dump({"object": obj, "symbol": sym, "exe_entry": hex(entry), "library_instructions": len(a), "exe_instructions": len(b),
                   "similarity": round(sm.ratio(), 4), "blocks": rec,
                   "branch_target_differences": [[a[k][3], b[j][3]] for k, j in tdiff]},
                  open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)


if __name__ == "__main__":
    main()
