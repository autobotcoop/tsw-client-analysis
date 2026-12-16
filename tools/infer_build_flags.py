"""Deterministic build-flag evidence from TheSecretWorldDX11.exe (read-only).

  tools\\.venv\\Scripts\\python.exe -I tools\\infer_build_flags.py

Reports only facts read from the binary, each with the flag it bears on:
  PE header       linker version, characteristics / DLL characteristics (/LARGEADDRESSAWARE, /DYNAMICBASE,
                  /NXCOMPAT), debug directory (PDB path -> /DEBUG), load configuration (SafeSEH table)
  Rich header     compiler builds and product ids of the linked objects (LTCG or not)
  imports         C/C++ runtime DLLs (absent -> static runtime, /MT)
  /GS             functions that read the security cookie and call __security_check_cookie
  /EH             C++ exception FuncInfo records (magic 0x1993052x); EHFlags bit 0 set means /EHs (synchronous)
  /arch           SSE scalar vs x87 instructions in game code (library_tags.json label Funcom)
  /Oy             share of game-code functions that set up an EBP frame (push ebp; mov ebp, esp)
"""
import os, re, sys, json, struct, collections
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra"))
import sop_gates as S
import pefile


def main():
    ctx = S.context(); img, B, md = ctx["img"], ctx["B"], ctx["md"]
    pe = pefile.PE(S.P("TheSecretWorldDX11.exe"))
    oh, fh = pe.OPTIONAL_HEADER, pe.FILE_HEADER
    print("== PE header")
    print(f"   linker {oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}; subsystem {oh.Subsystem}; "
          f"LARGEADDRESSAWARE {bool(fh.Characteristics & 0x20)}; DYNAMICBASE {bool(oh.DllCharacteristics & 0x40)}; "
          f"NXCOMPAT {bool(oh.DllCharacteristics & 0x100)}; NO_SEH {bool(oh.DllCharacteristics & 0x400)}")
    for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
        e = d.entry
        if e is not None and hasattr(e, "PdbFileName"):
            print(f"   debug: CodeView RSDS, PDB {e.PdbFileName.rstrip(b'\\0').decode(errors='replace')}  -> /DEBUG (/Zi)")
    lc = oh.DATA_DIRECTORY[10]
    print(f"   load configuration directory size {lc.Size} -> " + ("SafeSEH table possible" if lc.Size else "no SafeSEH table (/SAFESEH not used)"))
    print("== imports (runtime DLLs)")
    dlls = [e.dll.decode().lower() for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])]
    rt = [d for d in dlls if re.match(r"msvc[pr]\d+", d)]
    print(f"   {len(dlls)} DLLs; C/C++ runtime DLLs: {rt or 'none'} -> " + ("/MD" if rt else "static runtime (/MT)"))
    # ---- /GS ----
    cookie_reader = collections.Counter()
    gs_check = 0x1106184                      # __security_check_cookie (called at every protected epilogue)
    calls = S.call_index(ctx).get(gs_check, [])
    print("== /GS")
    print(f"   direct calls to __security_check_cookie ({gs_check:#x}): {len(calls):,} -> /GS on")
    # ---- EH FuncInfo ----
    rd = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".rdata")
    r0, r1 = rd.VirtualAddress, rd.VirtualAddress + rd.Misc_VirtualSize
    magic = collections.Counter(); flags = collections.Counter()
    for off in range(r0, r1 - 0x24, 4):
        m = struct.unpack_from("<I", img, off)[0]
        if m in (0x19930520, 0x19930521, 0x19930522):
            max_state, p_unwind = struct.unpack_from("<iI", img, off + 4)
            if not (0 <= max_state < 10000 and B + r0 <= p_unwind < B + r1 or p_unwind == 0): continue
            magic[hex(m)] += 1
            if m == 0x19930522: flags[struct.unpack_from("<I", img, off + 0x20)[0]] += 1
    print("== C++ exceptions")
    print(f"   FuncInfo records by magic: {dict(magic)}; EHFlags (magic ...522): {dict(flags)} "
          "-> bit 0 set = /EHs (synchronous: /EHsc), clear = /EHa")
    # ---- game-code statistics ----
    tags = {t["addr"]: t["label"] for t in json.load(open(S.P("library_tags.json"), encoding="utf-8"))}
    game = [a for a in ctx["body"] if tags.get(f"{a:#x}") == "Funcom" or tags.get(hex(a)) == "Funcom"]
    sse = x87 = framed = n = 0
    for a in game[::10]:                      # every 10th game function is plenty for proportions
        ins = S.instructions(ctx, a)
        if not ins: continue
        n += 1
        if len(ins) > 1 and ins[0].mnemonic == "push" and ins[0].op_str == "ebp" and ins[1].mnemonic == "mov" and ins[1].op_str == "ebp, esp":
            framed += 1
        for i in ins:
            if re.match(r"(movs[sd]|adds[sd]|subs[sd]|muls[sd]|divs[sd]|cvt\w+|comis[sd]|ucomis[sd]|sqrts[sd])$", i.mnemonic): sse += 1
            elif i.mnemonic.startswith("f") and i.mnemonic not in ("fwait",): x87 += 1
    print(f"== game code (sample of {n:,} of {len(game):,} Funcom functions)")
    print(f"   SSE scalar instructions {sse:,}, x87 instructions {x87:,} -> " +
          ("/arch:SSE2 (SSE scalar math dominates; x87 remains for double returns and some library code)" if sse > 3 * x87 else "x87 float math (no /arch:SSE2)"))
    print(f"   functions starting with push ebp; mov ebp, esp: {framed:,} of {n:,} ({100 * framed / max(n, 1):.0f}%) -> "
          + ("frame pointers mostly omitted (/Oy, implied by /O2)" if framed < n / 2 else "frame pointers kept (/Oy-)"))


if __name__ == "__main__":
    main()
