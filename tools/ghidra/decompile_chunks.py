# @runtime PyGhidra
"""Decompile very large straight-line functions in chunks, using a SCRATCH COPY of the Ghidra project.

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\decompile_chunks.py --scratch C:\\TSW_Analysis\\scratch_chunks_<UTC>
      [--chunk 2000] [--timeout 900] 0x1657880 0x1694b70

For functions the decompiler cannot finish in one piece (the two giant static initializers time out after 25
minutes). Only functions without conditional branches are accepted (straight-line code: a cut cannot break control
flow). The function is cut after a `call` where the stack is back at its post-prologue depth, roughly every --chunk
instructions. In the scratch copy (never the live project or a snapshot: refused by path), the function is removed and
each chunk becomes a temporary function with exactly that address range as its body; each is decompiled. The scratch
project is never saved; delete the folder afterwards.

Output: decomp_raw/functions/<addr>.c with the chunks in order. Each chunk is preceded by a marker comment giving its
address range and the callee-saved register constants in effect at its start (from linear constant tracking of the
original code), because a chunk cannot see values set in an earlier chunk (they appear as unaff_/in_ registers). The
decompile index entry changes from failed to written (note: chunked).
"""
import os, re, sys, json, shutil, hashlib, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/decompile_chunks.py"
SAVED = ("ebx", "esi", "edi", "ebp")


def cuts_and_registers(ctx, a, chunk):
    """Cut points (instruction addresses that start a chunk) and the callee-saved register constants at each."""
    ins = S.instructions(ctx, a)
    if any(i.mnemonic.startswith("j") and i.mnemonic != "jmp" for i in ins) or any(i.mnemonic == "jmp" for i in ins):
        raise SystemExit(f"refused: {a:#x} has branches; chunking is only safe for straight-line code")
    retn = {}
    def callee_pops(t):
        if t not in retn:
            r = {x.op_str for x in S.instructions(ctx, t) if x.mnemonic in ("ret", "retn")} if t in ctx["body"] else {"?"}
            retn[t] = int(next(iter(r)), 16) // 4 if len(r) == 1 and next(iter(r)) not in ("", "?") else (0 if r == {""} else None)
        return retn[t]
    depth, base, regs, cuts, last = 0, None, {}, [(ins[0].address, {})], 0
    for k, i in enumerate(ins):
        m, op = i.mnemonic, i.op_str
        ops = [x.strip() for x in op.split(",")]
        # register constants (callee-saved registers only survive calls)
        if m == "mov" and len(ops) == 2 and ops[0] in SAVED:
            regs[ops[0]] = int(ops[1], 0) if re.fullmatch(r"0x[0-9a-f]+|\d+", ops[1]) else regs.get(ops[1]) if ops[1] in regs else None
        elif m == "xor" and len(ops) == 2 and ops[0] == ops[1] and ops[0] in SAVED: regs[ops[0]] = 0
        elif m == "lea" and ops[0] in SAVED:
            mm = re.fullmatch(r"(?:dword ptr )?\[(e[a-z]{2}) ([+-]) (0x[0-9a-f]+|\d+)\]", ops[1])
            regs[ops[0]] = (regs[mm.group(1)] + (1 if mm.group(2) == "+" else -1) * int(mm.group(3), 0)) & 0xFFFFFFFF \
                if mm and regs.get(mm.group(1)) is not None else None
        elif ops and ops[0] in SAVED and m not in ("push", "cmp", "test"): regs[ops[0]] = None
        # stack depth
        if m == "push": depth += 1
        elif m == "pop": depth -= 1
        elif m == "add" and ops[0] == "esp": depth -= int(ops[1], 0) // 4
        elif m == "sub" and ops[0] == "esp": depth += int(ops[1], 0) // 4
        elif m == "call":
            p = callee_pops(int(op, 16)) if op.startswith("0x") else None
            if p is None: raise SystemExit(f"refused: cannot tell the stack effect of the call at {i.address:#x}")
            depth -= p
            if base is None: base = depth      # post-prologue depth: after the first call has consumed its arguments
        if m == "call" and depth == base and k + 1 < len(ins) and k - last >= chunk:
            cuts.append((ins[k + 1].address, {r: v for r, v in regs.items() if v is not None}))
            last = k
    return ins, cuts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scratch", required=True); ap.add_argument("--chunk", type=int, default=2000)
    ap.add_argument("--timeout", type=int, default=900); ap.add_argument("addrs", nargs="+")
    a = ap.parse_args()
    scratch = os.path.abspath(a.scratch)
    if os.path.normcase(scratch) == os.path.normcase(os.path.abspath(S.LIVE)) or "ghidra_project_backup_" in scratch \
       or not os.path.basename(scratch).startswith("scratch_"):
        raise SystemExit("refused: --scratch must be a folder named scratch_* (not the live project or a snapshot)")
    if not os.path.exists(scratch):
        shutil.copytree(S.LIVE, scratch, ignore=shutil.ignore_patterns("*.lock", "*.lock~"))
        print(f"scratch copy created: {scratch}")
    ctx = S.context()
    plans = {}
    for x in a.addrs:
        f = int(x, 16)
        ins, cuts = cuts_and_registers(ctx, f, a.chunk)
        end = max(e for _, e in ctx["body"][f])
        plans[f] = (ins, cuts, end)
        print(f"{f:#x}: {len(ins):,} instructions -> {len(cuts)} chunks")

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.util.task import ConsoleTaskMonitor
    proj = GhidraProject.openProject(scratch, "TSW", False)
    results = {}
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), False)
        if (prog.getExecutableSHA256() or "").lower() != S.LOCKED_SHA256: raise SystemExit("refused: program SHA-256 mismatch")
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda v: sp.getAddress(v)
        fm = prog.getFunctionManager()
        for f, (ins, cuts, end) in plans.items():
            orig = fm.getFunctionAt(A(f))
            if orig is None: raise SystemExit(f"no function at {f:#x} in the scratch copy")
            fm.removeFunction(A(f))
            bounds = [c[0] for c in cuts] + [end + 1]
            for n in range(len(cuts)):
                body = AddressSet(A(bounds[n]), A(bounds[n + 1] - 1))
                fm.createFunction(f"chunk_{f:x}_{n + 1:02d}", A(bounds[n]), body, SourceType.USER_DEFINED)
        di = DecompInterface(); di.setOptions(DecompileOptions()); di.openProgram(prog)
        mon = ConsoleTaskMonitor()
        for f, (ins, cuts, end) in plans.items():
            bounds = [c[0] for c in cuts] + [end + 1]
            parts = []
            for n, (start, regs) in enumerate(cuts):
                g = fm.getFunctionAt(A(start))
                res = di.decompileFunction(g, a.timeout, mon)
                ok = res is not None and res.decompileCompleted()
                rtxt = ", ".join(f"{r}={v:#x}" for r, v in sorted(regs.items())) or "none known"
                parts.append(f"/* ==== chunk {n + 1}/{len(cuts)}: {start:#x}-{bounds[n + 1] - 1:#x}; "
                             f"callee-saved registers at entry: {rtxt} ==== */\n" +
                             (res.getDecompiledFunction().getC() if ok else f"/* chunk failed: {res.getErrorMessage() if res else 'no result'} */\n"))
                print(f"   {f:#x} chunk {n + 1}/{len(cuts)} {'ok' if ok else 'FAILED'}")
            results[f] = parts
        di.dispose()
        proj.close(prog)                                  # never saved
    finally:
        proj.close()

    ipath = S.P("decomp_raw", "decompile-index.json")
    idx = json.load(open(ipath, encoding="utf-8-sig"))
    shutil.copy2(ipath, S.P("decomp_raw", f"decompile-index.before-chunks-{S.utc_stamp()}.json"))
    for f, parts in results.items():
        ins, cuts, end = plans[f]
        head = [f"// {SCRIPT}", f"// name: FUN_{f:08x}", f"// address: {f:#x}", "// body: available",
                f"// range: {f:#x}-{end:#x} inclusive", "// non_contiguous: false",
                "// provider: Ghidra (scratch copy of project TSW; never saved)",
                f"// limitations: decompiled in {len(cuts)} chunks (straight-line code cut after calls at the base stack "
                "depth); registers set in an earlier chunk appear as unaff_/in_ values, see each chunk's marker; chunk "
                "names are temporary and exist only in the scratch copy. Pseudocode is Ghidra decompiler output, not "
                "original source.",
                "// pseudocode: provider-specific; not original source", "", ""]
        text = "\n".join(head) + "\n".join(parts)
        open(S.P("decomp_raw", "functions", f"{f:#x}.c"), "w", encoding="utf-8", newline="\n").write(text)
        for e in idx["functions"]:
            if e["address"] == f"{f:#x}":
                e.update(status="written", relative_path=f"functions/{f:#x}.c",
                         sha256=hashlib.sha256(text.encode("utf-8")).hexdigest())
                e.setdefault("limitations", []).append(f"chunked decompile ({len(cuts)} chunks) by {SCRIPT}")
        print(f"{f:#x}: written {sum('chunk failed' not in p for p in parts)}/{len(parts)} chunks")
    json.dump(idx, open(ipath, "w", encoding="utf-8"), indent=1)
    print(f"done; delete the scratch copy when finished: {scratch}")


if __name__ == "__main__":
    main()
