# @runtime PyGhidra
"""SOP-REV-001 planner (READ_ONLY): functions Ghidra missed, i.e. referenced code that lies outside every function.

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\plan_function_creation.py [--exclude 0x...,0x...]

Opens the live Ghidra project read-only (close the GUI first) to learn exactly which bytes belong to functions or to
defined data, then works on the exe's bytes:

  Gaps        .text bytes outside every function body and every defined data item.
  Evidence    a reference to a gap address T (padding bytes 0xCC excluded):
                data     an aligned 32-bit pointer to T in .rdata or .data (a run of >= 16 consecutive pointers into
                         .text is reported as a pointer table, e.g. the C runtime's initializer lists)
                code     `push imm32` / `mov reg, imm32` / `mov dword ptr [...], imm32` (the last added 2026-11-10: a
                         callback address stored into memory) with value T, or `call` / `jmp rel32` to T, at an instruction
                         start: of an existing function (checked against the project's listing) or of a candidate
                         accepted here (checked against this planner's own decode); repeated until nothing new appears
  Decode      from T, follow the control flow (fall-through, branches, jumps) inside T's gap with a disassembler.
              Accepted when every reached instruction decodes, stays inside the gap, and every path ends in `ret`, an
              indirect `jmp`, a `jmp` to a function or candidate start, `hlt`/`ud2`, or a `call` followed by padding
              (a call that does not return). Rejected otherwise, or above 64 KiB of code.
  Precision   (most data misread as a pointer or as code fails these) the bytes before T end with padding, a return,
              a jump, an import thunk (`jmp [mem]`) or a function body; the decoded code holds no instruction compilers
              do not emit (in/out, les/lds, arpl, BCD arithmetic, ...); a target whose address reads as ASCII text needs
              strong evidence (a pointer table, or a call/jmp to it).
  Overlaps    a target that lies inside another accepted candidate's decoded code (not at its start) is an interior
              entry and is not planned on its own.

Records: status CANDIDATE_PENDING_GATES (planned for creation) or [UNRESOLVED] (with the reason; not created). The
committer (commit_function_creation.py) creates only the first kind, with Ghidra default names: no names, comments,
types or signatures. Writes C:\\TSW_Analysis\\Ledger\\function_creation_plan_<UTC>.json and prints its SHA-256.
"""
import os, sys, json, struct, hashlib, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/plan_function_creation.py"
MAX_CODE = 0x10000
TERMINAL_NOOP = (b"\xcc",)


def live_layout():
    """(function entries, covered intervals [(lo, hi_inclusive)], defined-data intervals in .text, program sha) from
    the live project, opened read-only."""
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.address import AddressSet
    proj = GhidraProject.openProject(S.LIVE, "TSW", True)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, True)
        sha = (prog.getExecutableSHA256() or "").lower()
        entries, body = set(), []
        for f in prog.getFunctionManager().getFunctions(True):
            entries.add(f.getEntryPoint().getOffset())
            for r in f.getBody().getAddressRanges():
                body.append((r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()))
        blk = prog.getMemory().getBlock(".text")
        data = []
        for d in prog.getListing().getDefinedData(AddressSet(blk.getStart(), blk.getEnd()), True):
            data.append((d.getMinAddress().getOffset(), d.getMaxAddress().getOffset()))
        # instruction starts inside existing functions, for verifying code references (filled on demand)
        listing, space = prog.getListing(), prog.getAddressFactory().getDefaultAddressSpace()
        starts_cache = {}

        def ins_start(va):
            if va not in starts_cache:
                starts_cache[va] = listing.getInstructionAt(space.getAddress(va)) is not None
            return starts_cache[va]
        return pname, sha, entries, body, data, ins_start, (proj, prog)
    except Exception:
        proj.close(); raise


def run_planner():
    ap = argparse.ArgumentParser(); ap.add_argument("--exclude", default="")
    a = ap.parse_args()
    exclude = {int(x, 16) for x in a.exclude.split(",") if x.strip()}
    ctx = S.context()
    img, B, md, pe = ctx["img"], ctx["B"], ctx["md"], ctx["rn"].pe
    pname, sha, entries, body, data, ins_start, handles = live_layout()
    try:
        if sha != S.LOCKED_SHA256: raise SystemExit(f"[SCHEMA_MISMATCH] program sha {sha} != locked exe")
        text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
        t0, t1 = B + text.VirtualAddress, B + text.VirtualAddress + text.Misc_VirtualSize
        cov = bytearray(t1 - t0)                         # 0 gap, 1 function body, 2 defined data
        for lo, hi in body:
            if t0 <= lo < t1: cov[lo - t0:min(hi, t1 - 1) - t0 + 1] = b"\1" * (min(hi, t1 - 1) - lo + 1)
        for lo, hi in data:
            if t0 <= lo < t1: cov[lo - t0:min(hi, t1 - 1) - t0 + 1] = b"\2" * (min(hi, t1 - 1) - lo + 1)
        in_gap = lambda va: t0 <= va < t1 and cov[va - t0] == 0 and img[va - B] != 0xCC

        def gap_of(va):
            lo = hi = va
            while lo > t0 and cov[lo - 1 - t0] == 0: lo -= 1
            while hi < t1 and cov[hi - t0] == 0: hi += 1
            return lo, hi                                    # [lo, hi)

        # ---- evidence from data sections ----
        evidence = collections.defaultdict(list)
        refs = []
        for sec in pe.sections:
            nm = sec.Name.rstrip(b"\0").decode(errors="replace")
            if nm not in (".rdata", ".data"): continue
            a0 = sec.VirtualAddress; a1 = a0 + min(sec.Misc_VirtualSize, sec.SizeOfRawData)
            for off in range(a0, a1 - 3, 4):
                v = struct.unpack_from("<I", img, off)[0]
                if t0 <= v < t1: refs.append((B + off, v, nm))
        refs.sort()
        run_len, i = {}, 0                                   # runs of consecutive pointers into .text
        while i < len(refs):
            j = i
            while j + 1 < len(refs) and refs[j + 1][0] == refs[j][0] + 4: j += 1
            for k in range(i, j + 1): run_len[refs[k][0]] = (refs[i][0], j - i + 1)
            i = j + 1
        for loc, v, nm in refs:
            if in_gap(v):
                st, n = run_len[loc]
                evidence[v].append({"type": "data", "at": f"{loc:#x}", "section": nm,
                                    "table": f"{st:#x} ({n} pointers)" if n >= 16 else None})

        # ---- evidence from code (existing functions), raw byte search then listing check ----
        def code_refs(lo, hi, verify):
            out = []
            seg = img[lo - B:hi - B]
            for op in (b"\x68",) + tuple(bytes([x]) for x in range(0xB8, 0xC0)) + (b"\xe8", b"\xe9"):
                o = 0
                while True:
                    o = seg.find(op, o, len(seg) - 4)
                    if o == -1: break
                    va = lo + o; d = struct.unpack_from("<I", seg, o + 1)[0]
                    tgt = (va + 5 + struct.unpack_from("<i", seg, o + 1)[0]) & 0xFFFFFFFF if op in (b"\xe8", b"\xe9") else d
                    if in_gap(tgt) and verify(va):
                        kind = {0x68: "push imm32", 0xE8: "call", 0xE9: "jmp"}.get(op[0], "mov reg, imm32")
                        out.append((tgt, {"type": "code", "at": f"{va:#x}", "instruction": kind}))
                    o += 1
            # store of an address into memory (added 2026-11-10): `mov dword ptr [...], imm32` (opcode C7 /0), the way
            # callbacks are registered (e.g. 0x89bd88 stores 0x89d790 into a local); the immediate is the instruction's
            # last four bytes, so the instruction is decoded at a verified instruction start
            o = 0
            while True:
                o = seg.find(b"\xc7", o, len(seg) - 5)
                if o == -1: break
                va = lo + o
                if verify(va):
                    ins = next(md.disasm(bytes(img[va - B:va - B + 15]), va), None)
                    if ins is not None and ins.mnemonic == "mov" and ins.op_str.startswith("dword ptr ["):
                        imm = ins.op_str.rsplit(", ", 1)[-1]
                        if imm.startswith("0x") and in_gap(int(imm, 16)):
                            out.append((int(imm, 16), {"type": "code", "at": f"{va:#x}", "instruction": "mov m32, imm32"}))
                o += 1
            return out
        for tgt, ev in code_refs(t0, t1, lambda va: cov[va - t0] == 1 and ins_start(va)):
            evidence[tgt].append(ev)

        # ---- decode candidates; add references made by accepted candidates; repeat ----
        starts_all = set(entries)

        def decode(T):
            lo, hi = gap_of(T)
            seen, todo, ends = {}, [T], collections.Counter()
            while todo:
                pc = todo.pop()
                while pc not in seen:
                    if not (lo <= pc < hi): return None, f"flow leaves the gap at {pc:#x}"
                    ins = next(md.disasm(bytes(img[pc - B:pc - B + 16]), pc), None)
                    if ins is None: return None, f"invalid instruction at {pc:#x}"
                    if pc + ins.size > hi: return None, f"instruction at {pc:#x} runs past the gap"
                    seen[pc] = ins.size
                    if sum(seen.values()) > MAX_CODE: return None, "more than 64 KiB of code"
                    m, opnd = ins.mnemonic, ins.op_str
                    if m in ("ret", "retn", "retf"): ends["ret"] += 1; break
                    if m in ("hlt", "ud2"): ends[m] += 1; break
                    if m == "int3": return None, f"flow reaches int3 at {pc:#x}"
                    if m == "jmp":
                        if opnd.startswith("0x"):
                            t = int(opnd, 16)
                            if t in starts_all or t in cand_entries: ends["jmp to a function start"] += 1
                            elif lo <= t < hi: todo.append(t)
                            else: return None, f"jmp at {pc:#x} to {t:#x}, outside the gap and not a function start"
                        else: ends["indirect jmp"] += 1
                        break
                    if m.startswith("j") or m in ("loop", "loope", "loopne", "jecxz"):
                        if opnd.startswith("0x"):
                            t = int(opnd, 16)
                            if lo <= t < hi: todo.append(t)
                            else: return None, f"branch at {pc:#x} to {t:#x} outside the gap"
                    if m == "call" and img[pc + ins.size - B] == 0xCC:
                        ends["call followed by padding"] += 1; break
                    pc += ins.size
            return seen, dict(ends)

        cand_entries = set(evidence)
        decoded, rounds = {}, 0
        while True:
            rounds += 1
            new = [T for T in sorted(cand_entries) if T not in decoded]
            if not new: break
            for T in new:
                decoded[T] = decode(T)
            for T in new:
                seen, _ = decoded[T]
                if not seen: continue
                for pc, size in seen.items():          # references made by this candidate's own instructions
                    ins = next(md.disasm(bytes(img[pc - B:pc - B + 16]), pc))
                    vals = []
                    if ins.mnemonic == "push" and ins.op_str.startswith("0x") and ins.size == 5: vals.append(("push imm32", int(ins.op_str, 16)))
                    if ins.mnemonic == "mov" and ins.size == 5 and ins.op_str.split(", ")[-1].startswith("0x"):
                        vals.append(("mov reg, imm32", int(ins.op_str.split(", ")[-1], 16)))
                    if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"): vals.append((ins.mnemonic, int(ins.op_str, 16)))
                    for kind, v in vals:
                        if in_gap(v) and not (v in seen and v != T):
                            if not any(e.get("at") == f"{pc:#x}" for e in evidence[v]):
                                evidence[v].append({"type": "code", "at": f"{pc:#x}", "instruction": kind, "in_candidate": f"{T:#x}"})
                            cand_entries.add(v)
            if rounds > 20: break

        # ---- precision checks (data misread as pointers or as code) ----
        ODD = {"in", "out", "insb", "insd", "insw", "outsb", "outsd", "outsw", "iretd", "iret", "les", "lds", "lss", "arpl",
               "bound", "into", "aaa", "aas", "daa", "das", "aam", "aad", "salc", "sti", "cli", "ljmp", "lcall", "retf",
               "int1", "icebp", "sahf", "lahf", "xlatb", "pushal", "popal", "pushfd", "popfd", "wait", "fwait"}

        def start_context(T):
            """How the bytes before T end: padding, a return, a jump, an import thunk or a function body."""
            p = T - B
            if cov[T - 1 - t0] == 1: return "after a function body"
            if img[p - 1] in (0xCC, 0x90): return "after padding"
            if img[p - 1] == 0xC3: return "after ret"
            if img[p - 3] == 0xC2: return "after ret n"
            if img[p - 5] == 0xE9: return "after jmp"
            if img[p - 2] == 0xEB: return "after short jmp"
            if img[p - 6] == 0xFF and img[p - 5] == 0x25: return "after an import thunk (jmp [mem])"
            return None

        def asciiish(v):
            b = v.to_bytes(4, "little")
            return all(32 <= x < 127 or x == 0 for x in b) and sum(32 <= x < 127 for x in b) >= 2

        def strong(ev):
            return any(e["type"] == "data" and e["table"] for e in ev) or \
                any(e["type"] == "code" and e["instruction"] in ("call", "jmp") for e in ev)

        def precision(T, seen):
            if not start_context(T): return "does not start after padding, a return, a jump, a thunk or a function"
            odd = sorted({ins.mnemonic for pc in seen for ins in [next(md.disasm(bytes(img[pc - B:pc - B + 16]), pc))]
                          if ins.mnemonic in ODD})
            if odd: return "decodes to instructions compilers do not emit: " + ", ".join(odd[:4])
            if asciiish(T) and not strong(evidence[T]): return "address looks like ASCII text and the evidence is weak"
            return None

        # ---- interior entries and overlaps ----
        owner = {}
        for T in sorted(decoded):
            seen = decoded[T][0]
            if not seen: continue
            for pc, size in seen.items():
                for b in range(pc, pc + size): owner.setdefault(b, set()).add(T)
        records = []
        for T in sorted(decoded):
            seen, info = decoded[T]
            ev = evidence[T]
            rec = {"entry": f"{T:#010x}", "status": "CANDIDATE_PENDING_GATES", "reason": "", "evidence": ev[:6],
                   "evidence_count": len(ev), "code_bytes": 0, "instructions": 0, "ends": {}, "region": None,
                   "gap": [f"{x:#x}" for x in gap_of(T)]}
            region = "Funcom game code" if T < 0x10a0e20 else ("end of .text (initializers / exit code)" if T >= 0x16c0000 else "library / runtime")
            rec["region"] = region
            if T in exclude:
                rec.update(status="[UNRESOLVED]", reason="excluded with --exclude (failed in a committer rehearsal)")
            elif not seen:
                rec.update(status="[UNRESOLVED]", reason="decode rejected: " + info)
            elif precision(T, seen):
                rec.update(status="[UNRESOLVED]", reason="precision: " + precision(T, seen))
            else:
                others = owner.get(T, set()) - {T}
                inner = [o for o in others if T in decoded[o][0]]
                if inner:
                    rec.update(status="[UNRESOLVED]", reason=f"interior entry of candidate {min(inner):#x}")
                elif others:
                    rec.update(status="[UNRESOLVED]", reason=f"starts inside an instruction of candidate {min(others):#x}")
                else:
                    rec.update(code_bytes=sum(seen.values()), instructions=len(seen), ends=info,
                               reason="start: " + start_context(T) + ("; strong evidence" if strong(ev) else ""))
            records.append(rec)
        planned = [r for r in records if r["status"] == "CANDIDATE_PENDING_GATES"]
        why = collections.Counter(r["reason"].split(" at ")[0].split(":")[0] for r in records if r["status"] != "CANDIDATE_PENDING_GATES")
        stamp = S.utc_stamp()
        plan = {"artifact_type": "function_creation_plan",
                "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": "READ_ONLY",
                               "generated_utc": stamp, "excluded": sorted(f"{x:#x}" for x in exclude)},
                "scope": "create Ghidra functions (default names) at referenced gap code; nothing else",
                "count_verification": {"text_bytes": t1 - t0, "gap_bytes": cov.count(0), "targets": len(records),
                                       "planned": len(planned), "unresolved": len(records) - len(planned),
                                       "unresolved_by_reason": dict(why),
                                       "planned_by_region": dict(collections.Counter(r["region"] for r in planned)),
                                       "planned_by_evidence": dict(collections.Counter(
                                           "data pointer table" if any(e["type"] == "data" and e["table"] for e in r["evidence"])
                                           else "data pointer" if any(e["type"] == "data" for e in r["evidence"])
                                           else "code reference" for r in planned)),
                                       "rounds": rounds},
                "records": records,
                "non_actions": ["no names (Ghidra default FUN_ names)", "no comments", "no data types or signatures",
                                "no changes to existing functions or data"]}
        os.makedirs(S.LEDGER, exist_ok=True)
        out = os.path.join(S.LEDGER, f"function_creation_plan_{stamp}.json")
        raw = json.dumps(plan, indent=1).encode("utf-8")
        open(out, "wb").write(raw)
        cv = plan["count_verification"]
        print(f"program {pname}  sha256 {sha}  run_mode READ_ONLY")
        print(f".text {cv['text_bytes']:,} bytes, gap bytes {cv['gap_bytes']:,}; targets {cv['targets']:,}; planned {cv['planned']:,}; "
              f"unresolved {cv['unresolved']:,} ({cv['rounds']} rounds)")
        print("unresolved by reason:", cv["unresolved_by_reason"])
        print("planned by region:", cv["planned_by_region"])
        print("planned by evidence:", cv["planned_by_evidence"])
        print(f"plan: {out}\nplan sha256: {hashlib.sha256(raw).hexdigest()}")
    finally:
        proj, prog = handles
        proj.close(prog); proj.close()


if __name__ == "__main__":
    run_planner()
