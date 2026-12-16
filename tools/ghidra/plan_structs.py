# @runtime PyGhidra
"""SOP-REV-001 Phase 6 planner (READ_ONLY): class layouts from __thiscall member accesses (high P-code def-use).

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\plan_structs.py [--classes A,B] [--max-functions 120]
      [--restart-every 100] [--resume <struct_plan_UTC.partial.jsonl>]

Default classes: the classes (namespaces) of the formal names in the Ghidra project. Opens the project read-only.

Evidence functions for class C (`this` provably points to a C object, passed in ECX):
  vtable    functions in C's primary vtable (object offset 0) whose every vtable binding is at offset 0 in a class of
            C's own hierarchy (a base of C or a class derived from C); a base-class method accesses a prefix of C's
            layout, which is still C's layout. Functions also bound in unrelated classes (folded code) are excluded.
  ctor      functions that store C's primary vtable at [reg + 0] (tools/ghidra/ctor_dtor_names.py `stores`), kept only
            if their own P-code stores C's vtable at ECX-this + 0
  formal    functions with a formal name in C's namespace whose `this` is known to be in ECX (a vtable binding, a
            proxy, or a review note saying thiscall)
Each is decompiled (read-only) and its high P-code is sliced forward from the input varnode ECX through COPY, CAST,
INDIRECT, INT_ADD/PTRSUB/PTRADD with constants and MULTIEQUAL (all inputs at the same offset). Recorded: every LOAD
and STORE whose address is `this + const` (offset, size, kind, instruction address), STOREs of a known vtable address
(vtable pointer of C or of a base at that offset), and `this + const` passed to a CALL (embedded object / base).
Functions whose decompiled code shows no ECX input (`this` in another register or on the stack) contribute nothing.

Per class and offset: access sizes, kinds, counts and evidence. Status CANDIDATE_PENDING_GATES when every access at
the offset has the same size and no other access overlaps it; [UNRESOLVED] otherwise (with the reason). Member names
are not proposed (SOP: no guessing); a later step may anchor names on assert expressions. Size evidence: the largest
offset + size seen (a lower bound). Writes C:\\TSW_Analysis\\Ledger\\struct_plan_<UTC>.json.
"""
import os, re, sys, json, hashlib, argparse, collections, importlib.util
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/plan_structs.py"
# Formal functions whose `this` is NOT in ECX, as established in their code reviews (tools/ghidra/reviews.tsv notes):
# ("stack", 4) = first stack argument, ("register", name) = an LTCG register convention.
THIS_LOCATION = {0x8153a0: ("stack", 4), 0x815640: ("stack", 4), 0x8c2f30: ("stack", 4), 0x76b2d0: ("stack", 4),
                 0x76b720: ("stack", 4), 0xb08220: ("stack", 4), 0xb6a910: ("stack", 4), 0xcd7250: ("stack", 4),
                 0xaf32a0: ("register", "EAX"), 0x512dc0: ("register", "ESI"),
                 0x511cc0: ("register", "ESI"),     # n3Dynel::GetPos (review 2026-11-09: this in ESI, LTCG)
                 0x76b170: ("register", "EDX")}     # ScriptFormula_t::EvalAsInt (review: the formula in EDX, LTCG)
MEMBER = re.compile(r"\bm_[A-Za-z]\w*\b")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--classes", default=""); ap.add_argument("--max-functions", type=int, default=120)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--resume", default="", help="a struct_plan_<UTC>.partial.jsonl from an interrupted run")
    ap.add_argument("--restart-every", type=int, default=100, help="restart the decompiler after this many functions")
    a = ap.parse_args()
    ctx = S.context(); rn = ctx["rn"]
    cd = S.load_module("cd", os.path.join(S.GH, "ctor_dtor_names.py"))
    vt_class = {va: v for va, v in cd.vtables.items()}           # vtable address -> (class, object offset)

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.program.model.pcode import PcodeOp
    from ghidra.program.model.symbol import SourceType
    from ghidra.util.task import ConsoleTaskMonitor

    proj = GhidraProject.openProject(S.LIVE, "TSW", True)
    out_classes, stamp = {}, S.utc_stamp()
    # results are appended per class, so an interrupted run loses at most the class in progress (--resume)
    partial = a.resume or os.path.join(S.LEDGER, f"struct_plan_{stamp}.partial.jsonl")
    if a.resume:
        for line in open(a.resume, encoding="utf-8"):
            rec = json.loads(line); out_classes[rec["class"]] = rec["result"]
        print(f"resuming: {len(out_classes)} classes already done in {a.resume}")
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != S.LOCKED_SHA256: raise SystemExit("refused: program SHA-256 mismatch")
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda v: sp.getAddress(v)
        fm = prog.getFunctionManager()
        ecx = prog.getRegister("ECX")
        formal = collections.defaultdict(list)
        for f in fm.getFunctions(True):
            if f.getSymbol().getSource() == SourceType.USER_DEFINED:
                formal[f.getParentNamespace().getName(True)].append(f.getEntryPoint().getOffset())
        classes = [c for c in a.classes.split(",") if c] or sorted(c for c in formal if c in rn.bases)
        derived = collections.defaultdict(set)
        for c, bs in rn.bases.items():
            for b in bs: derived[b].add(c)
        mon = ConsoleTaskMonitor()
        dec = {"di": None, "n": 0}

        def decompiler():
            """The decompiler, restarted every --restart-every functions (its native process grows over a long run)."""
            if dec["di"] is None or dec["n"] >= a.restart_every:
                if dec["di"] is not None: dec["di"].dispose()
                d = DecompInterface(); d.setOptions(DecompileOptions()); d.openProgram(prog)
                dec["di"], dec["n"] = d, 0
            dec["n"] += 1
            return dec["di"]

        def slice_function(addr):
            """([(kind, offset, size, insn address, extra)], error, [name anchors]) for this+const accesses; `this` is
            the input ECX, or the location in THIS_LOCATION for reviewed formal functions."""
            f = fm.getFunctionAt(A(addr))
            if f is None: return None, "no function", []
            res = decompiler().decompileFunction(f, a.timeout, mon)
            if res is None or not res.decompileCompleted(): return None, "decompile failed", []
            hf = res.getHighFunction()
            loc = THIS_LOCATION.get(addr, ("register", "ECX"))
            loc_reg = prog.getRegister(loc[1]) if loc[0] == "register" else None

            def is_this_input(v):
                if not (v.isInput() and v.getSize() == 4): return False
                if loc_reg is not None: return v.isRegister() and v.getAddress().equals(loc_reg.getAddress())
                return v.getAddress().getAddressSpace().getName() == "stack" and v.getOffset() == loc[1]
            this_in = None
            for op in hf.getPcodeOps():
                for v in op.getInputs():
                    if is_this_input(v): this_in = v
            if this_in is None: return None, f"no {loc[1] if loc_reg is not None else 'stack'} input", []

            memo, BUSY = {}, object()                  # per function: varnode id -> offset (None = not this-based)

            def off_of(v, depth=0):
                """Offset of v from `this`, or None. Results are cached per varnode, so merges (MULTIEQUAL) are traced
                once; a varnode met again while it is still being traced (a loop) counts as unresolved."""
                if v is None or depth > 24: return None
                key = v.getUniqueId() if hasattr(v, "getUniqueId") else id(v)
                got = memo.get(key)
                if got is BUSY: return None
                if key in memo: return got
                memo[key] = BUSY
                memo[key] = r = _off_of(v, depth)
                return r

            def _off_of(v, depth):
                if v.isInput(): return 0 if is_this_input(v) else None
                d = v.getDef()
                if d is None: return None
                o = d.getOpcode(); ins = d.getInputs()
                if o in (PcodeOp.COPY, PcodeOp.CAST): return off_of(ins[0], depth + 1)
                if o == PcodeOp.INDIRECT: return off_of(ins[0], depth + 1)
                if o in (PcodeOp.INT_ADD, PcodeOp.PTRSUB):
                    if ins[1].isConstant():
                        b = off_of(ins[0], depth + 1); return None if b is None else b + ins[1].getOffset()
                    if ins[0].isConstant():
                        b = off_of(ins[1], depth + 1); return None if b is None else b + ins[0].getOffset()
                    return None
                if o == PcodeOp.PTRADD and ins[1].isConstant() and ins[2].isConstant():
                    b = off_of(ins[0], depth + 1)
                    return None if b is None else b + ins[1].getOffset() * ins[2].getOffset()
                if o == PcodeOp.MULTIEQUAL:
                    vals = set()
                    for x in ins:
                        vals.add(off_of(x, depth + 1))
                        if None in vals or len(vals) > 1: return None      # stop at the first disagreement
                    return vals.pop() if len(vals) == 1 else None
                return None

            acc = []
            for op in hf.getPcodeOps():
                o = op.getOpcode(); ins = op.getInputs()
                seq = op.getSeqnum().getTarget().getOffset()
                if o == PcodeOp.LOAD:
                    off = off_of(ins[1])
                    if off is not None and off < 0x100000: acc.append(("load", off, op.getOutput().getSize(), seq, None))
                elif o == PcodeOp.STORE:
                    off = off_of(ins[1])
                    if off is not None and off < 0x100000:
                        val = ins[2]
                        extra = None
                        if val.isConstant() and val.getOffset() in vt_class:
                            extra = "vtable " + "/".join(str(x) for x in vt_class[val.getOffset()])
                        acc.append(("store", off, val.getSize(), seq, extra))
                elif o in (PcodeOp.CALL, PcodeOp.CALLIND):
                    for n, v in enumerate(ins[1:], 1):
                        off = off_of(v)
                        if off is not None and 0 < off < 0x100000:
                            acc.append(("address passed to a call", off, 0, seq, f"argument {n}"))

            # ---- member names anchored on assert expressions ----
            # An assert block passes its expression text (a string constant) to a call. The conditional branches
            # that lead into that block test the asserted condition; if the conditions load exactly one this+offset
            # and the expression names exactly one member (m_...), that name belongs to that offset.
            def loads_in(v, seen, depth=0):
                out = set()
                if v is None or depth > 14 or v.isConstant(): return out
                d = v.getDef()
                if d is None or id(d) in seen: return out
                seen.add(id(d))
                if d.getOpcode() == PcodeOp.LOAD:
                    off = off_of(d.getInputs()[1])
                    if off is not None: out.add(off)
                    return out
                for x in d.getInputs(): out |= loads_in(x, seen, depth + 1)
                return out

            def cstr(va):
                o = va - ctx["B"]
                if not (0 <= o < len(ctx["img"])): return None
                raw = ctx["img"][o:o + 200].split(b"\0", 1)[0]
                return raw.decode("latin-1") if raw and all(32 <= ch < 127 for ch in raw) else None

            def const_address(v):
                """The address a call argument points to: a constant, or PTRSUB/COPY/CAST of constants."""
                if v is None: return None
                if v.isConstant(): return v.getOffset()
                d = v.getDef()
                if d is None: return None
                ins_ = d.getInputs()
                if d.getOpcode() == PcodeOp.PTRSUB and all(x.isConstant() for x in ins_):
                    return ins_[0].getOffset() + ins_[1].getOffset()
                if d.getOpcode() in (PcodeOp.COPY, PcodeOp.CAST): return const_address(ins_[0])
                return None

            anchors = []
            for op in hf.getPcodeOps():
                if op.getOpcode() != PcodeOp.CALL: continue
                for v in op.getInputs()[1:]:
                    va = const_address(v)
                    if va is None: continue
                    text = cstr(va)
                    names = sorted(set(MEMBER.findall(text or "")))
                    if len(names) != 1: continue
                    blk, offs, hops = op.getParent(), set(), 0
                    frontier = [blk]
                    while frontier and hops < 3:                 # up to 3 block levels above the assert block
                        nxt = []
                        for b in frontier:
                            for i in range(b.getInSize()):
                                p = b.getIn(i)
                                last = p.getLastOp() if hasattr(p, "getLastOp") else None
                                if last is not None and last.getOpcode() == PcodeOp.CBRANCH:
                                    found = loads_in(last.getInputs()[1], set())
                                    offs |= found
                                    if not found: nxt.append(p)      # e.g. a parameter test in a compound condition
                                else:
                                    nxt.append(p)
                        frontier, hops = nxt, hops + 1
                    if len(offs) == 1:
                        # `m_X.Method()` / `m_X->...`: the loaded field may be a part of m_X (e.g. the instance half
                        # of an ID), so the offset is only known to lie inside m_X: no name for it
                        inside = bool(re.search(re.escape(names[0]) + r"\s*(\.|->)", text))
                        anchors.append({"name": names[0], "offset": next(iter(offs)), "expression": text,
                                        "kind": "inside member" if inside else "names the member",
                                        "function": f"{addr:#x}", "at": f"{op.getSeqnum().getTarget().getOffset():#x}"})
            return acc, None, anchors

        for c in classes:
            if c in out_classes: continue
            ev_funcs = {}
            for f in rn.prim_vt.get(c, []):
                bind = rn.vt_slots.get(f, [])
                if bind and all(o == 0 and (c in rn.bases.get(d, ()) or d in rn.bases.get(c, ())) for d, o, _ in bind):
                    ev_funcs.setdefault(f, "vtable")
            for f, st in cd.stores.items():
                if any(cls == c and oo == 0 and disp == 0 for _, cls, oo, disp in st): ev_funcs.setdefault(f, "ctor")
            reviews = S.read_reviews()
            for f in formal.get(c, []):                 # only if the location of `this` is known
                if rn.vt_slots.get(f) or "thiscall" in reviews.get(f, {}).get("notes", "") or \
                   S.proxy_string(ctx, f): ev_funcs[f] = "formal"
                elif f in THIS_LOCATION: ev_funcs[f] = "formal (this per review)"
            fields = collections.defaultdict(list)
            used, skipped, anchors = 0, collections.Counter(), []
            for f, why in sorted(ev_funcs.items(), key=lambda kv: (not kv[1].startswith("formal"), kv[0]))[:a.max_functions]:
                acc, err, anc = slice_function(f)
                if acc is None: skipped[err] += 1; continue
                if why == "ctor" and not any(k == "store" and off == 0 and (x or "").startswith(f"vtable {c}/0")
                                             for k, off, _, _, x in acc):
                    skipped["constructor's vtable store is not on its ECX this"] += 1; continue
                used += 1
                anchors += anc
                for kind, off, size, seq, extra in acc:
                    fields[off].append({"kind": kind, "size": size, "function": f"{f:#x}", "source": why,
                                        "at": f"{seq:#x}", "note": extra})
            members = []
            offs = sorted(fields)
            for i, off in enumerate(offs):
                ev = fields[off]
                sizes = sorted({e["size"] for e in ev if e["size"]})
                width = max(sizes) if sizes else 0
                overlap = [o for o in offs if off < o < off + width and any(e["size"] for e in fields[o])]
                status, reason = "CANDIDATE_PENDING_GATES", ""
                if len(sizes) > 1: status, reason = "[UNRESOLVED]", f"accessed with different sizes {sizes}"
                elif overlap: status, reason = "[UNRESOLVED]", f"overlapped by accesses at {[hex(x) for x in overlap[:3]]}"
                elif not sizes: status, reason = "[UNRESOLVED]", "only its address is taken (embedded object or base)"
                vts = sorted({e["note"] for e in ev if e["note"] and e["note"].startswith("vtable")})
                an = [x for x in anchors if x["offset"] == off and x.get("kind", "names the member") == "names the member"]
                inside = sorted({x["name"] for x in anchors if x["offset"] == off and x.get("kind") == "inside member"})
                an_names = sorted({x["name"] for x in an})
                name = an_names[0] if len(an_names) == 1 and status == "CANDIDATE_PENDING_GATES" else None
                members.append({"offset": f"{off:#x}", "size": width, "sizes": sizes, "status": status, "reason": reason,
                                "name": name, "name_anchors": an[:4], "inside_member": inside,
                                "name_conflict": an_names if len(an_names) > 1 else None,
                                "kinds": dict(collections.Counter(e["kind"] for e in ev)),
                                "functions": len({e["function"] for e in ev}), "vtable_stores": vts,
                                "evidence": ev[:6]})
            lower = max((int(m["offset"], 16) + m["size"] for m in members), default=0)
            out_classes[c] = {"evidence_functions": len(ev_funcs), "decompiled_with_this_known": used,
                              "name_anchors_unmatched": [x for x in anchors if f"{x['offset']:#x}" not in {m["offset"] for m in members}][:8],
                              "skipped": dict(skipped), "size_lower_bound": lower, "members": members}
            with open(partial, "a", encoding="utf-8") as pf:
                pf.write(json.dumps({"class": c, "result": out_classes[c]}) + "\n")
            ok = sum(m["status"] == "CANDIDATE_PENDING_GATES" for m in members)
            named = [f"{m['offset']}={m['name']}" for m in members if m["name"]]
            print(f"{c}: {len(ev_funcs)} evidence functions ({used} with this located; skipped {dict(skipped)}); "
                  f"{len(members)} offsets, {ok} consistent; size >= {lower:#x}; named: {named or 'none'}")
        proj.close(prog)
    finally:
        if dec["di"] is not None: dec["di"].dispose()      # ends the native decompiler process
        proj.close()
    plan = {"artifact_type": "struct_plan",
            "provenance": {"program_sha256": sha, "script_name": SCRIPT, "run_mode": "READ_ONLY", "generated_utc": stamp},
            "scope": "class layouts from this+offset accesses; nothing is applied", "classes": out_classes,
            "non_actions": ["no data types created", "no member names", "no signatures applied"]}
    out = os.path.join(S.LEDGER, f"struct_plan_{stamp}.json")
    raw = json.dumps(plan, indent=1).encode("utf-8"); open(out, "wb").write(raw)
    print(f"plan: {out}\nplan sha256: {hashlib.sha256(raw).hexdigest()}")


if __name__ == "__main__":
    main()
