"""SOP-REV-001 Rev 1.12 'Library signatures' (rule decided by the user on 2026-11-10): gates for applying source
prototypes to formally named library matches. Read-only; shared by plan_lib_signatures.py and commit_lib_signatures.py.

Inputs per library: the signatures file of tools/libprotos.py (prototypes parsed from the verified sources with the
recipe's compiler, the body-free declarations for Ghidra's C parser, and the compiler's own layout report).
Gate 1: external linkage; the prototype's stack slots equal the highest stack argument the matched code reads (EBP
frame, plain ret); varargs need at least the fixed slots; no ret (never returns / tail jump) passes on equal slots.
File-local functions are not typed (the compiler may pass their arguments in registers).
"""
import os, re, json, hashlib, collections
import sop_gates as S

SIGS = {"lua_5.1.4": r"C:\Tools\libsrc\build\final\lua\signatures.json",
        "libjpeg_6b_scaleform": r"C:\Tools\libsrc\build\vc8_jpeg_O2_Ob1_GS\signatures.json",
        "libpng_1.2.32": r"C:\Tools\libsrc\build\vc8_png_plain_O2_GS-\signatures.json",
        "zlib_1.2.5": r"C:\Tools\libsrc\build\final\zlib\signatures.json",
        "libjpeg_6b": r"C:\Tools\libsrc\build\final\jpeg\signatures.json",
        "expat_2.0.1": r"C:\Tools\libsrc\build\final\expat\signatures.json",
        "msvc_crt_2010sp1": r"C:\Tools\libsrc\build\final\msvc_crt\signatures.json",
        "curl_7.19.7": r"C:\Tools\libsrc\build\final\curl\signatures.json"}
CATEGORY = "/SOP_Phase6/{lib}"
# SOP Rev 1.13 (adopted by the user 2026-11-10): frameless functions are measured by stack tracking (measured_esp)
ALLOW_ESP = True


def library_name_logs():
    """Every library-name COMMIT log in time order; each lists only what its own run named."""
    import glob
    return sorted(glob.glob(os.path.join(S.LEDGER, "library_name_log_*_COMMIT.json")))


def formal_names():
    """{entry: compiled symbol} of every library name a COMMIT log gave that is the formal
    name today (sop_gates._formal_names); a later log's symbol stands for an earlier one's."""
    today, known = S._formal_names({}), {}
    for path in library_name_logs():
        for e in json.load(open(path, encoding="utf-8"))["entries"]:
            entry = int(e["function_entry"], 16)
            if e.get("result") in ("PROMOTED", "ALREADY_FORMAL") and today.get(entry) == e["proposed_name"]:
                known[f"{entry:08x}"] = e["symbol"]
    return known


def _known_sha256():
    """SHA-256 of formal_names(), sorted."""
    return hashlib.sha256(json.dumps(sorted(formal_names().items())).encode()).hexdigest()


def already_typed(lib):
    """Function entries whose signature an earlier COMMIT of this library applied."""
    import glob
    out = set()
    for p in glob.glob(os.path.join(S.LEDGER, "lib_signature_log_*_COMMIT.json")):
        log = json.load(open(p, encoding="utf-8"))
        if log["provenance"].get("library") == lib:
            out |= {e["function_entry"] for e in log["entries"] if e.get("result") == "APPLIED"}
    return out


def inputs(lib):
    return {"signatures": S.sha256_file(SIGS[lib]), "library_names_known": _known_sha256(),
            "libmatch_candidates.tsv": S.sha256_file(S.P("tools", "ghidra", "libmatch_candidates.tsv")),
            "libsig.py": S.sha256_file(S.P("tools", "ghidra", "libsig.py"))}


def _num(s): return int(s, 0)


def measured_esp(ctx, va):
    """Frameless functions: follow the control flow from the entry with the stack depth (bytes pushed since entry);
    every [esp + X] access reads stack argument (X - depth - 4) / 4 when X - depth >= 4. Pushes, pops, sub/add esp
    and callees that pop their own arguments (ret N) move the depth. Returns (slots read, set of ret operands), or
    None when the depth cannot be followed (esp changed otherwise, an unknown callee pop count, or two paths
    reaching one instruction with different depths)."""
    ins = S.instructions(ctx, va)
    if not ins: return None
    at = {i.address: k for k, i in enumerate(ins)}
    depth_at, todo, hi, rets = {0: 0}, [0], -1, set()
    while todo:
        k = todo.pop(); d = depth_at[k]
        while k < len(ins):
            i = ins[k]; op = i.op_str.replace(" ", ""); mn = i.mnemonic
            for m in re.finditer(r"\[esp(?:\+(0x[0-9a-f]+|\d+))?\]", op):
                x = _num(m.group(1)) if m.group(1) else 0
                if x - d >= 4: hi = max(hi, (x - d - 4) // 4 + (1 if ("qword" in i.op_str and x - d >= 4) else 0))
            nd = d
            if mn == "push": nd = d + 4
            elif mn == "pop": nd = d - 4
            elif mn in ("sub", "add") and op.startswith("esp,") and not re.fullmatch(r"0x[0-9a-f]+|\d+", op[4:]):
                return None                                   # esp moved by a register (_alloca): depth not followable
            elif mn == "sub" and op.startswith("esp,"): nd = d + _num(op[4:])
            elif mn == "add" and op.startswith("esp,"): nd = d - _num(op[4:])
            elif mn == "call":
                try: t = int(i.op_str, 16)
                except ValueError: t = None
                pops = S._callee_pops(ctx, t) if t is not None and t in ctx["body"] else 0
                if pops is None: return None
                nd = d - 4 * pops
            elif re.match(r"^esp,", op) or mn in ("enter", "leave"): return None
            if mn in ("ret", "retn"): rets.add(i.op_str); break
            nxt = []
            if mn == "jmp":
                try: t = int(i.op_str, 16)
                except ValueError: t = None
                if t in at: nxt = [at[t]]
                else: break                                   # tail jump or jump table: path ends here
            elif mn.startswith("j") or mn.startswith("loop"):
                try: t = int(i.op_str, 16)
                except ValueError: return None
                if t in at: nxt = [at[t], k + 1]
                else: return None
            else: nxt = [k + 1]
            for n in nxt[1:]:
                if n in depth_at:
                    if depth_at[n] != nd: return None
                else: depth_at[n] = nd; todo.append(n)
            n = nxt[0]
            if n in depth_at:
                if depth_at[n] != nd: return None
                break
            depth_at[n] = nd; k, d = n, nd
    return hi + 1, rets


def seh_prologs(ctx):
    """addresses of the C runtime's __SEH_prolog4 / __SEH_prolog4_GS (formal library names): they build the caller's
    EBP frame, so a function starting `push size; push scopetable; call __SEH_prolog4` reads its arguments at [ebp + 8]."""
    if "_seh" not in ctx:
        ctx["_seh"] = set()
        for line in open(S.P("tools", "ghidra", "libmatch_candidates.tsv"), encoding="utf-8"):
            c = line.rstrip("\n").split("\t")
            if c[0].startswith("0x") and c[1] in ("__SEH_prolog4", "__SEH_prolog4_GS") and c[7] == "CANDIDATE_PENDING_GATES":
                ctx["_seh"].add(int(c[0], 16))
    return ctx["_seh"]


def measured(ctx, va):
    """(slots read, set of ret operands): EBP frame if the function has one, else the frameless stack tracking."""
    ins = S.instructions(ctx, va)
    if ins and ins[0].mnemonic == "mov" and ins[0].op_str == "edi, edi": ins = ins[1:]   # hot-patch prologue (C runtime)
    seh = (len(ins) > 2 and ins[0].mnemonic == "push" and ins[1].mnemonic == "push" and ins[2].mnemonic == "call"
           and ins[2].op_str.startswith("0x") and int(ins[2].op_str, 16) in seh_prologs(ctx))
    if not seh and (len(ins) < 2 or not (ins[0].mnemonic == "push" and ins[0].op_str == "ebp" and ins[1].op_str == "ebp, esp")):
        return measured_esp(ctx, va) if ALLOW_ESP else None
    hi = 0
    for i in ins:
        for m in re.finditer(r"(qword|dword|word|byte)? ?(ptr )?\[ebp \+ (0x[0-9a-f]+|\d+)\]", i.op_str):
            off = int(m.group(3), 0)
            if off >= 8: hi = max(hi, off + (8 if m.group(1) == "qword" else 4))
    return ((hi - 8) // 4 if hi else 0), {i.op_str for i in ins if i.mnemonic in ("ret", "retn")}


def evaluate(ctx, lib):
    sig = json.load(open(SIGS[lib], encoding="utf-8"))
    formal = formal_names(); hdr = sig["header_functions"]; typed = already_typed(lib)
    recs = []
    for line in open(S.P("tools", "ghidra", "libmatch_candidates.tsv"), encoding="utf-8"):
        c = line.rstrip("\n").split("\t")
        if not c[0].startswith("0x") or c[2] != lib or c[7] != "CANDIDATE_PENDING_GATES": continue
        va, sym, obj = int(c[0], 16), c[1], c[3]
        name = sym[1:] if sym.startswith("_") else sym
        src = obj[:-4] + ".c" if obj.endswith(".obj") else obj
        if formal.get(f"{va:08x}") != sym: continue          # only formally named (committed) library functions
        if f"{va:#x}" in typed: continue                      # signature applied by an earlier commit
        if sig.get("header_only"):                          # e.g. the C runtime: public headers of the compiler kit
            d = p = hdr.get(name)
        else:
            d = sig["functions"].get(src, {}).get(name)
            p = hdr.get(name) if d and d["linkage"] == "external" and name in hdr else d
            if d and d["linkage"] == "external" and name not in hdr: p = None   # Ghidra applies the parsed headers only
        r = {"function_entry": f"{va:#x}", "symbol": sym, "name": name, "object": obj, "source": src,
             "prototype": p["prototype"] if p else None, "params": p["params"] if p else None,
             "slots": p["slots"] if p else None, "varargs": p["varargs"] if p else None,
             "linkage": p["linkage"] if p else None, "measured_slots": None, "status": "[UNRESOLVED]", "reason": ""}
        if p is None: r["reason"] = "no prototype in the source"
        elif name in sig.get("non_cdecl", []): r["reason"] = "declaration involves a non-cdecl calling convention"
        elif re.search(r"\(\s*\*\s*" + re.escape(name) + r"\s*\(", p["prototype"]):
            r["reason"] = "returns a function pointer (Ghidra's C parser misreads this declarator)"
        elif p is not d and (p["slots"], p["varargs"]) != (d["slots"], d["varargs"]):
            r["reason"] = "header declaration and definition differ in stack slots"
        elif p["linkage"] != "external": r["reason"] = "file-local function (the compiler may pass arguments in registers)"
        elif p["why"]: r["reason"] = p["why"]
        else:
            m = measured(ctx, va)
            if m is None: r["reason"] = ("stack arguments not measurable (no frame; stack depth not followable)" if ALLOW_ESP
                                         else "no EBP frame: arity not measurable under SOP Rev 1.12")
            else:
                used, rets = m; r["measured_slots"] = used
                if rets - {""}: r["reason"] = f"[ARITY_MISMATCH] callee-pops return {sorted(rets - {''})}"
                elif p["varargs"] and used >= p["slots"]: r["status"] = "CANDIDATE_PENDING_GATES"
                elif used == p["slots"]: r["status"] = "CANDIDATE_PENDING_GATES"
                else: r["reason"] = f"[ARITY_MISMATCH] prototype {p['slots']} slots, code reads {used}"
        recs.append(r)
    return recs, sig
