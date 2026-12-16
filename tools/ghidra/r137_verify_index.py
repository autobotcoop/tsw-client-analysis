"""READ_ONLY: the two supplemental verifier inputs of the SOP Rev 1.37 DRAFT external-entry rule (reviewer's ruling of
2026-11-13, *Verifier input for this rule*).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_verify_index.py --dump <r137_verify_dump_<UTC>.json>

(A) Global inbound direct-control index: for every function of the closure dump, every Ghidra flow reference (call or
    jump, not computed, not indirect) whose destination lies inside that function's body, whatever the source (sources
    outside the closure and outside every function included). A row is written only when the source is a decoded
    instruction whose own flows contain the destination (the direct transfer is validated against the instruction, not
    taken from the reference alone); everything else is counted under `rejected` with its reason.
(B) Global parsed catch-continuation index, by a parser written for the verifier (no code and no decoder shared with the
    description tool; Capstone is not used): FuncInfo records are found in the raw image by their magic number and
    accepted only when their pointer fields carry base relocations (`.reloc` is used as a pointer locator only), the
    try-block map and handler arrays are read from the image, and each handler is walked on Ghidra's own disassembly
    (fall-through and flows as Ghidra gives them). A continuation is the relocated immediate of a `MOV EAX, imm32`
    whose only way into the following `RET` is its own fall-through. Rows are written for every handler of the image;
    `closure_relevant` marks the rows whose continuation lies in a closure function body (scan_scope FULL_IMAGE,
    comparison_scope CLOSURE_RELEVANT_ROWS; reviewer's confirmation of 2026-11-13).

Both artifacts carry target_sha256, function_list_sha256, ghidra_release, processor_language,
compiler_specification, exporter_or_parser_sha256, schema_version. Fields beyond the eight ruled ones are non-normative
diagnostics, described under `extra_fields` (name, type, derivation, producer version); no rule reads them. Written to C:\\TSW_Analysis\\descriptions (local only):
r137_inbound_index_<UTC>.json and r137_catch_index_<UTC>.json. `content_sha256` covers everything except the time
stamp, so two runs can be compared. The project is opened read-only; close the Ghidra GUI first."""
import os, sys, json, struct, hashlib, argparse, datetime, collections
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
OUT = r"C:\TSW_Analysis\descriptions"
LOCKED_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
SCHEMA_VERSION = "r137-index-2"
MAGICS = (0x19930520, 0x19930521, 0x19930522)
WALK_LIMIT = 4000

A_FIELDS = ["target_function_entry", "target_instruction_address", "source_function_entry_or_none",
            "source_instruction_address", "transfer_kind", "source_inside_target_body", "target_is_declared_entry",
            "target_is_inside_target_body", "target_is_instruction_start", "ghidra_reference_type"]
A_EXTRA = [{"name": "target_is_instruction_start", "type": "boolean",
            "derivation": "Ghidra listing has a decoded instruction starting at target_instruction_address"},
           {"name": "ghidra_reference_type", "type": "string",
            "derivation": "text of the Ghidra reference type of the stored reference the row was read from"}]
B_FIELDS = ["handler_address", "continuation_address", "owning_funcinfo_address", "target_function_entry_or_none",
            "target_is_inside_body", "target_is_declared_entry", "parse_status", "reason", "closure_relevant",
            "target_is_instruction_start"]
B_EXTRA = [{"name": "target_is_instruction_start", "type": "boolean",
            "derivation": "Ghidra listing has a decoded instruction starting at continuation_address"}]
B_SCOPE = {"scan_scope": "FULL_IMAGE", "comparison_scope": "CLOSURE_RELEVANT_ROWS",
           "closure_relevant": "per row, boolean: continuation_address lies inside the body of a closure function"}


class Image:
    """The raw PE32 image, read here (no pefile, no Ghidra): sections, base relocations, dwords by address."""

    def __init__(self, path):
        d = self.d = open(path, "rb").read()
        pe = struct.unpack_from("<I", d, 0x3c)[0]
        assert d[pe:pe + 4] == b"PE\0\0"
        nsec, = struct.unpack_from("<H", d, pe + 6); optsz, = struct.unpack_from("<H", d, pe + 20)
        opt = pe + 24
        assert struct.unpack_from("<H", d, opt)[0] == 0x10b, "not PE32"
        self.base, = struct.unpack_from("<I", d, opt + 28)
        rva, size = struct.unpack_from("<II", d, opt + 96 + 5 * 8)
        self.secs = []
        for k in range(nsec):
            o = opt + optsz + 40 * k
            name = d[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
            vsz, va, rsz, raw = struct.unpack_from("<IIII", d, o + 8); ch, = struct.unpack_from("<I", d, o + 36)
            self.secs.append((name, self.base + va, vsz, raw, rsz, ch))
        self.relocs = set()
        o = self.off(self.base + rva) if size else None; end = (o or 0) + size
        while o is not None and o < end:
            page, bs = struct.unpack_from("<II", d, o)
            if bs < 8: break
            for k in range((bs - 8) // 2):
                e, = struct.unpack_from("<H", d, o + 8 + 2 * k)
                if e >> 12 == 3: self.relocs.add(self.base + page + (e & 0xfff))
            o += bs

    def sec(self, va):
        for s in self.secs:
            if s[1] <= va < s[1] + max(s[2], s[4]): return s
        return None

    def off(self, va):
        s = self.sec(va)
        if s is None or va - s[1] >= s[4]: return None
        return s[3] + va - s[1]

    def u32(self, va):
        o = self.off(va)
        return None if o is None or o + 4 > len(self.d) else struct.unpack_from("<I", self.d, o)[0]

    def is_code(self, va):
        s = self.sec(va); return s is not None and bool(s[5] & 0x20000000)

    def ptr(self, va):
        """The dword at va when it carries a base relocation, else None."""
        return self.u32(va) if va in self.relocs else None


def funcinfos(img):
    """(accepted, rejected-reason counts). accepted: [(funcinfo_va, [(handler_array_entry_va, handler_va or None,
    reason or None)])]. A candidate is every 4-aligned magic dword in a non-code section."""
    acc = []; rej = collections.Counter()
    for name, va, vsz, raw, rsz, ch in img.secs:
        if ch & 0x20000000: continue
        for o in range(0, rsz - 3, 4):
            if struct.unpack_from("<I", img.d, raw + o)[0] not in MAGICS: continue
            fi = va + o
            vals = [img.u32(fi + 4 * k) for k in range(7)]
            if None in vals: rej["record runs past its section"] += 1; continue
            _, max_state, _, ntry, _, _, _ = vals
            if fi in img.relocs: rej["magic dword carries a relocation"] += 1; continue
            if max_state > 0x10000 or ntry > 0x1000: rej["state or try-block count out of range"] += 1; continue
            unwind = img.ptr(fi + 8); trymap = img.ptr(fi + 16)
            if max_state and (unwind is None or img.sec(unwind) is None or img.is_code(unwind)):
                rej["unwind map pointer not a relocated data pointer"] += 1; continue
            if not max_state and vals[2] and unwind is None: rej["unwind map field nonzero without relocation"] += 1; continue
            if ntry and (trymap is None or img.sec(trymap) is None or img.is_code(trymap)):
                rej["try-block map pointer not a relocated data pointer"] += 1; continue
            if not ntry and vals[4] and trymap is None: rej["try-block map field nonzero without relocation"] += 1; continue
            handlers = []
            for t in range(ntry):
                e = trymap + 20 * t
                lo, hi, chi, ncatch = (img.u32(e + 4 * k) for k in range(4)); harr = img.ptr(e + 16)
                if None in (lo, hi, chi, ncatch) or not (lo <= hi < chi <= max_state) or not (0 < ncatch <= 256) \
                        or harr is None or img.sec(harr) is None or img.is_code(harr):
                    handlers.append((e, None, "try-block map entry not valid (states, catch count or handler array pointer)"))
                    continue
                for c in range(ncatch):
                    h = harr + 16 * c; ha = img.ptr(h + 12)
                    if ha is None or not img.is_code(ha):
                        handlers.append((h, None, "handler address not a relocated code pointer"))
                    else:
                        handlers.append((h, ha, None))
            acc.append((fi, handlers))
    return acc, rej


def build(prog, Application, closure, img, fis, rejected, exe, flist_sha, dump_name, dump_sha):
    """Both indexes of one open program: (provenance, rows A, counts A, rows B, counts B). `closure`: the sorted
    entries of the closure functions; `img`, `fis`, `rejected`: the raw image and its parsed FuncInfo records."""
    closure_set = set(closure)
    fm = prog.getFunctionManager(); listing = prog.getListing(); rm = prog.getReferenceManager()
    sp = prog.getAddressFactory().getDefaultAddressSpace()
    A = lambda x: sp.getAddress(x)
    all_entries = sorted(f.getEntryPoint().getOffset() for f in fm.getFunctions(True) if not f.isExternal())
    prov = {"target_sha256": exe, "function_list_sha256": flist_sha,
            "function_list": "SHA-256 of the closure dump's function entries, ascending, as 0x-hex joined by \\n",
            "closure_functions": len(closure), "closure_dump": dump_name, "closure_dump_sha256": dump_sha,
            "program_function_list_sha256": hashlib.sha256("\n".join(f"{e:#x}" for e in all_entries).encode()).hexdigest(),
            "program_functions": len(all_entries),
            "ghidra_release": f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}",
            "processor_language": f"{prog.getLanguageID()} {prog.getLanguage().getVersion()}.{prog.getLanguage().getMinorVersion()}",
            "compiler_specification": str(prog.getCompilerSpec().getCompilerSpecID()),
            "exporter_or_parser_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(),
            "schema_version": SCHEMA_VERSION}

    def kind_of(m):
        m = m.upper()
        if m == "CALL": return "DIRECT_CALL"
        if m == "JMP": return "DIRECT_JUMP"
        if m.startswith("LOOP"): return "LOOP_FAMILY_DIRECT_JUMP"
        if m in ("JECXZ", "JCXZ"): return "JECXZ_DIRECT_JUMP"
        if m.startswith("J") and m not in ("JMPF",): return "CONDITIONAL_DIRECT_JUMP"
        return None

    # ------------------------------------------------------------------------------------------------ index A
    rows_a = []; rej_a = collections.Counter(); seen_refs = 0
    for n, e in enumerate(closure):
        f = fm.getFunctionAt(A(e))
        if f is None: raise SystemExit(f"[STOP] closure function {e:#x} is not a function of the program")
        body = f.getBody()
        it = rm.getReferenceDestinationIterator(body, True)
        while it.hasNext():
            dst = it.next(); d = dst.getOffset()
            for r in rm.getReferencesTo(dst):
                rt = r.getReferenceType()
                if not rt.isFlow() or not (rt.isCall() or rt.isJump()): continue
                seen_refs += 1
                if rt.isComputed() or rt.isIndirect(): rej_a["computed or indirect reference"] += 1; continue
                src = r.getFromAddress()
                if not src.isMemoryAddress(): rej_a["source is not a memory address"] += 1; continue
                ins = listing.getInstructionAt(src)
                if ins is None: rej_a["source is not a decoded instruction start"] += 1; continue
                if d not in [x.getOffset() for x in (ins.getFlows() or [])]:
                    rej_a["destination not among the source instruction's flows"] += 1; continue
                kind = kind_of(str(ins.getMnemonicString()))
                if kind is None: rej_a[f"source mnemonic {ins.getMnemonicString()}"] += 1; continue
                g = fm.getFunctionContaining(src)
                rows_a.append([e, d, g.getEntryPoint().getOffset() if g is not None else None, src.getOffset(), kind,
                               bool(body.contains(src)), d == e, True, listing.getInstructionAt(dst) is not None,
                               str(rt)])
        if (n + 1) % 2000 == 0: print(f"  index A: {n + 1} functions, {len(rows_a)} rows", flush=True)
    rows_a.sort(key=lambda r: (r[0], r[1], r[3], r[4]))
    ext = [r for r in rows_a if not r[5] and not r[6]]
    counts_a = {"flow_references_seen": seen_refs, "rows": len(rows_a), "rejected": dict(sorted(rej_a.items())),
                "rows_by_kind": dict(sorted(collections.Counter(r[4] for r in rows_a).items())),
                "rows_source_outside_body_target_not_entry": len(ext),
                "functions_with_such_a_row": len({r[0] for r in ext}),
                "such_rows_by_kind": dict(sorted(collections.Counter(r[4] for r in ext).items())),
                "such_rows_target_not_instruction_start": sum(1 for r in ext if not r[8])}

    # ------------------------------------------------------------------------------------------------ index B
    def walk(h):
        """(continuations, status, reason) of one handler, on Ghidra's instructions."""
        if listing.getInstructionAt(A(h)) is None:
            return [], "UNRESOLVED", "handler address is not a decoded instruction start"
        preds = collections.defaultdict(set); seen = {h}; todo = [h]; rets = []; ends = collections.Counter()
        problems = collections.Counter()
        while todo:
            x = todo.pop(); i = listing.getInstructionAt(A(x))
            if i is None: problems["a path reaches an address that is not a decoded instruction start"] += 1; continue
            if len(seen) > WALK_LIMIT: return [], "UNRESOLVED", f"walk limit of {WALK_LIMIT} instructions"
            m = str(i.getMnemonicString()).upper(); ft = i.getFlowType()
            if m == "RET": rets.append(x); continue
            nxt = []
            ff = i.getFallThrough()
            if ft.isJump():
                if ft.isComputed(): problems["indirect jump"] += 1
                else: nxt += [(t.getOffset(), "flow") for t in (i.getFlows() or [])]
                if ft.isConditional() and ff is not None: nxt.append((ff.getOffset(), "fall"))
            elif ff is not None: nxt.append((ff.getOffset(), "fall"))
            else: ends["call without fall-through" if ft.isCall() else f"{m} without fall-through"] += 1
            for t, how in nxt:
                preds[t].add((x, how))
                if t not in seen: seen.add(t); todo.append(t)
        conts = set()
        for r in rets:
            ps = preds[r]
            ok = False
            if len(ps) == 1 and r != h:
                (p, how), = ps; pi = listing.getInstructionAt(A(p))
                b = bytes([v & 0xff for v in pi.getBytes()])
                if how == "fall" and len(b) == 5 and b[0] == 0xb8 and (p + 1) in img.relocs and p + 5 == r:
                    conts.add(struct.unpack("<I", b[1:])[0]); ok = True
            if not ok: problems["a ret not entered only by the fall-through of a relocated mov eax, imm32"] += 1
        detail = "; ".join(f"{k} x{v}" for k, v in sorted({**ends, **problems}.items()))
        if conts and problems: return sorted(conts), "CONTINUATION_PARSED_WITH_UNRESOLVED_PATHS", detail
        if conts: return sorted(conts), "CONTINUATION_PARSED", detail
        if problems: return [], "UNRESOLVED", detail
        return [], "NO_CONTINUATION", detail

    rows_b = []; walked = {}
    for fi, handlers in fis:
        for slot, h, why in handlers:
            if h is None:
                rows_b.append([None, None, fi, None, False, False, "UNRESOLVED", f"{why} at {slot:#x}", False, False]); continue
            if h not in walked: walked[h] = walk(h)
            conts, status, reason = walked[h]
            for c in conts or [None]:
                if c is None: rows_b.append([h, None, fi, None, False, False, status, reason, False, False]); continue
                g = fm.getFunctionContaining(A(c)); ge = g.getEntryPoint().getOffset() if g is not None else None
                rows_b.append([h, c, fi, ge, g is not None, ge == c, status, reason, ge in closure_set,
                               listing.getInstructionAt(A(c)) is not None])
    rows_b.sort(key=lambda r: (r[2], r[0] or 0, r[1] or 0, r[7]))
    hs = {}
    for r in rows_b:
        if r[0] is not None: hs[r[0]] = r[6]
    cont = {}
    for r in rows_b:
        if r[1] is not None: cont[r[1]] = r
    counts_b = {"funcinfo_records_accepted": len(fis), "funcinfo_candidates_rejected": dict(sorted(rejected.items())),
                "rows": len(rows_b), "handlers": len(hs),
                "handlers_by_status": dict(sorted(collections.Counter(hs.values()).items())),
                "rows_without_handler_address": sum(1 for r in rows_b if r[0] is None),
                "catch_continuations_total": len(cont),
                "catch_continuations_into_nonentry_body": sum(1 for r in cont.values() if r[4] and not r[5]),
                "catch_continuations_at_function_entry": sum(1 for r in cont.values() if r[5]),
                "catch_continuations_outside_any_body": sum(1 for r in cont.values() if not r[4]),
                "continuations_into_nonentry_body_of_a_closure_function":
                    sum(1 for r in cont.values() if r[4] and not r[5] and r[8]),
                "functions_with_a_nonentry_continuation": len({r[3] for r in cont.values() if r[4] and not r[5]})}
    return prov, rows_a, counts_a, rows_b, counts_b


def write(out_dir, stamp, prov, rows_a, counts_a, rows_b, counts_b):
    """Writes the two artifacts; returns their paths (A, B)."""
    paths = []
    for tag, what, fields, extra, rows, counts, scope in (
            ("inbound", "global inbound direct-control index (A)", A_FIELDS, A_EXTRA, rows_a, counts_a, {}),
            ("catch", "global parsed catch-continuation index (B)", B_FIELDS, B_EXTRA, rows_b, counts_b, B_SCOPE)):
        body = {"artifact": what, **prov, **scope, "fields": fields, "required_fields": fields[:8],
                "extra_fields": [dict(x, producer_version=SCHEMA_VERSION) for x in extra], "counts": counts, "rows": rows}
        sha = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        path = os.path.join(out_dir, f"r137_{tag}_index_{stamp}.json")
        json.dump({"utc": stamp, "content_sha256": sha, **body}, open(path, "w", encoding="utf-8"))
        paths.append(path)
        print(f"{what}\n  {json.dumps(counts)}\n  content_sha256 {sha}\n  {path}")

    return paths


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--dump", required=True); a = ap.parse_args()
    exe_path = os.path.join(PROJ, "TheSecretWorldDX11.exe")
    exe = hashlib.sha256(open(exe_path, "rb").read()).hexdigest()
    if exe != LOCKED_SHA256: raise SystemExit(f"[SCHEMA_MISMATCH] exe SHA-256 {exe}")
    dump_sha = hashlib.sha256(open(a.dump, "rb").read()).hexdigest()
    dump = json.load(open(a.dump, encoding="utf-8"))
    if dump["exe_sha256"] != exe: raise SystemExit("[SCHEMA_MISMATCH] the dump is of another exe")
    if not dump["closure_complete"]: raise SystemExit("[STOP] the dump's closure is not complete")
    closure = sorted(int(e, 16) for e in dump["functions"])
    flist_sha = hashlib.sha256("\n".join(f"{e:#x}" for e in closure).encode()).hexdigest()
    del dump
    img = Image(exe_path)
    fis, rejected = funcinfos(img)
    print(f"image: {len(img.relocs)} relocations; FuncInfo records accepted {len(fis)}, rejected {sum(rejected.values())}", flush=True)

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.framework import Application
    proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", True)
    try:
        name = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", name, True)
        prov, rows_a, counts_a, rows_b, counts_b = build(prog, Application, closure, img, fis, rejected, exe,
                                                         flist_sha, os.path.basename(a.dump), dump_sha)
        proj.close(prog)
    finally:
        proj.close()

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    write(OUT, stamp, prov, rows_a, counts_a, rows_b, counts_b)


if __name__ == "__main__":
    main()
