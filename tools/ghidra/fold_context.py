"""Folding review, batch 3 (READ_ONLY): address-context scanner.

For one function address X and the name it carries (or would carry), list every place the image itself puts X to use,
and decide whether those places show the body serving a function other than the name:

  VT  slot k of an RTTI vtable of class C at object offset o (Complete Object Locator before the table)
  TH  an adjustor or vtordisp thunk (sub/add ecx, imm; or sub ecx, [ecx-4] [; sub ecx, imm]; then jmp X) in such a slot
  RL  entry of a function-pointer run that code stores as a vtable (mov dword ptr [reg...], start) and that has no
      Complete Object Locator: a vtable of a class compiled without RTTI (X itself or a thunk to X)
  CT  copy function of a CatchableType (the exception copy constructor of that type)
  DO  any other relocated data pointer (function tables, callbacks): never a fold ground, X may be meant by name there

Relation of the name's scope S to a binding class C (RTTI class names, demangled as rtti_names.py does):
  own S == C | derived C derives from S | base S derives from C | unrelated | not comparable (a template or anonymous
  class on either side: RTTI stand-in names `_Txxxx` are not compared, so no claim is made)

Verdict for (X, name):
  FOLD_PROOF   any of: a VT/TH binding in an unrelated class or in a base class of S; two different slots of one
               table of S; a derived-class binding at a slot S's own tables do not give X; an RL table while S has
               RTTI (a class with RTTI has a Complete Object Locator before every vtable of its own)
  UNDECIDED    no proof, but a binding whose class is not comparable
  CONSISTENT   every binding is S's own or inherited at S's own slot; signals listed (DO/CT, RL for a scope without
               RTTI, bindings only in derived classes)
Known blind spots, by construction: folds of functions reached only by direct calls, and a derived class's override
that is identical to the base function (its vtable looks like plain inheritance from the base name's side).

The module reads only the PE file (relocations, RTTI, instruction bytes); the same code runs on the ground-truth test
programs (groundtruth_icf/gt_eval.py) and on the game (fold_scan.py). No Ghidra access, no writes.
"""
import re, struct, zlib, collections
import pefile, capstone

_md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
_STANDIN = re.compile(r"(_T[0-9a-f]{4}(?:[0-9a-f]{4})?$|^anon_T|`|<)")
# as in rtti_names.py: type names whose 4-digit short name another shares; filled by Image
LONG = set()
_normc = lambda s: s or ""                           # names are compared as they are


def demangle(m):
    """rtti_names.demangle: TypeDescriptor name -> class name; templates / anonymous namespaces -> stand-in."""
    body = m[4:]
    if body.endswith("@@"): body = body[:-2]
    if "?$" in body or "?A" in body:
        base = re.search(r"\?\$([A-Za-z_]\w*)", body)
        crc = zlib.crc32(m.encode())
        digits = f"{crc:08x}" if m in LONG else f"{crc & 0xffff:04x}"
        return (base.group(1) if base else "anon") + "_T" + digits
    parts = [x for x in body.split("@") if x]
    return "::".join(re.sub(r"\W", "_", x) for x in reversed(parts))


def shared_names(image):
    """The type names of an image (cut at 512 characters as in td_name) that share a
    short name with another."""
    seen = collections.defaultdict(set)
    for t in re.findall(rb"\.\?A[VU][^\0]{1,508}", image):
        seen[demangle(t.decode("latin1"))].add(t.decode("latin1"))
    return {m for ms in seen.values() if len(ms) > 1 for m in ms}


class Image:
    def __init__(self, path):
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
        self.pe = pe; self.img = bytes(pe.get_memory_mapped_image()); self.B = B = pe.OPTIONAL_HEADER.ImageBase
        self.exec = [(B + s.VirtualAddress, B + s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections
                     if s.Characteristics & 0x20000000]
        self.data = [(B + s.VirtualAddress, B + s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections
                     if not s.Characteristics & 0x20000000]
        self.rel = {}                                   # relocation site -> stored value (HIGHLOW only)
        for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []):
            for e in blk.entries:
                if e.type == 3: self.rel[B + e.rva] = struct.unpack_from("<I", self.img, e.rva)[0]
        self.refs = collections.defaultdict(list)       # value -> relocation sites
        for s, v in self.rel.items(): self.refs[v].append(s)
        self._thunk = {}
        self._stored = None
        LONG.clear(); LONG.update(shared_names(self.img))
        self._rtti()

    # ---- primitives --------------------------------------------------------------------------------------------------
    def u(self, va):
        o = va - self.B
        return struct.unpack_from("<I", self.img, o)[0] if 0 <= o <= len(self.img) - 4 else None

    def in_exec(self, v): return v is not None and any(a <= v < b for a, b in self.exec)
    def in_data(self, v): return v is not None and any(a <= v < b for a, b in self.data)

    def td_name(self, td):
        if not self.in_data(td): return None
        raw = self.img[td + 8 - self.B: td + 8 - self.B + 512].split(b"\0", 1)[0].decode("latin1")
        return raw if raw.startswith((".?AV", ".?AU")) else None

    def col_at(self, p):
        """(class, object offset) when the dword at p points to a valid Complete Object Locator, else None."""
        col = self.rel.get(p)
        if col is None or not self.in_data(col) or self.u(col) != 0: return None
        m = self.td_name(self.u(col + 12))
        return (demangle(m), self.u(col + 4)) if m else None

    def code_ptr(self, p):
        """True when the dword at p is a relocated pointer into code."""
        return self.in_exec(self.rel.get(p))

    def stored_starts(self):
        """Addresses that code stores as an immediate into memory (mov dword ptr [..], imm32) and that start a run of
        code pointers: the vtable stores of constructors and destructors."""
        if self._stored is not None: return self._stored
        out = set()
        for v, sites in self.refs.items():
            if not self.code_ptr(v): continue
            for s in sites:
                if not self.in_exec(s): continue
                for back in (2, 3, 4, 6, 7):
                    o = s - back - self.B
                    if self.img[o] != 0xC7: continue
                    ins = next(_md.disasm(self.img[o:o + back + 4], s - back), None)
                    if ins and ins.size == back + 4 and ins.mnemonic == "mov" and ins.op_str.startswith("dword ptr [") \
                            and ins.op_str.endswith(f", {v:#x}"):
                        out.add(v); break
                if v in out: break
        self._stored = out
        return out

    def thunk(self, e):
        """(target, kind, adjustment) when e is an adjustor or vtordisp thunk, else None (cached)."""
        if e in self._thunk: return self._thunk[e]
        r = None
        o = e - self.B
        if self.in_exec(e) and (self.img[o:o + 3] == b"\x2b\x49\xfc" or
                                self.img[o:o + 2] in (b"\x83\xe9", b"\x81\xe9", b"\x83\xc1", b"\x81\xc1")):
            ins = list(_md.disasm(self.img[o:o + 24], e))[:3]
            k = next((i for i, x in enumerate(ins) if x.mnemonic == "jmp"), None)
            if k is not None and re.fullmatch(r"0x[0-9a-f]+", ins[k].op_str):
                pre = ins[:k]; tgt = int(ins[k].op_str, 16)
                if len(pre) == 1 and pre[0].mnemonic in ("sub", "add") and re.fullmatch(r"ecx, (0x[0-9a-f]+|\d+)", pre[0].op_str):
                    adj = int(pre[0].op_str.split(", ")[1], 0) * (1 if pre[0].mnemonic == "sub" else -1)
                    r = (tgt, "adjustor", adj)
                elif pre and pre[0].mnemonic == "sub" and pre[0].op_str == "ecx, dword ptr [ecx - 4]" and (
                        len(pre) == 1 or (len(pre) == 2 and pre[1].mnemonic == "sub"
                                          and re.fullmatch(r"ecx, (0x[0-9a-f]+|\d+)", pre[1].op_str))):
                    r = (tgt, "vtordisp", int(pre[1].op_str.split(", ")[1], 0) if len(pre) == 2 else 0)
        self._thunk[e] = r
        return r

    # ---- RTTI ----------------------------------------------------------------------------------------------------------
    def _rtti(self):
        self.vtables = []                               # (start, class, offset, [entries])
        self.bases = {}                                 # class -> set of base classes (itself included)
        self.slot_of = collections.defaultdict(list)    # entry address -> [(class, offset, slot, table)]
        self.vt_slot_sites = set()                      # data addresses that are RTTI vtable slots
        cols = sorted((p, c) for p in self.rel if self.in_data(p) for c in [self.col_at(p)] if c)
        starts = {p + 4 for p, _ in cols}
        stored = None
        for p, (cls, off) in cols:
            col = self.rel[p]
            if cls not in self.bases:
                bs = {cls}
                chd = self.u(col + 16)
                n, bca = (self.u(chd + 8), self.u(chd + 12)) if chd else (None, None)
                if n and n < 400 and bca:
                    for i in range(n):
                        bcd = self.u(bca + 4 * i); m = self.td_name(self.u(bcd)) if bcd else None
                        if m: bs.add(demangle(m))
                self.bases[cls] = bs
            vt = p + 4; ents = []; q = vt
            while self.code_ptr(q) and (q == vt or q not in starts):
                if q != vt:
                    if stored is None: stored = self.stored_starts()
                    if q in stored: break           # an adjacent table without RTTI begins here
                ents.append(self.rel[q]); q += 4
            self.vtables.append((vt, cls, off, ents))
            for k, f in enumerate(ents):
                self.slot_of[f].append((cls, off, k, vt)); self.vt_slot_sites.add(vt + 4 * k)
        self.rtti_classes = set(self.bases)
        self.thunks_to = collections.defaultdict(set)   # target -> thunk addresses (in vtables or data runs)
        for v in list(self.refs):
            if self.in_exec(v) and any(not self.in_exec(s) for s in self.refs[v]):
                t = self.thunk(v)
                if t: self.thunks_to[t[0]].add(v)

    # ---- contexts ------------------------------------------------------------------------------------------------------
    def _classify_data_ref(self, h):
        """Context of a relocated data pointer at h that is not an RTTI vtable slot."""
        try:
            if self.td_name(self.u(h - 0x14)): return ("CT", {"at": h, "catchable_type": h - 0x18,
                                                               "type": demangle(self.td_name(self.u(h - 0x14)))})
        except Exception:
            pass
        stored = self.stored_starts(); st = h
        while st not in stored and self.code_ptr(st - 4) and not self.col_at(st - 4) and st - 4 not in self.vt_slot_sites:
            st -= 4
        if st in stored and not self.col_at(st - 4):
            return ("RL", {"at": h, "table": st, "slot": (h - st) // 4})
        return ("DO", {"at": h, "run_start": st, "slot": (h - st) // 4})

    def contexts(self, X):
        out = []
        for c, o, k, vt in self.slot_of.get(X, ()):
            out.append(("VT", {"class": c, "offset": o, "slot": k, "table": vt}))
        for T in sorted(self.thunks_to.get(X, ())):
            tk = self.thunk(T)
            for c, o, k, vt in self.slot_of.get(T, ()):
                out.append(("TH", {"class": c, "offset": o, "slot": k, "table": vt, "thunk": T, "thunk_kind": tk[1],
                                   "adjust": tk[2]}))
        for v in [X] + sorted(self.thunks_to.get(X, ())):
            for h in self.refs.get(v, ()):
                if self.in_exec(h) or h in self.vt_slot_sites: continue
                kind, d = self._classify_data_ref(h)
                if v != X: d["via_thunk"] = v
                out.append((kind, d))
        return out

    def relation(self, S, C):
        if not S or _STANDIN.search(S) or _STANDIN.search(C): return "not comparable"
        if _normc(S) == _normc(C): return "own"
        if any(_normc(S) == _normc(b) for b in self.bases.get(C, ())): return "derived"
        sb = next((v for k, v in self.bases.items() if _normc(k) == _normc(S)), set())
        if any(_normc(C) == _normc(b) for b in sb): return "base"
        return "unrelated"

    def scope_has_rtti(self, S):
        return bool(S) and not _STANDIN.search(S) and any(_normc(S) == _normc(c) for c in self.rtti_classes)

    def verdict(self, X, scope, ctxs=None):
        """(verdict, [(strength, code, text, context)]) for the name scope::... at X (context: the binding or table
        dict the finding rests on; for SLOTS {'class', 'offset', 'slots'})."""
        ctxs = self.contexts(X) if ctxs is None else ctxs
        F = []
        own = collections.defaultdict(set)              # table offset -> slots of S's own direct bindings
        own_k = set(); derived = []; undecided = False
        for kind, d in ctxs:
            if kind not in ("VT", "TH"): continue
            rel = self.relation(scope, d["class"])
            where = f"{kind} {d['class']}+{d['offset']:#x} slot {d['slot']}" + (f" via {d['thunk_kind']} thunk {d['thunk']:#x}" if kind == "TH" else "")
            if rel == "own":
                own_k.add(d["slot"])
                if kind == "VT": own[d["offset"]].add(d["slot"])
            elif rel == "derived": derived.append((kind, d, where))
            elif rel == "base": F.append(("PROOF", "BASE", f"bound in a base class's vtable: {where}", d))
            elif rel == "unrelated": F.append(("PROOF", "UNREL", f"bound in an unrelated class's vtable: {where}", d))
            else: undecided = True; F.append(("UNDECIDED", "NCMP", f"class not comparable: {where}", d))
        for o, ks in own.items():
            if len(ks) > 1: F.append(("PROOF", "SLOTS", f"slots {sorted(ks)} of one table of {scope} (+{o:#x})",
                                      {"class": scope, "offset": o, "slots": sorted(ks)}))
        for kind, d, where in derived:
            if own_k and d["slot"] not in own_k:
                F.append(("PROOF", "DSLOT", f"derived-class binding at a slot {scope}'s own tables do not give it: {where}", d))
        if derived and not own_k:
            F.append(("SIGNAL", "DONLY", f"bound only in derived classes' vtables ({len(derived)}), not in {scope}'s own", None))
        rtti_scope = self.scope_has_rtti(scope)
        for kind, d in ctxs:
            if kind == "RL":
                txt = f"entry {d['slot']} of code-stored table {d['table']:#x} without RTTI" + (f" (via thunk {d['via_thunk']:#x})" if "via_thunk" in d else "")
                F.append(("PROOF", "RL", txt, d) if rtti_scope else ("SIGNAL", "RLn", txt + f"; {scope or '(global)'} has no RTTI, the table may be its own", d))
            elif kind == "CT":
                if self.relation(scope, d["type"]) not in ("own", "not comparable"):
                    F.append(("SIGNAL", "CT", f"copy function of the CatchableType of {d['type']}", d))
            elif kind == "DO":
                F.append(("SIGNAL", "DO", f"data pointer at {d['at']:#x} (run start {d['run_start']:#x})", d))
        v = "FOLD_PROOF" if any(f[0] == "PROOF" for f in F) else "UNDECIDED" if undecided else "CONSISTENT"
        return v, F
