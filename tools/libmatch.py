"""Library byte matcher (READ_ONLY): find the code of compiled library objects in TheSecretWorldDX11.exe.

  tools\\.venv\\Scripts\\python.exe -I tools\\libmatch.py --out <result.json> LIB_OR_OBJ [...]

For every code section of every COFF object (in .lib archives or loose .obj files; standard and /bigobj formats; import
and LTCG-IL members are skipped and counted), the section's raw bytes are the pattern; the bytes a relocation patches
at link time (DIR32, DIR32NB, REL32, SECREL: 4 bytes; SECTION: 2 bytes) are masked out. The pattern is searched in the
exe's .text: an anchor (the pattern's longest unmasked run) is located with a byte search, every hit is verified
against the whole masked pattern.

Per section the result is: unique (exactly one place), multiple (several places: not attributable), absent, or skipped
(too short: anchor below 6 bytes or pattern below 8 bytes; or more than 2,000 anchor hits). Sections whose masked
patterns are identical but whose symbols differ are grouped first and reported as one "identical code" group (the
linker's /OPT:ICF may fold them into one copy, so a unique place cannot tell them apart).

Consistency check (second pass): for unique matches, each relocation's target in the exe is read back (REL32: site + 4
+ displacement; DIR32: the absolute value; minus the addend the object stores at the site) and collected per target
symbol name (each match's targets are also written to the result, for incoming confirmation). A symbol whose
collected targets disagree is a conflict and is listed; the result records, per match, how many of its relocation targets agree with the
majority target of their symbol and how many disagree.

The output holds library symbol names, exe addresses and counts; no game data. Nothing is written except --out.
"""
import os, sys, json, struct, hashlib, argparse, collections, time

EXE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "TheSecretWorldDX11.exe")
LOCKED_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
BIGOBJ_CLSID = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")
REL_MASK = {0x06: 4, 0x07: 4, 0x14: 4, 0x0B: 4, 0x0A: 2}      # i386 DIR32, DIR32NB, REL32, SECREL, SECTION
MIN_ANCHOR, MIN_LEN, MAX_HITS = 6, 8, 2000


def ar_members(data):
    """Yield (member name, bytes) of a COFF archive (.lib); the linker members and the longnames member are skipped."""
    if data[:8] != b"!<arch>\n": raise ValueError("not an archive")
    o, longnames = 8, b""
    while o + 60 <= len(data):
        h = data[o:o + 60]; size = int(h[48:58].decode().strip()); name = h[:16].decode("latin-1").rstrip()
        body = data[o + 60:o + 60 + size]
        if name == "//": longnames = body
        elif name != "/":
            if name.startswith("/") and name[1:].isdigit():
                k = int(name[1:]); name = longnames[k:longnames.index(b"\0", k) if b"\0" in longnames[k:] else len(longnames)].decode("latin-1").rstrip("/\n")
            yield name.rstrip("/"), body
        o += 60 + size + (size & 1)


def coff_sections(obj, oname=""):
    """Return (kind, [code sections]) for one object. A code section = dict(name, data, relocs[(off, sym, type)],
    syms[(off, name, storage)]) with symbol names resolved."""
    if obj[:4] == b"\0\0\xff\xff":
        ver = struct.unpack_from("<H", obj, 4)[0]
        if ver >= 2 and obj[12:28] == BIGOBJ_CLSID:
            mach, = struct.unpack_from("<H", obj, 6)
            nsec, psym, nsym = struct.unpack_from("<III", obj, 44); hdr, symsz, secfmt = 56, 20, "<I"
        else:
            return ("import or IL object", [])
    else:
        mach, nsec, _, psym, nsym, opt, _ = struct.unpack_from("<HHIIIHH", obj, 0); hdr, symsz, secfmt = 20 + opt, 18, "<h"
    if mach != 0x14C: return ("not i386", [])
    strtab = obj[psym + nsym * symsz:]
    def nm(raw):
        if raw[:4] == b"\0\0\0\0":
            k = struct.unpack_from("<I", raw, 4)[0]; return strtab[k:strtab.index(b"\0", k)].decode("latin-1")
        return raw.rstrip(b"\0").decode("latin-1")
    syms, i = [], 0
    while i < nsym:
        s = obj[psym + i * symsz:psym + (i + 1) * symsz]
        name = nm(s[:8]); val, = struct.unpack_from("<I", s, 8)
        if symsz == 20: sec, = struct.unpack_from("<i", s, 12); typ, stor, naux = struct.unpack_from("<HBB", s, 16)
        else: sec, = struct.unpack_from("<h", s, 12); typ, stor, naux = struct.unpack_from("<HBB", s, 14)
        syms.append((name, val, sec, typ, stor, naux))
        for _ in range(naux): syms.append(None)
        i += 1 + naux
    out = []
    for k in range(nsec):
        sh = obj[hdr + 40 * k:hdr + 40 * (k + 1)]
        sname = nm(sh[:8]) if sh[0] != 0x2F else strtab[int(sh[1:8].rstrip(b"\0"))::].split(b"\0")[0].decode("latin-1")
        _, _, rsize, praw, preloc, _, nrel, _, ch = struct.unpack_from("<IIIIIIHHI", sh, 8)
        if not (ch & 0x20) or rsize == 0 or praw == 0: continue
        if ch & 0x01000000 and nrel == 0xFFFF: nrel = struct.unpack_from("<I", obj, preloc)[0]; preloc += 10
        relocs = []
        for r in range(nrel):
            off, si, typ = struct.unpack_from("<IIH", obj, preloc + 10 * r)
            ts = syms[si] if si < len(syms) else None
            tgt = (f"{oname}:{ts[0]}" if ts[4] == 3 else ts[0]) if ts else f"#{si}"     # statics are local to their object
            relocs.append((off, tgt, typ))
        fsyms = sorted((s[1], s[0], s[4]) for s in syms
                       if s and s[2] == k + 1 and s[4] in (2, 3) and not (s[4] == 3 and s[5] and s[1] == 0 and s[0].startswith(".")))
        out.append({"name": sname, "data": obj[praw:praw + rsize], "relocs": relocs, "syms": fsyms})
    return ("coff", out)


def masked(sec):
    data = bytearray(sec["data"]); mask = bytearray(b"\1" * len(data))
    for off, _, typ in sec["relocs"]:
        n = REL_MASK.get(typ, 4)
        for j in range(off, min(off + n, len(data))): data[j] = 0; mask[j] = 0
    return bytes(data), bytes(mask)


def anchor(mask):
    best, cur, start, bs = 0, 0, 0, 0
    for i, m in enumerate(mask + b"\0"):
        if m: cur += 1
        else:
            if cur > best: best, bs = cur, i - cur
            cur = 0
    return bs, best


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); ap.add_argument("inputs", nargs="+")
    a = ap.parse_args()
    import pefile
    exe = open(EXE, "rb").read()
    if hashlib.sha256(exe).hexdigest() != LOCKED_SHA256: raise SystemExit("[SCHEMA_MISMATCH] exe hash")
    pe = pefile.PE(data=exe, fast_load=True); base = pe.OPTIONAL_HEADER.ImageBase
    t = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    text = exe[t.PointerToRawData:t.PointerToRawData + t.SizeOfRawData]; tva = base + t.VirtualAddress
    t0 = time.time()
    # ---- collect patterns, grouped by identical masked bytes ----
    groups = collections.OrderedDict(); skipped = collections.Counter(); nsec = 0
    for path in a.inputs:
        data = open(path, "rb").read()
        members = ar_members(data) if data[:8] == b"!<arch>\n" else [(os.path.basename(path), data)]
        for mname, obj in members:
            kind, secs = coff_sections(obj, mname)
            if kind != "coff": skipped[kind] += 1; continue
            for s in secs:
                nsec += 1
                d, m = masked(s)
                key = hashlib.sha1(d + m).digest()
                g = groups.setdefault(key, {"data": d, "mask": m, "members": []})
                g["members"].append({"lib": os.path.basename(path), "obj": mname, "section": s["name"],
                                     "symbols": [(o, n) for o, n, _ in s["syms"]], "_relocs": s["relocs"], "_orig": s["data"],
                                     "_qnames": {f"{mname}:{n}" if st == 3 else n for _, n, st in s["syms"]}})
    print(f"code sections {nsec:,}; distinct patterns {len(groups):,}; skipped members {dict(skipped)}", flush=True)
    # ---- search ----
    res = collections.Counter(); matches = []
    for g in groups.values():
        d, m = g["data"], g["mask"]
        g["names"] = sorted({n for mem in g["members"] for _, n in mem["symbols"]})
        st, ln = anchor(m)
        if ln < MIN_ANCHOR or len(d) < MIN_LEN: g["status"] = "skipped: too short"; res[g["status"]] += 1; continue
        anc = d[st:st + ln]; hits, o, over = [], 0, False
        while True:
            o = text.find(anc, o)
            if o == -1: break
            p = o - st
            if p >= 0 and p + len(d) <= len(text):
                seg = text[p:p + len(d)]
                if all((x == y) or not k for x, y, k in zip(seg, d, m)): hits.append(p)
            o += 1
            if len(hits) > MAX_HITS: over = True; break
        if over: g["status"] = "skipped: too many hits"
        elif not hits: g["status"] = "absent"
        elif len(hits) > 1: g["status"] = "multiple"; g["places"] = len(hits)
        else:
            g["status"] = "unique"; g["va"] = tva + hits[0]; matches.append(g)
        res[g["status"]] += 1
    print(f"search done in {time.time() - t0:.0f} s: {dict(res)}", flush=True)
    # ---- relocation consistency over unique matches ----
    def targets(va, mem):
        out, p = [], va - tva
        for off, sym, typ in mem["_relocs"]:
            if sym.split(":")[-1].startswith(("$", ".", "#")): continue      # section symbols and compiler labels
            add = struct.unpack_from("<i", mem["_orig"], off)[0]             # the object stores the addend at the site
            if typ == 0x14: v = (va + off + 4 + struct.unpack_from("<i", text, p + off)[0] - add) & 0xFFFFFFFF
            elif typ == 0x06: v = (struct.unpack_from("<I", text, p + off)[0] - add) & 0xFFFFFFFF
            else: continue
            out.append((sym, v))
        return out
    ident = lambda mem: tuple(n for _, n in mem["symbols"])
    single = [g for g in matches if len({ident(x) for x in g["members"]}) == 1]
    seen = collections.defaultdict(collections.Counter)
    for g in single:                                   # majority targets from matches with one identity only
        for sym, v in targets(g["va"], g["members"][0]): seen[sym][v] += 1
    major = {s: c.most_common(1)[0][0] for s, c in seen.items()}
    conflicts = {s: {hex(v): n for v, n in c.items()} for s, c in seen.items() if len(c) > 1}
    idres = collections.Counter()
    for g in matches:
        for mem in g["members"]:
            ok = bad = unk = 0
            for sym, v in targets(g["va"], mem):
                if sym not in major: unk += 1
                elif v == major[sym]: ok += 1
                else: bad += 1
            mem["reloc_agree"], mem["reloc_disagree"], mem["reloc_unknown"] = ok, bad, unk
            mem["targets"] = [[sym, f"{v:#x}"] for sym, v in targets(g["va"], mem)]   # where its references land
        ids = {ident(x) for x in g["members"]}
        if len(ids) == 1:
            g["identity"] = "single"; g["resolved"] = list(next(iter(ids)))
        else:
            good = {ident(x) for x in g["members"] if x["reloc_disagree"] == 0 and x["reloc_agree"] > 0}
            if len(good) == 1: g["identity"] = "resolved by relocations"; g["resolved"] = list(next(iter(good)))
            else: g["identity"] = "ambiguous identical code"; g["resolved"] = None
        idres[g["identity"]] += 1
    # absent sections: is any of their symbols called or referenced by an identified match? If so the absence is a
    # genuine mismatch (the caller is in the exe, so the callee must be too); otherwise the linker may have dropped it
    called = set()
    for g in matches:
        if not g.get("resolved"): continue
        for mem in g["members"]:
            if [n for _, n in mem["symbols"]] == list(g["resolved"]): called |= {t for _, t, _ in mem["_relocs"]}
    absent_kind = collections.Counter()
    for g in groups.values():
        if g["status"] != "absent": continue
        g["absent_kind"] = "referenced by an identified match" if any(m["_qnames"] & called for m in g["members"]) else "no identified caller"
        absent_kind[g["absent_kind"]] += 1
    for g in groups.values():
        for mem in g["members"]: mem.pop("_relocs", None); mem.pop("_orig", None); mem.pop("_qnames", None)
    out = {"artifact_type": "library_byte_match", "script": "tools/libmatch.py", "run_mode": "READ_ONLY",
           "program": "TheSecretWorldDX11.exe", "sha256": LOCKED_SHA256, "inputs": [os.path.basename(p) for p in a.inputs],
           "input_sha256": {os.path.basename(p): hashlib.sha256(open(p, "rb").read()).hexdigest() for p in a.inputs},
           "rules": {"min_anchor": MIN_ANCHOR, "min_len": MIN_LEN, "max_hits": MAX_HITS, "masked_reloc_types": sorted(REL_MASK)},
           "code_sections": nsec, "distinct_patterns": len(groups), "skipped_members": dict(skipped), "results": dict(res),
           "unique_by_identity": dict(idres), "absent_by_kind": dict(absent_kind), "symbol_target_conflicts": conflicts,
           "patterns": [{"status": g["status"], "va": hex(g["va"]) if "va" in g else None, "places": g.get("places"),
                         "length": len(g["data"]), "masked_bytes": g["mask"].count(0), "names": g["names"],
                         "identity": g.get("identity"), "resolved": g.get("resolved"), "absent_kind": g.get("absent_kind"),
                         "members": g["members"]}
                        for g in groups.values()]}
    json.dump(out, open(a.out, "w", encoding="utf-8"), indent=0)
    print(f"unique by identity: {dict(idres)}; absent: {dict(absent_kind)}; symbols with conflicting targets: {len(conflicts)}; wrote {a.out}")


if __name__ == "__main__":
    main()
