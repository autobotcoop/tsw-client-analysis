"""Protobuf message layouts from the game's own reflection setup (READ_ONLY; writes protocol/proto/LAYOUTS.md).

    tools\\.venv\\Scripts\\python.exe -I tools\\pb_layouts.py [--no-compiled-check]

Every call of google::protobuf::internal::GeneratedMessageReflection::GeneratedMessageReflection (formally named in
Ghidra) receives, as pushed arguments: descriptor, default instance, the class's field-offsets array, the has-bits
offset, the unknown-fields offset, the extensions offset, pool, factory and sizeof(class). Its result is stored into the
class's reflection global. The class is the one whose formally named C::GetMetadata returns that reflection global and
the same descriptor global. Field names, numbers, types and labels come from the FileDescriptorProto embedded in the
exe (address and length in the header of each protocol/proto/*.proto); the offsets array is in descriptor field order.

Checks reported in the output: descriptor global == GetMetadata's; sizeof == the allocation size in the formally named
C::New; and (unless --no-compiled-check) the offsets array == the C_offsets_ array of our own build of the same
generated code (C:\\Tools\\libsrc\\build\\pbgen, see LIBRARY_MATCH.md). A failed check is reported, never corrected.
Needs the local exports used by tools/ghidra/sop_gates.py (decompile index, image)."""
import sys, os, re, glob, struct, argparse, collections, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "ghidra"))
import sop_gates as S
from google.protobuf import descriptor_pb2

CTOR_NAME = "google::protobuf::internal::GeneratedMessageReflection::GeneratedMessageReflection"
ALLOC = 0x882D10                      # allocation routine called by generated C::New (size, 8, 0)
OUT = os.path.join(HERE, "..", "protocol", "proto", "LAYOUTS.md")
PBGEN = r"C:\Tools\libsrc\build\pbgen"
ABS = re.compile(r"^dword ptr \[(0x[0-9a-f]+)\]$")
IMM = re.compile(r"-?0x[0-9a-f]+|-?\d+")


def last_write(ins, i, reg):
    """Value of reg just before ins[i] within 30 instructions: ('imm', v) | ('mem', addr) | ('call'|'reg'|'other', ..)."""
    for x in reversed(ins[max(0, i - 30):i]):
        ops = [o.strip() for o in x.op_str.split(",")]
        if x.mnemonic == "call" and reg in ("eax", "ecx", "edx"): return ("call", x.op_str)
        if len(ops) == 2 and ops[0] == reg:
            if x.mnemonic != "mov": return ("other", x.mnemonic)
            if IMM.fullmatch(ops[1]): return ("imm", int(ops[1], 0))
            m = ABS.match(ops[1])
            return ("mem", int(m.group(1), 16)) if m else ("reg", ops[1])
    return None


def ctor_args(ctx, f, site):
    """The 9 pushed arguments (first argument first) and the reflection global the result is stored to."""
    ins = S.instructions(ctx, f); i = next(j for j, x in enumerate(ins) if x.address == site)
    out, j = [], i - 1
    while j >= 0 and len(out) < 9:
        x = ins[j]
        if x.mnemonic == "push":
            o = x.op_str
            out.append(("imm", int(o, 0)) if IMM.fullmatch(o) else ("mem", int(ABS.match(o).group(1), 16)) if ABS.match(o)
                       else last_write(ins, j, o) or ("unknown", o))
        elif x.mnemonic in ("add", "sub") and x.op_str.startswith("esp"): return None, None
        j -= 1
    store = next((int(m.group(1), 16) for x in ins[i + 1:i + 6] if x.mnemonic == "mov"
                  for m in [re.fullmatch(r"dword ptr \[(0x[0-9a-f]+)\], eax", x.op_str)] if m), None)
    return out, store


def metadata_pair(ctx, f):
    """(descriptor global, reflection global) written to [out+0] / [out+4] by a GetMetadata."""
    regs, out = {}, {}
    for x in S.instructions(ctx, f):
        ops = [o.strip() for o in x.op_str.split(",")]
        if x.mnemonic != "mov" or len(ops) != 2: continue
        m = ABS.match(ops[1])
        if m: regs[ops[0]] = int(m.group(1), 16); continue
        m = re.fullmatch(r"dword ptr \[(e[a-d]x|e[sd]i)(?: \+ (4))?\]", ops[0])
        if m and ops[1] in regs: out[int(m.group(2) or 0)] = regs[ops[1]]
    return (out.get(0), out.get(4)) if len(out) == 2 else None


def new_alloc_size(ctx, f):
    ins = S.instructions(ctx, f)
    for k, x in enumerate(ins):
        if x.mnemonic == "call" and x.op_str == hex(ALLOC):
            p = [y for y in ins[max(0, k - 4):k] if y.mnemonic == "push"]
            return int(p[-1].op_str, 0) if p and IMM.fullmatch(p[-1].op_str) else None
    return None


def compiled_offsets():
    """C -> list of ints from the C_offsets_ arrays in our compiled objects."""
    res = {}
    for path in glob.glob(os.path.join(PBGEN, "**", "*.obj"), recursive=True):
        o = open(path, "rb").read()
        if o[:4] == b"\0\0\xff\xff": continue
        _, nsec, _, psym, nsym, opt, _ = struct.unpack_from("<HHIIIHH", o, 0); st = o[psym + nsym * 18:]
        i = 0
        while i < nsym:
            s = o[psym + i * 18:psym + (i + 1) * 18]
            nm = (st[struct.unpack_from("<I", s, 4)[0]:].split(b"\0")[0] if s[:4] == b"\0\0\0\0" else s[:8].rstrip(b"\0")).decode("latin-1")
            val, sec = struct.unpack_from("<I", s, 8)[0], struct.unpack_from("<h", s, 12)[0]
            m = re.match(r"\?(\w+?)_offsets_@", nm)
            if m and sec > 0:
                size, praw = struct.unpack_from("<II", o[20 + opt + 40 * (sec - 1):20 + opt + 40 * sec], 16)
                res.setdefault(m.group(1), list(struct.unpack_from(f"<{(size - val) // 4}i", o, praw + val)))
            i += 1 + s[17]
    return res


def descriptor_fields(img, B):
    """C++ class name -> [(field, number, type, label)] and -> source .proto file, from the embedded descriptors."""
    fields, files = {}, {}
    T, Lb = descriptor_pb2.FieldDescriptorProto.Type, descriptor_pb2.FieldDescriptorProto.Label
    for p in sorted(glob.glob(os.path.join(HERE, "..", "protocol", "proto", "*.proto"))):
        m = re.search(r"FileDescriptorProto at (0x[0-9a-f]+) \((\d+) bytes\)", open(p, encoding="utf-8").read())
        if not m: continue
        a, n = int(m.group(1), 16), int(m.group(2))
        fd = descriptor_pb2.FileDescriptorProto.FromString(bytes(img[a - B:a - B + n]))
        def walk(msgs, prefix):
            for mt in msgs:
                c = prefix + mt.name
                fields[c] = [(fl.name, fl.number, fl.type_name.lstrip(".") or T.Name(fl.type)[5:].lower(), Lb.Name(fl.label)[6:].lower())
                             for fl in mt.field]
                files[c] = os.path.basename(p)
                walk(mt.nested_type, c + "_")
        walk(fd.message_type, "")
    return fields, files


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--no-compiled-check", action="store_true"); a = ap.parse_args()
    ctx = S.context(); img, B = ctx["img"], ctx["B"]; names = S._formal_names(ctx)
    ctor = [f for f, n in names.items() if n == CTOR_NAME]
    if len(ctor) != 1: raise SystemExit(f"[UNRESOLVED] {CTOR_NAME}: {len(ctor)} formally named functions")
    meta = {n.rsplit("::", 1)[0]: p for f, n in names.items() if n.endswith("::GetMetadata") for p in [metadata_pair(ctx, f)] if p}
    by_refl = {r: c for c, (d, r) in meta.items()}
    news = {n.rsplit("::", 1)[0]: new_alloc_size(ctx, f) for f, n in names.items() if n.endswith("::New")}
    comp = None if a.no_compiled_check else compiled_offsets()
    fields, files = descriptor_fields(img, B)
    rows, skipped = [], collections.Counter()
    for site, kind in S.call_index(ctx).get(ctor[0], []):
        if kind != "call": continue
        f = S.containing(ctx, site); args, store = ctor_args(ctx, f, site)
        if not args or len(args) < 9 or args[2][0] != "imm": skipped[f"arguments not constant ({names.get(f, hex(f))})"] += 1; continue
        cls = by_refl.get(store)
        if cls not in fields: skipped["not a Funcom message with an embedded descriptor" if cls else "reflection global not returned by a named GetMetadata"] += 1; continue
        desc, _, offs, hasb, unk, ext, _, _, size = args
        n = len(fields[cls]); offsets = [struct.unpack_from("<i", img, offs[1] - B + 4 * k)[0] for k in range(n)]
        cc = None if comp is None or cls not in comp else (comp[cls] == offsets or (n == 0 and len(comp[cls]) == 1))
        rows.append(dict(cls=cls, file=files[cls], offsets=offsets, fields=fields[cls], hasb=hasb[1], unk=unk[1], ext=ext[1],
                         size=size[1], chk_desc=desc == ("mem", meta[cls][0]), chk_size=news.get(cls) == size[1], chk_comp=cc))
    rows.sort(key=lambda r: (r["file"], r["cls"]))
    ok = lambda k: sum(1 for r in rows if r[k] is True)
    L = ["# Protobuf message layouts (generated)", "",
         "Generated by `tools/pb_layouts.py` from the game's own reflection setup; do not edit by hand. For each generated",
         "message class: the byte offset of every field inside the C++ object (from the offsets array the game passes to",
         "`GeneratedMessageReflection`), the has-bits and unknown-fields offsets and `sizeof`. Field names, numbers, types and",
         "labels come from the descriptor embedded in the exe (the `.proto` files in this directory). On 32-bit MSVC a message",
         "object starts with its vtable pointer (+0x0); repeated fields are `RepeatedField` / `RepeatedPtrField` objects and",
         "string fields are pointers to `std::string` (the shared empty string until set).", "",
         f"Exe SHA-256 `{ctx['sha']}`; tool SHA-256 `{hashlib.sha256(open(__file__, 'rb').read()).hexdigest()}`.", "",
         f"Checks: {len(rows)} classes; descriptor global equals `GetMetadata`'s: {ok('chk_desc')}/{len(rows)}; `sizeof` equals the "
         f"allocation in `C::New`: {ok('chk_size')}/{len(rows)}; offsets equal our compiled build's `C_offsets_`: "
         + (f"{ok('chk_comp')}/{len(rows)}." if comp is not None else "not run (--no-compiled-check).")]
    if skipped: L.append("Not included: " + "; ".join(f"{k}: {v}" for k, v in sorted(skipped.items())) + ".")
    L.append("")
    for r in rows:
        flags = [k for k, v in (("descriptor", r["chk_desc"]), ("size", r["chk_size"]), ("compiled", r["chk_comp"])) if v is False]
        L += [f"## {r['cls']} ({r['file']})", "",
              f"sizeof 0x{r['size']:x}; has-bits +0x{r['hasb']:x}; unknown fields +0x{r['unk']:x}"
              + ("" if r["ext"] == -1 else f"; extensions +0x{r['ext']:x}") + (f"; **CHECK FAILED: {', '.join(flags)}**" if flags else ""), ""]
        if r["fields"]:
            L += ["| Offset | Field | No. | Type | Label |", "| ---: | :--- | ---: | :--- | :--- |"]
            L += [f"| +0x{o:x} | {fl[0]} | {fl[1]} | {fl[2]} | {fl[3]} |" for o, fl in zip(r["offsets"], r["fields"])]
        else:
            L.append("(no fields)")
        L.append("")
    open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(L))
    print(f"wrote {os.path.normpath(OUT)}: {len(rows)} classes, {sum(len(r['fields']) for r in rows)} fields; "
          f"checks desc {ok('chk_desc')}, size {ok('chk_size')}, compiled {ok('chk_comp')}; skipped {dict(skipped)}")


if __name__ == "__main__":
    main()
