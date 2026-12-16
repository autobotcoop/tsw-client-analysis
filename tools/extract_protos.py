"""Recover .proto schemas from serialized FileDescriptorProtos embedded in the exe.

protobuf 2.x generated code registers each file with
    DescriptorPool::InternalAddGeneratedFile(const void* data, int size)
compiled as `push <size>; push <data>; call ...` (either order checked).
For every blob that starts like a FileDescriptorProto (0x0A len "<name>.proto")
and is referenced from code, the size is read from the adjacent push, the blob
is parsed with the official protobuf library, and a .proto file is written.

Run with the project venv:  tools\\.venv\\Scripts\\python.exe tools\\extract_protos.py
Outputs: protocol/proto/*.proto, protocol/protos_index.json
"""
import os, re, json
import pefile
from google.protobuf import descriptor_pb2 as d2

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXE = os.path.join(PROJ, "TheSecretWorldDX11.exe")
OUT = os.path.join(PROJ, "protocol", "proto")
os.makedirs(OUT, exist_ok=True)

pe = pefile.PE(EXE, fast_load=True)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()
text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize

def push_imm_near(o):
    """Look for `push imm32` (68) or `push imm8` (6a) right before/after a push at offset o."""
    cands = []
    for p in (o - 5, o + 5):
        if 0 <= p and img[p] == 0x68:
            cands.append(int.from_bytes(img[p+1:p+5], "little"))
    for p in (o - 2,):
        if img[p] == 0x6A:
            cands.append(img[p+1])
    return [c for c in cands if 8 <= c <= 1_000_000]

found = {}
for m in re.finditer(rb"\x0a[\x02-\x7f][A-Za-z0-9_/]+\.proto", img):
    off = m.start()
    va = B + off
    k = va.to_bytes(4, "little")
    r = img.find(k, t0, t1)
    while r != -1:
        if img[r-1] == 0x68:  # push <data>
            for size in push_imm_near(r - 1):
                try:
                    fdp = d2.FileDescriptorProto.FromString(bytes(img[off:off + size]))
                except Exception:
                    continue
                if fdp.name and fdp.name.endswith(".proto") and (fdp.message_type or fdp.enum_type or fdp.service):
                    found.setdefault(fdp.name, (va, size, fdp, B + r - 1))
                    break
        r = img.find(k, r + 1, t1)

# ---------------- .proto printer (proto2 syntax) -----------------------------
TYPE = {v: k[5:].lower() for k, v in d2.FieldDescriptorProto.Type.items()}
LABEL = {1: "optional", 2: "required", 3: "repeated"}

def tname(f):
    if f.type in (d2.FieldDescriptorProto.TYPE_MESSAGE, d2.FieldDescriptorProto.TYPE_ENUM):
        return f.type_name.lstrip(".") if f.type_name.startswith(".") else f.type_name
    return TYPE[f.type]

def fmt_enum(e, ind):
    s = [f"{ind}enum {e.name} {{"]
    for v in e.value:
        s.append(f"{ind}  {v.name} = {v.number};")
    s.append(f"{ind}}}")
    return s

def fmt_msg(msg, ind=""):
    s = [f"{ind}message {msg.name} {{"]
    for e in msg.enum_type:
        s += fmt_enum(e, ind + "  ")
    for n in msg.nested_type:
        s += fmt_msg(n, ind + "  ")
    for f in msg.field:
        opts = []
        if f.HasField("default_value"):
            dv = f.default_value
            if f.type == d2.FieldDescriptorProto.TYPE_STRING:
                dv = '"' + dv.replace("\\", "\\\\").replace('"', '\\"') + '"'
            opts.append(f"default = {dv}")
        if f.options.HasField("packed"):
            opts.append(f"packed = {'true' if f.options.packed else 'false'}")
        if f.options.HasField("deprecated") and f.options.deprecated:
            opts.append("deprecated = true")
        o = f" [{', '.join(opts)}]" if opts else ""
        s.append(f"{ind}  {LABEL.get(f.label, 'optional')} {tname(f)} {f.name} = {f.number}{o};")
    for r in msg.extension_range:
        s.append(f"{ind}  extensions {r.start} to {r.end - 1 if r.end < 536870912 else 'max'};")
    for x in msg.extension:
        s.append(f"{ind}  extend {x.extendee.lstrip('.')} {{ {LABEL.get(x.label,'optional')} {tname(x)} {x.name} = {x.number}; }}")
    s.append(f"{ind}}}")
    return s

index = {}
for name, (va, size, fdp, site) in sorted(found.items()):
    if name.startswith("google/protobuf/"):
        continue  # protobuf's own descriptor.proto (library)
    lines = [f"// Recovered from TheSecretWorldDX11.exe: serialized FileDescriptorProto at {va:#x} "
             f"({size} bytes), registered at {site:#x}.",
             "// Field names, numbers, types and labels are exact; comments and formatting are not original.",
             'syntax = "proto2";', ""]
    if fdp.package:
        lines += [f"package {fdp.package};", ""]
    for dep in fdp.dependency:
        lines.append(f'import "{dep}";')
    if fdp.dependency:
        lines.append("")
    if fdp.options.HasField("optimize_for"):
        lines += [f"option optimize_for = {d2.FileOptions.OptimizeMode.Name(fdp.options.optimize_for)};", ""]
    for e in fdp.enum_type:
        lines += fmt_enum(e, "") + [""]
    for m in fdp.message_type:
        lines += fmt_msg(m) + [""]
    for svc in fdp.service:
        lines.append(f"service {svc.name} {{")
        for mt in svc.method:
            lines.append(f"  rpc {mt.name} ({mt.input_type.lstrip('.')}) returns ({mt.output_type.lstrip('.')});")
        lines += ["}", ""]
    for x in fdp.extension:
        lines.append(f"extend {x.extendee.lstrip('.')} {{ {LABEL.get(x.label,'optional')} {tname(x)} {x.name} = {x.number}; }}")
    path = os.path.join(OUT, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w", encoding="utf-8", newline="\n").write("\n".join(lines).rstrip() + "\n")

    def count(ms):
        return sum(1 + count(m.nested_type) for m in ms)
    index[name] = {"blob": hex(va), "size": size, "registered_at": hex(site), "package": fdp.package,
                   "dependencies": list(fdp.dependency),
                   "messages": [m.name for m in fdp.message_type], "enums": [e.name for e in fdp.enum_type],
                   "message_count_incl_nested": count(fdp.message_type),
                   "field_count": sum(len(m.field) for m in fdp.message_type),
                   "services": [s.name for s in fdp.service]}

json.dump(index, open(os.path.join(PROJ, "protocol", "protos_index.json"), "w"), indent=1)
print(f"recovered {len(index)} .proto files, "
      f"{sum(v['message_count_incl_nested'] for v in index.values())} messages, "
      f"{sum(v['field_count'] for v in index.values())} top-level fields, "
      f"{sum(len(v['services']) for v in index.values())} services")
for n, v in sorted(index.items()):
    print(f"  {n:34} msgs={v['message_count_incl_nested']:3} pkg={v['package'] or '-':10} deps={v['dependencies']}")
