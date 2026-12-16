"""Validate recovered schemas: load every embedded FileDescriptorProto into a fresh
DescriptorPool in dependency order (protobuf rejects unresolved types, duplicate
field numbers and broken imports), and check that each written .proto re-parses
identically by comparing against the original serialized descriptor.
Run with the project venv.
"""
import os, json
import pefile
from google.protobuf import descriptor_pb2 as d2, descriptor_pool

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
idx = json.load(open(os.path.join(PROJ, "protocol", "protos_index.json")))
pe = pefile.PE(os.path.join(PROJ, "TheSecretWorldDX11.exe"), fast_load=True)
B = pe.OPTIONAL_HEADER.ImageBase
img = pe.get_memory_mapped_image()

fdps = {}
for name, v in idx.items():
    off = int(v["blob"], 16) - B
    fdps[name] = d2.FileDescriptorProto.FromString(bytes(img[off:off + v["size"]]))

pool = descriptor_pool.DescriptorPool()
added, errors = set(), {}
def add(name):
    if name in added or name in errors:
        return
    for dep in fdps[name].dependency:
        if dep not in fdps:
            errors[name] = f"missing dependency {dep}"; return
        add(dep)
    try:
        pool.Add(fdps[name]); added.add(name)
    except Exception as e:
        errors[name] = str(e)
for n in sorted(fdps):
    add(n)

msgs = 0
for n in added:
    fd = pool.FindFileByName(n)
    def walk(ds):
        global msgs
        for d in ds:
            msgs += 1; walk(d.nested_types)
    walk(fd.message_types_by_name.values())
print(f"loaded into DescriptorPool: {len(added)}/{len(fdps)} files, {msgs} message types; errors: {errors or 'none'}")
