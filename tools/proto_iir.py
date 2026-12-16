"""Decode protobuf-wrapped PassBlob classes (IIRs whose read/write are the generic proto pair
0x15563f0 / 0x11d1ec0) with the schemas recovered from the exe.

Body after the 16-byte PassBlob header: u8 flag, u32 BE length, protobuf message bytes.
Class -> message type is matched by name (e.g. JournalUpdateIIR -> JournalUpdateIIRProto,
NPCMapIndicatorIIR -> ProtoNPCMapIndicatorIIR).
Run with the project venv:  proto_iir.py <timeline.jsonl> [Class ...] [--max N]
"""
import os, sys, json, struct, re
import pefile
from google.protobuf import descriptor_pb2 as d2, descriptor_pool, message_factory, text_format

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
idx = json.load(open(os.path.join(PROJ, "protocol", "protos_index.json")))
img = pefile.PE(os.path.join(PROJ, "TheSecretWorldDX11.exe"), fast_load=True).get_memory_mapped_image()
B = 0x400000
fdps = {n: d2.FileDescriptorProto.FromString(bytes(img[int(v["blob"], 16) - B:int(v["blob"], 16) - B + v["size"]]))
        for n, v in idx.items()}
pool = descriptor_pool.DescriptorPool()
done = set()
def add(n):
    if n in done: return
    for d in fdps[n].dependency: add(d)
    pool.Add(fdps[n]); done.add(n)
for n in fdps: add(n)
msgs = {}
for n in fdps:
    for m in fdps[n].message_type:
        msgs[m.name] = pool.FindMessageTypeByName(m.name)

def norm(s):
    return re.sub(r"^Proto|Proto$|IIR(Proto)?$|_[ct]$", "", s).replace("IIR", "").lower()
def msg_for(cls):
    c = norm(cls)
    for name, desc in msgs.items():
        if norm(name) == c:
            return desc
    return None

want = [a for a in sys.argv[2:] if not a.startswith("--") and not a.isdigit()]
MAX = int(sys.argv[sys.argv.index("--max") + 1]) if "--max" in sys.argv else 2
counts = {}
for line in open(sys.argv[1]):
    e = json.loads(line)
    m = re.match(r"PassBlob (\S+) ", e["desc"])
    if not m: continue
    cls = m.group(1)
    if want and cls not in want: continue
    desc = msg_for(cls)
    if desc is None: continue
    counts[cls] = counts.get(cls, 0) + 1
    if counts[cls] > MAX: continue
    a = bytes.fromhex(e["args"]); body = a[16:]
    flag = body[0]; ln = struct.unpack_from(">I", body, 1)[0]
    raw = body[5:5 + ln]
    msg = message_factory.GetMessageClass(desc)()
    try:
        msg.ParseFromString(raw)
        ok = "OK" if msg.ByteSize() == len(raw) else f"PARTIAL ({msg.ByteSize()}/{len(raw)})"
    except Exception as ex:
        ok = f"FAILED {ex}"
    print(f"--- {e['t']:.1f}s {cls} -> {desc.full_name}  flag={flag} len={ln}/{len(body) - 5} parse={ok}")
    print("    " + text_format.MessageToString(msg, as_one_line=True)[:600])
print("decoded counts:", counts)
