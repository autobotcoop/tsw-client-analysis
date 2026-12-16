"""Parse QuestFullUpdateIIR PassBlobs (layout from the client's readers + capture data).

Readers: QuestFullUpdateIIR::ReadSubClass 0x737f30 -> Quest::Read 0x73c830 -> goals 0x73eb40/0x73fd30.
Primitives: u32/u64 BE, bool = 1 byte, str = u16 BE length + bytes, key = 4 x u32 (0x899f10).
Item-list record size (64 bytes) is inferred from the data: it matches every list count in the capture.
Goal classes: factory 0x73f350; their class-specific read (vtable slot 3) is the empty stub 0x11d1ec0.
Usage: python -I quest_iir.py <timeline.jsonl> [--raw]
"""
import os, sys, json, struct, re, html

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LDB = {}
p = os.path.join(PROJ, "protocol", "ldb", "ldb_en.tsv")
if os.path.exists(p):
    for line in open(p, encoding="utf-8"):
        c, i, t = line.rstrip("\n").split("\t", 2); LDB[(int(c), int(i))] = t

GOAL_TYPES = {2: "EscortCharacter", 5: "CreateItem", 7: "TargetItem", 8: "FindCharacter", 9: "LocateDistrict",
              10: "PutItemOnItem", 12: "DestroyCharacter", 19: "PutItemOnCharacter", 20: "GiveItemToCharacter",
              21: "TalkToCharacter", 22: "ExternalTrigger", 23: "GetItem", 24: "UseItem",
              25: "DestroyDestructible", 26: "InteractWithObject", 27: "SolveQuest"}

class R:
    def __init__(self, b, o=0): self.b, self.o = b, o
    def u32(self): v = struct.unpack_from(">I", self.b, self.o)[0]; self.o += 4; return v
    def f32(self): v = struct.unpack_from(">f", self.b, self.o)[0]; self.o += 4; return v
    def u64(self): v = struct.unpack_from(">Q", self.b, self.o)[0]; self.o += 8; return v
    def bool(self): v = self.b[self.o] != 0; self.o += 1; return v
    def str(self):
        n = struct.unpack_from(">H", self.b, self.o)[0]; self.o += 2
        s = self.b[self.o:self.o + n].decode("utf-8", "replace"); self.o += n; return s
    def key(self): v = self.b[self.o:self.o + 16].hex(); self.o += 16; return v

def text(s):
    m = re.search(r'id="(\d+)"\s+category="(\d+)"', html.unescape(s))
    if not m: return s[:60]
    t = LDB.get((int(m.group(2)), int(m.group(1))))
    return f'{m.group(2)}/{m.group(1)}' + (f' "{t}"' if t is not None else "")

def item(r):
    owner, tier = r.u32(), r.u32()
    ta, ia, ka = r.u32(), r.u32(), r.key()
    tb, ib, kb = r.u32(), r.u32(), r.key()
    x, y = r.u32(), r.u32()
    return {"tier": tier, "item": (ta, ia), "item2": (tb, ib), "x": x, "y": y}

def goal(r):
    ver, gtype = r.u32(), r.u32()
    assert ver == 1, f"goal version {ver} at {r.o}"
    head = [r.u32() for _ in range(7)]           # owner, tier, goal id, ...
    pairs = [(r.u32(), r.u32()) for _ in range(3)]
    six_raw = r.b[r.o:r.o + 24]; six = [r.u32() for _ in range(6)]
    flags = [r.bool() for _ in range(3)]
    s1, s2 = r.str(), r.str()
    tail = [r.u32() for _ in range(3)]
    floats = [round(struct.unpack_from(">f", six_raw, 4 * i)[0], 2) for i in range(6)]
    return {"type": GOAL_TYPES.get(gtype, gtype), "tier": head[1], "goal": head[2], "head": head,
            "pairs": pairs, "six": six, "six_as_float": floats, "flags": flags,
            "text": text(s1), "desc": text(s2), "tail": tail}

def parse(args):
    b = args
    r = R(b, 17)                                  # 16-byte PassBlob header + u8 flag
    iir_ver, owner = r.u32(), r.u32()
    assert iir_ver == 1
    qver = r.u32(); assert qver == 1
    head = [r.u32() for _ in range(8)]
    region = (r.u32(), r.u32()); superregion = (r.u32(), r.u32())
    a, b2, c64, d = r.u32(), r.u32(), r.u64(), r.u32()
    n1 = r.u32(); l1 = [item(r) for _ in range(n1)]
    n2 = r.u32(); l2 = [item(r) for _ in range(n2)]
    e, f64 = r.u32(), r.u64()
    n3 = r.u32(); l3 = [item(r) for _ in range(n3)]
    n4 = r.u32(); l4 = [item(r) for _ in range(n4)]
    ng = r.u32(); goals = [goal(r) for _ in range(ng)]
    end_flag = r.bool() if r.o < len(b) else None
    return {"head": head, "region": region, "superregion": superregion, "misc": (a, b2, c64, d, e, f64),
            "lists": (n1, n2, n3, n4), "items": l3 + l4, "goals": goals, "end_flag": end_flag,
            "consumed": r.o, "total": len(b)}

for line in open(sys.argv[1]):
    ev = json.loads(line)
    if "PassBlob QuestFullUpdateIIR" not in ev["desc"]:
        continue
    args = bytes.fromhex(ev["args"])
    try:
        q = parse(args)
    except Exception as ex:
        print(f"{ev['t']:7.1f}s PARSE ERROR: {ex}"); continue
    h = q["head"]
    status = "EXACT" if q["consumed"] == q["total"] else f"consumed {q['consumed']}/{q['total']}"
    reg = LDB.get(q["region"]); sup = LDB.get(q["superregion"])
    print(f"{ev['t']:7.1f}s quest main={h[6]} tier={h[7]}  region={q['region']} {reg!r} super={q['superregion']} {sup!r}  "
          f"lists={q['lists']} goals={len(q['goals'])}  [{status}]")
    for g in q["goals"]:
        print(f"     goal {g['goal']:6} {g['type']:<18} {g['text']}")
        print(f"            desc {g['desc']}  floats={g['six_as_float']}  flags={g['flags']}")
    if "--raw" in sys.argv:
        print("     head", h, "misc", q["misc"])
