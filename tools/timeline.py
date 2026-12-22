"""Time-stamped message timeline for a TSW capture (BassiNet RPC + PassBlob class names + markers).

Streams each TCP direction segment by segment (feeding zlib incrementally after control 0),
so every decoded message carries the capture time of the segment that completed it.
Noise filter: --skip NAME[,NAME...] substrings (default skips movement/buff/combat/ping traffic).
Usage: timeline.py <capture> [--all] [--skip a,b] [--from SEC] [--to SEC] [--json out.jsonl]
"""
import sys, os, json, zlib, struct, subprocess, collections, ipaddress

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
cap = [a for a in sys.argv[1:] if not a.startswith("--")][0]
def opt(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default
T0, T1 = float(opt("--from", 0)), float(opt("--to", 1e12))
SKIP = [] if "--all" in sys.argv else (opt("--skip") or
        "CharDCMove,MagicBuff,BehaviorControl,MoveTask,n3ToClientQuit,AttackResult,StatUpdate,LookAt,StatIIR,"
        "Stop,AreaFormula,Ping,Pong,ThreatLevel,HateList,NPCInCombat,GroundEffect,LockedToChanged,"
        "SimpleCharFullUpdate,SimpleDynelFullUpdate,UpdateQuestMarkerNPC,SetQuestMarker,LearnSpell,"
        "RequestAggroStatus,UpdateAggroStatus,CombatLog,ChainSpell,Regen,SetPos").split(",")
jout = open(opt("--json"), "w") if opt("--json") else None
DECODE = "--decode" in sys.argv
if DECODE:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from tsw_decoders import decode_passblob

cat = json.load(open(os.path.join(PROJ, "protocol", "rpc_catalog.json")))
names = json.load(open(os.path.join(PROJ, "protocol", "passblob_names.json")))["names"]
spec = open(os.path.join(PROJ, "tools", "decode_capture.py"), encoding="utf-8").read()
ENDPOINTS = {}
exec(spec[spec.index("ENDPOINTS = {"):spec.index("def names_for")], {}, ENDPOINTS)
ENDPOINTS = ENDPOINTS["ENDPOINTS"]

def rpc_name(direction, dest_type, mid, src_type=None):
    side = cat["client_to_server"] if direction == "C->S" else cat["server_to_client"]
    iface = ENDPOINTS.get(dest_type, (None,))[0]
    source = ENDPOINTS.get(src_type, (None,))[0]
    if direction == "S->C" and source and source.endswith("Proxy"):  # by source: rpc_args.dispatch_iface
        iface = source.replace("Agent", "Interface", 1)[:-len("Proxy")] + "Dispatch"
    for ifn, sec in side.items():
        if iface and ifn != iface:
            continue
        for n, e in sec.items():
            m = e.get("message_id")
            if isinstance(m, str) and int(m, 0) == mid:
                return f"{ifn.replace('Proxy','').replace('Dispatch','')}.{n}"
    return f"method {mid} @ {dest_type:#x}" if dest_type is not None else f"method {mid}"

def varint(b, i):
    v = s = 0
    while True:
        c = b[i]; i += 1; v |= (c & 0x7f) << s; s += 7
        if not c & 0x80: return v, i
def pb(b):
    i, out = 0, {}
    while i < len(b):
        key, i = varint(b, i); f, wt = key >> 3, key & 7
        if wt == 0: v, i = varint(b, i)
        elif wt == 1: v = b[i:i+8]; i += 8
        elif wt == 5: v = struct.unpack_from("<I", b, i)[0]; i += 4
        elif wt == 2:
            n, i = varint(b, i); v = b[i:i+n]; i += n
        else: raise ValueError
        out.setdefault(f, v)
    return out

raw = subprocess.run(["tshark", "-r", cap, "-T", "fields", "-E", "separator=|",
                      "-e", "frame.time_relative", "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst",
                      "-e", "tcp.dstport", "-e", "tcp.seq", "-e", "tcp.payload", "-e", "udp.payload",
                      "-o", "tcp.relative_sequence_numbers:TRUE"],
                     capture_output=True, text=True, check=True).stdout
events = []
segs = collections.defaultdict(list)
def private(ip):
    try: return ipaddress.ip_address(ip).is_private
    except ValueError: return False
for line in raw.splitlines():
    t, src, sp, dst, dp, seq, tp, up = (line.split("|") + [""] * 8)[:8]
    t = float(t)
    if up and src.startswith("192.168.50.14"):
        txt = bytes.fromhex(up).decode("latin-1", "replace")
        if "MARKER" in txt:
            events.append((t, "MARK", txt.strip("= \x00")))
        continue
    if not tp or not sp:
        continue
    key = ((src, sp, dst, dp), "C->S") if private(src) else ((dst, dp, src, sp), "S->C")
    segs[key].append((int(seq), t, bytes.fromhex(tp)))

for (conn, d), lst in segs.items():
    if conn[3] == "7001":
        continue  # IRC chat, separate protocol
    lst.sort(); nxt = None
    plain = bytearray(); z = None
    for seq, t, data in lst:
        if nxt is not None and seq < nxt:
            cut = nxt - seq
            if cut >= len(data): continue
            data = data[cut:]; seq = nxt
        nxt = seq + len(data)
        plain += z.decompress(data) if z else data
        while len(plain) >= 8:
            word, crc = struct.unpack_from(">II", plain, 0)
            ln = word & 0x7fffffff
            if len(plain) < 4 + ln: break
            payload = bytes(plain[8:4 + ln]); del plain[:4 + ln]
            if word >> 31:
                if payload[:1] == b"\x00" and z is None:
                    z = zlib.decompressobj()
                    rest = bytes(plain); plain = bytearray(z.decompress(rest)) if rest else bytearray()
                continue
            rl = struct.unpack_from(">I", payload, 0)[0]
            r = pb(payload[4:4 + rl])
            dest = pb(r[1]).get(1) if isinstance(r.get(1), (bytes, bytearray)) else None
            source = pb(r[2]).get(1) if isinstance(r.get(2), (bytes, bytearray)) else None
            mid = r.get(4)
            nm = rpc_name(d, dest, mid, source)
            args = payload[4 + rl:]
            if nm.endswith("PassBlob") and len(args) >= 16:
                op, tt, ti = struct.unpack_from(">III", args, 4)
                cands = names.get(f"{op:#010x}", [])
                cls = cands[0]["name"] if cands else f"opcode {op:#010x}"
                events.append((t, d, f"PassBlob {cls}  target=({tt},{ti:#x})  {len(args)}B", args))
            else:
                events.append((t, d, f"{nm}  {len(args)}B", args))

events.sort(key=lambda e: e[0])
shown = collections.Counter()
for e in events:
    t, d, desc = e[0], e[1], e[2]
    if not (T0 <= t <= T1): continue
    if d != "MARK" and any(s and s in desc for s in SKIP):
        shown["(skipped) " + desc.split("  ")[0]] += 1
        continue
    rec = {"t": t, "dir": d, "desc": desc, "args": e[3].hex() if len(e) > 3 else ""}
    extra = ""
    if DECODE and len(e) > 3 and desc.startswith("PassBlob") and len(e[3]) >= 17:
        head, fields, status = decode_passblob(e[3])
        rec["decoded"] = {"status": status, "fields": fields}
        if status == "exact" and fields:
            s = json.dumps(fields, separators=(",", ":"), default=str)
            extra = "  " + (s[:160] + "…" if len(s) > 160 else s)
        else:
            extra = f"  [{status}]"
    print(f"{t:8.1f}s {d:5} {desc}{extra}")
    if jout:
        jout.write(json.dumps(rec, default=str) + "\n")
print(f"\nskipped noise: {sum(shown.values())} messages in {len(shown)} kinds", file=sys.stderr)
