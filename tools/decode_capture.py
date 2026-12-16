"""Decode TSW (BassiNet) TCP captures using the protocol recovered from the exe.

Frame:   u32 BE  len | (control << 31)    len counts bytes AFTER this field (crc + payload)
         u32 BE  crc32(payload)
         payload
Control: payload[0]: 0 = enable compression (after this, that direction's byte stream is one
         stateful zlib stream), 1 = ping, 2 = pong.
Data:    u32 BE routing_len, routing protobuf {1: dest EID, 2: src EID, 4: method}, then arguments.

Modes:
  decode_capture.py <cap> [--redact] [--max N]   per-frame listing (first N data frames per direction)
  decode_capture.py <cap> --stats                 per-connection method statistics
Client side = private (RFC1918) address. Needs tshark on PATH.
"""
import sys, os, json, zlib, struct, subprocess, collections, ipaddress

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
args = [a for a in sys.argv[1:] if not a.startswith("--")]
cap = args[0]
REDACT = "--redact" in sys.argv
STATS = "--stats" in sys.argv
MAXN = int(sys.argv[sys.argv.index("--max") + 1]) if "--max" in sys.argv else 40

# ---- catalog lookup ---------------------------------------------------------
cat = json.load(open(os.path.join(PROJ, "protocol", "rpc_catalog.json")))
# Destination endpoint type (routing field 1.1) -> catalog interface. Identified from captures:
# confirmed = only one interface has every method number seen (or hashed IDs match);
# inferred = method numbers fit, names plausible, not yet checked in code.
ENDPOINTS = {
    0x0c384054: ("UniverseAgentProxy", "confirmed"),
    0x604ddba0: ("UniverseInterfaceDispatch", "confirmed"),
    0x7d155738: ("PlayerAgentProxy", "confirmed"),
    0x82f20484: ("PlayerInterfaceDispatch", "confirmed"),
    0xc72219c3: ("PlayerInterfaceDispatch", "confirmed"),
    0x6c67c147: ("GameAgentProxy", "confirmed"),
    0xb171ce13: ("GameInterfaceDispatch", "confirmed"),
    0x8b87f791: ("GameCharAgentProxy", "confirmed"),
    0xa9ecb95d: ("GameCharInterfaceDispatch", "confirmed"),
    0x28377648: ("GameCharAgentProjectProxy", "confirmed"),
    0xbbd560c8: ("CSPlayerAgentProxy", "confirmed"),
    0x6dd55614: ("CSPlayerInterfaceDispatch", "confirmed"),
    # The endpoint type is the Java string hash of the counterpart's interface name (verified 2026-11-10 on every entry
    # above): client-to-server frames carry hash("<X>Interface") and go to <X>AgentProxy; server-to-client frames carry
    # hash("<X>Agent") and come from <X>InterfaceDispatch. Added the same day from that rule:
    0xf2c2d5b5: ("TradepostAgentProxy", "confirmed"),                 # hash("TradepostInterface")
    0xec5127a4: ("TradepostAgentProjectProxy", "confirmed"),          # hash("TradepostInterfaceProject")
    0x3d744981: ("TradepostInterfaceDispatch", "confirmed"),          # hash("TradepostAgent")
    0x57181658: ("TradepostInterfaceProjectDispatch", "confirmed"),   # hash("TradepostAgentProject")
    0x5b9756fc: ("GameCharInterfaceProjectDispatch", "confirmed"),    # hash("GameCharAgentProject")
}
def names_for(direction, mid, dest_type=None, src_type=None):
    side = cat["client_to_server"] if direction == "C->S" else cat["server_to_client"]
    # server -> client: the client dispatches by the SOURCE type (0x43ae50; see rpc_args.dispatch_iface)
    if direction == "S->C" and src_type in ENDPOINTS and ENDPOINTS[src_type][0].endswith("Proxy"):
        a, how = ENDPOINTS[src_type]
        iface = a.replace("Agent", "Interface", 1)[:-len("Proxy")] + "Dispatch"
    elif dest_type in ENDPOINTS:
        iface, how = ENDPOINTS[dest_type]
    else:
        iface = None
    if iface:
        e = next((n for n, x in side.get(iface, {}).items()
                  if isinstance(x.get("message_id"), str) and int(x["message_id"], 0) == mid), None)
        if e:
            return [f"{iface.replace('Proxy','').replace('Dispatch','')}.{e}" + ("" if how == "confirmed" else " (inferred)")]
    out = []
    for iface, sec in side.items():
        for n, e in sec.items():
            m = e.get("message_id")
            if isinstance(m, str) and int(m, 0) == mid:
                out.append(f"{iface.replace('Proxy','').replace('Dispatch','')}.{n}")
    return out

# ---- protobuf ---------------------------------------------------------------
def varint(b, i):
    v = s = 0
    while True:
        c = b[i]; i += 1
        v |= (c & 0x7f) << s; s += 7
        if not c & 0x80:
            return v, i
def pb(b):
    i, out = 0, []
    while i < len(b):
        key, i = varint(b, i); f, wt = key >> 3, key & 7
        if wt == 0: v, i = varint(b, i)
        elif wt == 1: v = struct.unpack_from("<Q", b, i)[0]; i += 8
        elif wt == 5: v = struct.unpack_from("<I", b, i)[0]; i += 4
        elif wt == 2:
            n, i = varint(b, i); sub = b[i:i + n]; i += n
            try: v = pb(sub) or sub
            except Exception: v = sub
        else: raise ValueError(wt)
        out.append((f, v))
    return out
def eid(v):
    d = dict(v) if isinstance(v, list) else {}
    return (d.get(1), d.get(2))

# ---- read capture -------------------------------------------------------------
TSHARK_ARGS = ["-Y", "tcp.len>0", "-T", "fields", "-E", "separator=|",
               "-e", "frame.number", "-e", "frame.time_relative", "-e", "ip.src", "-e", "tcp.srcport",
               "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tcp.seq", "-e", "tcp.payload",
               "-o", "tcp.relative_sequence_numbers:TRUE", "-o", "tcp.analyze_sequence_numbers:TRUE"]

def tshark_fields(cap):
    """tshark's field export of a capture, cached in tools/.capture_cache (local only: it holds capture payloads).
    Key: SHA-256 of the capture file + the exact tshark arguments + the tshark executable's identity (path, size,
    mtime), so a changed capture, command or tshark install misses the cache. The cached text is tshark's own output,
    byte for byte. Set TSW_NO_CAPTURE_CACHE=1 to bypass it."""
    import hashlib, gzip, shutil
    run = lambda: subprocess.run(["tshark", "-r", cap] + TSHARK_ARGS, capture_output=True, text=True, check=True).stdout
    if os.environ.get("TSW_NO_CAPTURE_CACHE"): return run()
    h = hashlib.sha256()
    with open(cap, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""): h.update(blk)
    exe = shutil.which("tshark") or "tshark"
    st = os.stat(exe) if os.path.exists(exe) else None
    ident = json.dumps([TSHARK_ARGS, os.path.normcase(exe), st.st_size if st else None, int(st.st_mtime) if st else None])
    key = h.hexdigest() + "_" + hashlib.sha256(ident.encode()).hexdigest()[:16]
    d = os.path.join(PROJ, "tools", ".capture_cache"); path = os.path.join(d, key + ".txt.gz")
    if os.path.exists(path):
        with gzip.open(path, "rt", encoding="utf-8", newline="") as f: return f.read()
    text = run()
    os.makedirs(d, exist_ok=True); tmp = path + ".tmp"
    with gzip.open(tmp, "wt", encoding="utf-8", newline="") as f: f.write(text)
    os.replace(tmp, path)
    return text

out = tshark_fields(cap)
def private(ip):
    try: return ipaddress.ip_address(ip).is_private
    except ValueError: return False

conns = collections.OrderedDict()   # (client, cport, server, sport) -> {"C->S": [(seq, t, fn, bytes)], "S->C": [...]}
for line in out.splitlines():
    fn, t, src, sp, dst, dp, seq, pl = line.split("|")
    if not pl:
        continue
    if private(src):
        key, d = (src, sp, dst, dp), "C->S"
    else:
        key, d = (dst, dp, src, sp), "S->C"
    conns.setdefault(key, {"C->S": [], "S->C": []})[d].append((int(seq), float(t), int(fn), bytes.fromhex(pl)))

def stream_bytes(segs):
    """Order by TCP seq, drop retransmitted overlap; returns (bytes, [(offset, time, frame)])."""
    segs = sorted(segs)
    buf = bytearray(); marks = []; nxt = None
    for seq, t, fn, data in segs:
        if nxt is not None and seq < nxt:
            cut = nxt - seq
            if cut >= len(data): continue
            data = data[cut:]; seq = nxt
        marks.append((len(buf), t, fn)); buf += data; nxt = seq + len(data)
    return bytes(buf), marks

def frames(buf):
    """Yield (control, payload, crc_ok, raw_end). Handles the switch to a zlib stream."""
    i, z, plain = 0, None, buf
    while True:
        if z is None:
            if i + 8 > len(plain): break
            word, crc = struct.unpack_from(">II", plain, i)
            ln = word & 0x7fffffff
            if ln < 4 or i + 4 + ln > len(plain): break
            payload = plain[i + 8:i + 4 + ln]; i += 4 + ln
            ctrl = word >> 31
            yield ctrl, payload, (zlib.crc32(payload) & 0xffffffff) == crc
            if ctrl and payload[:1] == b"\x00":
                # rest of this direction is one stateful zlib stream
                rest = plain[i:]
                for w in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                    try:
                        z = zlib.decompressobj(w); plain = z.decompress(rest); break
                    except zlib.error:
                        z = None
                if z is None:
                    yield 1, b"\xffZLIBFAIL", False
                    return
                i = 0
        else:
            if i + 8 > len(plain): break
            word, crc = struct.unpack_from(">II", plain, i)
            ln = word & 0x7fffffff
            if ln < 4 or i + 4 + ln > len(plain): break
            payload = plain[i + 8:i + 4 + ln]; i += 4 + ln
            yield word >> 31, payload, (zlib.crc32(payload) & 0xffffffff) == crc

for (cl, cp, sv, sp), dirs in conns.items():
    print(f"\n######## {cl}:{cp} <-> {sv}:{sp}")
    for d in ("C->S", "S->C"):
        buf, marks = stream_bytes(dirs[d])
        stats = collections.Counter(); ctrl_seen = collections.Counter(); bad = n = 0
        shown = 0
        for ctrl, payload, ok in frames(buf):
            n += 1; bad += (not ok)
            if ctrl:
                ctrl_seen[payload[:1].hex()] += 1
                if not STATS:
                    print(f"  {d} CONTROL type {payload[:1].hex()} ({len(payload)} bytes) crc={'OK' if ok else 'BAD'}")
                continue
            try:
                rl = struct.unpack_from(">I", payload, 0)[0]
                route = dict(pb(payload[4:4 + rl]))
            except Exception:
                stats[("?", "?", "unparsed")] += 1; continue
            dest, src, mid = eid(route.get(1)), eid(route.get(2)), route.get(4)
            stats[(dest[0], mid)] += 1
            if not STATS and shown < MAXN:
                shown += 1
                nm = names_for(d, mid, dest[0], src[0] if route.get(2) is not None else None) if mid is not None else []
                a = payload[4 + rl:]
                arg = f"<{len(a)} bytes>" if REDACT else (a[:48].hex() + ("…" if len(a) > 48 else ""))
                print(f"  {d} dest=({dest[0]:#010x},{dest[1]}) method={mid} {('/'.join(nm[:3]) if nm else '')} args={arg}"
                      + ("" if ok else "  CRC BAD"))
        print(f"  [{d}] {len(buf)} bytes, {n} frames, crc bad: {bad}, control: {dict(ctrl_seen)}")
        if STATS:
            for (dt, mid), k in stats.most_common(12):
                nm = names_for(d, mid, dt) if isinstance(mid, int) else []
                print(f"     {k:6}x  dest_type={dt if not isinstance(dt, int) else hex(dt)}  method={mid}  "
                      f"{', '.join(nm[:4])}{' …' if len(nm) > 4 else ''}")
