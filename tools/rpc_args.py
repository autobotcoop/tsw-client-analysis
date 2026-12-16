"""Decode the arguments of direct RPC calls (everything that is not a PassBlob).

Layouts come from the client:
  client -> server  (XxxAgentProxy_t methods): the typed C++ signature in protocol/rpc_catalog.json ("params")
  server -> client  (XxxInterfaceDispatch_t methods): the dispatcher's decompiled code, where each stream read is
                    followed by a "... stream bad after 'field'" check that names it
Arguments are a big-endian BinaryStream (strings: u16 length + bytes; ID32: two u32). A layout is only reported as
"exact" when it consumes the arguments to the last byte; otherwise the call is "mismatch" or "unhandled".

API:   decode_rpc(direction, dest_type, method_id, args, src_type=None) -> (method_name, fields | None, status)
CLI:   python -I tools/rpc_args.py CAPTURE [...]     per-method coverage over the captures
"""
import os, re, sys, json, struct, collections
HERE = os.path.dirname(os.path.abspath(__file__)); PROJ = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import tsw_decoders as T

CAT = json.load(open(os.path.join(PROJ, "protocol", "rpc_catalog.json")))
# dispatcher address -> its field names in read order (disassembly, complete entries)
READ_ORDER = {e["function"]: e["order"] for ms in json.load(open(os.path.join(
    PROJ, "protocol", "dispatch_field_order.json"), encoding="utf-8")).values()
    for e in ms.values() if e["complete"]}
# dest_type -> catalog interface (same table as decode_capture.py)
_src = open(os.path.join(HERE, "decode_capture.py"), encoding="utf-8").read()
ENDPOINTS = {}
_m = re.search(r"ENDPOINTS\s*=\s*\{(.*?)\n\}", _src, re.S)
if _m:
    for k, iface in re.findall(r"(0x[0-9a-fA-F]+)\s*:\s*\(\s*\"(\w+)\"", _m.group(1)):
        ENDPOINTS[int(k, 16)] = iface

def dispatch_iface(direction, dest_type, src_type=None):
    """The catalog interface that handles a frame, or None.
    Server -> client: the client's Dispatcher_t::Dispatch (0x43ae50) parses the RpcHeader, takes the SOURCE endpoint's
    type (lines with local_190) and dispatches only when it equals the dispatcher's own type; otherwise it forwards the
    frame (0x43e550). The destination is used only for the endpoint-instance check. So a frame from hash("<X>Interface")
    goes to <X>InterfaceDispatch whatever its destination: the tradepost server writes to the character's
    GameCharAgent endpoint from TradepostInterface (found 2026-11-10, capture Shopping\\ActualSelling; such frames
    were mislabeled as GameCharInterface methods before). A frame without a source falls back to the destination.
    Client -> server: by destination (no client code covers the server's dispatch; every captured call decodes)."""
    if direction == "S->C" and src_type is not None:
        a = ENDPOINTS.get(src_type)                   # hash("<X>Interface") is listed as "<X>AgentProxy"
        if not a or not a.endswith("Proxy"): return None
        return a.replace("Agent", "Interface", 1)[:-len("Proxy")] + "Dispatch"
    return ENDPOINTS.get(dest_type)

def resolve(direction, dest_type, mid, src_type=None):
    # Only a known endpoint type names the interface. (Until 2026-11-10 an unknown type fell back to the first interface
    # with that method id, which mislabeled auction-house calls as GameAgent methods; no exact decode was ever counted
    # that way, audited over all captures.)
    side = CAT["client_to_server" if direction == "C->S" else "server_to_client"]
    iface0 = dispatch_iface(direction, dest_type, src_type)
    if iface0 is None: return None
    for iface in [iface0]:
        for name, e in side.get(iface, {}).items():
            m = e.get("message_id")
            if isinstance(m, str) and int(m, 0) == mid:
                return iface, name, e
    return None

# ---- client -> server: C++ signature -> readers ------------------------------------------------------------------
_TYPES = [
    (r"^(const\s+)?ID32\s*&?$", "id32"), (r"ID32::InstanceType\s*&?$", "u32"),
    # verified 2026-11-09 against the proxies' own writes: 64-bit instances go through the u64 writer 0x45f010
    # (TradepostAgent mail methods, GuildTransferMoney, GuildGoverningFormChanged); InstanceID_t is a 4-byte raw write
    # (CancelBuff, MainQuestSwitchReply, ShareQuestAccepted)
    (r"^(Instance64_t|Explicit64_c)$", "u64"), (r"^(ID32::)?InstanceID_t\s*&?$", "u32"),
    # verified 2026-11-09: these vectors are written by 0x4fc0e0 = count encoded (n+1)*1009, then n x u32 (proxies
    # RequestTeamMemberPosList, RequestScorePlayerNames, AddQuestList, CharacterSearch, SearchForTeam, RequestGuildLog,
    # QueueGroupFinder, SendMail). Vectors of ID32 / uint64 / ID64 use other writers (0x4c2810, 0x45ee60): not mapped
    (r"^(std::)?vector<\s*(uint32|uint|unsigned int|InstanceID_t)\s*>\s*&?$", "u32list"),
    (r"^(InstanceVec_t|IntVec_t)\s*&?$", "u32list"),
    (r"^GearData\s*&?$", "geardata"),                          # see _gear_data
    # verified 2026-11-10 against the writer each proxy calls:
    # 0x8999a0 = protobuf message writer (ByteSize via vtable +0x20, serialize, then u32 length + bytes); the classes
    # derive from ProtoSerializedBase (FidUpdate has no RTTI but goes through the same writer). The message type is
    # not proven, so the bytes stay raw.
    (r"^(PlayfieldProxy|GroupElement_c|ScenarioPacket|CustomGovernmentPacket|FidUpdate)\s*&?$", "blob"),
    # 0x4c2b00 = std::map<u32, u32>: count (n+1)*1009, then n x (u32 key, u32 value)
    (r"^(FactionsList|PlayerServiceMap)\s*&?$", "u32map"),
    # 0x4c2810 = vector of 8-byte ids: count (n+1)*1009, then n x ID32 (writer 0x899ce0)
    (r"^((std::)?vector<\s*ID32\s*>|ID64Vec_t)\s*&?$", "id32list"),
    # 0x45ee60 = std::vector<uint64>: count (n+1)*1009, then n x u64 (writer 0x45f010)
    (r"^(std::)?vector<\s*(uint64|unsigned __int64)\s*>\s*&?$", "u64list"),
    # 0x8996a0 = BinaryStream: u32 unread size, then those bytes (0x899630 copies the unread chunks)
    (r"^BinaryStream\s*&?$", "blob"),
    # 0x4c2c40 = vector of std::string: count (n+1)*1009, then n strings (standard string encoding)
    (r"^(chatcommands::)?ChatTreeNodeIDList\s*&?$", "strlist"),
    # 0x590ef0 = map: count (n+1)*1009, then n x (key string, value converted to a string by 0x9875d0)
    (r"^(chatcommands::)?ParameterMap\s*&?$", "strstrmap"),
    # 0x4fae50 = TradepostSearch_c (see _tradepost_search)
    (r"^TradepostSearch_c\s*&?$", "tradepostsearch"),
    # 0xf3f400 = TradepostSearchProject_s (see _tradepost_search_project)
    (r"^TradepostSearchProject_s\s*&?$", "tradepostsearchproject"),
    # writers read 2026-11-10; guild records: the writers 0x500260 / 0x4ffa50 mirror the readers _guild_member / _guild
    (r"^GuildMemberElement_c\s*&?$", "guildmember"), (r"^GuildElement_c\s*&?$", "guild"),
    (r"^(FacebookNS::)?FacebookFriendsMap\s*&?$", "fbfriends"),
    (r"^GuildCommonRankingMap\s*&?$", "guildcommonranking"), (r"^GuildRankingMap\s*&?$", "guildranking"),
    (r"^PaintballClientServer_c\s*&?$", "paintball"), (r"^PvPMatchInfo_c\s*&?$", "pvpmatchinfo"),
    (r"^PlayfieldInstanceList_t\s*&?$", "playfieldinstancelist"),
    (r"^TradepostSearchResult_t\s*&?$", "tradepostresult"),
    (r"^TradepostSearchResultProject_t\s*&?$", "tradepostresultproject"),
    (r"^CommunityServerOptions_c\s*&?$", "communityserveroptions"),
    (r"^ItemPrice\s*&?$", "itemprice"),                        # 0x717b20: u32, u8, u32, u8, u32
    # verified 2026-11-09: StrStrMap is written by 0x835780 = count (n+1)*1009, then n x (string key, string value),
    # the same form LoginCharacter's dataMap uses (CreateCharacterWithData)
    (r"^StrStrMap\s*&?$", "strstrmap"),

    (r"^(unsigned\s+(int|long)|uint32|uint|int|int32|long|DWORD|size_t)$", "u32"),
    (r"^(uint16|unsigned\s+short|short|int16|WORD)$", "u16"), (r"^(uint8|unsigned\s+char|char|int8|BYTE|byte)$", "u8"),
    (r"^(uint64|int64|unsigned\s+__int64|__int64|long\s+long)$", "u64"), (r"^bool$", "u8"),
    (r"^float$", "f32"), (r"^double$", "f64"),
    (r"^(const\s+)?(std::)?(string|String)\s*&?$", "str"), (r"^(const\s+)?std::wstring\s*&?$", None),
    (r"^(const\s+)?IOBuffer\s*&?$", "blob"), (r"^(const\s+)?(Vector3|Vec3|vector3)\s*&?$", "vec3"),
    (r"^(const\s+)?(Quaternion|Quat)\s*&?$", "quat"), (r"^\w+::\w+_e$|^\w+_e$|^e\w+$", "u32"),
]
def _split_params(p):
    out, depth, cur = [], 0, ""
    for ch in p:
        if ch == "<": depth += 1
        elif ch == ">": depth -= 1
        if ch == "," and depth == 0: out.append(cur.strip()); cur = ""
        else: cur += ch
    if cur.strip(): out.append(cur.strip())
    return out
def params_layout(params):
    lay = []
    params = re.sub(r"/\*.*?\*/", " ", params or "")       # "const ID32& /*friendID*/ Arg1": the comment is not a type
    for p in _split_params(params):
        m = re.match(r"^(.*?)([A-Za-z_]\w*)$", p.strip())
        if not m: return None
        typ, name = m.group(1).strip(), m.group(2)
        typ = re.sub(r"^const\s+", "", typ).strip()           # "const bool", "const int" -> bool, int
        if typ.endswith("*"): return None                    # pointers are not serialized directly
        kind = None
        for pat, k in _TYPES:
            if re.search(pat, typ.replace(" &", "&").strip()):
                kind = k; break
        if kind is None: return None
        lay.append((name, kind))
    return lay

# ---- server -> client: dispatcher code -> readers ----------------------------------------------------------------
_NOISE = re.compile(r"FUN_0040(ce70|b730|b430|d0b0|2300|b980|cdf0|cd70|22b0|d430|cf40)|FUN_0046(ee80|5fd0|6040)|"
                    r"FUN_00883070|FUN_010f5cc7|FUN_004643f0|FUN_00402890|FUN_00882d10|FUN_004175a0|FUN_004170f0|"
                    r"FUN_00468fa0|__security|FUN_00442570|FUN_00441eb0")
_IDLIKE = re.compile(r"^(i_)?c[A-Z]|ID$|Id$|^(i_)?([Cc]har|[Nn]pc|NPC|[Tt]arget|[Pp]layer)")   # case-sensitive "cX"
def _assign_names(kinds, names):
    """Pair reads with field names (given in read order). Two consecutive u32 reads become one id32 when the name
    looks like an ID and there are more reads than names left. Returns [(name, kind)] or None if ambiguous."""
    out, i = [], 0
    for j, n in enumerate(names):
        if i >= len(kinds): return None
        left_reads, left_names = len(kinds) - i, len(names) - j
        if (left_reads > left_names and kinds[i] == "u32" and i + 1 < len(kinds) and kinds[i + 1] == "u32"
                and _IDLIKE.search(n)):
            out.append((n, "id32")); i += 2
        else:
            out.append((n, kinds[i])); i += 1
    return out if i == len(kinds) else None

def dispatcher_layout(addr, read_order=None):
    """Layout from the decompiled code. read_order (from the disassembly, same names
    only) replaces the order of the checks there, which is inverted when one check
    follows two reads (TeamJoin)."""
    p = os.path.join(PROJ, "decomp_raw", "functions", f"{int(addr, 16):#x}.c")
    if not os.path.exists(p): return None, "no decompiled code"
    lines = open(p, encoding="utf-8", errors="replace").read().split("not original source", 1)[-1].splitlines()
    kinds, events, flags = [], [], set()                  # events: ("read", idx) / ("name", str) in code order
    for ln in lines:
        s = ln.strip()
        m = re.search(r"stream bad after \\'(\w+)\\'", s)
        if m:
            events.append(("name", m.group(1))); continue
        if _NOISE.search(s) and "FUN_00896020" not in s: continue
        kind = None
        if "FUN_00442820()" in s: kind = "u32"
        elif "FUN_004581e0()" in s: kind = "u64"
        elif "FUN_00458470(" in s: kind = "str"
        elif "FUN_004988a0(" in s: kind = "u8"           # ReadU8_EDI
        elif "FUN_00896020()" in s: kind = "u8"          # raw read whose size argument the decompiler lost (1 byte
                                                         # where verified, e.g. UpdateTokenAmount tokenID)
        elif re.search(r"FUN_00899(a50|720|930)\(", s): kind = "blob"
        else:
            m = re.search(r"FUN_00896020\([^,]+,(0x[0-9a-f]+|\d+)\)", s)
            if m: kind = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}.get(int(m.group(1), 0))
        if kind:
            kinds.append(kind); events.append(("read", len(kinds) - 1)); continue
        if re.match(r"(do \{|while|for \()", s): flags.add("loop")
        if re.search(r"\bFUN_[0-9a-f]{8}\(", s) and "(**(code **)" not in s: flags.add("call")
    names = list(dict.fromkeys(n for e, n in events if e == "name"))
    last_read = max((k for k, (e, _) in enumerate(events) if e == "read"), default=-1)
    first_name = min((k for k, (e, _) in enumerate(events) if e == "name"), default=len(events))
    # all checks after all reads: Ghidra's nested if/else emits them innermost-first, i.e. in reverse read order
    order = list(reversed(names)) if first_name > last_read else names
    if read_order and sorted(read_order) == sorted(order): order = read_order
    lay = _assign_names(kinds, order) if names else None
    if lay is None:
        lay = [(f"arg{i}", k) for i, k in enumerate(kinds)]
        if names: flags.add("names:" + "/".join(names))
    return lay, ",".join(sorted(flags))

def router_handler(iface, mid):
    """For catalog entries without a dispatcher address: follow the interface router's 'case <mid>:' to the handler."""
    routers = {e.get("router") for e in CAT["server_to_client"].get(iface, {}).values() if e.get("router")}
    for r in routers:
        p = os.path.join(PROJ, "decomp_raw", "functions", f"{int(r, 16):#x}.c")
        if not os.path.exists(p): continue
        txt = open(p, encoding="utf-8", errors="replace").read()
        m = re.search(rf"case (?:{mid:#x}|{mid}):\s*\n\s*(?:\w+ = )?\(?\w*\)?FUN_([0-9a-f]{{8}})\(", txt) or \
            re.search(rf"(?:param_1|\w+) == {mid:#x}\) \{{\s*\n\s*FUN_([0-9a-f]{{8}})\(", txt)
        if m: return f"0x{int(m.group(1), 16):x}"
    return None

_LAYOUTS = {}
def layout_for(direction, entry, iface=None, mid=None):
    key = (direction, iface, mid, json.dumps(entry, sort_keys=True))
    if key not in _LAYOUTS:
        if direction == "C->S":
            _LAYOUTS[key] = (params_layout(entry.get("params", "")), "")
        else:
            fns = entry.get("functions") or []
            fn = fns[0] if fns else (router_handler(iface, mid) if iface is not None else None)
            _LAYOUTS[key] = dispatcher_layout(fn, READ_ORDER.get(fn)) if fn else (None, "no dispatcher")
    return _LAYOUTS[key]

# Hand-verified layouts (protocol/LOGIN_FLOW.md) for methods with containers or nested records
def _enc(r):
    v = r.u32()
    if v % 1009: raise ValueError("count not 1009-encoded")
    return v // 1009 - 1
def _blob_info(r):
    n = r.u32(); v = r.b[r.o:r.o + n]; r.o += n; return f"<{len(v)} bytes>"
def _char_record(r):
    return {"account": r.u32(), "character": r.u32(), "first_name": r.str(), "u3": r.u32(), "u4": r.u32(),
            "second_name": r.str(), "u": [r.u32() for _ in range(5)], "u64": r.u64(), "u10": r.u32(), "u11": r.u32(),
            "language": r.str(), "u13": r.u32(), "u14": r.u32(), "settings_md5": r.str()}
def _guild_member(r):
    """GuildMember_c (reader 0x4fff70): u8 version (must be 3), u8 type, u32, then a body by type. No naming strings:
    fields are named by their member offsets; type 3 is the full record (name string, 64-bit time passed to _ctime64)."""
    ver = r.u8()
    if ver != 3: raise ValueError(f"GuildMember_c version {ver}")
    d = {"type": r.u8(), "character_instance": r.u32()}   # +0x48: equals the member's character instance id in the captures
    if d["type"] in (0, 1, 2):
        d["u1c"] = r.u8()
    elif d["type"] == 3:
        d.update(name=r.str(), u1c=r.u8(), b30=r.u8(), u20=r.u32(), u24=r.u8(), u28=r.u32(), time=r.u64(),            # Unix time (the client passes it to _ctime64)
                 u50=r.u32(), u54=r.u32(), u58=r.u32(), u60=r.u32(), u5c=r.u32(), u64=r.u32())
    return d
def _u32_list(r):                               # 0x493900: encoded count, then n x u32
    return [r.u32() for _ in range(_enc(r))]
def _create_player_character(r, trailing):
    """CreatePlayerCharacter as written by 0xf2f440 (read 2026-11-09; no naming strings, so fields are named by their
    offset in the object): u32 +0x54; three u16-length strings (0xf30970) +0x00/+0x1c/+0x38; u32 +0x58; a map
    (0xf2fcf0: count (n+1)*1009, n x (u32 key, item record 0x539d50)); an optional shared object +0x60 (0x8e62f0:
    when present a plain u32 count, then n x (u32 +0x28, u32 +0x1c, u32 +0x20, string +0x2c); when null nothing);
    u32 +0x5c. `trailing` = bytes the call writes after the record. Null vs present is decided by length: null leaves
    exactly 4 + trailing bytes after the map, a present object at least 8 + trailing."""
    d = {"u54": r.u32(), "text_00": r.str(), "text_1c": r.str(), "text_38": r.str(), "u58": r.u32(),
         "items": [(r.u32(), T._item_record(r)) for _ in range(_enc(r))]}
    if len(r.b) - r.o == 4 + trailing:
        d["entries_60"] = None
    else:
        d["entries_60"] = [{"u28": r.u32(), "u1c": r.u32(), "u20": r.u32(), "text_2c": r.str()} for _ in range(r.u32())]
    d["u5c"] = r.u32()
    return d
def _proto_by_name(r, full_name):
    """u32 length + a protobuf message whose type the client's reader names (its vtable is stored before the parse).
    Parsed with the exe's own descriptor of exactly that name; the parse must account for every byte."""
    n = r.u32(); raw = bytes(r.b[r.o:r.o + n]); r.o += n
    if len(raw) != n: raise ValueError("truncated")
    p = T._proto_setup()
    if not p: return f"<{n} bytes>"
    desc = next((d for d in p["msgs"].values() if d.name == full_name), None)
    if desc is None: raise ValueError(f"no descriptor {full_name}")
    m = p["mf"].GetMessageClass(desc)(); m.ParseFromString(raw)
    if m.ByteSize() != n: raise ValueError("protobuf size")
    return p["jf"].MessageToDict(m, preserving_proto_field_name=True)
# ---- client records written by the proxies (writers read 2026-11-10; fields named by object offset, no naming strings)
def _fb_friends(r):
    """FacebookNS::FacebookFriendsMap (0x45eef0): count (n+1)*1009, then per entry a u64 key and the value 0x45aa00:
    u64, u8, u32, then a map 0x45eb30 (count, per entry u32 key + 0x45a890: u32, u32, string, u32, u32)."""
    return [{"key": r.u64(), "u08": r.u64(), "b10": r.u8(), "u14": r.u32(),
             "map": [{"key": r.u32(), "u04": r.u32(), "u08": r.u32(), "text_0c": r.str(), "u28": r.u32(), "u2c": r.u32()}
                     for _ in range(_enc(r))]} for _ in range(_enc(r))]
def _guild_common_ranking(r):
    """GuildCommonRankingMap (0x4c2890): count, then per entry an ID32 key and 0x500580: string, 6 x u32."""
    return [{"key": r.id32(), "text": r.str(), "values": [r.u32() for _ in range(6)]} for _ in range(_enc(r))]
def _guild_ranking(r):
    """GuildRankingMap (0x4c2960): count, then per entry a u32 key and a vector 0x4c2df0 (count, per element 0x500770:
    ID32, u32, u32)."""
    return [{"key": r.u32(), "entries": [(r.id32(), r.u32(), r.u32()) for _ in range(_enc(r))]} for _ in range(_enc(r))]
def _paintball(r):
    """PaintballClientServer_c (0x477040): u32 +0x00, u32 +0x28, six strings, u32 +0xf0..+0xf8, nine u32 (0x442940)."""
    return {"u00": r.u32(), "u28": r.u32(), "texts": [r.str() for _ in range(6)],
            "values": [r.u32() for _ in range(3)], "values2": [r.u32() for _ in range(9)]}
def _pvp_match_info(r):
    """PvPMatchInfo_c (0x4fa2e0): a counted list of protobuf messages (0x4fbe80: count (n+1)*1009, each via 0x8999a0),
    a u32 vector (+0x10), the block 0x4f9dc0 at +0x20 (6 x u32, string, 4 x u32, three bytes +0x64..+0x66, u32),
    u32 +0x6c, then an ID32 only when the byte +0x66 (the block's third byte) is 0."""
    d = {"messages": [_blob_info(r) for _ in range(_enc(r))], "list_10": _u32_list(r)}
    d["block_20"] = {"values": [r.u32() for _ in range(6)], "text": r.str(), "values2": [r.u32() for _ in range(4)],
                     "b64": r.u8(), "b65": r.u8(), "b66": r.u8(), "u68": r.u32()}
    d["u6c"] = r.u32()
    if d["block_20"]["b66"] == 0: d["id"] = r.id32()
    return d
def _playfield_instance_list(r):
    """PlayfieldInstanceList_t (0x835a70): a plain u32 count (not 1009-encoded), then n protobuf messages (0x8999a0)."""
    return [_blob_info(r) for _ in range(r.u32())]
def _tradepost_result(r):
    """TradepostSearchResult_t (0x4c2a70): count, then per entry 0x4fb170: u32, string, 11 x u32, u64, u32 map
    (0x4c2b00)."""
    return [{"u00": r.u32(), "text_04": r.str(), "values": [r.u32() for _ in range(11)], "u50": r.u64(),
             "map": [(r.u32(), r.u32()) for _ in range(_enc(r))]} for _ in range(_enc(r))]
def _tradepost_result_project(r):
    """TradepostSearchResultProject_t (0x9ebad0): count, then per entry 0xf3f710: u32, string, 9 x u32, u64, u32 map,
    then 0x717b20: u32, u8, u32, u8, u32."""
    return [{"u00": r.u32(), "text_04": r.str(), "values": [r.u32() for _ in range(9)], "u48": r.u64(),
             "map": [(r.u32(), r.u32()) for _ in range(_enc(r))],
             "tail": [r.u32(), r.u8(), r.u32(), r.u8(), r.u32()]} for _ in range(_enc(r))]
def _community_server_options(r):
    """CommunityServerOptions_c (0x4fb510): u8, two u32 vectors, u32 +0x24, u32 +0x28, string +0x2c, u32 +0x48."""
    return {"b00": r.u8(), "list_a": _u32_list(r), "list_b": _u32_list(r), "u24": r.u32(), "u28": r.u32(),
            "text_2c": r.str(), "u48": r.u32()}
def _tradepost_search(r):
    """TradepostSearch_c as written by 0x4fae50 (read 2026-11-10; no naming strings, so fields by object offset):
    string +0x00, u32 vectors +0x1c and +0x2c (0x4fc0e0), u32 +0x3c..+0x4c, u64 +0x50 and +0x58, u32 +0x60 and +0x64,
    strings +0x84 then +0x68, u32 +0xa0, u8 +0xa4. Strings via 0x45f0e0 (standard encoding)."""
    d = {"text_00": r.str(), "list_1c": _u32_list(r), "list_2c": _u32_list(r)}
    d.update({f"u{o:x}": r.u32() for o in range(0x3c, 0x50, 4)})
    d.update(u50=r.u64(), u58=r.u64(), u60=r.u32(), u64=r.u32(), text_84=r.str(), text_68=r.str(), ua0=r.u32(), ba4=r.u8())
    return d
def _tradepost_search_project(r):
    """TradepostSearchProject_s as written by 0xf3f400 (read 2026-11-10; fields by object offset): string +0x00,
    u32 vectors +0x1c and +0x2c, u32 +0x4c..+0x64 (7), strings +0x84 then +0x68, u32 +0xa0, u8 +0xa4, then the
    u32 vector +0x3c."""
    d = {"text_00": r.str(), "list_1c": _u32_list(r), "list_2c": _u32_list(r)}
    d.update({f"u{o:x}": r.u32() for o in range(0x4c, 0x68, 4)})
    d.update(text_84=r.str(), text_68=r.str(), ua0=r.u32(), ba4=r.u8(), list_3c=_u32_list(r))
    return d
def _gear_data(r):
    """GearData: name, pairs, items. Read by 0x62afa0 / 0x62b030 / 0x539f00 (server -> client); written in the same
    order by the proxies SaveGearBuild / EquipBuild (verified 2026-11-09): string, 0x62ae40 = encoded count + n x
    (u32, u32) (0x62ada0), 0x62aec0 = encoded count + n x (item record 0x539d50 = 5 x u32 + 3 x 16-byte key 0x899ea0,
    then u32)."""
    return {"name": r.str(),
            "pairs": [(r.u32(), r.u32()) for _ in range(_enc(r))],
            "items": [{"item": T._item_record(r), "u": r.u32()} for _ in range(_enc(r))]}
def _guild(r):
    """Guild record (reader 0x4ff300): u8 version (must be 3), u32 guild instance (stored as ID32 type 0xdeb7),
    u8 type, then a body by type (read order from the reader; no naming strings, so the fields keep neutral names)."""
    ver = r.u8()
    if ver != 3: raise ValueError(f"guild record version {ver}")
    d = {"guild_instance": r.u32(), "type": r.u8()}
    t = d["type"]
    if t == 0:
        d.update(u64=r.u64(), a=r.u8(), b=r.u32(), c=r.u8(), list1=_u32_list(r), text=r.str(), flags1=(r.u8(), r.u8()),
                 values1=[r.u32() for _ in range(3)], flags2=(r.u8(), r.u8()), values2=[r.u32() for _ in range(2)],
                 list2=_u32_list(r), values3=[r.u32() for _ in range(11)])
    elif t == 1:
        d.update(u64=r.u64(), a=r.u8(), b=r.u32(), c=r.u8(), texts=[r.str() for _ in range(3)], d=r.u8(),
                 list1=_u32_list(r), flags1=(r.u8(), r.u8()), values1=[r.u32() for _ in range(3)],
                 flags2=(r.u8(), r.u8()), values2=[r.u32() for _ in range(2)], list2=_u32_list(r),
                 values3=[r.u32() for _ in range(25)])
    elif t == 2:
        d.update(a=r.u8(), text=r.str(), list1=_u32_list(r), values=[r.u32() for _ in range(2)])
    elif t == 3:
        d["values"] = [r.u32() for _ in range(21)]
    return d
def _crafting_result(r):
    """Crafting result as read by 0x621cc0 (dispatcher 0x489250; read 2026-11-10, capture Crafting\\Craft_Window; the
    only naming string is 'result', so fields keep object offsets): u32 +0x00, +0x04, +0x08; u32 vector +0x0c (0x493900:
    encoded count + n x u32); a standard string (0x458470) parsed into the object at +0x1c (0x565350); encoded count +
    n item records (0x622290 -> 0x539f00) into +0x8c; then a plain u32 count N (0x442820) and N maps, each a plain u32
    count M (0x896020) and M x (i32 key, u32 value), into the vector at +0x9c."""
    d = {"u00": r.u32(), "u04": r.u32(), "u08": r.u32(), "list_0c": _u32_list(r), "text_1c": r.str(),
         "items_8c": [T._item_record(r) for _ in range(_enc(r))]}
    d["maps_9c"] = [[(r.i32(), r.u32()) for _ in range(r.u32())] for _ in range(r.u32())]
    return d
def _team_info(r):
    """Team info as read by 0x4f9800 (read 2026-11-10; no naming strings, so fields by object offset): ID32 +0x00,
    ID32 +0x08, the element list +0x1c (0x4fbf20: count (n+1)*1009, then n x GroupElement_c, each a u32-length
    GroupElementData protobuf read by 0x899a50; the message class from 0x4f9640 -> 0xe4cbb0), u32 +0x2c, bytes +0x30
    and +0x31, ID32 +0x10, u32 +0x18."""
    return {"id_00": r.id32(), "id_08": r.id32(),
            "elements_1c": [_proto_by_name(r, "GroupElementData") for _ in range(_enc(r))],
            "u2c": r.u32(), "b30": r.u8(), "b31": r.u8(), "id_10": r.id32(), "u18": r.u32()}
def _raid_match(r):
    """Raid match as read by 0x4f9bf0 (dispatcher 0xe2c850; read 2026-11-14, Queue D; no naming strings below
    'i_cMatch', so fields by object offset): team info (0x4f9800), a list of team infos +0x34 (0x4fbfb0: count
    (n+1)*1009, n x 0x4f9800), a map +0x44 (0x4fc040: count, per entry ID32 key + 0x4f99d0: two bytes), ID32 +0x54,
    u32 +0x5c, u8 +0x60, ID32 +0x64, u32 +0x74, ID32 +0x6c."""
    return {"team": _team_info(r), "teams_34": [_team_info(r) for _ in range(_enc(r))],
            "map_44": [(r.id32(), r.u8(), r.u8()) for _ in range(_enc(r))],
            "id_54": r.id32(), "u5c": r.u32(), "b60": r.u8(), "id_64": r.id32(), "u74": r.u32(), "id_6c": r.id32()}
def _minigame_score_list(r):
    """0x494040: count (n+1)*1009, n x (ID32 key, 5 x u32)."""
    return [{"key": r.id32(), "values": [r.u32() for _ in range(5)]} for _ in range(_enc(r))]
def _minigame_score(r):
    """Minigame score as read by 0x4facb0 (dispatcher 0x48bd70; read 2026-11-14, Queue D; fields by object offset):
    u32 +0x00, +0x04, +0x08, +0x20, the score list +0x10 (0x494040), u32 +0x0c, +0x24, +0x28, two maps (0x494400:
    count, n x (u32 key, u32)), u32 +0x4c, u64 +0x50 (0x4581e0)."""
    d = {"u00": r.u32(), "u04": r.u32(), "u08": r.u32(), "u20": r.u32(), "scores_10": _minigame_score_list(r),
         "u0c": r.u32(), "u24": r.u32(), "u28": r.u32()}
    d["map_a"] = [(r.u32(), r.u32()) for _ in range(_enc(r))]
    d["map_b"] = [(r.u32(), r.u32()) for _ in range(_enc(r))]
    d.update(u4c=r.u32(), u50=r.u64())
    return d
def _character_search_entry(r):
    """One CharacterSearchResult entry (0x74 bytes in the client) as read by 0x4f9cb0 (read 2026-11-11; no naming
    strings, so fields by object offset): a u32-length protobuf read by 0x899a50 whose message class comes from a
    virtual call on the entry (not identified, so the body is kept raw), a string (0x458470), u8 +0x28, two u32
    vectors (0x493900), u32 +0x4c, u32 +0x50, a string, u32 +0x70. UNTESTED: no capture has a non-empty result."""
    n = r.u32(); raw = bytes(r.b[r.o:r.o + n]); r.o += n
    if len(raw) != n: raise ValueError("truncated")
    return {"proto_raw": raw.hex(), "text_a": r.str(), "b28": r.u8(), "list_a": _u32_list(r), "list_b": _u32_list(r),
            "u4c": r.u32(), "u50": r.u32(), "text_b": r.str(), "u70": r.u32()}
def _tradepost_search_entry_project(r):
    """One TradepostSearchResults entry as read by 0x9c5240 (read 2026-11-10; no naming strings, fields by object
    offset): u64 +0x00, u32 +0x08, string, u32 +0x28, +0x2c, +0x30, u64 +0x38, the item (0x61a020 builds an
    InventoryGameEntry_c and reads it with 0x61ed50: u32 length + ProtoInventoryGameEntry), then u32 +0x44..+0x54."""
    d = {"u00": r.u64(), "u08": r.u32(), "text": r.str(), "u28": r.u32(), "u2c": r.u32(), "u30": r.u32(),
         "u38": r.u64(), "item": _proto_entry(r)}
    d.update({f"u{o:x}": r.u32() for o in range(0x44, 0x58, 4)})
    return d
OVERRIDES = {
    # tradepost server -> client (dispatched by the frame's source type, see dispatch_iface; read 2026-11-10, capture
    # Shopping\ActualSelling)
    # router 0xe85a60 case 3 -> 0xe86410: u8 (raw read, size 1 in the disassembly), a string parsed into an object
    # (0x565350), then 0xe86ca0: count (n+1)*1009 and n x (u32, u32, u32). No naming strings.
    "TradepostInterface.SendMailResult": lambda r: {"b0": r.u8(), "text": r.str(),
                                                    "entries": [(r.u32(), r.u32(), r.u32()) for _ in range(_enc(r))]},
    # 0xe1e5a0 (read 2026-11-11, capture Shopping\Item_Store): the catalog lists i_bMoreHits before i_cResult, but the
    # dispatcher reads the result list first (0xe34370: count (n+1)*1009, n entries of 0x74 bytes via 0x4f9cb0), then
    # the 1-byte i_bMoreHits; its "stream bad after 'i_cResult'" / "after 'i_bMoreHits'" checks follow that order
    "CSPlayerInterface.CharacterSearchResult": lambda r: {
        "i_cResult": [_character_search_entry(r) for _ in range(_enc(r))], "i_bMoreHits": r.u8()},
    # 0x486fe0 (read in full 2026-11-11): the automatic name assignment mislabelled this one (mixed nested and inline
    # checks); order from the code and its "stream bad after" checks
    "GameCharInterface.ScryShowMessageBox": lambda r: {
        "cText": r.str(), "nText1": r.u32(), "nText2": r.u32(), "nText3": r.u32(), "nTip1": r.u32(), "nTip2": r.u32(),
        "nTip3": r.u32(), "nScriptThreadCtxId": r.u32(), "cCustomName": r.str(), "nCtxCookie": r.u64()},
    # 0xe85f80: three reads checked as 'cAccessPos' (a position), then one checked as 'vMaxDistance' (a float)
    "TradepostInterface.OpenTradepost": lambda r: {"cAccessPos": r.vec3(), "vMaxDistance": r.f32()},
    # 0x9e7780 -> 0x9e7910: count (n+1)*1009, n entries of 0x58 bytes (0x9c5240)
    "TradepostInterfaceProject.TradepostSearchResults": lambda r: {
        "cSearchResults": [_tradepost_search_entry_project(r) for _ in range(_enc(r))]},
    # cabal and team messages (dispatchers read 2026-11-10, captures Group\TradeCabalGroup and Group\MoreCabal; field
    # names from the dispatchers' own "stream bad after '...'" strings, read order from the code)
    "CSPlayerInterface.YouJoinedTeam": lambda r: {"i_cTeamInfo": _team_info(r), "feedback": r.u8()},   # 0xe1e060
    "CSPlayerInterface.GuildCreated": lambda r: {"member": _guild_member(r), "guild": _guild(r)},     # 0xe25830
    "CSPlayerInterface.GuildMemberJoined": lambda r: {"memberId": r.id32(), "member": _guild_member(r)},  # 0xe22650
    "CSPlayerInterface.GuildUpdateMember": lambda r: {"i_nCharInstance": r.u32(), "i_cGuildID": r.id32(),  # 0xe25290
                                                      "i_pcMember": _guild_member(r)},
    "CSPlayerInterface.GuildUpdateOther": lambda r: {"i_nCharInstance": r.u32(), "i_cGuildID": r.id32(),   # 0xe255a0
                                                     "i_pcGuild": _guild(r)},
    # 0x9e5100: ProtoInventoryGame (0x61eca0, as in ShopData), then u32
    "GameCharInterfaceProject.GuildBankData": lambda r: {"i_cShopContent": _proto_by_name(r, "ProtoInventoryGame"),
                                                         "i_eFeedback": r.u32()},
    # 0x488db0: ProtoInventoryGameEntry (0x61ed50: u32 length + message via 0x899a50), then u32
    "GameCharInterface.TradePartnerAddedItem": lambda r: {"i_cItem": _proto_entry(r), "i_nItemPos": r.u32()},
    # id 0x35, no dispatcher log strings (the catalog has it from the name table 0x477650 only); router case 0x35 ->
    # 0x481640 (read in full 2026-11-12): u32, u32 (an ID32 passed by address), u32, ProtoInventoryGameEntry (0x61ed50),
    # u32; then the handler (vtable +0xd8). No naming strings: neutral field names. Capture Kingsmouth (Horror Show).
    "GameCharInterface.ItemBoughtBack": lambda r: {"id32": r.id32(), "u32_a": r.u32(), "item": _proto_entry(r),
                                                   "u32_b": r.u32()},
    "GameCharInterface.CraftingResultFeedback": lambda r: {"result": _crafting_result(r)},       # 0x489250 -> 0x621cc0
    "CSPlayerInterface.GuildMemberUpdate": lambda r: {"i_cElement": _guild_member(r)},           # 0xe22900
    "GameCharInterface.SendGearManagerLoadingData": lambda r: {"data": [_gear_data(r)              # 0x490670 -> 0x4944a0
                                                                         for _ in range(_enc(r))]},
    "CSPlayerInterface.GuildUpdate": lambda r: {"i_pcGuild": _guild(r), "i_pcMember": _guild_member(r),     # 0xe24b20
                                                "i_cMemberList": [_guild_member(r) for _ in range(_enc(r))]},  # 0xe34660
    "UniverseInterface.AckAuthenticate": lambda r: {"status": r.u32(), "cPlayerID": r.id32(), "address": r.str(),
                                                    "cookie": r.u32(), "result": r.u32()},
    "UniverseAgent.InitiateAuthentication": lambda r: {"username": r.str(), "nGameID": r.u32()},
    "PlayerAgent.LoginCharacter": lambda r: {"nCharInstance": r.u32(),
                                             "dataMap": [(r.str(), r.str()) for _ in range(_enc(r))],
                                             "cClientLanguage": r.str(), "regionCode": r.u16(), "ageCode": r.u16(),
                                             "genderCode": r.u16(), "igrID": r.str(), "userType": r.u32(),
                                             "serviceType": r.u32()},
    # read 2026-11-10 (capture Shopping\Auction): router 0x479330 case 0x31 -> 0x480d30: two ID32, then twice 0x61eca0
    # = ProtoInventoryGame (vtable stored before the parse) read by 0x899a50 (u32 length + bytes); field names from the
    # dispatcher's own "stream bad after '...'" strings
    "GameCharInterface.ShopData": lambda r: {"i_cShopID": r.id32(), "i_cShopParentID": r.id32(),
                                             "i_cShopContent": _proto_by_name(r, "ProtoInventoryGame"),
                                             "buybackContent": _proto_by_name(r, "ProtoInventoryGame")},
    # 0x47d5d0: the item record (0x539f00) into acgData, then u32 amount (names from the dispatcher's strings)
    "GameCharInterface.DisplayItemLootChatMessage": lambda r: {"acgData": T._item_record(r), "amount": r.u32()},
    # character creation and plastic surgery (proxies 0x9e9a20 / 0x9e9c00; record writer 0xf2f440)
    "GameCharAgentProject.SetCharacterCreationData": lambda r: {"data": _create_player_character(r, 0)},
    "GameCharAgentProject.SetSurgeryData": lambda r: {"data": _create_player_character(r, 1), "paymentTokenId": r.u8()},
    "PlayerAgent.FinishGetStartupData": lambda r: {"characterMap": [(r.u32(), r.str()) for _ in range(_enc(r))]},
    "PlayerInterface.LoginConnectReady": lambda r: {"address": r.str(), "cookie": r.u32(), "character": r.id32(),
                                                    "playfield_proxy": _blob_info(r)},
    "PlayerInterface.UpdateClientPlayerData": lambda r: {
        "account": r.u32(), "characters": [(r.u32(), _char_record(r)) for _ in range(_enc(r))],
        "pairs": [(r.u32(), r.u32()) for _ in range(_enc(r))], "fid_data": _blob_info(r), "u": r.u32()},
    "PlayerInterface.SetDimensionList": lambda r: {"dimensions": [[r.u32() for _ in range(8)] + [r.u8(), r.u32(), r.u8()]
                                                                  for _ in range(_enc(r))]},
    "PlayerInterface.SendCharacterSettingsCheckSumMap": lambda r: {"charMD5Map": [(r.u32(), r.str()) for _ in range(_enc(r))]},
    "PlayerInterface.OverrideGameTweaks": lambda r: {"overrides": [(r.str(), r.u64()) for _ in range(_enc(r))]},
    # game server (dispatcher sub-readers traced by hand)
    "UniverseInterface.SetRegionState": lambda r: {"cRegionData": {"flags": [r.u8() for _ in range(4)],     # 0x4426a0
                                                                   "f": (r.f32(), r.f32()), "flags2": [r.u8() for _ in range(3)]}},
    "GameCharInterface.ShortcutBarReply": lambda r: {"i_cShortcuts": [[r.u32() for _ in range(6)]           # 0x489480
                                                                      for _ in range(_enc(r))]},            # slot, type, ability, ...
    "GameCharInterface.SendConversationInfo": lambda r: {"partnerID": r.id32(),                            # 0x491390
                                                         "topicDepths": [(r.u32(), r.u32()) for _ in range(_enc(r))]},
    "GameCharInterface.ValidResurrectionSpots": lambda r: {"i_cPosition": r.vec3(),                       # 0x47f670
        "i_cValidResSpots": [{"position": r.vec3(), "spot": r.u32(), "playfield": r.u32(),               # 0x4939b0 / 0x6249d0
                              "u": [r.u32() for _ in range(4)], "flag": r.u8()} for _ in range(_enc(r))]},
    "GameCharInterface.AddItem": lambda r: {"inventory": r.id32(), "position": r.u32(),                  # 0x47f250
                                            "item": _proto_entry(r), "flag": r.u8()},
    # need/greed loot and team positions (dispatchers read 2026-11-14, Queue D captures; field names from each
    # dispatcher's own "stream bad after '...'" strings, read order from the code). The catalog had 0x3a-0x3c from the
    # name table only, but router 0x479330 cases 0x3a / 0x3b / 0x3c lead to 0x482160 / 0x4823b0 / 0x482730, which do
    # carry Dispatch<M> strings (pushed as immediates). 0x442820 = u32, 0x442890 = one byte, 0x61ed50 =
    # ProtoInventoryGameEntry, 0x61eca0 = ProtoInventoryGame, 0x493900 = encoded count + n x u32.
    "GameCharInterface.CharacterWonNeedGreedNotification": lambda r: {                                    # 0x482160
        "charID": r.id32(), "itemEntry": _proto_entry(r)},
    "GameCharInterface.CharacterPassedNeedGreed": lambda r: {                                             # 0x4823b0
        "charID": r.id32(), "lootbagID": r.id32(), "itemPos": r.u32(), "itemEntry": _proto_entry(r)},
    "GameCharInterface.CharacterRolledNeedGreed": lambda r: {                                             # 0x482730
        "charID": r.id32(), "lootbagID": r.id32(), "itemPos": r.u32(), "itemEntry": _proto_entry(r),
        "nRoll": r.u32(), "bNeed": r.u8()},
    # 0x481d00 / 0x482b60: ID32, u32 list (0x493900; the string calls the first one 'i_nItemPos'), ProtoInventoryGame
    "GameCharInterface.DoNeedGreedRollForItemsInLootBag": lambda r: {
        "i_cLootBagID": r.id32(), "i_nItemPos": _u32_list(r),
        "i_cFallbackLootBagItems": _proto_by_name(r, "ProtoInventoryGame")},
    "GameCharInterface.OpenDialogForLockedItemsInLootBag": lambda r: {
        "lootBagID": r.id32(), "itemPosList": _u32_list(r),
        "fallbackLootBagItems": _proto_by_name(r, "ProtoInventoryGame")},
    # 0x48b670 -> 0x493f90: count (n+1)*1009, n entries of 0x10 bytes = 4 x u32 (no names for the entry fields)
    "GameCharInterface.UpdateTeamMemberPosList": lambda r: {
        "i_cTeamMemberPosList": [[r.u32() for _ in range(4)] for _ in range(_enc(r))]},
    # 0x47d7e0: the item record (0x539f00, stream pushed, buffer in edi) into itemData; nothing else
    "GameCharInterface.HasMaxOfLimitedItem": lambda r: {"itemData": T._item_record(r)},
    # PvP matchmaking, raid, group finder, minigame and main-quest messages (read 2026-11-14, Queue D captures; open
    # since 2026-11-10 with one to three frames each in our captures). Names from the dispatchers' own strings.
    # 0xe2a010 / 0xe2a1c0 inline the PvPMatchInfo_c read that _pvp_match_info describes (0x4fbf20 list, 0x493d80 u32
    # list, block 0x4fa140, u32, ID32 only when the block's third byte is 0); the catalog layout did not use it
    "CSPlayerInterface.PvPMatchMakingYouJoinedMatch": lambda r: {"i_cMatch": _pvp_match_info(r)},
    "CSPlayerInterface.PvPMatchMakingMatchRemoved": lambda r: {"i_cMatch": _pvp_match_info(r)},
    # 0xe2a7a0 -> 0xe34850: count (n+1)*1009, n x (u32 key, one byte); then one byte
    "CSPlayerInterface.PvPMatchMakingYouAreInMatchMaking": lambda r: {
        "maps": [(r.u32(), r.u8()) for _ in range(_enc(r))], "showFifo": r.u8()},
    "CSPlayerInterface.YouJoinedRaid": lambda r: {"i_cMatch": _raid_match(r)},                       # 0xe2c850
    "CSPlayerInterface.RaidTeamJoined": lambda r: {"i_cTeam": _team_info(r)},                        # 0xe2c9b0 -> 0x4f9800
    "CSPlayerInterface.GroupFinderSignupSuccess": lambda r: {"activities": _u32_list(r), "silent": r.u8()},  # 0xe32f40
    "GameCharInterface.MinigameScoreChanged": lambda r: {"updatelist": _minigame_score_list(r)},    # 0x48bb90 -> 0x494040
    "GameCharInterface.MinigameFullScore": lambda r: {"i_cScore": _minigame_score(r)},              # 0x48bd70 -> 0x4facb0
    "GameCharInterfaceProject.ConfirmMainQuestSwitch": lambda r: {                                    # 0x9e6ae0
        "mainQuestIDsFrom": _u32_list(r), "mainQuestIDTo": r.u32()},
}

def _proto_entry(r):
    """u32 length + ProtoInventoryGameEntry (item with its template, stats and keys)."""
    n = r.u32(); raw = bytes(r.b[r.o:r.o + n]); r.o += n
    p = T._proto_setup()
    if not p: return raw.hex()
    m = p["mf"].GetMessageClass(p["msgs"]["inventorygameentry"])(); m.ParseFromString(raw)
    if m.ByteSize() != n: raise ValueError("protobuf size")
    return p["jf"].MessageToDict(m, preserving_proto_field_name=True)

def _names(full, fields):
    """Game-text names for ids in decoded RPC fields (spells, abilities, playfields, items)."""
    out = {}
    if not isinstance(fields, dict): return out
    for k, v in fields.items():
        if isinstance(v, int) and re.search(r"Spell", k): out.update(T._ldb_names(T.LDB_ABILITY, [v]))
    if full.endswith("ShortcutBarReply"):
        out.update(T._ldb_names(T.LDB_ABILITY, [e[2] for e in fields.get("i_cShortcuts", [])]))
    if full.endswith("ValidResurrectionSpots"):
        out.update(T._ldb_names(T.LDB_PLAYFIELD, [s["playfield"] for s in fields.get("i_cValidResSpots", [])]))
    if full.endswith("AddItem") and isinstance(fields.get("item"), dict):
        it = fields["item"].get("item_data", {})
        out.update(T._ldb_names(T.LDB_ITEM, [it.get("template1")]))
    return out

def _read(r, kind):
    if kind == "u8": return r.u8()
    if kind == "u16": return r.u16()
    if kind == "u32": return r.u32()
    if kind == "u64": return r.u64()
    if kind == "f32": return r.f32()
    if kind == "f64": return struct.unpack(">d", bytes(r.b[r.o:r.o + 8]))[0] if not r.__setattr__("o", r.o + 8) else None
    if kind == "str": return r.str()
    if kind == "id32": return r.id32()
    if kind == "blob": n = r.u32(); v = r.b[r.o:r.o + n]; r.o += n; return v.hex() if len(v) <= 64 else f"<{len(v)} bytes>"
    if kind == "vec3": return r.vec3()
    if kind == "quat": return tuple(r.f32() for _ in range(4))
    if kind == "u32list": return _u32_list(r)
    if kind == "geardata": return _gear_data(r)
    if kind == "strstrmap": return [(r.str(), r.str()) for _ in range(_enc(r))]
    if kind == "u32map": return [(r.u32(), r.u32()) for _ in range(_enc(r))]
    if kind == "id32list": return [r.id32() for _ in range(_enc(r))]
    if kind == "u64list": return [r.u64() for _ in range(_enc(r))]
    if kind == "strlist": return [r.str() for _ in range(_enc(r))]
    if kind == "tradepostsearch": return _tradepost_search(r)
    if kind == "tradepostsearchproject": return _tradepost_search_project(r)
    RECORDS = {"guildmember": _guild_member, "guild": _guild, "fbfriends": _fb_friends,
               "guildcommonranking": _guild_common_ranking, "guildranking": _guild_ranking, "paintball": _paintball,
               "pvpmatchinfo": _pvp_match_info, "playfieldinstancelist": _playfield_instance_list,
               "tradepostresult": _tradepost_result, "tradepostresultproject": _tradepost_result_project,
               "communityserveroptions": _community_server_options,
               "itemprice": lambda r: [r.u32(), r.u8(), r.u32(), r.u8(), r.u32()]}
    if kind in RECORDS: return RECORDS[kind](r)
    raise ValueError(kind)

# Server-to-client methods whose client handler reads no arguments (verified in the router): bytes the server sends
# have no client-side meaning, so they get their own status, never "exact".
IGNORED_BY_CLIENT = {
    # router 0x479330 case 0: calls the interface method through its vtable without the stream
    "GameCharInterface.ConnectedToCommunityServer",
}
# Server-to-client methods whose dispatcher aborts ("stream bad after ...") when the message is shorter than this:
# such a frame cannot be read by the client either.
CLIENT_MIN_BYTES = {
    "GameCharInterface.UpdateAggroStatus": 12,     # 0x47b3e0: ID32 cID (8) + u32 cCategory (4)
}

def decode_rpc(direction, dest_type, mid, args, src_type=None):
    if dispatch_iface(direction, dest_type, src_type) is None:
        return None, None, f"unknown endpoint ({dest_type:#x} from {src_type if src_type is None else hex(src_type)})"
    res = resolve(direction, dest_type, mid, src_type)
    if not res: return None, None, "unknown method"
    iface, name, entry = res
    full = f"{iface.replace('Proxy', '').replace('Dispatch', '')}.{name}"
    if full in IGNORED_BY_CLIENT:
        return full, {"bytes_not_read_by_client": len(args)}, "exact" if not args else "ignored by client"
    if len(args) < CLIENT_MIN_BYTES.get(full, 0):
        return full, {"bytes": len(args)}, "rejected by client (too short)"
    ov = OVERRIDES.get(full)
    if ov:
        r = T.R(args)
        try:
            fields = ov(r)
        except Exception as ex:
            return full, None, f"mismatch ({ex.__class__.__name__})"
        if r.done():
            nm = _names(full, fields)
            if nm: fields["names"] = nm
            return full, fields, "exact"
        return full, fields, f"mismatch ({r.o}/{len(args)})"
    lay, flags = layout_for(direction, entry, iface, mid)
    if lay is None:
        if len(args) == 0: return full, {}, "exact"          # no arguments and no dispatcher needed
        return full, None, "unhandled (layout)"
    r = T.R(args)
    try:
        fields = {n: _read(r, k) for n, k in lay}
    except Exception as ex:
        return full, None, f"mismatch ({ex.__class__.__name__})"
    for n, k in lay:                                         # Funcom naming: i_v.../i_f... are floats read as raw u32
        if k == "u32" and re.search(r"(^|_)[vf][A-Z]", n):
            fields[n] = round(struct.unpack(">f", struct.pack(">I", fields[n]))[0], 4)
    if not r.done(): return full, fields, f"mismatch ({r.o}/{len(args)})"
    nm = _names(full, fields)
    if nm: fields["names"] = nm
    return full, fields, "exact"

def iter_rpc(cap):
    """Yield (direction, method, args, fields, status) for every non-PassBlob RPC frame in a capture."""
    src = _src.split("for (cl, cp, sv, sp), dirs in conns.items():")[0]
    saved = sys.argv
    sys.argv = [saved[0], cap, "--stats"]
    ns = {"__file__": os.path.join(HERE, "decode_capture.py"), "__name__": "dc"}
    try:
        exec(compile(src, "decode_capture.py", "exec"), ns)
    finally:
        sys.argv = saved
    for key, dirs in ns["conns"].items():
        for d in ("C->S", "S->C"):
            buf, _ = ns["stream_bytes"](dirs[d])
            for ctrl, payload, ok in ns["frames"](buf):
                if ctrl: continue
                try: rl = struct.unpack_from(">I", payload, 0)[0]; route = dict(ns["pb"](payload[4:4 + rl]))
                except Exception: continue
                mid = route.get(4)
                if mid is None: continue
                args = payload[4 + rl:]
                srct = ns["eid"](route.get(2))[0] if route.get(2) is not None else None
                name, fields, st = decode_rpc(d, ns["eid"](route.get(1))[0], mid, args, srct)
                if name and "PassBlob" in name: continue
                yield d, name, args, fields, st

if __name__ == "__main__":
    src = _src.split("for (cl, cp, sv, sp), dirs in conns.items():")[0]
    stats = collections.defaultdict(collections.Counter); sample = {}
    for cap in sys.argv[1:]:
        sys.argv = [sys.argv[0], cap, "--stats"]
        ns = {"__file__": os.path.join(HERE, "decode_capture.py"), "__name__": "dc"}
        exec(compile(src, "decode_capture.py", "exec"), ns)
        for key, dirs in ns["conns"].items():
            for d in ("C->S", "S->C"):
                buf, _ = ns["stream_bytes"](dirs[d])
                for ctrl, payload, ok in ns["frames"](buf):
                    if ctrl: continue
                    try: rl = struct.unpack_from(">I", payload, 0)[0]; route = dict(ns["pb"](payload[4:4 + rl]))
                    except Exception: continue
                    dest = ns["eid"](route.get(1))[0]; mid = route.get(4)
                    if mid is None: continue
                    srct = ns["eid"](route.get(2))[0] if route.get(2) is not None else None
                    name, fields, st = decode_rpc(d, dest, mid, payload[4 + rl:], srct)
                    if name and "PassBlob" in name: continue
                    k = (d, name or f"{dest}:{mid}")
                    stats[k][st.split(" (")[0]] += 1
                    if st == "exact" and k not in sample: sample[k] = fields
    tot = collections.Counter()
    for k, c in sorted(stats.items(), key=lambda kv: -sum(kv[1].values())):
        n = sum(c.values()); tot.update(c)
        print(f"{n:6d}  {k[0]}  {k[1][:52]:52s} " + ", ".join(f"{s} {v}" for s, v in c.most_common()))
    print("TOTAL", dict(tot))
    if "--samples" in os.environ.get("RPC_ARGS_FLAGS", ""):   # SAMPLES: one decoded example per method
        for k, v in list(sample.items())[:14]: print("  ", k[1], json.dumps(v, default=str)[:160])
