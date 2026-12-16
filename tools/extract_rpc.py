"""Extract the RPC interface from generated proxy/dispatch log strings.

Client -> server (proxies):
    "<X>AgentProxy_t::<Method>(<C++ params>) streamed payload of size ..."
Server -> client (dispatchers):
    "<X>InterfaceDispatch_t::Dispatch<Msg>() not possible, stream bad after '<field>'! ..."
Field order for a dispatcher is its read order from the disassembly (protocol/dispatch_field_order.json, written by
tools/ghidra/dispatch_field_order.py); without that file, the order in which the strings appear in the decompiled code.

Writes protocol/rpc_catalog.json and protocol/RPC_CATALOG.md.
Usage: python -I extract_rpc.py
"""
import os, re, json, collections

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = os.path.join(PROJ, "decomp_raw", "functions")
si = json.load(open(os.path.join(PROJ, "strings_index.json")))

PROXY = re.compile(r"^(\w+?)_t::(\w+)\((.*?)\) streamed payload of size")
DISP = re.compile(r"^(\w+?)_t::Dispatch(\w+)\(\) not possible, stream bad after \\'(\w+)\\'")
DISP_ANY = re.compile(r"(\w+?)_t::Dispatch(\w+)\(\) not possible, stream bad after \\'(\w+)\\'")

proxies = collections.defaultdict(dict)    # iface -> method -> {...}
for lit, fns in si["strings"].items():
    m = PROXY.match(lit)
    if m:
        iface, meth, params = m.groups()
        proxies[iface][meth] = {"params": params.replace("\\'", "'"), "functions": sorted(fns)}

# dispatchers: read each function once to keep field order
disp_funcs = set()
for lit, fns in si["strings"].items():
    if DISP.match(lit):
        disp_funcs.update(fns)
dispatch = collections.defaultdict(dict)  # iface -> msg -> {...}
for f in sorted(disp_funcs):
    body = open(os.path.join(FUNCS, f + ".c"), encoding="utf-8", errors="replace").read()
    for iface, msg, field in DISP_ANY.findall(body):
        e = dispatch[iface].setdefault(msg, {"fields": [], "functions": []})
        if field not in e["fields"]:
            e["fields"].append(field)
        if f not in e["functions"]:
            e["functions"].append(f)

# Read order: the text order above follows the decompiler's if/else layout, which emits nested checks innermost-first
# (129 dispatchers came out reversed, 4 otherwise reordered; audit 2026-11-11). Where tools/ghidra/dispatch_field_order.py
# placed every field from the disassembly, its order replaces the text order; elsewhere the text order stays and the
# entry is marked "field_order": "decompiler text".
_FO = os.path.join(PROJ, "protocol", "dispatch_field_order.json")
_fo = json.load(open(_FO, encoding="utf-8")) if os.path.exists(_FO) else {}
for iface, ms in dispatch.items():
    for msg, e in ms.items():
        o = _fo.get(iface, {}).get(msg)
        if o and o["complete"] and sorted(o["order"]) == sorted(e["fields"]):
            e["fields"] = list(o["order"]); e["field_order"] = "disassembly"
        elif len(e["fields"]) > 1:
            e["field_order"] = "decompiler text"

# messages that a dispatcher handles but never logs a field (no-payload messages) won't show up;
# also collect bare "Dispatch<Msg>" names seen anywhere for completeness
DNAME = re.compile(r"^(\w+?)_t::Dispatch(\w+)\(\)")
for lit, fns in si["strings"].items():
    m = DNAME.match(lit)
    if m and m.group(2) not in dispatch[m.group(1)]:
        dispatch[m.group(1)][m.group(2)] = {"fields": [], "functions": sorted(fns), "note": "no field strings"}

# ---- message IDs -------------------------------------------------------------
# Proxies end with a virtual send: (**(code **)*in_ECX)(stream, 0xIDIDIDID)
SEND = re.compile(r"\(\*\*\(code \*\*\)\*\w+\)\([^;]*?,\s*(0x[0-9a-f]+|\d+)\)\s*;")
for iface, ms in proxies.items():
    for meth, e in ms.items():
        ids = set()
        for f in e["functions"]:
            body = open(os.path.join(FUNCS, f + ".c"), encoding="utf-8", errors="replace").read()
            ids.update(SEND.findall(body.split("not original source", 1)[-1]))
        e["message_id"] = sorted(ids)[0] if len(ids) == 1 else (sorted(ids) or None)

# Dispatch routers: functions that compare param_1 against constants and then call a
# known dispatcher function. Pair each comparison with the next FUN_ call after it.
disp_by_func = {}
for iface, ms in dispatch.items():
    for msg, e in ms.items():
        for f in e["functions"]:
            disp_by_func[f] = (iface, msg)
# Two router shapes: `if (param_1 == 0xHASH)` (Player/Universe, hashed IDs) and
# `switch(param_1) { case N: ... }` (all other interfaces, sequential method indexes).
CMP = re.compile(r"param_\d+ == (0x[0-9a-f]+|\d+)\)|^\s*case (0x[0-9a-f]+|\d+):")
CALL = re.compile(r"\bFUN_([0-9a-f]{8})\(")
routers = {}
for fname in os.listdir(FUNCS):
    with open(os.path.join(FUNCS, fname), encoding="utf-8", errors="replace") as fh:
        txt = fh.read()
    if txt.count("param_1 == 0x") < 3 and txt.count("case ") < 3:
        continue
    lines = txt.split("not original source", 1)[-1].splitlines()
    pairs = []
    for i, line in enumerate(lines):
        m = CMP.search(line)
        if not m:
            continue
        mid = m.group(1) or m.group(2)
        if not mid.startswith("0x"):
            mid = str(int(mid))
        for nxt in lines[i + (0 if m.group(1) else 1):i + 6]:
            if nxt.strip().startswith("case ") and nxt is not line:
                break  # fell into the next case without a call
            c = CALL.search(nxt)
            if c:
                tgt = f"{int(c.group(1), 16):#x}"
                if tgt in disp_by_func:
                    pairs.append((mid, tgt))
                break
    if pairs:
        routers[fname[:-2]] = pairs
        for mid, tgt in pairs:
            iface, msg = disp_by_func[tgt]
            dispatch[iface][msg]["message_id"] = mid
            dispatch[iface][msg]["router"] = fname[:-2]

cat = {"client_to_server": proxies, "server_to_client": dispatch, "routers": routers}
json.dump(cat, open(os.path.join(PROJ, "protocol", "rpc_catalog.json"), "w"), indent=1)

L = ["# TSW RPC catalog\n",
     "Recovered from generated proxy (client→server) and dispatcher (server→client) log strings in "
     "`TheSecretWorldDX11.exe` (`tools/extract_rpc.py`). Parameter lists are verbatim C++ from the strings; "
     "dispatcher fields are listed in the order the generated code reads them, taken from the disassembly "
     "(`tools/ghidra/dispatch_field_order.py`). Message IDs and wire "
     "encoding are not in this file yet.\n"]
L.append("| Interface | Direction | Messages |\n|---|---|---|")
for iface, ms in sorted(proxies.items()):
    L.append(f"| `{iface}` | client → server | {len(ms)} |")
for iface, ms in sorted(dispatch.items()):
    L.append(f"| `{iface}` | server → client | {len(ms)} |")
for iface, ms in sorted(proxies.items()):
    L.append(f"\n## {iface} (client → server)\n")
    for meth, e in sorted(ms.items()):
        L.append(f"- `{e.get('message_id') or '?'}` `{meth}({e['params']})` · {', '.join('`'+f+'`' for f in e['functions'][:3])}")
for iface, ms in sorted(dispatch.items()):
    L.append(f"\n## {iface} (server → client)\n")
    for msg, e in sorted(ms.items()):
        flds = ", ".join(e["fields"]) if e["fields"] else "—"
        L.append(f"- `{e.get('message_id') or '?'}` `{msg}`: {flds} · {', '.join('`'+f+'`' for f in e['functions'][:3])}")
open(os.path.join(PROJ, "protocol", "RPC_CATALOG.md"), "w", encoding="utf-8").write("\n".join(L) + "\n")

print("client -> server:")
for iface, ms in sorted(proxies.items(), key=lambda kv: -len(kv[1])):
    print(f"  {iface:36} {len(ms):4} methods  ids: {sum(1 for e in ms.values() if isinstance(e.get('message_id'), str))}")
print("server -> client:")
for iface, ms in sorted(dispatch.items(), key=lambda kv: -len(kv[1])):
    print(f"  {iface:36} {len(ms):4} messages  ({sum(1 for e in ms.values() if e['fields'])} with fields)  "
          f"ids: {sum(1 for e in ms.values() if e.get('message_id'))}")
print("routers:", {k: len(v) for k, v in routers.items()})
