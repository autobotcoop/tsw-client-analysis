"""Render protocol/rpc_catalog.json as protocol/RPC_CATALOG.md.
Run after tools/extract_rpc.py and tools/extract_name_tables.py."""
import os, json

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
cat = json.load(open(os.path.join(PROJ, "protocol", "rpc_catalog.json")))
c2s, s2c = cat["client_to_server"], cat["server_to_client"]

def idkey(e):
    m = e.get("message_id")
    try:
        return int(m, 0) if isinstance(m, str) else 1 << 40
    except ValueError:
        return 1 << 40

L = ["# TSW RPC catalog\n",
     "Recovered from `TheSecretWorldDX11.exe`:",
     "- client→server parameter lists: verbatim C++ from the generated proxies' log strings (`tools/extract_rpc.py`)",
     "- server→client field names: in the order the generated dispatchers read them",
     "- message IDs: from proxy `send(stream, id)` calls and dispatcher routers, cross-checked against the generated "
     "method-name tables (`tools/extract_name_tables.py`; 588/588 agree)",
     "- entries marked *(name table only)* have an ID and name but no logged parameters/fields\n",
     "ID scheme: Player and Universe server→client use 32-bit hashes; method indexes 0..N elsewhere "
     "(including Universe client→server). See `PROTOCOL.md` for framing and routing.\n",
     "| Interface | Direction | Messages | With params/fields |", "|---|---|---|---|"]
for name, sec, d in [(k, v, "client → server") for k, v in sorted(c2s.items())] + \
                    [(k, v, "server → client") for k, v in sorted(s2c.items())]:
    L.append(f"| `{name}` | {d} | {len(sec)} | {sum(1 for e in sec.values() if e.get('params') or e.get('fields'))} |")
for title, side in (("client → server", c2s), ("server → client", s2c)):
    for iface, ms in sorted(side.items()):
        L.append(f"\n## {iface} ({title})\n")
        for meth, e in sorted(ms.items(), key=lambda kv: (idkey(kv[1]), kv[0])):
            mid = e.get("message_id") or "?"
            fns = ", ".join(f"`{f}`" for f in (e.get("functions") or [])[:2])
            if side is c2s:
                desc = f"`{meth}({e['params']})`" if e.get("params") is not None else f"`{meth}` *(name table only)*"
            else:
                desc = f"`{meth}`: " + (", ".join(e["fields"]) if e.get("fields") else "*(name table only)*" if e.get("note") else "—")
            L.append(f"- `{mid}` {desc}" + (f" · {fns}" if fns else ""))
open(os.path.join(PROJ, "protocol", "RPC_CATALOG.md"), "w", encoding="utf-8").write("\n".join(L) + "\n")
print("c2s", sum(len(v) for v in c2s.values()), "s2c", sum(len(v) for v in s2c.values()))
