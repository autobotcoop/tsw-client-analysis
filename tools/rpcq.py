"""Look up RPC methods by interface and ID or name.
Usage: rpcq.py <interface-substring> [id|name ...]
  rpcq.py GameChar 0 2 141     -> methods with those IDs in interfaces matching 'GameChar'
  rpcq.py Universe             -> all methods of matching interfaces
"""
import os, sys, json

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
c = json.load(open(os.path.join(PROJ, "protocol", "rpc_catalog.json")))
pat = sys.argv[1].lower() if len(sys.argv) > 1 else ""
keys = set(sys.argv[2:])
for side in ("client_to_server", "server_to_client"):
    for iface, sec in sorted(c[side].items()):
        if pat not in iface.lower():
            continue
        for name, e in sorted(sec.items(), key=lambda kv: str(kv[1].get("message_id"))):
            mid = str(e.get("message_id"))
            if keys and mid not in keys and name not in keys:
                continue
            detail = e.get("params") if side == "client_to_server" else ", ".join(e.get("fields") or [])
            arrow = "C->S" if side == "client_to_server" else "S->C"
            print(f"{arrow} {iface:34} {mid:>11}  {name}({detail or ''})")
