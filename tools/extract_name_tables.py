"""Parse the generated method-name tables (one per RPC interface) into ID -> name maps.

Each table function builds a map for logging, e.g. at 0x46fbf0:
    FUN_0040cf40("UniverseInterface",0x11);   <- interface header
    local_3c = 0x5254424a;                    <- method ID
    FUN_0040cf40("Challenge",9);              <- method name
Headers are strings ending in Interface/Agent (optionally followed by Project).
Merges the result into protocol/rpc_catalog.json under "method_tables" and adds
any method missing from the proxy/dispatcher sections as a stub entry.
Usage: python -I extract_name_tables.py
"""
import os, re, json

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = os.path.join(PROJ, "decomp_raw", "functions")
si = json.load(open(os.path.join(PROJ, "strings_index.json")))
cat_path = os.path.join(PROJ, "protocol", "rpc_catalog.json")
cat = json.load(open(cat_path))

HEADER = re.compile(r"^(\w+?)(Interface|Agent)(Project)?$|^(\w+?)Project(Interface|Agent)$")
cands = set()
for lit, fns in si["strings"].items():
    if HEADER.match(lit) and not lit.startswith(("nvapi", "Get")):
        cands.update(fns)

STR = re.compile(r'FUN_0040cf40\("(\w+)",(?:0x[0-9a-f]+|\d+)\)')
ASSIGN = re.compile(r"^\s*\w+ = (0x[0-9a-f]+|\d+);")
tables = {}
for f in sorted(cands):
    body = open(os.path.join(FUNCS, f + ".c"), encoding="utf-8", errors="replace").read()
    body = body.split("not original source", 1)[-1]
    if len(STR.findall(body)) < 3:
        continue
    iface, last_id = None, None
    for line in body.splitlines():
        a = ASSIGN.match(line)
        if a:
            last_id = a.group(1)
            continue
        m = STR.search(line)
        if not m:
            continue
        s = m.group(1)
        if HEADER.match(s):
            iface, last_id = s, None
            continue
        if iface and last_id is not None:
            mid = last_id if last_id.startswith("0x") else str(int(last_id))
            tables.setdefault(iface, {}).setdefault(mid, s)
            tables[iface].setdefault("_source", f)
            last_id = None

cat["method_tables"] = tables

# Map table interface names onto catalog interface names, and add missing methods.
def cat_name(iface):
    # "UniverseInterface" -> "UniverseInterfaceDispatch" (s2c); "UniverseAgent" -> "UniverseAgentProxy" (c2s)
    if "Interface" in iface:
        return "server_to_client", iface.replace("InterfaceProject", "InterfaceProject") + "Dispatch"
    return "client_to_server", iface + "Proxy"

added = 0
for iface, entries in tables.items():
    side, cname = cat_name(iface)
    sec = cat[side].setdefault(cname, {})
    known_ids = {e.get("message_id") for e in sec.values()}
    for mid, name in entries.items():
        if mid == "_source":
            continue
        if name in sec:
            sec[name].setdefault("message_id", mid)
        elif mid not in known_ids:
            sec[name] = {"message_id": mid, "fields": [], "params": None, "functions": [],
                         "note": f"from name table {entries['_source']} only (no log strings)"}
            added += 1

json.dump(cat, open(cat_path, "w"), indent=1)
for iface, entries in sorted(tables.items()):
    print(f"{iface:30} {len(entries) - 1:4} methods  (table {entries['_source']})")
print(f"added {added} methods missing from the proxy/dispatcher sections")
