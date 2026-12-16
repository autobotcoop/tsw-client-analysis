"""For each networking/crypto import, list the functions that reference it,
with the library label from library_tags.json and any source path they mention.
Run with the project venv. Prints a compact table; writes protocol/net_callers.json.
"""
import os, json, bisect, re, collections

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
imps = json.load(open(os.path.join(PROJ, "protocol", "net_imports.json")))
tags = json.load(open(os.path.join(PROJ, "library_tags.json")))
starts = [int(t["addr"], 16) for t in tags]
def owner(va):
    i = bisect.bisect_right(starts, va) - 1
    if i < 0: return None
    t = tags[i]
    return t if int(t["addr"], 16) <= va <= int(t["addr"], 16) + max(t["size"], 1) else None

out = {}
by_label = collections.defaultdict(lambda: collections.Counter())
for dll, lst in imps.items():
    for imp in lst:
        callers = []
        for s in imp["ref_sites"]:
            t = owner(int(s, 16))
            if t:
                paths = [n[5:] for n in t["notes"] if n.startswith("path:")]
                callers.append({"function": t["addr"], "name": t["name"], "label": t["label"], "paths": paths[:2]})
                by_label[t["label"]][f"{dll}!{imp['name']}"] += 1
        out[f"{dll}!{imp['name']}"] = callers
json.dump(out, open(os.path.join(PROJ, "protocol", "net_callers.json"), "w"), indent=1)

for lab, c in sorted(by_label.items(), key=lambda kv: -sum(kv[1].values())):
    print(f"== {lab}: {sum(c.values())} refs")
    print("   " + ", ".join(f"{k.split('!')[1]}×{v}" for k, v in c.most_common(40)))
# Funcom callers of the core socket calls, with paths
print("\n== Funcom functions calling core socket APIs")
seen = {}
for key in ["WS2_32.DLL!connect", "WS2_32.DLL!send", "WS2_32.DLL!recv", "WS2_32.DLL!WSASend", "WS2_32.DLL!WSARecv",
            "WS2_32.DLL!socket", "WS2_32.DLL!WSASocketA", "WS2_32.DLL!select", "WS2_32.DLL!sendto", "WS2_32.DLL!recvfrom"]:
    for c in out.get(key, []):
        if c["label"] == "Funcom":
            seen.setdefault(c["function"], [set(), c["paths"]])[0].add(key.split("!")[1])
for f, (apis, paths) in sorted(seen.items()):
    print(f"   {f}  {','.join(sorted(apis)):28}  {paths}")
