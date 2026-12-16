"""For each direct caller of a proxy getter: the vtable slot called on the returned object (EAX after the call is moved
to a register, its vtable loaded, and a slot called), within the next 12 instructions. Maps slot -> method name via
the proxy class's primary vtable and the proxy log strings.

  python -I tools/ghidra/proxy_callmap.py 0x47b370 GameCodeEndpoints_n::GameCharAgentProxy_t
Appends the table to VERTICAL_SLICES.md (Slice 3); remove the old table first when regenerating."""
import os, sys, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import slice_tools as T
S, ctx = T.S, T.ctx
GETTER, CLS = int(sys.argv[1], 16), sys.argv[2]
slots = ctx["rn"].prim_vt[CLS]
def method(slot):
    f = slots[slot] if slot < len(slots) else None
    s = S.proxy_string(ctx, f) if f else None
    return (s.split("(")[0].split("::")[-1] if s else "?"), f
res = collections.defaultdict(list); unresolved = []
for caller, site in sorted(T.CALLERS.get(GETTER, ())):
    ins = S.instructions(ctx, caller)
    k = next((n for n, i in enumerate(ins) if i.address == site), None)
    if k is None: continue
    obj = {"eax"}; vt = set(); hit = None
    for i in ins[k + 1:k + 13]:
        ops = [x.strip() for x in i.op_str.split(",")]
        if i.mnemonic == "mov" and len(ops) == 2:
            d, s = ops
            if s in obj: obj.add(d)
            elif re.fullmatch(r"dword ptr \[(e[a-z]{2})\]", s) and re.fullmatch(r"dword ptr \[(e[a-z]{2})\]", s).group(1) in obj: vt.add(d)
            else:
                m = re.fullmatch(r"dword ptr \[(e[a-z]{2}) \+ (0x[0-9a-f]+)\]", s)
                if m and m.group(1) in vt: hit = int(m.group(2), 16); break
                obj.discard(d); vt.discard(d)
        if i.mnemonic == "call":
            m = re.fullmatch(r"dword ptr \[(e[a-z]{2}) \+ (0x[0-9a-f]+)\]", i.op_str)
            if m and m.group(1) in vt: hit = int(m.group(2), 16)
            break
    if hit is None: unresolved.append(caller); continue
    name, f = method(hit // 4)
    res[name].append(caller)
print(f"getter {GETTER:#x} ({CLS}): {len(T.CALLERS.get(GETTER, ()))} call sites; mapped {sum(len(v) for v in res.values())}; unresolved {len(unresolved)}")
for name, cs in sorted(res.items(), key=lambda kv: -len(kv[1])):
    print(f"   {name:40s} <- {', '.join(hex(c) for c in cs[:5])}")

import json, os
m = json.load(open(os.path.join(S.PROJ, "as_native_map.json"), encoding="utf-8"))
ui = {int(x["handler"], 16): c["as_class"].split(".")[-1] + "." + x["name"] for c in m["classes"] for x in c.get("methods", [])
      if x.get("status") == "resolved" and x.get("handler")}
formal = {int(a, 16) for a in [l.split("\t", 1)[0] for l in open(S.REVIEWS_TSV, encoding="utf-8") if l.startswith("0x")]}
CTOR = sys.argv[3] if len(sys.argv) > 3 else "?"
short = CLS.split("::")[-1]
L = ["", f"### {short} (getter `{GETTER:#x}`)", "",
     f"`{GETTER:#x}` is a lazy getter that builds the object with `{CTOR}`, the constructor that stores the `{CLS}` vtable",
     f"last at object offset 0 (tools/ghidra/find_proxy_getters.py). Mapped {sum(len(v) for v in res.values())} of "
     f"{len(T.CALLERS.get(GETTER, ()))} call sites" + (f" ({len(unresolved)} unresolved: " + ", ".join(hex(u) for u in unresolved) + ")" if unresolved else "") + ".", "",     "| Proxy method | Formal? | Callers (UI handler in parentheses) |", "|---|---|---|"]
for name, cs in sorted(res.items()):
    f = next((x for x in slots if (S.proxy_string(ctx, x) or "").split("(")[0].endswith("::" + name)), None)
    callers = ", ".join(f"`{c:#x}`" + (f" ({ui[c]})" if c in ui else "") for c in sorted(set(cs)))
    L.append(f"| {name} | {'yes' if f in formal else ''} | {callers} |")
open(os.path.join(S.PROJ, "VERTICAL_SLICES.md"), "a", encoding="utf-8", newline="\n").write("\n".join(L) + "\n")
print("ui-handler callers:", sum(1 for cs in res.values() for c in set(cs) if c in ui))
