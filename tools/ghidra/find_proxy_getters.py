"""Find constructors of each proxy class (functions that store the class's vtable at object offset 0 last) and the
direct callers of those constructors, with sizes; lazy getters (like 0x47b370 for GameCharAgentProxy_t) are small
callers. Read-only.  python -I tools/ghidra/find_proxy_getters.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import slice_tools as T
S, ctx = T.S, T.ctx
cd = S.load_module("cd", os.path.join(S.GH, "ctor_dtor_names.py"))
CLASSES = ["BassiNet_n::PlayerAgentProxy_t", "BassiNet_n::CSPlayerAgentProxy_t", "BassiNet_n::GameAgentProxy_t",
           "GameCodeEndpoints_n::GameCharAgentProjectProxy_t", "universe::UniverseAgentProxy_t"]
CLASSES += [c for c in ctx["rn"].prim_vt if c.split("::")[-1].startswith("TradepostAgent") and c.endswith("Proxy_t")]
size = {a: sum(e - s + 1 for s, e in rs) for a, rs in ctx["body"].items()}
for cls in CLASSES:
    ctors = [f for f, st in cd.stores.items()
             if [c for _, c, o, d in sorted(st) if o == 0 and d == 0][-1:] == [cls]]
    print(f"== {cls}: constructors {[hex(c) for c in ctors]}")
    for c in ctors:
        for caller, site in sorted(T.CALLERS.get(c, ()))[:6]:
            print(f"     ctor {c:#x} <- {caller:#x} size {size.get(caller)} callers-of-caller {len(T.CALLERS.get(caller, ()))}")
