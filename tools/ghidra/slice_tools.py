"""Read-only helpers for vertical slices (VERTICAL_SLICES.md): direct call graph (E8 rel32), callers/callees, backward/forward BFS with
each function's own strings, vtable bindings and formal name (from reviews.tsv)."""
import os, re, sys, json, struct, pickle, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
CACHE = os.path.join(os.environ["TEMP"], "tsw_callgraph.pkl")   # local cache, not in git
ctx = S.context()
img, B = ctx["img"], ctx["B"]

def build():
    if os.path.exists(CACHE): return pickle.load(open(CACHE, "rb"))
    text = next(s for s in ctx["rn"].pe.sections if s.Name.rstrip(b"\0") == b".text")
    t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
    starts = sorted(ctx["body"]); import bisect
    ends = {a: max(e for _, e in ctx["body"][a]) for a in starts}
    def func_of(va):
        i = bisect.bisect_right(starts, va) - 1
        if i < 0: return None
        a = starts[i]
        return a if any(s <= va <= e for s, e in ctx["body"][a]) else None
    callers, callees = collections.defaultdict(set), collections.defaultdict(set)
    o = t0
    while True:
        o = img.find(b"\xe8", o, t1)
        if o == -1: break
        tgt = B + o + 5 + struct.unpack_from("<i", img, o + 1)[0]
        if tgt in ctx["body"]:
            f = func_of(B + o)
            if f: callers[tgt].add((f, B + o)); callees[f].add((tgt, B + o))
        o += 1
    g = (dict(callers), dict(callees)); pickle.dump(g, open(CACHE, "wb")); return g

CALLERS, CALLEES = build()
REVIEWED = S.read_reviews()

def describe(a):
    strs = [x.strip()[:80] for x in ctx["own"].get(a, []) if re.search(r"[A-Za-z]{4}", x)][:3]
    vt = [(c, s) for c, _, s in ctx["rn"].vt_slots.get(a, [])][:2]
    return f"{a:#x} vt={vt} strings={strs}"

def back(a, depth=3, limit=6):
    """Backward BFS over direct callers."""
    seen, frontier = {a}, [a]
    for d in range(depth):
        nxt = []
        for f in frontier:
            for c, site in sorted(CALLERS.get(f, ()))[:limit]:
                print("  " * (d + 1) + f"<- {describe(c)} (call at {site:#x})")
                if c not in seen: seen.add(c); nxt.append(c)
        frontier = nxt

if __name__ == "__main__":
    for x in sys.argv[1:]:
        print("==", describe(int(x, 16)))
        back(int(x, 16), depth=3)
