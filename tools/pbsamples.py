"""Show size distribution and sample bodies (after the 17-byte PassBlob header) for PassBlob classes.
Usage: python -I pbsamples.py <passblobs.jsonl> Class [Class ...] [--n 3]
"""
import sys, os, json, struct, collections

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
names = json.load(open(os.path.join(PROJ, "protocol", "passblob_names.json")))["names"]
def cls_of(op):
    c = names.get(f"{op:#010x}")
    return c[0]["name"] if c else f"{op:#010x}"
jl = sys.argv[1]
want = [a for a in sys.argv[2:] if not a.startswith("--") and not a.isdigit()]
N = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 3
by = collections.defaultdict(list)
for line in open(jl):
    r = json.loads(line); a = bytes.fromhex(r["args_hex"])
    if len(a) < 17: continue
    by[cls_of(struct.unpack_from(">I", a, 4)[0])].append((r["dir"], a))
for c in want:
    lst = by.get(c, [])
    sizes = collections.Counter(len(a) - 17 for _, a in lst)
    print(f"== {c}: {len(lst)} instances; body sizes {sorted(sizes.items())[:12]}{' …' if len(sizes) > 12 else ''}")
    shown = set()
    for d, a in lst:
        if len(shown) >= N: break
        if len(a) in shown: continue
        shown.add(len(a))
        print(f"   {d} flag={a[16]:02x} body[{len(a) - 17}]: {a[17:17 + 80].hex(' ')}")
