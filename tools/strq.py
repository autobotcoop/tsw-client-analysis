"""Query strings_index.json: strq.py <regex> [--label Funcom] [--max 60]
Prints matching literals with the functions (and labels) that use them."""
import os, re, sys, json, argparse

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ap = argparse.ArgumentParser()
ap.add_argument("regex"); ap.add_argument("--label"); ap.add_argument("--max", type=int, default=60)
ap.add_argument("-i", action="store_true", help="case-insensitive")
a = ap.parse_args()
d = json.load(open(os.path.join(PROJ, "strings_index.json")))
pat = re.compile(a.regex, re.I if a.i else 0)
n = 0
for lit, fns in sorted(d["strings"].items()):
    if not pat.search(lit):
        continue
    fl = [(f, d["labels"].get(f, "?")) for f in fns]
    if a.label:
        fl = [x for x in fl if x[1] == a.label]
        if not fl:
            continue
    print(f"{lit[:110]!r:115} " + " ".join(f"{f}" + ("" if l == "Funcom" else f"[{l[:10]}]") for f, l in fl[:6])
          + (" …" if len(fl) > 6 else ""))
    n += 1
    if n >= a.max:
        break
