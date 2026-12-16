"""Build strings_index.json: every string literal in decomp_raw pseudocode -> functions using it,
plus each function's library label. Makes literal searches instant (tools/strq.py).
Usage: python -I build_string_index.py
"""
import os, re, json
from concurrent.futures import ProcessPoolExecutor

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNCS = os.path.join(PROJ, "decomp_raw", "functions")
LIT = re.compile(r'"((?:[^"\\\n]|\\.){1,400})"')

def work(fname):
    with open(os.path.join(FUNCS, fname), encoding="utf-8", errors="replace") as f:
        body = f.read().split("// pseudocode: provider-specific; not original source", 1)[-1]
    return fname[:-2], sorted(set(LIT.findall(body)))

if __name__ == "__main__":
    labels = {t["addr"]: t["label"] for t in json.load(open(os.path.join(PROJ, "library_tags.json")))}
    index = {}
    files = [f for f in os.listdir(FUNCS) if f.endswith(".c")]
    with ProcessPoolExecutor(max_workers=max(1, (os.cpu_count() or 2) // 2)) as ex:
        for addr, lits in ex.map(work, files, chunksize=500):
            for l in lits:
                index.setdefault(l, []).append(addr)
    json.dump({"labels": labels, "strings": index}, open(os.path.join(PROJ, "strings_index.json"), "w"))
    print(f"{len(index)} distinct literals")
