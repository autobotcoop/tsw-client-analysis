"""Collect source-file path strings referenced by each decompiled function.

Writes src_paths.json: {function_address: [paths...]} and prints the most common
leading directory components, to design library-classification rules.
Usage: python -I collect_src_paths.py <out.json>
"""
import os, re, sys, json, collections
from concurrent.futures import ProcessPoolExecutor

ROOT = r"C:\TSW_Analysis\ghidra_work\decomp_raw\functions"
# string literals ending in a source extension
LIT = re.compile(r'"([^"\n]{2,200}?\.(?:cpp|cc|c|h|hpp|inl|cxx))"', re.I)

def work(fname):
    with open(os.path.join(ROOT, fname), encoding="utf-8", errors="replace") as f:
        txt = f.read()
    body = txt.split("// pseudocode: provider-specific; not original source", 1)[-1]
    paths = sorted(set(LIT.findall(body)))
    return fname[:-2], paths

if __name__ == "__main__":
    files = [f for f in os.listdir(ROOT) if f.endswith(".c")]
    out = {}
    with ProcessPoolExecutor(max_workers=max(1, (os.cpu_count() or 2) // 2)) as ex:
        for addr, paths in ex.map(work, files, chunksize=500):
            if paths:
                out[addr] = paths
    json.dump(out, open(sys.argv[1], "w"), indent=0)
    allp = collections.Counter(p for ps in out.values() for p in ps)
    print(f"functions with path strings: {len(out)}; distinct paths: {len(allp)}")
    def head(p, n):
        parts = re.split(r"[\\/]+", p.replace("..\\", "").replace("../", ""))
        return "\\".join(parts[:n]) if len(parts) > n else "(file only)" if len(parts) == 1 else "\\".join(parts[:-1])
    for n in (1, 2):
        c = collections.Counter()
        for ps in out.values():
            for p in set(head(p, n) for p in ps):
                c[p] += 1
        print(f"--- top dirs (depth {n}), by number of functions:")
        for k, v in c.most_common(45):
            print(f"  {v:6}  {k}")
