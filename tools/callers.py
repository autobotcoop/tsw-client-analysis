"""Find decompiled functions that mention FUN_<addr> (calls or address-of).
Usage: python -I callers.py 0x492090 [0x... more]
"""
import os, sys
from concurrent.futures import ProcessPoolExecutor

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "decomp_raw", "functions")
TOKS = [f"FUN_{int(a, 16):08x}" for a in sys.argv[1:]]
TOKS += [f"LAB_{int(a, 16):08x}" for a in sys.argv[1:]]

def work(fname):
    with open(os.path.join(ROOT, fname), encoding="utf-8", errors="replace") as f:
        body = f.read().split("not original source", 1)[-1]
    first = body.split("{", 1)[0]  # signature line: the function's own name
    return fname[:-2], [t for t in TOKS if t in body and t not in first]

if __name__ == "__main__":
    files = [f for f in os.listdir(ROOT) if f.endswith(".c")]
    with ProcessPoolExecutor(max_workers=max(1, (os.cpu_count() or 2) // 2)) as ex:
        for addr, hits in ex.map(work, files, chunksize=500):
            if hits:
                print(addr, " ".join(hits))
