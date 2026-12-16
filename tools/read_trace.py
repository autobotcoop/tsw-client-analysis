"""Reduce a decompiled deserializer to its sequence of stream reads, loops and calls.

Recognized (TSW client): FUN_00896020(&x, N) = read N raw bytes (then byte-swapped if BE flag),
FUN_00442820() = read u32, FUN_004581e0() = read u64. Logging/assert blocks are dropped.
Usage: python -I read_trace.py 0x73c830 [--calls]
"""
import os, re, sys

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
addr = int(sys.argv[1], 16)
src = open(os.path.join(PROJ, "decomp_raw", "functions", f"{addr:#x}.c"), encoding="utf-8", errors="replace").read()
lines = src.split("not original source", 1)[-1].splitlines()
NOISE = re.compile(r"FUN_0040(ce70|b730|b430|d0b0|2300|b980|cdf0|cd70)|FUN_0046(ee80|5fd0|6040)|FUN_00883070|"
                   r"FUN_010f5cc7|FUN_004643f0|vftable|FUN_00402890|FUN_00882d10|__security")
depth = 0
out = []
for ln in lines:
    s = ln.strip()
    if not s or NOISE.search(s):
        continue
    ind = "  " * max(0, depth)
    m = re.search(r"FUN_00896020\(([^,]+),(0x[0-9a-f]+|\d+)\)", s)
    if m:
        out.append(f"{ind}read {int(m.group(2), 0)}B -> {m.group(1).strip()}")
    elif "FUN_00442820()" in s:
        out.append(f"{ind}read u32  ({s[:60]})")
    elif "FUN_004581e0()" in s:
        out.append(f"{ind}read u64  ({s[:60]})")
    elif re.match(r"(do \{|while|for \(|if \(0 < |\} while)", s):
        out.append(f"{ind}{s[:90]}")
    elif "--calls" in sys.argv and re.search(r"FUN_[0-9a-f]{8}\(", s):
        out.append(f"{ind}call {s[:90]}")
    elif re.search(r"(0x64|100 <)", s) and "if" in s:
        out.append(f"{ind}{s[:90]}")
    depth += s.count("{") - s.count("}")
# Collapse only duplicated structural lines (loop headers etc.). Never collapse reads:
# consecutive identical reads (e.g. 8 x "read u32") are real, separate fields.
prev = None
for o in out:
    if o != prev or o.lstrip().startswith("read"):
        print(o)
    prev = o
