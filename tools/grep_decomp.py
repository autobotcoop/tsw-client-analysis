"""Search decomp_raw/functions/*.c for a regex; print file:line:text (truncated)."""
import os, re, sys

root = r"C:\TSW_Analysis\ghidra_work\decomp_raw\functions"
pat = re.compile(sys.argv[1])
maxhits = int(sys.argv[2]) if len(sys.argv) > 2 else 200
hits = 0
for name in os.listdir(root):
    with open(os.path.join(root, name), encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f, 1):
            if pat.search(line):
                print(f"{name}:{i}:{line.strip()[:200]}")
                hits += 1
                if hits >= maxhits:
                    sys.exit(0)
