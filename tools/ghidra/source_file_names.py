"""Give still-unnamed functions their source file as context, from assert/log path strings (e.g. "playfieldFIIR.cpp").

Run (main venv, after rtti_names.py):  python -I tools/ghidra/source_file_names.py
Rules (inlined header code also carries .cpp paths, e.g. the GameClient.cpp accessor assert, so be conservative):
  - only ".cpp" paths (not .h/.inl); the function's strings must name exactly one .cpp file;
  - per file, functions are clustered by address (gap > MAX_GAP starts a new cluster); only the file's largest
    cluster counts as its home (code of one object file is laid out together, outliers are likely inlined code),
    and files with no dominant cluster (>= 60% of their functions, at most 4 clusters) are skipped entirely;
  - only default-named functions that no other name list covers.
Name: Src::<file stem>::f_<address>  (decompiled call sites then show e.g. Src_playfieldFIIR_f_725240).
Writes tools/ghidra/source_names.tsv.
"""
import os, re, json, collections, random
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
P = lambda *a: os.path.join(PROJ, *a)
MAX_GAP = 0x10000
MIN_SHARE, MAX_CLUSTERS = 0.6, 4     # a file's home cluster must hold >= 60% of its functions, in <= 4 clusters

idx = json.load(open(P("decomp_raw", "decompile-index.json"), encoding="utf-8"))["functions"]
default = {int(f["address"], 16) for f in idx if f["name"].startswith("FUN_") and f["status"] in ("written", "failed")}
taken = set()
for fn in ("as_names.tsv", "net_names.tsv", "as_impl_names.tsv", "debug_names.tsv", "rtti_names.tsv"):
    p = P("tools", "ghidra", fn)
    if os.path.exists(p):
        taken |= {int(l.split("\t", 1)[0], 16) for l in open(p, encoding="utf-8") if l.strip() and not l.startswith("#")}

strings = json.load(open(P("strings_index.json"), encoding="utf-8"))["strings"]
files_of = collections.defaultdict(set)          # function -> .cpp stems
users = collections.defaultdict(set)             # stem -> functions
for lit, fns in strings.items():
    for m in re.finditer(r"([A-Za-z0-9_]+)\.cpp\b", lit, re.I):
        stem = m.group(1)
        for f in fns:
            a = int(f, 16) if isinstance(f, str) else int(f)
            files_of[a].add(stem.lower()); users[stem.lower()].add(a)
display = {}
for lit in strings:
    for m in re.finditer(r"([A-Za-z0-9_]+)\.cpp\b", lit, re.I): display.setdefault(m.group(1).lower(), m.group(1))

home = {}
for stem, fs in users.items():
    xs = sorted(fs); clusters, cur = [], [xs[0]]
    for a in xs[1:]:
        if a - cur[-1] > MAX_GAP: clusters.append(cur); cur = [a]
        else: cur.append(a)
    clusters.append(cur)
    best = max(clusters, key=len)
    # inline-heavy files (an assert inlined all over the exe) have many clusters and no dominant one: skip them
    home[stem] = set(best) if len(best) >= MIN_SHARE * len(xs) and len(clusters) <= MAX_CLUSTERS else set()

def main():
    rows, stats = [], collections.Counter()
    for a, stems in files_of.items():
        if a not in default or a in taken: stats["named or not decompiled"] += 1; continue
        if len(stems) != 1: stats["several files"] += 1; continue
        stem = next(iter(stems))
        if a not in home[stem]: stats["outside the file's home cluster (likely inlined)"] += 1; continue
        nm = re.sub(r"\W", "_", display.get(stem, stem))
        rows.append((a, f"Src::{nm}", f"f_{a:x}", f"Source file {display.get(stem, stem)}.cpp (from its assert/log path string, "
                                                       f"inside the file's address cluster; tools/ghidra/source_file_names.py)."))
        stats["named"] += 1
    rows.sort()
    with open(P("tools", "ghidra", "source_names.tsv"), "w", encoding="utf-8") as fh:
        fh.write("# address\tnamespace\tname\tcomment\n")
        for r in rows: fh.write(f"{r[0]:#x}\t{r[1]}\t{r[2]}\t{r[3]}\n")
    print(dict(stats))
    print(f"names proposed: {len(rows)} in {len({r[1] for r in rows})} source files -> tools/ghidra/source_names.tsv")
    random.seed(9)
    for a, ns, n, c in random.sample(rows, min(10, len(rows))): print(f"   {a:#x}  {ns}::{n}")

if __name__ == "__main__":       # imported by name_anchors.py for files_of / home
    main()
