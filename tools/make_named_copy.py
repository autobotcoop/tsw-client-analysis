"""Make decomp_named/: a copy of decomp_raw/functions with names applied (AS bindings, networking/data names, stat objects).

Every FUN_xxxxxxxx / LAB_xxxxxxxx token whose address is in tools/ghidra/as_names.tsv
is replaced by a flat name: AS::Game::Character::Foo -> AS_Game_Character_Foo.
This covers both a function's own header/signature and every call site. File names
stay address-based (0x<addr>.c) so the existing tools work on either folder.
If two names share one address (linker-folded code), the first row wins, as in
ApplyASNames.java. decomp_raw is only read.
Usage: python -I make_named_copy.py
"""
import os, re, sys
from concurrent.futures import ProcessPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
SRC = os.path.join(PROJ, "decomp_raw", "functions")
DST = os.path.join(PROJ, "decomp_named", "functions")
TSVS = [os.path.join(HERE, "ghidra", n) for n in ("corrections.tsv", "as_names.tsv", "net_names.tsv", "as_impl_names.tsv", "debug_names.tsv", "rtti_names.tsv", "ctor_names.tsv", "source_names.tsv", "stat_labels.tsv")]   # first row per address wins

def load_names():
    names = {}
    for tsv in TSVS:
        if not os.path.exists(tsv):
            continue
        for line in open(tsv, encoding="utf-8"):
            if line.startswith("#") or not line.strip():
                continue
            addr, ns, name, _ = line.rstrip("\n").split("\t", 3)
            a = int(addr, 16)
            if name == "<default>": continue      # corrections.tsv: removal of a wrong name; later lists may name it
            if a not in names:
                names[a] = (ns + "::" + name).replace("::", "_")
    return names

TOKEN = re.compile(r"\b(FUN|LAB|DAT)_([0-9a-f]{8})\b")
NAMES = None

def init():
    global NAMES
    NAMES = load_names()

def work(fname):
    src = os.path.join(SRC, fname)
    with open(src, encoding="utf-8", errors="surrogateescape") as f:
        txt = f.read()
    hits = 0
    def sub(m):
        nonlocal hits
        n = NAMES.get(int(m.group(2), 16))
        if n is None:
            return m.group(0)
        hits += 1
        return n
    new = TOKEN.sub(sub, txt)
    own = NAMES.get(int(fname[:-2], 16)) if fname.startswith("0x") and fname.endswith(".c") else None
    if own:
        new = new.replace("// rea decompile_all\n",
                          f"// rea decompile_all\n// renamed: {own} (was FUN_{int(fname[:-2], 16):08x}; see tools/ghidra/*.tsv)\n", 1)
    with open(os.path.join(DST, fname), "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(new)
    return hits, bool(own)

if __name__ == "__main__":
    if os.path.exists(DST) and os.listdir(DST):
        sys.exit(f"{DST} already exists and is not empty; delete it first to regenerate")
    os.makedirs(DST, exist_ok=True)
    files = [f for f in os.listdir(SRC) if f.endswith(".c")]
    names = load_names()
    total_hits = changed = own_named = 0
    with ProcessPoolExecutor(max_workers=max(1, (os.cpu_count() or 2) // 2), initializer=init) as ex:
        for hits, own in ex.map(work, files, chunksize=500):
            total_hits += hits
            changed += 1 if hits else 0
            own_named += 1 if own else 0
    with open(os.path.join(PROJ, "decomp_named", "names_index.tsv"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# address\tflat_name\thas_own_file\n")
        for a, n in sorted(names.items()):
            f.write(f"{a:#x}\t{n}\t{os.path.exists(os.path.join(SRC, f'{a:#x}.c'))}\n")
    print(f"files: {len(files)}  files with replacements: {changed}  "
          f"tokens replaced: {total_hits}  functions renamed in own file: {own_named} / {len(names)} names")
