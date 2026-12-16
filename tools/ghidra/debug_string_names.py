"""Name functions from their own debug/log strings (e.g. "PlayerAgentProxy_t::Authenticate(...) streamed payload",
"SimpleCharFullUpdateIIR_t::ReadSubClass() Received a bad stream", "UpdateTerritoryManager(): called.").

Run (main venv):  python -I tools/ghidra/debug_string_names.py
Source: strings_index.json (literal -> functions). Rules, to avoid naming a function after one it merely mentions:
  - only strings that START with "Class::Method(" or "Name():" / "Name() " count (the logging-prefix convention);
  - a function gets a name only if all its candidate strings agree on one name;
  - the name must be a prefix candidate in exactly one function (overloads / shared helpers are skipped);
  - only functions that still have default (FUN_) names and are not in our other name lists.
Writes tools/ghidra/debug_names.tsv (as_names.tsv format) and prints statistics and a sample.
"""
import os, re, json, collections, random
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
P = lambda *a: os.path.join(PROJ, *a)

idx = json.load(open(P("decomp_raw", "decompile-index.json"), encoding="utf-8"))["functions"]
default_named = {int(f["address"], 16) for f in idx if f["name"].startswith("FUN_") and f["status"] == "written"}
ours = set()
for fn in ("as_names.tsv", "net_names.tsv", "as_impl_names.tsv"):
    p = P("tools", "ghidra", fn)
    if os.path.exists(p):
        ours |= {int(l.split("\t", 1)[0], 16) for l in open(p, encoding="utf-8") if l.strip() and not l.startswith("#")}

strings = json.load(open(P("strings_index.json"), encoding="utf-8"))["strings"]
IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
QUAL = re.compile(rf"^\s*((?:{IDENT}::)+~?{IDENT})\s*\(")           # Class::Method(   (one or more qualifiers)
BARE = re.compile(rf"^\s*({IDENT})\s*\(\)\s*[:\-]")                  # Name(): ...   or   Name() - ...
BAD_FIRST = {"std", "boost", "stdext", "Concurrency", "tbb", "luabind"}   # library templates
BAD_BARE = {"main", "assert", "printf", "sprintf", "malloc", "free", "new", "delete", "operator", "Error", "Warning"}

cand = collections.defaultdict(set)        # function -> candidate names
users = collections.defaultdict(set)       # candidate name -> functions whose strings start with it
kinds = collections.Counter()
for lit, fns in strings.items():
    s = lit.replace("\\\\", "\\")
    m = QUAL.match(s)
    name = None
    if m:
        name = m.group(1)
        if name.split("::")[0] in BAD_FIRST: name = None
        else: kinds["qualified"] += 1
    else:
        m = BARE.match(s)
        if m and m.group(1) not in BAD_BARE and len(m.group(1)) >= 6:
            name = m.group(1); kinds["bare"] += 1
    if not name: continue
    for f in fns:
        a = int(f, 16) if isinstance(f, str) else int(f)
        cand[a].add(name); users[name].add(a)

def assert_only(a, name):
    """True if every use of the "<name>(" string in the function is the expression argument of the assert handler
    FUN_004643f0(expr, file, line, ...): e.g. "Mgr::GetInstance()->X()" only shows that the function CALLS it."""
    p = P("decomp_raw", "functions", f"{a:#x}.c")
    if not os.path.exists(p): return False
    src = open(p, encoding="utf-8", errors="replace").read()
    uses = [m.start() for m in re.finditer(r'"\s*' + re.escape(name) + r"\s*\(", src)]
    return bool(uses) and all(re.search(r"FUN_004643f0\(\s*$", src[max(0, u - 30):u]) for u in uses)

def main():
    rows, skipped = [], collections.Counter()
    for a, names in cand.items():
        if a not in default_named: skipped["already named / not decompiled"] += 1; continue
        if a in ours: skipped["in our name lists"] += 1; continue
        if len(names) != 1: skipped["several candidate names"] += 1; continue
        name = next(iter(names))
        if len(users[name]) != 1: skipped["name used by several functions"] += 1; continue
        if assert_only(a, name): skipped["only in an assert expression (the function calls it)"] += 1; continue
        parts = name.split("::")
        ns = "::".join(parts[:-1]) if len(parts) > 1 else "DbgName"
        rows.append((a, ns, parts[-1], f"Named from its own debug string prefix '{name}(' (tools/ghidra/debug_string_names.py)."))
    rows.sort()
    out = P("tools", "ghidra", "debug_names.tsv")
    with open(out, "w", encoding="utf-8") as f:
        f.write("# address\tnamespace\tname\tcomment\n")
        for a, ns, n, c in rows: f.write(f"{a:#x}\t{ns}\t{n}\t{c}\n")
    print(f"candidate strings: {dict(kinds)}; functions with candidates: {len(cand)}")
    print(f"skipped: {dict(skipped)}")
    print(f"names proposed: {len(rows)} -> {out}")
    random.seed(3)
    for a, ns, n, c in random.sample(rows, min(15, len(rows))):
        print(f"   {a:#x}  {ns}::{n}" if ns != "DbgName" else f"   {a:#x}  {n}")

if __name__ == "__main__":       # imported by name_anchors.py for cand / users / assert_only
    main()
