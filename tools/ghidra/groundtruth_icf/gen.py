"""Generate a larger random ground-truth program for the address-context scanner (deterministic: seed argument).

  python -I gen.py <outdir> [seed]

Writes <outdir>/gen_a.cpp (compiled with /GR) and <outdir>/gen_b.cpp (/GR-), namespace g. Random class families with
single, multiple (two bases; every root declares common(), so overriding it in a two-base class makes adjustor thunks)
and virtual inheritance (user constructor: vtordisp thunks); virtual destructors on some roots; bodies drawn from a
small shared pool part of the time so identical code lands in related, unrelated and RTTI-less classes, free functions
(called directly, or through const and non-const function tables in data) and non-virtual helpers."""
import os, sys, random

out, seed = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 1
rnd = random.Random(seed)
os.makedirs(out, exist_ok=True)
POOL_K = [1000 + i for i in range(10)]
POOL_E = [(7, 3), (11, 5), (13, 1), (17, 2), (19, 9)]
uid = [0]


def body(mem="v0"):
    """A function body over a member (v0, every root's first member; a two-base class uses its own member, v0 would be
    ambiguous) or a constant; pooled 35% of the time."""
    r = rnd.random()
    if r < 0.18: return f"return {rnd.choice(POOL_K)};"
    if r < 0.35: k, c = rnd.choice(POOL_E); return f"return {mem} * {k} + {c};"
    uid[0] += 1
    return f"return {mem} * {rnd.choice([23, 29, 31, 37, 41, 43, 47])} + {100000 + uid[0]};"


def free_body():
    r = rnd.random()
    if r < 0.4: return f"return {rnd.choice(POOL_K)};"
    uid[0] += 1
    return f"return {200000 + uid[0]};"


def families(prefix, n_roots, n_classes, allow_mi, allow_vi):
    """Returns (decls, defs, makers): class text, out-of-line definitions, (class, [methods callable on it])."""
    classes = {}                        # name -> dict(bases, methods(list of (name, declaring)), virtual_base)
    order = []
    for i in range(n_roots):
        c = f"{prefix}R{i}"
        ms = [("common", c)] + [(f"m{c}_{j}", c) for j in range(rnd.randint(1, 3))]
        classes[c] = {"bases": [], "vb": False, "own": ms, "over": [], "dtor": rnd.random() < 0.4, "leaf": False}
        order.append(c)
    for i in range(n_classes):
        c = f"{prefix}C{i}"
        cand = [x for x in order if not classes[x]["leaf"]]
        p = rnd.choice(cand)
        mi = allow_mi and rnd.random() < 0.15
        vi = allow_vi and not mi and rnd.random() < 0.10
        bases = [p]
        if mi:
            # second base from another family root chain: any class whose root differs
            root = lambda x: x if not classes[x]["bases"] else root(classes[x]["bases"][0])
            other = [x for x in cand if root(x) != root(p) and not classes[x]["vb"]
                     and not any(classes[b]["vb"] for b in classes[x]["bases"])]
            if other: bases.append(rnd.choice(other))
            else: mi = False
        inherited = []
        for b in bases:
            for m in all_methods(classes, b):
                if m not in inherited: inherited.append(m)
        over = [m for m in inherited if rnd.random() < 0.3]
        if mi and rnd.random() < 0.6 and ("common" not in [m for m, _ in over]):
            over.append(("common", None))           # overrides common() of both bases: an adjustor thunk
        ms = [(f"m{c}_{j}", c) for j in range(rnd.randint(0, 2))]
        classes[c] = {"bases": bases, "vb": vi, "own": ms, "over": [m for m, _ in over], "dtor": False, "leaf": vi or mi}
        order.append(c)
    decls, defs = [], []
    for c in order:
        k = classes[c]
        head = f"struct {c}" + (" : " + ", ".join(("virtual " if k["vb"] else "") + "public " + b for b in k["bases"]) if k["bases"] else "")
        lines = [head + " {"]
        if not k["bases"]: lines.append("  int v0;")
        lines.append(f"  int f_{c};")
        lines.append(f"  {c}();")
        if k["dtor"]: lines.append(f"  virtual ~{c}() {{}}")
        for m, _ in k["own"]: lines.append(f"  virtual int {m}();")
        for m in sorted(set(k["over"])): lines.append(f"  virtual int {m}();")
        lines.append("};")
        decls.append("\n".join(lines))
        init = ("v0(%d), " % rnd.randint(1, 50)) if not k["bases"] else ""
        defs.append(f"{c}::{c}() : {init}f_{c}({rnd.randint(1, 50)}) {{}}")
        for m in [m for m, _ in k["own"]] + sorted(set(k["over"])):
            defs.append(f"int {c}::{m}() {{ {body('v0' if len(k['bases']) < 2 else f'f_{c}')} }}")
    makers = [(c, sorted({m for m, _ in all_methods(classes, c)} - ({"common"} if len(classes[c]["bases"]) > 1 and "common" not in classes[c]["over"] else set()))) for c in order]
    return decls, defs, makers


def all_methods(classes, c):
    out = list(classes[c]["own"]) + [(m, c) for m in classes[c]["over"]]
    for b in classes[c]["bases"]: out += all_methods(classes, b)
    return out


def tu(prefix, n_roots, n_classes, mi, vi, n_free, n_tables, entry):
    decls, defs, makers = families(prefix, n_roots, n_classes, mi, vi)
    free = [f"int {prefix}fn{i}() {{ {free_body()} }}" for i in range(n_free)]
    helpers = []
    for i in range(n_free // 4):
        k, c = rnd.choice(POOL_E) if rnd.random() < 0.5 else (rnd.choice([53, 59, 61]), 300000 + i)
        helpers.append(f"struct {prefix}H{i} {{ int a; __declspec(noinline) int get() const {{ return a * {k} + {c}; }} }};")
    tables = []
    for t in range(n_tables):
        ents = rnd.sample(range(n_free), min(n_free, rnd.randint(2, 5)))
        const = "const " if t % 2 else ""
        tables.append(f"FP {const}{prefix}tbl{t}[] = {{ " + ", ".join(f"{prefix}fn{e}" for e in ents) + " };")
    run = [f"int {entry}(int sel) {{", "  int r = 0;"]
    for c, ms in makers:
        run.append(f"  {{ {c}* p = new {c}; " + " ".join(f"r += p->{m}();" for m in ms) + " }")
    for i in range(n_free):
        if rnd.random() < 0.5: run.append(f"  r += {prefix}fn{i}();")
    for t in range(n_tables): run.append(f"  r += {prefix}tbl{t}[sel % (sizeof({prefix}tbl{t}) / sizeof({prefix}tbl{t}[0]))]();")
    for i in range(n_free // 4): run.append(f"  {{ {prefix}H{i} h = {{ sel + {i} }}; r += h.get(); }}")
    run += ["  return r;", "}"]
    return "\n".join(["typedef int (*FP)();"] + decls + defs + free + helpers + tables + run)


a = tu("A", 40, 260, True, True, 60, 6, "run_a")
b = tu("B", 10, 50, False, False, 20, 3, "run_b")
open(os.path.join(out, "gen_a.cpp"), "w").write(
    f"// generated by gen.py seed {seed}\n#include <stdio.h>\nnamespace g {{\nint run_b(int);\n{a}\n}}\n"
    "int main(int argc, char**) { printf(\"%d\\n\", g::run_a(argc) + g::run_b(argc)); return 0; }\n")
open(os.path.join(out, "gen_b.cpp"), "w").write(f"// generated by gen.py seed {seed} (compiled /GR-)\nnamespace g {{\n{b}\n}}\n")
print("written", out)
