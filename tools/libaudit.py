"""Type audit, part 2 (READ_ONLY): check the facts the Ghidra project holds (tools/ghidra/audit_type_facts.py) against
the compiler of each library's recipe and against the source.

  tools\\.venv\\Scripts\\python.exe -I tools\\libaudit.py --facts <facts.json> [--out <report.json>]

1. Compiler (numbers): a C translation unit with the library's real headers, defines and include folders is compiled
   by the recipe's compiler with one assertion per fact: sizeof of every named type (structures, unions, enums,
   typedefs), offsetof and sizeof of every member of every named structure and union, the value of every enumerator.
   An assertion is `typedef char chk_N[(expr) ? 1 : -1];` (C, all compilers); every failing line is a mismatch.
2. Source (types): every member type, typedef, function-pointer type and applied prototype in Ghidra is compared with
   the type the source declares (pycparser on the declarations of tools/libprotos.py), both reduced to a canonical
   form (int<bits>/uint<bits> by MSVC sizes, float<bits>, ptr(), arr(n,), func(ret;params), struct/union member names).
Writes the report (C:\\TSW_Analysis\\Ledger\\type_audit_<UTC>.json by default) and prints a summary.
"""
import os, re, sys, json, argparse, subprocess, tempfile, datetime, importlib.util
from pycparser import c_parser, c_ast
TOOLS = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("libprotos", os.path.join(TOOLS, "libprotos.py"))
LP = importlib.util.module_from_spec(spec); spec.loader.exec_module(LP)
sys.path.insert(0, os.path.join(TOOLS, "ghidra"))
import libsig as G

# the recipe's source folders (the signatures files of tools/libprotos.py do not record them)
SOURCES = {"lua_5.1.4": r"C:\Tools\libsrc\build\final\lua_src_patched",
           "zlib_1.2.5": r"C:\Tools\libsrc\dl_zlib-1.2.5\zlib-1.2.5",
           "expat_2.0.1": r"C:\Tools\libsrc\dl_expat-2.0.1\expat-2.0.1\lib",
           "libjpeg_6b": r"C:\Tools\libsrc\dl_jpeg-6b\jpeg-6b",
           "libjpeg_6b_scaleform": r"C:\Tools\libsrc\dl_jpeg-6b\jpeg-6b",
           "libpng_1.2.32": r"C:\Tools\libsrc\dl_libpng-1.2.32\libpng-1.2.32",
           "msvc_crt_2010sp1": r"C:\Tools\vc2010\VS10\VC\include",
           "curl_7.19.7": r"C:\Tools\libsrc\build\final\curl_src_patched\lib"}

BUILTIN = {"char": "int8", "signed char": "int8", "unsigned char": "uint8", "short": "int16", "short int": "int16",
           "signed short": "int16", "signed short int": "int16", "unsigned short": "uint16", "unsigned short int": "uint16",
           "int": "int32", "signed": "int32", "signed int": "int32", "unsigned": "uint32", "unsigned int": "uint32",
           "long": "int32", "long int": "int32", "signed long": "int32", "signed long int": "int32", "unsigned long": "uint32",
           "unsigned long int": "uint32", "long long": "int64", "__int64": "int64", "signed __int64": "int64",
           "unsigned long long": "uint64", "unsigned __int64": "uint64", "float": "float32", "double": "float64",
           "long double": "float64", "void": "void", "_Bool": "bool8"}


class Source:
    """pycparser view of a library's declarations: typedefs, defined structures/unions, enumerator values."""
    def __init__(self, decls):
        self.ast = c_parser.CParser().parse(decls)
        self.typedefs, self.tags, self.anon = {}, {}, []
        self.enums = LP.enum_values(self.ast)
        for n in self.ast.ext:
            if isinstance(n, c_ast.Typedef): self.typedefs[n.name] = n.type
        src = self
        class V(c_ast.NodeVisitor):
            def visit_Struct(self, node): src._comp(node, "struct"); self.generic_visit(node)
            def visit_Union(self, node): src._comp(node, "union"); self.generic_visit(node)
        V().visit(self.ast)

    def _comp(self, node, kind):
        if node.decls is None: return
        if node.name: self.tags[(kind, node.name)] = node
        else: self.anon.append((kind, node))

    def members(self, node): return [d.name for d in node.decls]

    def canon(self, t, depth=0):
        if depth > 40: return "?deep"
        if isinstance(t, (c_ast.Typename, c_ast.Decl)): return self.canon(t.type, depth + 1)
        if isinstance(t, c_ast.TypeDecl):
            x = t.type
            if isinstance(x, c_ast.IdentifierType):
                nm = " ".join(x.names)
                if nm in self.typedefs: return self.canon(self.typedefs[nm], depth + 1)
                return BUILTIN.get(nm, f"?builtin:{nm}")
            if isinstance(x, (c_ast.Struct, c_ast.Union)):
                kind = "struct" if isinstance(x, c_ast.Struct) else "union"
                node = x if x.decls is not None else self.tags.get((kind, x.name))
                if node is None: return f"{kind}:opaque:{x.name}"
                return f"{kind}:" + ",".join(d.name or "?" for d in node.decls)
            if isinstance(x, c_ast.Enum): return "enum"
        if isinstance(t, c_ast.PtrDecl): return f"ptr({self.canon(t.type, depth + 1)})"
        if isinstance(t, c_ast.ArrayDecl):
            dim = LP.const_eval(t.dim, self.enums, "array") if t.dim is not None else 0
            return f"arr({dim},{self.canon(t.type, depth + 1)})"
        if isinstance(t, c_ast.FuncDecl):
            ps = []
            for p in (t.args.params if t.args else []):
                if isinstance(p, c_ast.EllipsisParam): ps.append("..."); continue
                pt = p.type
                if isinstance(pt, c_ast.ArrayDecl): pt = c_ast.PtrDecl([], pt.type)   # array parameters decay to pointers
                c = self.canon(pt, depth + 1)
                if c == "void" and len(t.args.params) == 1: continue
                ps.append(c)
            return f"func({self.canon(t.type, depth + 1)};{','.join(ps)})"
        return f"?{type(t).__name__}"

    def composite(self, kind, name, member_names):
        """the source definition of a Ghidra composite: by tag, by typedef name, or (anonymous) by member names."""
        if (kind, name) in self.tags: return self.tags[(kind, name)], f"{kind} {name}"
        td = self.typedefs.get(name)
        if isinstance(td, c_ast.TypeDecl) and isinstance(td.type, (c_ast.Struct, c_ast.Union)):
            node = td.type if td.type.decls is not None else self.tags.get((kind, td.type.name))
            if node is not None: return node, name
        for k, node in self.anon:
            if k == kind and self.members(node) == member_names: return node, None
        return None, None


def compiler_checks(lib, sig, facts, src):
    """assertions for every numeric fact; returns (checked, [mismatch descriptions])."""
    lines, what = [], []
    def add(expr, desc): lines.append(f"typedef char chk_{len(lines)}[({expr}) ? 1 : -1];"); what.append(desc)
    for t in facts["types"]:
        if t["kind"] in ("struct", "union") and t.get("defined"):
            node, spell = src.composite(t["kind"], t["name"], [m["name"] for m in t["members"]])
            if spell is None: continue
            add(f"sizeof({spell}) == {t['length']}", f"sizeof({spell}) = {t['length']}")
            for m in t["members"]:
                if m["bitfield"] or not m["name"]: continue
                add(f"offsetof({spell}, {m['name']}) == {m['offset']}", f"offsetof({spell}, {m['name']}) = {m['offset']}")
                add(f"sizeof((({spell} *)0)->{m['name']}) == {m['length']}", f"sizeof({spell}.{m['name']}) = {m['length']}")
        elif t["kind"] == "typedef" and t["name"] in src.typedefs and not t["name"].startswith("__arr_"):
            if t["type"].startswith(("func(", "struct:opaque:", "union:opaque:")) or t["type"] == "void" or t["length"] <= 0:
                continue                                          # function types and incomplete types have no sizeof
            add(f"sizeof({t['name']}) == {t['length']}", f"sizeof({t['name']}) = {t['length']}")
        elif t["kind"] == "enum":
            for n, v in t["values"].items():
                add(f"({n}) == ({v})", f"enumerator {n} = {v}")
    vc8 = "vc2005" in sig["compiler"].lower()
    cl = LP.CL8 if vc8 else LP.CL
    env = dict(LP.ENV)
    if vc8: env.update(PATH=os.pathsep.join([os.path.join(LP.VC8, "Bin"), os.environ.get("PATH", "")]),
                       INCLUDE=os.pathsep.join([os.path.join(LP.VC8, "Include"), os.path.join(LP.SDK, "Include")]))
    head = "#include <stddef.h>\n" + "".join(f'#include "{h}"\n' for h in sig["headers"])
    failing, todo = set(), list(range(len(lines)))
    with tempfile.TemporaryDirectory() as td:
        for _ in range(50):                                       # cl stops after 100 errors: rerun the rest
            tu = os.path.join(td, "audit.c")
            body = [lines[k] if k in todo else "" for k in range(len(lines))]
            open(tu, "w").write(head + "\n".join(body) + "\n")
            first = head.count("\n") + 1
            r = subprocess.run([cl, "/nologo", "/c", "/Zs", "/W0", "/TC", *[f"/D{d}" for d in sig["defines"]],
                                f"/I{sig['source_dir']}", *[f"/I{i}" for i in sig["includes"]], tu],
                               capture_output=True, env=env, cwd=td)
            text = r.stdout.decode("latin-1") + r.stderr.decode("latin-1")
            errs = [int(m.group(1)) - first for m in re.finditer(r"audit\.c\((\d+)\)\s*:\s*(?:fatal )?error", text)]
            bad_lines = {e for e in errs if 0 <= e < len(lines)}
            other = [ln for ln in text.splitlines() if "error" in ln and not re.search(r"audit\.c\((\d+)\)", ln)]
            if other and not bad_lines: raise SystemExit(f"{lib}: the audit unit does not compile: {other[:3]}")
            if any(e < 0 for e in errs): raise SystemExit(f"{lib}: error in the headers of the audit unit: {text[:400]}")
            failing |= bad_lines
            if "C1003" not in text: break
            last = max(bad_lines) if bad_lines else -1
            todo = [k for k in todo if k > last]
    return len(lines), [what[k] for k in sorted(failing)]


def type_checks(lib, sig, facts, src):
    checked, bad = 0, []
    for t in facts["types"]:
        if t["kind"] in ("struct", "union") and t.get("defined"):
            names = [m["name"] for m in t["members"]]
            node, spell = src.composite(t["kind"], t["name"], names)
            if node is None: bad.append(f"{t['kind']} {t['name']}: no source definition"); continue
            if src.members(node) != names: bad.append(f"{t['kind']} {t['name']}: members {names} vs source {src.members(node)}"); continue
            for m, d in zip(t["members"], node.decls):
                checked += 1
                s = src.canon(d.type)
                if m["type"] != s: bad.append(f"{t['name']}.{m['name']}: ghidra {m['type']} vs source {s}")
        elif t["kind"] == "typedef" and t["name"] in src.typedefs:
            checked += 1
            s = src.canon(src.typedefs[t["name"]])
            if t["type"] != s: bad.append(f"typedef {t['name']}: ghidra {t['type']} vs source {s}")
        elif t["kind"] == "funcdef" and t["name"] in src.typedefs:
            checked += 1
            s = src.canon(src.typedefs[t["name"]])
            s = s[4:-1] if s.startswith("ptr(func(") else s
            if t["type"] != s: bad.append(f"function type {t['name']}: ghidra {t['type']} vs source {s}")
        elif t["kind"] == "enum":
            for n, v in t["values"].items():
                checked += 1
                if src.enums.get(n) != v: bad.append(f"enumerator {n}: ghidra {v} vs source {src.enums.get(n)}")
    decls = {n.name: n for n in src.ast.ext if isinstance(n, c_ast.Decl) and isinstance(n.type, c_ast.FuncDecl)}
    for f in facts["functions"]:
        checked += 1
        d = decls.get(f["name"])
        if d is None: bad.append(f"function {f['name']}: no header declaration"); continue
        s = src.canon(d.type)
        g = f"func({f['return']};{','.join(f['params'] + (['...'] if f['varargs'] else []))})"
        if g != s: bad.append(f"function {f['name']}: ghidra {g} vs source {s}")
        if f["calling_convention"] != "__cdecl": bad.append(f"function {f['name']}: calling convention {f['calling_convention']}")
    return checked, bad


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--facts", required=True); ap.add_argument("--out", default="")
    a = ap.parse_args()
    facts = json.load(open(a.facts, encoding="utf-8"))
    report = {"artifact_type": "type_audit", "script_name": "tools/libaudit.py", "run_mode": "READ_ONLY",
              "facts": a.facts, "program_sha256": facts.get("program_sha256"), "libraries": {}}
    for lib, f in facts["libraries"].items():
        sig = json.load(open(G.SIGS[lib], encoding="utf-8"))
        sig["source_dir"] = SOURCES[lib]; sig.setdefault("defines", []); sig.setdefault("includes", [])
        src = Source(sig["declarations"])
        n1, b1 = compiler_checks(lib, sig, f, src)
        n2, b2 = type_checks(lib, sig, f, src)
        report["libraries"][lib] = {"compiler_facts_checked": n1, "compiler_mismatches": b1,
                                    "type_facts_checked": n2, "type_mismatches": b2}
        print(f"{lib:22s} compiler: {n1:5d} facts, {len(b1)} mismatches | source types: {n2:5d} facts, {len(b2)} mismatches")
        for x in (b1 + b2)[:12]: print("    ", x)
    out = a.out or os.path.join(r"C:\TSW_Analysis\Ledger", f"type_audit_{datetime.datetime.now(datetime.timezone.utc):%Y%m%dT%H%M%SZ}.json")
    json.dump(report, open(out, "w", encoding="utf-8"), indent=1)
    print("wrote", out)


if __name__ == "__main__":
    main()
