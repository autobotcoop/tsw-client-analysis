"""Library prototypes and layouts (READ_ONLY towards the exe, the Ghidra project and the library sources).

  tools\\.venv\\Scripts\\python.exe -I tools\\libprotos.py --lib lua_5.1.4 --src <source dir> --headers lua.h,lauxlib.h,...
      --out <signatures.json>

For SOP Rev 1.12 (library signatures, decided by the user on 2026-11-10):
1. every .c file of --src is preprocessed by the recipe's compiler (VC++ 2010 SP1 cl /EP /X) against the stand-in
   headers in tools/stub_inc; function bodies are dropped; pycparser reads the declarations: per function its
   prototype, linkage (static or external), parameters (name, C type, stack slots) and return type;
2. a translation unit including --headers is preprocessed the same way; its body-free text is the declaration source
   that Ghidra's C parser reads (commit_lib_signatures.py);
3. the same headers are compiled by cl in C++ mode with /d1reportAllClassLayout against the compiler's real headers:
   the size and member offsets of every structure and union, as the compiler lays them out.
Writes --out (JSON) only.
"""
import os, re, sys, json, glob, hashlib, argparse, subprocess, tempfile
from pycparser import c_parser, c_ast, c_generator

VC = r"C:\Tools\vc2010\VS10"; SDK = r"C:\Tools\vc2010\SDK71"
CL = os.path.join(VC, "VC", "bin", "cl.exe")
VC8 = r"C:\Tools\vc2005\SOURCEDIR\Microsoft SDKs\Windows\v6.0\VC"     # VC++ 2005 SP1 (14.00.50727.762), the recipe of
CL8 = os.path.join(VC8, "Bin", "cl.exe")                               # libpng and Scaleform's libjpeg
STUB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stub_inc")
ENV = dict(os.environ, PATH=os.pathsep.join([os.path.join(VC, "VC", "bin"), os.path.join(VC, "Common7", "IDE"),
                                             os.environ.get("PATH", "")]),
           INCLUDE=os.pathsep.join([os.path.join(VC, "VC", "include"), os.path.join(SDK, "Include")]))
gen = c_generator.CGenerator()
sha = lambda b: hashlib.sha256(b).hexdigest()


DEFS, INCS = [], []                                 # the recipe's /D defines and extra include folders (--defines, --includes)
REAL = [False]                                      # --real-headers: the compiler's own headers instead of tools/stub_inc


def remove_balanced(text, word):
    """remove every `word(...)` with balanced parentheses."""
    out, i = [], 0
    while True:
        j = text.find(word, i)
        if j < 0: out.append(text[i:]); break
        k = j + len(word)
        while k < len(text) and text[k] in " \t\n": k += 1
        if k >= len(text) or text[k] != "(": out.append(text[i:k]); i = k; continue
        depth, m = 0, k
        while m < len(text):
            depth += text[m] == "("; depth -= text[m] == ")"; m += 1
            if depth == 0: break
        out.append(text[i:j]); i = m
    return "".join(out)


def sanitize_real(text):
    """Microsoft extensions that pycparser and Ghidra's C parser cannot read: __declspec(...) and __pragma(...)
    removed, __int64/__int32/__int16/__int8 as standard types, __w64/__ptr32/__ptr64/__unaligned/__restrict removed."""
    for w in ("__declspec", "__pragma", "_Pragma"): text = remove_balanced(text, w)
    text = re.sub(r"^\s*\[[^\n]*\]\s*$", "", text, flags=re.M)         # attribute-only lines (sal.h's [source_annotation_attribute(...)])
    text = re.sub(r"\bunsigned\s+__int64\b", "unsigned long long", text)
    text = re.sub(r"\b__int64\b", "long long", text); text = re.sub(r"\b__int32\b", "int", text)
    text = re.sub(r"\b__int16\b", "short", text); text = re.sub(r"\b__int8\b", "char", text)
    return re.sub(r"\b(__w64|__ptr32|__ptr64|__unaligned|__restrict|__clrcall|__stdcall|__fastcall|__thiscall|_cdecl|_stdcall|_fastcall)\b", "", text)


def non_cdecl(text):
    """names of functions whose declaration mentions __stdcall / __fastcall / __thiscall anywhere (the function
    itself, or a function-pointer parameter): sanitize_real removes the keyword for parsing, so these are not typed."""
    out = set()
    for chunk in re.split(r";", re.sub(r"\{[^{}]*\}", ";", text)):
        if re.search(r"\b(__stdcall|__fastcall|__thiscall|_stdcall|_fastcall)\b", chunk):
            m = re.search(r"\b(?!__stdcall|__fastcall|__thiscall|__cdecl|_stdcall|_fastcall|_cdecl)([A-Za-z_]\w*)\s*\(", chunk)
            if m: out.add(m.group(1))
    return sorted(out)


def preprocess(path, src):
    if REAL[0]:
        r = subprocess.run([CL, "/nologo", "/EP", *[f"/D{d}" for d in DEFS], f"/I{src}", *[f"/I{i}" for i in INCS], path],
                           capture_output=True, env=ENV)
        if r.returncode: raise SystemExit(f"cl /EP failed on {path}: {r.stderr.decode(errors='replace')[:300]}")
        return r.stdout.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")
    r = subprocess.run([CL, "/nologo", "/EP", "/X", *[f"/D{d}" for d in DEFS], f"/I{STUB}", f"/I{src}",
                        *[f"/I{i}" for i in INCS], path], capture_output=True, env=ENV)
    if r.returncode: raise SystemExit(f"cl /EP failed on {path}: {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")


def strip_bodies(text):
    """Turn function definitions into declarations; keep struct/union/enum bodies and initialisers (string and
    character literals are skipped while matching braces)."""
    out, i, n, start, decl_start = [], 0, len(text), 0, 0
    while i < n:
        ch = text[i]
        if ch in "\"'":
            q = ch; i += 1
            while i < n and text[i] != q: i += 2 if text[i] == "\\" else 1
            i += 1; continue
        if ch == "{":
            head = re.sub(r"\s+", " ", text[decl_start:i]).strip()
            j, depth = i + 1, 1
            while j < n and depth:
                cj = text[j]
                if cj in "\"'":
                    q = cj; j += 1
                    while j < n and text[j] != q: j += 2 if text[j] == "\\" else 1
                elif cj == "{": depth += 1
                elif cj == "}": depth -= 1
                j += 1
            if re.search(r"\)\s*$", head) and "=" not in head and not re.match(r"^(typedef|struct|union|enum)\b", head):
                out.append(text[start:i] + ";\n"); start = j; decl_start = j
            i = j; continue
        if ch == ";": decl_start = i + 1
        i += 1
    out.append(text[start:])
    # preprocessor leftovers are dropped except #pragma pack, which sets structure packing (kept for both parsers)
    return re.sub(r"\b__inline\b|\b__forceinline\b|\b__cdecl\b", "",
                  re.sub(r"^\s*#(?!\s*pragma\s+pack\b).*$", "", "".join(out), flags=re.M))


def parse_functions(text, fname, typedefs):
    ast = c_parser.CParser().parse(text, filename=fname)
    funcs = {}
    for node in ast.ext:
        if isinstance(node, c_ast.Typedef): typedefs[node.name] = node.type
        if isinstance(node, c_ast.Decl) and isinstance(node.type, c_ast.FuncDecl):
            prev = funcs.get(node.name)
            funcs[node.name] = (node, "static" in (node.storage or []) or bool(prev and prev[1]))
    return funcs


def resolve(t, typedefs):
    for _ in range(12):
        if isinstance(t, c_ast.TypeDecl) and isinstance(t.type, c_ast.IdentifierType) and " ".join(t.type.names) in typedefs:
            t = typedefs[" ".join(t.type.names)]
        else: break
    return t


def describe(decl, typedefs):
    fd = decl.type; ps = fd.args.params if fd.args else []
    params, slots, var, why = [], 0, False, None
    if len(ps) == 1 and isinstance(ps[0], c_ast.Typename) and gen.visit(ps[0]).strip() == "void": ps = []
    for p in ps:
        if isinstance(p, c_ast.EllipsisParam): var = True; continue
        r = resolve(p.type, typedefs)
        if isinstance(r, (c_ast.PtrDecl, c_ast.ArrayDecl, c_ast.FuncDecl)) or \
           (isinstance(r, c_ast.TypeDecl) and isinstance(r.type, c_ast.Enum)): n = 1
        elif isinstance(r, c_ast.TypeDecl) and isinstance(r.type, c_ast.IdentifierType):
            n = 2 if " ".join(r.type.names) in ("double", "long double", "long long", "unsigned long long", "__int64") else 1
        else: n = None; why = "structure or union passed by value"
        params.append({"name": getattr(p, "name", None), "type": gen.visit(p.type).strip() if not hasattr(p, "name") or not p.name
                       else gen.visit(p).strip(), "slots": n})
        slots += n or 0
    proto = gen.visit(decl).strip()
    proto = re.sub(r"^(static|extern)\s+", "", proto) + ";"
    return {"prototype": proto, "params": params, "slots": None if why else slots, "varargs": var, "why": why}


def const_eval(v, vals, what):
    """Integer constant expressions in enumerators: literals, earlier enumerators, unary - + ~ !, binary arithmetic,
    shifts and bitwise operators, casts."""
    if isinstance(v, c_ast.Constant):
        s = v.value.rstrip("uUlL")
        return ord(s[1]) if s.startswith("'") and len(s) == 3 else int(s, 0)
    if isinstance(v, c_ast.ID) and v.name in vals: return vals[v.name]
    if isinstance(v, c_ast.UnaryOp) and v.op == "sizeof" and isinstance(v.expr, c_ast.Constant) and v.expr.type == "string":
        return len(v.expr.value[1:-1].encode().decode("unicode_escape")) + 1      # sizeof("...") counts the NUL
    if isinstance(v, c_ast.UnaryOp):
        x = const_eval(v.expr, vals, what)
        return {"-": -x, "+": x, "~": ~x, "!": int(not x)}[v.op]
    if isinstance(v, c_ast.BinaryOp):
        x, y = const_eval(v.left, vals, what), const_eval(v.right, vals, what)
        ops = {"+": x + y, "-": x - y, "*": x * y, "<<": x << y if y >= 0 else 0, ">>": x >> y if y >= 0 else 0,
               "|": x | y, "&": x & y, "^": x ^ y}
        if v.op in ops: return ops[v.op]
        if v.op in ("/", "%") and y: return int(x / y) if v.op == "/" else x - int(x / y) * y
    if isinstance(v, c_ast.Cast): return const_eval(v.expr, vals, what)
    raise SystemExit(f"enumerator {what}: value is not an integer constant expression")


def enum_values(ast):
    """name -> value of every enumerator (sequential, or explicit integer constants / earlier enumerators)."""
    vals = {}
    class V(c_ast.NodeVisitor):
        def visit_Enum(self, node):
            nxt = 0
            for e in (node.values.enumerators if node.values else []):
                if e.value is not None: nxt = const_eval(e.value, vals, e.name)
                vals[e.name] = nxt; nxt += 1
    V().visit(ast)
    return vals


def fix_array_dims(ast, vals):
    """Ghidra's C parser does not evaluate enumerators in array sizes: replace them by their integer values."""
    n = [0]
    class A(c_ast.NodeVisitor):
        def visit_ArrayDecl(self, node):
            if isinstance(node.dim, c_ast.ID) and node.dim.name in vals:
                node.dim = c_ast.Constant("int", str(vals[node.dim.name])); n[0] += 1
            self.generic_visit(node)
    A().visit(ast)
    return n[0]


def decay_array_params(ast):
    """Array parameters are pointers in C (C99 6.7.5.3); Ghidra's C parser rejects unnamed ones (EC_POINT *[]), so every
    array parameter of a function declaration is written as the pointer it is. Returns the number rewritten."""
    n = [0]
    class D(c_ast.NodeVisitor):
        def visit_FuncDecl(self, node):
            for p in (node.args.params if node.args else []):
                if isinstance(p, (c_ast.Decl, c_ast.Typename)) and isinstance(p.type, c_ast.ArrayDecl):
                    p.type = c_ast.PtrDecl(list(p.type.dim_quals or []), p.type.type); n[0] += 1
            self.generic_visit(node)
    D().visit(ast)
    return n[0]


def name_pointer_to_array(ast):
    """Ghidra's C parser reads a pointer-to-array declarator such as int (*coef_bits)[64] as the array itself. Each one
    is rewritten with a typedef'd array type (typedef int __arr_int_64[64]; __arr_int_64 *coef_bits;), which is the same
    C type; the typedef is inserted before the top-level declaration that uses it. Returns the typedef names added."""
    added, new_ext = {}, []
    for top in ast.ext:
        local = []
        class P(c_ast.NodeVisitor):
            def generic_visit(self, node):
                for name, child in node.children():
                    if isinstance(child, c_ast.PtrDecl) and isinstance(child.type, c_ast.ArrayDecl) and \
                       isinstance(child.type.type, c_ast.TypeDecl) and isinstance(child.type.type.type, c_ast.IdentifierType):
                        arr = child.type; base = " ".join(arr.type.type.names)
                        dim = gen.visit(arr.dim) if arr.dim is not None else ""
                        tname = "__arr_" + re.sub(r"\W+", "_", base) + "_" + re.sub(r"\W+", "_", dim)
                        if tname not in added:
                            td = c_ast.Typedef(tname, [], ["typedef"], c_ast.ArrayDecl(
                                c_ast.TypeDecl(tname, [], None, c_ast.IdentifierType(list(arr.type.type.names))), arr.dim, []))
                            added[tname] = base; local.append(td)
                        declname = arr.type.declname
                        child.type = c_ast.TypeDecl(declname, [], None, c_ast.IdentifierType([tname]))
                    self.visit(child)
        P().visit(top)
        new_ext.extend(local); new_ext.append(top)
    ast.ext = new_ext
    return sorted(added)


def layouts(headers, src, anon_unions=()):
    """size and member offsets per structure/union from the compiler's own report (C++ mode, real headers). Anonymous
    typedef'd unions (reported only as <unnamed-tag>) are measured through a named wrapper struct; their members all
    sit at offset 0."""
    with tempfile.TemporaryDirectory() as td:
        tu = os.path.join(td, "layout.cpp")
        open(tu, "w").write('extern "C" {\n' + "".join(f'#include "{h}"\n' for h in headers) + "}\n"
                            + "".join(f"struct __sz_{n} {{ {n} x; }};\n" for n, _ in anon_unions))
        r = subprocess.run([CL, "/nologo", "/c", "/W0", "/Zs", *[f"/D{d}" for d in DEFS], f"/I{src}",
                            *[f"/I{i}" for i in INCS], "/d1reportAllClassLayout", tu],
                           capture_output=True, env=ENV, cwd=td)
    out, cur, anon = {}, None, []
    for line in r.stdout.decode("latin-1").splitlines():
        m = re.match(r"^class (\S+)\s+size\((\d+)\):", line)
        if m:
            cur = {"size": int(m.group(2)), "members": []}
            if m.group(1) == "<unnamed-tag>": anon.append(cur)
            else: out[m.group(1)] = cur
            continue
        m = re.match(r"^\s*(\d+)\s*\|\s*(.+?)\s*$", line)
        if cur is not None and m and "<alignment member>" not in m.group(2):
            cur["members"].append([int(m.group(1)), m.group(2).split()[-1]])
        if line.strip() == "+---" and cur is not None and cur["members"]: cur = None
    for n, members in anon_unions:
        w = out.pop(f"__sz_{n}", None)
        if w: out[n] = {"size": w["size"], "members": [[0, m] for m in members], "measured_by": f"__sz_{n}"}
    uniq = []
    for x in anon:                                   # nested anonymous structs/unions, matched later by member names
        if x["members"] and x not in uniq: uniq.append(x)
    return out, uniq


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True); ap.add_argument("--src", required=True)
    ap.add_argument("--headers", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--files", default="", help="the recipe's source files (comma list); default: every .c in --src")
    ap.add_argument("--defines", default="", help="the recipe's /D defines (comma list)")
    ap.add_argument("--includes", default="", help="extra include folders of the recipe (comma list)")
    ap.add_argument("--compiler", default="vc10", choices=["vc10", "vc8"], help="the recipe's compiler")
    ap.add_argument("--real-headers", action="store_true", help="parse the compiler's own headers (no stand-ins)")
    ap.add_argument("--header-only", action="store_true", help="no source files: prototypes from --headers only")
    a = ap.parse_args()
    REAL[0] = a.real_headers
    global CL
    if a.compiler == "vc8":
        CL = CL8
        ENV.update(PATH=os.pathsep.join([os.path.join(VC8, "Bin"), os.environ.get("PATH", "")]),
                   INCLUDE=os.pathsep.join([os.path.join(VC8, "Include"), os.path.join(SDK, "Include")]))
    DEFS[:] = [d for d in a.defines.split(",") if d]; INCS[:] = [i for i in a.includes.split(",") if i]
    headers = a.headers.split(",")
    typedefs, functions, inputs = {}, {}, {}
    files = [] if a.header_only else ([os.path.join(a.src, x) for x in a.files.split(",")] if a.files
                                      else sorted(glob.glob(os.path.join(a.src, "*.c"))))
    for c in files:
        name = os.path.basename(c); inputs[name] = sha(open(c, "rb").read())
        text = strip_bodies(preprocess(c, a.src))
        if REAL[0]: text = sanitize_real(text)
        for fn, (decl, static) in parse_functions(text, name, typedefs).items():
            d = describe(decl, typedefs); d.update(source=name, linkage="static" if static else "external")
            functions.setdefault(name, {})[fn] = d
    for h in headers:
        p = next((os.path.join(d, h) for d in [a.src] + INCS + ENV["INCLUDE"].split(os.pathsep) if os.path.exists(os.path.join(d, h))), None)
        inputs[h] = sha(open(p, "rb").read()) if p else None
    with tempfile.TemporaryDirectory() as td:
        tu = os.path.join(td, "sig_tu.c"); open(tu, "w").write("".join(f'#include "{h}"\n' for h in headers))
        raw = preprocess(tu, a.src)
        nonstd = non_cdecl(raw) if REAL[0] else []
        decls = strip_bodies(raw)
        if REAL[0]: decls = sanitize_real(decls)
    ast = c_parser.CParser().parse(decls, filename="sig_tu.c")    # must parse cleanly
    anon = [(n.name, [m.name for m in n.type.type.decls or []]) for n in ast.ext
            if isinstance(n, c_ast.Typedef) and isinstance(n.type, c_ast.TypeDecl)
            and isinstance(n.type.type, c_ast.Union) and n.type.type.name is None]
    lay, anon_lay = layouts(headers, a.src, anon)
    dims = fix_array_dims(ast, enum_values(ast))
    ptrarr = name_pointer_to_array(ast)
    decayed = decay_array_params(ast)
    decls = gen.visit(ast)                                          # regenerated with numeric array sizes
    htd = {}
    header_functions = {fn: dict(describe(d, htd), linkage="external", source="headers") for fn, (d, st) in
                        parse_functions(decls, "sig_tu_regenerated.c", htd).items() if not st}
    out = {"artifact_type": "library_signatures", "library": a.lib, "script_name": "tools/libprotos.py",
           "compiler": CL, "stub_headers": {f: sha(open(os.path.join(STUB, f), "rb").read()) for f in sorted(os.listdir(STUB)) if f.endswith(".h")},
           "inputs_sha256": inputs, "headers": headers, "defines": DEFS, "includes": INCS, "real_headers": REAL[0], "header_only": a.header_only, "non_cdecl": nonstd, "declarations": decls, "enum_array_sizes_resolved": dims, "synthetic_typedefs": ptrarr, "array_parameters_as_pointers": decayed, "layouts": lay, "anonymous_layouts": anon_lay,
           "functions": functions, "header_functions": header_functions}
    json.dump(out, open(a.out, "w", encoding="utf-8"), indent=1)
    n = sum(len(v) for v in functions.values()); ext = sum(1 for v in functions.values() for d in v.values() if d["linkage"] == "external")
    print(f"{a.lib}: {n} functions parsed ({ext} external), {len(lay)} named + {len(anon_lay)} anonymous layouts from the compiler, declarations {len(decls):,} chars")
    print(f"wrote {a.out}  sha256 {sha(open(a.out, 'rb').read())}")


if __name__ == "__main__":
    main()
