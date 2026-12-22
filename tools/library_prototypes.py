"""Read the prototypes and the structure layouts of a C library from its source.

Takes the place of libprotos.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

For the library signatures of SOP Rev 1.12, with the compiler the library was built with:
1. Each source file is preprocessed against the stand-in headers of tools/stub_inc. Function
   bodies are dropped and pycparser reads the declarations: prototype, static or external,
   parameters with their stack slots.
2. A file that includes --headers is preprocessed the same way. Its declarations are the text
   that Ghidra's C parser reads, so what that parser cannot read is written in another form
   with the same meaning: numbers for enumerators in array sizes, pointers for array
   parameters, a typedef for the array behind a pointer to an array.
3. The compiler reports size and member offsets of every structure and union of the same
   headers (/d1reportAllClassLayout), in C++ mode against its own headers. A header that is
   no C++ may need a define for this step alone (--layout-defines); for curl HAVE_BOOL_T,
   since it makes its own `bool` otherwise. An error of the compiler ends the run: its text
   would stand in the middle of the report.
--real-headers takes the compiler's own headers in steps 1 and 2 as well; what is Microsoft's
own in them is removed, and functions with another calling convention are listed (non_cdecl).

Inputs: the library's source and tools/stub_inc. Writes only --out; a standing file is an
error.
Usage: python -I library_prototypes.py --lib LABEL --src FOLDER --headers A.h,B.h --out FILE
       [--files A.c,B.c] [--defines A,B] [--includes FOLDER,FOLDER] [--compiler vc10|vc8]
       [--real-headers] [--header-only] [--layout-defines A,B]
"""

from __future__ import annotations

import argparse
import json
import operator
import re
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any, NamedTuple

from pycparser import c_ast, c_generator, c_parser

sys.path.insert(0, str(Path(__file__).resolve().parent))
import msvc_compilers
import run_manifest

STAND_INS = Path(__file__).resolve().parent / "stub_inc"
COMPILERS = {"vc10": msvc_compilers.VC10, "vc8": msvc_compilers.VC8}

LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"' r"|'(?:[^'\\]|\\.)*'", re.DOTALL)
OUTSIDE, INSIDE = re.compile(r"[\"'{;]"), re.compile(r"[\"'{}]")
TYPE_HEAD = re.compile(r"^(typedef|struct|union|enum)\b")
DIRECTIVE = re.compile(r"^\s*#(?!\s*pragma\s+pack\b).*$", re.MULTILINE)
PLAIN_WORDS = re.compile(r"\b__inline\b|\b__forceinline\b|\b__cdecl\b")
ATTRIBUTE_LINE = re.compile(r"^\s*\[[^\n]*\]\s*$", re.MULTILINE)
REPLACED_TYPES = ((r"\bunsigned\s+__int64\b", "unsigned long long"),
                  (r"\b__int64\b", "long long"), (r"\b__int32\b", "int"),
                  (r"\b__int16\b", "short"), (r"\b__int8\b", "char"))
REMOVED_WORDS = re.compile(
    r"\b(__w64|__ptr32|__ptr64|__unaligned|__restrict|__clrcall|__stdcall|__fastcall"
    r"|__thiscall|_cdecl|_stdcall|_fastcall)\b")
OTHER_CONVENTION = re.compile(r"\b(__stdcall|__fastcall|__thiscall|_stdcall|_fastcall)\b")
CALLED_NAME = re.compile(
    r"\b(?!__stdcall|__fastcall|__thiscall|__cdecl|_stdcall|_fastcall|_cdecl)"
    r"([A-Za-z_]\w*)\s*\(")
TWO_SLOTS = {"double", "long double", "long long", "unsigned long long", "__int64"}

CLASS_LINE = re.compile(r"^class (\S+)\s+size\((\d+)\):")
MEMBER_LINE = re.compile(r"^\s*(\d+)\s*\|\s*(.+?)\s*$")

UNARY = {"-": operator.neg, "+": operator.pos, "~": operator.invert,
         "!": lambda value: int(not value)}
BINARY: dict[str, Callable[[int, int], int]] = {
    "+": operator.add, "-": operator.sub, "*": operator.mul, "<<": operator.lshift,
    ">>": operator.rshift, "|": operator.or_, "&": operator.and_, "^": operator.xor}

GENERATOR = c_generator.CGenerator()
Types = dict[str, c_ast.Node]
Layout = dict[str, Any]


class Recipe(NamedTuple):
    """How the library was built."""

    compiler: msvc_compilers.Compiler
    source: str
    defines: list[str]
    includes: list[str]
    has_real_headers: bool
    layout_defines: list[str]

    def run(self, *arguments: str, stand_ins: bool = False,
            folder: Path | None = None) -> str:
        """Run the compiler with the recipe's settings and return its output."""
        headers = ["/X", f"/I{STAND_INS}"] if stand_ins else []
        outcome = self.compiler.run(
            ["/nologo", *(f"/D{name}" for name in self.defines), *headers,
             f"/I{self.source}", *(f"/I{path}" for path in self.includes), *arguments], folder)
        if outcome.returncode:
            text = (outcome.stderr + outcome.stdout).decode("latin-1")
            errors = re.findall(r"error [A-Z]+\d+: .*", text)
            raise SystemExit(f"the compiler failed on {arguments[-1]}: {errors[:5]}")
        return outcome.stdout.decode("latin-1").replace("\r\n", "\n").replace("\r", "\n")

    def preprocess(self, path: Path) -> str:
        """Return a file as the compiler sees it."""
        return self.run("/EP", str(path), stand_ins=not self.has_real_headers)


def skip_literal(text: str, start: int) -> int:
    """Return the position after the string or character literal at `start`."""
    if not (literal := LITERAL.match(text, start)):
        raise ValueError(f"a literal without an end: {text[start:start + 60]!r}")
    return literal.end()


def skip_block(text: str, start: int) -> int:
    """Return the position after the block whose brace stands at `start`."""
    depth, position = 1, start + 1
    while depth:
        if not (found := INSIDE.search(text, position)):
            raise ValueError(f"a block without an end: {text[start:start + 60]!r}")
        position = found.end()
        if found[0] in "\"'":
            position = skip_literal(text, found.start())
        else:
            depth += 1 if found[0] == "{" else -1
    return position


def drop_bodies(text: str) -> str:
    """Return the text with function definitions as declarations.

    Structure, union and enumeration bodies and initialisers stay, and so does #pragma pack,
    which sets the packing for both parsers; other directives are dropped.
    """
    parts, kept, declaration, position = [], 0, 0, 0
    while found := OUTSIDE.search(text, position):
        start, position = found.start(), found.end()
        if found[0] == ";":
            declaration = position
        elif found[0] != "{":
            position = skip_literal(text, start)
        else:
            head = re.sub(r"\s+", " ", text[declaration:start]).strip()
            position = skip_block(text, start)
            if head.endswith(")") and "=" not in head and not TYPE_HEAD.match(head):
                parts.append(f"{text[kept:start]};\n")
                kept = declaration = position
    parts.append(text[kept:])
    return PLAIN_WORDS.sub("", DIRECTIVE.sub("", "".join(parts)))


def drop_calls(text: str, word: str) -> str:
    """Return the text without `word(...)`, whatever stands in the brackets."""
    parts, kept = [], 0
    for found in re.finditer(re.escape(word) + r"[ \t\n]*\(", text):
        if found.start() < kept:
            continue
        depth, position = 1, found.end()
        while depth:
            bracket = re.compile(r"[()]").search(text, position)
            if bracket is None:
                raise ValueError(f"{word}( without an end")
            depth += 1 if bracket[0] == "(" else -1
            position = bracket.end()
        parts.append(text[kept:found.start()])
        kept = position
    return "".join([*parts, text[kept:]])


def drop_extensions(text: str) -> str:
    """Return the text without the Microsoft forms the two parsers cannot read."""
    for word in ("__declspec", "__pragma", "_Pragma"):
        text = drop_calls(text, word)
    text = ATTRIBUTE_LINE.sub("", text)
    for pattern, standard in REPLACED_TYPES:
        text = re.sub(pattern, standard, text)
    return REMOVED_WORDS.sub("", text)


def other_conventions(text: str) -> list[str]:
    """Return the functions whose declaration names another convention than __cdecl.

    It can be that of the function or of a parameter; drop_extensions removes the word, so
    these functions are not to be typed.
    """
    found = set()
    for part in re.sub(r"\{[^{}]*\}", ";", text).split(";"):
        if OTHER_CONVENTION.search(part) and (name := CALLED_NAME.search(part)):
            found.add(name[1])
    return sorted(found)


def walk(node: c_ast.Node) -> Iterator[c_ast.Node]:
    """Yield a node and all below it; one changed by the caller is followed as changed."""
    yield node
    for _, child in node.children():
        yield from walk(child)


def parse(text: str, name: str) -> tuple[dict[str, tuple[c_ast.Decl, bool]], Types]:
    """Return the functions, each with "is it static", and the typedefs of a text."""
    functions: dict[str, tuple[c_ast.Decl, bool]] = {}
    types = {}
    for node in c_parser.CParser().parse(text, filename=name).ext:
        if isinstance(node, c_ast.Typedef):
            types[node.name] = node.type
        elif isinstance(node, c_ast.Decl) and isinstance(node.type, c_ast.FuncDecl):
            was_static = node.name in functions and functions[node.name][1]
            functions[node.name] = (node, "static" in node.storage or was_static)
    return functions, types


def slots_of(node: c_ast.Node, types: Types) -> int | None:
    """Return the stack slots of a parameter; None for a structure passed by value."""
    while (isinstance(node, c_ast.TypeDecl) and isinstance(node.type, c_ast.IdentifierType)
           and (name := " ".join(node.type.names)) in types):
        node = types[name]
    if isinstance(node, c_ast.PtrDecl | c_ast.ArrayDecl | c_ast.FuncDecl):
        return 1
    if isinstance(node.type, c_ast.Enum):
        return 1
    if isinstance(node.type, c_ast.IdentifierType):
        return 2 if " ".join(node.type.names) in TWO_SLOTS else 1
    return None


def describe(declaration: c_ast.Decl, types: Types) -> dict[str, Any]:
    """Return prototype, parameters and stack slots of a function."""
    given = declaration.type.args.params if declaration.type.args else []
    if (len(given) == 1 and isinstance(given[0], c_ast.Typename)
            and GENERATOR.visit(given[0]).strip() == "void"):
        given = []
    parameters = [{
        "name": node.name, "type": GENERATOR.visit(node if node.name else node.type).strip(),
        "slots": slots_of(node.type, types)}
        for node in given if not isinstance(node, c_ast.EllipsisParam)]
    slots = [parameter["slots"] for parameter in parameters]
    is_known = None not in slots
    prototype = re.sub(r"^(static|extern)\s+", "", GENERATOR.visit(declaration).strip())
    return {"prototype": f"{prototype};", "params": parameters,
            "slots": sum(slots) if is_known else None,
            "varargs": len(parameters) != len(given),
            "why": None if is_known else "structure or union passed by value"}


def read_number(text: str) -> int:
    """Return the value of an integer or character constant in C."""
    if text.startswith("'") and len(text) == 3:
        return ord(text[1])
    digits = text.rstrip("uUlL")
    return int(digits, 8 if re.fullmatch(r"0[0-7]+", digits) else 0)


def evaluate(node: c_ast.Node, values: Mapping[str, int], name: str) -> int:
    """Return the value of an integer constant expression of an enumerator."""
    match node:
        case c_ast.Constant():
            return read_number(node.value)
        case c_ast.ID() if node.name in values:
            return values[node.name]
        case c_ast.Cast():
            return evaluate(node.expr, values, name)
        case c_ast.UnaryOp(op="sizeof", expr=c_ast.Constant(type="string")):
            text = node.expr.value[1:-1].encode().decode("unicode_escape")
            return len(text) + 1  # with the zero byte
        case c_ast.UnaryOp() if node.op in UNARY:
            return UNARY[node.op](evaluate(node.expr, values, name))
        case c_ast.BinaryOp() if node.op in BINARY or node.op in ("/", "%"):
            left, right = (evaluate(part, values, name) for part in (node.left, node.right))
            if node.op in BINARY:
                return BINARY[node.op](left, right)
            quotient = abs(left) // abs(right)  # C rounds towards zero
            quotient = quotient if (left < 0) == (right < 0) else -quotient
            return quotient if node.op == "/" else left - quotient * right
    raise ValueError(f"enumerator {name}: no integer constant expression")


def enumerator_values(tree: c_ast.Node) -> dict[str, int]:
    """Return the value of every enumerator."""
    values: dict[str, int] = {}
    for node in walk(tree):
        if not isinstance(node, c_ast.Enum) or node.values is None:
            continue
        following = 0
        for item in node.values.enumerators:
            if item.value is not None:
                following = evaluate(item.value, values, item.name)
            values[item.name] = following
            following += 1
    return values


def number_array_sizes(tree: c_ast.Node, values: Mapping[str, int]) -> int:
    """Change enumerators in array sizes to their numbers; return how many."""
    changed = 0
    for node in walk(tree):
        if (isinstance(node, c_ast.ArrayDecl) and isinstance(node.dim, c_ast.ID)
                and node.dim.name in values):
            node.dim = c_ast.Constant("int", str(values[node.dim.name]))
            changed += 1
    return changed


def name_pointed_arrays(tree: c_ast.FileAST) -> list[str]:
    """Change `int (*p)[64]` to a typedef of the array and a pointer to it.

    Ghidra's parser reads the first form as the array itself. Each typedef stands before the
    first declaration that uses it. Returns their names.
    """
    added: set[str] = set()
    declarations = []
    for top in tree.ext:
        for node in walk(top):
            if not (isinstance(node, c_ast.PtrDecl) and isinstance(node.type, c_ast.ArrayDecl)
                    and isinstance(node.type.type, c_ast.TypeDecl)
                    and isinstance(node.type.type.type, c_ast.IdentifierType)):
                continue
            array, element = node.type, node.type.type
            words = list(element.type.names)
            size = GENERATOR.visit(array.dim) if array.dim is not None else ""
            name = "__arr_{}_{}".format(*(
                re.sub(r"\W+", "_", text) for text in (" ".join(words), size)))
            if name not in added:
                added.add(name)
                declarations.append(c_ast.Typedef(name, [], ["typedef"], c_ast.ArrayDecl(
                    c_ast.TypeDecl(name, [], None, c_ast.IdentifierType(words)),
                    array.dim, [])))
            node.type = c_ast.TypeDecl(
                element.declname, [], None, c_ast.IdentifierType([name]))
        declarations.append(top)
    tree.ext = declarations
    return sorted(added)


def make_parameters_pointers(tree: c_ast.Node) -> int:
    """Change array parameters to the pointers they are in C; return how many.

    Ghidra's parser rejects those without a name.
    """
    changed = 0
    for node in walk(tree):
        if not isinstance(node, c_ast.FuncDecl) or node.args is None:
            continue
        for parameter in node.args.params:
            if (isinstance(parameter, c_ast.Decl | c_ast.Typename)
                    and isinstance(parameter.type, c_ast.ArrayDecl)):
                array = parameter.type
                parameter.type = c_ast.PtrDecl(list(array.dim_quals or []), array.type)
                changed += 1
    return changed


def unnamed_unions(tree: c_ast.FileAST) -> dict[str, list[str]]:
    """Return the members of each union that only its typedef names."""
    return {node.name: [member.name for member in node.type.type.decls or []]
            for node in tree.ext
            if isinstance(node, c_ast.Typedef) and isinstance(node.type, c_ast.TypeDecl)
            and isinstance(node.type.type, c_ast.Union) and node.type.type.name is None}


def read_layouts(report: str) -> tuple[dict[str, Layout], list[Layout]]:
    """Return the layouts in the compiler's report: by name, and those without a name."""
    named: dict[str, Layout] = {}
    unnamed: list[Layout] = []
    current: Layout | None = None
    for line in report.splitlines():
        if head := CLASS_LINE.match(line):
            current = {"size": int(head[2]), "members": []}
            if head[1] == "<unnamed-tag>":
                unnamed.append(current)
            else:
                named[head[1]] = current
        elif current is None:
            continue
        elif (member := MEMBER_LINE.match(line)) and "<alignment member>" not in member[2]:
            current["members"].append([int(member[1]), member[2].split()[-1]])
        elif line.strip() == "+---" and current["members"]:
            current = None
    return named, unnamed


def measure_layouts(recipe: Recipe, headers: list[str], unions: Mapping[str, list[str]]
                    ) -> tuple[dict[str, Layout], list[Layout]]:
    """Return the layouts of the headers' structures and unions, named and unnamed.

    A union that only its typedef names has no name in the report. It is measured through a
    structure around it; its members all stand at offset 0.
    """
    lines = ['extern "C" {', *(f'#include "{header}"' for header in headers), "}",
             *(f"struct __sz_{name} {{ {name} x; }};" for name in unions)]
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / "layout.cpp"
        source.write_text("\n".join(lines) + "\n", encoding="ascii")
        report = recipe.run(
            "/c", "/W0", "/Zs", "/d1reportAllClassLayout",
            *(f"/D{name}" for name in recipe.layout_defines), str(source), folder=Path(folder))
    named, unnamed = read_layouts(report)
    for name, members in unions.items():
        if measured := named.pop(f"__sz_{name}", None):
            named[name] = {"size": measured["size"],
                           "members": [[0, member] for member in members],
                           "measured_by": f"__sz_{name}"}
    different: list[Layout] = []
    for layout in unnamed:
        if layout["members"] and layout not in different:
            different.append(layout)
    return named, different


def read_sources(recipe: Recipe, files: list[Path]) -> dict[str, dict[str, Any]]:
    """Return the described functions of each source file that has some."""
    found: dict[str, dict[str, Any]] = {}
    types: Types = {}
    for path in files:
        text = drop_bodies(recipe.preprocess(path))
        if recipe.has_real_headers:
            text = drop_extensions(text)
        functions, more_types = parse(text, path.name)
        types |= more_types
        if functions:
            found[path.name] = {
                name: {**describe(node, types), "source": path.name,
                       "linkage": "static" if is_static else "external"}
                for name, (node, is_static) in functions.items()}
    return found


def read_headers(recipe: Recipe, headers: list[str]) -> dict[str, Any]:
    """Return declarations, layouts and functions of the headers, as the result holds them."""
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / "headers.c"
        source.write_text("".join(f'#include "{header}"\n' for header in headers),
                          encoding="ascii")
        raw = recipe.preprocess(source)
    text = drop_bodies(raw)
    if recipe.has_real_headers:
        text = drop_extensions(text)
    tree = c_parser.CParser().parse(text, filename="headers.c")
    layouts, unnamed = measure_layouts(recipe, headers, unnamed_unions(tree))
    numbered = number_array_sizes(tree, enumerator_values(tree))
    arrays = name_pointed_arrays(tree)
    pointers = make_parameters_pointers(tree)
    declarations = GENERATOR.visit(tree)
    functions, types = parse(declarations, "declarations.c")
    return {
        "non_cdecl": other_conventions(raw) if recipe.has_real_headers else [],
        "declarations": declarations, "enum_array_sizes_resolved": numbered,
        "synthetic_typedefs": arrays, "array_parameters_as_pointers": pointers,
        "layouts": layouts, "anonymous_layouts": unnamed,
        "header_functions": {
            name: {**describe(node, types), "linkage": "external", "source": "headers"}
            for name, (node, is_static) in functions.items() if not is_static}}


def hash_inputs(recipe: Recipe, files: list[Path], headers: list[str]) -> dict[str, str]:
    """Return the hashes of the sources and of the headers where the compiler finds them."""
    hashes = {path.name: run_manifest.sha256(path) for path in files}
    folders = [Path(recipe.source), *map(Path, recipe.includes), *recipe.compiler.headers]
    for header in headers:
        path = next((folder / header for folder in folders if (folder / header).exists()),
                    None)
        if path is None:
            raise ValueError(f"{header} is in none of the header folders")
        hashes[header] = run_manifest.sha256(path)
    return hashes


def parse_options() -> argparse.Namespace:
    """Return the checked options."""
    def split(text: str) -> list[str]:
        return [part for part in text.split(",") if part]

    parser = argparse.ArgumentParser(description="Read a library's prototypes and layouts.")
    parser.add_argument("--lib", required=True)
    parser.add_argument("--src", required=True)
    parser.add_argument("--headers", required=True, type=split)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--files", default=[], type=split,
                        help="the recipe's source files; without it every .c file of --src")
    parser.add_argument("--defines", default=[], type=split)
    parser.add_argument("--includes", default=[], type=split)
    parser.add_argument("--compiler", default="vc10", choices=COMPILERS)
    parser.add_argument("--real-headers", action="store_true")
    parser.add_argument("--header-only", action="store_true")
    parser.add_argument("--layout-defines", default=[], type=split)
    options = parser.parse_args()
    if options.out.exists():
        parser.error(f"this file stands already: {options.out}")
    if options.header_only and options.files:
        parser.error("--header-only takes no --files")
    return options


def main() -> int:
    """Read the library and write the result."""
    options = parse_options()
    recipe = Recipe(COMPILERS[options.compiler], options.src, options.defines,
                    options.includes, options.real_headers, options.layout_defines)
    source = Path(options.src)
    files = [] if options.header_only else (
        [source / name for name in options.files] or sorted(source.glob("*.c")))
    functions = read_sources(recipe, files)
    found = read_headers(recipe, options.headers)
    header_functions = found.pop("header_functions")
    result = {
        "artifact_type": "library_signatures", "library": options.lib,
        "script_name": "tools/library_prototypes.py",
        "run_manifest": run_manifest.make_manifest(
            __file__, ("pycparser",), executables=[recipe.compiler.identity()]),
        "compiler": str(recipe.compiler.program),
        "stub_headers": {path.name: run_manifest.sha256(path)
                         for path in sorted(STAND_INS.glob("*.h"))},
        "inputs_sha256": hash_inputs(recipe, files, options.headers),
        "headers": options.headers, "defines": options.defines, "includes": options.includes,
        "layout_defines": options.layout_defines,
        "real_headers": options.real_headers, "header_only": options.header_only,
        **found, "functions": functions, "header_functions": header_functions}
    with options.out.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=1)
    described = [function for group in functions.values() for function in group.values()]
    external = sum(function["linkage"] == "external" for function in described)
    print(f"{options.lib}: {len(described)} functions parsed ({external} external), "
          f"{len(found['layouts'])} named + {len(found['anonymous_layouts'])} anonymous "
          f"layouts from the compiler, declarations {len(found['declarations']):,} chars")
    print(f"wrote {options.out}  sha256 {run_manifest.sha256(options.out)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
