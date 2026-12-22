"""Compile reconstructed C++ and compare each function with the client's code.

Takes the place of compare_compile.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

A comment "// 0x<address>" on the line before a definition maps that function to the client's;
--fn NAME=0xADDRESS adds or replaces a mapping. Compiler: Visual C++ 2010 SP1 with the flags of
BUILD_FLAGS.md. Two ways:
  default  each source is compiled alone; the code is taken from the listing (/FAc)
  --ltcg   the sources and the --gl-support files are compiled with /GL, the --support files
           without it, and linked with /LTCG; the functions are found through the map file. The
           functions must have their address taken in a --gl-support file, as the originals
           have through vtables. --users is the number of generated users of the stream helpers
           (the client has about 3200 places that make a std::ostringstream; with few users
           the linker puts helpers inline that the client calls). It belongs to the harness
           and is never tuned for one reconstruction.
Result of a function:
  exact       the same bytes
  normalized  the same once call targets and addresses are replaced by placeholders
  similar N   the ratio of difflib over the normalized instructions
  logic       that ratio with stack slots made equal and frame set-up left out; it stands
              beside the strict values, never in their place

Inputs: the sources, TheSecretWorldDX11.exe, decomp_raw/decompile-index.json. Writes the
result, Ledger/compare_<UTC>.json or --out; a standing file is an error.
Usage: python -I reconstruction_compare.py SOURCE [...] [--fn NAME=0xADDRESS] [--flags FLAGS]
       [--show NAME] [--ltcg [--gl-support FILE] [--support FILE] [--users N]] [--out FILE]
Exit 1 if a source does not compile.
"""

from __future__ import annotations

import argparse
import datetime
import difflib
import json
import re
import sys
import tempfile
from collections.abc import Iterable, Set
from pathlib import Path
from typing import Any, NamedTuple

import capstone
import pefile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import function_code
import msvc_compilers
import run_manifest

PROJECT = Path(__file__).resolve().parents[1]
HARNESS = PROJECT / "recon" / "harness"
LEDGER = PROJECT.parent / "Ledger"
FLAGS = "/O2 /Oy- /GS /arch:SSE2 /EHa /MT"
VC10 = msvc_compilers.VC10
COMPILER = msvc_compilers.Compiler(
    VC10.program, VC10.programs, (*VC10.headers, msvc_compilers.MISSING_HEADERS),
    VC10.libraries)
COMPILER_TEXT = r"cl 16.00.40219.01 (C:\Tools\vc2010\VS10)"
LINK_FLAGS = ("/nologo", "/LTCG", "/OPT:NOREF", "/OPT:ICF", "/DEBUG", "/LARGEADDRESSAWARE",
              "/NXCOMPAT", "/DYNAMICBASE:NO", "/SAFESEH:NO", "/MAP:harness.map",
              "/OUT:harness.exe")
LISTING_BASE = 0x10000000
USERS_STEP = 1000

MAPPING = re.compile(r"\s*//\s*(0x[0-9a-fA-F]{6,8})\b")
DEFINITION = re.compile(
    r"\s*(?:static\s+|inline\s+|virtual\s+)*[\w:<>\*&\s]+?\b([\w:~]+)\s*\([^;]*$")
STATEMENTS = ("return", "if", "for", "while")

PROC = re.compile(r"(\S+)\s+PROC\b.*?;\s*(.+?)\s*(?:,\s*COMDAT)?\s*$")
END = re.compile(r"\S+\s+ENDP\b")
CODE_LINE = re.compile(r"  ([0-9a-f]{5})\t((?:[0-9a-f]{2} ?)+)(.*)$")
MORE_CODE = re.compile(r"\t((?:[0-9a-f]{2} ?)+)(\t.*)?$")
NAMES_SYMBOL = re.compile(r"OFFSET|\?|__imp_|\$SG|\b_[A-Za-z]\w*\b(?!\$)|DWORD PTR ___")
STACK_NAME = re.compile(r"\b(?:_this|_[a-z]\w*)\$")
MAP_LINE = re.compile(r"\s*0001:[0-9a-f]+\s+(\S+)\s+([0-9a-f]{8})\s")

TARGET = re.compile(r"0x[0-9a-f]+")
STACK_SLOT = re.compile(r"\[e[sb]p(?: [+-] [^\]]+)?\]")
FRAME = {"push ebp", "mov ebp, esp", "pop ebp", "mov esp, ebp", "and esp, <abs>",
         "xor eax, ebp", "xor eax, esp", "xor ecx, ebp", "xor ecx, esp"}

USERS_SOURCE = r"""// generated for the LTCG harness: users of the std stream helpers
#include <sstream>
#include "harness.h"
template<int N> __declspec(noinline) void user() {
    std::ostringstream o;
    o << "x" << (unsigned)g_isink << std::endl;
    g_sink = o.str().c_str();
}
#define U1(n) &user<(n)>,
#define TEN(U, n) U((n)*10) U((n)*10+1) U((n)*10+2) U((n)*10+3) U((n)*10+4) \
    U((n)*10+5) U((n)*10+6) U((n)*10+7) U((n)*10+8) U((n)*10+9)
#define U10(n) TEN(U1, n)
#define U100(n) U10((n)*10) U10((n)*10+1) U10((n)*10+2) U10((n)*10+3) U10((n)*10+4) \
    U10((n)*10+5) U10((n)*10+6) U10((n)*10+7) U10((n)*10+8) U10((n)*10+9)
#define U1000(n) U100((n)*10) U100((n)*10+1) U100((n)*10+2) U100((n)*10+3) U100((n)*10+4) \
    U100((n)*10+5) U100((n)*10+6) U100((n)*10+7) U100((n)*10+8) U100((n)*10+9)
typedef void (*U)();
U volatile users[] = { @LIST@ 0 };
int main() { users[g_isink % @NUMBER@](); return 0; }
"""

Result = dict[str, Any]


class Compiled(NamedTuple):
    """A function as the compiler made it."""

    name: str
    code: bytes
    base: int
    relocated: Set[int]  # offsets of instructions with a place the linker would fill in


class Harness(NamedTuple):
    """The linked harness and its symbols by address."""

    image: bytes
    base: int
    symbols: list[tuple[int, str]]


def read_mapping(source: Path) -> dict[str, int]:
    """Return function name -> address from the comments of a source."""
    found, address = {}, None
    for line in source.read_text(encoding="utf-8").splitlines():
        if comment := MAPPING.match(line):
            address = int(comment[1], 16)
            continue
        text = line.strip()
        if address is None or not text:
            continue
        if (head := DEFINITION.match(line)) and not text.startswith(STATEMENTS):
            found[head[1]] = address
            address = None
        elif not text.startswith("//"):
            address = None
    return found


def read_listing(path: Path) -> list[Compiled]:
    """Return the functions of a /FAc listing.

    A long instruction goes on in lines that start with a tab. An instruction whose source
    text names a symbol has a relocation: its address bytes are 0 in the object.
    """
    found = []
    name, code, relocated, offset = None, bytearray(), set(), 0
    with path.open(encoding="latin-1") as lines:
        for line in lines:
            if start := PROC.match(line):
                name, code, relocated = start[2], bytearray(), set()
            elif name is None:
                continue
            elif END.match(line):
                found.append(Compiled(name, bytes(code), LISTING_BASE, relocated))
                name = None
            elif part := CODE_LINE.match(line):
                offset = int(part[1], 16)
                code += bytes.fromhex(part[2])
                if (NAMES_SYMBOL.search(part[3].split(";")[0])
                        and not STACK_NAME.search(part[3])):
                    relocated.add(offset)
            elif part := MORE_CODE.match(line):
                code += bytes.fromhex(part[1])
                if part[2] and NAMES_SYMBOL.search(part[2].split(";")[0]):
                    relocated.add(offset)
    return found


def normalize(decoder: capstone.Cs, function: Compiled) -> list[str]:
    """Return the instructions with everything the linker decides as a placeholder."""
    code, base = function.code, function.base
    found, size = [], 0
    for address, length, mnemonic, operands in decoder.disasm_lite(code, base):
        size += length
        if address - base in function.relocated and mnemonic not in ("call", "jmp"):
            operands = re.sub(r"\[0\]", "[0x10000000]", operands)
            operands = re.sub(r"(\[e[a-z]{2}(?:\*\d)?) \+ 0\]", r"\1 + 0x10000000]", operands)
            operands = re.sub(r"(?<![\w+\-*\[])\b0$", "0x10000000", operands)
        if mnemonic.startswith(("j", "call")) and TARGET.fullmatch(operands):
            target = int(operands, 16)
            is_inside = base <= target < base + len(code)
            operands = ("<target>" if mnemonic == "call"
                        or (mnemonic == "jmp" and not is_inside)
                        else f"+{target - base:#x}")
        operands = re.sub(r"\[0x[0-9a-f]+\]", "[<abs>]", operands)
        operands = re.sub(r"(?<![\w+\-*])0x[0-9a-f]{5,8}\b", "<abs>", operands)
        operands = re.sub(r"\[(e[a-z]{2}(?:\*\d)?) \+ 0x[0-9a-f]{5,8}\]", r"[\1 + <abs>]",
                          operands)
        found.append(f"{mnemonic} {operands}".strip())
    if size != len(code):
        raise ValueError(f"{function.name}: {size} of {len(code)} bytes decoded")
    return found


def logic_of(instructions: Iterable[str]) -> list[str]:
    """Return the instructions with equal stack slots and without the frame set-up."""
    texts = (STACK_SLOT.sub("[<stack>]", text) for text in instructions)
    return [text for text in texts
            if text not in FRAME and not text.startswith(("sub esp", "add esp"))]


def ratio(first: list[str], second: list[str]) -> float:
    """Return the similarity of two lists of instructions."""
    return difflib.SequenceMatcher(None, first, second, autojunk=False).ratio()


def show_differences(compiled: list[str], client: list[str]) -> None:
    """Print where the two lists differ."""
    matcher = difflib.SequenceMatcher(None, compiled, client, autojunk=False)
    for kind, first, last, start, end in matcher.get_opcodes():
        if kind != "equal":
            print(f"      {kind}: compiled {compiled[first:last][:4]} | "
                  f"exe {client[start:end][:4]}")


def compare(program: function_code.Program, source: Path, address: int, function: Compiled,
            shown: Iterable[str]) -> Result:
    """Print and return the comparison of a compiled function with the client's."""
    if address not in program.ranges:
        raise ValueError(f"{address:#x}: no function with recorded ranges")
    ranges = sorted(program.ranges[address])
    original = Compiled(
        f"client {address:#x}", b"".join(
            program.image[start - program.base:end - program.base + 1]
            for start, end in ranges), ranges[0][0], frozenset())
    compiled, client = (normalize(program.decoder, code) for code in (function, original))
    similarity = ratio(compiled, client)
    logic = ratio(logic_of(compiled), logic_of(client))
    status = ("exact" if function.code == original.code
              else "normalized" if compiled == client else f"similar {similarity:.2f}")
    name, sizes = function.name, (len(function.code), len(original.code))
    print(f"   {name[:40]:40s} {address:#010x}  {status:16s} logic {logic:.2f}  "
          f"({len(compiled)} vs {len(client)} instructions, {sizes[0]} vs {sizes[1]} bytes)")
    if any(part in name for part in shown):
        show_differences(compiled, client)
    return {"source": source.name, "function": name, "address": f"{address:#x}",
            "status": status, "similarity": round(similarity, 3),
            "logic_similarity": round(logic, 3), "instructions": [len(compiled), len(client)],
            "bytes": list(sizes)}


def not_compared(source: Path, name: str, address: int, status: str, reason: str) -> Result:
    """Print and return why a function was not compared."""
    print(f"   {name[:40]:40s} {address:#010x}  {reason}")
    return {"source": source.name, "function": name, "address": f"{address:#x}",
            "status": status}


def compile_errors(output: bytes) -> list[str]:
    """Return the lines of the compiler's or the linker's errors."""
    return [line for line in output.decode("latin-1").splitlines()
            if " error " in line or "LNK" in line]


def compare_listing(options: argparse.Namespace, program: function_code.Program,
                    source: Path) -> list[Result]:
    """Compile one source alone and compare its mapped functions."""
    with tempfile.TemporaryDirectory(prefix="compare_") as name:
        folder = Path(name)
        listing = folder / "out.cod"
        outcome = COMPILER.run(
            ["/nologo", "/c", *options.flags.split(), "/FAc", f"/Fa{listing}",
             f"/Fo{folder / 'out.obj'}", f"/I{source.parent}", str(source)], folder)
        if outcome.returncode:
            errors = compile_errors(outcome.stdout)
            print(f"== {source.name}: compile FAILED ({len(errors)} errors)")
            for line in errors[:8]:
                print("   ", line.strip()[:200])
            return [{"source": source.name, "compiled": False, "errors": errors[:8]}]
        functions = read_listing(listing)
    mapping = read_mapping(source) | options.fn
    print(f"== {source.name}: compiled; {len(functions)} functions in the listing; "
          f"{len(mapping)} mapped")
    results = []
    for name, address in sorted(mapping.items(), key=lambda item: item[1]):
        found = ([function for function in functions if function.name == name]
                 or [function for function in functions if function.name.endswith(f"::{name}")
                     or function.name.split("(")[0] == name])
        if len(found) == 1:
            results.append(compare(program, source, address, found[0], options.show))
        elif found:
            results.append(not_compared(source, name, address, "ambiguous",
                                        "more than one in the listing"))
        else:
            results.append(not_compared(source, name, address, "not in listing",
                                        "not in the listing (inlined or not compiled)"))
    return results


def build_harness(options: argparse.Namespace, folder: Path) -> Harness:
    """Compile and link the harness in a folder."""
    thousands = options.users // USERS_STEP
    users = folder / "users.cpp"
    users.write_text(USERS_SOURCE.replace(
        "@LIST@", " ".join(f"U1000({number})" for number in range(thousands))).replace(
        "@NUMBER@", str(options.users)), encoding="ascii")
    given = [*options.sources, *options.gl_support]
    headers = [f"/I{path}" for path in sorted({str(path.parent) for path in given}
                                              | {str(HARNESS)})]
    compile_flags = ["/nologo", "/c", *options.flags.split()]
    objects = [f"{path.stem}.obj" for path in (*given, users, *options.support)]
    steps = [(None, [*compile_flags, "/GL", *headers, *map(str, given), str(users)])]
    if options.support:
        steps.append((None, [*compile_flags, *headers, *map(str, options.support)]))
    steps.append(("link.exe", [*LINK_FLAGS, *objects]))
    for program, arguments in steps:
        outcome = COMPILER.run(arguments, folder, program=program)
        if outcome.returncode:
            raise SystemExit("\n   ".join(
                ["harness build FAILED:",
                 *(line.strip()[:200] for line in compile_errors(outcome.stdout)[:8])]))
    with pefile.PE(str(folder / "harness.exe")) as portable:
        image = bytes(portable.get_memory_mapped_image())
        base = portable.OPTIONAL_HEADER.ImageBase
    lines = (folder / "harness.map").read_text(encoding="latin-1").splitlines()
    symbols = sorted((int(found[2], 16), found[1]) for line in lines
                     if (found := MAP_LINE.match(line)))
    return Harness(image, base, symbols)


def find_linked(harness: Harness, name: str) -> list[Compiled]:
    """Return the linked functions with a name, each up to the next symbol after it."""
    prefix = f"?{'@'.join(reversed(name.split('::')))}@@"
    found = []
    for address in [address for address, symbol in harness.symbols
                    if symbol.startswith(prefix)]:
        end = next(after for after, _ in harness.symbols if after > address)
        code = harness.image[address - harness.base:end - harness.base].rstrip(b"\xcc")
        found.append(Compiled(name, code, address, frozenset()))
    return found


def compare_linked(options: argparse.Namespace,
                   program: function_code.Program) -> list[Result]:
    """Build the harness and compare the mapped functions in it."""
    mapping = {name: (source, address) for source in options.sources
               for name, address in read_mapping(source).items()}
    mapping |= {name: (options.sources[0], address) for name, address in options.fn.items()}
    with tempfile.TemporaryDirectory(prefix="compare_ltcg_") as folder:
        harness = build_harness(options, Path(folder))
    print(f"== LTCG harness: {len(options.sources)} source(s), {len(options.gl_support)} /GL "
          f"support, {len(options.support)} plain support, {options.users} synthetic stream "
          f"users; {len(mapping)} mapped")
    results = []
    for name, (source, address) in sorted(mapping.items(), key=lambda item: item[1][1]):
        found = find_linked(harness, name)
        if len(found) == 1:
            results.append(compare(program, source, address, found[0], options.show))
        elif found:
            results.append(not_compared(source, name, address, "ambiguous",
                                        "ambiguous in the map"))
        else:
            results.append(not_compared(source, name, address, "not in harness",
                                        "not in the harness"))
    return results


def parse_options() -> argparse.Namespace:
    """Return the checked options."""
    parser = argparse.ArgumentParser(description="Compare compiled C++ with the client.")
    parser.add_argument("sources", nargs="+")
    parser.add_argument("--fn", action="append", default=[], metavar="NAME=0xADDRESS")
    parser.add_argument("--flags", default=FLAGS)
    parser.add_argument("--show", action="append", default=[], metavar="NAME")
    parser.add_argument("--ltcg", action="store_true")
    parser.add_argument("--gl-support", action="append", default=[])
    parser.add_argument("--support", action="append", default=[])
    parser.add_argument("--users", type=int, default=20000)
    parser.add_argument("--out", type=Path)
    options = parser.parse_args()
    if options.users < USERS_STEP or options.users % USERS_STEP:
        parser.error(f"--users is a multiple of {USERS_STEP}")
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    options.out = options.out or LEDGER / f"compare_{stamp}.json"
    if options.out.exists():
        parser.error(f"this file stands already: {options.out}")
    options.given_support = {"gl_support": options.gl_support, "support": options.support}
    options.sources, options.gl_support, options.support = (
        [Path(text).resolve() for text in texts]
        for texts in (options.sources, options.gl_support, options.support))
    mapping = dict(text.split("=") for text in options.fn)
    options.fn = {name: int(address, 16) for name, address in mapping.items()}
    return options


def main() -> int:
    """Compare every mapped function and write the result."""
    options = parse_options()
    program = function_code.Program()
    result: dict[str, Any] = {"artifact_type": "compile_compare"}
    programs = [COMPILER.identity()]
    if options.ltcg:
        results = compare_linked(options, program)
        programs.append(COMPILER.identity("link.exe"))
        result |= {"mode": "ltcg_harness", "flags": f"{options.flags} /GL; link /LTCG",
                   "compiler": COMPILER_TEXT, **options.given_support,
                   "synthetic_stream_users": options.users}
    else:
        results = [entry for source in options.sources
                   for entry in compare_listing(options, program, source)]
        result |= {"flags": options.flags, "compiler": COMPILER_TEXT}
    result["results"] = results
    result["run_manifest"] = run_manifest.make_manifest(
        __file__, ("capstone", "pefile"), native=("capstone",), modules=(function_code,),
        executables=programs)
    with options.out.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=1)
    print(f"report: {options.out}")
    return 1 if any(entry.get("compiled") is False for entry in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
