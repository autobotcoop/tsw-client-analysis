"""Label every function of the client as Funcom code or code of a third-party library.

Takes the place of tag_libraries.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

A label is a hint for reading, no name and no SOP evidence. Evidence of one function:
  path    source-file strings (assert, log), weight 10; generated *.pb.cc code is Funcom's
  string  string literals only one library has, weight 6
  ns      C++ namespaces of a library, weight 2 for each symbol; weak: wrapper code has them
  name    the function's name in the decompile index, weight 8
An ActionScript handler is Funcom's by construction. Then the gaps: a run of functions
without a label between two of the same label gets that label, since libraries are linked as
blocks. Inside the Funcom block at the start of .text only Funcom's own labels fill gaps,
because header code of libraries stands there too. What is left is "unknown (A | B)".
Where two labels weigh the same, the one found first in the code wins; in the old tool that
changed from run to run.

Inputs: decomp_raw/functions/*.c, decomp_raw/decompile-index.json, as_native_map.json.
Writes into OUT, a standing file is an error:
  library_tags.json  every function with its label, the evidence and how it was decided
  LIBRARY_MAP.md     the totals, and the address regions of 20 functions and more
Usage: python -I library_map.py OUT
"""

from __future__ import annotations

import argparse
import json
import os
import re
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from itertools import pairwise
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
FUNCTIONS = PROJECT / "decomp_raw" / "functions"
INDEX = PROJECT / "decomp_raw" / "decompile-index.json"
HANDLERS = PROJECT / "as_native_map.json"
CODE_START = "// pseudocode: provider-specific; not original source"
FUNCOM, RUNTIME = "Funcom", "MSVC runtime"
TEXTURE_TOOLS = "NVIDIA Texture Tools (alg_nv)"
NOTES = 6
WINDOW, FUNCOM_SHARE = 50, 12  # the block ends where fewer of 50 strong labels are Funcom's
REGION_SIZE = 20

PATH_RULES = [(re.compile(pattern), label) for pattern, label in (  # the first one counts
    (r"\.pb\.cc$", FUNCOM),
    (r"google[\\/]protobuf", "protobuf"),
    (r"boost", "Boost"),
    (r"luabind", "luabind"),
    (r"externallibraries[^\\/]*[\\/]lua|[\\/]lua[\\/]", "Lua"),
    (r"fmod|foreverb|[\\/]sfx[\\/]", "FMOD"),
    (r"physx|repx|apex", "PhysX"),
    (r"tbb", "TBB"),
    (r"disasm-lib|mhook", "mhook/disasm"),
    (r"ssluse\.c|curl", "libcurl"),
    (r"[\\/]rsa[\\/]|mpuint", "RSA (mpuint)"),
    (r"tinyxml", "TinyXML"),
    (r"zlib|deflate\.c|inflate\.c", "zlib"),
    (r"umbra|dpvs", "Umbra"),
    (r"nvcore|nvtt|nvimage|nvmath|floatimage\.cpp|inputoptions\.cpp|normalmap\.cpp"
     r"|quantize\.cpp", TEXTURE_TOOLS),
    (r"libpng|png[a-z]*\.c$", "libpng"),
    (r"xdelta", "xdelta3"),
    (r"scaleform[\\/](kernel|render|gfx|sound|video)|[\\/]src[\\/](kernel|render|gfx)[\\/]",
     "Scaleform"),
    (r"f:\\dd\\vctools|crt_bld", RUNTIME),
    (r"^e:\\dev-env|^[a-z0-9_.]+\.(cpp|c|h|inl)$|^[a-z0-9_]+\\", FUNCOM))]

STRING_RULES = {  # part of a literal
    "Lua": ("attempt to %s a %s value", "bad argument #%d", "_LOADED",
            "'for' initial value must be a number", "chunk has too many syntax levels",
            "unfinished string", "malformed number", "table index is nil",
            "invalid key to 'next'", "C stack overflow", "attempt to compare",
            "error in error handling", "'__index' chain too long", "unexpected symbol",
            "function arguments expected", "_PROMPT", "no calling environment",
            "invalid option '%%%c' to 'format'", "base out of range"),
    "zlib": ("incorrect header check", "invalid stored block lengths",
             "invalid distance too far back", "invalid code lengths set",
             "invalid literal/lengths set", "incompatible version",
             "unknown compression method", "invalid block type", "need dictionary",
             "too many length or distance symbols"),
    "libcurl": ("Curl_", "libcurl", "CURLOPT", "Couldn't resolve host",
                "Couldn't connect to server", "SSL certificate problem",
                "Failed writing body"),
    "TinyXML": ("TinyXML", "Error reading Attributes.", "Error parsing Element.",
                "Error parsing Declaration.", "Error reading end tag."),
    "Scaleform": ("Scaleform", "GFx ", "GFxPlayer"),
    "FMOD": ("FMOD ", "fmod_", ".fev", ".fsb"),
    "Umbra": ("Umbra",),
    "CRI Middleware": ("CRI ", "criMv", "CriMv", "CriSj", "CRICRS_", "CriSjUni", "@UTF1",
                       "@UTF2"),
    "NVAPI": ("nvapi",),
    "libpng": ("libpng", "PNG unsigned integer", "MNG features", "pCAL chunk", "cHRM",
               "Not enough image data", "Extra compressed data", "chromaticity"),
    "xdelta3": ("getblk", "source window length", "xdelta", "source file too short"),
    "amBX": ("amBX", "<ambx>")}

NAMESPACE_RULES = (
    ("google::protobuf::", "protobuf"), ("Scaleform::", "Scaleform"), ("physx::", "PhysX"),
    ("FMOD::", "FMOD"), ("boost::", "Boost"), ("luabind::", "luabind"), ("tbb::", "TBB"),
    ("Umbra::", "Umbra"), ("DPVS::", "Umbra"), ("Awesomium::", "Awesomium (import)"),
    ("alg_nv::", TEXTURE_TOOLS), ("alg_nvtt::", TEXTURE_TOOLS), ("amBX_", "amBX"),
    ("Cri", "CRI Middleware"))

SYMBOL = re.compile(r"\b((?:[A-Za-z_]\w*::)+[A-Za-z_~`'][\w`']*)")
LITERAL = re.compile(r'"((?:[^"\\\n]|\\.){2,300})"')
SOURCE_FILE = re.compile(r"\.(?:cpp|cc|c|h|hpp|inl|cxx)$", re.IGNORECASE)
DEFAULT_NAME = re.compile(r"^(thunk_)?FUN_[0-9a-f]+$")
RUNTIME_NAME = re.compile(
    r"^(_|__|operator_|std::|type_info|UnDecorator|DName|pDName|DNameStatus|pcharNode"
    r"|pairNode|__ExceptionPtr|_LocaleUpdate|_HeapManager|DelayLoad_|FID_conflict:)")

Function = dict[str, Any]
Evidence = tuple[dict[str, int], dict[str, int], list[str]]


def label_of_path(path: str) -> str | None:
    """Return the label of a source-file path."""
    return next((label for pattern, label in PATH_RULES if pattern.search(path.lower())),
                None)


def label_of_symbol(symbol: str) -> str | None:
    """Return the library whose namespace a symbol stands in."""
    return next((label for prefix, label in NAMESPACE_RULES if symbol.startswith(prefix)),
                None)


def read_evidence(path: Path) -> tuple[int, Evidence]:
    """Return address, strong and weak weights and notes of one decompiled function."""
    text = path.read_text(encoding="utf-8", errors="replace")
    code = text.split(CODE_START, 1)[-1]
    strong: Counter[str] = Counter()
    weak: Counter[str] = Counter()
    notes = []
    for literal in dict.fromkeys(LITERAL.findall(code)):
        if SOURCE_FILE.search(literal):
            if label := label_of_path(literal):
                strong[label] += 10
                notes.append(f"path:{literal}")
            continue
        for label, parts in STRING_RULES.items():
            if any(part in literal for part in parts):
                strong[label] += 6
                notes.append(f"str:{literal[:60]}")
                break
    for symbol in dict.fromkeys(SYMBOL.findall(code)):
        if label := label_of_symbol(symbol):
            weak[label] += 2
            notes.append(f"ns:{symbol[:70]}")
    return int(path.stem, 16), (dict(strong), dict(weak), notes[:NOTES])


def heaviest(weights: dict[str, int]) -> str | None:
    """Return the label with the greatest weight, the first one of equals."""
    return max(weights, key=weights.__getitem__) if weights else None


def weigh(function: Function, evidence: Evidence, is_handler: bool) -> None:
    """Add the evidence of the name and put everything into the function."""
    strong, weak, notes = Counter(evidence[0]), evidence[1], list(evidence[2])
    name = function["name"]
    if not DEFAULT_NAME.match(name):
        label = label_of_symbol(name) or (RUNTIME if RUNTIME_NAME.match(name) else None)
        if label:
            strong[label] += 8
            notes.append(f"name:{name[:60]}")
    if is_handler:
        strong[FUNCOM] += 100
        notes.append("AS native handler")
    function |= {"evidence": {"strong": dict(strong), "weak": weak}, "notes": notes,
                 "strong": heaviest(strong), "weak": heaviest(weak),
                 "label": None, "how": None}


def funcom_block_end(functions: list[Function]) -> int:
    """Return the last Funcom function before the libraries begin."""
    strong = [(function["addr"], function["strong"]) for function in functions
              if function["strong"] not in (None, RUNTIME)]
    for start in range(len(strong) - WINDOW):
        share = sum(label == FUNCOM for _, label in strong[start:start + WINDOW])
        if share < FUNCOM_SHARE:
            before = [address for address, label in strong[:start + 1] if label == FUNCOM]
            return before[-1] if before else strong[start][0]
    return strong[-1][0]


def label_and_fill(functions: list[Function], label_of: Callable[[Function], str | None],
                   block_end: int, suffix: str) -> None:
    """Label what has evidence, then the runs between two functions of one label."""
    anchors = []
    for number, function in enumerate(functions):
        if function["label"] is None and (label := label_of(function)):
            function["label"], function["how"] = label, f"direct{suffix}"
        if function["label"] == FUNCOM or (function["label"] is not None
                                           and function["addr"] > block_end):
            anchors.append(number)
    for first, last in pairwise(anchors):
        label = functions[first]["label"]
        if label != functions[last]["label"]:
            continue
        for function in functions[first + 1:last]:
            if function["label"] is None:
                function["label"], function["how"] = label, f"filled{suffix}"


def name_gaps(functions: list[Function]) -> None:
    """Give what is left the labels on both sides."""
    after: list[str] = []
    following = "end"
    for function in reversed(functions):
        after.append(following)
        following = function["label"] or following
    before = None
    for function, following in zip(functions, reversed(after), strict=True):
        if function["label"]:
            before = function["label"]
        else:
            function["label"] = f"unknown ({before} | {following})"
            function["how"] = "gap"


def merge_regions(functions: list[Function]) -> list[Function]:
    """Return the runs of functions with the same label."""
    regions: list[Function] = []
    for function in functions:
        end = function["addr"] + max(function["size"], 1) - 1
        if regions and regions[-1]["label"] == function["label"]:
            region = regions[-1]
            region.update(end=end, number=region["number"] + 1,
                          size=region["size"] + function["size"])
        else:
            regions.append({"label": function["label"], "start": function["addr"],
                            "end": end, "number": 1, "size": function["size"]})
    return regions


def count_labels(functions: list[Function]) -> list[tuple[str, int, int, int]]:
    """Return label, functions, bytes and direct ones, the largest code first."""
    totals: dict[str, list[int]] = {}
    for function in functions:
        label = function["label"]
        total = totals.setdefault("unknown" if label.startswith("unknown") else label,
                                  [0, 0, 0])
        total[0] += 1
        total[1] += function["size"]
        total[2] += function["how"] == "direct"
    return sorted(((label, *total) for label, total in totals.items()),
                  key=lambda row: -row[2])


def make_page(rows: list[tuple[str, int, int, int]], regions: list[Function],
              functions: int, size: int) -> str:
    """Return the text of LIBRARY_MAP.md."""
    lines = [
        "# Library map: Funcom code vs third-party code\n",
        "Generated by `tools/library_map.py` from source-path strings, library-specific "
        "strings, library namespaces and Ghidra-assigned names in `decomp_raw`, then "
        "gap-filled between same-label anchors (libraries link as contiguous blocks). Sizes "
        "are function body bytes.\n",
        "| Label | Functions | % of functions | Code bytes | % of code | Directly evidenced |",
        "|---|---|---|---|---|---|"]
    lines += [f"| {label} | {number:,} | {100 * number / functions:.1f}% | {code:,} | "
              f"{100 * code / size:.1f}% | {direct:,} |"
              for label, number, code, direct in rows]
    lines += [f"| **Total** | {functions:,} | | {size:,} | | |\n",
              f"## Regions of {REGION_SIZE}+ functions\n",
              "| Start | End | Label | Functions | Bytes |\n|---|---|---|---|---|"]
    lines += [f"| `{region['start']:#x}` | `{region['end']:#x}` | {region['label']} | "
              f"{region['number']:,} | {region['size']:,} |"
              for region in regions if region["number"] >= REGION_SIZE]
    return "\n".join(lines) + "\n"


def read_functions() -> list[Function]:
    """Return address, name, status and body size of every function, by address."""
    entries = json.loads(INDEX.read_text(encoding="utf-8"))["functions"]
    return sorted(({
        "addr": int(entry["address"], 16), "name": entry["name"], "status": entry["status"],
        "size": sum(int(part["end"], 16) - int(part["start"], 16) + 1
                    for part in (entry.get("body") or {}).get("ranges") or [])}
        for entry in entries if entry["address"].startswith("0x")),
        key=lambda function: function["addr"])


def main() -> int:
    """Label every function and write both files."""
    parser = argparse.ArgumentParser(description="Label Funcom and library code.")
    parser.add_argument("out", type=Path, metavar="OUT")
    options = parser.parse_args()
    tags_file, page_file = (options.out / name for name in (
        "library_tags.json", "LIBRARY_MAP.md"))
    if standing := [str(path) for path in (tags_file, page_file) if path.exists()]:
        parser.error(f"these files stand already: {standing}")
    functions = read_functions()
    with ProcessPoolExecutor(max_workers=max(1, (os.cpu_count() or 2) // 2)) as pool:
        evidence = dict(pool.map(read_evidence, sorted(FUNCTIONS.glob("*.c")),
                                 chunksize=500))
    handlers = {int(method["handler"], 16)
                for entry in json.loads(HANDLERS.read_text(encoding="utf-8"))["classes"]
                for method in entry["methods"] if method["handler"]}
    for function in functions:
        address = function["addr"]
        weigh(function, evidence.get(address, ({}, {}, [])), address in handlers)
    block_end = funcom_block_end(functions)
    print(f"Funcom block ends near {block_end:#x}")
    label_and_fill(functions, lambda function: (
        None if function["strong"] == RUNTIME else function["strong"]), block_end, "")
    label_and_fill(functions, lambda function: function["strong"] or function["weak"],
                   block_end, " (weak)")
    name_gaps(functions)
    rows, regions = count_labels(functions), merge_regions(functions)
    size = sum(function["size"] for function in functions)
    options.out.mkdir(parents=True, exist_ok=True)
    with tags_file.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump([function | {"addr": hex(function["addr"])} for function in functions],
                  handle, indent=0)
    with page_file.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(make_page(rows, regions, len(functions), size))
    for label, number, code, direct in rows:
        print(f"{label:22} fns {number:6} ({100 * number / len(functions):5.1f}%)  bytes "
              f"{code:9} ({100 * code / size:5.1f}%)  direct {direct}")
    print("regions:", len(regions))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
