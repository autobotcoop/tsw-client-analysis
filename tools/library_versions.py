"""Find version and copyright strings of third-party libraries in the client. READ_ONLY.

Takes the place of find_lib_versions.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: TheSecretWorldDX11.exe. Writes no file. Prints for each library the number of
different strings that fit its pattern and the first 8 with their addresses. A string shows
that the text is in the file, not that the library's code is.

Usage: python -I library_versions.py [LIBRARY ...]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent))

import passblob_class_index as index

SHOWN = 8
SHORTEST = 6
PATTERNS = {
    "zlib": rb"(?:deflate|inflate) [0-9.]+ Copyright[^\x00]{0,80}|zlib[ -][0-9]\.[0-9.]+",
    "Lua": (rb"\$?Lua(?:Version|Authors)?:? ?(?:Lua )?[0-9]\.[0-9][^\x00]{0,60}"
            rb"|Lua [0-9]\.[0-9][^\x00]{0,60}"),
    "protobuf": (rb"[^\x00]{0,40}Protocol Buffer[^\x00]{0,120}"
                 rb"|google[/\\]protobuf[/\\][^\x00]{0,60}"),
    "libpng": rb"libpng(?: version)? [0-9.]+[^\x00]{0,40}",
    "libjpeg": rb"(?:IJG|Independent JPEG Group)[^\x00]{0,60}|libjpeg[^\x00]{0,40}",
    "FreeType": rb"FreeType[^\x00]{0,60}",
    "Scaleform": rb"Scaleform[^\x00]{0,60}|GFx [0-9.]+[^\x00]{0,40}",
    "FMOD": rb"FMOD[^\x00]{0,60}",
    "Umbra": rb"Umbra[^\x00]{0,60}",
    "PhysX": rb"PhysX[^\x00]{0,60}|APEX[^\x00]{0,40}",
    "Bink/RAD": rb"Bink[^\x00]{0,40}|RAD Game Tools[^\x00]{0,40}",
    "Boost": rb"boost[/\\][^\x00]{0,60}",
    "STLport/Dinkumware": rb"Copyright \(c\) [0-9-]+ by P\.J\. Plauger[^\x00]{0,40}",
    "MSVC CRT": rb"f:\\dd\\vctools\\crt_bld[^\x00]{0,60}",
    "Ogg/Vorbis": rb"Xiph\.Org[^\x00]{0,60}|libVorbis[^\x00]{0,40}",
    "TinyXML/expat": rb"expat_[0-9.]+|TinyXML[^\x00]{0,40}",
    "PCRE": rb"PCRE [0-9.]+[^\x00]{0,40}",
    "SQLite": rb"SQLite [^\x00]{0,40}|sqlite3[^\x00]{0,30}",
    "Awesomium": rb"Awesomium[^\x00]{0,60}"}


def find_strings(program: index.Program, pattern: bytes) -> dict[str, int]:
    """Return the different strings that fit, with the address of the first of each."""
    found: dict[str, int] = {}
    for match in re.finditer(pattern, program.image):
        text = match.group(0).decode("latin-1").strip()
        if len(text) >= SHORTEST:
            found.setdefault(text, program.base + match.start())
    return found


def main() -> int:
    """Print the strings of the chosen libraries."""
    parser = argparse.ArgumentParser(description="Find version strings of libraries.")
    parser.add_argument("libraries", nargs="*", metavar="LIBRARY")
    options = parser.parse_args()
    unknown = set(options.libraries) - PATTERNS.keys()
    if unknown:
        parser.error(f"unknown: {sorted(unknown)}; known: {list(PATTERNS)}")
    program = index.Program()
    for library in options.libraries or PATTERNS:
        found = find_strings(program, PATTERNS[library])
        if found:
            print(f"== {library}: {len(found)} distinct")
            for text, address in list(found.items())[:SHOWN]:
                print(f"   {address:#x}  {text[:110]!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
