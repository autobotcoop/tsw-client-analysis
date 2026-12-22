"""List the network and crypto imports of the client and the functions that use them.

Takes the place of net_imports.py (imports) and net_callers.py (callers) for new work; those
files and the two they wrote, protocol/net_imports.json and net_callers.json, stay unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

READ_ONLY; writes no file. Inputs: TheSecretWorldDX11.exe, game_src/libeay32.dll and
ssleay32.dll (names for imports by number), library_tags.json (functions and labels).
imports  each import with its address and the places in .text that hold that address. A
         place is taken 2 bytes before it, where a call or jmp through the table starts;
         the four bytes can also stand there by chance, so a place is a hint, no proof.
callers  the functions those places lie in, by library label, and Funcom's functions that
         use the basic socket calls.
--json prints the data in the form of the two older files.

Usage: python -I network_imports.py imports|callers [--json]
"""

from __future__ import annotations

import argparse
import bisect
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import pefile

PROJECT = Path(__file__).resolve().parent.parent
PROGRAM = PROJECT / "TheSecretWorldDX11.exe"
LIBRARIES = PROJECT / "game_src"
TAGS = PROJECT / "library_tags.json"
NETWORK = {"WS2_32.DLL", "WSOCK32.DLL", "LIBEAY32.DLL", "SSLEAY32.DLL", "WININET.DLL",
           "WINHTTP.DLL", "DNSAPI.DLL", "IPHLPAPI.DLL"}
BY_NUMBER = {"LIBEAY32.DLL": "libeay32.dll", "SSLEAY32.DLL": "ssleay32.dll"}
SOCKET_CALLS = ("connect", "send", "recv", "WSASend", "WSARecv", "socket", "WSASocketA",
                "select", "sendto", "recvfrom")
OWN = "Funcom"

Imports = dict[str, list[dict[str, Any]]]


def exports_by_number(path: Path) -> dict[int, str | None]:
    """Return the export names of a library by their number."""
    with pefile.PE(str(path), fast_load=True) as parsed:
        parsed.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        return {symbol.ordinal: symbol.name.decode() if symbol.name else None
                for symbol in parsed.DIRECTORY_ENTRY_EXPORT.symbols}


def read_imports() -> Imports:
    """Return the network imports by library, with the places that refer to them."""
    numbers = {library: exports_by_number(LIBRARIES / name)
               for library, name in BY_NUMBER.items()}
    found: Imports = {}
    with pefile.PE(str(PROGRAM), fast_load=True) as parsed:
        parsed.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        base = parsed.OPTIONAL_HEADER.ImageBase
        image = parsed.get_memory_mapped_image()
        code = next(part for part in parsed.sections if part.Name.rstrip(b"\0") == b".text")
        start, end = code.VirtualAddress, code.VirtualAddress + code.Misc_VirtualSize
        for entry in parsed.DIRECTORY_ENTRY_IMPORT:
            library = entry.dll.decode().upper()
            if library not in NETWORK:
                continue
            for item in entry.imports:
                name = (item.name.decode() if item.name
                        else numbers.get(library, {}).get(item.ordinal)
                        or f"ord_{item.ordinal}")
                wanted, places = item.address.to_bytes(4, "little"), []
                position = image.find(wanted, start, end)
                while position != -1:
                    places.append(hex(base + position - 2))
                    position = image.find(wanted, position + 1, end)
                found.setdefault(library, []).append({
                    "name": name, "ordinal": item.ordinal, "iat": hex(item.address),
                    "ref_sites": places})
    return found


def find_callers(imports: Imports) -> dict[str, list[dict[str, Any]]]:
    """Return the functions that use each import, one entry per place."""
    tags = json.loads(TAGS.read_text(encoding="utf-8"))
    starts = [int(tag["addr"], 16) for tag in tags]
    found: dict[str, list[dict[str, Any]]] = {}
    for library, items in imports.items():
        for item in items:
            users = found[f"{library}!{item['name']}"] = []
            for place in (int(text, 16) for text in item["ref_sites"]):
                number = bisect.bisect_right(starts, place) - 1
                if number < 0 or place > starts[number] + max(tags[number]["size"], 1):
                    continue
                tag = tags[number]
                paths = [note.removeprefix("path:") for note in tag["notes"]
                         if note.startswith("path:")]
                users.append({"function": tag["addr"], "name": tag["name"],
                              "label": tag["label"], "paths": paths[:2]})
    return found


def show_imports(imports: Imports) -> None:
    """Print the imports with the number of places."""
    for library, items in imports.items():
        print(f"== {library}: {len(items)} imports")
        print("   " + ", ".join(f"{item['name']}({len(item['ref_sites'])})" for item in
                                sorted(items, key=lambda item: item["name"])))


def show_callers(callers: dict[str, list[dict[str, Any]]]) -> None:
    """Print the uses by label and Funcom's users of the socket calls."""
    labels: defaultdict[str, Counter[str]] = defaultdict(Counter)
    for name, users in callers.items():
        for user in users:
            labels[user["label"]][name] += 1
    for label, counts in sorted(labels.items(), key=lambda item: -item[1].total()):
        print(f"== {label}: {counts.total()} refs")
        print("   " + ", ".join(f"{name.split('!')[1]}×{number}"  # noqa: RUF001 - as before
                                for name, number in counts.most_common(40)))
    print(f"\n== {OWN} functions calling core socket APIs")
    users_of: dict[str, tuple[set[str], list[str]]] = {}
    for call in SOCKET_CALLS:
        for user in callers.get(f"WS2_32.DLL!{call}", []):
            if user["label"] == OWN:
                users_of.setdefault(user["function"], (set(), user["paths"]))[0].add(call)
    for function, (calls, paths) in sorted(users_of.items()):
        print(f"   {function}  {','.join(sorted(calls)):28}  {paths}")


def main() -> int:
    """Print the imports or their callers."""
    parser = argparse.ArgumentParser(description="List network imports and their users.")
    parser.add_argument("report", choices=("imports", "callers"))
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    imports = read_imports()
    data = imports if options.report == "imports" else find_callers(imports)
    if options.json:
        print(json.dumps(data, indent=1))
    elif options.report == "imports":
        show_imports(data)
    else:
        show_callers(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
