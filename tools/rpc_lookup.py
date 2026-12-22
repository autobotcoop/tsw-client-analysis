"""Look up RPC methods of the client by interface, number or name. READ_ONLY.

Takes the place of rpcq.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: protocol/rpc_catalog.json. Writes no file. Prints one line per method: direction,
interface, number and name with the parameters the catalog holds. The catalog's names are
those of the client's own log strings; a line printed here is no SOP evidence.

Usage: python -I rpc_lookup.py INTERFACE [METHOD ...]
       INTERFACE is any part of the interface name, in any case; "" for all of them.
       METHOD is a number or a whole name. Exit 1 if nothing is found.
Example: python -I rpc_lookup.py GameChar 0 2 141
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Iterator
from pathlib import Path

CATALOG = Path(__file__).resolve().parent.parent / "protocol" / "rpc_catalog.json"
SIDES = {"client_to_server": "C->S", "server_to_client": "S->C"}


def find_methods(catalog: dict, interface: str, methods: set[str]) -> Iterator[str]:
    """Yield a line for every method that fits, by interface and number as text."""
    for side, arrow in SIDES.items():
        for name, entries in sorted(catalog[side].items()):
            if interface.lower() not in name.lower():
                continue
            for method, entry in sorted(entries.items(),
                                        key=lambda item: str(item[1].get("message_id"))):
                number = str(entry.get("message_id"))
                if methods and number not in methods and method not in methods:
                    continue
                details = (entry.get("params") if side == "client_to_server"
                           else ", ".join(entry.get("fields") or []))
                yield f"{arrow} {name:34} {number:>11}  {method}({details or ''})"


def main() -> int:
    """Print the methods that fit."""
    parser = argparse.ArgumentParser(description="Look up RPC methods.")
    parser.add_argument("interface")
    parser.add_argument("methods", nargs="*", metavar="METHOD")
    options = parser.parse_args()
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    lines = list(find_methods(catalog, options.interface, set(options.methods)))
    print("\n".join(lines) if lines else "no method found")
    return 0 if lines else 1


if __name__ == "__main__":
    raise SystemExit(main())
