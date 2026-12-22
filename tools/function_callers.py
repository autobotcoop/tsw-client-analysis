"""Find the decompiled functions that mention a function, by call or by address. READ_ONLY.

Takes the place of callers.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: decomp_raw/functions/*.c. Writes no file. A function mentions an address when the
text after the pseudocode marker holds FUN_<address> or LAB_<address> and the text before
its first brace, its own signature, does not. Limits: a call through a vtable or a register
and a reference from data are not found; a function the decompiler shows by a library name
is not found by its address. A file that is not UTF-8 or has no marker stops the run.
Prints one line per function: its address and the labels it mentions.

Usage: python -I function_callers.py ADDRESS [ADDRESS ...]
"""

from __future__ import annotations

import argparse
import os
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from functools import partial
from pathlib import Path

FUNCTIONS = Path(__file__).resolve().parent.parent / "decomp_raw" / "functions"
MARKER = "not original source"


def labels_for(addresses: Sequence[int]) -> list[str]:
    """Return the labels the decompiler gives these addresses."""
    return [f"{kind}_{address:08x}" for kind in ("FUN", "LAB") for address in addresses]


def mentions(labels: Sequence[str], path: Path) -> tuple[str, list[str]]:
    """Return the address of one function file and the labels its body mentions."""
    _, marker, body = path.read_text(encoding="utf-8").partition(MARKER)
    if not marker:
        raise ValueError(f"{path.name}: no pseudocode marker")
    signature = body.partition("{")[0]
    return path.stem, [label for label in labels if label in body and label not in signature]


def find_callers(addresses: Sequence[int], folder: Path = FUNCTIONS) -> dict[str, list[str]]:
    """Return the functions that mention one of the addresses, in the order of the files."""
    files = sorted(folder.glob("*.c"), key=lambda path: path.name)
    if not files:
        raise ValueError(f"{folder}: no function files")
    workers = max(1, (os.cpu_count() or 2) // 2)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        found = pool.map(partial(mentions, labels_for(addresses)), files, chunksize=500)
        return {address: labels for address, labels in found if labels}


def main() -> int:
    """Print the functions that mention the given addresses."""
    parser = argparse.ArgumentParser(description="Find functions that mention a function.")
    parser.add_argument("address", nargs="+", type=lambda text: int(text, 16))
    for address, labels in find_callers(parser.parse_args().address).items():
        print(address, *labels)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
