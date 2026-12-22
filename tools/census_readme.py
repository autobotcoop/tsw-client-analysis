"""The README figures: put the census's numbers into README.md (census.py --readme).

Each rule finds one phrase of the README by its words and replaces only its numbers and
date. A README is changed only when every rule that applies finds its phrase exactly once;
all new texts are built before any file is written. The README says that every message
decodes exactly, so a census with a message that does not is refused.

name_kinds counts the formal names standing now by evidence kind: the COMMIT logs replayed
in time order by the rule of sop_gates._formal_names; it stops when its set differs from
the one of sop_gates. No result is evidence, a record or a gate of the SOP.

Not updated by this file (the census does not count them, or counts them differently): the
decompiled-function counts and "about 4,200" library functions.

Runtime:
    Python: >=3.13
    Environments: analysis (tools\\.venv)
    Compatibility: no feature newer than Python 3.13.
"""

import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

N = r"[\d,]+"
DAY = r"\d{4}-\d{2}-\d{2}"
LOG_NAME = re.compile(r"^(\w+)_log_(\d{8}T\d{6}Z)_COMMIT\.json$")
# README words -> the evidence kinds summed for them; every other kind goes to "others".
KIND_WORDS = {
    "library matches": ("library",),
    "constructors, destructors and deleting destructors": ("ddtor", "ctordtor"),
    "ActionScript UI handlers named": ("uihandler",),
    "outgoing RPC proxies": ("proxy",),
    "names from our compiled vtables": ("cvtable",),
    "virtual overrides": ("override",),
    "client-side RPC handlers": ("handler",),
    "Lua bindings": ("lua_name",),
    "RPC dispatchers": ("dispatcher",),
}


class RefusedError(Exception):
    """The figures or a README do not fit; nothing was written."""


@dataclass(frozen=True)
class Figures:
    """One census. messages and calls are (exact, total), or None when not decoded."""

    day: str
    messages: tuple[int, int] | None
    calls: tuple[int, int] | None
    methods: int
    schemas: int
    candidates: int
    stat_labels: int
    stat_names: int
    kinds: dict[str, int]


def name_kinds() -> dict[str, int]:
    """Formal names standing now, counted by evidence kind."""
    sys.path.insert(0, str(Path(__file__).resolve().parent / "ghidra"))
    import sop_gates as gates

    logs = []
    for path in Path(gates.LEDGER).glob("*_log_*_COMMIT.json"):
        match = LOG_NAME.match(path.name)
        if match is None:
            raise RefusedError(f"COMMIT log with an unknown name: {path.name}")
        logs.append((match[2], path, match[1]))
    kinds: dict[int, str] = {}
    for _, path, family in sorted(logs):
        for entry in json.loads(path.read_text(encoding="utf-8")).get("entries", []):
            if not entry.get("function_entry"):
                continue
            address = int(entry["function_entry"], 16)
            result = str(entry.get("result", "")).upper()
            if result == "PROMOTED":
                kinds[address] = ("library" if entry.get("library")
                                  else entry.get("kind") or family)
            elif ((result == "QUARANTINED" and family in ("library_quarantine",
                                                          "fold_quarantine"))
                  or (result == "RESET" and path.name.startswith(gates.RESET_LOGS))):
                kinds.pop(address, None)
    if not kinds or set(kinds) != set(gates._formal_names(gates.context())):
        raise RefusedError("the counted names differ from sop_gates._formal_names")
    return dict(Counter(kinds.values()))


def rules(figures: Figures) -> list[tuple[str, str]]:
    """(pattern, new text) for each phrase the census has a number for."""
    found = []
    if figures.messages is not None and figures.calls is not None:
        (exact, total), (call_exact, call_total) = figures.messages, figures.calls
        if not total or not call_total or exact != total or call_exact != call_total:
            raise RefusedError(
                f"not every message is exact ({exact:,} of {total:,}; calls "
                f"{call_exact:,} of {call_total:,}): the README sentence would be wrong")
        found.append((
            rf"decodes exactly \({DAY}\): {N} of {N} PassBlob messages and {N} of {N} "
            rf"direct RPC calls, {N} mismatches",
            f"decodes exactly ({figures.day}): {exact:,} of {total:,} PassBlob messages and "
            f"{call_exact:,} of {call_total:,} direct RPC calls, 0 mismatches"))
    total_names = sum(figures.kinds.values())
    if not total_names:
        raise RefusedError("no formal names counted")
    found += [
        (rf"{N} RPC methods are catalogued and {N} protobuf schemas recovered",
         f"{figures.methods:,} RPC methods are catalogued and {figures.schemas:,} protobuf "
         f"schemas recovered"),
        (rf"\*\*{N} formal names so far\*\* \({DAY};",
         f"**{total_names:,} formal names so far** ({figures.day};"),
        (rf"About {N} candidate names", f"About {round(figures.candidates, -1):,} "
         f"candidate names"),
        (rf"{N} stat objects are labelled",
         f"{figures.stat_labels:,} stat objects are labelled"),
        (rf"stat names \({N}\)", f"stat names ({figures.stat_names:,})")]
    listed = 0
    for words, kinds in KIND_WORDS.items():
        count = sum(figures.kinds.get(kind, 0) for kind in kinds)
        listed += count
        found.append((rf"(?<![\d,]){N} {re.escape(words)}", f"{count:,} {words}"))
    found.append((rf"and {N} others, most", f"and {total_names - listed:,} others, most"))
    return found


def new_text(text: str, figures: Figures, name: str) -> str:
    """The README text with the figures; refused unless each phrase stands once."""
    for pattern, replacement in rules(figures):
        count = len(re.findall(pattern, text))
        if count != 1:
            raise RefusedError(f"{name}: phrase found {count} times, not once: {pattern}")
        text = re.sub(pattern, lambda _, new=replacement: new, text)
    return text


def update(paths: list[Path], figures: Figures) -> list[str]:
    """Put the figures into each README; one report line per file."""
    texts = []
    for path in paths:
        old = path.read_bytes().decode("utf-8")
        texts.append((path, old, new_text(old, figures, path.name)))
    report = []
    for path, old, new in texts:
        if new != old:
            path.write_bytes(new.encode("utf-8"))
        report.append(f"{'updated' if new != old else 'already current'}: "
                      f"{path.parent.name}\\{path.name}")
    return report
