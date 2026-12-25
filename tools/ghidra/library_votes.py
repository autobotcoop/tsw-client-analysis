"""Cross-check of library matches by the other matches of the same build.

Runtime:
    Python: >=3.13
    Environments: analysis, pyghidra (tools\\.venv313)
    Compatibility: Does not require Python features newer than 3.13.

READ_ONLY; a module without a command line. SOP Rev 1.7, "Library-match evidence", Anchor 3, as
answered on r683 and r685 (HISTORY.md lines 2810, 2813): the own observations of a match are
taken out before the targets are counted, several references of one match are one vote, a
target without another witness is unconfirmed, and an import that the import table names
otherwise disagrees. One witness at another address is a disagreement, whatever the others
say and also when the program holds two copies. Two referrers may support each other on a
leaf. Only an eligible match is a witness: who is, libgates.py says, by tests that do not use
the votes. As answered on r686 to r690 (HISTORY.md line 2818): the reference of a match to
itself supports nobody and is no cross-check of its own, but must land at the match; a match
whose own targets settle which of several names it has does not vote, and refers to a leaf only
if its name and its outgoing cut stand without every field that holds the leaf's address; a
match refused by the votes still votes, but does not refer. Harder reading, open (S3): a
reference to itself speaks against a match that puts the symbol elsewhere.
"""

from __future__ import annotations

import collections
import re
from collections.abc import Iterable, Mapping
from typing import NamedTuple

import pefile

AGREES, UNCONFIRMED, DISAGREES = "agrees", "unconfirmed", "disagrees"
ITSELF = "itself"
PASSES, NO_ROUTE, REFUSED = "passes", "no route", "refused"
IMPORT = re.compile(r"__imp_[_@]?(\w+?)(?:@\d+)?")


class Target(NamedTuple):
    """An address a match refers to, and what the other matches of the build say of it."""

    symbol: str
    address: int
    witnesses: Mapping[int, int]  # address -> how many other matches put the symbol there
    home: int | None = None  # where the match has this symbol, if it is one of its own


class Match(NamedTuple):
    """A unique match: where it starts, what it refers to, and if it may be a witness."""

    start: int
    targets: tuple[tuple[str, int], ...]
    votes: bool
    own: Mapping[str, int] = {}  # its own symbols and their addresses


class Result(NamedTuple):
    """The outgoing cross-check of one match."""

    verdict: str
    agree: int
    disagree: int
    unconfirmed: int


class Incoming(NamedTuple):
    """The incoming route of one match."""

    verdict: str
    confirming: int
    elsewhere: list[int]


def witnessed(matches: Iterable[Match]) -> list[tuple[Target, ...]]:
    """Return the targets of each match, in order, with the witnesses other than itself."""
    matches = list(matches)
    tally = collections.defaultdict(lambda: collections.defaultdict(set))
    selves = collections.defaultdict(set)
    for match in matches:
        if match.votes:
            for symbol, address in match.targets:
                tally[symbol][address].add(match.start)
                if symbol in match.own:
                    selves[symbol].add(match.start)
    rows = []
    for match in matches:
        row = []
        for symbol, address in dict.fromkeys(match.targets):
            others = {place: len(starts - {match.start} - (
                          selves[symbol] if place == address else set()))
                      for place, starts in tally[symbol].items()}
            row.append(Target(symbol, address, {p: n for p, n in others.items() if n},
                              match.own.get(symbol)))
        rows.append(tuple(row))
    return rows


def import_names(data: bytes) -> dict[int, str | None]:
    """Return the name behind each import entry of a program; None: imported by number."""
    program = pefile.PE(data=data, fast_load=True)
    program.parse_data_directories([pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    return {one.address: one.name.decode("latin-1") if one.name else None
            for library in program.DIRECTORY_ENTRY_IMPORT for one in library.imports}


def judge(target: Target, imports: Mapping[int, str | None]) -> str:
    """Say what the import table and the other matches make of a target."""
    named = IMPORT.fullmatch(target.symbol.rpartition(":")[2])
    real = imports.get(target.address)
    if named and real is not None and real != named[1]:
        return DISAGREES
    if any(place != target.address for place in target.witnesses):
        return DISAGREES
    if target.home is not None:
        return ITSELF if target.address == target.home else DISAGREES
    return AGREES if target.witnesses else UNCONFIRMED


def outgoing(targets: Iterable[Target], imports: Mapping[int, str | None]) -> Result:
    """Return the outgoing cross-check of a match."""
    count = collections.Counter(judge(target, imports) for target in targets)
    verdict = (REFUSED if count[DISAGREES] else PASSES if count[AGREES] else NO_ROUTE)
    return Result(verdict, count[AGREES], count[DISAGREES], count[UNCONFIRMED])


def settled(rivals: Mapping[tuple, Iterable[Target]], imports: Mapping[int, str | None],
            without: int | None = None) -> list[tuple]:
    """Return the possible names of a match that pass, without the fields at an address."""
    return [names for names, targets in rivals.items() if outgoing(
        (t for t in targets if t.address != without), imports).verdict == PASSES]


class References:
    """The references that matches make to a symbol, for the incoming route."""

    def __init__(self, imports: Mapping[int, str | None]) -> None:
        """Start without references."""
        self.imports = imports
        self.landing = collections.defaultdict(lambda: collections.defaultdict(set))

    def add(self, build: str, start: int, targets: Iterable[Target],
            name: tuple = (), rivals: Mapping[tuple, Iterable[Target]] | None = None) -> None:
        """Take the references of a match that passes the outgoing cut.

        rivals: the targets under each possible name of a match with several; it refers only
        where `name` alone is settled with and without the address referred to.
        """
        targets = tuple(targets)
        if outgoing(targets, self.imports).verdict == PASSES:
            for target in targets:
                if not rivals or all(settled(rivals, self.imports, address) == [name]
                                     for address in (None, target.address)):
                    self.landing[build, target.symbol][target.address].add(start)

    def incoming(self, build: str, symbols: Iterable[str], entry: int,
                 start: int) -> Incoming:
        """Return the incoming route of the match at `start` for its symbol at `entry`."""
        seen = collections.defaultdict(set)
        for symbol in symbols:
            for address, users in self.landing.get((build, symbol), {}).items():
                seen[address] |= users - {start}
        here = seen.pop(entry, set())
        elsewhere = sorted(address for address, users in seen.items() if users)
        if not here or elsewhere:
            return Incoming(NO_ROUTE, 0, elsewhere)
        return Incoming(PASSES, len(here), [])
