r"""The cut of a whole symbol into its parts: '::' outside template arguments and round brackets.

One function for commit_promotion.py and the round trip V5 of Amendment V, moved unchanged
from next_batch\amendment_v_cut_20261223.py (case table CT1 to CT18, 94ef0f42). The signs of an
operator are no brackets, as in sop_gates._split_last. The committer's check after the write
takes its parts from here too, so it guards the write, not this function; CT1 to CT5 and V5
show the function.
Runtime: Python >=3.13; environments: analysis, angr, pyghidra (standard library alone).
"""
import re

SIGN = re.compile(r"(?<!\w)operator(<<=|>>=|->\*|<=|>=|<<|>>|->|<|>)")
OPEN, CLOSE = "<(", ">)"


def balanced(text: str) -> bool:
    """Every bracket is closed, in order, each by its own kind."""
    waiting = []
    for sign in text:
        if sign in OPEN:
            waiting.append(CLOSE[OPEN.index(sign)])
        elif sign in CLOSE and (not waiting or waiting.pop() != sign):
            return False
    return not waiting


def without_operators(text: str) -> str | None:
    """The text with the signs of every operator covered; None when no reading balances."""
    sign = SIGN.search(text)
    if sign is None:
        return text if balanced(text) else None
    for size in range(len(sign[1]), 0, -1):
        covered = (text[:sign.start()] + "_" * (sign.start(1) - sign.start() + size)
                   + text[sign.start(1) + size:])
        plain = without_operators(covered)
        if plain is not None:
            return plain
    return None


def parts(symbol: str) -> list[str] | None:
    """The parts of a symbol in order; None when it cannot be cut without doubt."""
    plain = without_operators(symbol)
    if plain is None:
        return None
    found, depth, start = [], 0, 0
    for place, sign in enumerate(plain):
        depth += (sign in OPEN) - (sign in CLOSE)
        if depth == 0 and plain.startswith("::", place) and place >= start:
            found.append(symbol[start:place])
            start = place + 2
    found.append(symbol[start:])
    return found if all(found) else None
