"""The status block at the top of README.md: five figures, a bar and the names over time.

Sources: a report of project_census.py (--report), the COMMIT logs replayed by day (the rule
of census_readme.name_kinds; the last day must equal the report), the README's own sentence
on the messages (counted with the captures, so with its own date), the pages in systems/ and
the newest result of the byte-match pilot (Ledger, check_match_pilot_*.json).
The block stands between two marks and is replaced whole; without the marks it is put before
the heading "Use of AI". Writes README.md of this repository and of the local public copy, if
it is there, each with the number of its own pages; both texts are built before one is
written. Commits nothing. No figure is evidence, a record or a gate of the SOP.

Runtime: Python >=3.13; environment: analysis (tools\\.venv).
"""

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import census_readme

PROJECT = Path(__file__).resolve().parents[1]
PUBLIC = PROJECT.parent / "public_copy" / "tsw-client-analysis"
BEGIN, END = "<!-- status:begin -->", "<!-- status:end -->"
STANDING = re.compile(r"<!-- status:begin[^>]*-->.*?<!-- status:end -->", re.DOTALL)
BEFORE = "## Use of AI"
SMALLEST_CHANGE = 40  # a day with a smaller rise gets no row, but for the last day
WIDTH = 40
NEXT_MARKS = (7_000, 10_000, 20_000, 30_000, 40_000, 50_000)


def number(pattern: str, text: str) -> tuple[int, ...]:
    """The numbers of a phrase that must stand exactly once."""
    found = re.findall(pattern, text)
    if len(found) != 1:
        raise SystemExit(f"[STOP] found {len(found)} times, not once: {pattern}")
    row = found[0] if isinstance(found[0], tuple) else (found[0],)
    return tuple(int(x.replace(",", "")) for x in row)


def names_by_day() -> dict[str, int]:
    """Formal names standing at the end of each day (UTC) with a COMMIT log."""
    sys.path.insert(0, str(PROJECT / "tools" / "ghidra"))
    import sop_gates as gates

    logs = [(m[2], p, m[1]) for p in Path(gates.LEDGER).glob("*_log_*_COMMIT.json")
            if (m := census_readme.LOG_NAME.match(p.name))]
    standing: set[int] = set()
    days = {}
    for stamp, path, family in sorted(logs):
        for entry in json.loads(path.read_text("utf-8")).get("entries", []):
            if not entry.get("function_entry"):
                continue
            address = int(entry["function_entry"], 16)
            result = str(entry.get("result", "")).upper()
            if result == "PROMOTED":
                standing.add(address)
            elif ((result == "QUARANTINED"
                   and family in ("library_quarantine", "fold_quarantine"))
                  or (result == "RESET" and path.name.startswith(gates.RESET_LOGS))):
                standing.discard(address)
        days[f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}"] = len(standing)
    return days


def matched() -> tuple[int, int]:
    """Functions matched byte for byte, and those tried, by the newest result."""
    newest = max((PROJECT.parent / "Ledger").glob("check_match_pilot_*.json"))
    result = json.loads(newest.read_text("utf-8"))
    return result["matched"], result["functions"]


def history(days: dict[str, int]) -> list[str]:
    """Table rows: the days with a real change, and the last one."""
    rows, before = [], 0
    for day, count in days.items():
        if count < before or count - before >= SMALLEST_CHANGE or day == max(days):
            rows.append(f"| {day} | {count:,} | {count - before:+,} |")
            before = count
    return rows


def block(report: str, readme: str, pages: int, days: dict[str, int]) -> str:
    """The text between the marks."""
    n = census_readme.N
    day = re.search(r"census - (\d{4}-\d{2}-\d{2})", report)[1]
    total, = number(rf"functions: ({n}) \(decompiled", report)
    named, = number(rf"formal names in the COMMIT logs\): ({n})", report)
    described, = number(rf"described functions: ({n}) \(", report)
    either, = number(rf"named or described: ({n});", report)
    exact, messages = number(rf": ({n}) of ({n}) PassBlob messages", readme)
    counted = re.search(rf"decodes exactly \(({census_readme.DAY})\)", readme)[1]
    if named != days[max(days)]:
        raise SystemExit("[STOP] the report and the COMMIT logs differ")
    same, tried = matched()
    mark = next(m for m in NEXT_MARKS if m > named)
    full = round(WIDTH * either / total)
    return "\n".join((
        BEGIN, f"## Status at a glance ({day})", "",
        f"`{'█' * full}{'░' * (WIDTH - full)}` **{100 * either / total:.1f}%** of all "
        "functions named or described", "",
        "| | Now |", "|---|---|",
        f"| Functions named or described | {either:,} of {total:,} |",
        f"| Functions with a formal name | {named:,} (next mark: {mark:,}) |",
        f"| Functions described in plain English | {described:,} |",
        f"| Network messages decoded exactly | {exact:,} of {messages:,} in our captures "
        f"({counted}) |",
        f"| Game systems with a page of their own | {pages} |",
        f"| Small functions matched byte for byte | {same} (of {tried} tried) |", "",
        "The total also counts library code that is not Funcom's, so 100% is not the goal. "
        "Byte for byte means: C++ we wrote, compiled with the game's compiler, gives the same "
        "code but for addresses the linker fills in. It is a small trial on functions drawn "
        "at random; rebuilding the whole program that way is not a goal.", "",
        "**Formal names over time.** A falling number means that names were taken back after "
        "a recheck.", "",
        "| Date | Formal names | Change |", "|---|---|---|", *history(days), END))


def new_text(folder: Path, report: str, days: dict[str, int]) -> str:
    """The README of a folder with its block, line ends as they were."""
    old = (folder / "README.md").read_bytes().decode("utf-8")
    text = old.replace("\r\n", "\n")
    made = block(report, text, len(list((folder / "systems").glob("*.md"))), days)
    marks, heading = text.count("<!-- status:"), f"\n{BEFORE}\n"
    if marks == 2 and len(STANDING.findall(text)) == 1:
        text = STANDING.sub(lambda _: made, text)
    elif marks == 0 and text.count(heading) == 1:
        text = text.replace(heading, f"\n{made}\n{heading}")
    else:
        raise SystemExit(f"[STOP] {folder.name}: the marks or the heading do not stand once")
    return text.replace("\n", "\r\n") if "\r\n" in old else text


def main() -> int:
    """Build every new text, then write them."""
    parser = argparse.ArgumentParser(description="Put the status block into the READMEs.")
    parser.add_argument("--report", type=Path, required=True)
    report = parser.parse_args().report.read_text("utf-8")
    days = names_by_day()
    folders = [f for f in (PROJECT, PUBLIC) if f == PROJECT or (f / "README.md").is_file()]
    texts = [(f / "README.md", new_text(f, report, days)) for f in folders]
    for path, text in texts:
        changed = path.read_bytes() != text.encode("utf-8")
        if changed:
            path.write_bytes(text.encode("utf-8"))
        print(f"{'updated' if changed else 'already current'}: {path}")
    print(STANDING.search(texts[0][1])[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
