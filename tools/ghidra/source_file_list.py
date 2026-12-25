"""List every source file (.cpp, .cc, .c) that the client names, with where it is named.

Run: run_python, env analysis, no arguments. Writes tools/ghidra/source_files.tsv and
prints the counts. The list says which files the program mentions, not what they do. A
function that names a file can hold code of another file (inlined code), so this is
context and no evidence for a name. source_names.tsv is a different list: functions that
can be tied to one file.
"""

import collections
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CODE = ROOT / "decomp_raw" / "functions"
CLIENT = ROOT / "game_src" / "TheSecretWorldDX11.exe"
OUT = ROOT / "tools" / "ghidra" / "source_files.tsv"
NAMED = re.compile(r'"((?:[\w\\/:.\- ]*[\\/])?[\w.\-]+\.(?:cpp|cc|c))"', re.IGNORECASE)
IN_CLIENT = re.compile(rb"((?:[\w\\/:.\- ]*[\\/])?[\w.\-]+\.(?:cpp|cc|c))\x00", re.IGNORECASE)
SHOWN = 6


def split_path(text: str) -> tuple[str, str]:
    """Return the file name and its folder without the build machine's own folders."""
    parts = [part for part in re.split(r"[\\/]+", text) if part]
    lowered = [part.lower() for part in parts]
    if "code" in lowered:
        parts = parts[lowered.index("code") + 1 :]
    elif ":" in parts[0]:
        parts = ["(other build folder)", parts[-1]]
    return parts[-1], "/".join(parts[:-1])


def from_code() -> dict[str, list[tuple[str, str, str]]]:
    """Return per lower-case file name the (name, folder, function) places in the code."""
    ripgrep = shutil.which("rg")
    if ripgrep is None:
        raise SystemExit("rg not found")
    pattern = r'"[^"]*\.(cpp|cc|c)"'
    run = subprocess.run(
        [ripgrep, "-i", "-o", "--no-heading", "--no-line-number", pattern, str(CODE)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    found = collections.defaultdict(list)
    for line in run.stdout.splitlines():
        place, _, text = line.partition(".c:")
        match = NAMED.fullmatch(text.strip())
        if match:
            name, folder = split_path(match.group(1))
            found[name.lower()].append((name, folder, Path(place).name))
    return found


def from_client() -> dict[str, tuple[str, str]]:
    """Return per lower-case file name the name and folder in the client's own strings."""
    found = {}
    for match in IN_CLIENT.finditer(CLIENT.read_bytes()):
        name, folder = split_path(match.group(1).decode("ascii"))
        found.setdefault(name.lower(), (name, folder))
    return found


def notes_naming(names: set[str]) -> dict[str, list[str]]:
    """Return per lower-case file name the plain-language notes that name it."""
    found = collections.defaultdict(list)
    notes = [ROOT / "MAP.md", ROOT / "README.md", *sorted((ROOT / "systems").glob("*.md"))]
    for note in notes:
        words = re.findall(r"[\w.\-]+\.(?:cpp|cc|c)\b", note.read_text("utf-8"), re.IGNORECASE)
        for word in sorted({word.lower() for word in words} & names):
            found[word].append(note.relative_to(ROOT).as_posix())
    return found


def main() -> None:
    """Write the list and print what it holds."""
    code, client = from_code(), from_client()
    names = set(code) | set(client)
    notes = notes_naming(names)
    rows = ["# file\tfolder\tfunctions naming it\tfirst functions\tnotes naming it"]
    for key in sorted(names):
        places = code.get(key, [])
        if places:
            shown = collections.Counter(place[0] for place in places).most_common(1)[0][0]
            folders = sorted({place[1] for place in places if place[1]}, key=str.lower)
        else:
            shown, folder = client[key]
            folders = [folder] if folder else []
        functions = sorted({place[2] for place in places}, key=lambda text: int(text, 16))
        cells = [shown, "; ".join(folders), str(len(functions))]
        cells += [" ".join(functions[:SHOWN]), ", ".join(notes.get(key, []))]
        rows.append("\t".join(cells))
    OUT.write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    print(f"files listed: {len(names)}")
    print(f"named in the decompiled code: {len(code)}")
    print(f"only in the client's strings: {len(names - set(code))}")
    print("only in the code:", " ".join(sorted(set(code) - set(client))) or "none")
    print(f"named in a note: {len(notes)}")
    print("client strings only:", " ".join(sorted(names - set(code))))


if __name__ == "__main__":
    main()
