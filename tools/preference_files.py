"""Extract the preference files the server sends at login from a capture.

Takes the place of login_prefs.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Messages: PlayerInterface.SendSubscriptionSettings (account), SendCharacterSettings
(character) and SendCharacterPreview (preview). Each holds a u32 BE length and that many
bytes, for a character after its 8-byte id: "IOz1", u32 LE plain size, a zlib stream. Plain
it is a list of files: u32 LE name length, name, u32 LE size, bytes. An empty buffer holds no
file. Many buffers go on after the end of the zlib stream; what those bytes are is not known,
and their number is reported on stderr. So is a message that does not fit this form; no file
of it is written.
Writes the files to DIR/account, DIR/character and DIR/preview; a later message of a kind
with other content goes to <kind>_2, <kind>_3 and so on. DIR is tools/.login_prefs/<capture
name> by default, which git ignores: the files are the player's own settings, keep them
local. A file that stands with other bytes is an error before anything is written.

Usage: python -I preference_files.py CAPTURE [--out DIR]
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
import zlib
from pathlib import Path, PureWindowsPath
from typing import NamedTuple

sys.path.append(str(Path(__file__).resolve().parent))

import capture_reader as reader

TOOLS = Path(__file__).resolve().parent
# method -> folder and number of bytes before the length
KINDS = {0x15F7AF22: ("account", 0), 0x233605B9: ("character", 8), 0x206B6EE5: ("preview", 8)}
MAGIC = b"IOz1"
SIZE = struct.Struct("<I")
PAIR = struct.Struct("<II")
VISUAL_SIZE = 88


class Archive(NamedTuple):
    """The files of one message."""

    kind: str
    files: tuple[tuple[str, bytes], ...]
    unread: int = 0


def take(data: bytes, position: int) -> tuple[bytes, int]:
    """Return bytes with their u32 LE length before them, and the position after them."""
    if position + SIZE.size > len(data):
        raise ValueError("no room for a length")
    start = position + SIZE.size
    end = start + SIZE.unpack_from(data, position)[0]
    if end > len(data):
        raise ValueError("a length runs past the end")
    return data[start:end], end


def unpack_archive(packed: bytes) -> tuple[tuple[tuple[str, bytes], ...], int]:
    """Return the files in an IOz1 buffer and the number of bytes after its zlib stream."""
    if not packed:
        return (), 0
    if packed[:4] != MAGIC or len(packed) < 8:
        raise ValueError("no IOz1 buffer")
    inflater = zlib.decompressobj()
    try:
        plain = inflater.decompress(packed[8:])
    except zlib.error as error:
        raise ValueError(f"the zlib stream breaks: {error}") from error
    if not inflater.eof:
        raise ValueError("the zlib stream does not end")
    if len(plain) != SIZE.unpack_from(packed, 4)[0]:
        raise ValueError("the plain size is not the stated one")
    files = []
    position = 0
    while position < len(plain):
        name, position = take(plain, position)
        content, position = take(plain, position)
        files.append((name.decode("latin-1"), content))
    return tuple(files), len(inflater.unused_data)


def read_message(payload: bytes) -> Archive | None:
    """Return the archive of a message, None for any other message."""
    _, method, arguments = reader.read_routing(payload)
    if not isinstance(method, int) or method not in KINDS:
        return None
    kind, before = KINDS[method]
    start = before + reader.LENGTH.size
    if len(arguments) < start:
        raise ValueError(f"{kind}: no room for the length")
    if reader.LENGTH.unpack_from(arguments, before)[0] != len(arguments) - start:
        raise ValueError(f"{kind}: the length does not end at the end of the message")
    try:
        return Archive(kind, *unpack_archive(arguments[start:]))
    except ValueError as error:
        raise ValueError(f"{kind}: {error}") from error


def read_archives(capture: Path) -> tuple[list[Archive], list[str]]:
    """Return the archives of a capture in their order, and what was not handled."""
    archives: list[Archive] = []
    problems = []
    for direction in reader.read_capture(capture)[0]:
        if direction.name != "S->C" or not direction.frames:
            continue
        problems += direction.problems
        for frame in direction.frames:
            if frame.control or not frame.crc_ok:
                continue
            try:
                archive = read_message(frame.payload)
            except ValueError as error:
                problems.append(str(error))
                continue
            if archive:
                archives.append(archive)
                if archive.unread:
                    problems.append(f"{archive.kind}: {archive.unread} bytes after the zlib "
                                    "stream")
    return archives, problems


def describe_preview(data: bytes) -> str:
    """Return one line on preview.bin, or why it does not fit the known layout.

    u8 version, u32 body template, u32 n, n item visuals of 88 bytes, u32, u32 m, m pairs
    of looks package and parameter.
    """
    try:
        version = data[0]
        body, visuals = PAIR.unpack_from(data, 1)
        place = 1 + PAIR.size + visuals * VISUAL_SIZE + SIZE.size
        looks = SIZE.unpack_from(data, place)[0]
    except (IndexError, struct.error):
        return "preview: not the known layout"
    end = place + SIZE.size + looks * PAIR.size
    if end != len(data):
        return f"preview: not the known layout, {end} bytes expected of {len(data)}"
    return (f"preview: version {version}, body template {body}, {visuals} item visuals, "
            f"{looks} looks packages, parsed {end}/{len(data)}")


def place_files(archives: list[Archive]) -> dict[Path, bytes]:
    """Return the files by their path below the output folder."""
    placed: dict[Path, bytes] = {}
    distinct: dict[str, list[tuple[tuple[str, bytes], ...]]] = {}
    for archive in archives:
        same_kind = distinct.setdefault(archive.kind, [])
        if not archive.files or archive.files in same_kind:
            continue
        same_kind.append(archive.files)
        number = len(same_kind)
        folder = archive.kind if number == 1 else f"{archive.kind}_{number}"
        for name, content in archive.files:
            parts = PureWindowsPath(name)
            if (not parts.parts or parts.anchor or ".." in parts.parts
                    or re.search(r'[<>:"|?*\x00-\x1f]', name)):
                raise ValueError(f"{archive.kind}: a file name leaves the folder")
            path = Path(folder, *parts.parts)
            if path in placed:
                raise ValueError(f"{archive.kind}: one file name twice in a message")
            placed[path] = content
    return placed


def write_files(placed: dict[Path, bytes], target: Path) -> None:
    """Write the files; a standing file with other bytes is an error before any write."""
    for path, content in placed.items():
        full = target / path
        if full.exists() and full.read_bytes() != content:
            raise FileExistsError(f"{full} holds other bytes; choose another --out")
    for path, content in placed.items():
        full = target / path
        full.parent.mkdir(parents=True, exist_ok=True)
        if not full.exists():
            with full.open("xb") as handle:
                handle.write(content)


def main() -> int:
    """Extract the preference files of one capture."""
    parser = argparse.ArgumentParser(description="Extract the preference files of a login.")
    parser.add_argument("capture", type=Path)
    parser.add_argument("--out", type=Path, metavar="DIR")
    options = parser.parse_args()
    target = options.out or (
        TOOLS / ".login_prefs" / re.sub(r"[^A-Za-z0-9]+", "_", options.capture.name))
    archives, problems = read_archives(options.capture)
    placed = place_files(archives)
    write_files(placed, target)
    for path, content in placed.items():
        print(f"{path.parts[0]:12} {Path(*path.parts[1:])!s:30} {len(content):7} bytes")
        if path.name == "preview.bin":
            print(f"{'':12} {describe_preview(content)}")
    print(f"{len(placed)} files -> {target}" if placed
          else "no preference archives in this capture")
    for problem in problems:
        print(f"not handled: {problem}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
