"""Read the game's messages from a TCP capture and print its PassBlobs as JSON lines.

Takes the place of passblobs.py, and of the reading half of decode_capture.py, for new work;
both stay unchanged. Import read_capture() for the messages of every connection.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: a .pcapng or .pcap file; needs tshark on PATH. READ_ONLY but for the cache of tshark's
output, tools/.capture_cache, shared with decode_capture.py (local: it holds captured bytes;
TSW_NO_CAPTURE_CACHE=1 bypasses it).
Frame: u32 BE length of what follows, top bit = control; u32 BE CRC-32; payload.
Control payload 0 turns the rest of that direction into one zlib stream of such frames.
Data payload: u32 BE length, routing protobuf {1: destination {1: type}, 4: method}, arguments.
stdout: one line per PassBlob: {"dir", "frame_index", "args_hex"}.
stderr: what was not handled, per direction: bytes missing from the capture, bytes in no whole
frame, frames with a wrong CRC, routings that do not parse. None of it is guessed.
Limits: the client is the side with a private address; two connections with the same
addresses and ports are read as one; IPv6 segments are counted and not read.

Usage: python -I capture_reader.py CAPTURE [--show N]
       --show prints the direction, size and first 40 bytes of N PassBlobs instead.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import ipaddress
import json
import os
import shutil
import struct
import subprocess
import sys
import zlib
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import NamedTuple

CACHE = Path(__file__).resolve().parent / ".capture_cache"
# The cache key holds these arguments: a change here misses every cached capture.
TSHARK_ARGUMENTS = [
    "-Y", "tcp.len>0", "-T", "fields", "-E", "separator=|",
    "-e", "frame.number", "-e", "frame.time_relative", "-e", "ip.src", "-e", "tcp.srcport",
    "-e", "ip.dst", "-e", "tcp.dstport", "-e", "tcp.seq", "-e", "tcp.payload",
    "-o", "tcp.relative_sequence_numbers:TRUE", "-o", "tcp.analyze_sequence_numbers:TRUE"]
HEADER = struct.Struct(">II")
LENGTH = struct.Struct(">I")
CONTROL_BIT = 0x80000000
START_COMPRESSION = b"\x00"
DIRECTIONS = ("C->S", "S->C")
# direction, destination type, method: GameAgent.SignalPassBlob and GameInterface.PassBlob
PASS_BLOBS = {("C->S", 0x6C67C147, 2), ("S->C", 0xB171CE13, 0)}


class Segment(NamedTuple):
    """The payload of one TCP segment."""

    sequence: int
    time: float
    number: int
    data: bytes


class Frame(NamedTuple):
    """One frame of the game's protocol."""

    control: bool
    payload: bytes
    crc_ok: bool


class Direction(NamedTuple):
    """One direction of one connection, with what could not be read in it."""

    connection: tuple[str, str, str, str]
    name: str
    size: int
    frames: list[Frame]
    problems: list[str]


class PassBlob(NamedTuple):
    """The arguments of one PassBlob message."""

    direction: str
    frame_index: int
    arguments: bytes


def run_tshark(capture: Path) -> str:
    """Return tshark's field listing of the capture."""
    return subprocess.run(["tshark", "-r", str(capture), *TSHARK_ARGUMENTS], check=True,
                          capture_output=True, text=True, encoding="utf-8").stdout


def tshark_listing(capture: Path) -> str:
    """Return the listing from the cache, or run tshark and fill the cache."""
    if os.environ.get("TSW_NO_CAPTURE_CACHE"):
        return run_tshark(capture)
    program = shutil.which("tshark")
    if program is None:
        raise FileNotFoundError("tshark is not on PATH")
    state = Path(program).stat()
    identity = json.dumps([TSHARK_ARGUMENTS, os.path.normcase(program), state.st_size,
                           int(state.st_mtime)])
    with capture.open("rb") as handle:
        content = hashlib.file_digest(handle, "sha256").hexdigest()
    path = CACHE / f"{content}_{hashlib.sha256(identity.encode()).hexdigest()[:16]}.txt.gz"
    if path.exists():
        with gzip.open(path, "rt", encoding="utf-8", newline="") as handle:
            return handle.read()
    listing = run_tshark(capture)
    CACHE.mkdir(exist_ok=True)
    partial = path.with_suffix(f".{os.getpid()}.tmp")
    with gzip.open(partial, "wt", encoding="utf-8", newline="") as handle:
        handle.write(listing)
    partial.replace(path)
    return listing


def sort_segments(listing: str) -> tuple[dict[tuple[str, str, str, str],
                                              dict[str, list[Segment]]], int]:
    """Return the segments by connection and direction, and the number without IPv4."""
    connections: dict[tuple[str, str, str, str], dict[str, list[Segment]]] = {}
    skipped = 0
    for line in listing.splitlines():
        number, time, source, source_port, target, target_port, sequence, data = (
            line.split("|"))
        if not data:
            continue
        if not source:
            skipped += 1
            continue
        if ipaddress.ip_address(source).is_private:
            key, name = (source, source_port, target, target_port), "C->S"
        else:
            key, name = (target, target_port, source, source_port), "S->C"
        both = connections.setdefault(key, {direction: [] for direction in DIRECTIONS})
        both[name].append(Segment(int(sequence), float(time), int(number),
                                  bytes.fromhex(data)))
    return connections, skipped


def new_bytes(segments: Iterable[Segment]) -> Iterator[tuple[float, bytes, int]]:
    """Yield time, bytes not seen before and bytes missing before them, in sequence order."""
    expected = None
    for sequence, time, _, data in sorted(segments):
        start = sequence
        if expected is not None:
            if sequence + len(data) <= expected:
                continue
            start = max(sequence, expected)
        yield time, data[start - sequence:], start - (start if expected is None else expected)
        expected = sequence + len(data)


def join_segments(segments: Iterable[Segment]) -> tuple[bytes, int]:
    """Return the bytes in sequence order without repeats, and how many are missing."""
    joined = bytearray()
    missing = 0
    for _, data, gap in new_bytes(segments):
        joined += data
        missing += gap
    return bytes(joined), missing


def cut_frames(data: bytes | bytearray, *,
               until_compression: bool) -> tuple[list[Frame], int]:
    """Return the whole frames at the start of the data and the number of bytes they take."""
    frames: list[Frame] = []
    position = 0
    while position + HEADER.size <= len(data):
        word, crc = HEADER.unpack_from(data, position)
        length = word & ~CONTROL_BIT
        end = position + LENGTH.size + length
        if length < LENGTH.size or end > len(data):
            break
        payload = bytes(data[position + HEADER.size:end])
        frames.append(Frame(bool(word & CONTROL_BIT), payload, zlib.crc32(payload) == crc))
        position = end
        if until_compression and starts_compression(frames[-1]):
            break
    return frames, position


def starts_compression(frame: Frame) -> bool:
    """Tell whether the bytes after this frame are a zlib stream."""
    return frame.control and frame.payload[:1] == START_COMPRESSION


def inflate(data: bytes) -> tuple[bytes, int] | None:
    """Return the plain bytes and the count of bytes after the stream; None if it is broken."""
    for window in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        inflater = zlib.decompressobj(window)
        try:
            return inflater.decompress(data), len(inflater.unused_data)
        except zlib.error:
            continue  # with or without the zlib header; the caller reports None
    return None


def read_frames(data: bytes) -> tuple[list[Frame], list[str]]:
    """Return the frames of one direction and what could not be read."""
    frames, used = cut_frames(data, until_compression=True)
    rest = data[used:]
    problems = []
    if frames and starts_compression(frames[-1]):
        inflated = inflate(rest)
        if inflated is None:
            return frames, [f"{len(rest)} compressed bytes do not inflate"]
        plain, unused = inflated
        if unused:
            problems.append(f"{unused} bytes after the end of the zlib stream")
        more, used = cut_frames(plain, until_compression=False)
        frames += more
        rest = plain[used:]
    if rest:
        problems.append(f"{len(rest)} bytes in no whole frame")
    if wrong := sum(not frame.crc_ok for frame in frames):
        problems.append(f"{wrong} frames with a wrong CRC")
    return frames, problems


def read_capture(capture: Path) -> tuple[list[Direction], int]:
    """Return every direction that carries bytes, and the number of segments without IPv4."""
    connections, skipped = sort_segments(tshark_listing(capture))
    directions = []
    for connection, both in connections.items():
        for name in DIRECTIONS:
            data, missing = join_segments(both[name])
            if not data:
                continue
            frames, problems = read_frames(data)
            if missing:
                problems.insert(0, f"{missing} bytes missing from the capture")
            directions.append(Direction(connection, name, len(data), frames, problems))
    return directions, skipped


def read_varint(data: bytes, position: int) -> tuple[int, int]:
    """Return a protobuf varint and the position after it."""
    value = 0
    for count, byte in enumerate(data[position:position + 10]):
        value |= (byte & 0x7F) << (7 * count)
        if not byte & 0x80:
            return value, position + count + 1
    raise ValueError("a varint does not end")


def read_fields(data: bytes) -> dict[int, int | bytes]:
    """Return the fields of a protobuf message, the last one of each number."""
    fields: dict[int, int | bytes] = {}
    position = 0
    while position < len(data):
        key, position = read_varint(data, position)
        wire_type = key & 7
        if wire_type == 0:
            fields[key >> 3], position = read_varint(data, position)
            continue
        if wire_type == 2:
            size, position = read_varint(data, position)
        elif wire_type in (1, 5):
            size = 8 if wire_type == 1 else 4
        else:
            raise ValueError(f"wire type {wire_type}")
        if position + size > len(data):
            raise ValueError("a field runs past the end")
        raw = data[position:position + size]
        fields[key >> 3] = raw if wire_type == 2 else int.from_bytes(raw, "little")
        position += size
    return fields


def read_routing(payload: bytes) -> tuple[int | bytes | None, int | bytes | None, bytes]:
    """Return destination type, method and arguments; ValueError if the form is not known."""
    if len(payload) < LENGTH.size:
        raise ValueError("no room for the routing length")
    end = LENGTH.size + LENGTH.unpack_from(payload)[0]
    if end > len(payload):
        raise ValueError("the routing runs past the end")
    fields = read_fields(payload[LENGTH.size:end])
    destination = fields.get(1, b"")
    if not isinstance(destination, bytes):
        raise ValueError("the destination is no message")
    return read_fields(destination).get(1), fields.get(4), payload[end:]


def pass_blobs(direction: Direction) -> Iterator[PassBlob]:
    """Yield the PassBlobs of a direction; add routings that do not parse to its problems."""
    broken = 0
    for index, frame in enumerate(direction.frames):
        if frame.control or not frame.crc_ok:
            continue
        try:
            destination, method, arguments = read_routing(frame.payload)
        except ValueError:
            broken += 1
            continue
        if (direction.name, destination, method) in PASS_BLOBS:
            yield PassBlob(direction.name, index, arguments)
    if broken:
        direction.problems.append(f"{broken} routings do not parse")


def main() -> int:
    """Print the PassBlobs of one capture, and what was not handled."""
    parser = argparse.ArgumentParser(description="Print the PassBlobs of a capture.")
    parser.add_argument("capture", type=Path)
    parser.add_argument("--show", type=int, metavar="N")
    options = parser.parse_args()
    directions, skipped = read_capture(options.capture)
    blobs = [blob for direction in directions for blob in pass_blobs(direction)]
    if options.show is None:
        for name, index, arguments in blobs:
            print(json.dumps({"dir": name, "frame_index": index, "args_hex": arguments.hex()}))
    else:
        for name, _, arguments in blobs[:options.show]:
            print(name, len(arguments), arguments[:40].hex())
    print(f"{len(blobs)} PassBlobs", file=sys.stderr)
    for number, direction in enumerate(directions):
        if direction.frames and direction.problems:
            print(f"not handled, direction {number} {direction.name}: "
                  f"{'; '.join(direction.problems)}", file=sys.stderr)
    silent = [direction for direction in directions if not direction.frames]
    if silent:
        print(f"not handled: {len(silent)} directions without any frame, "
              f"{sum(direction.size for direction in silent)} bytes", file=sys.stderr)
    if skipped:
        print(f"not handled: {skipped} segments without an IPv4 address", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
