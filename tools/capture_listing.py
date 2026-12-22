"""List the frames of a capture by connection, or count its methods. READ_ONLY.

Takes the place of the printing half of decode_capture.py for new work; that file stays
unchanged. The reading half is capture_reader.py.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: a .pcapng or .pcap file; needs tshark on PATH. Writes no file but the cache of
capture_reader.py. The output holds addresses and, without --redact, captured bytes: local
only. A method whose endpoint type is not known is shown as "?"; decode_capture.py printed
every method of that number there. With --stats the name comes from the source of a message
to the client, as the client itself does it; decode_capture.py took the destination.
stdout: per direction the control frames and the first N messages, or with --stats the 12
most frequent methods; then the number of bytes, frames, wrong CRCs and control frames.
stderr: what was not handled.

Usage: python -I capture_listing.py CAPTURE [--redact] [--max N] [--stats]
"""

from __future__ import annotations

import argparse
import itertools
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import NamedTuple

sys.path.append(str(Path(__file__).resolve().parent))

import capture_reader as reader
import rpc_layouts

SHOWN_BYTES = 48
MOST_COMMON = 12


class Message(NamedTuple):
    """The routing of one message and its arguments."""

    destination: int | None
    instance: int | None
    method: int | None
    name: str
    arguments: bytes


def read_number(fields: dict[int, int | bytes], number: int) -> int | None:
    """Return a number field; None when it is absent, ValueError when it is no number."""
    value = fields.get(number)
    if isinstance(value, bytes):
        raise ValueError(f"field {number} is no number")
    return value


def read_endpoint(routing: dict[int, int | bytes], number: int) -> dict[int, int | bytes]:
    """Return the fields of an endpoint, none when it is absent."""
    value = routing.get(number, b"")
    if not isinstance(value, bytes):
        raise ValueError("an endpoint is no message")
    return reader.read_fields(value)


def read_message(direction: str, payload: bytes) -> Message:
    """Return the routing of a message; ValueError if the form is not known."""
    if len(payload) < reader.LENGTH.size:
        raise ValueError("no room for the routing length")
    end = reader.LENGTH.size + reader.LENGTH.unpack_from(payload)[0]
    if end > len(payload):
        raise ValueError("the routing runs past the end")
    routing = reader.read_fields(payload[reader.LENGTH.size:end])
    target = read_endpoint(routing, 1)
    destination, instance = read_number(target, 1), read_number(target, 2)
    source = read_number(read_endpoint(routing, 2), 1)
    method = read_number(routing, 4)
    found = None
    if method is not None:
        found = rpc_layouts.find_method(direction, destination, method, source)
    return Message(destination, instance, method, found.full_name if found else "?",
                   payload[end:])


def show_message(direction: str, message: Message, *, redact: bool, crc_ok: bool) -> str:
    """Return the line of one message."""
    kind = "none" if message.destination is None else f"{message.destination:#010x}"
    data = message.arguments
    if redact:
        shown = f"<{len(data)} bytes>"
    else:
        shown = data[:SHOWN_BYTES].hex() + ("…" if len(data) > SHOWN_BYTES else "")
    return (f"  {direction} dest=({kind},{message.instance}) method={message.method} "
            f"{message.name} args={shown}{'' if crc_ok else '  CRC BAD'}")


class Summary:
    """The counts of one direction."""

    def __init__(self) -> None:
        self.control: Counter[str] = Counter()
        self.methods: Counter[tuple[int | None, int | None]] = Counter()
        self.names: defaultdict[tuple[int | None, int | None], set[str]] = defaultdict(set)
        self.broken = 0

    def add(self, message: Message) -> None:
        """Count a message."""
        key = message.destination, message.method
        self.methods[key] += 1
        self.names[key].add(message.name)

    def lines(self) -> list[str]:
        """Return the most frequent methods."""
        return [f"     {count:6}x  dest_type={'none' if key[0] is None else hex(key[0])}  "
                f"method={key[1]}  {', '.join(sorted(self.names[key]))}"
                for key, count in self.methods.most_common(MOST_COMMON)]


def print_direction(direction: reader.Direction, options: argparse.Namespace) -> None:
    """Print one direction and report what was not handled."""
    name, summary, shown = direction.name, Summary(), 0
    for frame in direction.frames:
        if frame.control:
            kind = frame.payload[:1].hex()
            summary.control[kind] += 1
            if not options.stats:
                print(f"  {name} CONTROL type {kind} ({len(frame.payload)} bytes) "
                      f"crc={'OK' if frame.crc_ok else 'BAD'}")
            continue
        try:
            message = read_message(name, frame.payload)
        except ValueError:
            summary.broken += 1
            continue
        summary.add(message)
        if not options.stats and shown < options.max:
            shown += 1
            print(show_message(name, message, redact=options.redact, crc_ok=frame.crc_ok))
    wrong = sum(not frame.crc_ok for frame in direction.frames)
    print(f"  [{name}] {direction.size} bytes, {len(direction.frames)} frames, "
          f"crc bad: {wrong}, control: {dict(summary.control)}")
    if options.stats:
        for line in summary.lines():
            print(line)
    problems = list(direction.problems)
    if summary.broken:
        problems.append(f"{summary.broken} routings do not parse")
    if problems:
        print(f"not handled, {name}: {'; '.join(problems)}", file=sys.stderr)


def main() -> int:
    """Print the frames or the counts of one capture."""
    parser = argparse.ArgumentParser(description="List the frames of a capture.")
    parser.add_argument("capture", type=Path)
    parser.add_argument("--redact", action="store_true", help="no captured bytes")
    parser.add_argument("--max", type=int, default=40, metavar="N",
                        help="messages shown per direction")
    parser.add_argument("--stats", action="store_true", help="count the methods instead")
    options = parser.parse_args()
    directions, skipped = reader.read_capture(options.capture)
    for connection, group in itertools.groupby(directions, lambda item: item.connection):
        client, client_port, server, server_port = connection
        print(f"\n######## {client}:{client_port} <-> {server}:{server_port}")
        for direction in group:
            print_direction(direction, options)
    if skipped:
        print(f"not handled: {skipped} segments without an IPv4 address", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
