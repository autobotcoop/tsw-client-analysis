"""Print the game's messages of a capture in time order, with their names. READ_ONLY.

Takes the place of timeline.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: a .pcapng or .pcap file; needs tshark on PATH. Writes no file but the cache of
capture_reader.py. A message has the time of the TCP segment that completed it.
Names: an RPC call by rpc_layouts.py, a PassBlob class by protocol/passblob_names.json. A
call whose endpoint type is not known is printed as "method N @ type", never as the first
interface with such a method, as timeline.py did. A UDP packet that holds the word MARKER,
from a private address, is printed as MARK with its text.
The chat connection (server port 7001) is another protocol and is left out.
stdout: one line per message, or with --json one JSON object per message (what --json of
timeline.py wrote to a file): {"t", "dir", "desc", "args"} and with --decode "decoded".
stderr: the number of messages skipped as noise, and what was not handled.

Usage: python -I message_timeline.py CAPTURE [--all | --skip A,B] [--from S] [--to S]
                                     [--decode] [--json]
"""

from __future__ import annotations

import argparse
import functools
import ipaddress
import json
import struct
import subprocess
import sys
import zlib
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import NamedTuple

sys.path.append(str(Path(__file__).resolve().parent))

import capture_reader as reader
import passblob_bodies
import rpc_layouts
from rpc_bodies import endpoint_type

TOOLS = Path(__file__).resolve().parent
CHAT_PORT = "7001"
MARKER = "MARKER"
BLOB_HEADER = struct.Struct(">4I")
DECODED_SIZE = 17  # decode_passblob needs the header and the flag byte after it
SHOWN = 160
NOISE = (
    "CharDCMove", "MagicBuff", "BehaviorControl", "MoveTask", "n3ToClientQuit",
    "AttackResult", "StatUpdate", "LookAt", "StatIIR", "Stop", "AreaFormula", "Ping", "Pong",
    "ThreatLevel", "HateList", "NPCInCombat", "GroundEffect", "LockedToChanged",
    "SimpleCharFullUpdate", "SimpleDynelFullUpdate", "UpdateQuestMarkerNPC",
    "SetQuestMarker", "LearnSpell", "RequestAggroStatus", "UpdateAggroStatus", "CombatLog",
    "ChainSpell", "Regen", "SetPos")


class Event(NamedTuple):
    """One message, or one marker of the user's."""

    time: float
    direction: str
    text: str
    arguments: bytes


class Timeline(NamedTuple):
    """The events of a capture in time order, and what could not be read."""

    events: list[Event]
    problems: list[str]


def timed_frames(segments: Iterable[reader.Segment]
                 ) -> tuple[list[tuple[float, reader.Frame]], list[str]]:
    """Return the frames of one direction with the time each was complete."""
    frames: list[tuple[float, reader.Frame]] = []
    pending = bytearray()
    inflater, missing = None, 0
    for time, data, gap in reader.new_bytes(segments):
        missing += gap
        try:
            pending += inflater.decompress(data) if inflater else data
            found, used = reader.cut_frames(pending, until_compression=inflater is None)
            del pending[:used]
            frames += [(time, frame) for frame in found]
            if inflater is None and found and reader.starts_compression(found[-1]):
                inflater = zlib.decompressobj()
                pending = bytearray(inflater.decompress(bytes(pending)))
                found, used = reader.cut_frames(pending, until_compression=False)
                del pending[:used]
                frames += [(time, frame) for frame in found]
        except zlib.error:
            return frames, [f"a zlib stream breaks at {time:.1f}s; the rest is not read"]
    problems = [f"{missing} bytes missing from the capture"] if missing else []
    if pending:
        problems.append(f"{len(pending)} bytes in no whole frame")
    return frames, problems


@functools.cache
def blob_names() -> dict[int, str]:
    """Return the PassBlob class of each opcode."""
    path = TOOLS.parent / "protocol" / "passblob_names.json"
    names = json.loads(path.read_text(encoding="utf-8"))["names"]
    return {int(opcode, 16): found[0]["name"] for opcode, found in names.items()}


@functools.cache
def call_name(direction: str, destination: int | None, method: int | None,
              source: int | None) -> str:
    """Return the name of an RPC call, or its numbers when the endpoint is not known."""
    if method is not None:
        found = rpc_layouts.find_method(direction, destination, method, source)
        if found:
            return found.full_name
    return f"method {method}" + ("" if destination is None else f" @ {destination:#x}")


def read_message(direction: str, payload: bytes) -> tuple[str, bytes]:
    """Return the text and the arguments of a message; ValueError if the form is unknown."""
    if len(payload) < reader.LENGTH.size:
        raise ValueError("no room for the routing length")
    end = reader.LENGTH.size + reader.LENGTH.unpack_from(payload)[0]
    if end > len(payload):
        raise ValueError("the routing runs past the end")
    routing = reader.read_fields(payload[reader.LENGTH.size:end])
    method = routing.get(4)
    if isinstance(method, bytes):
        raise ValueError("the method is no number")
    name = call_name(direction, endpoint_type(routing.get(1)), method,
                     endpoint_type(routing.get(2)))
    arguments = payload[end:]
    if name.endswith("PassBlob") and len(arguments) >= BLOB_HEADER.size:
        _, opcode, kind, instance = BLOB_HEADER.unpack_from(arguments)
        label = blob_names().get(opcode, f"opcode {opcode:#010x}")
        return (f"PassBlob {label}  target=({kind},{instance:#x})  {len(arguments)}B",
                arguments)
    return f"{name}  {len(arguments)}B", arguments


def read_markers(capture: Path) -> list[Event]:
    """Return the marker packets the user sent while recording."""
    listing = subprocess.run(
        ["tshark", "-r", str(capture), "-Y", f'udp contains "{MARKER}"', "-T", "fields",
         "-E", "separator=|", "-e", "frame.time_relative", "-e", "ip.src",
         "-e", "udp.payload"],
        check=True, capture_output=True, text=True, encoding="utf-8").stdout
    markers = []
    for line in listing.splitlines():
        time, source, data = line.split("|")
        if source and ipaddress.ip_address(source).is_private:
            text = bytes.fromhex(data).decode("latin-1").strip("= \x00")
            markers.append(Event(float(time), "MARK", text, b""))
    return markers


def read_timeline(capture: Path) -> Timeline:
    """Return every message and marker of a capture in time order."""
    connections, skipped = reader.sort_segments(reader.tshark_listing(capture))
    streams = [(min(segment.number for segment in segments), name, segments)
               for connection, both in connections.items() if connection[3] != CHAT_PORT
               for name, segments in both.items() if segments]
    events = read_markers(capture)
    problems = [f"{skipped} segments without an IPv4 address"] if skipped else []
    for first, name, segments in sorted(streams, key=lambda stream: stream[0]):
        frames, found = timed_frames(segments)
        wrong = broken = 0
        for time, frame in frames:
            if not frame.crc_ok:
                wrong += 1
            elif not frame.control:
                try:
                    events.append(Event(time, name, *read_message(name, frame.payload)))
                except ValueError:
                    broken += 1
        found += [f"{number} {what}" for number, what in
                  ((wrong, "frames with a wrong CRC"), (broken, "messages do not parse"))
                  if number]
        if frames and found:
            problems.append(f"{name} from packet {first}: {'; '.join(found)}")
    events.sort(key=lambda event: event.time)
    return Timeline(events, problems)


def render(event: Event, *, decode: bool) -> tuple[str, dict[str, object]]:
    """Return the printed line and the JSON object of an event."""
    record: dict[str, object] = {"t": event.time, "dir": event.direction,
                                 "desc": event.text, "args": event.arguments.hex()}
    extra = ""
    if (decode and event.text.startswith("PassBlob")
            and len(event.arguments) >= DECODED_SIZE):
        _, fields, status = passblob_bodies.decode_passblob(event.arguments)
        record["decoded"] = {"status": status, "fields": fields}
        extra = f"  [{status}]"
        if status == "exact" and fields:
            shown = json.dumps(fields, separators=(",", ":"), default=str)
            extra = "  " + (shown[:SHOWN] + "…" if len(shown) > SHOWN else shown)
    return f"{event.time:8.1f}s {event.direction:5} {event.text}{extra}", record


def select(events: Iterable[Event], skip: Iterable[str], start: float, end: float,
           skipped: Counter[str]) -> Iterator[Event]:
    """Yield the events in the time range that are no noise; count the others in skipped."""
    words = tuple(word for word in skip if word)
    for event in events:
        if not start <= event.time <= end:
            continue
        if event.direction != "MARK" and any(word in event.text for word in words):
            skipped[event.text.split("  ")[0]] += 1
        else:
            yield event


def main() -> int:
    """Print the timeline of one capture."""
    parser = argparse.ArgumentParser(description="Print a capture's messages in time order.")
    parser.add_argument("capture", type=Path)
    which = parser.add_mutually_exclusive_group()
    which.add_argument("--all", action="store_true", help="skip nothing")
    which.add_argument("--skip", type=lambda text: text.split(","), default=list(NOISE))
    parser.add_argument("--from", type=float, default=0.0, dest="start", metavar="SECONDS")
    parser.add_argument("--to", type=float, default=float("inf"), dest="end",
                        metavar="SECONDS")
    parser.add_argument("--decode", action="store_true", help="decode the PassBlobs")
    parser.add_argument("--json", action="store_true", help="print JSON lines")
    options = parser.parse_args()
    timeline = read_timeline(options.capture)
    skipped: Counter[str] = Counter()
    for event in select(timeline.events, [] if options.all else options.skip,
                        options.start, options.end, skipped):
        line, record = render(event, decode=options.decode)
        print(json.dumps(record, default=str) if options.json else line)
    print(f"skipped noise: {skipped.total()} messages in {len(skipped)} kinds",
          file=sys.stderr)
    for problem in timeline.problems:
        print(f"not handled: {problem}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
