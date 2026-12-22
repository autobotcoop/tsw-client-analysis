"""Read the fields of a message body by a layout; names for the ids found in it. READ_ONLY.

Takes the place of the reader, name and protobuf parts of tsw_decoders.py for new work; that
file stays unchanged. The message types are in passblob_bodies.py.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Inputs, read at first use: protocol/ldb/ldb_en.tsv (game texts, local only),
protocol/stat_names.json, protocol/protos_index.json, TheSecretWorldDX11.exe (the protobuf
schemas). A missing one is an error, never an empty name.

A body is big-endian. A layout is a text of name:type parts, for example
"target:pair values:u32*4 entries:(u32,text)#". Types:
  u8 u16 u32 u64 i32 f32 (3 decimals)  bool (one byte)  key (16 bytes as hex)
  text (u16 length)  hex (u32 length, bytes as hex)  short_hex (hex, over 64 bytes the size)
  pair (u32,u32)  vec3 (3 x f32)  quat (4 x f32)  (a,b,...) a tuple of types
and after a type: *N that many, # with a u32 count before, ~ with an encoded count before:
(count + 1) * 1009, as several containers of the client write it.
No command line; nothing is read at import. No SOP evidence.
"""

from __future__ import annotations

import functools
import json
import re
import struct
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pefile
from google.protobuf import descriptor_pb2, descriptor_pool, json_format, message_factory
from google.protobuf.message import DecodeError, Message

PROJECT = Path(__file__).resolve().parent.parent
PROTOCOL = PROJECT / "protocol"
IMAGE_BASE = 0x400000
COUNT_FACTOR = 1009
SHORT = 64

# Categories of the game texts (LDB)
ITEM, ABILITY, FEAT, QUEST = 50200, 50210, 50220, 50300
TASK, GOAL, PLAYFIELD, LORE = 50301, 50304, 52000, 55701

NUMBERS = {name: struct.Struct(code) for name, code in (
    ("u8", ">B"), ("u16", ">H"), ("u32", ">I"), ("u64", ">Q"), ("i32", ">i"), ("f32", ">f"))}
GROUPS = {"pair": ("u32", "u32"), "vec3": ("f32",) * 3, "quat": ("f32",) * 4}
TYPE = re.compile(r"(?P<one>\([^()]+\)|\w+)(?P<many>\*\d+|[#~])?")


class BodyError(ValueError):
    """The body does not have the form its layout says."""


class UnhandledBody(Exception):
    """The body has a form that is known not to be decoded."""


@functools.cache
def parse_layout(layout: str) -> tuple[tuple[str, str], ...]:
    """Return the names and types of a layout."""
    return tuple((name, kind) for name, _, kind in (
        part.partition(":") for part in layout.split()))


@functools.cache
def parse_type(kind: str) -> tuple[str | tuple[str, ...], str]:
    """Return a type without its count, and the count's mark."""
    match = TYPE.fullmatch(kind)
    if match is None:
        raise RuntimeError(f"no type of a layout: {kind!r}")
    one = match["one"]
    if one.startswith("("):
        return tuple(one[1:-1].split(",")), match["many"] or ""
    return GROUPS.get(one, one), match["many"] or ""


class BodyReader:
    """Read a message body from front to back; reading past the end is a BodyError."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.position = 0

    def at_end(self) -> bool:
        """Tell whether every byte is read."""
        return self.position == len(self.data)

    def take(self, size: int) -> bytes:
        """Return the next bytes."""
        found = bytes(self.data[self.position:self.position + size])
        if len(found) != size:
            raise BodyError(f"{size} bytes wanted at {self.position}, {len(found)} there")
        self.position += size
        return found

    def rest(self) -> bytes:
        """Return all bytes not read yet."""
        return self.take(len(self.data) - self.position)

    def blob(self) -> bytes:
        """Return bytes with a u32 length before them."""
        return self.take(self.one("u32"))

    def encoded_count(self, name: str) -> int:
        """Return a count that is written as (count + 1) * 1009."""
        number = self.one("u32")
        if number % COUNT_FACTOR:
            raise BodyError(f"{name}: count {number} not a multiple of {COUNT_FACTOR}")
        return number // COUNT_FACTOR - 1

    def one(self, kind: str | tuple[str, ...]) -> Any:
        """Return one value of a type without a count."""
        if isinstance(kind, tuple):
            return tuple([self.value(part) for part in kind])
        if kind in NUMBERS:
            form = NUMBERS[kind]
            number = form.unpack(self.take(form.size))[0]
            return round(number, 3) if kind == "f32" else number
        if kind == "bool":
            return self.take(1) != b"\0"
        if kind == "text":
            return self.take(self.one("u16")).decode("utf-8", "replace")
        if kind == "key":
            return self.take(16).hex()
        if kind in ("hex", "short_hex"):
            data = self.blob()
            return (f"<{len(data)} bytes>" if kind == "short_hex" and len(data) > SHORT
                    else data.hex())
        raise RuntimeError(f"no type of a layout: {kind!r}")

    def value(self, kind: str, name: str = "list") -> Any:
        """Return the value of a type, a list where the type has a count."""
        one, many = parse_type(kind)
        if not many:
            return self.one(one)
        if many == "#":
            count = self.one("u32")
        elif many == "~":
            count = self.encoded_count(name)
        else:
            count = int(many[1:])
        return [self.one(one) for _ in range(count)]

    def fields(self, layout: str) -> dict[str, Any]:
        """Return the fields of a layout by their names."""
        return {name: self.value(kind, name) for name, kind in parse_layout(layout)}


@functools.cache
def game_texts() -> dict[int, dict[int, str]]:
    """Return the game's English texts by category and id, without the blank ones."""
    texts: dict[int, dict[int, str]] = {}
    with (PROTOCOL / "ldb" / "ldb_en.tsv").open(encoding="utf-8") as handle:
        for line in handle:
            # Split by hand: a quotation mark is text here, the csv module would pair them.
            category, number, text = line.removesuffix("\n").split("\t")
            if text.strip():
                texts.setdefault(int(category), {})[int(number)] = text
    return texts


def text_names(category: int, numbers: Iterable[object]) -> dict[int, str]:
    """Return the text of each id that has one in the category."""
    texts = game_texts().get(category, {})
    return {number: texts[number] for number in numbers
            if isinstance(number, int) and number in texts}


def text_name(category: int, number: int) -> str | None:
    """Return the text of one id, None if it has none."""
    return game_texts().get(category, {}).get(number)


@functools.cache
def stat_table() -> dict[int, str]:
    """Return the stat names of the client's Enums.Stat by number."""
    names = json.loads((PROTOCOL / "stat_names.json").read_text(encoding="utf-8"))
    return {int(number): name for number, name in names.items()}


def stat_names(*lists: Iterable[int]) -> dict[int, str]:
    """Return the name of each stat that has one."""
    table = stat_table()
    return {number: table[number] for numbers in lists for number in numbers
            if number in table}


def message_key(name: str) -> str:
    """Return a class or protobuf name without Proto, IIR and the _t or _c at its end."""
    return re.sub(r"^Proto|Proto$|IIR(Proto)?$|_[ct]$", "", name).replace("IIR", "").lower()


@functools.cache
def message_classes() -> dict[str, type[Message]]:
    """Return the protobuf classes of the client's own schemas by message_key."""
    index = json.loads((PROTOCOL / "protos_index.json").read_text(encoding="utf-8"))
    with pefile.PE(str(PROJECT / "TheSecretWorldDX11.exe"), fast_load=True) as program:
        image = program.get_memory_mapped_image()
    files = {}
    for name, entry in index.items():
        start = int(entry["blob"], 16) - IMAGE_BASE
        files[name] = descriptor_pb2.FileDescriptorProto.FromString(
            bytes(image[start:start + entry["size"]]))
    pool = descriptor_pool.DescriptorPool()
    added: set[str] = set()

    def add(name: str) -> None:
        if name not in added:
            added.add(name)
            for needed in files[name].dependency:
                add(needed)
            pool.Add(files[name])

    for name in files:
        add(name)
    return {message_key(message.name): message_factory.GetMessageClass(
                pool.FindMessageTypeByName(message.name))
            for file in files.values() for message in file.message_type}


def parse_message(name: str, data: bytes) -> Message:
    """Return the protobuf message of a name; BodyError if it does not fit the bytes."""
    message = message_classes()[message_key(name)]()
    try:
        message.ParseFromString(data)
    except DecodeError as error:
        raise BodyError(f"{name}: {error}") from error
    if not message.IsInitialized():
        raise BodyError(f"{name}: a required field is missing")
    if message.ByteSize() != len(data):
        raise BodyError(f"{name}: {message.ByteSize()} bytes read of {len(data)}")
    return message


def message_fields(message: Message) -> dict[str, Any]:
    """Return a protobuf message as a dictionary with the names of its schema."""
    return json_format.MessageToDict(message, preserving_proto_field_name=True)
