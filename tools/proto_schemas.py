"""Extract the .proto schemas the client holds as serialized FileDescriptorProtos.

Takes the place of extract_protos.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Input: TheSecretWorldDX11.exe. Code made by protobuf 2.x registers each file with
DescriptorPool::InternalAddGeneratedFile(data, size), compiled as two pushes side by side;
the size is read from the push beside the push of the data. Every block that starts like a
FileDescriptorProto (0x0a, length, "<name>.proto"), is pushed by code and can be parsed
gives one file; protobuf's own files (google/protobuf/) are left out.
Writes OUT/proto/<name>.proto and OUT/protos_index.json; a standing file is an error.

Usage: python -I proto_schemas.py OUT
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

from google.protobuf import descriptor_pb2
from google.protobuf.message import DecodeError

sys.path.append(str(Path(__file__).resolve().parent))

import class_vtables
import passblob_class_index as index

Field = descriptor_pb2.FieldDescriptorProto
START = re.compile(rb"\x0a[\x02-\x7f][A-Za-z0-9_/]+\.proto")
PUSH_32, PUSH_8 = 0x68, 0x6A
PUSH_32_SIZE, PUSH_8_SIZE = 5, 2
SIZES = range(8, 1_000_001)
OWN_FILES = "google/protobuf/"
TYPES = {number: name.removeprefix("TYPE_").lower() for name, number in Field.Type.items()}
LABELS = {1: "optional", 2: "required", 3: "repeated"}
LAST_FIELD = 536870912


class Schema(NamedTuple):
    """A schema and where the client holds it."""

    data: int
    size: int
    push: int
    file: descriptor_pb2.FileDescriptorProto


def sizes_beside(image: bytes, push: int) -> Iterator[int]:
    """Yield the sizes pushed right before or after the push at a position."""
    for place in (push - PUSH_32_SIZE, push + PUSH_32_SIZE):
        if image[place] == PUSH_32:
            yield int.from_bytes(image[place + 1:place + PUSH_32_SIZE], "little")
    if image[push - PUSH_8_SIZE] == PUSH_8:
        yield image[push - 1]


def read_schemas(program: index.Program) -> dict[str, Schema]:
    """Return every schema the code registers, by its file name."""
    image, code = program.image, class_vtables.code_range()
    text = image[:code.stop - program.base]
    found: dict[str, Schema] = {}
    for match in START.finditer(image):
        address = program.base + match.start()
        for place in index.find_all(text, index.POINTER.pack(address)):
            push = place - 1
            if program.base + place not in code or image[push] != PUSH_32:
                continue
            for size in sizes_beside(image, push):
                if size not in SIZES:
                    continue
                try:
                    file = descriptor_pb2.FileDescriptorProto.FromString(
                        image[match.start():match.start() + size])
                except DecodeError:
                    continue
                if file.name.endswith(".proto") and (
                        file.message_type or file.enum_type or file.service):
                    found.setdefault(file.name, Schema(address, size, program.base + push,
                                                       file))
                    break
    return {name: schema for name, schema in sorted(found.items())
            if not name.startswith(OWN_FILES)}


def type_name(field: Field) -> str:
    """Return the type of a field as a .proto file writes it."""
    if field.type in (Field.TYPE_MESSAGE, Field.TYPE_ENUM):
        return field.type_name.removeprefix(".")
    return TYPES[field.type]


def field_line(field: Field) -> str:
    """Return a field without its options."""
    return f"{LABELS[field.label]} {type_name(field)} {field.name} = {field.number}"


def extension_line(field: Field) -> str:
    """Return an extension as one line."""
    return f"extend {field.extendee.lstrip('.')} {{ {field_line(field)}; }}"


def options_text(field: Field) -> str:
    """Return the options of a field in brackets, empty without any."""
    options = []
    if field.HasField("default_value"):
        value = field.default_value
        if field.type == Field.TYPE_STRING:
            value = '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
        options.append(f"default = {value}")
    if field.options.HasField("packed"):
        options.append(f"packed = {str(field.options.packed).lower()}")
    if field.options.deprecated:
        options.append("deprecated = true")
    return f" [{', '.join(options)}]" if options else ""


def enum_lines(enum: descriptor_pb2.EnumDescriptorProto, indent: str = "") -> list[str]:
    """Return the lines of an enum."""
    return [f"{indent}enum {enum.name} {{",
            *(f"{indent}  {value.name} = {value.number};" for value in enum.value),
            f"{indent}}}"]


def message_lines(message: descriptor_pb2.DescriptorProto, indent: str = "") -> list[str]:
    """Return the lines of a message with everything inside it."""
    inner = f"{indent}  "
    lines = [f"{indent}message {message.name} {{"]
    for enum in message.enum_type:
        lines += enum_lines(enum, inner)
    for nested in message.nested_type:
        lines += message_lines(nested, inner)
    lines += [f"{inner}{field_line(field)}{options_text(field)};" for field in message.field]
    for numbers in message.extension_range:
        last = numbers.end - 1 if numbers.end < LAST_FIELD else "max"
        lines.append(f"{inner}extensions {numbers.start} to {last};")
    lines += [f"{inner}{extension_line(field)}" for field in message.extension]
    return [*lines, f"{indent}}}"]


def schema_text(schema: Schema) -> str:
    """Return a schema as a .proto file."""
    file = schema.file
    lines = [f"// Recovered from TheSecretWorldDX11.exe: serialized FileDescriptorProto at "
             f"{schema.data:#x} ({schema.size} bytes), registered at {schema.push:#x}.",
             "// Field names, numbers, types and labels are exact; comments and formatting "
             "are not original.", 'syntax = "proto2";', ""]
    if file.package:
        lines += [f"package {file.package};", ""]
    if file.dependency:
        lines += [*(f'import "{name}";' for name in file.dependency), ""]
    if file.options.HasField("optimize_for"):
        mode = descriptor_pb2.FileOptions.OptimizeMode.Name(file.options.optimize_for)
        lines += [f"option optimize_for = {mode};", ""]
    for enum in file.enum_type:
        lines += [*enum_lines(enum), ""]
    for message in file.message_type:
        lines += [*message_lines(message), ""]
    for service in file.service:
        lines += [f"service {service.name} {{",
                  *(f"  rpc {method.name} ({method.input_type.lstrip('.')}) returns "
                    f"({method.output_type.lstrip('.')});" for method in service.method),
                  "}", ""]
    lines += [extension_line(field) for field in file.extension]
    return "\n".join(lines).rstrip() + "\n"


def count_messages(messages: list[descriptor_pb2.DescriptorProto]) -> int:
    """Return the number of messages, the nested ones too."""
    return sum(1 + count_messages(message.nested_type) for message in messages)


def index_entry(schema: Schema) -> dict[str, object]:
    """Return the line of a schema in the index."""
    file = schema.file
    return {"blob": hex(schema.data), "size": schema.size,
            "registered_at": hex(schema.push), "package": file.package,
            "dependencies": list(file.dependency),
            "messages": [message.name for message in file.message_type],
            "enums": [enum.name for enum in file.enum_type],
            "message_count_incl_nested": count_messages(file.message_type),
            "field_count": sum(len(message.field) for message in file.message_type),
            "services": [service.name for service in file.service]}


def main() -> int:
    """Write the schemas and their index."""
    parser = argparse.ArgumentParser(description="Extract the client's .proto schemas.")
    parser.add_argument("out", type=Path, metavar="OUT")
    options = parser.parse_args()
    schemas = read_schemas(index.Program())
    entries = {name: index_entry(schema) for name, schema in schemas.items()}
    contents = {options.out / "proto" / name: schema_text(schema)
                for name, schema in schemas.items()}
    contents[options.out / "protos_index.json"] = json.dumps(entries, indent=1)
    if standing := [str(path) for path in contents if path.exists()]:
        parser.error(f"these files stand already: {standing}")
    for path, content in contents.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    messages, fields = (sum(entry[key] for entry in entries.values())
                        for key in ("message_count_incl_nested", "field_count"))
    services = sum(len(entry["services"]) for entry in entries.values())
    print(f"{len(schemas)} .proto files, {messages} messages, {fields} top-level fields, "
          f"{services} services; written to {options.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
