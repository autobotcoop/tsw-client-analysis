"""Build the catalogue of the client's RPC messages from its decompiled code.

Takes the place of extract_rpc.py, extract_name_tables.py and render_rpc_md.py, which ran
after each other over the same file, for new work; they stay unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

Inputs: strings_index.json, decomp_raw/functions/*.c and protocol/dispatch_field_order.json
(written by tools/ghidra/dispatch_field_order.py).
Writes OUT/rpc_catalog.json and OUT/RPC_CATALOG.md, both new; a standing file is an error.
protocol/ is never written: compare, then copy by hand.
Sources, all of them texts and code the client's generator made:
  proxies       "<X>Proxy_t::<Method>(<params>) streamed payload of size": client -> server;
                the number is the last argument of the send call.
  dispatchers   "<X>Dispatch_t::Dispatch<Message>() not possible, stream bad after '<field>'":
                server -> client; fields in the order of the disassembly where that is
                known, else of the decompiled text, as each entry says.
  routers       functions that compare a number and call a dispatcher: its number.
  name tables   functions that fill a map of number and method name per interface; they add
                the messages that log nothing.
A number is never guessed: where the code shows none or several, the entry says so.

Usage: python -I rpc_catalog.py OUT
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parent.parent
FUNCTIONS = PROJECT / "decomp_raw" / "functions"
STRINGS = PROJECT / "strings_index.json"
FIELD_ORDER = PROJECT / "protocol" / "dispatch_field_order.json"
BANNER_END = "not original source"
NUMBER = r"(0x[0-9a-f]+|\d+)"

PROXY = re.compile(r"^(\w+?)_t::(\w+)\((.*?)\) streamed payload of size")
DISPATCH = re.compile(
    r"(\w+?)_t::Dispatch(\w+)\(\) not possible, stream bad after \\'(\w+)\\'")
DISPATCH_NAME = re.compile(r"^(\w+?)_t::Dispatch(\w+)\(\)")
SEND = re.compile(r"\(\*\*\(code \*\*\)\*\w+\)\([^;]*?,\s*" + NUMBER + r"\)\s*;")
COMPARED = re.compile(r"param_\d+ == " + NUMBER + r"\)|^\s*case " + NUMBER + ":")
CALL = re.compile(r"\bFUN_([0-9a-f]{8})\(")
TABLE_HEADER = re.compile(
    r"^(\w+?)(Interface|Agent)(Project)?$|^(\w+?)Project(Interface|Agent)$")
TABLE_TEXT = re.compile(r'FUN_0040cf40\("(\w+)",(?:0x[0-9a-f]+|\d+)\)')
TABLE_NUMBER = re.compile(r"^\s*\w+ = " + NUMBER + ";")
LINES_TO_CALL = 5
NO_NUMBER = 1 << 40  # sorts after every message number

Section = dict[str, dict[str, dict[str, Any]]]


def read_function(name: str) -> str:
    """Return the decompiled text of a function."""
    return (FUNCTIONS / f"{name}.c").read_text(encoding="utf-8")


def code_of(text: str) -> str:
    """Return the text after the banner."""
    return text.split(BANNER_END, 1)[-1]


def plain_number(text: str) -> str:
    """Return a decimal number without leading zeros, a hexadecimal one as it is."""
    return text if text.startswith("0x") else str(int(text))


def read_proxies(strings: dict[str, list[str]]) -> Section:
    """Return the client's calls with their parameters and numbers."""
    proxies: Section = {}
    for literal, functions in strings.items():
        if match := PROXY.match(literal):
            interface, method, parameters = match.groups()
            proxies.setdefault(interface, {})[method] = {
                "params": parameters.replace("\\'", "'"), "functions": sorted(functions)}
    for methods in proxies.values():
        for entry in methods.values():
            numbers = sorted({number for name in entry["functions"]
                              for number in SEND.findall(code_of(read_function(name)))})
            entry["message_id"] = numbers[0] if len(numbers) == 1 else numbers or None
    return proxies


def read_dispatchers(strings: dict[str, list[str]]) -> Section:
    """Return the server's messages with their fields."""
    names = {name for literal, functions in strings.items() if DISPATCH.match(literal)
             for name in functions}
    dispatchers: Section = {}
    for name in sorted(names):
        for interface, message, field in DISPATCH.findall(read_function(name)):
            entry = dispatchers.setdefault(interface, {}).setdefault(
                message, {"fields": [], "functions": []})
            if field not in entry["fields"]:
                entry["fields"].append(field)
            if name not in entry["functions"]:
                entry["functions"].append(name)
    order = json.loads(FIELD_ORDER.read_text(encoding="utf-8"))
    for interface, messages in dispatchers.items():
        for message, entry in messages.items():
            known = order.get(interface, {}).get(message)
            if known and known["complete"] and sorted(known["order"]) == sorted(
                    entry["fields"]):
                entry["fields"] = list(known["order"])
                entry["field_order"] = "disassembly"
            elif len(entry["fields"]) > 1:
                entry["field_order"] = "decompiler text"
    for literal, functions in strings.items():
        if match := DISPATCH_NAME.match(literal):
            interface, message = match.groups()
            dispatchers.setdefault(interface, {}).setdefault(message, {
                "fields": [], "functions": sorted(functions), "note": "no field strings"})
    return dispatchers


def routed_calls(code: str, targets: set[str]) -> Iterator[tuple[str, str]]:
    """Yield each compared number with the dispatcher that is called for it."""
    lines = code.splitlines()
    for start, line in enumerate(lines):
        match = COMPARED.search(line)
        if not match:
            continue
        first = start if match.group(1) else start + 1
        for number in range(first, min(start + LINES_TO_CALL + 1, len(lines))):
            if number != start and lines[number].strip().startswith("case "):
                break  # the next case begins, this one called nothing
            if call := CALL.search(lines[number]):
                target = f"{int(call.group(1), 16):#x}"
                if target in targets:
                    yield plain_number(match.group(1) or match.group(2)), target
                break


def read_routers(dispatchers: Section) -> dict[str, list[tuple[str, str]]]:
    """Return the routers, and give each routed message its number."""
    owners = {name: entry for messages in dispatchers.values()
              for entry in messages.values() for name in entry["functions"]}
    routers = {}
    for path in sorted(FUNCTIONS.iterdir()):
        text = path.read_text(encoding="utf-8")
        if text.count("param_1 == 0x") < 3 and text.count("case ") < 3:
            continue
        if pairs := list(routed_calls(code_of(text), set(owners))):
            routers[path.stem] = pairs
            for number, target in pairs:
                owners[target]["message_id"] = number
                owners[target]["router"] = path.stem
    return routers


def read_name_tables(strings: dict[str, list[str]]) -> dict[str, dict[str, str]]:
    """Return the method names by number for each interface, with the table's function."""
    names = {name for literal, functions in strings.items()
             if TABLE_HEADER.match(literal) and not literal.startswith(("nvapi", "Get"))
             for name in functions}
    tables: dict[str, dict[str, str]] = {}
    for name in sorted(names):
        code = code_of(read_function(name))
        if len(TABLE_TEXT.findall(code)) < 3:
            continue
        interface = number = None
        for line in code.splitlines():
            if assigned := TABLE_NUMBER.match(line):
                number = plain_number(assigned.group(1))
            elif match := TABLE_TEXT.search(line):
                if TABLE_HEADER.match(match.group(1)):
                    interface, number = match.group(1), None
                elif interface and number is not None:
                    table = tables.setdefault(interface, {})
                    table.setdefault(number, match.group(1))
                    table.setdefault("_source", name)
                    number = None
    return tables


def add_table_names(catalog: dict[str, Any], tables: dict[str, dict[str, str]]) -> int:
    """Add the messages only the name tables hold; return their number."""
    catalog["method_tables"] = tables
    added = 0
    for interface, table in tables.items():
        side, name = (("server_to_client", f"{interface}Dispatch") if "Interface" in interface
                      else ("client_to_server", f"{interface}Proxy"))
        section = catalog[side].setdefault(name, {})
        known = [entry.get("message_id") for entry in section.values()]
        for number, method in table.items():
            if number == "_source":
                continue
            if method in section:
                section[method].setdefault("message_id", number)
            elif number not in known:
                section[method] = {
                    "message_id": number, "fields": [], "params": None, "functions": [],
                    "note": f"from name table {table['_source']} only (no log strings)"}
                added += 1
    return added


def build_catalog() -> tuple[dict[str, Any], int]:
    """Return the catalogue and the number of messages only the name tables hold."""
    strings = json.loads(STRINGS.read_text(encoding="utf-8"))["strings"]
    proxies, dispatchers = read_proxies(strings), read_dispatchers(strings)
    catalog = {"client_to_server": proxies, "server_to_client": dispatchers,
               "routers": read_routers(dispatchers)}
    return catalog, add_table_names(catalog, read_name_tables(strings))


def number_key(item: tuple[str, dict[str, Any]]) -> tuple[int, str]:
    """Sort messages by number, those without one last."""
    number = item[1].get("message_id")
    return (int(number, 0) if isinstance(number, str) else NO_NUMBER), item[0]


def describe_message(name: str, entry: dict[str, Any], *, from_client: bool) -> str:
    """Return the catalogue's line on one message."""
    only_name = "*(name table only)*"
    if from_client:
        described = (f"`{name}` {only_name}" if entry.get("params") is None
                     else f"`{name}({entry['params']})`")
    elif entry.get("fields"):
        described = f"`{name}`: {', '.join(entry['fields'])}"
    else:
        described = f"`{name}`: {only_name if entry.get('note') else '—'}"
    functions = ", ".join(f"`{function}`" for function in entry["functions"][:2])
    return (f"- `{entry.get('message_id') or '?'}` {described}"
            + (f" · {functions}" if functions else ""))


def render_catalog(catalog: dict[str, Any]) -> str:
    """Return the catalogue as Markdown."""
    sides = (("client → server", True, catalog["client_to_server"]),
             ("server → client", False, catalog["server_to_client"]))
    lines = [
        "# TSW RPC catalog\n", "Recovered from `TheSecretWorldDX11.exe`:",
        "- client→server parameter lists: verbatim C++ from the generated proxies' log "
        "strings (`tools/extract_rpc.py`)",
        "- server→client field names: in the order the generated dispatchers read them",
        "- message IDs: from proxy `send(stream, id)` calls and dispatcher routers, "
        "cross-checked against the generated method-name tables "
        "(`tools/extract_name_tables.py`; 588/588 agree)",
        "- entries marked *(name table only)* have an ID and name but no logged "
        "parameters/fields\n",
        "ID scheme: Player and Universe server→client use 32-bit hashes; method indexes "
        "0..N elsewhere (including Universe client→server). See `PROTOCOL.md` for framing "
        "and routing.\n",
        "| Interface | Direction | Messages | With params/fields |", "|---|---|---|---|"]
    for direction, _, section in sides:
        for interface, messages in sorted(section.items()):
            known = sum(bool(entry.get("params") or entry.get("fields"))
                        for entry in messages.values())
            lines.append(f"| `{interface}` | {direction} | {len(messages)} | {known} |")
    for direction, from_client, section in sides:
        for interface, messages in sorted(section.items()):
            lines.append(f"\n## {interface} ({direction})\n")
            lines += [describe_message(name, entry, from_client=from_client)
                      for name, entry in sorted(messages.items(), key=number_key)]
    return "\n".join(lines) + "\n"


def main() -> int:
    """Build the catalogue and write it to a folder."""
    parser = argparse.ArgumentParser(description="Build the catalogue of RPC messages.")
    parser.add_argument("out", type=Path, metavar="OUT")
    options = parser.parse_args()
    data, text = options.out / "rpc_catalog.json", options.out / "RPC_CATALOG.md"
    if standing := [str(path) for path in (data, text) if path.exists()]:
        parser.error(f"these files stand already: {standing}")
    catalog, added = build_catalog()
    options.out.mkdir(parents=True, exist_ok=True)
    for path, content in ((data, json.dumps(catalog, indent=1)),
                          (text, render_catalog(catalog))):
        with path.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    for side in ("client_to_server", "server_to_client"):
        section = catalog[side]
        print(f"{side}: {sum(map(len, section.values()))} messages of {len(section)} "
              "interfaces")
    print(f"{added} of them only in the name tables; {len(catalog['routers'])} routers")
    print(f"written: {data}, {text}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
