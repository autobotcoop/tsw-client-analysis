"""Find the method of a direct RPC call and the layout of its arguments. READ_ONLY.

Takes the place of the first half of rpc_args.py for new work; that file stays unchanged.
The arguments themselves are read by rpc_bodies.py.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

A layout is a tuple of (name, type); the types are those of passblob_reader.py, and with an
@ before it the name of a record of rpc_bodies.py. Where a layout comes from:
  client -> server  the C++ parameters of the client's own call, protocol/rpc_catalog.json
  server -> client  the decompiled code of the client's dispatcher, where a check "stream bad
                    after 'field'" names what was read, and protocol/dispatch_field_order.json
                    (the order of the checks in the instructions)
None means that the layout is not known; an unknown type or size is never left out silently.
Inputs, read at first use: the two files above and decomp_raw/functions (local only).
No command line. No SOP evidence.
"""

from __future__ import annotations

import functools
import json
import re
from pathlib import Path
from typing import Any, NamedTuple

PROJECT = Path(__file__).resolve().parent.parent
PROTOCOL = PROJECT / "protocol"
FUNCTIONS = PROJECT / "decomp_raw" / "functions"
BANNER_END = "not original source"

Layout = tuple[tuple[str, str], ...]

# Interface by endpoint type. The type is the Java string hash of the other side's interface
# name: calls to the server carry hash("<X>Interface"), messages to the client
# hash("<X>Agent").
ENDPOINTS = {
    0x0C384054: "UniverseAgentProxy",
    0x604DDBA0: "UniverseInterfaceDispatch",
    0x7D155738: "PlayerAgentProxy",
    0x82F20484: "PlayerInterfaceDispatch",
    0xC72219C3: "PlayerInterfaceDispatch",
    0x6C67C147: "GameAgentProxy",
    0xB171CE13: "GameInterfaceDispatch",
    0x8B87F791: "GameCharAgentProxy",
    0xA9ECB95D: "GameCharInterfaceDispatch",
    0x28377648: "GameCharAgentProjectProxy",
    0xBBD560C8: "CSPlayerAgentProxy",
    0x6DD55614: "CSPlayerInterfaceDispatch",
    0xF2C2D5B5: "TradepostAgentProxy",
    0xEC5127A4: "TradepostAgentProjectProxy",
    0x3D744981: "TradepostInterfaceDispatch",
    0x57181658: "TradepostInterfaceProjectDispatch",
    0x5B9756FC: "GameCharInterfaceProjectDispatch",
}
SIDES = {"C->S": "client_to_server", "S->C": "server_to_client"}

# Type of a C++ parameter, without const and with "&" close to the name. The addresses are the
# client's writers; every one was read. Lists have an encoded count (passblob_reader.py).
PARAMETER_TYPES = tuple((re.compile(pattern), kind) for pattern, kind in (
    (r"^ID32&?$", "pair"),
    (r"ID32::InstanceType&?$", "u32"),
    (r"^(Instance64_t|Explicit64_c)$", "u64"),  # 0x45f010
    (r"^(ID32::)?InstanceID_t&?$", "u32"),
    # 0x4fc0e0
    (r"^(std::)?vector<\s*(uint32|uint|unsigned int|InstanceID_t)\s*>&?$", "u32~"),
    (r"^(InstanceVec_t|IntVec_t)&?$", "u32~"),
    # 0x8999a0, a protobuf message; its type is not proven, so the bytes stay as they are
    (r"^(PlayfieldProxy|GroupElement_c|ScenarioPacket|CustomGovernmentPacket|FidUpdate)&?$",
     "short_hex"),
    (r"^(FactionsList|PlayerServiceMap)&?$", "(u32,u32)~"),  # 0x4c2b00
    (r"^((std::)?vector<\s*ID32\s*>|ID64Vec_t)&?$", "pair~"),  # 0x4c2810
    (r"^(std::)?vector<\s*(uint64|unsigned __int64)\s*>&?$", "u64~"),  # 0x45ee60
    (r"^BinaryStream&?$", "short_hex"),  # 0x8996a0
    (r"^(chatcommands::)?ChatTreeNodeIDList&?$", "text~"),  # 0x4c2c40
    (r"^(chatcommands::)?ParameterMap&?$", "(text,text)~"),  # 0x590ef0
    (r"^StrStrMap&?$", "(text,text)~"),  # 0x835780
    (r"^GearData&?$", "@gear"),
    (r"^TradepostSearch_c&?$", "@tradepost_search"),
    (r"^TradepostSearchProject_s&?$", "@tradepost_search_project"),
    (r"^GuildMemberElement_c&?$", "@guild_member"),
    (r"^GuildElement_c&?$", "@guild"),
    (r"^(FacebookNS::)?FacebookFriendsMap&?$", "@friends"),
    (r"^GuildCommonRankingMap&?$", "@guild_common_ranking"),
    (r"^GuildRankingMap&?$", "@guild_ranking"),
    (r"^PaintballClientServer_c&?$", "@paintball"),
    (r"^PvPMatchInfo_c&?$", "@pvp_match"),
    (r"^PlayfieldInstanceList_t&?$", "@playfield_instances"),
    (r"^TradepostSearchResult_t&?$", "@tradepost_result"),
    (r"^TradepostSearchResultProject_t&?$", "@tradepost_result_project"),
    (r"^CommunityServerOptions_c&?$", "@community_options"),
    (r"^ItemPrice&?$", "(u32,u8,u32,u8,u32)"),  # 0x717b20
    (r"^(unsigned\s+(int|long)|uint32|uint|int|int32|long|DWORD|size_t)$", "u32"),
    (r"^(uint16|unsigned\s+short|short|int16|WORD)$", "u16"),
    (r"^(uint8|unsigned\s+char|char|int8|BYTE|byte|bool)$", "u8"),
    (r"^(uint64|int64|unsigned\s+__int64|__int64|long\s+long)$", "u64"),
    (r"^float$", "f32"),
    (r"^(std::)?(string|String)&?$", "text"),
    (r"^IOBuffer&?$", "short_hex"),
    (r"^(Vector3|Vec3|vector3)&?$", "vec3"),
    (r"^(Quaternion|Quat)&?$", "quat"),
    (r"^\w+::\w+_e$|^\w+_e$|^e\w+$", "u32"),
))

CHECK = re.compile(r"stream bad after \\'(\w+)\\'")
# Reads of a dispatcher. 0x896020 is the raw read; where the decompiler lost its size it is
# one byte (looked up in the instructions).
READS = (("FUN_00442820()", "u32"), ("FUN_004581e0()", "u64"), ("FUN_00458470(", "text"),
         ("FUN_004988a0(", "u8"), ("FUN_00896020()", "u8"), ("FUN_00899a50(", "short_hex"),
         ("FUN_00899720(", "short_hex"), ("FUN_00899930(", "short_hex"))
SIZED_READ = re.compile(r"FUN_00896020\([^,]+,(0x[0-9a-f]+|\d+)\)")
SIZES = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}
ID_NAME = re.compile(r"^(i_)?c[A-Z]|ID$|Id$|^(i_)?([Cc]har|[Nn]pc|NPC|[Tt]arget|[Pp]layer)")


class Method(NamedTuple):
    """One method of the catalogue."""

    interface: str
    name: str
    number: int
    entry: dict[str, Any]

    @property
    def full_name(self) -> str:
        """Return interface and method without the suffix of the interface."""
        return f"{self.interface.replace('Proxy', '').replace('Dispatch', '')}.{self.name}"


@functools.cache
def catalog() -> dict[str, dict[str, dict[str, Any]]]:
    """Return the catalogue of the client's RPC methods."""
    return json.loads((PROTOCOL / "rpc_catalog.json").read_text(encoding="utf-8"))


@functools.cache
def methods(direction: str) -> dict[tuple[str, int], Method]:
    """Return the methods of a direction that have a number, by interface and number."""
    found: dict[tuple[str, int], Method] = {}
    for interface, entries in catalog()[SIDES[direction]].items():
        for name, entry in entries.items():
            if isinstance(text := entry.get("message_id"), str):
                number = int(text, 0)
                found.setdefault((interface, number), Method(interface, name, number, entry))
    return found


def find_interface(direction: str, destination: int | None,
                   source: int | None = None) -> str | None:
    """Return the interface that handles a call, None if the endpoint is not known.

    A message to the client goes to the dispatcher of its source type (0x43ae50), whatever its
    destination; without a source the destination decides. A call goes by its destination.
    """
    if direction == "S->C" and source is not None:
        agent = ENDPOINTS.get(source, "")
        if not agent.endswith("Proxy"):
            return None
        return agent.replace("Agent", "Interface", 1).removesuffix("Proxy") + "Dispatch"
    return None if destination is None else ENDPOINTS.get(destination)


def find_method(direction: str, destination: int | None, number: int,
                source: int | None = None) -> Method | None:
    """Return the method of a call; only a known endpoint type names an interface."""
    interface = find_interface(direction, destination, source)
    return None if interface is None else methods(direction).get((interface, number))


def split_parameters(text: str) -> list[str]:
    """Return the parameters of a C++ signature; a comma inside < > divides nothing."""
    parts, depth, start = [], 0, 0
    for place, sign in enumerate(text):
        depth += (sign == "<") - (sign == ">")
        if sign == "," and depth == 0:
            parts.append(text[start:place])
            start = place + 1
    return [part.strip() for part in (*parts, text[start:]) if part.strip()]


def parameter_type(text: str) -> str | None:
    """Return the layout type of a C++ type; None for one that is not known."""
    plain = re.sub(r"\s+&", "&", re.sub(r"^const\s+", "", text).strip())
    return next((kind for pattern, kind in PARAMETER_TYPES if pattern.search(plain)), None)


@functools.cache
def parameters_layout(parameters: str) -> Layout | None:
    """Return the layout of a call from its C++ parameters."""
    layout = []
    for parameter in split_parameters(re.sub(r"/\*.*?\*/", " ", parameters)):
        match = re.fullmatch(r"(.*?)([A-Za-z_]\w*)", parameter)
        kind = parameter_type(match[1].strip()) if match else None
        if match is None or kind is None:
            return None
        layout.append((match[2], kind))
    return tuple(layout)


def read_code(address: str) -> str | None:
    """Return the decompiled code of a function, None if it has no file."""
    path = FUNCTIONS / f"{int(address, 16):#x}.c"
    if not path.exists():
        if not FUNCTIONS.is_dir():
            raise FileNotFoundError(FUNCTIONS)
        return None
    return path.read_text(encoding="utf-8", errors="replace").split(BANNER_END, 1)[-1]


@functools.cache
def field_orders() -> dict[str, list[str]]:
    """Return the field names in the order of the instructions, by dispatcher."""
    path = PROTOCOL / "dispatch_field_order.json"
    return {entry["function"]: entry["order"]
            for entries in json.loads(path.read_text(encoding="utf-8")).values()
            for entry in entries.values() if entry["complete"]}


def read_type(line: str) -> str | None:
    """Return the type that a line of decompiled code reads, None if it reads nothing."""
    for text, kind in READS:
        if text in line:
            return kind
    sized = SIZED_READ.search(line)
    if sized is None:
        return None
    size = int(sized[1], 0)
    if size not in SIZES:
        raise ValueError(f"a raw read of {size} bytes")
    return SIZES[size]


def pair_names(kinds: list[str], names: list[str]) -> Layout | None:
    """Give the reads their names; None if they do not come out even.

    Two u32 in a row are one id when the name looks like one and more reads than names are
    left.
    """
    layout, place = [], 0
    for count, name in enumerate(names):
        if place == len(kinds):
            return None
        more_reads = len(kinds) - place > len(names) - count
        if more_reads and kinds[place:place + 2] == ["u32", "u32"] and ID_NAME.search(name):
            layout.append((name, "pair"))
            place += 2
        else:
            layout.append((name, kinds[place]))
            place += 1
    return tuple(layout) if place == len(kinds) else None


@functools.cache
def dispatcher_layout(address: str) -> Layout | None:
    """Return the layout of a message from the code of its dispatcher."""
    code = read_code(address)
    if code is None:
        return None
    kinds: list[str] = []
    names: list[str] = []
    names_before_last_read = 0
    for line in code.splitlines():
        if check := CHECK.search(line):
            if check[1] not in names:
                names.append(check[1])
        elif kind := read_type(line):
            kinds.append(kind)
            names_before_last_read = len(names)
    if not names_before_last_read:
        # All checks stand after all reads: nested ifs, which come out innermost first.
        names.reverse()
    in_order = field_orders().get(address)
    if in_order and sorted(in_order) == sorted(names):
        names = in_order
    layout = pair_names(kinds, names) if names else None
    return layout or tuple((f"arg{place}", kind) for place, kind in enumerate(kinds))


@functools.cache
def routed_handler(interface: str, number: int) -> str | None:
    """Return the function the interface's router calls for a number."""
    routers = {entry["router"] for entry in catalog()[SIDES["S->C"]][interface].values()
               if entry.get("router")}
    call = r"\s*\n\s*{}FUN_([0-9a-f]{{8}})\("
    case = re.compile(rf"case (?:{number:#x}|{number}):"
                      + call.format(r"(?:\w+ = )?\(?\w*\)?"))
    compared = re.compile(rf"(?:param_1|\w+) == {number:#x}\) \{{" + call.format(""))
    for router in sorted(routers):
        code = read_code(router) or ""
        if found := case.search(code) or compared.search(code):
            return f"{int(found[1], 16):#x}"
    return None


def find_layout(direction: str, method: Method) -> Layout | None:
    """Return the layout of a method's arguments, None if it is not known."""
    if direction == "C->S":
        return parameters_layout(method.entry.get("params") or "")
    functions = method.entry.get("functions")
    address = functions[0] if functions else routed_handler(method.interface, method.number)
    return None if address is None else dispatcher_layout(address)
