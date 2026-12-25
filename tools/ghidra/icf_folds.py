"""Check the committed library names against the linker's own fold maps.

Folding review, batch 1.

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\icf_folds.py

Runtime:
    Python: >=3.13
    Environments: analysis; pyghidra
    Compatibility: Does not require Python features newer than 3.13.

READ_ONLY for the program and its names; the one file written is the report named below.

Inputs: the /VERBOSE:ICF logs written by tools/libicf.ps1
(C:\\Tools\\libsrc\\build\\icf\\<build>\\icf.log; every build linked with the VC++ 2010 linker,
/OPT:NOREF /OPT:ICF, control fold present), the library-name COMMIT logs (symbol and library
label of each committed name), the current formal names (sop_gates._formal_names: COMMIT logs
minus quarantines) and the byte matcher's placements (each build's match.json: which game
address each compiled symbol was placed at).

For every committed library name (address A, compiled symbol s) still current, every log that
contains s's library build (its own build, the combined link of all merged builds, the Rev 1.31
reference build of the same library) and represents the body of s (Links.state: the object of
its own build, or a copy shown equal) is searched for a fold group containing s. Result per
name (Links.answer, the rule of fold_gates.ground2 too):
  NO_FOLD           s is in no fold group of any applicable log: the constant
                    NEGATIVE says what that means (Rev 1.42, 1191-1192); it is no proof that
                    the game did not fold s.
  SAME_SYMBOL       s is folded only with copies of the same compiled symbol (e.g. a static
                    function of one name in two objects); one name fits the one body.
  FOLDED            s is folded with at least one different compiled symbol t, and no t was
                    placed by the byte matcher at another game address. Under SOP Section 8
                    (rule kept 2026-11-12: a proven fold is quarantined, no context exception)
                    this is a quarantine ground for plan_library_quarantine.py.
  GAME_SEPARATE     every different symbol t of the fold group was placed at another game
                    address: the game kept the bodies apart (counter-evidence to the fold in
                    the game); reported, no ground.
  HELD              a check is not resolved (a copy not proved equal, an unexplained place of a
                    map): no negative result.
Writes C:\\TSW_Analysis\\Ledger\\icf_fold_report_<UTC>.json (local: contains generated-code
symbols of Funcom's .proto files) and prints counts. No Ghidra access.
"""
import os
import re
import sys
import json
import glob
import struct
import hashlib
import functools
import itertools
import collections
from collections.abc import Iterable, Iterator
from typing import Any, NamedTuple
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
_PATH = list(sys.path)  # put back below: tools\ on it hides Ghidra's package ghidra
sys.path.insert(1, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# found only with the tools folder on the path, put there just above
import coff_reader  # noqa: E402
sys.path[:] = _PATH
# after the path is put back: the tools folder must not be on it for this import
import sop_gates as S  # noqa: E402

SCRIPT = "tools/ghidra/icf_folds.py"
ICF = r"C:\Tools\libsrc\build\icf"
B = r"C:\Tools\libsrc\build"
# build label (tools/libicf.ps1) -> match.json
BUILD_MATCH = {
    "msvc_crt_2010sp1": B + r"\final\msvc_crt\match.json",
    "zlib_1.2.5": B + r"\final\zlib\match.json",
    "libjpeg_6b": B + r"\final\jpeg\match.json", "lua_5.1.4": B + r"\final\lua\match.json",
    "curl_7.19.7": B + r"\final\curl\match.json",
    "protobuf_2.4.0a": B + r"\final\protobuf\match.json",
    "protobuf_generated_2.4.0a": B + r"\pbgen\match.json",
    "expat_2.0.1": B + r"\final\expat\match.json",
    "tinyxml_2.6.2": B + r"\final\tinyxml\match.json",
    "nvtt_2.0.8": B + r"\final\nvtt\match.json",
    "dxut_jun2010": B + r"\final\dxut\match.json",
    "luabind_0.9.1": B + r"\final\luabind\match.json",
    "libjpeg_6b_scaleform": B + r"\vc8_jpeg_O2_Ob1_GS\match.json",
    "libpng_1.2.32": B + r"\vc8_png_plain_O2_GS-\match.json",
    "dxut11_jun2010": B + r"\final\dxut11\match.json",
    "luabind_0.9.1_assert": B + r"\final\luabind_assert\match.json",
    # Boost stands in the joint links A, B and C, protobuf RTM in C (Rev 1.42, 1063-1069)
    "boost_1.42.0": B + r"\final\boost\match.json",
    "protobuf_2.4.0a_rtm": B + r"\final\protobuf_rtm\match.json",
    # TBB stands in no joint link (Rev 1.47, Ground 2, "Links"): its own link alone
    "tbb_3.0u8": B + r"\tbb30u8\Oy-\match.json",
}
# committed library label (libgates.LIBS) -> its build
LABEL_BUILD = {k: k for k in BUILD_MATCH}
LABEL_BUILD.update({"protobuf_2.4.0a_headers": "protobuf_generated_2.4.0a",
                    "tinyxml_2.6.2_headers": "tinyxml_2.6.2",
                    "nvtt_2.0.8_headers": "nvtt_2.0.8",
                    "luabind_0.9.1_headers": "luabind_0.9.1",
                    "boost_1.42.0_headers": "boost_1.42.0", "tbb_3.0u8_headers": "tbb_3.0u8"})
RUNTIME = "msvc_crt_2010sp1"                     # the build whose objects stand in libraries
REFERENCE = {"dxut_jun2010": "dxut11_jun2010", "luabind_0.9.1": "luabind_0.9.1_assert"}
# the builds of joint link A in their order (Rev 1.42, 1063-1065); the runtime follows them
COMBINED = ("zlib_1.2.5", "libjpeg_6b", "lua_5.1.4", "curl_7.19.7", "protobuf_2.4.0a",
            "protobuf_generated_2.4.0a", "expat_2.0.1", "tinyxml_2.6.2", "nvtt_2.0.8",
            "dxut_jun2010", "luabind_0.9.1", "libpng_1.2.32", "boost_1.42.0")
# joint link -> its builds: A; B and C hold other builds in the places of some of A's
JOINT = {name: [swap.get(build, build) for build in COMBINED] for name, swap in {
    "combined": {}, "combined_ref": REFERENCE,
    "combined_rtm": {"protobuf_2.4.0a": "protobuf_2.4.0a_rtm"}}.items()}


def applicable_logs(b: str) -> list[str]:
    """Return the logs a claim of build b reads (Rev 1.42, 1073-1075).

    Its own link, every joint link that holds the build (the runtime stands in all), and joint
    link B and the own link of its reference build.
    """
    twin = REFERENCE.get(b)
    joint = [name for name, builds in JOINT.items()
             if b == RUNTIME or b in builds or twin in builds]
    return [b, *joint, *([twin] if twin else [])]


SYM = re.compile(r'^\s+(?:"(?P<und>.*)" \((?P<dec>\S+)\)|(?P<plain>\S+))'
                 r' from (?P<org>.+?)\s*$')


def parse_log(path: str) -> list[list[tuple[str, str]]]:
    """[[(decorated symbol, origin), ...] per fold group, selected symbol first]."""
    groups, cur, mode = [], None, None
    with open(path, encoding="utf-8", errors="replace") as handle:
        for ln in handle:
            s = ln.rstrip("\n")
            if s.strip() == "Selected symbol:":
                cur = []
                groups.append(cur)
                mode = "sel"
                continue
            if s.strip() == "Replaced symbol(s):":
                mode = "rep"
                continue
            if cur is not None and mode:
                m = SYM.match(s)
                if m:
                    cur.append((m.group("dec") or m.group("plain"), m.group("org")))
                    continue
                if not s.strip():
                    mode = None
    return [g for g in groups if len(g) >= 2]


# what a log must come from (the same two hashes stand in tools/libicf.ps1) and what a
# negative result says
PRODUCER = "tools/libicf.ps1"
CONTROL_SHA256 = "e4ad5e49f121c5e953533d2391501f5ba4459d414d2b9df0c40896eb295c021e"
LINKER_SHA256 = "3378e5852bebe3817a49cbf1bb722d3bf846b45bc4fe63863da9f7a69b1f80bb"
TWINS = {"_icfctl_twin_a", "_icfctl_twin_b"}
APART = {"_icfctl_diff_c", "_icfctl_reloc_d", "_icfctl_reloc_e"}
NEGATIVE = ("No qualifying fold found in the applicable links that represent the claim's body "
            "and passed the log and map checks.")

# ---- the tool's record of the archives and members (item 376, part 4: C6 d) ----
RECORD_FROM = "20261217T000000Z"                 # a log made from here on needs the record
STAMP = re.compile(r"[0-9]{8}T[0-9]{6}Z")
LISTING, LISTING_END = "Searching libraries", "Finished searching libraries"
OPENS_BLOCK = re.compile(r"Searching (.+):")
LOADED = re.compile(r"Loaded (.+?)\((.+)\)")
ROW_FORM = {"archive": str, "sha256": str, "archive_name": str, "member": str, "symbol": str,
            "searching_line": int, "found_line": int, "loaded_line": int}


def record_rows(lines: Iterable[str]) -> tuple[list[dict[str, Any]] | None, int, str]:
    """Return (rows, 0, "") of the lines of a log, or (None, line number, reason).

    One row for each line that reports a member loaded, bound to the block of its listing and
    to the one "Found" line before it (Rev 1.43, 1168-1177), without the archive's hash; else
    the first failure in the order of the lines.
    """
    rows, failures, paths = [], [], {}
    listing, block, found, is_listed = 0, None, [], False
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if text in (LISTING, LISTING_END):
            if text == LISTING and listing:
                failures.append((listing, "listing not closed"))
            is_listed = is_listed or text == LISTING
            listing, block, found = (number if text == LISTING else 0), None, []
        elif hit := OPENS_BLOCK.fullmatch(text):
            path = hit[1].lower()
            if paths.setdefault(os.path.basename(path), path) != path:
                failures.append((number, "two paths"))
            if listing:
                block, found = (hit[1], number), []
        elif text.startswith("Found"):
            found.append((text.removeprefix("Found "), number))
        elif hit := LOADED.fullmatch(text):
            if block is None:
                failures.append((number, "outside a block"))
            elif os.path.basename(block[0]).lower() != hit[1].lower():
                failures.append((number, "archive name"))
            elif len(found) != 1:
                failures.append((number, "found lines"))
            else:
                rows.append({"archive": block[0], "archive_name": hit[1], "member": hit[2],
                             "symbol": found[0][0], "searching_line": block[1],
                             "found_line": found[0][1], "loaded_line": number})
            found = []
    if not is_listed:
        return None, 0, "missing"
    if listing:
        failures.append((listing, "listing not closed"))
    return (None, *min(failures)) if failures else (rows, 0, "")


def record_state(made: dict[str, Any], lines: Iterable[str]) -> tuple[str, str]:
    """Return the state of the record of a manifest, and why; lines are those of its log.

    The state is found here, from no word the tool wrote on its own output. No file is opened:
    a row's hash is compared with the one the manifest holds for its path (r605 (b)).
    """
    stamp, given = made.get("generated_utc"), made.get("resolved")
    if isinstance(stamp, str) and STAMP.fullmatch(stamp) and stamp < RECORD_FROM:
        return "not asked", ""
    if not isinstance(given, list):
        return "no record", "the manifest holds no list `resolved`"
    rows, number, reason = record_rows(lines)
    if reason == "missing":
        return "missing", "icf.log holds no listing of the libraries searched"
    if rows is None:
        return "unparseable", f"icf.log line {number}: {reason}"
    if "resolved_failure" in made:
        return "unparseable", "the manifest holds `resolved_failure`"
    if any(not isinstance(row, dict)
           or {key: type(value) for key, value in row.items()} != ROW_FORM for row in given):
        return "unparseable", "a row of `resolved` has not the form of a row"
    if len(given) != len(rows):
        return "unparseable", f"`resolved` holds {len(given)} rows, icf.log {len(rows)}"
    for place, (row, wanted) in enumerate(zip(given, rows, strict=True), 1):
        if any(row[key] != value for key, value in wanted.items()):
            return "unparseable", f"row {place} of `resolved` is not that of icf.log"
    hashes = collections.defaultdict(set)
    for one in made["inputs"]:
        hashes[one["path"].lower()].add(one["sha256"])
    for one in made["libraries"]:
        hashes[os.path.join(one["folder"], one["name"]).lower()].add(one["sha256"])
    for place, row in enumerate(given, 1):
        if hashes.get(row["archive"].lower()) != {row["sha256"]}:
            return "unparseable", (f"row {place} of `resolved`: the manifest does not hold "
                                   f"this hash for {row['archive']}")
    return ("valid, rows" if given else "valid, no load"), ""


# ---- the inputs of a joint log (item 376, part 4: C7) ----
def joint_fault(name: str, made: dict[str, Any], own: dict[str, dict[str, Any]]) -> str:
    """Return how the inputs of a joint log differ from its configuration, or "".

    made is its manifest, own the own-link manifests by build; the first input of each is the
    control object.
    """
    wanted = [(row["path"], row["sha256"]) for build in (*JOINT[name], RUNTIME)
              for row in own[build]["inputs"][1:]]
    given = [(row["path"], row["sha256"]) for row in made["inputs"][1:]]
    for place, (one, two) in enumerate(itertools.zip_longest(given, wanted), 1):
        if one != two:
            said = [f"{row[0]} (SHA-256 {row[1]})" if row else "nothing" for row in (one, two)]
            return f"input {place} is {said[0]}, the configuration of {name} has {said[1]}"
    given, wanted = ([option for option in one["options"] if option.startswith("/INCLUDE")]
                     for one in (made, own[RUNTIME]))
    if given != wanted:
        return (f"its {len(given)} /INCLUDE options are not the {len(wanted)} of the own link "
                f"of {RUNTIME}")
    return ""


def joint_reason(folder: str, made: dict[str, Any]) -> str:
    """Return why a joint log is not usable beside the own links of its folder, or ""."""
    logs, name = os.path.split(folder)
    own = {}
    try:
        for build in (*JOINT[name], RUNTIME):
            with open(os.path.join(logs, build, "manifest.json"), encoding="utf-8") as handle:
                own[build] = json.load(handle)
    except (OSError, ValueError) as error:
        return f"the manifest of an own link is not readable: {error}"
    return joint_fault(name, made, own)


def read_log(folder: str) -> tuple[list[list[tuple[str, str]]] | None, str | None]:
    """(fold groups, None) of a usable log folder, or (None, why it is not usable).

    Usable (HISTORY.md line 2439, B3): the link and its control passed; the manifest is that of
    tools/libicf.ps1 with its linker and control object; icf.log is the file of that link; and
    the control reads as expected in it. link.map must be the file of that link too. From
    RECORD_FROM on the record of archives and members must be right (record_state); a joint
    log must hold the inputs of its configuration (joint_fault).
    """
    try:
        with open(os.path.join(folder, "link.txt"), encoding="ascii") as handle:
            text = handle.read()
        with open(os.path.join(folder, "manifest.json"), encoding="utf-8") as handle:
            made = json.load(handle)
        path = os.path.join(folder, "icf.log")
        with open(path, "rb") as handle:
            found = hashlib.sha256(handle.read()).hexdigest()
        with open(os.path.join(folder, "link.map"), "rb") as handle:
            mapped = hashlib.sha256(handle.read()).hexdigest()
    except (OSError, ValueError) as error:
        return None, f"not readable: {error}"
    if "status=ok" not in text or "control=True" not in text:
        return None, "link.txt shows no passing link and control"
    if made.get("producer") != PRODUCER:
        return None, f"the manifest names another producer: {made.get('producer')}"
    if made.get("linker", {}).get("sha256") != LINKER_SHA256:
        return None, "the manifest holds another linker"
    if made.get("control", {}).get("sha256") != CONTROL_SHA256:
        return None, "the manifest holds another control object"
    if made.get("results", {}).get("icf.log") != found:
        return None, "icf.log is not the file of the manifest"
    if made.get("results", {}).get("link.map") != mapped:
        return None, "link.map is not the file of the manifest"
    with open(path, "rb") as handle:
        lines = handle.read().decode("utf-8", errors="replace").split("\n")
    state, why = record_state(made, lines)
    if state in ("no record", "missing", "unparseable"):
        return None, f"the record of the archive and member is not usable ({state}): {why}"
    if os.path.basename(folder) in JOINT and (why := joint_reason(folder, made)):
        return None, why
    groups = parse_log(path)
    sets = [{symbol for symbol, _ in group} for group in groups]
    if not any(one >= TWINS for one in sets) or any(APART & one for one in sets):
        return None, "the control does not read as expected in icf.log"
    return groups, None


# ---- which links represent a claim's body (item 376, part 3: the cast C1-C4) ----
MAP_PLACE = re.compile(r"^ ([0-9a-f]{4}:[0-9a-f]{8})\s+(\S+)\s+[0-9a-f]{8}\s+(?:f )?\s*(?:i )?"
                       r"\s*(\S+)$", re.MULTILINE)
IN_LIBRARY = re.compile(r"(.+)\.lib\((.+)\)$", re.IGNORECASE)
WEAK_EXTERNAL = 105                              # storage class of a weak external
HAS_DATA, NO_BYTES = 0x60, 0x80                  # section flags: code or data; no bytes
REPRESENTED = ("OWN", "EQUAL")
HOLDING = ("NAME_EQUAL", "UNEXPLAINED")


class Input(NamedTuple):
    """One input of a link: path and SHA-256 of its manifest, and the member of a library."""

    path: str
    sha256: str
    member: str = ""


class Body(NamedTuple):
    """One definition of a symbol. A local relocation target starts with a zero byte."""

    form: tuple[int, bytes, int]                 # section length, section bytes, symbol offset
    relocations: list[coff_reader.Relocation]
    is_code: bool
    is_local: bool


class ObjectFacts(NamedTuple):
    """What one object defines: bodies, section and offset of each name, weak externals."""

    bodies: dict[str, list[Body]]
    places: dict[str, set[tuple[int, int]]]
    weak: dict[str, str]


class Link(NamedTuple):
    """The inputs of a link without the control object, and the rows of its map."""

    inputs: frozenset[Input]
    by_file: dict[str, list[Input]]
    by_symbol: dict[str, list[tuple[str, str]]]  # symbol -> (place, origin)
    by_place: dict[str, list[tuple[str, str]]]   # place -> (symbol, origin)


class Target(NamedTuple):
    """What a relocation target is in a link; no input where it is not identified to one."""

    name: str
    source: Input | None
    is_local: bool


@functools.cache
def _bytes_of(path: str, sha256: str) -> bytes:
    """Return the bytes of an input; they must be those of the manifest."""
    with open(path, "rb") as handle:
        data = handle.read()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise SystemExit("refused (SOP Phase 5 fold proofs, ground 2): a linker fold log is "
                         f"not usable: {path} is not the file of its manifest")
    return data


@functools.cache
def _members_of(path: str, sha256: str) -> dict[str, list[bytes]]:
    """Return the members of a library by file name."""
    found = collections.defaultdict(list)
    for name, data in coff_reader.archive_members(_bytes_of(path, sha256)):
        found[re.split(r"[\\/]", name)[-1].lower()].append(data)
    return dict(found)


def is_object(data: bytes) -> bool:
    """Say whether bytes are an i386 object or one for any processor (an object of aliases)."""
    if data.startswith(coff_reader.BIG_START):
        return coff_reader.code_sections(data, "")[0] == "coff"
    return int.from_bytes(data[:2], "little") in (coff_reader.I386, 0)


@functools.cache
def object_facts(one: Input) -> ObjectFacts:
    """Read one object; a member that is not one such object defines nothing."""
    parts = (_members_of(one.path, one.sha256).get(one.member.lower(), []) if one.member
             else [_bytes_of(one.path, one.sha256)])
    if len(parts) != 1 or not is_object(parts[0]):
        return ObjectFacts({}, {}, {})
    data, = parts
    if data.startswith(coff_reader.BIG_START):
        sections, start, number = struct.unpack_from("<III", data, 44)
        position, size, is_big = 56, 20, True
    else:
        _, sections, _, start, number, optional, _ = struct.unpack_from("<HHIIIHH", data)
        position, size, is_big = 20 + optional, 18, False
    table = coff_reader.read_symbols(data, start, number, is_big, data[start + number * size:])
    bodies, places, weak = (collections.defaultdict(list), collections.defaultdict(set), {})
    for index, entry in enumerate(table):
        if entry and entry.section > 0:
            places[entry.name].add((entry.section, entry.value))
        elif entry and entry.storage == WEAK_EXTERNAL and entry.extra:
            behind, = struct.unpack_from("<I", data, start + (index + 1) * size)
            weak[entry.name] = table[behind].name
    for section in range(1, sections + 1):
        _, _, _, length, raw, relocated, _, relocations, _, flags = struct.unpack_from(
            "<8sIIIIIIHHI", data, position)
        position += coff_reader.SECTION_HEADER
        inside = coff_reader.symbols_of(table, section)
        if not inside or not flags & (HAS_DATA | NO_BYTES):
            continue
        content = (b"" if flags & NO_BYTES or not raw else
                   coff_reader.cut(data, raw, length, f"{one} section {section}"))
        targets = coff_reader.read_relocations(
            data, relocated, relocations, bool(flags & coff_reader.MANY_RELOCATIONS), table,
            "\0")
        for entry in inside:
            bodies[entry.name].append(Body(
                (length, content, entry.offset), targets, bool(flags & coff_reader.HOLDS_CODE),
                entry.storage == coff_reader.STATIC))
    return ObjectFacts(dict(bodies), dict(places), weak)


def code_bodies(one: Input, symbol: str) -> list[Body]:
    """Return the definitions of a symbol in the code sections of an object."""
    return [body for body in object_facts(one).bodies.get(symbol, []) if body.is_code]


def origin_in_map(origin: str) -> str:
    """Return the origin a log gives, in the form of the map."""
    part = IN_LIBRARY.match(origin)
    return f"{part[1]}:{part[2]}" if part else origin


def same_form(left: Body, right: Body) -> bool:
    """Compare bytes, offset, and the offset and kind of every relocation, not the targets."""
    return left.form == right.form and (
        [(row.offset, row.kind) for row in left.relocations]
        == [(row.offset, row.kind) for row in right.relocations])


# a symbol, the object that defines it, and the link its targets are resolved in
Definition = tuple[str, Input, str]


class Links:
    """What the usable logs, their maps and their inputs say about the body of a claim.

    Made from {log: fold groups}; it holds what it has read. `answer` is ground 2 without its
    stops, `state` says whether a link represents a claim and `shared_places` what holds it.
    """

    def __init__(self, logs: dict[str, list[list[tuple[str, str]]]]) -> None:
        self.logs, self.folder = logs, ICF
        self.index = {name: collections.defaultdict(list) for name in logs}
        for name, groups in logs.items():
            for number, group in enumerate(groups):
                for symbol in {symbol for symbol, _ in group}:
                    self.index[name][symbol].append(number)
        self.placed = collections.defaultdict(lambda: collections.defaultdict(set))
        for build, path in BUILD_MATCH.items():
            with open(path, encoding="utf-8") as handle:
                patterns = json.load(handle)["patterns"]
            for row in patterns:
                if row["status"] in ("unique", "multiple") and row["va"] is not None:
                    address = row["va"] if isinstance(row["va"], int) else int(row["va"], 16)
                    for name in row["names"]:
                        self.placed[name][build].add(address)
        self._known = {}                         # pairs of definitions already compared
        for name in ("link", "own_inputs", "own_definitions", "shown_equal", "state",
                     "weak_targets", "defined_names"):
            setattr(self, name, functools.cache(getattr(self, name)))

    def link(self, name: str) -> Link:
        """Read the inputs and the map of a link."""
        folder = os.path.join(self.folder, name)
        with open(os.path.join(folder, "manifest.json"), encoding="utf-8") as handle:
            rows = json.load(handle)["inputs"][1:]
        inputs = list(dict.fromkeys(Input(row["path"], row["sha256"]) for row in rows))
        by_file, by_symbol, by_place = (collections.defaultdict(list) for _ in range(3))
        for one in inputs:
            by_file[os.path.basename(one.path).lower()].append(one)
        with open(os.path.join(folder, "link.map"), encoding="latin-1") as handle:
            for place, symbol, origin in MAP_PLACE.findall(handle.read()):
                by_symbol[symbol].append((place, origin))
                by_place[place].append((symbol, origin))
        return Link(frozenset(inputs), dict(by_file), dict(by_symbol), dict(by_place))

    def own_inputs(self, build: str) -> frozenset[Input]:
        """Return the inputs of a build's own link; the libraries for the runtime only."""
        return frozenset(one for one in self.link(build).inputs
                         if one.path.lower().endswith(".lib") == (build == RUNTIME))

    def parts_of(self, inputs: Iterable[Input]) -> Iterator[Input]:
        """Yield the objects among the inputs and every member of the libraries."""
        for one in inputs:
            if one.path.lower().endswith(".lib"):
                yield from (one._replace(member=name)
                            for name in _members_of(one.path, one.sha256))
            else:
                yield one

    def own_definitions(self, build: str) -> dict[str, list[Input]]:
        """Return symbol -> the objects of a build that define it in code."""
        found = collections.defaultdict(list)
        for one in self.parts_of(sorted(self.own_inputs(build))):
            for symbol in object_facts(one).bodies:
                if code_bodies(one, symbol):
                    found[symbol].append(one)
        return dict(found)

    def is_file_local(self, symbol: str, build: str) -> bool:
        """Say whether a symbol is local to its object in the claim's build."""
        return any(body.is_local for one in self.own_definitions(build).get(symbol, [])
                   for body in code_bodies(one, symbol))

    def identify(self, origin: str, symbol: str, name: str) -> list[Input]:
        """Return the inputs of a link that an origin of its map can stand for."""
        library, _, member = origin.rpartition(":")
        by_file = self.link(name).by_file
        if library:
            return [one._replace(member=member)
                    for one in by_file.get(f"{library}.lib".lower(), [])
                    if len(_members_of(one.path, one.sha256).get(member.lower(), [])) == 1]
        return by_file.get(origin.lower(), [])

    def is_own(self, found: list[Input], symbol: str, build: str) -> bool:
        """Say whether an origin is one input, the build's own, and defines the symbol."""
        return (len(found) == 1 and found[0]._replace(member="") in self.own_inputs(build)
                and bool(code_bodies(found[0], symbol)))

    def resolve(self, target: str, one: Input, name: str) -> Target:
        """Return what a relocation target of an object is in a link, by the link's map."""
        if target.startswith("\0"):
            return Target(target[2:], one, True)
        rows = {origin for _, origin in self.link(name).by_symbol.get(target, [])}
        found = self.identify(*rows, target, name) if len(rows) == 1 else []
        return Target(target, found[0] if len(found) == 1 else None, False)

    def same_target(self, left: Target, right: Target, links: tuple[str, str],
                    path: frozenset[Any]) -> tuple[bool, bool]:
        """Say whether two targets are shown to be one, and whether a chain came back."""
        if left.is_local != right.is_local or (not left.is_local and left.name != right.name):
            return False, False                  # shows nothing, not that they differ
        if left.source is None or right.source is None:
            return False, False
        if left.source == right.source and left.name == right.name:
            places = object_facts(left.source).places.get(left.name, ())
            return len(places) == 1, False       # one section and offset for both sides
        return self.same_body((left.name, left.source, links[0]),
                              (right.name, right.source, links[1]), path)

    def same_body(self, one: Definition, two: Definition,
                  path: frozenset[Any]) -> tuple[bool, bool]:
        """Compare two definitions through their targets; a pair under test shows nothing."""
        if (one, two) in path:
            return False, True
        if (one, two) in self._known:
            return self._known[one, two], False
        is_same, came_back = False, False
        links, inner = (one[2], two[2]), path | {(one, two)}
        for mine in object_facts(one[1]).bodies.get(one[0], []):
            for theirs in object_facts(two[1]).bodies.get(two[0], []):
                if is_same or not same_form(mine, theirs):
                    continue
                for left, right in zip(mine.relocations, theirs.relocations, strict=True):
                    good, back = self.same_target(
                        self.resolve(left.symbol, one[1], links[0]),
                        self.resolve(right.symbol, two[1], links[1]), links, inner)
                    came_back = came_back or back
                    if not good:
                        break
                else:
                    is_same = True
        if is_same or not came_back:
            self._known[one, two] = is_same
        return is_same, came_back and not is_same

    def shown_equal(self, symbol: str, build: str, kept: Input, name: str) -> bool:
        """Say whether a kept copy is shown equal to a definition of the claim's build."""
        inputs = self.link(name).inputs
        return any(self.same_body(
            (symbol, mine, name if mine._replace(member="") in inputs else build),
            (symbol, kept, name), frozenset())[0]
            for mine in self.own_definitions(build).get(symbol, []))

    def compare_forms(self, symbol: str, build: str, kept: Input) -> str:
        """Return NAME_EQUAL, DIFFERENT or UNEXPLAINED for a copy that is not shown equal."""
        theirs = code_bodies(kept, symbol)
        mine = [body for one in self.own_definitions(build).get(symbol, [])
                for body in code_bodies(one, symbol)]
        if not theirs or not mine:
            return "UNEXPLAINED"
        is_alike = any(same_form(left, right) for left in mine for right in theirs)
        return "NAME_EQUAL" if is_alike else "DIFFERENT"

    def state(self, symbol: str, build: str, name: str) -> tuple[str, str]:
        """Return the state of a claim in a link and the reason where it is not plain."""
        link = self.link(name)
        rows = link.by_symbol.get(symbol, [])
        is_input = self.own_inputs(build) <= link.inputs
        absent = ("UNEXPLAINED" if is_input else "SUBSTITUTED"), "not in the map"
        if self.is_file_local(symbol, build):
            if self.own_rows(symbol, build, name):
                return "OWN", ""
            if not rows:
                return absent
            return (("UNEXPLAINED", "ownership not resolved") if is_input
                    else ("SUBSTITUTED", ""))
        logged = {origin_in_map(origin) for number in self.index[name].get(symbol, ())
                  for one, origin in self.logs[name][number] if one == symbol}
        origins = logged or {origin for _, origin in rows}
        if not origins:
            return absent
        found = [self.identify(origin, symbol, name) for origin in sorted(origins)]
        others = [inputs for inputs in found if not self.is_own(inputs, symbol, build)]
        if not others:
            return "OWN", ""
        if any(len(inputs) != 1 for inputs in others):
            return "UNEXPLAINED", "an origin is not one input"
        if all(self.shown_equal(symbol, build, one, name) for one, in others):
            return "EQUAL", ""
        kinds = {self.compare_forms(symbol, build, one) for one, in others}
        if kinds == {"NAME_EQUAL"}:
            return "NAME_EQUAL", "equality not proved"
        if not logged and not all(code_bodies(one, symbol) for one, in others):
            return "UNEXPLAINED", "no definition in the object named"
        if "UNEXPLAINED" in kinds:
            return "UNEXPLAINED", "the copies cannot be compared"
        return ("DISPLACED" if is_input else "SUBSTITUTED"), ""

    def own_rows(self, symbol: str, build: str, name: str) -> list[tuple[str, str]]:
        """Return the rows of a map that a build's own contribution gives for a symbol."""
        return [row for row in self.link(name).by_symbol.get(symbol, [])
                if self.is_own(self.identify(row[1], symbol, name), symbol, build)]

    def weak_targets(self, name: str) -> dict[str, set[str]]:
        """Return weak external -> its targets, over the inputs of a link."""
        found = collections.defaultdict(set)
        for one in self.parts_of(self.link(name).inputs):
            for alias, target in object_facts(one).weak.items():
                found[alias].add(target)
        return dict(found)

    def defined_names(self, name: str) -> set[str]:
        """Return every name that an input of a link defines."""
        return {symbol for one in self.parts_of(self.link(name).inputs)
                for symbol in object_facts(one).bodies}

    def is_explained(self, name: str, place: str, mine: tuple[str, str],
                     other: tuple[str, str]) -> bool:
        """Say whether two rows (symbol, origin) at one place of a map are explained."""
        if any(other[0] in {symbol for symbol, _ in self.logs[name][number]}
               for number in self.index[name].get(mine[0], ())):
            return True                          # a fold the log names
        for alias, target in ((other, mine), (mine, other)):
            if (target[0] not in self.weak_targets(name).get(alias[0], ())
                    or alias[0] in self.defined_names(name)):
                continue
            rows = [row for row in self.link(name).by_place[place] if row[0] == target[0]]
            found = self.identify(rows[0][1], target[0], name) if len(rows) == 1 else []
            if len(found) == 1 and target[0] in object_facts(found[0]).bodies:
                return True                      # an exact alias
        found = self.identify(mine[1], mine[0], name)
        if len(found) != 1 or self.identify(other[1], other[0], name) != found:
            return False
        places = object_facts(found[0]).places
        return bool(places.get(mine[0], set()) & places.get(other[0], set()))

    def shared_places(self, symbol: str, build: str, name: str) -> list[str]:
        """Return why the places of a claim in a map hold it; a shared place is no finding."""
        link = self.link(name)
        rows = (self.own_rows(symbol, build, name) if self.is_file_local(symbol, build)
                else link.by_symbol.get(symbol, []))
        reasons = set()
        for place, origin in rows:
            others = [row for row in link.by_place[place] if row[0] != symbol]
            if others and len(self.identify(origin, symbol, name)) != 1:
                reasons.add("not resolved")
            for other in others:
                if not self.is_explained(name, place, (symbol, origin), other):
                    reasons.add(f"unexplained shared place (with {other[0]})")
        return sorted(reasons)

    def partner_places(self, other: str, origin: str, name: str) -> tuple[
            set[int], set[int]] | None:
        """Return the game addresses that count for a fold partner, and those not proved.

        None where the origin the log gives is not one input of the link.
        """
        found = self.identify(origin_in_map(origin), other, name)
        if len(found) != 1:
            return None
        shown, unproved = set(), set()
        for build, addresses in self.placed.get(other, {}).items():
            if (self.is_own(found, other, build)
                    or self.shown_equal(other, build, found[0], name)):
                shown |= addresses
            elif self.compare_forms(other, build, found[0]) == "NAME_EQUAL":
                unproved |= addresses
        return shown, unproved

    def judge(self, symbol: str, address: int, names: list[str]) -> tuple[
            str, list[str], list[str], bool]:
        """Return the result, the other symbols and the logs of the hits in these links, and
        whether every fold partner is shown."""
        hits = [(name, number) for name in names
                for number in self.index[name].get(symbol, ())]
        shown, loose = collections.defaultdict(set), collections.defaultdict(set)
        others, is_shown = set(), True
        for name, number in hits:
            for other, origin in self.logs[name][number]:
                if other == symbol:
                    continue
                others.add(other)
                found = self.partner_places(other, origin, name)
                is_shown = is_shown and found is not None
                for places, more in zip((shown, loose), found or (), strict=False):
                    places[other] |= more
        results = []
        for places in (shown, {one: shown[one] | loose[one] for one in others}):
            apart = all(places[one] and address not in places[one] for one in others)
            results.append("NO_FOLD" if not hits else "SAME_SYMBOL" if not others else
                           "GAME_SEPARATE" if apart else "FOLDED")
        return (results[0], sorted(others), sorted({name for name, _ in hits}),
                is_shown and results[0] == results[1])

    def answer(self, label: str, symbol: str, address: int) -> dict[str, Any]:
        """Return ground 2 for a claim, without a stop (HISTORY.md lines 2463-2465).

        HELD is no proof and no negative result: `held` names each link and its reason. A fold
        proof from a link that represents the body stands beside a hold (FOLDED, `held`).
        """
        build = LABEL_BUILD[label]
        states = {name: self.state(symbol, build, name) for name in applicable_logs(build)}
        held = collections.defaultdict(list)
        for name, (state, why) in states.items():
            if state in HOLDING or (name == build and state not in REPRESENTED):
                held[name].append(f"{state}: {why}" if why else state)
            held[name] += self.shared_places(symbol, build, name)
        counted = [name for name, (state, _) in states.items() if state in REPRESENTED]
        result, others, logs, is_shown = self.judge(symbol, address, counted)
        if not is_shown:
            for name in logs:
                held[name].append("partner not shown")
        held = {name: "; ".join(reasons) for name, reasons in held.items() if reasons}
        if held and not (result == "FOLDED" and is_shown):
            result = "HELD"
        apart = {name: state for name, (state, _) in states.items()
                 if state not in REPRESENTED and name not in held}
        uncounted = {name: [[one for one, _ in self.logs[name][number]]
                            for number in self.index[name][symbol]]
                     for name in (*apart, *held) if symbol in self.index[name]
                     and not (result == "FOLDED" and name in logs)}
        says = {} if result in ("FOLDED", "HELD") else {"says": NEGATIVE}
        return {"ground": 2, "result": result, "holds": result == "FOLDED", "others": others,
                "logs": logs, "checked": [name for name in counted if name not in held],
                "not_represented": apart, "held": held, "uncounted": uncounted, **says}


def main() -> None:
    """Judge every committed library name, write the report and print the counts."""
    status, logs = {}, {}
    for d in sorted(glob.glob(os.path.join(ICF, "*", "link.txt"))):
        with open(d, encoding="ascii") as handle:
            t = handle.read()
        lab = os.path.basename(os.path.dirname(d))
        status[lab] = t.strip()
        logs[lab], why = read_log(os.path.dirname(d))
        if why:
            sys.exit(f"build {lab}: its ICF log is not usable ({why}) - "
                     "rerun tools/libicf.ps1")
    links = Links(logs)
    place = {symbol: set().union(*builds.values())
             for symbol, builds in links.placed.items()}
    ctx = S.context()
    formal = S._formal_names(ctx)
    committed = {}
    for p in sorted(glob.glob(os.path.join(S.LEDGER, "library_name_log_*_COMMIT.json"))):
        with open(p, encoding="utf-8") as handle:
            entries = json.load(handle).get("entries", [])
        for e in entries:
            if e.get("result") == "PROMOTED":
                committed[int(e["function_entry"], 16)] = (
                    e.get("proposed_name"), e.get("library"), e.get("symbol"),
                    os.path.basename(p))
    rows, counts = [], {}
    for va, (name, lib, sym, src) in sorted(committed.items()):
        if formal.get(va) != name:
            continue   # quarantined or renamed since
        if lib not in LABEL_BUILD:
            sys.exit(f"{va:#x}: library label {lib} has no ICF build mapping")
        found = links.answer(lib, sym, va)
        res, others = found["result"], found["others"]
        hits = [{"log": lab, "group": [[s, o] for s, o in logs[lab][gi]]}
                for lab in found["logs"] for gi in links.index[lab][sym]]
        elsewhere = {t: sorted(f"{a:#x}" for a in place.get(t, ()) if a != va) for t in others}
        at_same = {t: va in place.get(t, ()) for t in others}
        counts[res] = counts.get(res, 0) + 1
        if res != "NO_FOLD":
            rows.append({"function_entry": f"{va:#x}", "name": name, "library": lib,
                         "symbol": sym, "committed_by": src,
                         "result": res, "other_symbols": others,
                         "other_placed_elsewhere": elsewhere,
                         "other_placed_here": at_same,
                         "logs": found["logs"], "groups": hits, **{
                             key: found[key]
                             for key in ("held", "not_represented", "uncounted")}})
    out = os.path.join(S.LEDGER, f"icf_fold_report_{S.utc_stamp()}.json")
    log_hashes = {}                              # filled below, after the time stamp
    rep = {"artifact_type": "icf_fold_report", "script_name": SCRIPT, "run_mode": "READ_ONLY",
           "program_sha256": S.LOCKED_SHA256, "generated_utc": S.utc_stamp(),
           "icf_builds": status,
           "icf_log_sha256": log_hashes,
           "fold_groups": {lab: len(g) for lab, g in logs.items()}, "counts": counts,
           "no_fold_means": NEGATIVE, "records": rows}
    for lab in status:
        with open(os.path.join(ICF, lab, "icf.log"), "rb") as handle:
            log_hashes[lab] = hashlib.sha256(handle.read()).hexdigest()
    # left open as before: the suites of item 376 catch the report in memory and read it after
    json.dump(rep, open(out, "w", encoding="utf-8"), indent=1)  # noqa: SIM115
    print("fold groups per log:",
          ", ".join(f"{k} {v}" for k, v in sorted(rep["fold_groups"].items())))
    print("committed library names checked:", sum(counts.values()), counts)
    by = {}
    for r in rows:
        by.setdefault((r["result"], r["library"]), 0)
        by[(r["result"], r["library"])] += 1
    for (res, lib), n in sorted(by.items()):
        print(f"  {res:14} {lib:28} {n}")
    print("report:", out)


if __name__ == "__main__":
    main()
