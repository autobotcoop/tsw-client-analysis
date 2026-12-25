"""Print one status report for the whole TSW analysis.

Takes the place of census.py for new work; that file stays unchanged.

Runtime:
    Python: >=3.13
    Environments: analysis; --ghidra also starts tools/.venv313
    Compatibility: Does not require Python features newer than 3.13.

The counts describe how far the analysis has come; the report itself says what they are not.
Inputs, a missing one stops the run: the function index and library tags, the name lists, the
COMMIT logs, BEHAVIOR_NOTES.tsv, systems/, protocol/, OPEN_ITEMS.md and the captures.
Writes tools/.census_cache, one file of PassBlobs per capture, made again when the capture is
newer. The gate code (sop_gates.refresh_capture_counts) reads these files: their form must not
change. READ_ONLY otherwise, but for --out and --readme.
  --quick     skip the captures; sections 2 and 5 and the sidecar check then say less
  --ghidra    exact name counts from the Ghidra project; close the Ghidra GUI first
  --readme    put the figures into README.md and the public copy's README (census_readme.py)
  --captures  the capture folder
  --cache     another folder for the PassBlob files
  --out       also write the report to a file
stderr: what was not handled in a capture.
Usage: python -I project_census.py [options]. No SOP evidence.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

sys.path.append(str(Path(__file__).resolve().parent))

import capture_reader
import census_readme
import function_code
import passblob_bodies
import passblob_reader
import rpc_bodies
import rpc_layouts

TOOLS = Path(__file__).resolve().parent
PROJECT = TOOLS.parent
PROTOCOL = PROJECT / "protocol"
CAPTURES = Path(r"D:\Projects\TSW Decomp\work\captures")
SIDECAR = (Path.home() / "scoop" / "persist" / "wireshark" / "Data" / "plugins"
           / "tsw_decoded.lua")
PUBLIC_README = PROJECT.parent / "public_copy" / "tsw-client-analysis" / "README.md"
FUNCOM_CODE = range(0x401000, 0x10A0E20)
RULE = "=" * 72
PREFACE = (
    RULE,
    "A word before the numbers: this project is the work of an amateur reverse engineer who "
    "is learning as they go.",
    "It is a hobby effort, not a professional or finished one. The counts below describe how "
    "far the analysis has",
    "come; they are not a promise of a working client, a server, or any release. Please do "
    "not get your hopes up.",
    "",
    "Named and described functions are not the same thing. A named function has a formal "
    "name: it passed the",
    "project's naming rules (three independent anchors, every review gate, and the "
    "maintainer's explicit approval of",
    "that one name). A described function has a description of what its code does, in our own",
    "words: a behaviour note or a place on a page in systems/. Many functions are both. A",
    "description is not a name and not evidence for one: it says what the code does, not what",
    "its authors called it.",
    RULE)
# A function in several lists counts for the first of them.
NAME_LISTS = (
    ("as_names.tsv", "UI (ActionScript) bindings"), ("net_names.tsv", "networking/data"),
    ("as_impl_names.tsv", "UI implementations"), ("debug_names.tsv", "debug-string names"),
    ("rtti_names.tsv", "RTTI class methods"),
    ("ctor_names.tsv", "constructors/destructors"),
    ("source_names.tsv", "source-file context"))
TEXT_CATEGORIES = (passblob_reader.ITEM, passblob_reader.ABILITY, passblob_reader.FEAT,
                   passblob_reader.QUEST, passblob_reader.TASK, passblob_reader.GOAL,
                   passblob_reader.PLAYFIELD, passblob_reader.LORE)
TABLES = (("stat names", "stat_names.json"),
          ("game-action schemas", "gameaction_schemas.json"),
          ("move task types", "movetask_types.json"),
          ("BCC command classes", "bcc_commands.json"))
LOGIN_STAGES = (
    ("Universe Manager + answer crypto", "Building the answer"),
    ("Territory Manager", "## Territory Manager stage"),
    ("game server", "## Game server stage"), ("chat", "## Chat"),
    ("logout/save", "## Logout"))
PLACEHOLDER = re.compile(
    r"(u\d*|u16|unk\w*|head2?|tail\w*|values|block|[a-d]|b\d|flag\d?|misc\d?|list\d|rest|"
    r"words|(map|list|pairs|items)_[0-9a-f]+|t_\w+|s\d|p\d|pb\d|p8)")
GAME_MESSAGE = re.compile(r"IIR(_[tc])?$")


class Report:
    """The lines of the report, printed as they come."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    def say(self, *lines: str) -> None:
        """Print and keep lines."""
        for line in lines:
            print(line, flush=True)
            self.lines.append(line)


def read_json(path: Path) -> Any:
    """Return the content of a JSON file."""
    return json.loads(path.read_text(encoding="utf-8"))


def percent(part: int, whole: int) -> str:
    """Return a share in words."""
    return f"{100 * part / whole:.1f}%" if whole else "-"


def list_addresses(name: str) -> list[int | str]:
    """Return the first column of a name list."""
    text = (TOOLS / "ghidra" / name).read_text(encoding="utf-8")
    return [line.split("\t", 1)[0] for line in text.splitlines()
            if line.strip() and not line.startswith("#")]


# ---- 1. code naming ------------------------------------------------------------------------
def candidate_kinds() -> dict[int, str]:
    """Return the kind of every candidate name, by address."""
    kinds: dict[int, str] = {}
    for name, kind in NAME_LISTS:
        for address in list_addresses(name):
            kinds.setdefault(int(address, 16), kind)
    return kinds


def code_area(address: int, label: str) -> str:
    """Return whose code a function is, by its library tag or its place."""
    if label.startswith("Funcom"):
        return "Funcom"
    if label and not label.startswith("unknown"):
        return "library"
    return "Funcom" if address in FUNCOM_CODE else "other"


def described_functions(known: set[int]) -> tuple[set[int], set[int]]:
    """Return the functions with a behaviour note and those on the systems pages."""
    notes = (PROJECT / "BEHAVIOR_NOTES.tsv").read_text(encoding="utf-8").splitlines()
    noted = {int(line.split("\t", 1)[0], 16) for line in notes if line.startswith("0x")}
    paged = {int(address, 16) for page in (PROJECT / "systems").glob("*.md")
             for address in re.findall(r"`(0x[0-9a-f]{6,8})`",
                                       page.read_text(encoding="utf-8"))}
    return noted, paged & known


def report_names(report: Report) -> tuple[int, int]:
    """Report section 1; return the numbers of candidates and of stat labels."""
    index = read_json(PROJECT / "decomp_raw" / "decompile-index.json")["functions"]
    states = Counter(entry["status"] for entry in index)
    tags = {int(tag["addr"], 16): tag.get("label") or "unknown"
            for tag in read_json(PROJECT / "library_tags.json")}
    candidates, stat_labels = candidate_kinds(), len(list_addresses("stat_labels.tsv"))
    areas: Counter[str] = Counter()
    automatic: Counter[str] = Counter()
    known = set()
    for entry in index:
        if entry["status"] == "external":
            continue
        address = int(entry["address"], 16)
        known.add(address)
        area = code_area(address, tags.get(address, ""))
        areas[area] += 1
        automatic[area] += (not entry["name"].startswith("FUN_")
                            and address not in candidates)
    kinds = ", ".join(f"{kind} {count:,}"
                      for kind, count in Counter(candidates.values()).most_common())
    report.say(
        "\n1. CODE NAMING",
        f"   functions: {len(index):,} (decompiled {states['written']:,}, failed "
        f"{states['failed']}, external imports {states['external']})",
        "   naming rule: three anchors (Identity, Source, Mechanical), code read, gates "
        "passed, user COMMIT (NAMING.md)",
        "   candidate names in the name lists (NOT applied; SOP statuses in the planner): "
        f"{len(candidates):,}  ({kinds}); stat object labels {stat_labels:,}",
        "   named automatically (library matching, imports, exception handlers): "
        f"{automatic.total():,}",
        *(f"   {area:8s} code: {areas[area]:6,} functions, {automatic[area]:6,} named "
          f"automatically ({percent(automatic[area], areas[area])})"
          for area in ("Funcom", "library", "other") if areas[area]))
    formal = set(function_code.formal_names())
    noted, paged = described_functions(known)
    described = noted | paged
    report.say(
        f"   named functions (formal names in the COMMIT logs): {len(formal):,}",
        f"   described functions: {len(described):,} ({len(noted):,} with a behaviour note, "
        f"{len(paged):,} on the systems pages)",
        f"   named and described: {len(formal & described):,}; named only: "
        f"{len(formal - described):,}; described only: {len(described - formal):,}; "
        f"named or described: {len(formal | described):,}; neither: "
        f"{len(known - formal - described):,}")
    return len(candidates), stat_labels


def ghidra_lines(counts: dict[str, Any]) -> list[str]:
    """Return the lines on the counts of census_ghidra.py."""
    sources = ", ".join(f"{name} {count:,}" for name, count in counts["by_source"].items())
    spaces = sorted(counts["user_namespaces"].items(), key=lambda item: -item[1])[:8]
    return [
        "   formal names (USER_DEFINED in the Ghidra project): "
        f"{counts['by_source'].get('USER_DEFINED', 0):,}",
        f"   Ghidra project: {counts['total']:,} functions by name source: {sources}",
        "   Ghidra project: user-named by top namespace: "
        + ", ".join(f"{name} {count}" for name, count in spaces),
        "   Ghidra project: default-named functions in the Funcom range: "
        f"{counts['funcom_range_default']:,}"]


def report_ghidra(report: Report) -> None:
    """Report the names in the Ghidra project."""
    java = Path.home() / "scoop" / "apps" / "temurin25-jdk" / "current"
    done = subprocess.run(
        [str(TOOLS / ".venv313" / "Scripts" / "python.exe"), "-I",
         str(TOOLS / "ghidra" / "census_ghidra.py")], check=False, capture_output=True,
        text=True, encoding="utf-8", env=os.environ | {"JAVA_HOME": str(java)})
    found = [line for line in done.stdout.splitlines() if line.startswith("{")]
    if found:
        report.say(*ghidra_lines(json.loads(found[0])))
    else:
        report.say("   Ghidra project: query failed (is the Ghidra GUI open?) "
                   f"{done.stderr.strip()[-200:]}")


# ---- 2. and 5. the messages of the captures ------------------------------------------------
class Messages:
    """What the decoders make of every message of the captures."""

    def __init__(self) -> None:
        self.captures: list[tuple[str, Counter[str]]] = []
        self.classes: Counter[str] = Counter()
        self.keys: set[str] = set()
        self.fields: defaultdict[str, set[str]] = defaultdict(set)
        self.calls: Counter[str] = Counter()
        self.methods: defaultdict[str | None, Counter[str]] = defaultdict(Counter)

    def add_capture(self, name: str, capture: Path, cache: Path) -> None:
        """Decode a capture and renew its cache file when the capture is newer."""
        directions, skipped = capture_reader.read_capture(capture)
        blobs = [blob for direction in directions
                 for blob in capture_reader.pass_blobs(direction)]
        if not cache.exists() or cache.stat().st_mtime < capture.stat().st_mtime:
            write_cache(cache, blobs)
        counts: Counter[str] = Counter()
        for blob in blobs:
            if len(blob.arguments) > passblob_bodies.FLAG_PLACE:
                counts[self.add_blob(blob.arguments)] += 1
        self.captures.append((name, counts))
        for direction in directions:
            for call in rpc_bodies.read_calls(direction):
                method, _, result = rpc_bodies.decode_call(call)
                kind = result.partition(" (")[0]
                self.calls[kind] += 1
                self.methods[method][kind] += 1
            if direction.frames and direction.problems:
                print(f"not handled, {name} {direction.name}: "
                      f"{'; '.join(dict.fromkeys(direction.problems))}", file=sys.stderr)
        if skipped:
            print(f"not handled, {name}: {skipped} segments without an IPv4 address",
                  file=sys.stderr)

    def add_blob(self, arguments: bytes) -> str:
        """Decode a PassBlob; return its result in one word."""
        head, fields, result = passblob_bodies.decode_passblob(arguments)
        self.keys.add(passblob_key(arguments))
        self.classes[head["class"]] += 1
        self.fields[head["class"]].update(fields or {})
        return result.split()[0]

    def total(self) -> Counter[str]:
        """Return the results over all captures."""
        return sum((counts for _, counts in self.captures), Counter())


def passblob_key(arguments: bytes) -> str:
    """Return the key of the Wireshark sidecar."""
    sys.path.append(str(TOOLS / "wireshark"))
    from decoded_sidecar import message_key
    return message_key(arguments)


def write_cache(path: Path, blobs: Iterable[capture_reader.PassBlob]) -> None:
    """Write the PassBlobs of a capture in the form the gate code reads."""
    partial = path.with_suffix(".tmp")
    with partial.open("w", encoding="ascii", newline="\r\n") as handle:
        for blob in blobs:
            handle.write(json.dumps({"dir": blob.direction, "frame_index": blob.frame_index,
                                     "args_hex": blob.arguments.hex()}) + "\n")
    partial.replace(path)


def wrapped_classes() -> tuple[set[str], set[str]]:
    """Return the names of all PassBlob classes, and those that are a protobuf message."""
    entries = read_json(PROTOCOL / "passblob_names.json")["names"].values()
    names = {found[0]["name"] for found in entries if found}
    messages = passblob_reader.message_classes()
    return names, {name for name in names if passblob_reader.message_key(name) in messages}


def report_messages(report: Report, messages: Messages | None) -> None:
    """Report section 2; None when the captures were skipped."""
    names, wrapped = wrapped_classes()
    written = set(passblob_bodies.DECODERS)
    report.say(
        "\n2. PROTOCOL DECODING (PassBlob game messages)",
        "   PassBlob message classes known by name: "
        f"{sum(GAME_MESSAGE.search(name) is not None for name in names):,}; with a "
        f"hand-written decoder: {len(written)}; decodable through recovered protobuf "
        f"schemas: {len(wrapped - written)}")
    if messages is None:
        report.say("   (skipped: --quick)")
        return
    for name, counts in messages.captures:
        if total := counts.total():
            report.say(
                f"   {name[:58]:58s} {total:6,} msgs, exact "
                f"{percent(counts['exact'], total):>6}, mismatch {counts['mismatch']}, "
                f"error {counts['error']}, unhandled {counts['unhandled']}")
        else:
            report.say(f"   {name[:58]:58s} no PassBlobs (login-only or no game traffic)")
    counts, calls = messages.total(), messages.calls
    ordered = sorted(messages.methods.items(), key=lambda item: -item[1].total())
    inexact = [f"{name} ({results.total()})" for name, results in ordered
               if results["exact"] < results.total()]
    report.say(
        f"   TOTAL: {counts.total():,} messages, exact {counts['exact']:,} "
        f"({percent(counts['exact'], counts.total())}), mismatches {counts['mismatch']}, "
        f"errors {counts['error']}, unhandled {counts['unhandled']}",
        f"   RPC calls (non-PassBlob): {calls.total():,}, exact {calls['exact']:,} "
        f"({percent(calls['exact'], calls.total())}), mismatch {calls['mismatch']}, "
        f"unhandled {calls['unhandled']}; methods seen {len(messages.methods)}"
        + (f"; not exact: {', '.join(inexact[:6])}" if inexact else ""),
        f"   classes seen in captures: {len(messages.classes)}; decodable classes never "
        f"seen (untested): {len((written | wrapped) - set(messages.classes))}")


def report_fields(report: Report, messages: Messages | None) -> None:
    """Report section 5."""
    report.say("\n5. FIELD MEANING (top-level decoded fields)")
    if messages is None:
        report.say("   (needs decoded captures; run without --quick)")
        return
    unnamed = Counter({name: sum(PLACEHOLDER.fullmatch(field) is not None
                                 for field in fields)
                       for name, fields in messages.fields.items()})
    total = sum(map(len, messages.fields.values()))
    worst = [f"{name} ({count})" for name, count in unnamed.most_common(6) if count]
    report.say(f"   distinct fields: {total}; with placeholder names: {unnamed.total()} "
               f"({percent(unnamed.total(), total)})",
               f"   most placeholders: {', '.join(worst)}")


# ---- 3. and 4. reference data and login ----------------------------------------------------
def method_counts() -> dict[str, tuple[int, int]]:
    """Return the numbers of methods and interfaces by direction."""
    return {direction: (sum(map(len, rpc_layouts.catalog()[side].values())),
                        len(rpc_layouts.catalog()[side]))
            for direction, side in rpc_layouts.SIDES.items()}


def schema_count() -> int:
    """Return the number of protobuf schema files."""
    return len(list((PROTOCOL / "proto").glob("*.proto")))


def report_reference(report: Report) -> None:
    """Report section 3."""
    (calls, proxies), (replies, dispatchers) = method_counts().values()
    texts = "present" if (PROTOCOL / "ldb" / "ldb_en.tsv").exists() else "missing"
    report.say(
        "\n3. REFERENCE DATA",
        f"   RPC catalog: client->server {calls:,} methods in {proxies} interfaces, "
        f"server->client {replies:,} in {dispatchers}",
        f"   protobuf schema files: {schema_count()}",
        *(f"   {label}: {len(read_json(PROTOCOL / name)):,}" for label, name in TABLES),
        f"   game text (LDB) extract: {texts}; categories used by the decoders: "
        f"{len(TEXT_CATEGORIES)}")


def report_login(report: Report) -> None:
    """Report section 4."""
    flow = (PROTOCOL / "LOGIN_FLOW.md").read_text(encoding="utf-8")
    framing = (PROTOCOL / "PROTOCOL.md").exists()
    unknown = re.search(r"## Remaining unknowns(.*?)(\n## |\Z)", flow, re.DOTALL)
    report.say(
        "\n4. LOGIN AND TRANSPORT",
        f"   {'[x]' if framing else '[ ]'} framing/compression (PROTOCOL.md)",
        *(f"   {'[x]' if words in flow else '[ ]'} {stage}"
          for stage, words in LOGIN_STAGES))
    if unknown:
        count = len(re.findall(r"^- ", unknown[1], re.MULTILINE))
        report.say(f"   remaining login unknowns: {count}")


# ---- 6. to 9. ------------------------------------------------------------------------------
def report_sidecar(report: Report, folder: Path, captures: list[Path],
                   messages: Messages | None) -> None:
    """Report section 6."""
    report.say("\n6. CAPTURES AND WIRESHARK",
               f"   capture folder: {folder} ({len(captures)} captures)")
    if not SIDECAR.exists():
        report.say("   decoded-view sidecar: not installed "
                   "(tools/wireshark/decoded_sidecar.py)")
        return
    with SIDECAR.open(encoding="ascii", errors="replace") as handle:
        shown = {found[1] for line in handle
                 if (found := re.match(r'\["(\d+:[0-9a-f]{8}:[0-9a-f]{8})"\]', line))}
    newest = max((path.stat().st_mtime for path in captures), default=0)
    if messages and messages.keys:
        covered = (f"covers {len(messages.keys & shown):,}/{len(messages.keys):,} distinct "
                   "messages in the captures")
    else:
        covered = f"{len(shown):,} entries"
    state = ("OLDER than the newest capture - re-run decoded_sidecar.py"
             if SIDECAR.stat().st_mtime < newest else "up to date")
    report.say(f"   decoded-view sidecar: {covered}; {state}")


def run_git(*arguments: str) -> str:
    """Return what git prints."""
    return subprocess.run(["git", "-C", str(PROJECT), *arguments], check=True,
                          capture_output=True, text=True, encoding="utf-8").stdout.strip()


def report_backups(report: Report) -> None:
    """Report section 7."""
    changed = run_git("status", "--porcelain").splitlines()
    report.say(
        "\n7. REPO AND BACKUPS",
        f"   last commit: {run_git('log', '-1', '--format=%h %ad %s', '--date=short')}",
        f"   commits: {run_git('rev-list', '--count', 'HEAD')}; uncommitted files: "
        f"{len(changed)}")
    for folder in sorted(PROJECT.parent.glob("ghidra_project_backup_*")):
        made = datetime.datetime.fromtimestamp(folder.stat().st_mtime).astimezone()
        report.say(f"   Ghidra backup: {folder.name} ({made:%Y-%m-%d %H:%M})")


def report_open_items(report: Report) -> None:
    """Report section 8: the lines that start with "- " below a heading."""
    report.say("\n8. OPEN ITEMS (OPEN_ITEMS.md)")
    text = (PROJECT / "OPEN_ITEMS.md").read_text(encoding="utf-8")
    below_heading = False
    for line in text.splitlines():
        if line.startswith("## "):
            below_heading = True
            report.say(f"   {line[3:].strip()}:")
        elif line.startswith("- ") and below_heading:
            report.say(f"     - {line[2:].strip()[:110]}")


def report_readme(report: Report, messages: Messages | None, candidates: int,
                  stat_labels: int) -> None:
    """Report section 9: put the figures into the READMEs."""
    report.say("\n9. README")
    blobs = calls = None
    if messages is not None:
        blobs = messages.total()["exact"], messages.total().total()
        calls = messages.calls["exact"], messages.calls.total()
    figures = census_readme.Figures(
        day=f"{datetime.datetime.now().astimezone():%Y-%m-%d}", messages=blobs, calls=calls,
        methods=sum(methods for methods, _ in method_counts().values()),
        schemas=schema_count(), candidates=candidates, stat_labels=stat_labels,
        stat_names=len(read_json(PROTOCOL / "stat_names.json")),
        kinds=census_readme.name_kinds())
    paths = [PROJECT / "README.md"]
    if PUBLIC_README.is_file():
        paths.append(PUBLIC_README)
    report.say(*(f"   README {row}" for row in census_readme.update(paths, figures)))


def read_messages(folder: Path, captures: list[Path], cache: Path) -> Messages:
    """Decode every capture."""
    cache.mkdir(exist_ok=True)
    messages = Messages()
    for capture in captures:
        name = str(capture.relative_to(folder))
        short = re.sub(r"[^A-Za-z0-9]+", "_", name)[:120]
        messages.add_capture(name, capture, cache / f"{short}.jsonl")
    return messages


def main() -> int:
    """Print the report."""
    parser = argparse.ArgumentParser(description="Print the state of the analysis.")
    for name in ("--quick", "--ghidra", "--readme"):
        parser.add_argument(name, action="store_true")
    parser.add_argument("--captures", type=Path, default=CAPTURES, metavar="FOLDER")
    parser.add_argument("--cache", type=Path, default=TOOLS / ".census_cache",
                        metavar="FOLDER")
    parser.add_argument("--out", type=Path, metavar="FILE")
    options = parser.parse_args()
    if not options.captures.is_dir():
        raise SystemExit(f"no folder {options.captures}")
    captures = sorted(options.captures.rglob("*.pcapng"), key=str)
    report = Report()
    now = datetime.datetime.now().astimezone()
    report.say(f"TSW analysis census - {now:%Y-%m-%d %H:%M}", *PREFACE)
    candidates, stat_labels = report_names(report)
    if options.ghidra:
        report_ghidra(report)
    messages = (None if options.quick
                else read_messages(options.captures, captures, options.cache))
    report_messages(report, messages)
    report_reference(report)
    report_login(report)
    report_fields(report, messages)
    report_sidecar(report, options.captures, captures, messages)
    report_backups(report)
    report_open_items(report)
    if options.readme:
        try:
            report_readme(report, messages, candidates, stat_labels)
        except census_readme.RefusedError as reason:
            raise SystemExit(f"[STOP] README not updated: {reason}") from reason
    if options.out:
        options.out.write_text("\n".join(report.lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
