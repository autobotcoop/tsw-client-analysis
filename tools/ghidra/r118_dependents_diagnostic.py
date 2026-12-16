"""READ_ONLY DIAGNOSTIC: the dependents builds of reviewer ruling r118, step (c4).

Purpose: the one read-only script of cast (c101) (HISTORY.md line 1386), as (c140) and (c141)
(line 1424), (c148) (line 1432), (c154)-(c159) (line 1438) and (c162)-(c166) (line 1441) amend
it. It imports the approved builder tools/ghidra/r137_dependents.py unchanged and forms, on the
final function list, the bar list and both approved link files, the approved build (held equal
to the approved dependents record, BD6) and three diagnostic builds: (c3) non-entry transfers
into non-barred bodies followed as entry links, (c12) the fall-throughs between two non-barred
functions taken from the supplementary link files of both sides, and the joint build. The
record is marked diagnostic only with R9 lines 323-333; it is no dependents record and no link
file, and no credited figure is rewritten. Fixture cases: BD of HISTORY.md lines 1386, 1424,
1432, 1438 and 1441 (tools/ghidra/tests/r118_dependents_diagnostic_test.py). The layout of the
supplementary files is the saved statement
C:/TSW_Analysis/next_batch/c4_supplementary_layout_statement_r3.json (opus-derived; with (c174),
(c177), (c180) and (c185) of HISTORY.md lines 1456, 1459, 1466 and 1469 and the population of
(c190), line 1472; the first two statements are kept unchanged). Added by lines 1456 and 1459:
(c172) the record with stopped builds where a supplementary input is not given; (c174) several
owners, one barred; (c175) the function headings with `union_only`; (c177) the dedicated
disagreement entry of r160 with its controls. Added by lines 1466, 1469 and 1472: (c178) the
link value `bytes_not_reconciled` and the sixth heading `bytes_not_reconciled_only`; (c179) the
mark `depends_on_bytes_not_reconciled_span`; (c180) the scope test of a disagreement entry;
(c181), (c187) the tool side's link at the instruction start of an in-scope entry withheld;
(c183) the entries stated in a stopped build; (c185), (c190) the list outside the scope; (c186)
links of value `bytes_not_reconciled` followed in the build over both sides alone; (c191) every
link the approved builder forms stays in every build, and `approved_fall_through_link_records`
per in-scope entry.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library and the approved builder; nothing newer than 3.13.

Inputs (each JSON file with its SHA-256 on the command line; STOP unless the file has it):
    --function-list, --bar-list           the final function list and bar list (paths)
    --tool-links, --ghidra-links          the approved link files
    --dependents                          the approved dependents record
    --freeze-record                       the freeze record (its `scripts` map, BD6)
    --tool-supplement, --ghidra-supplement  a supplementary link file or a conflict report
                                          (either may be left out: (c172))
    --populations                         the populations with a credited figure (BD20)
Output: one new file <out-dir>/r118_dependents_diagnostic_<UTC>.json (never overwritten), with
run_manifest. Exit 0 written; 1 a STOP (nothing written).

Command line:
    tools/.venv/Scripts/python.exe -I tools/ghidra/r118_dependents_diagnostic.py
        --function-list <fl> --bar-list <appendix> --tool-links <file> <sha256>
        --ghidra-links <file> <sha256> --dependents <file> <sha256>
        --freeze-record <file> <sha256> --tool-supplement <file> <sha256>
        --ghidra-supplement <file> <sha256> --populations <file> <sha256>
        [--out-dir C:/TSW_Analysis/descriptions]
"""

import argparse
import collections
import datetime
import hashlib
import importlib.util
import json
import os
import platform
import sys
from collections.abc import Iterable, Mapping, Sequence
from types import ModuleType

GH = os.path.dirname(os.path.abspath(__file__))
ARTIFACT = "r118_dependents_diagnostic"
SUPPLEMENT = "r137_links_supplementary"
CONFLICT = "r137_links_supplementary_conflict"
POPULATIONS = "c4_credited_populations"
MARK = "DIAGNOSTIC_ONLY"
CONFLICT_STATUS = "UNCLASSIFIED_TRANSFER_FALLTHROUGH_CONFLICT"
R9 = (r"C:\TSW_Analysis\SOP"
      r"\Rev1.37_reviewer_step9_return_D1_r116_r117_r118_r119_rulings_20261119.txt")
R9_PIN, R9_LINES = "53773855", (323, 333)
R140 = r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_r140_rulings_20261123.txt"
R140_PIN, R140_LINE = "2e5de709", 65
SIDES = ("tool", "ghidra")
HOLDING = {"tool": "TOOL", "ghidra": "GHIDRA"}
CLASSES = ("NOT_A_CONTROL_TRANSFER", "DIRECT_CALL", "NEAR_INDIRECT_CALL",
           "CONDITIONAL_DIRECT_JUMP", "LOOP_FAMILY_DIRECT_JUMP", "JECXZ_DIRECT_JUMP",
           "DIRECT_JUMP", "NEAR_INDIRECT_JUMP", "NEAR_RET", "NEAR_RET_WITH_CLEANUP", "TRAP",
           "UNCLASSIFIED_CONTROL_TRANSFER")
FALL_KINDS = CLASSES[:6]
UNCLASSIFIED = "UNCLASSIFIED_CONTROL_TRANSFER"
CALL_KINDS = ("DIRECT_CALL", "NEAR_INDIRECT_CALL")
SIDE_VALUES = ("both", "tool_only", "ghidra_only", "one_sided_span", "bytes_not_reconciled")
FUNCTION_VALUES = ("both", "tool_only", "ghidra_only", "bytes_not_reconciled_only", "union_only",
                   "one_sided_span_only")
SIDE_BUILD_LEFT_OUT = ("one_sided_span", "bytes_not_reconciled")
MARK_FIELD = "depends_on_bytes_not_reconciled_span"
WITHHELD = "WITHHELD_DUE_TO_COUNTERPART_FALLTHROUGH_ADDRESS_DISAGREEMENT"
OUTSIDE_LIST = "fallthrough_address_disagreements_outside_c12_scope"
OUTSIDE_STATUS = "OUTSIDE_C12_SCOPE"
OUTSIDE_REASON = "ARCHITECTURAL_TARGET_HAS_NO_NONBARRED_OWNER"
INPUT_STATES = ("supplementary_file", "conflict_report", "not_given")
OPEN_REASONS = ("fallthrough_address_disagreement", "canonical_class_disagreement",
                "unclassified_transfer_stop", "bytes_not_reconciled", "one_sided_span")
CAST_IDS = {"c3": "(c3)", "c12": "(c12)", "joint": "(c3)+(c12)"}
TOP_FIELDS = ("artifact", "side", "mark", "utc", "producer_sha256", "approved_producer_sha256",
              "function_list", "function_list_sha256", "function_list_file_sha256",
              "bar_list_sha256", "decoder", "program_sha256", "approved_links",
              "fall_through_rows_complete", "rows", "rows_serialisation_sha256", "added_rows",
              "fallthrough_links", "body_end_instructions", "approved_fall_rows_unclassified",
              "unclassified_transfer_barred_context")
TOP_FIELDS_SIDE = {"tool": ("oob_file_sha256",),
                   "ghidra": ("fallthrough_address_disagreements", OUTSIDE_LIST)}
LINK_FIELDS = ("function", "instruction", "length", "bytes", "instruction_kind",
               "target_address", "target_function_entry", "target_is_entry", "row_source",
               "status", "open", "architectural_fallthrough_address")
LINK_FIELDS_GHIDRA = ("project_class", "project_fallthrough_status")
DISAGREEMENT_FIELDS = ("status", "source_function", "source_instruction_address",
                       "instruction_bytes", "instruction_length", "canonical_class",
                       "architectural_fallthrough_address",
                       "project_reported_fallthrough_address_or_null", "source_is_barred",
                       "architectural_target_owner_or_owners",
                       "project_reported_target_owner_or_owners", "target_is_entry_or_null",
                       "body_range_validation_result", "function_list_hash", "bar_list_hash",
                       "project_class", "project_fallthrough_status", "open")
OUTSIDE_FIELDS = (*DISAGREEMENT_FIELDS, "scope_status", "scope_exclusion_reason",
                  "architectural_target_owners_barred", "project_reported_target_owners_barred")
WITHHELD_FIELDS = ("function", "instruction", "length", "bytes", "instruction_kind",
                   "architectural_fallthrough_address", "target_function_entry",
                   "target_is_entry", "row_source")
BODY_END_FIELDS = ("function", "instruction", "length", "bytes", "canonical_class",
                   "next_address", "owners")
BODY_END_FIELDS_GHIDRA = ("project_class",)
CONTEXT_FIELDS = ("function", "instruction", "length", "bytes", "canonical_class",
                  "architectural_next_address", "targets", "barred")
CONFLICT_TOP_FIELDS = ("artifact", "side", "mark", "utc", "status", "producer_sha256",
                       "approved_producer_sha256", "function_list", "function_list_sha256",
                       "function_list_file_sha256", "bar_list_sha256", "decoder",
                       "program_sha256", "approved_links", "entries")
CONFLICT_ENTRY_FIELDS = ("source_function", "instruction_address", "instruction_length",
                         "instruction_bytes", "canonical_class", "architectural_next_address",
                         "targets")
POPULATION_TOP_FIELDS = ("artifact", "function_list_sha256", "bar_list_sha256", "populations")
POPULATION_FIELDS = ("name", "credited_figure", "source_file", "source_sha256", "members")
NO_OVERLAP = "NO_OVERLAPPING_ENTRY_IN_OTHER_TABLE"
OVERLAP = "OVERLAPPING_ENTRIES"

LinkKey = tuple[int, int, int, int]
Span = tuple[int, int, int]
Edges = Mapping[str, Iterable[tuple[int, int]]]


class DiagnosticStop(SystemExit):
    """A STOP: the message names the case; nothing is written."""

    def __init__(self, message: str) -> None:
        super().__init__(f"[STOP] r118 diagnostic: {message}")
        self.message = message


def load_approved_builder() -> ModuleType:
    """Import tools/ghidra/r137_dependents.py unchanged (it puts its own folder on the path)."""
    if "r137_dependents" in sys.modules:
        return sys.modules["r137_dependents"]
    path = os.path.join(GH, "r137_dependents.py")
    spec = importlib.util.spec_from_file_location("r137_dependents", path)
    if spec is None or spec.loader is None:
        raise DiagnosticStop(f"the approved builder {path} cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules["r137_dependents"] = module
    spec.loader.exec_module(module)
    return module


DEP = load_approved_builder()


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def lines_sha(lines: Sequence[str]) -> str:
    """The list hash of cast_difference.py: SHA-256 of the lines joined by newlines."""
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def hx(address: int) -> str:
    """An address as 0x text."""
    return f"{address:#x}"


def hex_entry(entry: Mapping) -> dict:
    """A table entry with its addresses as 0x text (lengths stay numbers)."""
    out = {}
    for key, value in entry.items():
        if isinstance(value, bool) or key.endswith("length"):
            out[key] = value
        elif isinstance(value, int):
            out[key] = hx(value)
        elif isinstance(value, list) and all(
                isinstance(v, int) and not isinstance(v, bool) for v in value):
            out[key] = [hx(v) for v in value]
        else:
            out[key] = value
    return out


def load_pinned(name: str, path: str, want_sha256: str) -> dict:
    """Read a JSON input that must have the SHA-256 given."""
    if not os.path.isfile(path):
        raise DiagnosticStop(f"input {name}: {path} does not exist")
    if sha256_file(path) != want_sha256.lower():
        raise DiagnosticStop(f"input {name}: {os.path.basename(path)} does not have the "
                             "SHA-256 given")
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def cut_lines(path: str, pin: str, first: int, last: int) -> dict:
    """The lines first..last of a ruling file pinned by its hash prefix."""
    digest = sha256_file(path)
    if not digest.startswith(pin):
        raise DiagnosticStop(f"{os.path.basename(path)} is {digest[:8]}, not the pinned {pin}")
    with open(path, encoding="utf-8") as handle:
        text = handle.read().split("\n")
    return {"file": os.path.basename(path), "sha256": digest, "lines": f"{first}-{last}",
            "text": text[first - 1:last]}


class Frame:
    """The function list, the bar list and their hashes, as the approved builder reads them."""

    def __init__(self, function_list_path: str, bar_list_path: str) -> None:
        with open(function_list_path, encoding="utf-8") as handle:
            functions = json.load(handle)["functions"]
        project = {int(x["entry"], 16): x for x in functions if not x["external"]}
        self.formal = {e for e, x in project.items() if x.get("source") == "USER_DEFINED"}
        self.body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]]
                     for f, x in project.items() if x.get("body")}
        bar = DEP.r137_bar.load(bar_list_path, function_list_path,
                                dict.fromkeys(self.formal, "USER_DEFINED"))
        self.barred = set(bar.addresses)
        self.bar_sha256 = bar.sha256
        self.content_sha256 = DEP.function_list_sha256(self.body)
        self.file_sha256 = sha256_file(function_list_path)
        self.bodies = DEP.Bodies(self.body)

    def other_owners(self, function: int, address: int) -> list[int]:
        """The functions other than `function` whose body holds `address`, ascending; none
        when the address is in the function's own body."""
        if self.bodies.inbody(function, address):
            return []
        return sorted(self.bodies.owners(address) - {function})

    def group(self, entry: int) -> str:
        """The population of the approved record: named or with_record."""
        return "named" if entry in self.formal else "with_record"


def need_fields(where: str, item: object, fields: Iterable[str]) -> None:
    """STOP unless the item is a mapping that holds exactly the fields named."""
    if not isinstance(item, Mapping) or set(item) != set(fields):
        got = sorted(item) if isinstance(item, Mapping) else type(item).__name__
        raise DiagnosticStop(f"{where}: the fields are not those of the layout statement: {got}")


def check_bindings(data: Mapping, side: str, frame: Frame, approved: Mapping[str, dict]) -> None:
    """BD16, (c157): the file names the given function list, bar list, both approved link
    files, and the decoder and program of its side's approved link file."""
    if data["mark"] != MARK:
        raise DiagnosticStop(f"{side} supplementary input: no mark {MARK}")
    for key, want in (("function_list_sha256", frame.content_sha256),
                      ("function_list_file_sha256", frame.file_sha256),
                      ("bar_list_sha256", frame.bar_sha256)):
        if data[key] != want:
            raise DiagnosticStop(f"{side} supplementary input names another {key}")
    links = data["approved_links"]
    for name in SIDES:
        named = links.get(name) if isinstance(links, Mapping) else None
        if not isinstance(named, Mapping) or named.get("sha256") != approved[name]["sha256"]:
            raise DiagnosticStop(f"{side} supplementary input names another approved {name} "
                                 "link file than the one given (BD16)")
    own = approved[side]["data"]
    if data["decoder"] != own.get("decoder") or data["program_sha256"] != own.get("exe_sha256"):
        raise DiagnosticStop(f"{side} supplementary input names another decoder or program "
                             "than its approved link file")


def check_link_entry(entry: Mapping, side: str, frame: Frame) -> None:
    """(c145), (c158): one fallthrough_links entry against the function list and bar list."""
    extra = LINK_FIELDS_GHIDRA if side == "ghidra" else ()
    need_fields(f"{side} fallthrough_links entry", entry, LINK_FIELDS + extra)
    f, a, n, t = entry["function"], entry["instruction"], entry["length"], entry["target_address"]
    target = entry["target_function_entry"]
    ok = (entry["instruction_kind"] in FALL_KINDS and t == a + n
          and entry["architectural_fallthrough_address"] == t and entry["status"] == "LINK"
          and entry["open"] is False and entry["row_source"] in ("approved", "added")
          and target in frame.other_owners(f, a + n) and entry["target_is_entry"] is (t == target)
          and f not in frame.barred and target not in frame.barred
          and len(entry["bytes"]) == 2 * n)
    if side == "ghidra":
        ok = ok and entry["project_fallthrough_status"] in ("ABSENT", "REPORTED_EQUAL")
    if not ok:
        raise DiagnosticStop(f"{side} fallthrough_links entry at {hx(a)} is not a non-barred "
                             "fall-through link of the layout statement")


def check_body_end_entry(entry: Mapping, side: str, frame: Frame) -> None:
    """(c156), (c162), (c174): one body_end_instructions entry; its owners are the non-barred
    owners alone."""
    extra = BODY_END_FIELDS_GHIDRA if side == "ghidra" else ()
    need_fields(f"{side} body_end_instructions entry", entry, BODY_END_FIELDS + extra)
    f, a, n = entry["function"], entry["instruction"], entry["length"]
    owners = [g for g in frame.other_owners(f, a + n) if g not in frame.barred]
    ok = (entry["canonical_class"] in CLASSES and entry["canonical_class"] != UNCLASSIFIED
          and entry["next_address"] == a + n and entry["owners"] == owners and owners
          and f not in frame.barred and len(entry["bytes"]) == 2 * n)
    if not ok:
        raise DiagnosticStop(f"{side} body_end_instructions entry at {hx(a)} does not hold its "
                             "class, next address and non-barred owners as the layout states")


def check_disagreement_entry(entry: Mapping, frame: Frame, body_end: Mapping) -> bool:
    """(c146), (c174), (c177), (c180): one Ghidra-side disagreement entry with the controls
    (1)-(5) of r160; the scope test of (c180) in control (2), control (5) without a condition;
    returns whether its span stands in the body-end inventory."""
    need_fields("ghidra fallthrough_address_disagreements entry", entry, DISAGREEMENT_FIELDS)
    f, a = entry["source_function"], entry["source_instruction_address"]
    n, arch = entry["instruction_length"], entry["architectural_fallthrough_address"]
    reported = entry["project_reported_fallthrough_address_or_null"]
    if not isinstance(reported, int) or isinstance(reported, bool) or reported == arch:
        raise DiagnosticStop(f"ghidra disagreement entry at {hx(a)}: no reported address, or "
                             "one equal to the architectural one (r160 control 4)")
    arch_owners, reported_owners = frame.other_owners(f, arch), frame.other_owners(f, reported)
    free = [g for g in arch_owners if g not in frame.barred]
    is_entry = [arch == g for g in arch_owners] if arch_owners else None
    span = (f, a, n)
    held = body_end.get(span)
    controls = {
        "1": (frame.bodies.inbody(f, a)
              and entry["architectural_target_owner_or_owners"] == arch_owners
              and entry["project_reported_target_owner_or_owners"] == reported_owners),
        "2": (entry["source_is_barred"] is False and f not in frame.barred and bool(free)),
        "3": entry["canonical_class"] in FALL_KINDS,
        "4": arch == a + n,
        "5": (held is not None and held["bytes"] == entry["instruction_bytes"]
              and held["canonical_class"] == entry["canonical_class"]),
        "form": (entry["status"] == "FALLTHROUGH_ADDRESS_DISAGREEMENT" and entry["open"] is True
                 and entry["project_fallthrough_status"] == "REPORTED_DIFFERENT"
                 and entry["body_range_validation_result"] == "PASS"
                 and entry["target_is_entry_or_null"] == is_entry
                 and entry["function_list_hash"] == frame.content_sha256
                 and entry["bar_list_hash"] == frame.bar_sha256
                 and len(entry["instruction_bytes"]) == 2 * n)}
    failed = [k for k, ok in controls.items() if not ok]
    if failed:
        raise DiagnosticStop(f"ghidra disagreement entry at {hx(a)} fails the controls {failed} "
                             "of r160 (c177), (c180)")
    return held is not None


def check_outside_record(entry: Mapping, frame: Frame) -> None:
    """(c185), (c190): one record of the list outside the scope of (c12). The holder is not
    barred, the architectural address has no non-barred owner other than the holder, the
    reported address differs and has at least one owner other than the holder, barred or not;
    control (5) is not held. STOP otherwise."""
    need_fields(f"ghidra {OUTSIDE_LIST} record", entry, OUTSIDE_FIELDS)
    f, a = entry["source_function"], entry["source_instruction_address"]
    n, arch = entry["instruction_length"], entry["architectural_fallthrough_address"]
    reported = entry["project_reported_fallthrough_address_or_null"]
    where = f"ghidra record outside the scope at {hx(a)}"
    if not isinstance(reported, int) or isinstance(reported, bool) or reported == arch:
        raise DiagnosticStop(f"{where}: no reported address, or one equal to the architectural "
                             "one (c185)")
    if f in frame.barred or entry["source_is_barred"] is not False:
        raise DiagnosticStop(f"{where}: the holder is barred (c185)")
    arch_owners = frame.other_owners(f, arch)
    if any(g not in frame.barred for g in arch_owners):
        raise DiagnosticStop(f"{where}: the architectural address has a non-barred other owner; "
                             "the record is in scope (c185)")
    reported_owners = sorted(frame.bodies.owners(reported) - {f})
    if not reported_owners:
        raise DiagnosticStop(f"{where}: the reported address has no owner other than the holder "
                             "(c190)")
    hashes = {"function_list_hash": frame.content_sha256, "bar_list_hash": frame.bar_sha256}
    ok = (entry["scope_status"] == OUTSIDE_STATUS and entry["open"] is False
          and entry["scope_exclusion_reason"] == OUTSIDE_REASON
          and entry["status"] == "FALLTHROUGH_ADDRESS_DISAGREEMENT"
          and entry["canonical_class"] in FALL_KINDS and arch == a + n
          and frame.bodies.inbody(f, a)
          and entry["project_fallthrough_status"] == "REPORTED_DIFFERENT"
          and entry["body_range_validation_result"] == "PASS"
          and entry["architectural_target_owner_or_owners"] == arch_owners
          and entry["project_reported_target_owner_or_owners"] == reported_owners
          and entry["target_is_entry_or_null"] == ([arch == g for g in arch_owners]
                                                    if arch_owners else None)
          and all(entry[key] == want for key, want in hashes.items())
          and len(entry["instruction_bytes"]) == 2 * n)
    if not ok:
        raise DiagnosticStop(f"{where} is not a record of (c185)")
    for key, owners in (("architectural_target_owners_barred", arch_owners),
                        ("project_reported_target_owners_barred", reported_owners)):
        if entry[key] != [g in frame.barred for g in owners]:
            raise DiagnosticStop(f"{where}: {key} disagrees with the bar list (c185)")


def barred_value(source_barred: bool, target_barred: bool) -> str | None:
    """(c162): which of the two functions is barred, or None."""
    if source_barred and target_barred:
        return "both"
    if source_barred:
        return "source"
    if target_barred:
        return "target"
    return None


def check_context_entry(entry: Mapping, side: str, frame: Frame) -> None:
    """(c162), (c174): one unclassified_transfer_barred_context entry; context only where the
    holder is barred or every owner is barred."""
    need_fields(f"{side} unclassified_transfer_barred_context entry", entry, CONTEXT_FIELDS)
    f, a, n = entry["function"], entry["instruction"], entry["length"]
    owners = frame.other_owners(f, a + n)
    targets = [{"target_function_entry": g, "target_is_entry": a + n == g} for g in owners]
    value = barred_value(f in frame.barred, all(g in frame.barred for g in owners))
    ok = (entry["canonical_class"] == UNCLASSIFIED
          and entry["architectural_next_address"] == a + n and entry["targets"] == targets
          and owners and value is not None and entry["barred"] == value
          and len(entry["bytes"]) == 2 * n)
    if not ok:
        raise DiagnosticStop(f"{side} barred-context entry at {hx(a)} is not one of (c162)")


def row_tuple(row: Sequence) -> tuple:
    """An approved-form row as (function, instruction, length, kind, targets, fall-through)."""
    f, a, n, kind, targets, ff = row
    return (int(f), int(a), int(n), kind, tuple(int(t) for t in targets),
            None if ff is None else int(ff))


def expected_from_rows(data: Mapping, side: str, frame: Frame) -> tuple[dict, dict]:
    """(c148), BD22, (c177), (c180): the link keys and the disagreements the script forms itself
    from `rows` and `added_rows`; a disagreement only where the architectural address has a
    non-barred other owner. Returns ({link key: row_source}, {disagreement span: reported})."""
    links: dict[LinkKey, str] = {}
    disagreements: dict[Span, int] = {}
    approved = {(r[0], r[1]) for r in map(row_tuple, data["rows"])}
    candidates = [(row_tuple(r), "approved") for r in data["rows"]]
    for raw in data["added_rows"]:
        row = row_tuple(raw)
        f, a, n, kind, targets, ff = row
        if targets or kind not in DEP.FALLS or (f, a) in approved or ff not in (None, a + n):
            raise DiagnosticStop(f"{side} added row at {hx(a)} is not a row of (c138) / (c146)")
        candidates.append((row, "added"))
    for (f, a, n, kind, _targets, ff), source in candidates:
        if kind not in DEP.FALLS or f in frame.barred:
            continue
        arch = [g for g in frame.other_owners(f, a + n) if g not in frame.barred]
        if ff is not None and ff != a + n:
            if arch:
                disagreements[(f, a, n)] = ff
            continue
        for g in arch:
            links[(f, a, n, g)] = source
    return links, disagreements


def check_rows_and_lists(data: Mapping, side: str, approved: Mapping[str, dict]) -> None:
    """(c143), (c154): the approved rows byte for byte; the unclassified fall rows."""
    own = approved[side]["data"]
    if side == "tool" and data["oob_file_sha256"] != own.get("oob_file_sha256"):
        raise DiagnosticStop("tool supplementary file names another out-of-body starts file")
    rows_text = json.dumps(own["rows"], separators=(",", ":")).encode("utf-8")
    if data["rows"] != own["rows"] \
            or data["rows_serialisation_sha256"] != hashlib.sha256(rows_text).hexdigest():
        raise DiagnosticStop(f"{side} supplementary rows are not the approved rows byte for byte")
    approved_rows = {row_tuple(r) for r in data["rows"]}
    for raw in data["approved_fall_rows_unclassified"]:
        row = row_tuple(raw)
        if row not in approved_rows or row[3] != "fall":
            raise DiagnosticStop(f"{side} approved_fall_rows_unclassified holds a row that is "
                                 "no approved row of kind fall")


def check_disagreements_against_rows(data: Mapping, expected: Mapping[Span, int],
                                     entries: Sequence[Mapping], table: Mapping) -> list[bool]:
    """(c177), BD22e: every disagreement the approved rows give stands in the list; an entry at
    an instruction with an approved row holds that row's reported address; no link and no added
    row at the instruction of an entry. Returns `has_approved_row` per entry."""
    approved = {(r[0], r[1]): r for r in map(row_tuple, data["rows"])}
    added_at = {(r[0], r[1]) for r in map(row_tuple, data["added_rows"])}
    linked_at = {(k[0], k[1]) for k in table}
    spans = [(e["source_function"], e["source_instruction_address"], e["instruction_length"])
             for e in entries]
    if len(set(spans)) != len(spans):
        raise DiagnosticStop("ghidra: a disagreement entry stands twice (c177)")
    missing = sorted(set(expected) - set(spans))
    if missing:
        raise DiagnosticStop(f"ghidra: a disagreement the approved rows give is not in the list "
                             f"(c177, BD22): {missing[:3]}")
    has_row = []
    for (f, a, n), entry in zip(spans, entries, strict=True):
        if (f, a) in added_at or (f, a) in linked_at:
            raise DiagnosticStop(f"ghidra: a link or an added row at the instruction {hx(a)} of "
                                 "a disagreement entry (c177)")
        row = approved.get((f, a))
        reported = entry["project_reported_fallthrough_address_or_null"]
        if row is not None and (expected.get((f, a, n)) is None or row[5] != reported):
            raise DiagnosticStop(f"ghidra: the disagreement entry at {hx(a)} is not the one its "
                                 "approved row gives (c177, BD22e)")
        has_row.append(row is not None)
    return has_row


def check_table_against_rows(data: Mapping, side: str, frame: Frame, table: Mapping,
                             entries: Sequence[Mapping]) -> list[bool]:
    """BD22 (the table), (c177) (the disagreement list) and the project status of the Ghidra
    side's entries; returns `has_approved_row` per disagreement entry."""
    expected_links, expected_disagreements = expected_from_rows(data, side, frame)
    if set(expected_links) != set(table):
        missing = sorted(set(expected_links) - set(table))[:3]
        extra = sorted(set(table) - set(expected_links))[:3]
        raise DiagnosticStop(f"{side}: the set formed from rows and added_rows differs from the "
                             f"table (BD22): missing {missing}, not given by the rows {extra}")
    has_row = check_disagreements_against_rows(data, expected_disagreements, entries, table)
    for key, entry in table.items():
        if entry["row_source"] != expected_links[key]:
            raise DiagnosticStop(f"{side}: row_source of {hx(key[1])} is not the rows' (BD22)")
    if side == "ghidra":
        rows = data["rows"] + data["added_rows"]
        reported = {(r[0], r[1]): r[5] for r in map(row_tuple, rows)}
        for (f, a, _n, _g), entry in table.items():
            want = "ABSENT" if reported[(f, a)] is None else "REPORTED_EQUAL"
            if entry["project_fallthrough_status"] != want:
                raise DiagnosticStop(f"ghidra: project_fallthrough_status of {hx(a)} is not "
                                     "the row's")
    return has_row


def check_supplement(data: Mapping, side: str, frame: Frame,
                     approved: Mapping[str, dict]) -> dict:
    """Load one side's supplementary link file: layout, bindings, entries, BD22 and BD33."""
    need_fields(f"{side} supplementary file", data, TOP_FIELDS + TOP_FIELDS_SIDE[side])
    if data["artifact"] != SUPPLEMENT or data["side"] != side \
            or data["fall_through_rows_complete"] is not True:
        raise DiagnosticStop(f"{side} supplementary input is not a complete {SUPPLEMENT} of "
                             "its side")
    check_bindings(data, side, frame, approved)
    check_rows_and_lists(data, side, approved)
    for entry in data["fallthrough_links"]:
        check_link_entry(entry, side, frame)
    for entry in data["body_end_instructions"]:
        check_body_end_entry(entry, side, frame)
    for entry in data["unclassified_transfer_barred_context"]:
        check_context_entry(entry, side, frame)
    body_end = {(e["function"], e["instruction"], e["length"]): e
                for e in data["body_end_instructions"]}
    if len(body_end) != len(data["body_end_instructions"]):
        raise DiagnosticStop(f"{side} body_end_instructions holds a span twice")
    disagreement_list = data.get("fallthrough_address_disagreements", [])
    in_inventory = [check_disagreement_entry(e, frame, body_end) for e in disagreement_list]
    outside = data.get(OUTSIDE_LIST, [])
    if not isinstance(outside, list):
        raise DiagnosticStop(f"{side} {OUTSIDE_LIST} is not a list (c185)")
    for record in outside:
        check_outside_record(record, frame)
    table = {(e["function"], e["instruction"], e["length"], e["target_function_entry"]): e
             for e in data["fallthrough_links"]}
    if len(table) != len(data["fallthrough_links"]):
        raise DiagnosticStop(f"{side} fallthrough_links holds an entry twice")
    disagreement_spans = {(e["source_function"], e["source_instruction_address"],
                           e["instruction_length"]) for e in disagreement_list}
    has_row = check_table_against_rows(data, side, frame, table, disagreement_list)
    listed = [{**hex_entry(e), "has_approved_row": row, "in_body_end_inventory": inv}
              for e, row, inv in zip(disagreement_list, has_row, in_inventory, strict=True)]
    from_table: dict[LinkKey, tuple[str, str]] = {}
    for span, e in body_end.items():
        if e["canonical_class"] in FALL_KINDS and span not in disagreement_spans:
            for g in e["owners"]:
                from_table[(*span, g)] = (e["bytes"], e["canonical_class"])
    held = {k: (e["bytes"], e["instruction_kind"]) for k, e in table.items()}
    if from_table != held:
        raise DiagnosticStop(f"{side}: fallthrough_links is not the six kinds of "
                             "body_end_instructions less the disagreement entries (BD33)")
    return {"data": data, "table": table, "body_end": body_end, "disagreements": listed,
            "outside": [hex_entry(e) for e in outside]}


def check_conflict(data: Mapping, side: str, frame: Frame, approved: Mapping[str, dict]) -> dict:
    """(c154), (c162): a conflict report in place of a supplementary file."""
    need_fields(f"{side} conflict report", data, CONFLICT_TOP_FIELDS)
    if data["artifact"] != CONFLICT or data["side"] != side or data["status"] != CONFLICT_STATUS:
        raise DiagnosticStop(f"{side} conflict report is not one of (c154)")
    check_bindings(data, side, frame, approved)
    if not data["entries"]:
        raise DiagnosticStop(f"{side} conflict report holds no entry")
    for entry in data["entries"]:
        need_fields(f"{side} conflict entry", entry, CONFLICT_ENTRY_FIELDS)
    return {"data": data}


def check_populations(data: Mapping, frame: Frame) -> dict[int, list[str]]:
    """BD20: {function: the names of the populations with a credited figure that hold it}."""
    need_fields("populations input", data, POPULATION_TOP_FIELDS)
    if data["artifact"] != POPULATIONS or data["function_list_sha256"] != frame.content_sha256 \
            or data["bar_list_sha256"] != frame.bar_sha256:
        raise DiagnosticStop("the populations input is not of the given function list and "
                             "bar list")
    member_of: dict[int, list[str]] = collections.defaultdict(list)
    for population in data["populations"]:
        need_fields("population", population, POPULATION_FIELDS)
        figure = population["credited_figure"]
        if not isinstance(figure, int) or isinstance(figure, bool):
            raise DiagnosticStop(f"population {population['name']}: credited_figure is not an "
                                 "integer")
        for member in population["members"]:
            member_of[int(member, 16)].append(population["name"])
    return {k: sorted(v) for k, v in member_of.items()}


def transfers_c3(rows: Iterable[Sequence], frame: Frame) -> list[dict]:
    """(c3), (c101): every non-entry direct transfer between two non-barred functions (the
    approved builder's `not_followed`), followed as an entry link to the owner."""
    out = []
    for f, a, _n, kind, targets, _ff in map(row_tuple, rows):
        if kind not in DEP.TRANSFER:
            continue
        for t in targets:
            out.extend({"function": f, "instruction": a, "target_address": t,
                        "target_function": g}
                       for g in sorted(frame.bodies.owners(t) - {f})
                       if t != g and f not in frame.barred and g not in frame.barred)
    return out


def augmented(side_links: Mapping, edges: Iterable[tuple[int, int]]) -> dict:
    """A copy of one side's links of the approved builder with extra entry links."""
    adj = collections.defaultdict(set, {k: set(v) for k, v in side_links["adj"].items()})
    for f, g in edges:
        adj[f].add(g)
    return {"adj": adj, "src": side_links["src"], "out_at_entry": side_links["out_at_entry"]}


def dependent_set(per: Mapping[int, set], barred: set) -> set:
    """The dependent non-barred functions of a per-barred map."""
    return set().union(*per.values()) - barred if per else set()


def one_sided_row(side: str, span: Span, entry: Mapping, other: Mapping) -> dict:
    """(c164), (c165): the row of a span that one side's body_end table holds alone."""
    overlaps = [{"instruction": hx(o["instruction"]), "length": o["length"],
                 "bytes": o["bytes"], "canonical_class": o["canonical_class"]}
                for o in sorted(other.values(), key=lambda x: (x["instruction"], x["length"]))
                if o["function"] == span[0] and o["instruction"] < span[1] + span[2]
                and span[1] < o["instruction"] + o["length"]]
    return {"status": "INSTRUCTION_SPAN_ONE_SIDED", "holding_side": HOLDING[side],
            "source_function": hx(span[0]), "source_instruction_address": hx(span[1]),
            "instruction_bytes": entry["bytes"], "instruction_length": span[2],
            "canonical_class": entry["canonical_class"],
            "architectural_fallthrough_address": hx(entry["next_address"]),
            "target_function": [hx(o) for o in entry["owners"]],
            "target_is_entry": [entry["next_address"] == o for o in entry["owners"]],
            "other_side_instruction_status": "NO_MATCHING_SPAN", "open": True,
            "overlap_refinement": {"statement": OVERLAP if overlaps else NO_OVERLAP,
                                   "entries": overlaps}}


def compare_spans(tool: Mapping, ghidra: Mapping) -> dict:
    """(c157), (c164): every span of the two body_end tables."""
    reconciled, class_dis, bytes_dis, one_sided = 0, [], [], []
    for span in sorted(set(tool) | set(ghidra)):
        t, g = tool.get(span), ghidra.get(span)
        if t is None or g is None:
            side, entry, other = ("tool", t, ghidra) if t is not None else ("ghidra", g, tool)
            one_sided.append(one_sided_row(side, span, entry, other))
            continue
        head = {"function": hx(span[0]), "instruction": hx(span[1]), "length": span[2]}
        if t["bytes"] != g["bytes"]:
            bytes_dis.append({"status": "BYTES_NOT_RECONCILED", **head,
                              "tool_bytes": t["bytes"], "ghidra_bytes": g["bytes"],
                              "tool_class": t["canonical_class"],
                              "ghidra_class": g["canonical_class"], "open": True})
        elif t["canonical_class"] != g["canonical_class"]:
            class_dis.append({"status": "CANONICAL_CLASS_DISAGREEMENT", **head,
                              "bytes": t["bytes"], "tool_class": t["canonical_class"],
                              "ghidra_class": g["canonical_class"],
                              "project_class": g["project_class"], "open": True})
        else:
            reconciled += 1
    by_side_class = {h: dict.fromkeys(CLASSES, 0) for h in HOLDING.values()}
    for row in one_sided:
        by_side_class[row["holding_side"]][row["canonical_class"]] += 1
    spans = {(int(r["source_function"], 16), int(r["source_instruction_address"], 16),
              r["instruction_length"]) for r in one_sided}
    differing = {(int(r["function"], 16), int(r["instruction"], 16), r["length"])
                 for r in bytes_dis}
    return {"reconciled_spans": reconciled, "canonical_class_disagreements": class_dis,
            "bytes_not_reconciled": bytes_dis, "unreconciled_spans": one_sided,
            "unreconciled_spans_by_holding_side_and_class": by_side_class, "one_sided": spans,
            "differing_bytes": differing}


def link_side_values(tables: Mapping[str, Mapping], one_sided: set,
                     differing: set) -> dict[str, dict[LinkKey, str]]:
    """(c148), (c164), (c178): the link value of every followed fall-through link, per side. A
    link is the same on both sides when function, instruction, target address and target are
    equal; a link at a span both tables hold with differing bytes is `bytes_not_reconciled` on
    the side that holds it."""
    keyed = {s: {(k[0], k[1], k[1] + k[2], k[3]): k for k in tables[s]} for s in SIDES}
    values: dict[str, dict[LinkKey, str]] = {s: {} for s in SIDES}
    for side in SIDES:
        other = "ghidra" if side == "tool" else "tool"
        for same, key in keyed[side].items():
            if key[:3] in one_sided:
                values[side][key] = "one_sided_span"
            elif key[:3] in differing:
                values[side][key] = "bytes_not_reconciled"
            elif same in keyed[other]:
                values[side][key] = "both"
            else:
                values[side][key] = f"{side}_only"
    return values


def counts(values: Iterable[str], names: Sequence[str]) -> dict[str, int]:
    """Counts by name, zeros stated; STOP on a name outside the list."""
    out = dict.fromkeys(names, 0)
    for v in values:
        if v not in out:
            raise DiagnosticStop(f"a value {v!r} outside {list(names)}")
        out[v] += 1
    return out


def seven_fields(cast: str, approved_total: int, diagnostic_total: int | None,
                 added: Sequence[str], blocked: bool) -> dict:
    """R9 331, BD7, (c141), (c148): the seven cast-record fields of one build. The credited
    difference is the approved credited figure less the diagnostic one: the entries added as
    barred-dependent (BD1: "difference 2" for two added entries)."""
    softer = blocked or bool(added)
    formed = diagnostic_total is not None
    return {"cast_identifier": cast,
            "raw_figure": {"barred_dependent": approved_total},
            "alternative_cast_figure": {"barred_dependent": diagnostic_total} if formed else {},
            "credited_difference": ({"barred_dependent": diagnostic_total - approved_total}
                                    if formed else {}),
            "direction": "softer" if softer else "none",
            "affected_entry_list_sha256": lines_sha(list(added)),
            "reviewer_disposition_required": softer}


class Builder:
    """The approved links of both sides, and builds with extra entry links per side."""

    def __init__(self, frame: Frame, tool_rows: list, ghidra_rows: list) -> None:
        self.frame = frame
        self.links = {s: DEP.links_of([row_tuple(r) for r in rows], frame.bodies, frame.barred, s)
                      for s, rows in (("tool", tool_rows), ("ghidra", ghidra_rows))}
        approved = DEP.dependents([self.links["tool"], self.links["ghidra"]], frame.barred)
        self.approved = dependent_set(approved, frame.barred)

    def per_barred(self, edges: Edges) -> dict[int, set]:
        """(c179), (c191): {barred function: its dependents} of the approved builder over the
        approved links of both sides, every one of them kept, and the extra entry links."""
        sides = [augmented(self.links[s], edges.get(s, ())) for s in SIDES]
        return DEP.dependents(sides, self.frame.barred)

    def build(self, edges: Edges) -> set:
        """The dependents with the extra entry links of each side."""
        found = dependent_set(self.per_barred(edges), self.frame.barred)
        if not self.approved <= found:
            raise DiagnosticStop("a diagnostic build lost an approved dependent")
        return found


def pick_edges(edges: Mapping[str, Mapping[str, list]], sides: Sequence[str],
               left_out: Sequence[str]) -> dict[str, list]:
    """The entry links of the given sides less those of the link values left out."""
    return {s: [e for v, es in edges[s].items() if v not in left_out for e in es]
            for s in sides}


def side_values_of_added(builder: Builder, edges: Mapping[str, Mapping[str, list]],
                         added: set) -> tuple[dict[int, str], dict[int, bool]]:
    """(c148), (c164), (c173), (c175), (c178), (c179): the heading of every added dependent
    function by the builds that add it, and its mark; edges[side][value] are the entry links
    of that side with that link value. A side build holds that side's links of the values
    `both` and its own `_only` alone."""
    if not added:
        return {}, {}
    tool_alone = builder.build(pick_edges(edges, ["tool"], SIDE_BUILD_LEFT_OUT))
    ghidra_alone = builder.build(pick_edges(edges, ["ghidra"], SIDE_BUILD_LEFT_OUT))
    without_one_sided = builder.build(pick_edges(edges, SIDES, SIDE_BUILD_LEFT_OUT))
    full = builder.per_barred(pick_edges(edges, SIDES, ()))
    less = builder.per_barred(pick_edges(edges, SIDES, ("bytes_not_reconciled",)))
    less_differing = dependent_set(less, builder.frame.barred)
    values, marks = {}, {}
    for x in sorted(added):
        if x in tool_alone and x in ghidra_alone:
            values[x] = "both"
        elif x in tool_alone:
            values[x] = "tool_only"
        elif x in ghidra_alone:
            values[x] = "ghidra_only"
        elif x not in less_differing:
            values[x] = "bytes_not_reconciled_only"
        elif x in without_one_sided:
            values[x] = "union_only"
        else:
            values[x] = "one_sided_span_only"
        marks[x] = values[x] == "bytes_not_reconciled_only" or any(
            x in full[b] and x not in less[b] for b in full)
    return values, marks


def stopped_build(cast: str, approved_total: int, states: Mapping[str, str],
                  conflicts: Mapping[str, list], disagreements: list | None) -> dict:
    """(c154), (c172), (c183), BD32, BD32b, BD32c: a build of (c12) or the joint build not
    formed, for a conflict report or a supplementary input not given; a file not given is no
    open row; the disagreement entries of a loaded Ghidra-side file are stated in full and
    counted under reason (1); no withheld list."""
    stops = sum(1 for entries in conflicts.values() if entries)
    entries = disagreements or []
    by_reason = counts(["unclassified_transfer_stop"] * stops
                       + ["fallthrough_address_disagreement"] * len(entries), OPEN_REASONS)
    causes = sorted({CONFLICT_STATUS if state == "conflict_report"
                     else "SUPPLEMENTARY_INPUT_NOT_GIVEN"
                     for state in states.values() if state != "supplementary_file"})
    build = {"cast_identifier": cast, "formed": False, "status": "STOPPED",
             "stop_causes": causes, "inputs": dict(states),
             "conflict_entries": dict(conflicts), "open": True}
    if disagreements is not None:
        build["fallthrough_address_disagreements"] = disagreements
    return {**build, "open_rows": {"total": sum(by_reason.values()), "by_reason": by_reason},
            "seven_fields": seven_fields(cast, approved_total, None, [], True)}


def withheld_list(withheld: Sequence[Mapping], entries_at: Mapping[int, Mapping]) -> dict:
    """(c181), (c187): the tool side's links withheld at the instruction start of an in-scope
    disagreement entry, with their count and their count by instruction kind, zeros stated."""
    links = []
    for e in withheld:
        entry = entries_at[e["instruction"]]
        links.append({"status": WITHHELD, **hex_entry({k: e[k] for k in WITHHELD_FIELDS}),
                      "ghidra_reported_fallthrough_address":
                          entry["project_reported_fallthrough_address_or_null"],
                      "ghidra_reported_target_owner_or_owners":
                          entry["project_reported_target_owner_or_owners"]})
    return {"count": len(links),
            "by_instruction_kind": counts([e["instruction_kind"] for e in withheld], FALL_KINDS),
            "links": links}


def fallthrough_report(supplements: Mapping[str, dict], tables: Mapping[str, Mapping],
                       comparison: Mapping, values: Mapping[str, Mapping[LinkKey, str]],
                       call_limit: dict, withheld: dict) -> dict:
    """(c148), (c159), (c160), (c164), (c166), (c181): the stated items of a build that follows
    the fall-through links; `tables` holds the followed links of each side."""
    followed = {}
    for s in SIDES:
        entries = list(tables[s].values())
        followed[s] = {
            "total": len(entries),
            "by_instruction_kind": counts([e["instruction_kind"] for e in entries], FALL_KINDS),
            "by_target_is_entry": counts([str(e["target_is_entry"]).lower() for e in entries],
                                         ("true", "false")),
            "by_row_source": counts([e["row_source"] for e in entries], ("approved", "added")),
            "by_side_value": counts(values[s].values(), SIDE_VALUES)}
    absent = [e["instruction_kind"] for e in supplements["ghidra"]["table"].values()
              if e["project_fallthrough_status"] == "ABSENT"]
    links_by_value: dict[str, list] = {v: [] for v in SIDE_VALUES}
    for s in SIDES:
        for key, v in sorted(values[s].items()):
            if v == "both" and s == "ghidra":
                continue
            links_by_value[v].append({"function": hx(key[0]), "instruction": hx(key[1]),
                                      "target_function_entry": hx(key[3]),
                                      "held_by": "both" if v == "both" else s})
    disagreements = supplements["ghidra"]["disagreements"]
    class_rows = comparison["canonical_class_disagreements"]
    reasons = (["fallthrough_address_disagreement"] * len(disagreements)
               + ["canonical_class_disagreement"] * len(class_rows)
               + ["bytes_not_reconciled"] * len(comparison["bytes_not_reconciled"])
               + ["one_sided_span"] * len(comparison["unreconciled_spans"]))
    by_reason = counts(reasons, OPEN_REASONS)
    calls = {s: sum(followed[s]["by_instruction_kind"][k] for k in CALL_KINDS) for s in SIDES}
    return {"followed_fallthrough_links": followed,
            "links_by_side_value": {v: {"count": len(ls), "links": ls}
                                    for v, ls in links_by_value.items()},
            "absent_links_by_instruction_kind": counts(absent, FALL_KINDS),
            "call_derived_limit": {"statement": call_limit,
                                   "direct_call_and_near_indirect_call_links": calls},
            "fallthrough_address_disagreements": disagreements,
            "withheld_links": withheld,
            "disagreements_by_approved_row": {
                "with_approved_row": sum(1 for e in disagreements if e["has_approved_row"]),
                "without_approved_row": sum(1 for e in disagreements
                                            if not e["has_approved_row"])},
            "canonical_class_disagreements": comparison["canonical_class_disagreements"],
            "bytes_not_reconciled": comparison["bytes_not_reconciled"],
            "unreconciled_spans": comparison["unreconciled_spans"],
            "unreconciled_spans_by_holding_side_and_class":
                comparison["unreconciled_spans_by_holding_side_and_class"],
            "open_rows": {"total": sum(by_reason.values()), "by_reason": by_reason}}


def build_edges(name: str, c3_edges: Mapping[str, list],
                ft_edges: Mapping[str, Mapping[str, list]]) -> dict[str, dict[str, list]]:
    """The entry links of one build, per side and link value."""
    edges: dict[str, dict[str, list]] = {s: collections.defaultdict(list) for s in SIDES}
    for s in SIDES:
        if name in ("c3", "joint"):
            edges[s]["both"] += c3_edges[s]
        if name in ("c12", "joint"):
            for v, es in ft_edges[s].items():
                edges[s][v] += es
    return edges


def form_builds(frame: Frame, builder: Builder, transfers: Mapping[str, list],
                supplements: Mapping[str, dict], members: Mapping[int, list[str]],
                call_limit: dict) -> dict:
    """The three diagnostic builds."""
    approved_total = len(builder.approved)
    states = {s: supplements[s]["state"] for s in SIDES}
    conflicts = {s: supplements[s]["data"]["entries"] for s in SIDES
                 if states[s] == "conflict_report"}
    stopped = any(state != "supplementary_file" for state in states.values())
    c3_edges = {s: [(t["function"], t["target_function"]) for t in transfers[s]] for s in SIDES}
    comparison: dict = {}
    values: dict = {}
    tables: dict = {}
    withheld: dict = {}
    ft_edges: dict = {s: {} for s in SIDES}
    if not stopped:
        entries_at = {int(e["source_instruction_address"], 16): e
                      for e in supplements["ghidra"]["disagreements"]}
        tool_table = supplements["tool"]["table"]
        held_back = [e for k, e in tool_table.items() if k[1] in entries_at]
        tables = {"tool": {k: e for k, e in tool_table.items() if k[1] not in entries_at},
                  "ghidra": supplements["ghidra"]["table"]}
        if len(tables["tool"]) + len(held_back) != len(tool_table):
            raise DiagnosticStop("tool: the followed and the withheld links are not the entries "
                                 "of its table (c181)")
        withheld = withheld_list(held_back, entries_at)
        comparison = compare_spans(supplements["tool"]["body_end"],
                                   supplements["ghidra"]["body_end"])
        values = link_side_values(tables, comparison["one_sided"], comparison["differing_bytes"])
        ft_edges = {s: {v: [(k[0], k[3]) for k, val in values[s].items() if val == v]
                        for v in SIDE_VALUES} for s in SIDES}
    ghidra_entries = (supplements["ghidra"]["disagreements"]
                      if states["ghidra"] == "supplementary_file" else None)
    builds: dict = {}
    for name, cast in CAST_IDS.items():
        if name != "c3" and stopped:
            builds[name] = stopped_build(cast, approved_total, states,
                                         {s: conflicts.get(s, []) for s in SIDES},
                                         ghidra_entries)
            continue
        edges = build_edges(name, c3_edges, ft_edges)
        found = builder.build(pick_edges(edges, SIDES, ()))
        added = found - builder.approved
        side_of, marks = side_values_of_added(builder, edges, added)
        added_list = [{"entry": hx(x), "group": frame.group(x), "side": side_of[x],
                       MARK_FIELD: marks[x],
                       "populations_with_credited_figure": members.get(x, [])}
                      for x in sorted(added)]
        build = {"cast_identifier": cast, "formed": True, "status": "FORMED",
                 "added_dependents": added_list,
                 "added_by_group": counts([d["group"] for d in added_list],
                                          ("with_record", "named")),
                 "added_by_side": counts([d["side"] for d in added_list], FUNCTION_VALUES),
                 f"{MARK_FIELD}_count": sum(1 for d in added_list if d[MARK_FIELD]),
                 "changes_credited_figure": any(d["populations_with_credited_figure"]
                                                for d in added_list)}
        if sum(build["added_by_side"].values()) != len(added_list):
            raise DiagnosticStop(f"{cast}: the six headings do not add up to the added "
                                 "dependent functions (c175), (c178)")
        if name in ("c3", "joint"):
            build["followed_transfers"] = {
                s: {"count": len(transfers[s]),
                    "transfers": [{k: hx(v) for k, v in t.items()} for t in transfers[s]]}
                for s in SIDES}
        open_total = 0
        if name in ("c12", "joint"):
            build.update(fallthrough_report(supplements, tables, comparison, values, call_limit,
                                            withheld))
            open_total = build["open_rows"]["total"]
        build["open"] = open_total > 0
        build["seven_fields"] = seven_fields(cast, approved_total, len(found),
                                             [hx(x) for x in sorted(added)], open_total > 0)
        builds[name] = build
    return builds


def hold_hashes(paths: Sequence[str]) -> dict[str, str]:
    """The SHA-256 of each file; STOP when one is missing."""
    out = {}
    for path in paths:
        if not os.path.isfile(path):
            raise DiagnosticStop(f"{path} is missing (BD6)")
        out[path] = sha256_file(path)
    return out


def check_approved_record(record: Mapping, built: Mapping, given: Mapping[str, str]) -> None:
    """BD6, DG3: the approved record is of the given inputs and of this builder, and the build
    formed here equals it entry for entry."""
    if record.get("artifact") != "r137_dependents":
        raise DiagnosticStop("the approved record is not a dependents record (BD6)")
    for key, want in given.items():
        if record.get(key) != want:
            raise DiagnosticStop(f"the approved record names another {key} (BD6)")
    if record.get("script_sha256") != sha256_file(DEP.__file__):
        raise DiagnosticStop("the builder r137_dependents.py is not the one of the approved "
                             "record (BD6)")
    if built["dependents"] != record.get("dependents"):
        raise DiagnosticStop("the approved build formed here differs from the approved "
                             "dependents record (BD6)")


def supplement_statements(supplements: Mapping[str, dict]) -> dict:
    """BD34, BD41: the two lists of each side, with their counts, zeros stated."""
    stated = {}
    for side in SIDES:
        if supplements[side]["state"] != "supplementary_file":
            stated[side] = {"input": supplements[side]["state"]}
            continue
        item = supplements[side]["data"]
        rows = item["approved_fall_rows_unclassified"]
        context = item["unclassified_transfer_barred_context"]
        stated[side] = {"approved_fall_rows_unclassified": {"count": len(rows), "rows": rows},
                        "unclassified_transfer_barred_context": {
                            "count": len(context), "entries": [hex_entry(e) for e in context]}}
    return stated


def form_record(args: argparse.Namespace) -> dict:
    """Every check and the three builds; returns the record without stamp, hash or manifest."""
    pinned = {"tool_links": args.tool_links, "ghidra_links": args.ghidra_links,
              "dependents": args.dependents, "freeze_record": args.freeze_record,
              "populations": args.populations}
    for side in SIDES:
        given = getattr(args, f"{side}_supplement")
        if given is not None:
            pinned[f"{side}_supplement"] = given
    data = {name: load_pinned(name, path, digest) for name, (path, digest) in pinned.items()}
    frame = Frame(args.function_list, args.bar_list)
    scripts = sorted((data["freeze_record"].get("scripts") or {}).items())
    if not scripts:
        raise DiagnosticStop("the freeze record lists no scripts (BD6)")
    watched = [args.function_list, args.bar_list, *(p for p, _ in pinned.values()),
               *(os.path.join(args.scripts_dir, name) for name, _ in scripts)]
    before = hold_hashes(watched)
    approved = {s: {"sha256": pinned[f"{s}_links"][1].lower(), "data": data[f"{s}_links"]}
                for s in SIDES}
    built = DEP.build(args.function_list, args.bar_list, args.tool_links[0], args.ghidra_links[0])
    check_approved_record(data["dependents"], built, {
        "function_list_sha256": frame.content_sha256,
        "function_list_file_sha256": frame.file_sha256, "bar_list_sha256": frame.bar_sha256,
        "tool_links_sha256": approved["tool"]["sha256"],
        "ghidra_links_sha256": approved["ghidra"]["sha256"]})
    supplements: dict[str, dict] = {}
    for side in SIDES:
        item = data.get(f"{side}_supplement")
        if item is None:
            supplements[side] = {"state": "not_given"}
        elif item.get("artifact") == CONFLICT:
            supplements[side] = {**check_conflict(item, side, frame, approved),
                                 "state": "conflict_report"}
        else:
            supplements[side] = {**check_supplement(item, side, frame, approved),
                                 "state": "supplementary_file"}
    members = check_populations(data["populations"], frame)
    builder = Builder(frame, data["tool_links"]["rows"], data["ghidra_links"]["rows"])
    if {hx(x) for x in builder.approved} != {d["entry"] for d in built["dependents"]}:
        raise DiagnosticStop("the approved links do not give the approved build (BD6)")
    approved_ft = collections.Counter((r["source_function"], r["source_instruction"])
                                      for s in SIDES for r in builder.links[s]["ft"])
    for entry in supplements["ghidra"].get("disagreements", []):
        entry["approved_fall_through_link_records"] = approved_ft[
            (entry["source_function"], entry["source_instruction_address"])]
    outside = supplements["ghidra"].get("outside", [])
    transfers = {s: transfers_c3(data[f"{s}_links"]["rows"], frame) for s in SIDES}
    for side in SIDES:
        if len(transfers[side]) != built["non_entry_transfers_not_followed"][side]:
            raise DiagnosticStop(f"{side}: the transfers followed by (c3) are not those the "
                                 "approved record counts as not followed (BD10)")
    call_limit = cut_lines(R140, R140_PIN, R140_LINE, R140_LINE)
    builds = form_builds(frame, builder, transfers, supplements, members, call_limit)
    after = hold_hashes(watched)
    changed = sorted(p for p in watched if before[p] != after[p])
    if changed:
        raise DiagnosticStop(f"files changed during the run (BD6): {changed}")
    inputs = {name: {"file": os.path.basename(path), "sha256": digest.lower()}
              for name, (path, digest) in pinned.items()}
    return {"artifact": ARTIFACT, MARK: cut_lines(R9, R9_PIN, *R9_LINES),
            "inputs": {"function_list": os.path.basename(args.function_list),
                       "function_list_file_sha256": frame.file_sha256,
                       "bar_list": os.path.basename(args.bar_list),
                       "bar_list_file_sha256": frame.bar_sha256, **inputs,
                       "builder_sha256": sha256_file(DEP.__file__)},
            "hashes_held_before_and_after": {"files": len(watched), "equal": True},
            "approved_build": {"equal_to_approved_record": True,
                               "approved_dependency_total": {"counts": built["counts"],
                                                             "total": built["total"]}},
            "supplementary_statements": supplement_statements(supplements),
            OUTSIDE_LIST: {"count": len(outside), "records": outside},
            "builds": builds}


def run_manifest() -> dict:
    """The run manifest of this run (P14.4 of tools/PYTHON_STYLE.md)."""
    return {"python_version": platform.python_version(), "python_minimum": "3.13",
            "execution_environment": "analysis", "version_specific_dependencies": [],
            "script_sha256": sha256_file(os.path.abspath(__file__)), "third_party_packages": {},
            "native_identities": {}, "external_executables": []}


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    """The command line."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--function-list", required=True)
    parser.add_argument("--bar-list", required=True)
    for name in ("--tool-links", "--ghidra-links", "--dependents", "--freeze-record",
                 "--populations"):
        parser.add_argument(name, nargs=2, required=True)
    parser.add_argument("--tool-supplement", nargs=2)
    parser.add_argument("--ghidra-supplement", nargs=2)
    parser.add_argument("--scripts-dir", default=GH)
    parser.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Form and write the record; return the exit code."""
    args = parse_args(argv)
    record = form_record(args)
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    record = {**record, "utc": stamp, "script_sha256": sha256_file(os.path.abspath(__file__)),
              "outputs": [], "run_manifest": run_manifest()}
    path = os.path.join(args.out_dir, f"{ARTIFACT}_{stamp}.json")
    if os.path.exists(path):
        raise DiagnosticStop(f"{path} exists")
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=1)
    for name, build in record["builds"].items():
        fields = build["seven_fields"]
        print(f"{CAST_IDS[name]}: {build['status']}, direction {fields['direction']}, "
              f"difference {fields['credited_difference']}, open {build['open']}")
    print(path, sha256_file(path)[:8])
    return 0


if __name__ == "__main__":
    sys.exit(main())
