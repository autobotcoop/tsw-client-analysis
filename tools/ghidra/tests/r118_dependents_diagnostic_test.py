"""Fixture test of tools/ghidra/r118_dependents_diagnostic.py, step (c4).

Purpose: the BD cases of HISTORY.md lines 1386 (x), 1424 (vii), 1432 (vi), 1438 (vii) and
1441 (vii), Fable-derived, taken from the expected files under C:/TSW_Analysis/next_batch through
tests/case_lookup.py before any case runs; one opus-derived case LAYOUT (the script's field lists
equal the saved layout statement c4_supplementary_layout_statement.json). Every case runs in a
guard; DECLARED_CASES for the mutant harness (MR5 of line 1424). Fixtures synthetic: function
lists, bar lists, approved link files, the approved dependents record (built by the unchanged
approved builder), supplementary files and conflict reports formed here (opus-derived plumbing).
Cases of HISTORY.md lines 1456 (xi) and 1459 (viii) from expected_cases_line1456.json and
_line1459.json; cases of lines 1466 (x), 1469 (x) and 1472 (vii) from the one file
expected_cases_line1466_1469_1472.json. Superseded, not declared: BD15, BD18, BD18b, BD18d,
BD22b, BD23, BD18e, BD14c, BD14b, BD22c, BD22d. Not fixture cases: BD10, BD10b (the runs). The
fixture producer forms a disagreement entry only where the architectural address has a
non-barred other owner ((c180)) and the list outside the scope of (c185), (c190) in every
Ghidra-side file; the fixtures of BD22e and BD23b moved from M (no owner of the architectural
address) to FE (set-up changes, no expected outcome touched).

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library and the project's scripts; nothing newer than 3.13.

Inputs: the five expected files, the layout statement, the script (or a copy with --script).
Output: unless --no-ledger, one new file
C:/TSW_Analysis/Ledger/r118_dependents_diagnostic_fixture_<UTC>.json with the cases, the hashes
of the expected files, the statement and the script, and run_manifest. Exit 0 when every case is
OK, else 1.

Command line:
    tools/.venv/Scripts/python.exe -I -B tools/ghidra/tests/r118_dependents_diagnostic_test.py
        [--script <copy>] [--no-ledger]
"""

import argparse
import contextlib
import datetime
import glob
import hashlib
import importlib.util
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from types import ModuleType

HERE = os.path.dirname(os.path.abspath(__file__))
GH = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(GH))
PY = os.path.join(REPO, "tools", ".venv", "Scripts", "python.exe")
NB = r"C:\TSW_Analysis\next_batch"
LEDGER = r"C:\TSW_Analysis\Ledger"
STATEMENT = os.path.join(NB, "c4_supplementary_layout_statement_r3.json")
NEW_TABLES = "expected_cases_line1466_1469_1472.json"
EXPECTED = {"T_1386": "expected_cases_line1386.json", "T_1424": "expected_cases_line1424.json",
            "T_1432": "expected_cases_line1432.json", "T_1438": "expected_cases_line1438.json",
            "T_1441": "expected_cases_line1441.json", "T_1456": "expected_cases_line1456.json",
            "T_1459": "expected_cases_line1459.json", "T_1466": NEW_TABLES,
            "T_1469": NEW_TABLES, "T_1472": NEW_TABLES}
IDS = {"T_1386": ["BD1", "BD2", "BD3", "BD4", "BD5", "BD6", "BD7", "BD8", "BD9"],
       "T_1424": ["BD11", "BD13", "BD16"],
       "T_1432": ["BD12b", "BD17", "BD19", "BD20", "BD21", "BD22"],
       "T_1438": ["BD28", "BD29", "BD30", "BD31", "BD32", "BD33", "BD34", "BD35", "BD36"],
       "T_1441": ["BD38", "BD39", "BD40", "BD41", "BD42"],
       "T_1456": ["BD14d", "BD18c", "BD23b", "BD32b", "BD33b", "BD41b"],
       "T_1459": ["BD18f", "BD18g", "BD18h", "BD38b", "BD22e", "BD22f"],
       "T_1466": ["BD18i", "BD35b", "BD35c", "BD35d", "BD35e", "BD14e", "BD14f", "BD14g",
                  "BD22g", "BD22h", "BD32c"],
       "T_1469": ["BD35f", "BD22i", "BD22j", "BD14h"],
       "T_1472": ["BD14i", "BD22k"]}
DECLARED_CASES = ["expected-ids", "LAYOUT", "BD1", "BD2", "BD3", "BD4", "BD5", "BD6", "BD7",
                  "BD8", "BD9", "BD11", "BD12b", "BD13", "BD16", "BD17",
                  "BD19", "BD20", "BD21", "BD22", "BD28", "BD29", "BD30", "BD31", "BD32",
                  "BD33", "BD34", "BD35", "BD36", "BD38", "BD39", "BD40", "BD41", "BD42",
                  "BD14d", "BD18c", "BD18f", "BD18g", "BD18h",
                  "BD22e", "BD22f", "BD23b", "BD32b", "BD33b", "BD38b", "BD41b",
                  "BD18i", "BD35b", "BD35c", "BD35d", "BD35e", "BD14e", "BD14f", "BD14g",
                  "BD22g", "BD22h", "BD32c", "BD35f", "BD22i", "BD22j", "BD14h", "BD14i",
                  "BD22k"]
OUTSIDE = "fallthrough_address_disagreements_outside_c12_scope"
STATUS = "FUNCTION_BOUNDARY_INPUT_DEFECT"
# DG5 of override_diagnostic_fixture_check.py: every tool that takes a dependents record or a
# link file, with the arguments that carry one
DG5_TOOLS = {"r137_dependents.py": ["--tool-links", "--ghidra-links"],
             "r4_gap.py": ["--dependents", "--tool-links"], "r4_m1.py": ["--dependents"],
             "r4_b5.py": ["--dependents"], "r137_sample_adjust.py": ["--dependents"],
             "r4_cost.py": ["--dependents"], "r4_reloc.py": ["--tool-links", "--ghidra-links"]}
NO_DEPENDENTS_INPUT = ("r137_credit.py", "r137_validation.py", "r137_verify_dump.py")
NAME_READERS_ALLOWED = ("r118_dependents_diagnostic.py", "r118_dependents_diagnostic_test.py",
                        "r118_dependents_diagnostic_mutants.py")
FALL = {"NOT_A_CONTROL_TRANSFER": "fall", "NEAR_INDIRECT_CALL": "call"}
TEN_FIELDS = ("holding_side", "source_function", "source_instruction_address",
              "instruction_bytes", "instruction_length", "canonical_class",
              "architectural_fallthrough_address", "target_function", "target_is_entry",
              "other_side_instruction_status")
SEVEN = ("cast_identifier", "raw_figure", "alternative_cast_figure", "credited_difference",
         "direction", "affected_entry_list_sha256", "reviewer_disposition_required")

# the synthetic program (each body 0x100 bytes unless named otherwise)
B = 0x10000          # barred
X = 0x10100          # B's last instruction falls into X's entry
X2 = 0x0FF00         # X2's last instruction falls into B's entry
FE = 0x1FF00         # FE's last instruction (0x1fffb, 5 bytes) ends at G's entry
G = 0x20000          # G has a second chunk 0x30100-0x301ff
FN = 0x30000         # FN's last instruction (0x300fb, 5 bytes) ends in G's chunk (non-entry)
QH = 0x3FF00         # QH's last instruction ends at H's entry
H = 0x40000
K = 0x50000
P = 0x60000          # named (USER_DEFINED)
M = 0x70000
F2 = 0x1FE00         # F2's last instruction (0x1fefb, 5 bytes) ends at FE's entry
BB = 0x30100         # only in the worlds that name it: barred, its body 0x30100-0x3017f lies in
#                      G's second chunk, so FN's next address has the owners G and BB
# only in the worlds that name them (extra bodies, lines 1466-1472):
F3 = 0x3FE00         # F3's last instruction (0x3fefb, 5 bytes) ends at QH's entry
B2 = 0x80000         # a second barred function
G2 = 0x40100         # H's last instruction (0x400fb, 5 bytes) ends at G2's entry
F4 = 0x2FF00         # body 0x2ff00-0x2fff9: 5 bytes at 0x2fff5 end in no body, 11 at FN's entry
END = {FE: 0x1FFFB, FN: 0x300FB, QH: 0x3FFFB, M: 0x700FB, B: 0x100FB, X2: 0x0FFFB,
       F2: 0x1FEFB, F3: 0x3FEFB, H: 0x400FB, F4: 0x2FFF5}


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def hx(address: int) -> str:
    """An address as 0x text."""
    return f"{address:#x}"


def write_json(path: str, data: object) -> str:
    """Write JSON compactly (as the producers do) and return the path."""
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, separators=(",", ":"))
    return path


def read_json(path: str) -> dict:
    """Read a JSON file."""
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def load_module(path: str, name: str) -> ModuleType:
    """Load a script by path."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def bodies() -> dict[int, list[tuple[int, int]]]:
    """The bodies of the synthetic program."""
    out = {e: [(e, e + 0xFF)] for e in (B, X, X2, F2, FE, FN, QH, H, K, P, M)}
    out[G] = [(G, G + 0xFF), (0x30100, 0x301FF)]
    return out


def ins(f: int, cls: str, **more: object) -> dict:
    """A body-end instruction of f (5 bytes at its END address unless given)."""
    out = {"f": f, "a": END[f], "n": 5, "cls": cls}
    out.update(more)
    return out


def call_row(f: int, a: int, target: int, ff: int | None = None) -> list:
    """An approved row of a direct call."""
    return [f, a, 5, "call", [target], ff]


class World:
    """One synthetic program with its inputs; S is the script under test."""

    def __init__(self, root: str, tag: str, script: ModuleType, barred: Sequence[int] = (B,),
                 extra: Mapping[int, list[tuple[int, int]]] | None = None) -> None:
        self.dir = os.path.join(root, tag)
        os.makedirs(self.dir)
        self.S = script
        self.dep = script.DEP
        self.body = {**bodies(), **(extra or {})}
        self.barred = set(barred)
        functions = [{"entry": hx(e), "source": "USER_DEFINED" if e == P else "DEFAULT",
                      "external": False, "body": [[hx(lo), hx(hi)] for lo, hi in rs]}
                     for e, rs in sorted(self.body.items())]
        self.fl = write_json(self.path("function_list.json"), {"functions": functions})
        self.bar = write_json(self.path("bar.json"), {"entries": [
            {"function_entry": hx(b), "input_status": STATUS, "reason": "fixture"}
            for b in sorted(barred)]})
        self.bodies = self.dep.Bodies(self.body)
        self.rows: dict[str, list] = {}
        self.links: dict[str, str] = {}

    def path(self, name: str) -> str:
        """A file of this world."""
        return os.path.join(self.dir, name)

    def other_owners(self, f: int, address: int) -> list[int]:
        """The owners of an address other than f; none inside f's own body."""
        if self.bodies.inbody(f, address):
            return []
        return sorted(self.bodies.owners(address) - {f})

    def approved(self, tool_rows: list, ghidra_rows: list | None = None) -> "World":
        """Write both approved link files, the approved dependents record and the freeze
        record."""
        ghidra = tool_rows if ghidra_rows is None else ghidra_rows
        self.rows = {"tool": tool_rows, "ghidra": ghidra}
        flc = self.dep.function_list_sha256(self.body)
        for side, rows in self.rows.items():
            data = {"artifact": "r137_links", "side": side, "function_list": "function_list.json",
                    "function_list_sha256": flc, "function_list_file_sha256": sha256_file(self.fl),
                    "bar_list_sha256": sha256_file(self.bar), "producer_sha256": "p" * 64,
                    "decoder": f"{side}-fixture", "exe_sha256": "e" * 64,
                    "functions": len(self.body), "rows_count": len(rows), "rows": rows}
            if side == "tool":
                data["oob_file_sha256"] = "o" * 64
            self.links[side] = write_json(self.path(f"links_{side}.json"), data)
        record = self.dep.build(self.fl, self.bar, self.links["tool"], self.links["ghidra"])
        self.record = write_json(self.path("dependents.json"), record)
        self.freeze = write_json(self.path("freeze.json"), {"scripts": {
            "r137_dependents.py": sha256_file(os.path.join(GH, "r137_dependents.py"))}})
        self.populations([])
        return self

    def populations(self, populations: list) -> str:
        """Write the populations input."""
        self.pops = write_json(self.path(f"populations_{len(os.listdir(self.dir))}.json"), {
            "artifact": "c4_credited_populations",
            "function_list_sha256": self.dep.function_list_sha256(self.body),
            "bar_list_sha256": sha256_file(self.bar), "populations": populations})
        return self.pops

    def head(self, side: str) -> dict:
        """The binding fields shared by a supplementary file and a conflict report."""
        return {"side": side, "mark": "DIAGNOSTIC_ONLY", "utc": "20261123T000000Z",
                "producer_sha256": "c" * 64, "approved_producer_sha256": "p" * 64,
                "function_list": "function_list.json",
                "function_list_sha256": self.dep.function_list_sha256(self.body),
                "function_list_file_sha256": sha256_file(self.fl),
                "bar_list_sha256": sha256_file(self.bar), "decoder": f"{side}-fixture",
                "program_sha256": "e" * 64,
                "approved_links": {s: {"file": os.path.basename(p), "sha256": sha256_file(p)}
                                   for s, p in self.links.items()}}

    def supp(self, side: str, instructions: Sequence[dict], **over: object) -> dict:
        """A supplementary link file formed by the casts from the approved rows and the
        body-end instructions given (opus-derived fixture producer)."""
        rows = self.rows[side]
        at = {(r[0], r[1]): r for r in rows}
        added, links, body_end, disagreements, outside = [], [], [], [], []
        for item in instructions:
            f, a, n, cls = item["f"], item["a"], item["n"], item["cls"]
            nxt = a + n
            every = self.other_owners(f, nxt)
            owners = [g for g in every if g not in self.barred]
            row = at.get((f, a))
            ff = row[5] if row is not None else item.get("ff")
            data = item.get("bytes", "90" * n)
            project = item.get("project_class", "fixture (FALL_THROUGH)")
            if owners:
                entry = {"function": f, "instruction": a, "length": n, "bytes": data,
                         "canonical_class": cls, "next_address": nxt, "owners": owners}
                if side == "ghidra":
                    entry["project_class"] = project
                body_end.append(entry)
            if cls not in FALL and cls not in ("DIRECT_CALL", "CONDITIONAL_DIRECT_JUMP",
                                               "LOOP_FAMILY_DIRECT_JUMP", "JECXZ_DIRECT_JUMP"):
                continue
            if side == "ghidra" and ff is not None and ff != nxt:
                if f not in self.barred and owners:
                    disagreements.append(self.disagreement(f, a, n, cls, data, ff, project))
                elif f not in self.barred and self.bodies.owners(ff) - {f}:
                    outside.append(self.outside(f, a, n, cls, data, ff, project))
                continue
            if not owners:
                continue
            if row is None:
                added.append([f, a, n, FALL[cls], [], ff if side == "ghidra" else None])
            for g in owners:
                link = {"function": f, "instruction": a, "length": n, "bytes": data,
                        "instruction_kind": cls, "target_address": nxt,
                        "target_function_entry": g, "target_is_entry": nxt == g,
                        "row_source": "approved" if row is not None else "added",
                        "status": "LINK", "open": False,
                        "architectural_fallthrough_address": nxt}
                if side == "ghidra":
                    link["project_class"] = project
                    status = "ABSENT" if ff is None else "REPORTED_EQUAL"
                    link["project_fallthrough_status"] = status
                links.append(link)
        text = json.dumps(rows, separators=(",", ":")).encode("utf-8")
        out = {"artifact": "r137_links_supplementary", **self.head(side),
               "fall_through_rows_complete": True, "rows": rows,
               "rows_serialisation_sha256": hashlib.sha256(text).hexdigest(),
               "added_rows": added, "fallthrough_links": links, "body_end_instructions": body_end,
               "approved_fall_rows_unclassified": [], "unclassified_transfer_barred_context": []}
        if side == "tool":
            out["oob_file_sha256"] = "o" * 64
        else:
            out["fallthrough_address_disagreements"] = disagreements
            out[OUTSIDE] = outside
        out.update(over)
        return out

    def outside(self, f: int, a: int, n: int, cls: str, data: str, reported: int,
                project: str) -> dict:
        """A record outside the scope of (c12), in the fields of (c185)."""
        arch = a + n
        arch_owners = self.other_owners(f, arch)
        reported_owners = sorted(self.bodies.owners(reported) - {f})
        record = self.disagreement(f, a, n, cls, data, reported, project)
        record.update({"project_reported_target_owner_or_owners": reported_owners,
                       "open": False, "scope_status": "OUTSIDE_C12_SCOPE",
                       "scope_exclusion_reason": "ARCHITECTURAL_TARGET_HAS_NO_NONBARRED_OWNER",
                       "architectural_target_owners_barred":
                           [g in self.barred for g in arch_owners],
                       "project_reported_target_owners_barred":
                           [g in self.barred for g in reported_owners]})
        return record

    def disagreement(self, f: int, a: int, n: int, cls: str, data: str, reported: int,
                     project: str) -> dict:
        """A disagreement entry in the fields of (c177)."""
        arch = a + n
        owners = self.other_owners(f, arch)
        return {"status": "FALLTHROUGH_ADDRESS_DISAGREEMENT", "source_function": f,
                "source_instruction_address": a, "instruction_bytes": data,
                "instruction_length": n, "canonical_class": cls,
                "architectural_fallthrough_address": arch,
                "project_reported_fallthrough_address_or_null": reported,
                "source_is_barred": False, "architectural_target_owner_or_owners": owners,
                "project_reported_target_owner_or_owners": self.other_owners(f, reported),
                "target_is_entry_or_null": [arch == g for g in owners] if owners else None,
                "body_range_validation_result": "PASS",
                "function_list_hash": self.dep.function_list_sha256(self.body),
                "bar_list_hash": sha256_file(self.bar), "project_class": project,
                "project_fallthrough_status": "REPORTED_DIFFERENT", "open": True}

    def conflict(self, side: str, entries: list) -> dict:
        """A conflict report of (c154)."""
        return {"artifact": "r137_links_supplementary_conflict", **self.head(side),
                "status": "UNCLASSIFIED_TRANSFER_FALLTHROUGH_CONFLICT", "entries": entries}

    def run(self, tool: dict | None, ghidra: dict | None, *, record: str | None = None,
            scripts_dir: str | None = None, pops: str | None = None) -> tuple[dict | None, str]:
        """Run the script's main; returns (record or None, the STOP message or '')."""
        out_dir = self.path(f"out_{len(os.listdir(self.dir))}")
        os.makedirs(out_dir)
        argv = ["--function-list", self.fl, "--bar-list", self.bar]
        for name, path in (("--tool-links", self.links["tool"]),
                           ("--ghidra-links", self.links["ghidra"]),
                           ("--dependents", record or self.record),
                           ("--freeze-record", self.freeze), ("--populations", pops or self.pops)):
            argv += [name, path, sha256_file(path)]
        for name, data in (("tool", tool), ("ghidra", ghidra)):
            if data is not None:
                p = write_json(self.path(f"supp_{name}_{len(os.listdir(self.dir))}.json"), data)
                argv += [f"--{name}-supplement", p, sha256_file(p)]
        argv += ["--out-dir", out_dir]
        if scripts_dir:
            argv += ["--scripts-dir", scripts_dir]
        buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer):
                self.S.main(argv)
        except SystemExit as stop:
            return None, str(stop)
        written = glob.glob(os.path.join(out_dir, "r118_dependents_diagnostic_*.json"))
        if len(written) != 1:
            return None, f"{len(written)} records written"
        return read_json(written[0]), ""

    def both(self, instructions: Sequence[dict], **over: object) -> tuple[dict, dict]:
        """The supplementary files of both sides for the same instructions."""
        return self.supp("tool", instructions, **over), self.supp("ghidra", instructions)


def added(record: dict, build: str) -> dict[str, str]:
    """{entry: side value} of the added dependents of a build."""
    return {d["entry"]: d["side"] for d in record["builds"][build]["added_dependents"]}


class Cases:
    """The case runner with the guard of HISTORY.md line 1409 (TG)."""

    def __init__(self) -> None:
        self.rows: list[dict] = []

    def run(self, cid: str, thunk: Callable[[], tuple[bool, str]]) -> None:
        """Run one case; a raised error is a FAIL with its text."""
        try:
            ok, detail = thunk()
        except Exception as error:  # noqa: BLE001
            # the guard of line 1409: any error in a case's set-up is that case's FAIL
            ok, detail = False, f"set-up raised {type(error).__name__}: {error}"
        self.rows.append({"case": cid, "ok": bool(ok), "detail": str(detail)[:600]})
        print("OK  " if ok else "FAIL", cid, str(detail)[:220])


def g_calls_b() -> list:
    """The approved row that makes G dependent."""
    return [call_row(G, G + 0x10, B)]


def case_expected_ids() -> tuple[bool, str]:
    """Every BD id of this test resolves once, live, in its table."""
    sys.path.insert(0, HERE)
    import case_lookup
    found = 0
    for table, ids in IDS.items():
        cases = case_lookup.lookup(case_lookup.load(os.path.join(NB, EXPECTED[table])),
                                   getattr(case_lookup, table), ids)
        found += len(cases)
    want = sum(len(v) for v in IDS.values())
    return found == want, f"{found} of {want} ids resolve in their tables"


def case_layout(S: ModuleType) -> tuple[bool, str]:
    """LAYOUT (opus-derived): the script's field lists are those of the saved statement."""
    st = read_json(STATEMENT)
    sf, cr, po = st["supplementary_link_file"], st["conflict_report"], st["populations_input"]
    checks = {
        "top": set(sf["top_fields"]) == set(S.TOP_FIELDS),
        "top_side": (set(sf["top_fields_tool_only"]) == set(S.TOP_FIELDS_SIDE["tool"])
                     and set(sf["top_fields_ghidra_only"]) == set(S.TOP_FIELDS_SIDE["ghidra"])),
        "link": set(sf["fallthrough_links_entry"]) == set(S.LINK_FIELDS)
        and set(sf["fallthrough_links_entry_ghidra_only"]) == set(S.LINK_FIELDS_GHIDRA),
        "disagreement": set(sf["fallthrough_address_disagreements_entry"])
        == set(S.DISAGREEMENT_FIELDS),
        "outside": set(sf[f"{OUTSIDE}_entry"]) == set(S.OUTSIDE_FIELDS)
        and S.OUTSIDE_LIST == OUTSIDE,
        "body_end": set(sf["body_end_instructions_entry"]) == set(S.BODY_END_FIELDS)
        and set(sf["body_end_instructions_entry_ghidra_only"]) == set(S.BODY_END_FIELDS_GHIDRA),
        "context": set(sf["unclassified_transfer_barred_context_entry"]) == set(S.CONTEXT_FIELDS),
        "conflict": set(cr["top_fields"]) == set(S.CONFLICT_TOP_FIELDS)
        and set(cr["entry"]) == set(S.CONFLICT_ENTRY_FIELDS) and cr["status"] == S.CONFLICT_STATUS
        and cr["artifact"] == S.CONFLICT,
        "populations": set(po["top_fields"]) == set(S.POPULATION_TOP_FIELDS)
        and set(po["population"]) == set(S.POPULATION_FIELDS) and po["artifact"] == S.POPULATIONS,
        "classes": tuple(st["canonical_classes"]) == S.CLASSES
        and tuple(st["fall_through_kinds"]) == S.FALL_KINDS,
        "names": sf["artifact"] == S.SUPPLEMENT and sf["mark"] == S.MARK}
    bad = [k for k, v in checks.items() if not v]
    return not bad, f"statement {sha256_file(STATEMENT)[:8]}; differing: {bad or 'none'}"


def case_bd1(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD1: (c3) adds F and H; difference 2; the transfer listed."""
    w = World(root, "bd1", S).approved([*g_calls_b(),[FN, FN + 0x10, 2, "jump", [G + 0x20], None],
                                                      call_row(H, H + 0x10, FN)])
    rec, stop = w.run(*w.both([]))
    if rec is None:
        return False, stop
    c3 = rec["builds"]["c3"]
    approved = {d["entry"] for d in read_json(w.record)["dependents"]}
    transfers = c3["followed_transfers"]["tool"]["transfers"]
    ok = (approved == {hx(G)} and set(added(rec, "c3")) == {hx(FN), hx(H)}
          and c3["seven_fields"]["credited_difference"] == {"barred_dependent": 2}
          and transfers == [{"function": hx(FN), "instruction": hx(FN + 0x10),
                             "target_address": hx(G + 0x20), "target_function": hx(G)}])
    return ok, f"approved {sorted(approved)}; (c3) adds {sorted(added(rec, 'c3'))}; difference " \
               f"{c3['seven_fields']['credited_difference']}; transfers {transfers}"


def case_bd2(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD2: a non-entry transfer into a body neither barred nor dependent adds nothing."""
    w = World(root, "bd2", S).approved([*g_calls_b(),[FN, FN + 0x10, 2, "jump", [H + 0x20], None]])
    rec, stop = w.run(*w.both([]))
    if rec is None:
        return False, stop
    c3 = rec["builds"]["c3"]
    ok = (not added(rec, "c3") and c3["followed_transfers"]["tool"]["count"] == 1
          and c3["seven_fields"]["direction"] == "none")
    count = c3["followed_transfers"]["tool"]["count"]
    return ok, f"(c3) adds {added(rec, 'c3')}; transfers {count}"


def case_bd3(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD3: a plain last instruction ending at G's entry; (c12) adds F, the approved build not."""
    w = World(root, "bd3", S).approved(g_calls_b())
    rec, stop = w.run(*w.both([ins(FE, "NOT_A_CONTROL_TRANSFER", ff=END[FE] + 5)]))
    if rec is None:
        return False, stop
    approved = {d["entry"] for d in read_json(w.record)["dependents"]}
    ok = hx(FE) not in approved and added(rec, "c12") == {hx(FE): "both"} \
        and hx(FE) in added(rec, "joint")
    return ok, f"approved {sorted(approved)}; (c12) adds {added(rec, 'c12')}"


def case_bd4(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD4: a jump that an override types a call: no fall-through, nothing added."""
    w = World(root, "bd4", S).approved([*g_calls_b(),[FE, END[FE], 5, "jump", [K], None]])
    rec, stop = w.run(*w.both([ins(FE, "DIRECT_JUMP", project_class="jump (UNCONDITIONAL_JUMP)")]))
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    ok = not added(rec, "c12") and c12["followed_fallthrough_links"]["tool"]["total"] == 0 \
        and c12["followed_fallthrough_links"]["ghidra"]["total"] == 0
    total = c12["followed_fallthrough_links"]["tool"]["total"]
    return ok, f"(c12) adds {added(rec, 'c12')}; links {total}"


def case_bd5(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD5: (c3) alone adds G, (c12) alone nothing, the joint build F and G."""
    rows = [call_row(K, K + 0x10, B), [G, G + 0x10, 2, "jump", [K + 0x20], None]]
    w = World(root, "bd5", S).approved(rows)
    rec, stop = w.run(*w.both([ins(FE, "NOT_A_CONTROL_TRANSFER")]))
    if rec is None:
        return False, stop
    got = {b: sorted(added(rec, b)) for b in ("c3", "c12", "joint")}
    ok = got == {"c3": [hx(G)], "c12": [], "joint": sorted([hx(FE), hx(G)])}
    return ok, str(got)


def case_bd6(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD6: the approved build equals the record, else STOP; every watched file unchanged."""
    w = World(root, "bd6", S).approved(g_calls_b())
    files = [w.links["tool"], w.links["ghidra"], w.record, os.path.join(GH, "r137_dependents.py")]
    before = [sha256_file(p) for p in files]
    rec, stop = w.run(*w.both([]))
    after = [sha256_file(p) for p in files]
    good = rec is not None and rec["approved_build"]["equal_to_approved_record"] is True \
        and before == after
    record = read_json(w.record)
    record["dependents"] = [*record["dependents"][1:], {"entry": hx(H), "class": "both",
                                                        "group": "with_record", "barred": [hx(B)]}]
    bad_record = write_json(w.path("dependents_other.json"), record)
    _, stop_record = w.run(*w.both([]), record=bad_record)
    scripts = w.path("scripts")
    os.makedirs(scripts)
    fake = write_json(os.path.join(scripts, "frozen_fixture.py"), {"x": 1})
    w.freeze = write_json(w.path("freeze_fake.json"), {"scripts": {"frozen_fixture.py": "f" * 64}})
    original = S.form_builds

    def changing(*args: object, **kwargs: object) -> dict:
        with open(fake, "a", encoding="utf-8") as handle:
            handle.write(" ")
        return original(*args, **kwargs)
    S.form_builds = changing
    try:
        _, stop_change = w.run(*w.both([]), scripts_dir=scripts)
    finally:
        S.form_builds = original
    ok = good and "BD6" in stop_record and "changed during the run" in stop_change
    return ok, f"good {good} {stop}; other record: {stop_record[:80]}; change: {stop_change[:80]}"


def case_bd7(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD7: the seven fields per build; added above zero softer and required; zero none."""
    w = World(root, "bd7", S).approved([*g_calls_b(),[FN, FN + 0x10, 2, "jump", [G + 0x20], None]])
    rec, stop = w.run(*w.both([]))
    if rec is None:
        return False, stop
    c3, c12 = rec["builds"]["c3"]["seven_fields"], rec["builds"]["c12"]["seven_fields"]
    entries = [hx(FN)]
    ok = (all(set(rec["builds"][b]["seven_fields"]) == set(SEVEN) for b in rec["builds"])
          and c3["direction"] == "softer" and c3["reviewer_disposition_required"] is True
          and c3["affected_entry_list_sha256"] == S.lines_sha(entries)
          and c3["cast_identifier"] == "(c3)" and c12["direction"] == "none"
          and c12["reviewer_disposition_required"] is False)
    required = c3["reviewer_disposition_required"]
    return ok, f"(c3) {c3['direction']} {required}; (c12) {c12['direction']}"


def case_bd8(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD8: every added entry listed, per population and per link side."""
    rows = [*g_calls_b(),[FN, FN + 0x10, 2, "jump", [G + 0x20], None],
                          [P, P + 0x10, 2, "jump", [G + 0x30], None]]
    w = World(root, "bd8", S).approved(rows)
    rec, stop = w.run(*w.both([]))
    if rec is None:
        return False, stop
    c3 = rec["builds"]["c3"]
    listed = {(d["entry"], d["group"], d["side"]) for d in c3["added_dependents"]}
    ok = listed == {(hx(FN), "with_record", "both"), (hx(P), "named", "both")} \
        and c3["added_by_group"] == {"with_record": 1, "named": 1}
    return ok, f"{sorted(listed)}; {c3['added_by_group']}"


def case_bd9(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD9: the record is marked diagnostic only; every consumer refuses it."""
    w = World(root, "bd9", S).approved(g_calls_b())
    rec, stop = w.run(*w.both([]))
    if rec is None:
        return False, stop
    rp = glob.glob(os.path.join(w.dir, "out_*", "r118_dependents_diagnostic_*.json"))[0]
    mark = rec.get("DIAGNOSTIC_ONLY", {})
    marked = (mark.get("lines") == "323-333" and len(mark.get("text", [])) == 11
              and rec["artifact"] == "r118_dependents_diagnostic"
              and "dependents" not in rec and "total" not in rec)
    dummy = write_json(w.path("dummy.json"), {})
    outcomes = {}
    for tool, args in sorted(DG5_TOOLS.items()):
        for arg in args:
            od = w.path(f"dg5_{tool}_{arg.strip('-')}")
            os.makedirs(od)
            dep, dsha = w.record, sha256_file(w.record)
            tl, gl = w.links["tool"], w.links["ghidra"]
            if arg == "--dependents":
                dep, dsha = rp, sha256_file(rp)
            if arg == "--tool-links":
                tl = rp
            if arg == "--ghidra-links":
                gl = rp
            common = ["--function-list", w.fl, "--bar-list", w.bar]
            cmd = {"r137_dependents.py": [*common, "--tool-links", tl, "--ghidra-links", gl,
                                          "--out-dir", od],
                   "r4_gap.py": [*common, "--dependents", dep, "--dependents-sha256", dsha,
                                 "--oob", dummy, "--summary-dump", dummy, "--tool-links", tl,
                                 "--tool-links-sha256", sha256_file(tl), "--out-dir", od],
                   "r4_m1.py": [*common, "--dependents", dep, "--dependents-sha256", dsha,
                                "--summary-dump", dummy, "--out-dir", od],
                   "r4_b5.py": [*common, "--dependents", dep, "--dependents-sha256", dsha,
                                "--oob", dummy, "--summary-dump", dummy, "--verify-dump", dummy,
                                "--inbound", dummy, "--catch", dummy, "--out-dir", od],
                   "r137_sample_adjust.py": [*common, "--dependents", dep, "--dependents-sha256",
                                             dsha, "--sample", dummy, "--population", dummy,
                                             "--out-dir", od],
                   "r4_cost.py": [*common, "--dependents", dep, "--dependents-sha256", dsha,
                                  "--oob-starts", dummy, "--out-dir", od],
                   "r4_reloc.py": [*common, "--tool-links", tl, "--ghidra-links", gl, "--catch",
                                   dummy, "--out-dir", od]}[tool]
            outcomes[f"{tool} {arg}"] = refused([PY, "-I", "-B", os.path.join(GH, tool), *cmd], od)
    od = w.path("cast_difference_out")
    os.makedirs(od)
    outcomes["cast_difference.py --dependents"] = refused(
        [PY, "-I", "-B", os.path.join(GH, "cast_difference.py"), "--dependents", rp,
         sha256_file(rp), "--run", "9", "--out-dir", od], od)
    runs_ok = all(o["exit"] != 0 and o["stop"] and not o["files"] for o in outcomes.values())
    no_input = {}
    for name in NO_DEPENDENTS_INPUT:
        with open(os.path.join(GH, name), encoding="utf-8") as handle:
            src = handle.read()
        no_input[name] = "dependents" not in src
    readers = []
    for p in glob.glob(os.path.join(REPO, "tools", "**", "*.py"), recursive=True):
        b = os.path.basename(p)
        if b in NAME_READERS_ALLOWED or b.startswith("_mut_") or ".venv" in p:
            continue
        with open(p, encoding="utf-8", errors="replace") as handle:
            if "r118_dependents_diagnostic" in handle.read():
                readers.append(os.path.relpath(p, REPO))
    ok = marked and runs_ok and all(no_input.values()) and not readers
    bad = {k: v for k, v in outcomes.items() if not (v["exit"] and v["stop"] and not v["files"])}
    return ok, f"marked {marked}; refused by all {runs_ok} {bad or ''}; no input {no_input}; " \
               f"readers {readers}"


def refused(cmd: list[str], out_dir: str) -> dict:
    """Run a consumer; its exit code, its [STOP] line and the files it wrote."""
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600, cwd=REPO,
                            check=False)
    lines = (result.stdout + result.stderr).strip().splitlines()
    return {"exit": result.returncode, "stop": next((x for x in lines if "[STOP]" in x), None),
            "files": os.listdir(out_dir)}


def case_bd11(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD11: a plain last instruction ending at a non-entry address of G; (c12) adds F."""
    w = World(root, "bd11", S).approved(g_calls_b())
    rec, stop = w.run(*w.both([ins(FN, "NOT_A_CONTROL_TRANSFER")]))
    if rec is None:
        return False, stop
    entry = rec["builds"]["c12"]["followed_fallthrough_links"]["tool"]["by_target_is_entry"]
    return added(rec, "c12") == {hx(FN): "both"} and entry == {"true": 0, "false": 1}, \
        f"(c12) adds {added(rec, 'c12')}; {entry}"


def case_bd12b(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD12b: a direct call (approved row) ending at G's entry; DIRECT_CALL, approved."""
    w = World(root, "bd12b", S).approved([*g_calls_b(),call_row(FE, END[FE], K, END[FE] + 5)])
    tool = w.supp("tool", [ins(FE, "DIRECT_CALL")])
    rec, stop = w.run(tool, w.supp("ghidra", [ins(FE, "DIRECT_CALL")]))
    if rec is None:
        return False, stop
    f = rec["builds"]["c12"]["followed_fallthrough_links"]["tool"]
    ok = added(rec, "c12") == {hx(FE): "both"} and f["by_instruction_kind"]["DIRECT_CALL"] == 1 \
        and f["by_row_source"] == {"approved": 1, "added": 0}
    return ok, f"(c12) adds {added(rec, 'c12')}; {f['by_instruction_kind']}; {f['by_row_source']}"


def case_bd13(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD13: an indirect call (added row) at the end; (c12) adds F."""
    w = World(root, "bd13", S).approved(g_calls_b())
    rec, stop = w.run(*w.both([ins(FE, "NEAR_INDIRECT_CALL")]))
    if rec is None:
        return False, stop
    f = rec["builds"]["c12"]["followed_fallthrough_links"]["ghidra"]
    return added(rec, "c12") == {hx(FE): "both"} and f["by_row_source"]["added"] == 1, \
        f"(c12) adds {added(rec, 'c12')}; {f['by_instruction_kind']}"


def case_bd14b(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD14b: a reported address in G's body that differs: not added; listed; softer."""
    tool_rows = [*g_calls_b(),call_row(M, END[M], K)]
    ghidra_rows = [*g_calls_b(),call_row(M, END[M], K, G + 0x10)]
    w = World(root, "bd14b", S).approved(tool_rows, ghidra_rows)
    rec, stop = w.run(w.supp("tool", [ins(M, "DIRECT_CALL")]),
                      w.supp("ghidra", [ins(M, "DIRECT_CALL")]))
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    dis = c12["fallthrough_address_disagreements"]
    ok = (not added(rec, "c12") and len(dis) == 1
          and dis[0]["project_reported_target_owner_or_owners"] == [hx(G)]
          and c12["seven_fields"]["direction"] == "softer"
          and c12["seven_fields"]["reviewer_disposition_required"] is True)
    direction = c12["seven_fields"]["direction"]
    return ok, f"(c12) adds {added(rec, 'c12')}; disagreements {len(dis)}; {direction}"


def case_bd14c(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD14c: the architectural address in G's body, the tool holds the link: tool_only."""
    tool_rows = [*g_calls_b(),call_row(FE, END[FE], K)]
    ghidra_rows = [*g_calls_b(),call_row(FE, END[FE], K, K + 0x10)]
    w = World(root, "bd14c", S).approved(tool_rows, ghidra_rows)
    rec, stop = w.run(w.supp("tool", [ins(FE, "DIRECT_CALL")]),
                      w.supp("ghidra", [ins(FE, "DIRECT_CALL")]))
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    ok = (added(rec, "c12") == {hx(FE): "tool_only"}
          and c12["links_by_side_value"]["tool_only"]["count"] == 1
          and len(c12["fallthrough_address_disagreements"]) == 1 and c12["open"] is True)
    return ok, f"(c12) adds {added(rec, 'c12')}; open {c12['open']}"


def case_bd16(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD16: a supplementary file naming another approved link file -> STOP."""
    w = World(root, "bd16", S).approved(g_calls_b())
    tool = w.supp("tool", [])
    other = {"file": "x", "sha256": "0" * 64}
    tool["approved_links"] = {**tool["approved_links"], "ghidra": other}
    rec, stop = w.run(tool, w.supp("ghidra", []))
    return rec is None and "BD16" in stop, stop[:120]


def case_bd17(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD17: approved_dependency_total from the approved build, not a diagnostic count."""
    w = World(root, "bd17", S).approved(g_calls_b())
    rec, stop = w.run(*w.both([ins(FE, "NOT_A_CONTROL_TRANSFER")]))
    if rec is None:
        return False, stop
    record = read_json(w.record)
    total = rec["approved_build"]["approved_dependency_total"]
    diag = rec["builds"]["c12"]["seven_fields"]["alternative_cast_figure"]["barred_dependent"]
    ok = total == {"counts": record["counts"], "total": record["total"]} and total["total"] != diag
    return ok, f"approved {total['total']}; diagnostic {diag}"


def side_world(root: str, tag: str, S: ModuleType) -> tuple[World, dict, dict]:
    """The fixture of BD18: one link in both files, one in each file alone."""
    rows = [*g_calls_b(), call_row(H, H + 0x10, B)]
    w = World(root, tag, S).approved(rows)
    tool = w.supp("tool", [ins(FE, "NOT_A_CONTROL_TRANSFER"), ins(FN, "NOT_A_CONTROL_TRANSFER"),
                           ins(QH, "TRAP")])
    ghidra = w.supp("ghidra", [ins(FE, "NOT_A_CONTROL_TRANSFER"), ins(FN, "NEAR_INDIRECT_JUMP"),
                               ins(QH, "NOT_A_CONTROL_TRANSFER")])
    return w, tool, ghidra


def case_bd18(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD18: both / tool_only / ghidra_only for links and added functions; counts add up."""
    w, tool, ghidra = side_world(root, "bd18", S)
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    links = {v: c12["links_by_side_value"][v]["count"]
             for v in ("both", "tool_only", "ghidra_only")}
    want = {hx(FE): "both", hx(FN): "tool_only", hx(QH): "ghidra_only"}
    total_links = sum(c12["links_by_side_value"][v]["count"] for v in c12["links_by_side_value"])
    ok = (added(rec, "c12") == want and links == {"both": 1, "tool_only": 1, "ghidra_only": 1}
          and sum(links.values()) == total_links == 3
          and sum(c12["added_by_side"].values()) == len(c12["added_dependents"]) == 3)
    return ok, f"links {links}; functions {added(rec, 'c12')}"


def case_bd19(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD19: per side by instruction_kind (six), target_is_entry, row_source; each adds up."""
    w = World(root, "bd19", S).approved([*g_calls_b(),call_row(FE, END[FE], K, END[FE] + 5)])
    instructions = [ins(FE, "DIRECT_CALL"), ins(FN, "NOT_A_CONTROL_TRANSFER")]
    rec, stop = w.run(*w.both(instructions))
    if rec is None:
        return False, stop
    ok = True
    for side in ("tool", "ghidra"):
        f = rec["builds"]["c12"]["followed_fallthrough_links"][side]
        kinds = f["by_instruction_kind"]
        ok = ok and (set(kinds) == set(S.FALL_KINDS) and kinds["DIRECT_CALL"] == 1
                     and kinds["NOT_A_CONTROL_TRANSFER"] == 1
                     and f["by_target_is_entry"] == {"true": 1, "false": 1}
                     and f["by_row_source"] == {"approved": 1, "added": 1}
                     and sum(kinds.values()) == sum(f["by_target_is_entry"].values())
                     == sum(f["by_row_source"].values()) == f["total"] == 2)
    return ok, str(rec["builds"]["c12"]["followed_fallthrough_links"]["tool"])


def case_bd20(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD20: a member of a population with a credited figure; changes_credited_figure."""
    w = World(root, "bd20", S).approved([*g_calls_b(),[FN, FN + 0x10, 2, "jump", [G + 0x20], None],
                                                       call_row(H, H + 0x10, FN)])
    pops = w.populations([{"name": "popA", "credited_figure": 7, "source_file": "x.json",
                           "source_sha256": "a" * 64, "members": [hx(FN)]}])
    pops_sha = sha256_file(pops)
    rec, stop = w.run(*w.both([]), pops=pops)
    if rec is None:
        return False, stop
    c3 = rec["builds"]["c3"]
    members = {d["entry"]: d["populations_with_credited_figure"] for d in c3["added_dependents"]}
    rec2, stop2 = w.run(*w.both([]), pops=w.populations([]))
    ok = (members == {hx(FN): ["popA"], hx(H): []} and c3["changes_credited_figure"] is True
          and rec2 is not None and rec2["builds"]["c3"]["changes_credited_figure"] is False
          and sha256_file(pops) == pops_sha and '"credited_figure"' not in json.dumps(rec))
    return ok, f"{members}; changes {c3['changes_credited_figure']}; without {stop2 or 'False'}"


def case_bd21(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD21: the statement of the call-derived limit and the call links per side, zero too."""
    w = World(root, "bd21", S).approved([*g_calls_b(),call_row(FE, END[FE], K, END[FE] + 5)])
    rec, stop = w.run(*w.both([ins(FE, "DIRECT_CALL")]))
    w2 = World(root, "bd21z", S).approved(g_calls_b())
    rec2, stop2 = w2.run(*w2.both([ins(FE, "NOT_A_CONTROL_TRANSFER")]))
    if rec is None or rec2 is None:
        return False, stop or stop2
    limit = rec["builds"]["c12"]["call_derived_limit"]
    zero = rec2["builds"]["c12"]["call_derived_limit"]
    ok = (limit["statement"]["lines"] == "65-65" and len(limit["statement"]["text"]) == 1
          and "call-derived" in limit["statement"]["text"][0]
          and limit["direct_call_and_near_indirect_call_links"] == {"tool": 1, "ghidra": 1}
          and zero["direct_call_and_near_indirect_call_links"] == {"tool": 0, "ghidra": 0})
    return ok, f"{limit['direct_call_and_near_indirect_call_links']}; zero " \
               f"{zero['direct_call_and_near_indirect_call_links']}"


def case_bd22(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22: the set formed from the rows equals the table and the disagreement list."""
    w = World(root, "bd22", S).approved(g_calls_b())
    rec, stop = w.run(*w.both([ins(FE, "NOT_A_CONTROL_TRANSFER")]))
    missing = w.supp("tool", [ins(FE, "NOT_A_CONTROL_TRANSFER")])
    missing["fallthrough_links"] = []
    _, stop_missing = w.run(missing, w.supp("ghidra", [ins(FE, "NOT_A_CONTROL_TRANSFER")]))
    extra = w.supp("tool", [ins(FE, "NOT_A_CONTROL_TRANSFER")])
    extra["added_rows"] = []
    _, stop_extra = w.run(extra, w.supp("ghidra", [ins(FE, "NOT_A_CONTROL_TRANSFER")]))
    ok = rec is not None and "BD22" in stop_missing and "BD22" in stop_extra
    return ok, f"formed {rec is not None} {stop}; missing: {stop_missing[:70]}; " \
               f"extra: {stop_extra[:70]}"


def case_bd23(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD23 (the Ghidra-side half): an open row; softer and required; (c3) not touched."""
    tool_rows = [*g_calls_b(),call_row(M, END[M], K)]
    ghidra_rows = [*g_calls_b(),call_row(M, END[M], K, G + 0x10)]
    w = World(root, "bd23", S).approved(tool_rows, ghidra_rows)
    rec, stop = w.run(w.supp("tool", [ins(M, "DIRECT_CALL")]),
                      w.supp("ghidra", [ins(M, "DIRECT_CALL")]))
    w2 = World(root, "bd23c", S).approved(tool_rows, tool_rows)
    rec2, stop2 = w2.run(*w2.both([ins(M, "DIRECT_CALL")]))
    if rec is None or rec2 is None:
        return False, stop or stop2
    b = rec["builds"]
    ok = (all(b[x]["open_rows"]["total"] > 0 and b[x]["seven_fields"]["direction"] == "softer"
              and b[x]["seven_fields"]["reviewer_disposition_required"] for x in ("c12", "joint"))
          and b["c3"] == rec2["builds"]["c3"] and "open_rows" not in b["c3"])
    same = b["c3"] == rec2["builds"]["c3"]
    return ok, f"open rows {b['c12']['open_rows']}; (c3) equal to the run without {same}"


def case_bd28(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD28: equal class -> nothing; CONDITIONAL against LOOP_FAMILY -> one open entry."""
    w = World(root, "bd28", S).approved([*g_calls_b(),[FE, END[FE], 5, "cond", [K], END[FE] + 5]])
    tool = w.supp("tool", [ins(FE, "CONDITIONAL_DIRECT_JUMP"), ins(FN, "NOT_A_CONTROL_TRANSFER")])
    loop = ins(FE, "LOOP_FAMILY_DIRECT_JUMP", project_class="cond (CONDITIONAL_JUMP)")
    ghidra = w.supp("ghidra", [loop, ins(FN, "NOT_A_CONTROL_TRANSFER")])
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    dis = c12["canonical_class_disagreements"]
    f = c12["followed_fallthrough_links"]
    ok = (len(dis) == 1 and dis[0]["instruction"] == hx(END[FE])
          and (dis[0]["tool_class"], dis[0]["ghidra_class"]) == ("CONDITIONAL_DIRECT_JUMP",
                                                                 "LOOP_FAMILY_DIRECT_JUMP")
          and dis[0]["project_class"] == "cond (CONDITIONAL_JUMP)" and dis[0]["open"] is True
          and f["tool"]["by_instruction_kind"]["CONDITIONAL_DIRECT_JUMP"] == 1
          and f["ghidra"]["by_instruction_kind"]["LOOP_FAMILY_DIRECT_JUMP"] == 1
          and c12["seven_fields"]["direction"] == "softer")
    return ok, f"class disagreements {len(dis)}; {c12['open_rows']['by_reason']}"


def case_bd29(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD29: DIRECT_JUMP against NOT_A_CONTROL_TRANSFER: ghidra_only; the mirror tool_only."""
    out = []
    for tag, jump_side in (("bd29", "tool"), ("bd29m", "ghidra")):
        jump = [*g_calls_b(), [FE, END[FE], 5, "jump", [K], None]]
        rows = {"tool": jump if jump_side == "tool" else g_calls_b(),
                "ghidra": jump if jump_side == "ghidra" else g_calls_b()}
        w = World(root, tag, S).approved(rows["tool"], rows["ghidra"])
        cls = {s: "DIRECT_JUMP" if s == jump_side else "NOT_A_CONTROL_TRANSFER" for s in rows}
        rec, stop = w.run(w.supp("tool", [ins(FE, cls["tool"])]),
                          w.supp("ghidra", [ins(FE, cls["ghidra"])]))
        if rec is None:
            return False, stop
        c12 = rec["builds"]["c12"]
        out.append((added(rec, "c12"), len(c12["canonical_class_disagreements"]), c12["open"]))
    ok = out == [({hx(FE): "ghidra_only"}, 1, True), ({hx(FE): "tool_only"}, 1, True)]
    return ok, str(out)


def case_bd30(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD30: an ABSENT link and the tool link at the same span: both, ABSENT, not open."""
    w = World(root, "bd30", S).approved([*g_calls_b(),call_row(FE, END[FE], K)])
    rec, stop = w.run(*w.both([ins(FE, "DIRECT_CALL")]))
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    absent = c12["absent_links_by_instruction_kind"]["DIRECT_CALL"]
    ok = (added(rec, "c12") == {hx(FE): "both"} and absent == 1
          and c12["open_rows"]["total"] == 0 and c12["open"] is False
          and c12["seven_fields"]["direction"] == "softer")
    return ok, f"{added(rec, 'c12')}; absent {absent}; open {c12['open']}"


def case_bd31(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD31: ABSENT links and no added function: open_rows zero by every reason; none."""
    w = World(root, "bd31", S).approved([call_row(K, K + 0x10, B), call_row(FE, END[FE], M)])
    rec, stop = w.run(*w.both([ins(FE, "DIRECT_CALL")]))
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    zero = {"total": 0, "by_reason": dict.fromkeys(S.OPEN_REASONS, 0)}
    ok = (not added(rec, "c12") and c12["open_rows"] == zero
          and c12["seven_fields"]["direction"] == "none"
          and c12["seven_fields"]["reviewer_disposition_required"] is False)
    return ok, f"{c12['open_rows']}; {c12['seven_fields']['direction']}"


def case_bd32(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD32 (the conflict-report half): neither (c12) nor the joint build formed."""
    jump = [FN, FN + 0x10, 2, "jump", [G + 0x20], None]
    w = World(root, "bd32", S).approved([*g_calls_b(), jump])
    entries = [{"source_function": FE, "instruction_address": END[FE], "instruction_length": 5,
                "instruction_bytes": "ff" * 5, "canonical_class": "UNCLASSIFIED_CONTROL_TRANSFER",
                "architectural_next_address": G,
                "targets": [{"target_function_entry": G, "target_is_entry": True}]}]
    rec, stop = w.run(w.conflict("tool", entries), w.supp("ghidra", []))
    rec2, stop2 = w.run(*w.both([]))
    if rec is None or rec2 is None:
        return False, stop or stop2
    b = rec["builds"]
    ok = (all(b[x]["formed"] is False and b[x]["status"] == "STOPPED"
              and b[x]["stop_causes"] == ["UNCLASSIFIED_TRANSFER_FALLTHROUGH_CONFLICT"]
              and b[x]["conflict_entries"]["tool"] == entries and b[x]["open"] is True
              for x in ("c12", "joint"))
          and b["c3"] == rec2["builds"]["c3"])
    same = b["c3"] == rec2["builds"]["c3"]
    return ok, f"(c12) {b['c12']['status']}; joint {b['joint']['status']}; (c3) untouched {same}"


def case_bd33(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD33: fallthrough_links is the six kinds of body_end_instructions, else STOP each."""
    w = World(root, "bd33", S).approved(g_calls_b())
    rec, stop = w.run(*w.both([ins(FE, "NOT_A_CONTROL_TRANSFER")]))
    no_link = w.supp("tool", [])
    plain = w.supp("tool", [ins(FN, "NOT_A_CONTROL_TRANSFER")])
    no_link["body_end_instructions"] = plain["body_end_instructions"]
    _, stop_a = w.run(no_link, w.supp("ghidra", []))
    no_span = w.supp("tool", [ins(FE, "NOT_A_CONTROL_TRANSFER")])
    no_span["body_end_instructions"] = []
    _, stop_b = w.run(no_span, w.supp("ghidra", [ins(FE, "NOT_A_CONTROL_TRANSFER")]))
    ok = rec is not None and "BD33" in stop_a and "BD33" in stop_b
    return ok, f"formed {rec is not None} {stop}; no link: {stop_a[:60]}; no span: {stop_b[:60]}"


def case_bd34(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD34: approved_fall_rows_unclassified per side with rows and count; no build changes."""
    fall = [B, END[B], 5, "fall", [], None]
    w = World(root, "bd34", S).approved([*g_calls_b(), fall])
    tool = w.supp("tool", [], approved_fall_rows_unclassified=[fall])
    rec, stop = w.run(tool, w.supp("ghidra", []))
    rec2, stop2 = w.run(*w.both([]))
    if rec is None or rec2 is None:
        return False, stop or stop2
    st = rec["supplementary_statements"]
    ok = (st["tool"]["approved_fall_rows_unclassified"] == {"count": 1, "rows": [fall]}
          and st["ghidra"]["approved_fall_rows_unclassified"] == {"count": 0, "rows": []}
          and rec["builds"] == rec2["builds"])
    same = rec["builds"] == rec2["builds"]
    return ok, f"tool {st['tool']['approved_fall_rows_unclassified']['count']}, ghidra " \
               f"{st['ghidra']['approved_fall_rows_unclassified']['count']}; builds equal {same}"


def case_bd35(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD35: the same span with differing bytes: not reconciled, open."""
    w = World(root, "bd35", S).approved(g_calls_b())
    rec, stop = w.run(w.supp("tool", [ins(FE, "NOT_A_CONTROL_TRANSFER", bytes="cc" * 5)]),
                      w.supp("ghidra", [ins(FE, "NOT_A_CONTROL_TRANSFER")]))
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    ok = len(c12["bytes_not_reconciled"]) == 1 and c12["bytes_not_reconciled"][0]["open"] is True \
        and c12["open_rows"]["by_reason"]["bytes_not_reconciled"] == 1 and c12["open"] is True
    return ok, f"bytes rows {len(c12['bytes_not_reconciled'])}; open {c12['open']}"


def case_bd36(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD36: the ABSENT links by instruction_kind per build, zeros stated, beside BD21."""
    w = World(root, "bd36", S).approved([*g_calls_b(),call_row(FE, END[FE], K)])
    rec, stop = w.run(*w.both([ins(FE, "DIRECT_CALL")]))
    if rec is None:
        return False, stop
    ok = all(rec["builds"][b]["absent_links_by_instruction_kind"]
             == {**dict.fromkeys(S.FALL_KINDS, 0), "DIRECT_CALL": 1}
             and "call_derived_limit" in rec["builds"][b] for b in ("c12", "joint"))
    return ok, str(rec["builds"]["c12"]["absent_links_by_instruction_kind"])


def case_bd38(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD38: a six-kind span in one table alone: one open row; one_sided_span; mirror."""
    out = []
    for tag, holder in (("bd38", "tool"), ("bd38m", "ghidra")):
        w = World(root, tag, S).approved(g_calls_b())
        items = {s: [ins(FE, "NOT_A_CONTROL_TRANSFER")] if s == holder else []
                 for s in ("tool", "ghidra")}
        rec, stop = w.run(w.supp("tool", items["tool"]), w.supp("ghidra", items["ghidra"]))
        if rec is None:
            return False, stop
        c12 = rec["builds"]["c12"]
        rows = c12["unreconciled_spans"]
        good = (len(rows) == 1 and set(TEN_FIELDS) <= set(rows[0])
                and rows[0]["status"] == "INSTRUCTION_SPAN_ONE_SIDED"
                and rows[0]["holding_side"] == holder.upper()
                and rows[0]["other_side_instruction_status"] == "NO_MATCHING_SPAN"
                and rows[0]["open"] is True
                and added(rec, "c12") == {hx(FE): "one_sided_span_only"}
                and c12["links_by_side_value"]["one_sided_span"]["count"] == 1
                and c12["links_by_side_value"][f"{holder}_only"]["count"] == 0
                and c12["added_by_side"][f"{holder}_only"] == 0
                and c12["open"] is True and c12["open_rows"]["by_reason"]["one_sided_span"] == 1)
        out.append(good)
    return all(out), str(out)


def case_bd39(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD39: a DIRECT_JUMP span in one table alone: a row, no link, nothing added; mirror."""
    out = []
    for tag, holder in (("bd39", "tool"), ("bd39m", "ghidra")):
        jump = [*g_calls_b(), [FE, END[FE], 5, "jump", [K], None]]
        rows = {s: jump if s == holder else g_calls_b() for s in ("tool", "ghidra")}
        w = World(root, tag, S).approved(rows["tool"], rows["ghidra"])
        items = {s: [ins(FE, "DIRECT_JUMP")] if s == holder else [] for s in rows}
        rec, stop = w.run(w.supp("tool", items["tool"]), w.supp("ghidra", items["ghidra"]))
        if rec is None:
            return False, stop
        c12 = rec["builds"]["c12"]
        rows_ = c12["unreconciled_spans"]
        out.append(len(rows_) == 1 and rows_[0]["canonical_class"] == "DIRECT_JUMP"
                   and not added(rec, "c12") and c12["open"] is True
                   and c12["followed_fallthrough_links"][holder]["total"] == 0)
    return all(out), str(out)


def case_bd40(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD40: overlapping spans of another start: two rows naming each other; none stated."""
    w = World(root, "bd40", S).approved(g_calls_b())
    tool = w.supp("tool", [ins(FE, "NOT_A_CONTROL_TRANSFER"), ins(FN, "NOT_A_CONTROL_TRANSFER")])
    ghidra = w.supp("ghidra", [ins(FE, "NOT_A_CONTROL_TRANSFER", a=END[FE] + 2, n=3)])
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    rows = {(r["holding_side"], r["source_instruction_address"]): r
            for r in rec["builds"]["c12"]["unreconciled_spans"]}
    t, g = rows.get(("TOOL", hx(END[FE]))), rows.get(("GHIDRA", hx(END[FE] + 2)))
    lone = rows.get(("TOOL", hx(END[FN])))
    ok = (len(rows) == 3 and t is not None and g is not None and lone is not None
          and [e["instruction"] for e in t["overlap_refinement"]["entries"]] == [hx(END[FE] + 2)]
          and [e["instruction"] for e in g["overlap_refinement"]["entries"]] == [hx(END[FE])]
          and all(r["open"] and r["other_side_instruction_status"] == "NO_MATCHING_SPAN"
                  for r in rows.values())
          and lone["overlap_refinement"] == {"statement": S.NO_OVERLAP, "entries": []}
          and rec["builds"]["c12"]["open_rows"]["by_reason"]["one_sided_span"] == 3)
    return ok, f"rows {sorted(rows)}"


def case_bd41(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD41: the barred-context list per side with its count; the same builds without it."""
    fall = [X2, END[X2], 5, "fall", [], None]
    w = World(root, "bd41", S).approved([*g_calls_b(), fall])
    context = [{"function": X2, "instruction": END[X2], "length": 5, "bytes": "ff" * 5,
                "canonical_class": "UNCLASSIFIED_CONTROL_TRANSFER",
                "architectural_next_address": B,
                "targets": [{"target_function_entry": B, "target_is_entry": True}],
                "barred": "target"}]
    rec, stop = w.run(w.supp("tool", [], unclassified_transfer_barred_context=context),
                      w.supp("ghidra", []))
    rec2, stop2 = w.run(*w.both([]))
    if rec is None or rec2 is None:
        return False, stop or stop2
    st = rec["supplementary_statements"]
    ok = (st["tool"]["unclassified_transfer_barred_context"]["count"] == 1
          and st["ghidra"]["unclassified_transfer_barred_context"] == {"count": 0, "entries": []}
          and rec["builds"] == rec2["builds"]
          and rec["builds"]["c12"]["open_rows"]["total"] == 0)
    same = rec["builds"] == rec2["builds"]
    count = st["tool"]["unclassified_transfer_barred_context"]["count"]
    return ok, f"tool {count}; builds equal {same}"


def case_bd42(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD42: the rows of (c164) by holding_side and class per build, zeros stated."""
    jump = [*g_calls_b(), [FE, END[FE], 5, "jump", [K], None]]
    w = World(root, "bd42", S).approved(jump, g_calls_b())
    rec, stop = w.run(w.supp("tool", [ins(FE, "DIRECT_JUMP")]),
                      w.supp("ghidra", [ins(FN, "NOT_A_CONTROL_TRANSFER")]))
    if rec is None:
        return False, stop
    want = {"TOOL": {**dict.fromkeys(S.CLASSES, 0), "DIRECT_JUMP": 1},
            "GHIDRA": {**dict.fromkeys(S.CLASSES, 0), "NOT_A_CONTROL_TRANSFER": 1}}
    ok = all(rec["builds"][b]["unreconciled_spans_by_holding_side_and_class"] == want
             for b in ("c12", "joint"))
    return ok, str({k: {c: n for c, n in v.items() if n} for k, v in
                    rec["builds"]["c12"]["unreconciled_spans_by_holding_side_and_class"].items()})


def bb_world(root: str, tag: str, S: ModuleType, barred: Sequence[int] = (B, BB)) -> World:
    """A world with BB, a barred function inside G's second chunk (BD33b, BD41b)."""
    return World(root, tag, S, barred=barred, extra={BB: [(BB, BB + 0x7F)]})


def case_bd14d(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD14d: the reported address in a barred body: accepted, owners in full, open."""
    w = World(root, "bd14d", S).approved([*g_calls_b(), call_row(FE, END[FE], K)],
                                         [*g_calls_b(), call_row(FE, END[FE], K, B + 0x10)])
    rec, stop = w.run(w.supp("tool", [ins(FE, "DIRECT_CALL")]),
                      w.supp("ghidra", [ins(FE, "DIRECT_CALL")]))
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    dis = c12["fallthrough_address_disagreements"]
    approved = {d["entry"] for d in read_json(w.record)["dependents"]}
    # line 1466: the tool side's link there is withheld; line 1472: no supplementary link is
    # followed at either address on either side, F's dependency on B by the approved row stands
    # in every build, approved_fall_through_link_records one
    ok = (len(dis) == 1 and dis[0]["project_reported_target_owner_or_owners"] == [hx(B)]
          and dis[0]["architectural_target_owner_or_owners"] == [hx(G)]
          and dis[0]["open"] is True and dis[0]["has_approved_row"] is True
          and dis[0]["approved_fall_through_link_records"] == 1
          and all(rec["builds"][b]["followed_fallthrough_links"][s]["total"] == 0
                  for b in ("c12", "joint") for s in ("tool", "ghidra"))
          and all(rec["builds"][b]["withheld_links"]["count"] == 1 for b in ("c12", "joint"))
          and hx(FE) in approved
          and not any(hx(FE) in added(rec, b) for b in ("c3", "c12", "joint"))
          and c12["open"] is True)
    return ok, f"{len(dis)} entry; approved {sorted(approved)}; withheld " \
               f"{c12['withheld_links']['count']}; records " \
               f"{dis[0].get('approved_fall_through_link_records') if dis else None}"


def chain_world(root: str, tag: str, S: ModuleType) -> tuple[World, dict, dict]:
    """BD18f: F2 -> FE in the tool file alone, FE -> G in the Ghidra file alone; G dependent."""
    w = World(root, tag, S).approved(g_calls_b())
    tool = w.supp("tool", [ins(F2, "NOT_A_CONTROL_TRANSFER"), ins(FE, "TRAP")])
    ghidra = w.supp("ghidra", [ins(F2, "NEAR_INDIRECT_JUMP"), ins(FE, "NOT_A_CONTROL_TRANSFER")])
    return w, tool, ghidra


def case_bd18c(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD18c: G dependent by the Ghidra side's approved links alone; tool link F -> G."""
    w = World(root, "bd18c", S).approved([], g_calls_b())
    rec, stop = w.run(w.supp("tool", [ins(FE, "NOT_A_CONTROL_TRANSFER")]),
                      w.supp("ghidra", [ins(FE, "NEAR_INDIRECT_JUMP")]))
    if rec is None:
        return False, stop
    return added(rec, "c12") == {hx(FE): "tool_only"}, str(added(rec, "c12"))


def case_bd18e(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD18e: four link values and five function headings, zeros stated, counts add up."""
    w, tool, ghidra = side_world(root, "bd18e", S)
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    ok = True
    for b in ("c12", "joint"):
        build = rec["builds"][b]
        links = {v: build["links_by_side_value"][v]["count"] for v in S.SIDE_VALUES}
        heads = build["added_by_side"]
        ok = ok and (list(heads) == list(S.FUNCTION_VALUES)
                     and sum(heads.values()) == len(build["added_dependents"]) == 3
                     and heads["union_only"] == 0 and heads["one_sided_span_only"] == 0
                     and links == {"both": 1, "tool_only": 1, "ghidra_only": 1,
                                   "one_sided_span": 0})
    return ok, str(rec["builds"]["c12"]["added_by_side"])


def case_bd18f(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD18f: a function only both sides' links add is union_only; the record is written."""
    w, tool, ghidra = chain_world(root, "bd18f", S)
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    want = {hx(F2): "union_only", hx(FE): "ghidra_only"}
    ok = all(added(rec, b) == want and rec["builds"][b]["added_by_side"]["both"] == 0
             and list(rec["builds"][b]["added_by_side"]) == list(S.FUNCTION_VALUES)
             and rec["builds"][b]["added_by_side"]["bytes_not_reconciled_only"] == 0
             and sum(rec["builds"][b]["added_by_side"].values()) == 2 for b in ("c12", "joint"))
    return ok, str(added(rec, "c12"))


def case_bd18g(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD18g: the same in the build of (c3), with transfers of one side each."""
    tool = [*g_calls_b(), [FN, FN + 0x10, 2, "jump", [H + 0x20], None]]
    ghidra = [*g_calls_b(), [H, H + 0x10, 2, "jump", [G + 0x20], None]]
    w = World(root, "bd18g", S).approved(tool, ghidra)
    rec, stop = w.run(*w.both([]))
    if rec is None:
        return False, stop
    c3 = rec["builds"]["c3"]
    ok = (added(rec, "c3") == {hx(FN): "union_only", hx(H): "ghidra_only"}
          and c3["added_by_side"]["one_sided_span_only"] == 0
          and c3["added_by_side"]["bytes_not_reconciled_only"] == 0)
    return ok, str(added(rec, "c3"))


def case_bd18h(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD18h: added only with a one-sided link: one_sided_span_only, never union_only."""
    w = World(root, "bd18h", S).approved(g_calls_b())
    tool = w.supp("tool", [ins(F2, "NOT_A_CONTROL_TRANSFER"), ins(FE, "TRAP")])
    ghidra = w.supp("ghidra", [ins(FE, "NOT_A_CONTROL_TRANSFER")])
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    ok = (added(rec, "c12") == {hx(F2): "one_sided_span_only", hx(FE): "ghidra_only"}
          and c12["added_by_side"]["bytes_not_reconciled_only"] == 0
          and c12["open"] is True and c12["open_rows"]["by_reason"]["one_sided_span"] == 1)
    return ok, f"{added(rec, 'c12')}; {c12['open_rows']['by_reason']}"


def case_bd38b(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD38b: the link under one_sided_span, the function under one_sided_span_only; mirror."""
    out = []
    for tag, holder in (("bd38b", "tool"), ("bd38bm", "ghidra")):
        w = World(root, tag, S).approved(g_calls_b())
        items = {s: [ins(FE, "NOT_A_CONTROL_TRANSFER")] if s == holder else []
                 for s in ("tool", "ghidra")}
        rec, stop = w.run(w.supp("tool", items["tool"]), w.supp("ghidra", items["ghidra"]))
        if rec is None:
            return False, stop
        c12 = rec["builds"]["c12"]
        out.append(c12["links_by_side_value"]["one_sided_span"]["count"] == 1
                   and c12["links_by_side_value"][f"{holder}_only"]["count"] == 0
                   and added(rec, "c12") == {hx(FE): "one_sided_span_only"}
                   and c12["added_by_side"]["bytes_not_reconciled_only"] == 0
                   and c12["added_by_side"][f"{holder}_only"] == 0)
    return all(out), str(out)


def plain_disagreement(root: str, tag: str, S: ModuleType, cls: str = "NOT_A_CONTROL_TRANSFER"
                       ) -> tuple[World, dict, dict]:
    """BD22c: a Ghidra disagreement at FE (no row), the tool's link FE -> G at that span."""
    w = World(root, tag, S).approved(g_calls_b())
    tool = w.supp("tool", [ins(FE, cls)])
    ghidra = w.supp("ghidra", [ins(FE, cls, ff=K + 0x10)])
    return w, tool, ghidra


def case_bd22c(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22c: an entry without a row is taken; the record is written; tool_only; open."""
    out = []
    for cls in ("NOT_A_CONTROL_TRANSFER", "NEAR_INDIRECT_CALL"):
        w, tool, ghidra = plain_disagreement(root, f"bd22c_{cls[:4]}", S, cls)
        rec, stop = w.run(tool, ghidra)
        base, stop2 = w.run(tool, w.supp("ghidra", [ins(FE, cls)]))
        if rec is None or base is None:
            return False, stop or stop2
        c12 = rec["builds"]["c12"]
        dis = c12["fallthrough_address_disagreements"]
        reasons = c12["open_rows"]["by_reason"]
        out.append(len(dis) == 1 and dis[0]["has_approved_row"] is False
                   and dis[0]["in_body_end_inventory"] is True
                   and c12["disagreements_by_approved_row"] == {"with_approved_row": 0,
                                                                "without_approved_row": 1}
                   and c12["followed_fallthrough_links"]["ghidra"]["total"] == 0
                   and added(rec, "c12") == {hx(FE): "tool_only"}
                   and all(rec["builds"][b]["open"] for b in ("c12", "joint"))
                   and reasons == {**dict.fromkeys(S.OPEN_REASONS, 0),
                                   "fallthrough_address_disagreement": 1}
                   and c12["seven_fields"]["reviewer_disposition_required"] is True
                   and rec["builds"]["c3"] == base["builds"]["c3"])
    return all(out), str(out)


def case_bd22d(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22d: the architectural address in no other body: taken, not in the inventory."""
    w = World(root, "bd22d", S).approved(g_calls_b())
    ghidra = w.supp("ghidra", [ins(M, "NOT_A_CONTROL_TRANSFER", ff=G + 0x10)])
    rec, stop = w.run(w.supp("tool", []), ghidra)
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    dis = c12["fallthrough_address_disagreements"]
    span = {"function": M, "instruction": END[M], "length": 5, "bytes": "90" * 5,
            "canonical_class": "NOT_A_CONTROL_TRANSFER", "next_address": END[M] + 5,
            "owners": [], "project_class": "fixture (FALL_THROUGH)"}
    _, stop_span = w.run(w.supp("tool", []), {**ghidra, "body_end_instructions": [span]})
    ok = (len(dis) == 1 and dis[0]["in_body_end_inventory"] is False and not added(rec, "c12")
          and c12["open"] is True and bool(stop_span))
    inventory = dis[0]["in_body_end_inventory"] if dis else None
    return ok, f"inventory {inventory}; span: {stop_span[:60]}"


def case_bd22e(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22e: entries held to the approved rows: given; left out; other address; no row's. The
    set-up at FE, whose architectural address has a non-barred owner (line 1466 (x))."""
    ghidra_rows = [*g_calls_b(), call_row(FE, END[FE], K, K + 0x10)]
    w = World(root, "bd22e", S).approved([*g_calls_b(), call_row(FE, END[FE], K)], ghidra_rows)
    tool = w.supp("tool", [ins(FE, "DIRECT_CALL")])
    ghidra = w.supp("ghidra", [ins(FE, "DIRECT_CALL")])
    rec, stop = w.run(tool, ghidra)
    _, stop_left = w.run(tool, {**ghidra, "fallthrough_address_disagreements": []})
    other = dict(ghidra["fallthrough_address_disagreements"][0])
    other["project_reported_fallthrough_address_or_null"] = K + 0x20
    _, stop_other = w.run(tool, {**ghidra, "fallthrough_address_disagreements": [other]})
    w2 = World(root, "bd22e2", S).approved([*g_calls_b(), call_row(FE, END[FE], K)])
    plain = w2.supp("ghidra", [ins(FE, "DIRECT_CALL")])
    entry = w2.disagreement(FE, END[FE], 5, "DIRECT_CALL", "90" * 5, K + 0x10,
                            "fixture (FALL_THROUGH)")
    _, stop_none = w2.run(w2.supp("tool", [ins(FE, "DIRECT_CALL")]),
                          {**plain, "fallthrough_address_disagreements": [entry]})
    has_row = rec is not None and (
        rec["builds"]["c12"]["fallthrough_address_disagreements"][0]["has_approved_row"])
    ok = has_row is True and all("c177" in s for s in (stop_left, stop_other, stop_none))
    return ok, f"given {has_row} {stop}; left out: {stop_left[:50]}; other: {stop_other[:50]}; " \
               f"no row's: {stop_none[:50]}"


def case_bd22f(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22f: each control of r160 made to fail -> STOP with no record."""
    w, tool, ghidra = plain_disagreement(root, "bd22f", S)
    base = ghidra["fallthrough_address_disagreements"][0]

    def with_entry(**change: object) -> str:
        entry = {k: v for k, v in {**base, **change}.items() if v is not ...}
        return w.run(tool, {**ghidra, "fallthrough_address_disagreements": [entry]})[1]
    stops = {
        "1 owner left out": with_entry(architectural_target_owner_or_owners=[]),
        "1 owner added": with_entry(project_reported_target_owner_or_owners=[K, G]),
        "2 source_is_barred": with_entry(source_is_barred=True),
        "3 class": with_entry(canonical_class="DIRECT_JUMP"),
        "4 equal": with_entry(project_reported_fallthrough_address_or_null=END[FE] + 5),
        "4 null": with_entry(project_reported_fallthrough_address_or_null=None),
        "5 bytes": with_entry(instruction_bytes="cc" * 5),
        "7 hash": with_entry(bar_list_hash="0" * 64),
        "8 field missing": with_entry(open=...),
        "8 status": with_entry(status="OTHER"),
        "8 open": with_entry(open=False),
        "8 entry": with_entry(target_is_entry_or_null=[False]),
        "8 entry null": with_entry(target_is_entry_or_null=None),
        "8 body range": with_entry(body_range_validation_result="FAIL")}
    stops["5 not in inventory"] = w.run(tool, {**ghidra, "body_end_instructions": []})[1]
    # (6): a consistent link of another length at the entry's instruction, so that only the
    # control of (c177) can stop it (BD22 and BD33 hold for it)
    long_end = END[FE] + 6
    span6 = {"function": FE, "instruction": END[FE], "length": 6, "bytes": "90" * 6,
             "canonical_class": "NOT_A_CONTROL_TRANSFER", "next_address": long_end,
             "owners": [G], "project_class": "fixture (FALL_THROUGH)"}
    link6 = {"function": FE, "instruction": END[FE], "length": 6, "bytes": "90" * 6,
             "instruction_kind": "NOT_A_CONTROL_TRANSFER", "target_address": long_end,
             "target_function_entry": G, "target_is_entry": False, "row_source": "added",
             "status": "LINK", "open": False, "architectural_fallthrough_address": long_end,
             "project_class": "fixture (FALL_THROUGH)", "project_fallthrough_status": "ABSENT"}
    six = {**ghidra, "fallthrough_links": [link6],
           "body_end_instructions": [*ghidra["body_end_instructions"], span6],
           "added_rows": [[FE, END[FE], 6, "fall", [], None]]}
    stops["6 link at the entry"] = w.run(tool, six)[1]
    barred_only = World(root, "bd22f_b", S).approved(g_calls_b())
    entry = barred_only.disagreement(M, END[M], 5, "NOT_A_CONTROL_TRANSFER", "90" * 5,
                                     B + 0x10, "fixture (FALL_THROUGH)")
    plain = barred_only.supp("ghidra", [])
    stops["2 every owner barred"] = barred_only.run(
        barred_only.supp("tool", []), {**plain, "fallthrough_address_disagreements": [entry]})[1]
    # (2) as line 1466 reads it: no non-barred owner of the architectural address (X2 ends at
    # B's entry), whatever the owners of the reported address (G, not barred)
    wide = barred_only.disagreement(X2, END[X2], 5, "NOT_A_CONTROL_TRANSFER", "90" * 5,
                                    G + 0x10, "fixture (FALL_THROUGH)")
    stops["2 architectural owners barred"] = barred_only.run(
        barred_only.supp("tool", []), {**plain, "fallthrough_address_disagreements": [wide]})[1]
    missed = [k for k, v in stops.items() if not v.startswith("[STOP]")]
    return not missed, f"{len(stops)} faults; not stopped: {missed or 'none'}"


def case_bd23b(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD23b: one open row by each reason in turn, counted under that reason alone."""
    rows = [call_row(K, K + 0x10, B)]
    plain = "NOT_A_CONTROL_TRANSFER"
    out = {}
    for reason in ("fallthrough_address_disagreement", "canonical_class_disagreement",
                   "bytes_not_reconciled", "one_sided_span_tool", "one_sided_span_ghidra"):
        # the first turn at FE (line 1466 (x)): the architectural address in G's body, the
        # tool side's link there withheld
        ghidra_rows = [*rows, call_row(FE, END[FE], H, K + 0x10)] if reason.startswith(
            "fallthrough") else rows
        tool_rows = [*rows, call_row(FE, END[FE], H)] if reason.startswith("fallthrough") \
            else rows
        w = World(root, f"bd23b_{reason}", S).approved(tool_rows, ghidra_rows)
        items = {"fallthrough_address_disagreement": ([ins(FE, "DIRECT_CALL")],) * 2,
                 "canonical_class_disagreement": ([ins(FE, plain)],
                                                  [ins(FE, "NEAR_INDIRECT_JUMP")]),
                 "bytes_not_reconciled": ([ins(FE, plain, bytes="cc" * 5)], [ins(FE, plain)]),
                 "one_sided_span_tool": ([ins(FE, plain)], []),
                 "one_sided_span_ghidra": ([], [ins(FE, plain)])}[reason]
        rec, stop = w.run(w.supp("tool", items[0]), w.supp("ghidra", items[1]))
        plain_world = World(root, f"bd23b_base_{reason}", S).approved(tool_rows)
        base_items = [ins(FE, "DIRECT_CALL")] if reason.startswith("fallthrough") else []
        base, stop2 = plain_world.run(*plain_world.both(base_items))
        if rec is None or base is None:
            return False, f"{reason}: {stop or stop2}"
        name = "one_sided_span" if reason.startswith("one_sided") else reason
        want = {**dict.fromkeys(S.OPEN_REASONS, 0), name: 1}
        out[reason] = all(
            rec["builds"][b]["open_rows"]["by_reason"] == want and not added(rec, b)
            and rec["builds"][b]["seven_fields"]["direction"] == "softer"
            and rec["builds"][b]["seven_fields"]["reviewer_disposition_required"]
            and rec["builds"][b]["withheld_links"]["count"] == (
                1 if reason.startswith("fallthrough") else 0)
            for b in ("c12", "joint")) and rec["builds"]["c3"] == base["builds"]["c3"]
    return all(out.values()), str(out)


def case_bd32b(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD32b: an input not given: the record is written, the builds stopped and open."""
    w = World(root, "bd32b", S).approved([*g_calls_b(), [FN, FN + 0x10, 2, "jump", [G + 0x20],
                                                         None]])
    full, stop_full = w.run(*w.both([]))
    one, stop_one = w.run(None, w.supp("ghidra", []))
    none, stop_none = w.run(None, None)
    entries = [{"source_function": FE, "instruction_address": END[FE], "instruction_length": 5,
                "instruction_bytes": "ff" * 5, "canonical_class": "UNCLASSIFIED_CONTROL_TRANSFER",
                "architectural_next_address": G,
                "targets": [{"target_function_entry": G, "target_is_entry": True}]}]
    mixed, stop_mixed = w.run(None, w.conflict("ghidra", entries))
    if None in (full, one, none, mixed):
        return False, stop_full or stop_one or stop_none or stop_mixed
    zero = {"total": 0, "by_reason": dict.fromkeys(S.OPEN_REASONS, 0)}

    def stopped(rec: dict, states: dict) -> bool:
        return all(rec["builds"][b]["formed"] is False and rec["builds"][b]["open"] is True
                   and rec["builds"][b]["inputs"] == states
                   and rec["builds"][b]["seven_fields"]["direction"] == "softer"
                   and rec["builds"][b]["seven_fields"]["alternative_cast_figure"] == {}
                   for b in ("c12", "joint")) and rec["builds"]["c3"] == full["builds"]["c3"]
    ok = (stopped(one, {"tool": "not_given", "ghidra": "supplementary_file"})
          and one["builds"]["c12"]["open_rows"] == zero
          and stopped(none, {"tool": "not_given", "ghidra": "not_given"})
          and none["builds"]["c12"]["open_rows"] == zero
          and stopped(mixed, {"tool": "not_given", "ghidra": "conflict_report"})
          and len(mixed["builds"]["c12"]["stop_causes"]) == 2
          and mixed["builds"]["c12"]["conflict_entries"]["ghidra"] == entries
          and mixed["builds"]["c12"]["open_rows"]["by_reason"]["unclassified_transfer_stop"] == 1)
    causes = mixed["builds"]["c12"]["stop_causes"]
    return ok, f"one {one['builds']['c12']['inputs']}; mixed {causes}"


def case_bd33b(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD33b: a next address in G's and a barred body: G alone under owners, else STOP."""
    w = bb_world(root, "bd33b", S).approved(g_calls_b())
    tool, ghidra = w.both([ins(FN, "NOT_A_CONTROL_TRANSFER")])
    rec, stop = w.run(tool, ghidra)
    entry = {**tool["body_end_instructions"][0], "owners": sorted([G, BB])}
    _, stop_bad = w.run({**tool, "body_end_instructions": [entry]}, ghidra)
    ok = (rec is not None and tool["body_end_instructions"][0]["owners"] == [G]
          and len(tool["fallthrough_links"]) == 1 and stop_bad.startswith("[STOP]"))
    return ok, f"formed {rec is not None} {stop}; barred owner: {stop_bad[:60]}"


def case_bd41b(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD41b: context where one owner is not barred -> STOP; every owner barred -> taken."""
    def context(w: World) -> list:
        owners = w.other_owners(FN, END[FN] + 5)
        return [{"function": FN, "instruction": END[FN], "length": 5, "bytes": "ff" * 5,
                 "canonical_class": "UNCLASSIFIED_CONTROL_TRANSFER",
                 "architectural_next_address": END[FN] + 5,
                 "targets": [{"target_function_entry": g, "target_is_entry": END[FN] + 5 == g}
                             for g in owners], "barred": "target"}]
    w = bb_world(root, "bd41b", S).approved(g_calls_b())
    _, stop = w.run(w.supp("tool", [], unclassified_transfer_barred_context=context(w)),
                    w.supp("ghidra", []))
    w2 = bb_world(root, "bd41b_all", S, barred=(B, BB, G)).approved([])
    rec, stop2 = w2.run(w2.supp("tool", [], unclassified_transfer_barred_context=context(w2)),
                        w2.supp("ghidra", []))
    ok = (stop.startswith("[STOP]") and rec is not None
          and rec["supplementary_statements"]["tool"]["unclassified_transfer_barred_context"][
              "count"] == 1 and rec["builds"]["c12"]["open_rows"]["total"] == 0)
    return ok, f"one free owner: {stop[:60]}; all barred: {stop2 or 'taken'}"


PLAIN = "NOT_A_CONTROL_TRANSFER"
ZEROS6 = ("bytes_not_reconciled_only", "one_sided_span_only")
SIX_KINDS = ("NOT_A_CONTROL_TRANSFER", "DIRECT_CALL", "NEAR_INDIRECT_CALL",
             "CONDITIONAL_DIRECT_JUMP", "LOOP_FAMILY_DIRECT_JUMP", "JECXZ_DIRECT_JUMP")
WITHHELD_STATUS = "WITHHELD_DUE_TO_COUNTERPART_FALLTHROUGH_ADDRESS_DISAGREEMENT"


def link_counts(build: dict) -> dict[str, int]:
    """The link counts of a formed build by link value."""
    return {v: build["links_by_side_value"][v]["count"] for v in build["links_by_side_value"]}


def marks(record: dict, build: str) -> dict[str, bool]:
    """{entry: its mark} of the added dependents of a build."""
    return {d["entry"]: d["depends_on_bytes_not_reconciled_span"]
            for d in record["builds"][build]["added_dependents"]}


def case_bd18i(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD18i: the five link values and the six function headings, zeros stated, sums held."""
    w = World(root, "bd18i", S, extra={F3: [(F3, F3 + 0xFF)]}).approved(
        [*g_calls_b(), call_row(H, H + 0x10, B)])
    tool = w.supp("tool", [ins(FE, PLAIN), ins(FN, PLAIN), ins(QH, "TRAP"), ins(F2, PLAIN),
                           ins(F3, PLAIN, bytes="cc" * 5)])
    ghidra = w.supp("ghidra", [ins(FE, PLAIN), ins(FN, "NEAR_INDIRECT_JUMP"), ins(QH, PLAIN),
                               ins(F3, PLAIN)])
    rec, stop = w.run(tool, ghidra)
    chain, tool2, ghidra2 = chain_world(root, "bd18i_union", S)
    rec2, stop2 = chain.run(tool2, ghidra2)
    if rec is None or rec2 is None:
        return False, stop or stop2
    want = {hx(FE): "both", hx(FN): "tool_only", hx(QH): "ghidra_only",
            hx(F3): "bytes_not_reconciled_only", hx(F2): "one_sided_span_only"}
    links = {"both": 1, "tool_only": 1, "ghidra_only": 1, "one_sided_span": 1,
             "bytes_not_reconciled": 2}
    ok = True
    for b in ("c12", "joint"):
        build = rec["builds"][b]
        heads = build["added_by_side"]
        differing = build["links_by_side_value"]["bytes_not_reconciled"]["links"]
        held = {d["held_by"] for d in differing}
        ok = ok and (added(rec, b) == want and list(heads) == list(S.FUNCTION_VALUES)
                     and sum(heads.values()) == len(build["added_dependents"]) == 5
                     and heads["union_only"] == 0 and link_counts(build) == links
                     and held == {"tool", "ghidra"})
        union = rec2["builds"][b]["added_by_side"]
        ok = ok and (added(rec2, b) == {hx(F2): "union_only", hx(FE): "ghidra_only"}
                     and list(union) == list(S.FUNCTION_VALUES) and sum(union.values()) == 2)
    for r in (rec, rec2):
        c3 = r["builds"]["c3"]["added_by_side"]
        ok = ok and list(c3) == list(S.FUNCTION_VALUES) and all(c3[h] == 0 for h in ZEROS6)
    return ok, f"{added(rec, 'c12')}; links {link_counts(rec['builds']['c12'])}; union " \
               f"{added(rec2, 'c12')}"


def bnr_world(root: str, tag: str, S: ModuleType, tool_cls: str = PLAIN,
              ghidra_cls: str = PLAIN, rows: list | None = None) -> tuple[World, dict, dict]:
    """FE's last instruction in both tables at one span with differing bytes; G dependent."""
    w = World(root, tag, S).approved(g_calls_b() if rows is None else rows)
    tool = w.supp("tool", [ins(FE, tool_cls, bytes="cc" * 5)])
    ghidra = w.supp("ghidra", [ins(FE, ghidra_cls)])
    return w, tool, ghidra


def case_bd35b(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD35b: two links under bytes_not_reconciled; F bytes_not_reconciled_only, marked."""
    w, tool, ghidra = bnr_world(root, "bd35b", S)
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    ok = "c3" in rec["builds"] and hx(FE) not in added(rec, "c3")
    for b in ("c12", "joint"):
        build = rec["builds"][b]
        lv = build["links_by_side_value"]["bytes_not_reconciled"]
        ok = ok and (added(rec, b) == {hx(FE): "bytes_not_reconciled_only"}
                     and marks(rec, b) == {hx(FE): True}
                     and lv["count"] == 2 and sorted(x["held_by"] for x in lv["links"])
                     == ["ghidra", "tool"]
                     and all(build["added_by_side"][h] == 0
                             for h in ("both", "tool_only", "ghidra_only"))
                     and all(link_counts(build)[v] == 0
                             for v in ("both", "tool_only", "ghidra_only"))
                     and build["open_rows"]["by_reason"]["bytes_not_reconciled"] == 1
                     and build["open"] is True
                     and build["seven_fields"]["direction"] == "softer"
                     and build["seven_fields"]["reviewer_disposition_required"] is True)
    return ok, f"{added(rec, 'c12')}; marks {marks(rec, 'c12')}; " \
               f"{link_counts(rec['builds']['c12'])}"


def case_bd35c(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD35c: one side's class falls through: one link of its side, bytes_not_reconciled_only."""
    out = []
    for tag, tool_cls, ghidra_cls, holder in (("bd35c", PLAIN, "NEAR_INDIRECT_JUMP", "tool"),
                                              ("bd35cm", "NEAR_INDIRECT_JUMP", PLAIN, "ghidra")):
        w, tool, ghidra = bnr_world(root, tag, S, tool_cls, ghidra_cls)
        rec, stop = w.run(tool, ghidra)
        if rec is None:
            return False, stop
        c12 = rec["builds"]["c12"]
        lv = c12["links_by_side_value"]["bytes_not_reconciled"]
        reasons = c12["open_rows"]["by_reason"]
        out.append(lv["count"] == 1 and [x["held_by"] for x in lv["links"]] == [holder]
                   and added(rec, "c12") == {hx(FE): "bytes_not_reconciled_only"}
                   and reasons["bytes_not_reconciled"] == 1
                   and reasons["canonical_class_disagreement"] == 0)
    return all(out), str(out)


def case_bd35d(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD35d: a one-sided link then a link at a span of differing bytes: both functions
    bytes_not_reconciled_only, marked; one open row by each reason."""
    w = World(root, "bd35d", S).approved(g_calls_b())
    tool = w.supp("tool", [ins(F2, PLAIN), ins(FE, PLAIN, bytes="cc" * 5)])
    ghidra = w.supp("ghidra", [ins(FE, PLAIN)])
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    want = {hx(F2): "bytes_not_reconciled_only", hx(FE): "bytes_not_reconciled_only"}
    reasons = c12["open_rows"]["by_reason"]
    ok = (added(rec, "c12") == want and marks(rec, "c12") == {hx(F2): True, hx(FE): True}
          and reasons["one_sided_span"] == 1 and reasons["bytes_not_reconciled"] == 1)
    return ok, f"{added(rec, 'c12')}; {reasons}"


def case_bd35e(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD35e: the mark on F (tool_only) and H (bytes_not_reconciled_only), not on F1."""
    w = World(root, "bd35e", S, barred=(B, B2),
              extra={B2: [(B2, B2 + 0xFF)], G2: [(G2, G2 + 0xFF)]}).approved(
        [*g_calls_b(), call_row(G2, G2 + 0x10, B2), call_row(FE, FE + 0x10, H)])
    tool = w.supp("tool", [ins(FE, PLAIN), ins(FN, PLAIN), ins(H, PLAIN, bytes="cc" * 5)])
    ghidra = w.supp("ghidra", [ins(FE, "NEAR_INDIRECT_JUMP"), ins(FN, "NEAR_INDIRECT_JUMP"),
                               ins(H, PLAIN)])
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    ok = (added(rec, "c12") == {hx(FE): "tool_only", hx(FN): "tool_only",
                                hx(H): "bytes_not_reconciled_only"}
          and marks(rec, "c12") == {hx(FE): True, hx(FN): False, hx(H): True}
          and c12["depends_on_bytes_not_reconciled_span_count"] == 2)
    return ok, f"{added(rec, 'c12')}; marks {marks(rec, 'c12')}"


def kc_disagreement(root: str, tag: str, S: ModuleType, tool_n: int = 5,
                    tool_bytes: str | None = None) -> tuple[World, dict, dict]:
    """The set-up of BD14e: a direct call of FE with an entry (reported K + 0x10, not barred);
    the architectural address G's entry, G dependent; the tool side holds FE -> G."""
    tool_row = [FE, END[FE], tool_n, "call", [K], None]
    w = World(root, tag, S).approved([*g_calls_b(), tool_row],
                                     [*g_calls_b(), call_row(FE, END[FE], K, K + 0x10)])
    more = {"n": tool_n, "bytes": tool_bytes or "90" * tool_n}
    tool = w.supp("tool", [ins(FE, "DIRECT_CALL", **more)])
    ghidra = w.supp("ghidra", [ins(FE, "DIRECT_CALL")])
    return w, tool, ghidra


def withheld_ok(build: dict, kind: str) -> bool:
    """One withheld link of the tool side at FE, its fields and its counts."""
    wl = build["withheld_links"]
    link = wl["links"][0] if wl["links"] else {}
    return (wl["count"] == 1 and len(wl["links"]) == 1
            and wl["by_instruction_kind"] == {**dict.fromkeys(SIX_KINDS, 0), kind: 1}
            and link.get("status") == WITHHELD_STATUS
            and link.get("function") == hx(FE) and link.get("instruction") == hx(END[FE]))


def case_bd14e(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD14e: the tool side's link at the entry's instruction withheld, listed, not followed."""
    w, tool, ghidra = kc_disagreement(root, "bd14e", S)
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    ok = True
    for b in ("c12", "joint"):
        build = rec["builds"][b]
        link = build["withheld_links"]["links"][0] if build["withheld_links"]["links"] else {}
        dis = build["fallthrough_address_disagreements"]
        ok = ok and (not added(rec, b) and link_counts(build)["tool_only"] == 0
                     and build["added_by_side"]["tool_only"] == 0
                     and withheld_ok(build, "DIRECT_CALL")
                     and link.get("architectural_fallthrough_address") == hx(G)
                     and link.get("target_function_entry") == hx(G)
                     and link.get("ghidra_reported_fallthrough_address") == hx(K + 0x10)
                     and link.get("ghidra_reported_target_owner_or_owners") == [hx(K)]
                     and build["followed_fallthrough_links"]["tool"]["total"] == 0
                     and len(dis) == 1 and dis[0]["approved_fall_through_link_records"] == 0
                     and build["open_rows"]["by_reason"] == {
                         **dict.fromkeys(S.OPEN_REASONS, 0),
                         "fallthrough_address_disagreement": 1}
                     and build["open"] is True
                     and build["seven_fields"]["direction"] == "softer"
                     and build["seven_fields"]["reviewer_disposition_required"] is True)
    return ok, f"{added(rec, 'c12')}; withheld {rec['builds']['c12']['withheld_links']}"[:500]


def case_bd14f(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD14f: withheld under another length (never one_sided_span) and under differing bytes
    (never bytes_not_reconciled); the rows stay open."""
    out = {}
    for tag, n, data, value, reason in (
            ("bd14f_len", 6, None, "one_sided_span", "one_sided_span"),
            ("bd14f_bytes", 5, "cc" * 5, "bytes_not_reconciled", "bytes_not_reconciled")):
        w, tool, ghidra = kc_disagreement(root, tag, S, n, data)
        rec, stop = w.run(tool, ghidra)
        if rec is None:
            return False, f"{tag}: {stop}"
        c12 = rec["builds"]["c12"]
        out[tag] = (c12["withheld_links"]["count"] == 1 and link_counts(c12)[value] == 0
                    and not added(rec, "c12") and c12["open_rows"]["by_reason"][reason] >= 1
                    and c12["open"] is True)
    return all(out.values()), str(out)


def case_bd14g(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD14g: the architectural address in H's body (not dependent), the reported in G's
    (dependent): accepted; nothing added; the tool side's link QH -> H withheld; softer."""
    w = World(root, "bd14g", S).approved([*g_calls_b(), call_row(QH, END[QH], K)],
                                         [*g_calls_b(), call_row(QH, END[QH], K, G + 0x10)])
    rec, stop = w.run(w.supp("tool", [ins(QH, "DIRECT_CALL")]),
                      w.supp("ghidra", [ins(QH, "DIRECT_CALL")]))
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    dis = c12["fallthrough_address_disagreements"]
    ok = (all(not added(rec, b) for b in ("c3", "c12", "joint")) and len(dis) == 1
          and dis[0]["architectural_target_owner_or_owners"] == [hx(H)]
          and dis[0]["project_reported_target_owner_or_owners"] == [hx(G)]
          and dis[0]["approved_fall_through_link_records"] == 0
          and c12["withheld_links"]["count"] == 1
          and c12["withheld_links"]["links"][0]["target_function_entry"] == hx(H)
          and c12["seven_fields"]["direction"] == "softer"
          and c12["seven_fields"]["reviewer_disposition_required"] is True
          and c12["seven_fields"]["affected_entry_list_sha256"] == S.lines_sha([]))
    return ok, f"{len(dis)} entry; withheld {c12['withheld_links']['count']}"


def case_bd22g(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22g: an entry outside the scope test -> STOP (no other body; a barred body alone); a
    row whose reported address alone lies in G's body: no entry, one record outside."""
    w = World(root, "bd22g", S).approved(g_calls_b())
    plain = w.supp("ghidra", [])

    def inject(f: int) -> str:
        entry = w.disagreement(f, END[f], 5, PLAIN, "90" * 5, G + 0x10, "fixture (FALL_THROUGH)")
        given = {**plain, "fallthrough_address_disagreements": [entry]}
        return w.run(w.supp("tool", []), given)[1]
    stop_none, stop_barred = inject(M), inject(X2)
    w3 = World(root, "bd22g_row", S).approved([*g_calls_b(), call_row(M, END[M], K)],
                                              [*g_calls_b(), call_row(M, END[M], K, G + 0x10)])
    ghidra = w3.supp("ghidra", [ins(M, "DIRECT_CALL")])
    rec, stop = w3.run(w3.supp("tool", [ins(M, "DIRECT_CALL")]), ghidra)
    ok = (stop_none.startswith("[STOP]") and stop_barred.startswith("[STOP]") and rec is not None
          and not rec["builds"]["c12"]["fallthrough_address_disagreements"]
          and rec[OUTSIDE]["count"] == 1
          and rec["builds"]["c12"]["open_rows"]["by_reason"]["fallthrough_address_disagreement"]
          == 0)
    return ok, f"none: {stop_none[:60]}; barred: {stop_barred[:60]}; row: {stop or 'accepted'}"


def case_bd22h(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22h: an entry without a row accepted, listed in full; the tool side's link withheld;
    nothing added; one open row by reason (1); (c3) as without the entry; near indirect call."""
    out = []
    for cls in (PLAIN, "NEAR_INDIRECT_CALL"):
        w, tool, ghidra = plain_disagreement(root, f"bd22h_{cls[:4]}", S, cls)
        rec, stop = w.run(tool, ghidra)
        base, stop2 = w.run(tool, w.supp("ghidra", [ins(FE, cls)]))
        if rec is None or base is None:
            return False, stop or stop2
        good = rec["builds"]["c3"] == base["builds"]["c3"]
        for b in ("c12", "joint"):
            build = rec["builds"][b]
            dis = build["fallthrough_address_disagreements"]
            good = good and (
                len(dis) == 1 and set(dis[0]) == {*S.DISAGREEMENT_FIELDS, "has_approved_row",
                                                  "in_body_end_inventory",
                                                  "approved_fall_through_link_records"}
                and dis[0]["has_approved_row"] is False and dis[0]["in_body_end_inventory"] is True
                and dis[0]["approved_fall_through_link_records"] == 0
                and build["disagreements_by_approved_row"] == {"with_approved_row": 0,
                                                               "without_approved_row": 1}
                and build["followed_fallthrough_links"]["ghidra"]["total"] == 0
                and build["followed_fallthrough_links"]["tool"]["total"] == 0
                and build["withheld_links"]["count"] == 1
                and withheld_ok(build, cls)
                and hx(FE) not in added(rec, b)
                and build["open"] is True
                and build["open_rows"]["by_reason"] == {
                    **dict.fromkeys(S.OPEN_REASONS, 0), "fallthrough_address_disagreement": 1}
                and build["seven_fields"]["direction"] == "softer"
                and build["seven_fields"]["reviewer_disposition_required"] is True)
        out.append(good)
    return all(out), str(out)


def case_bd32c(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD32c: the tool input not given (or a conflict report), the Ghidra file with an entry:
    stopped builds state the entry in full, one open row by reason (1), no withheld list."""
    w, _tool, ghidra = plain_disagreement(root, "bd32c", S)
    entries = [{"source_function": FN, "instruction_address": END[FN], "instruction_length": 5,
                "instruction_bytes": "ff" * 5, "canonical_class": "UNCLASSIFIED_CONTROL_TRANSFER",
                "architectural_next_address": END[FN] + 5,
                "targets": [{"target_function_entry": G, "target_is_entry": False}]}]
    one, stop_one = w.run(None, ghidra)
    mixed, stop_mixed = w.run(w.conflict("tool", entries), ghidra)
    if one is None or mixed is None:
        return False, stop_one or stop_mixed
    out = {}
    for name, rec, conflict in (("not given", one, 0), ("conflict", mixed, 1)):
        good = True
        for b in ("c12", "joint"):
            build = rec["builds"][b]
            dis = build.get("fallthrough_address_disagreements", [])
            good = good and (build["formed"] is False and "withheld_links" not in build
                             and len(dis) == 1 and dis[0]["has_approved_row"] is False
                             and dis[0]["in_body_end_inventory"] is True
                             and dis[0]["approved_fall_through_link_records"] == 0
                             and build["open_rows"]["by_reason"] == {
                                 **dict.fromkeys(S.OPEN_REASONS, 0),
                                 "fallthrough_address_disagreement": 1,
                                 "unclassified_transfer_stop": conflict})
        out[name] = good
    return all(out.values()), str(out)


def case_bd35f(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD35f: a conditional jump at a span of differing bytes: F added in (c12) and the joint
    build, never in (c3); (c3) equals the run without the supplementary files, also where the
    jump is a transfer of (c3)."""
    w, tool, ghidra = bnr_world(root, "bd35f", S, "CONDITIONAL_DIRECT_JUMP",
                                "CONDITIONAL_DIRECT_JUMP",
                                [*g_calls_b(), [FE, END[FE], 5, "cond", [K], None]])
    rec, stop = w.run(tool, ghidra)
    bare, stop2 = w.run(None, None)
    rows2 = [*g_calls_b(), call_row(K, K + 0x10, B), [FE, END[FE], 5, "cond", [K + 0x20], None]]
    w2, tool2, ghidra2 = bnr_world(root, "bd35f_c3", S, "CONDITIONAL_DIRECT_JUMP",
                                   "CONDITIONAL_DIRECT_JUMP", rows2)
    rec2, stop3 = w2.run(tool2, ghidra2)
    bare2, stop4 = w2.run(None, None)
    if None in (rec, bare, rec2, bare2):
        return False, stop or stop2 or stop3 or stop4
    c3_2 = rec2["builds"]["c3"]
    ok = (all(added(rec, b) == {hx(FE): "bytes_not_reconciled_only"}
              and marks(rec, b) == {hx(FE): True} for b in ("c12", "joint"))
          and hx(FE) not in added(rec, "c3") and rec["builds"]["c3"] == bare["builds"]["c3"]
          and c3_2 == bare2["builds"]["c3"] and hx(FE) in added(rec2, "c3")
          and marks(rec2, "c3")[hx(FE)] is False
          and c3_2["added_by_side"]["bytes_not_reconciled_only"] == 0)
    return ok, f"{added(rec, 'c12')}; (c3) with transfer {added(rec2, 'c3')}"


def outside_world(root: str, tag: str, S: ModuleType) -> tuple[World, dict, dict]:
    """BD22i: one record outside the scope at M (no other owner of the architectural address;
    the reported address in G's body, G dependent), no entry, no row at M."""
    w = World(root, tag, S).approved(g_calls_b())
    tool = w.supp("tool", [])
    ghidra = w.supp("ghidra", [ins(M, PLAIN, ff=G + 0x10)])
    return w, tool, ghidra


def case_bd22i(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22i: the record accepted and stated at the top level; no open row; nothing added; the
    builds equal those with the list empty; stated also where no build is formed."""
    w, tool, ghidra = outside_world(root, "bd22i", S)
    rec, stop = w.run(tool, ghidra)
    empty, stop2 = w.run(tool, {**ghidra, OUTSIDE: []})
    alone, stop3 = w.run(None, ghidra)
    if None in (rec, empty, alone):
        return False, stop or stop2 or stop3
    listed = rec[OUTSIDE]
    record = listed["records"][0] if listed["records"] else {}
    ok = (listed["count"] == 1 and record.get("scope_status") == "OUTSIDE_C12_SCOPE"
          and record.get("scope_exclusion_reason") == "ARCHITECTURAL_TARGET_HAS_NO_NONBARRED_OWNER"
          and record.get("architectural_target_owners_barred") == []
          and record.get("project_reported_target_owners_barred") == [False]
          and set(record) == set(S.OUTSIDE_FIELDS)
          and not rec["builds"]["c12"]["fallthrough_address_disagreements"]
          and rec["builds"]["c12"]["open_rows"]["total"] == 0
          and all(not added(rec, b) for b in ("c3", "c12", "joint"))
          and rec["builds"] == empty["builds"] and empty[OUTSIDE]["count"] == 0
          and alone[OUTSIDE] == listed and alone["builds"]["c12"]["formed"] is False)
    return ok, f"listed {listed['count']}; builds equal {rec['builds'] == empty['builds']}"


def case_bd22j(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22j: the refusals of the list outside the scope."""
    w, tool, ghidra = outside_world(root, "bd22j", S)
    record = ghidra[OUTSIDE][0]

    def with_record(**change: object) -> str:
        changed = {k: v for k, v in {**record, **change}.items() if v is not ...}
        return w.run(tool, {**ghidra, OUTSIDE: [changed]})[1]
    in_scope = w.outside(FE, END[FE], 5, PLAIN, "90" * 5, K + 0x10, "fixture (FALL_THROUGH)")
    holder = w.outside(B, END[B], 5, PLAIN, "90" * 5, G + 0x10, "fixture (FALL_THROUGH)")
    p, d = plain_disagreement(root, "bd22j_entry", S)[0:3:2]
    entry = {**d["fallthrough_address_disagreements"][0], "scope_status": "OUTSIDE_C12_SCOPE"}
    stops = {
        "no list": w.run(tool, {k: v for k, v in ghidra.items() if k != OUTSIDE})[1],
        "no scope_status": with_record(scope_status=...),
        "other reason": with_record(scope_exclusion_reason="OTHER"),
        "open true": with_record(open=True),
        "in scope": w.run(tool, {**ghidra, OUTSIDE: [in_scope]})[1],
        "holder barred": w.run(tool, {**ghidra, OUTSIDE: [holder]})[1],
        "barred value": with_record(project_reported_target_owners_barred=[True]),
        "entry with scope_status": p.run(p.supp("tool", [ins(FE, PLAIN)]), {
            **d, "fallthrough_address_disagreements": [entry]})[1]}
    missed = [k for k, v in stops.items() if not v.startswith("[STOP]")]
    return not missed, f"{len(stops)} refusals; not stopped: {missed or 'none'}"


def case_bd14h(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD14h: a tool link of another length at the start of a record outside the scope: not
    withheld; one_sided_span, followed; F one_sided_span_only; the record listed."""
    w = World(root, "bd14h", S, extra={F4: [(F4, F4 + 0xF9)]}).approved(
        [*g_calls_b(), call_row(FN, FN + 0x10, B)])
    tool = w.supp("tool", [ins(F4, PLAIN, n=11)])
    ghidra = w.supp("ghidra", [ins(F4, PLAIN, ff=G + 0x10)])
    rec, stop = w.run(tool, ghidra)
    if rec is None:
        return False, stop
    c12 = rec["builds"]["c12"]
    ok = (len(ghidra[OUTSIDE]) == 1 and rec[OUTSIDE]["count"] == 1
          and c12["withheld_links"]["count"] == 0 and link_counts(c12)["one_sided_span"] == 1
          and added(rec, "c12") == {hx(F4): "one_sided_span_only"}
          and len(c12["unreconciled_spans"]) == 1 and c12["unreconciled_spans"][0]["open"] is True)
    return ok, f"{added(rec, 'c12')}; withheld {c12['withheld_links']['count']}"


def case_bd14i(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD14i: the approved row's own fall-through into a barred body stays in every build; F
    in none of `added_dependents`; approved_fall_through_link_records one (zero where the
    recorded address lies in no barred body)."""
    out = {}
    for tag, reported, want in (("bd14i", B + 0x10, 1), ("bd14i_zero", K + 0x10, 0)):
        w = World(root, tag, S, barred=(B, B2), extra={B2: [(B2, B2 + 0xFF)]}).approved(
            [call_row(G, G + 0x10, B2), call_row(FE, END[FE], K)],
            [call_row(G, G + 0x10, B2), call_row(FE, END[FE], K, reported)])
        rec, stop = w.run(w.supp("tool", [ins(FE, "DIRECT_CALL")]),
                          w.supp("ghidra", [ins(FE, "DIRECT_CALL")]))
        if rec is None:
            return False, f"{tag}: {stop}"
        approved = {d["entry"] for d in read_json(w.record)["dependents"]}
        good = (hx(FE) in approved) is bool(want)
        for b in ("c12", "joint"):
            build = rec["builds"][b]
            dis = build["fallthrough_address_disagreements"]
            good = good and (
                hx(FE) not in added(rec, b) and len(dis) == 1
                and dis[0]["has_approved_row"] is True
                and dis[0]["approved_fall_through_link_records"] == want
                and build["withheld_links"]["count"] == 1
                and build["followed_fallthrough_links"]["tool"]["total"] == 0
                and build["open_rows"]["by_reason"] == {
                    **dict.fromkeys(S.OPEN_REASONS, 0), "fallthrough_address_disagreement": 1}
                and build["open"] is True and build["seven_fields"]["direction"] == "softer"
                and build["seven_fields"]["reviewer_disposition_required"] is True)
        out[tag] = good and hx(FE) not in added(rec, "c3")
    return all(out.values()), str(out)


def case_bd22k(root: str, S: ModuleType) -> tuple[bool, str]:
    """BD22k: a record whose reported address lies in a barred body alone: accepted, the barred
    value true; the builds as with the list empty, F approved and never added; a record whose
    reported address has no owner other than the holder -> STOP."""
    w = World(root, "bd22k", S).approved([*g_calls_b(), call_row(M, END[M], K)],
                                         [*g_calls_b(), call_row(M, END[M], K, B + 0x10)])
    tool = w.supp("tool", [ins(M, "DIRECT_CALL")])
    ghidra = w.supp("ghidra", [ins(M, "DIRECT_CALL")])
    rec, stop = w.run(tool, ghidra)
    empty, stop2 = w.run(tool, {**ghidra, OUTSIDE: []})
    if rec is None or empty is None:
        return False, stop or stop2
    own = {**ghidra[OUTSIDE][0], "project_reported_fallthrough_address_or_null": M + 0x10,
           "project_reported_target_owner_or_owners": [],
           "project_reported_target_owners_barred": []}
    _, stop_own = w.run(tool, {**ghidra, OUTSIDE: [own]})
    nowhere = {**own, "project_reported_fallthrough_address_or_null": 0x90000}
    _, stop_nowhere = w.run(tool, {**ghidra, OUTSIDE: [nowhere]})
    approved = {d["entry"] for d in read_json(w.record)["dependents"]}
    listed = rec[OUTSIDE]
    ok = (listed["count"] == 1
          and listed["records"][0]["project_reported_target_owners_barred"] == [True]
          and rec["builds"]["c12"]["open_rows"]["total"] == 0
          and rec["builds"] == empty["builds"] and hx(M) in approved
          and all(hx(M) not in added(rec, b) for b in ("c3", "c12", "joint"))
          and stop_own.startswith("[STOP]") and stop_nowhere.startswith("[STOP]"))
    return ok, f"listed {listed['count']}; own: {stop_own[:60]}; nowhere: {stop_nowhere[:60]}"


def run_manifest() -> dict:
    """The run manifest of this run (P14.4 of tools/PYTHON_STYLE.md)."""
    return {"python_version": platform.python_version(), "python_minimum": "3.13",
            "execution_environment": "analysis", "version_specific_dependencies": [],
            "script_sha256": sha256_file(os.path.abspath(__file__)), "third_party_packages": {},
            "native_identities": {}, "external_executables": [
                {"path": PY, "version": "the analysis environment's interpreter",
                 "sha256": sha256_file(PY)}]}


def main(argv: Sequence[str] | None = None) -> int:
    """Run every declared case; write the Ledger result unless --no-ledger."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--script", default=os.path.join(GH, "r118_dependents_diagnostic.py"))
    parser.add_argument("--no-ledger", action="store_true")
    args = parser.parse_args(argv)
    cases = Cases()
    cases.run("expected-ids", case_expected_ids)
    script = load_module(args.script, "r118_dependents_diagnostic_ut")
    root = tempfile.mkdtemp(prefix="r118_diag_fx_")
    table: Mapping[str, Callable[[str, ModuleType], tuple[bool, str]]] = {
        "BD1": case_bd1, "BD2": case_bd2, "BD3": case_bd3, "BD4": case_bd4, "BD5": case_bd5,
        "BD6": case_bd6, "BD7": case_bd7, "BD8": case_bd8, "BD9": case_bd9, "BD11": case_bd11,
        "BD12b": case_bd12b, "BD13": case_bd13,
        "BD16": case_bd16, "BD17": case_bd17, "BD19": case_bd19,
        "BD20": case_bd20, "BD21": case_bd21, "BD22": case_bd22,
        "BD28": case_bd28, "BD29": case_bd29, "BD30": case_bd30, "BD31": case_bd31,
        "BD32": case_bd32, "BD33": case_bd33, "BD34": case_bd34, "BD35": case_bd35,
        "BD36": case_bd36, "BD38": case_bd38, "BD39": case_bd39, "BD40": case_bd40,
        "BD41": case_bd41, "BD42": case_bd42, "BD14d": case_bd14d, "BD18c": case_bd18c,
        "BD18f": case_bd18f, "BD18g": case_bd18g, "BD18h": case_bd18h,
        "BD22e": case_bd22e, "BD22f": case_bd22f,
        "BD23b": case_bd23b, "BD32b": case_bd32b, "BD33b": case_bd33b, "BD38b": case_bd38b,
        "BD41b": case_bd41b, "BD18i": case_bd18i, "BD35b": case_bd35b, "BD35c": case_bd35c,
        "BD35d": case_bd35d, "BD35e": case_bd35e, "BD14e": case_bd14e, "BD14f": case_bd14f,
        "BD14g": case_bd14g, "BD22g": case_bd22g, "BD22h": case_bd22h, "BD32c": case_bd32c,
        "BD35f": case_bd35f, "BD22i": case_bd22i, "BD22j": case_bd22j, "BD14h": case_bd14h,
        "BD14i": case_bd14i, "BD22k": case_bd22k}
    try:
        cases.run("LAYOUT", lambda: case_layout(script))
        for cid, fn in table.items():
            cases.run(cid, lambda fn=fn: fn(root, script))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(r["ok"] for r in cases.rows)
    print(f"{passed}/{len(cases.rows)} OK")
    if not args.no_ledger:
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
        result = {"artifact": "r118_dependents_diagnostic_fixture", "utc": stamp,
                  "script": args.script, "script_sha256": sha256_file(args.script),
                  "statement_sha256": sha256_file(STATEMENT),
                  "expected_files": {t: {"file": f, "sha256": sha256_file(os.path.join(NB, f))}
                                     for t, f in EXPECTED.items()},
                  "declared_cases": DECLARED_CASES, "cases": cases.rows, "passed": passed,
                  "total": len(cases.rows), "outputs": [], "run_manifest": run_manifest()}
        path = os.path.join(LEDGER, f"r118_dependents_diagnostic_fixture_{stamp}.json")
        with open(path, "x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=1)
        print("ledger:", path, sha256_file(path)[:8])
    return 0 if passed == len(cases.rows) == len(DECLARED_CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
