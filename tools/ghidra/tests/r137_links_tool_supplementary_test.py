"""Fixture test of tools/ghidra/r137_links_tool_supplementary.py, the tool-side producer copy.

Purpose: the LD cases of the tool side (HISTORY.md line 1451 part (ix), with LD48 of line 1456):
LD1-LD6, LD9-LD12 (line 1424), LD14-LD20 (line 1432), LD26, LD31 (line 1438), LD25b, LD33
(line 1441), LD12b (line 1451), LD48 (line 1456), MF3-MF6 ((c223), line 1485 (vii), in
next_batch/expected_cases_b12_line1484_1485.json), MF7 (line 1492 (vi)) and MF7b (line 1495
(ii)), both in next_batch/expected_cases_b13_line1492_1495.json, Fable-derived, taken from the
expected files
under C:/TSW_Analysis/next_batch through tests/case_lookup.py before any case runs; one
opus-derived case LAYOUT (the output's fields are those of the saved layout statement
c4_supplementary_layout_statement_r3.json, tool side). Every case runs in a guard;
DECLARED_CASES for the mutant harness. Fixtures synthetic (tests/links_supp_fixture.py): code
bytes decoded by the real desc_flow, the approved tool link file formed by the approved
producer's own row function (LD12b).

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library, capstone through desc_flow and the project's
    scripts; nothing newer than 3.13.

Inputs: the expected files, the layout statement, the copy (or a copy of it with --script), the
generator (--generator), the fixture module (--fixture).
Output: unless --no-ledger, one new file
C:/TSW_Analysis/Ledger/r137_links_tool_supplementary_fixture_<UTC>.json with the cases, the
hashes of the inputs and run_manifest. Exit 0 when every declared case is OK, else 1.

Command line:
    tools/.venv/Scripts/python.exe -I -B tools/ghidra/tests/r137_links_tool_supplementary_test.py
        [--script <copy>] [--generator <copy>] [--fixture <copy>] [--no-ledger]
"""

import argparse
import contextlib
import copy
import datetime
import glob
import hashlib
import importlib.metadata
import importlib.util
import io
import json
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import types
from collections.abc import Callable
from types import ModuleType

HERE = os.path.dirname(os.path.abspath(__file__))
GH = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(GH))
PY = os.path.join(REPO, "tools", ".venv", "Scripts", "python.exe")
RUFF = os.path.join(REPO, "tools", ".venv", "Scripts", "ruff.exe")
NB = r"C:\TSW_Analysis\next_batch"
LEDGER = r"C:\TSW_Analysis\Ledger"
STATEMENT = os.path.join(NB, "c4_supplementary_layout_statement_r3.json")
COPY = os.path.join(GH, "r137_links_tool_supplementary.py")
GENERATOR = os.path.join(NB, "r137_links_tool_supplementary_gen.py")
FIXTURE = os.path.join(HERE, "links_supp_fixture.py")
# the producers script LD17 runs (a mutant copy of it with --producer, line 1498 (vi))
PRODUCER = {"path": os.path.join(GH, "r119_input_producers.py")}
APPROVED = os.path.join(GH, "r137_links_tool.py")
APPROVED_SHA256 = "81470aa6237397634bd2b346d2f8d8afe9595e8eca49265a29ac6237608c9050"
GHIDRA_PRODUCER = "tools/ghidra/r137_links_ghidra.py"
if GH not in sys.path:
    sys.path.insert(0, GH)
# E402 kept (L5): the project's scripts are found only after their folder is on the path
import desc_flow  # noqa: E402
import r137_dependents  # noqa: E402

EXPECTED = {"T_1424": "expected_cases_line1424.json", "T_1432": "expected_cases_line1432.json",
            "T_1438": "expected_cases_line1438.json", "T_1441": "expected_cases_line1441.json",
            "T_1451": "expected_cases_line1451.json", "T_1456": "expected_cases_line1456.json",
            "T_1485_MF": "expected_cases_b12_line1484_1485.json",
            "T_1492_NF": "expected_cases_b13_line1492_1495.json",
            "T_1495_201": "expected_cases_b13_line1492_1495.json",
            "T_1498_LD17": "expected_cases_b14_line1498.json",
            "T_1501_LD17L": "expected_cases_b15_ld17l.json"}
IDS = {"T_1424": ["LD1", "LD2", "LD3", "LD4", "LD5", "LD6", "LD9", "LD10", "LD11", "LD12"],
       "T_1432": ["LD14", "LD15", "LD16", "LD17", "LD18", "LD19", "LD20"],
       "T_1438": ["LD26", "LD31"], "T_1441": ["LD25b", "LD33"], "T_1451": ["LD12b"],
       "T_1456": ["LD48"], "T_1485_MF": ["MF3", "MF4", "MF5", "MF6"], "T_1492_NF": ["MF7"],
       "T_1495_201": ["MF7b"], "T_1498_LD17": ["LD17p-a", "LD17p-b", "LD17s"],
       "T_1501_LD17L": ["LD17L"]}
DECLARED_CASES = ["expected-ids", "LAYOUT", "LD1", "LD2", "LD3", "LD4", "LD5", "LD6", "LD9",
                  "LD10", "LD11", "LD12", "LD12b", "LD14", "LD15", "LD16", "LD17", "LD18",
                  "LD19", "LD20", "LD25b", "LD26", "LD31", "LD33", "LD48", "MF3", "MF4", "MF5",
                  "MF6", "MF7", "MF7b", "LD17s", "LD17L"]
SIX = ("NOT_A_CONTROL_TRANSFER", "DIRECT_CALL", "NEAR_INDIRECT_CALL", "CONDITIONAL_DIRECT_JUMP",
       "LOOP_FAMILY_DIRECT_JUMP", "JECXZ_DIRECT_JUMP")

T = 0x401000
NOP, ICALL, RET, INT3, IJMP, RETF = b"\x90", b"\xff\xd0", b"\xc3", b"\xcc", b"\xff\xe0", b"\xcb"
JE, LOOP, JECXZ = b"\x74\x00", b"\xe2\x00", b"\xe3\x00"


def call(at: int, to: int) -> bytes:
    """A direct call at `at` to `to`."""
    return b"\xe8" + struct.pack("<i", to - (at + 5))


def jmp(at: int, to: int) -> bytes:
    """A direct jump at `at` to `to`."""
    return b"\xe9" + struct.pack("<i", to - (at + 5))


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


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


class Run:
    """The context of one test run: the copy, the generator, the fixture module, the root."""

    def __init__(self, script: ModuleType, generator: ModuleType, fixture: ModuleType,
                 root: str) -> None:
        self.S, self.G, self.FX, self.root = script, generator, fixture, root
        self.count = 0

    def world(self, code: dict, barred: tuple = (), bodies: dict | None = None):
        """A fixture world."""
        self.count += 1
        return self.FX.World(self.root, f"w{self.count}", code, barred, bodies)

    def produce(self, w, links: dict | None = None) -> tuple[int | None, str, dict]:
        """Run the copy's produce(); (exit code or None, STOP text, {kind: written data})."""
        out_dir = w.path(f"out_{len(os.listdir(w.dir))}")
        os.makedirs(out_dir)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                code = self.S.produce(desc_flow, w.ctx, w.body, w.bar, w.paths(),
                                      links or w.link_args(), out_dir)
        except SystemExit as stop:
            return None, str(stop), {"files": os.listdir(out_dir)}
        written = {}
        for path in glob.glob(os.path.join(out_dir, "*.json")):
            name = os.path.basename(path)
            kind = ("run" if "_run_" in name else "conflict" if "_conflict_" in name
                    else "supplement")
            written[kind] = read_json(path)
            written[f"{kind}_path"] = path
        return code, "", written


def pair(f: int, last: bytes, prefix: bytes = b"", g_code: bytes = RET) -> tuple[dict, int, int]:
    """F at f ending in `last`, G right after F: (code, address of last, G)."""
    body = prefix + last
    g = f + len(body)
    return {f: body, g: g_code}, f + len(prefix), g


def supplement(r: Run, w) -> tuple[dict | None, str]:
    """The supplementary file of a run, or None with the STOP text or the kind written."""
    code, stop, written = r.produce(w)
    if code != 0 or "supplement" not in written:
        return None, stop or f"exit {code}, written {sorted(written)}"
    return written["supplement"], ""


def case_expected_ids() -> tuple[bool, str]:
    """Every LD id of this test resolves once, live, in its table."""
    sys.path.insert(0, HERE)
    import case_lookup
    found = 0
    for table, ids in IDS.items():
        cases = case_lookup.lookup(case_lookup.load(os.path.join(NB, EXPECTED[table])),
                                   getattr(case_lookup, table), ids)
        found += len(cases)
    want = sum(len(v) for v in IDS.values())
    return found == want, f"{found} of {want} ids resolve in their tables"


def case_layout(r: Run) -> tuple[bool, str]:
    """LAYOUT (opus-derived): the output's fields are those of the saved statement."""
    st = read_json(STATEMENT)
    sf, cr = st["supplementary_link_file"], st["conflict_report"]
    code, _a, _g = pair(T, NOP)
    w = r.world({**code, T + 0x200: RETF, T + 0x201: RET}, barred=(T + 0x201,))
    out, stop = supplement(r, w)
    cw = r.world(pair(T, RETF)[0])
    _, _, written = r.produce(cw)
    conflict = written.get("conflict", {})
    if out is None:
        return False, stop
    checks = {
        "top": set(out) == set(sf["top_fields"]) | set(sf["top_fields_tool_only"]),
        "link": all(set(e) == set(sf["fallthrough_links_entry"])
                    for e in out["fallthrough_links"]) and bool(out["fallthrough_links"]),
        "body_end": all(set(e) == set(sf["body_end_instructions_entry"])
                        for e in out["body_end_instructions"]),
        "context": all(set(e) == set(sf["unclassified_transfer_barred_context_entry"])
                       for e in out["unclassified_transfer_barred_context"])
        and bool(out["unclassified_transfer_barred_context"]),
        "conflict": set(conflict) == set(cr["top_fields"])
        and all(set(e) == set(cr["entry"]) for e in conflict.get("entries", [])),
        "names": out["artifact"] == sf["artifact"] and out["mark"] == sf["mark"]
        and conflict.get("status") == cr["status"]}
    bad = [k for k, v in checks.items() if not v]
    return not bad, f"statement {sha256_file(STATEMENT)[:8]}; differing: {bad or 'none'}"


def case_ld1(r: Run) -> tuple[bool, str]:
    """LD1: a plain last instruction into G's entry: no approved row; one added row, fall."""
    code, a, _g = pair(T, NOP)
    w = r.world(code)
    out, stop = supplement(r, w)
    if out is None:
        return False, stop
    ok = out["added_rows"] == [[T, a, 1, "fall", [], None]] and out["rows"] == [] == w.rows
    return ok, f"added {out['added_rows']}; rows {out['rows']}"


def case_ld2(r: Run) -> tuple[bool, str]:
    """LD2: an indirect call at F's end: one added row of kind call."""
    code, a, _g = pair(T, ICALL)
    out, stop = supplement(r, r.world(code))
    if out is None:
        return False, stop
    return out["added_rows"] == [[T, a, 2, "call", [], None]], str(out["added_rows"])


def case_ld3(r: Run) -> tuple[bool, str]:
    """LD3: a direct call at F's end into G's entry: the approved row alone, not added."""
    h = T + 0x800
    code, a, _g = pair(T, call(T, h))
    w = r.world({**code, h: RET})
    out, stop = supplement(r, w)
    if out is None:
        return False, stop
    links = out["fallthrough_links"]
    ok = (out["added_rows"] == [] and out["rows"] == [[T, a, 5, "call", [h], None]]
          and [e["row_source"] for e in links] == ["approved"])
    return ok, f"rows {out['rows']}; added {out['added_rows']}"


def case_ld4(r: Run) -> tuple[bool, str]:
    """LD4: a direct jump, an indirect jump, a return or a trap at F's end: no added row."""
    out_ok = {}
    h = T + 0x800
    for name, last in (("jmp", jmp(T, h)), ("ijmp", IJMP), ("ret", RET), ("trap", INT3)):
        code, _a, _g = pair(T, last)
        out, stop = supplement(r, r.world({**code, h: RET}))
        if out is None:
            return False, f"{name}: {stop}"
        out_ok[name] = out["added_rows"] == [] and out["fallthrough_links"] == []
    return all(out_ok.values()), str(out_ok)


def case_ld5(r: Run) -> tuple[bool, str]:
    """LD5: the next address in no body, or in another range of F's own body: no added row."""
    lone = r.world({T: NOP})
    split = r.world({T: NOP, T + 1: RET}, bodies={T: [(T, T), (T + 1, T + 1)]})
    out_ok = []
    for w in (lone, split):
        out, stop = supplement(r, w)
        if out is None:
            return False, stop
        out_ok.append(out["added_rows"] == [] and out["fallthrough_links"] == [])
    return all(out_ok), str(out_ok)


def case_ld6(r: Run) -> tuple[bool, str]:
    """LD6: one of F and G barred: the approved row (fall), not added."""
    out_ok = []
    for which in ("g", "f"):
        code, a, g = pair(T, NOP)
        out, stop = supplement(r, r.world(code, barred=(g if which == "g" else T,)))
        if out is None:
            return False, stop
        out_ok.append(out["rows"] == [[T, a, 1, "fall", [], None]] and out["added_rows"] == []
                      and out["fallthrough_links"] == [])
    return all(out_ok), str(out_ok)


def two_call_world(r: Run):
    """F and K each call H: two approved rows."""
    h = T + 0x20
    return r.world({T: call(T, h) + RET, T + 0x10: call(T + 0x10, h) + RET, h: RET})


def case_ld9(r: Run) -> tuple[bool, str]:
    """LD9: rows equal to the approved file -> written; missing, changed, moved, further ->
    STOP each, no file."""
    w = two_call_world(r)
    out, stop = supplement(r, w)
    rows = w.rows
    changed = copy.deepcopy(rows)
    changed[0][2] = 6
    variants = {"missing": rows[1:], "changed": changed, "moved": rows[::-1],
                "further": [*rows, [T + 0x20, T + 0x20, 1, "fall", [], None]]}
    stops = {}
    for name, bad in variants.items():
        w.write_links(tool=w.link_file("tool", bad))
        code, text, written = r.produce(w)
        stops[name] = code is None and "(c139)" in text and not written["files"]
    ok = out is not None and len(rows) == 2 and all(stops.values())
    return ok, f"written {out is not None} {stop}; stops {stops}"


def case_ld10(r: Run) -> tuple[bool, str]:
    """LD10: another function list (content, file), bar list, decoder, program, out-of-body
    file -> STOP each, no file."""
    w = two_call_world(r)
    stops = {}
    for key, value in (("function_list_sha256", "0" * 64), ("function_list_file_sha256", "0" * 64),
                       ("bar_list_sha256", "0" * 64), ("decoder", "desc_flow.py other"),
                       ("exe_sha256", "f" * 64), ("oob_file_sha256", "0" * 64)):
        w.write_links(tool=w.link_file("tool", w.rows, **{key: value}))
        code, text, written = r.produce(w)
        stops[key] = code is None and text.startswith("[STOP]") and not written["files"]
    return all(stops.values()), str(stops)


def case_ld11(r: Run) -> tuple[bool, str]:
    """LD11: not `r137_links`; the approved loader refuses it; mark, approved hash, complete."""
    w = two_call_world(r)
    code, stop, written = r.produce(w)
    out = written.get("supplement")
    if out is None:
        return False, stop
    try:
        r137_dependents.load_links(written["supplement_path"], "tool", out["function_list_sha256"],
                                   out["function_list_file_sha256"], out["bar_list_sha256"])
        refused = False
    except SystemExit:
        refused = True
    ok = (out["artifact"] != "r137_links" and refused and out["mark"] == "DIAGNOSTIC_ONLY"
          and out["approved_links"]["tool"]["sha256"] == sha256_file(w.links["tool"])
          and out["fall_through_rows_complete"] is True and code == 0)
    return ok, f"artifact {out['artifact']}; refused {refused}"


def case_ld12(r: Run) -> tuple[bool, str]:
    """LD12: the copy's text is the approved text with the stated replacements; a count other
    than the matches -> STOP; the approved producers have their hashes of before."""
    with open(APPROVED, encoding="utf-8", newline="") as handle:
        approved_text = handle.read()
    text, _stated = r.G.form(approved_text, r.G.GROUPS)
    with open(COPY, encoding="utf-8", newline="") as handle:
        equal = handle.read() == text
    wrong = {g: [(n, o, nw, c + 1) for n, o, nw, c in items] for g, items in r.G.GROUPS.items()}
    try:
        r.G.form(approved_text, wrong)
        miscount = False
    except r.G.Stop:
        miscount = True
    head = subprocess.run(["git", "show", f"HEAD:{GHIDRA_PRODUCER}"], capture_output=True,
                          cwd=REPO, check=False).stdout
    ghidra_same = hashlib.sha256(head).hexdigest() == sha256_file(
        os.path.join(REPO, *GHIDRA_PRODUCER.split("/")))
    ok = equal and miscount and sha256_file(APPROVED) == APPROVED_SHA256 and ghidra_same
    return ok, f"equal {equal}; miscount stopped {miscount}; ghidra producer unchanged " \
               f"{ghidra_same}"


def case_ld12b(r: Run) -> tuple[bool, str]:
    """LD12b: two named groups, every replacement with its count; the copy has no lint
    finding; the fixture's approved file is formed by the approved producer's own function."""
    stated = r.G.check_groups(r.G.GROUPS)
    groups_ok = ({g for g, *_ in stated} == {"BEHAVIOUR", "FORM"}
                 and all(isinstance(c, int) and c >= 1 for *_, c in stated))
    refused = {}
    for name, bad in (("third group", {**r.G.GROUPS, "OTHER": r.G.GROUPS["FORM"][:1]}),
                      ("no count", {"BEHAVIOUR": r.G.GROUPS["BEHAVIOUR"],
                                    "FORM": [i[:3] for i in r.G.GROUPS["FORM"]]})):
        try:
            r.G.check_groups(bad)
            refused[name] = False
        except r.G.Stop:
            refused[name] = True
    lint = subprocess.run([RUFF, "check", "--config", "ruff.toml", "--no-cache", COPY],
                          capture_output=True, text=True, cwd=REPO, check=False)
    if sha256_file(APPROVED) != APPROVED_SHA256:
        return False, "the approved producer is not the one of before"
    approved = load_module(APPROVED, "r137_links_tool_ld12b")
    w = two_call_world(r)
    formed = approved.link_rows(desc_flow, w.ctx, w.body, w.barred)
    fixture_ok = read_json(w.links["tool"])["rows"] == formed and bool(formed)
    ok = groups_ok and all(refused.values()) and lint.returncode == 0 and fixture_ok
    return ok, f"groups {groups_ok}; refused {refused}; lint exit {lint.returncode}; fixture " \
               f"rows by the approved function {fixture_ok}"


def case_ld14(r: Run) -> tuple[bool, str]:
    """LD14: rows byte for byte with their SHA-256; an approved row in added_rows or an added
    row in rows (the approved file lacking it, or holding it) -> STOP; equal content in
    another serialisation -> STOP."""
    h = T + 0x800
    code, a, _g = pair(T, NOP)
    w = r.world({**code, T + 0x10: call(T + 0x10, h) + RET, h: RET})
    out, stop = supplement(r, w)
    want = hashlib.sha256(json.dumps(w.rows, separators=(",", ":")).encode("utf-8")).hexdigest()
    stops = {}
    for name, rows in (("approved row moved out", []),
                       ("added row in rows", sorted([*w.rows, [T, a, 1, "fall", [], None]]))):
        w.write_links(tool=w.link_file("tool", rows))
        code_, text, written = r.produce(w)
        stops[name] = code_ is None and text.startswith("[STOP]") and not written["files"]
    floats = copy.deepcopy(w.rows)
    floats[0][1] = float(floats[0][1])
    w.write_links(tool=w.link_file("tool", floats))
    code_, text, written = r.produce(w)
    stops["another serialisation"] = code_ is None and "(c143)" in text
    ok = (out is not None and out["rows"] == w.rows and out["rows_serialisation_sha256"] == want
          and all(stops.values()))
    return ok, f"written {out is not None} {stop}; stops {stops}"


def case_ld15(r: Run) -> tuple[bool, str]:
    """LD15: an added row with a direct target, a class that does not fall through, a next
    address in its own body or in no body, a barred function, or equal to an approved row ->
    STOP each."""
    h = T + 0x800
    body = {T: [(T, T)], T + 1: [(T + 1, T + 1)], h: [(h, h)], T + 0x40: [(T + 0x40, T + 0x41)]}
    approved = [[h, h, 1, "fall", [], None]]
    rows = {"direct target": [T, T, 1, "fall", [h], None],
            "no fall-through": [T, T, 1, "nofall", [], None],
            "own body": [T + 0x40, T + 0x40, 1, "fall", [], None],
            "no body": [h, h, 1, "fall", [], None],
            "barred": [T, T, 1, "fall", [], None],
            "approved row": [h, h, 1, "fall", [], None]}
    stops = {}
    for name, row in rows.items():
        barred = {T + 1} if name == "barred" else set()
        given = approved if name == "approved row" else []
        try:
            r.S.check_added([row], body, barred, given)
            stops[name] = False
        except SystemExit as stop:
            stops[name] = "(c147)" in str(stop)
    try:
        r.S.check_added([[T, T, 1, "fall", [], None]], body, set(), [])
        good = True
    except SystemExit:
        good = False
    return all(stops.values()) and good, f"good {good}; {stops}"


def case_ld16(r: Run) -> tuple[bool, str]:
    """LD16: both approved files named; the other side's file not given, or of another
    function list, bar list or program -> STOP each."""
    w = two_call_world(r)
    code, stop, written = r.produce(w)
    out = written.get("supplement", {})
    named = {s: out.get("approved_links", {}).get(s, {}).get("sha256") for s in ("tool", "ghidra")}
    good = code == 0 and named == {s: sha256_file(p) for s, p in w.links.items()}
    stops = {}
    missing = {**w.link_args(), "ghidra": (w.path("absent.json"), "0" * 64)}
    code_, text, written_ = r.produce(w, missing)
    stops["not given"] = code_ is None and text.startswith("[STOP]")
    for key in ("function_list_sha256", "bar_list_sha256", "exe_sha256"):
        w.write_links(ghidra=w.link_file("ghidra", w.rows, **{key: "0" * 64}))
        code_, text, written_ = r.produce(w)
        stops[key] = code_ is None and "(c147)" in text and not written_["files"]
    return good and all(stops.values()), f"named {good} {stop}; stops {stops}"


def refused_by(cmd: list[str], out_dir: str, naming: str = "") -> bool:
    """A loader run on the output: non-zero exit, a [STOP] line (naming `naming` when given), no
    file written."""
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600, cwd=REPO,
                            check=False)
    lines = (result.stdout + result.stderr).splitlines()
    stopped = any("[STOP]" in x and naming in x for x in lines)
    return result.returncode != 0 and stopped and not os.listdir(out_dir)


# LD17's lists; r119_input_producers.py added with its two runs (HISTORY.md line 1498 (iii))
LD17_KNOWN = {"r137_dependents.py", "r4_gap.py", "r4_reloc.py", "r137_freeze_check.py",
              "r119_input_producers.py"}
LD17_NOT_LOADERS = {"r137_links_tool.py", "r137_links_ghidra.py",
                    "r137_links_tool_supplementary.py"}


def ld17_scan(folder: str) -> set[str]:
    """LD17's saved search: the scripts of the folder holding the artifact kind or the loader."""
    found = set()
    for path in glob.glob(os.path.join(folder, "*.py")):
        name = os.path.basename(path)
        if name.startswith("_mut_"):
            continue
        with open(path, encoding="utf-8", errors="replace") as handle:
            src = handle.read()
        if '"r137_links"' in src or "load_links(" in src:
            found.add(name)
    return found


def case_ld17(r: Run) -> tuple[bool, str]:
    """LD17: every approved script that loads a link file refuses the output; the scripts are
    found by a saved search (the artifact kind or the loader's name in tools/ghidra). With
    LD17p-a and LD17p-b of line 1498 (v): the producers of item 164 run twice, once refused by
    the hash, once by the artifact kind (NI5); every `known` name has a run (opus-derived)."""
    known, not_loaders = LD17_KNOWN, LD17_NOT_LOADERS
    found = ld17_scan(GH)
    unknown = sorted(found - known - not_loaders)
    w = two_call_world(r)
    code, stop, written = r.produce(w)
    if code != 0:
        return False, stop
    sp = written["supplement_path"]
    rec = r137_dependents.build(w.fl, w.bar_path, w.links["tool"], w.links["ghidra"])
    dep = w.path("dependents.json")
    with open(dep, "w", encoding="utf-8") as handle:
        json.dump(rec, handle)
    dummy = w.path("dummy.json")
    with open(dummy, "w", encoding="utf-8") as handle:
        json.dump({}, handle)
    freezes = {}
    for label, digest in (("a", sha256_file(w.links["tool"])), ("b", sha256_file(sp))):
        freezes[label] = w.path(f"freeze_ld17p_{label}.json")
        with open(freezes[label], "w", encoding="utf-8") as handle:
            json.dump({"links": {"tool": {"sha256": digest}}}, handle)
    producer = ["--mode", "callees", "--tool-links", sp, "--function-list", w.fl]
    common = ["--function-list", w.fl, "--bar-list", w.bar_path]
    outcomes = {}
    naming = {"r119_input_producers.py LD17p-b": "NI5"}
    for name, args in (
            ("r137_dependents.py tool", [*common, "--tool-links", sp, "--ghidra-links",
                                         w.links["ghidra"]]),
            ("r137_dependents.py ghidra", [*common, "--tool-links", w.links["tool"],
                                           "--ghidra-links", sp]),
            ("r4_gap.py", [*common, "--dependents", dep, "--dependents-sha256", sha256_file(dep),
                           "--oob", dummy, "--summary-dump", dummy, "--tool-links", sp,
                           "--tool-links-sha256", sha256_file(sp)]),
            ("r4_reloc.py", [*common, "--tool-links", sp, "--ghidra-links", w.links["ghidra"],
                             "--catch", dummy]),
            ("r137_freeze_check.py", ["--freeze-record", dummy, sha256_file(dummy),
                                      "--artifacts", sp, "--no-ledger"]),
            ("r119_input_producers.py LD17p-a", [*producer, "--freeze-record", freezes["a"],
                                                 sha256_file(freezes["a"])]),
            ("r119_input_producers.py LD17p-b", [*producer, "--freeze-record", freezes["b"],
                                                 sha256_file(freezes["b"])])):
        out_dir = w.path(f"ld17_{len(outcomes)}")
        os.makedirs(out_dir)
        script = (PRODUCER["path"] if name.startswith("r119_input_producers.py")
                  else os.path.join(GH, name.split()[0]))
        tail = [] if name == "r137_freeze_check.py" else ["--out-dir", out_dir]
        outcomes[name] = refused_by([PY, "-I", "-B", script, *args, *tail], out_dir,
                                    naming.get(name, ""))
    # r4_gap.py and r4_reloc.py load link files by another route; they are run as well
    without_run = sorted(n for n in known if not any(k.split()[0] == n for k in outcomes))
    ok = not unknown and not without_run and all(outcomes.values())
    return ok, (f"found {sorted(found)}; unknown {unknown}; known without a run {without_run}; "
                f"refused {outcomes}")


def case_ld17l(r: Run) -> tuple[bool, str]:
    """LD17L (line 1501 (iv)): LD17's two lists equal, as sets, those pinned in the expected
    file; any name moved, added or dropped -> FAIL naming it."""
    with open(os.path.join(NB, EXPECTED["T_1501_LD17L"]), encoding="utf-8") as handle:
        pinned = next(c for c in json.load(handle)["cases"] if c["id"] == "LD17L")
    diff = {"known": sorted(set(LD17_KNOWN) ^ set(pinned["known"])),
            "not_loaders": sorted(set(LD17_NOT_LOADERS) ^ set(pinned["not_loaders"]))}
    return not diff["known"] and not diff["not_loaders"], f"names differing {diff}"


def case_ld17s(r: Run) -> tuple[bool, str]:
    """LD17s (line 1498 (v)): LD17's search with a further unlisted file in the folder that holds
    the artifact kind -> LD17 fails and names the file under `unknown`."""
    folder = os.path.join(r.root, f"ld17s_{len(os.listdir(r.root))}")
    os.makedirs(folder)
    with open(os.path.join(folder, "unlisted_loader.py"), "w", encoding="utf-8") as handle:
        handle.write('KIND = "r137_links"\n')
    unknown = sorted(ld17_scan(folder) - LD17_KNOWN - LD17_NOT_LOADERS)
    return unknown == ["unlisted_loader.py"], f"unknown {unknown}"


def case_ld18(r: Run) -> tuple[bool, str]:
    """LD18: instruction_kind is the decoder's class of each of the six kinds."""
    h = T + 0x800
    code: dict = {h: RET}
    want = {}
    for k, (cls, last_of) in enumerate((("NOT_A_CONTROL_TRANSFER", lambda at: NOP),
                                        ("DIRECT_CALL", lambda at: call(at, h)),
                                        ("NEAR_INDIRECT_CALL", lambda at: ICALL),
                                        ("CONDITIONAL_DIRECT_JUMP", lambda at: JE),
                                        ("LOOP_FAMILY_DIRECT_JUMP", lambda at: LOOP),
                                        ("JECXZ_DIRECT_JUMP", lambda at: JECXZ))):
        f = T + 0x100 * k
        part, a, _g = pair(f, last_of(f))
        code.update(part)
        want[a] = cls
    out, stop = supplement(r, r.world(code))
    if out is None:
        return False, stop
    got = {e["instruction"]: e["instruction_kind"] for e in out["fallthrough_links"]}
    return got == want, f"{ {hex(k): v for k, v in got.items()} }"


def case_ld19(r: Run) -> tuple[bool, str]:
    """LD19: at G's entry -> true; a non-entry address of G -> false with G's entry; two other
    owners -> one entry per owner."""
    g2, g3, k3 = T + 0x180, T + 0x280, T + 0x2C0
    code = {T: NOP, T + 1: RET, T + 0x100: NOP, g2: RET, T + 0x200: NOP, g3: RET, k3: RET}
    bodies = {T: [(T, T)], T + 1: [(T + 1, T + 1)], T + 0x100: [(T + 0x100, T + 0x100)],
              g2: [(g2, g2), (T + 0x101, T + 0x10F)], T + 0x200: [(T + 0x200, T + 0x200)],
              g3: [(g3, g3), (T + 0x201, T + 0x20F)], k3: [(k3, k3), (T + 0x201, T + 0x20F)]}
    out, stop = supplement(r, r.world(code, bodies=bodies))
    if out is None:
        return False, stop
    got = sorted((e["instruction"], e["target_function_entry"], e["target_is_entry"],
                  e["target_address"]) for e in out["fallthrough_links"])
    want = sorted([(T, T + 1, True, T + 1), (T + 0x100, g2, False, T + 0x101),
                   (T + 0x200, g3, False, T + 0x201), (T + 0x200, k3, False, T + 0x201)])
    return got == want, f"{[(hex(a), hex(g), e) for a, g, e, _ in got]}"


def case_ld20(r: Run) -> tuple[bool, str]:
    """LD20: an entry for every fall-through between two non-barred functions, approved for a
    direct call and the three conditional kinds, added for a plain instruction and an indirect
    call; none where one is barred, the next address lies in no body, or a direct jump."""
    h = T + 0x800
    code: dict = {h: RET}
    want = {}
    lasts = [("approved", lambda at: call(at, h)), ("approved", lambda at: JE),
             ("approved", lambda at: LOOP), ("approved", lambda at: JECXZ),
             ("added", lambda at: NOP), ("added", lambda at: ICALL)]
    for k, (source, last_of) in enumerate(lasts):
        f = T + 0x100 * k
        part, a, _g = pair(f, last_of(f))
        code.update(part)
        want[a] = source
    barred_part, _a, barred_g = pair(T + 0x600, NOP)
    jump_part, _a2, _g2 = pair(T + 0x700, jmp(T + 0x700, h))
    code.update({**barred_part, **jump_part, T + 0x900: NOP})
    out, stop = supplement(r, r.world(code, barred=(barred_g,)))
    if out is None:
        return False, stop
    got = {e["instruction"]: e["row_source"] for e in out["fallthrough_links"]}
    return got == want, f"{ {hex(k): v for k, v in got.items()} }"


def case_ld25b(r: Run) -> tuple[bool, str]:
    """LD25b: an unclassified transfer into G (entry, non-entry, two of them): no
    supplementary file, a non-zero exit code, the conflict report with every such entry."""
    out_ok = {}
    code, a, g = pair(T, RETF)
    c, _s, written = r.produce(r.world(code))
    rep = written.get("conflict", {})
    entry = rep.get("entries", [{}])[0]
    out_ok["entry"] = (c not in (0, None) and "supplement" not in written
                       and rep.get("status") == "UNCLASSIFIED_TRANSFER_FALLTHROUGH_CONFLICT"
                       and entry == {"source_function": T, "instruction_address": a,
                                     "instruction_length": 1, "instruction_bytes": "cb",
                                     "canonical_class": "UNCLASSIFIED_CONTROL_TRANSFER",
                                     "architectural_next_address": g,
                                     "targets": [{"target_function_entry": g,
                                                  "target_is_entry": True}]})
    g2 = T + 0x180
    w2 = r.world({T: RETF, g2: RET}, bodies={T: [(T, T)], g2: [(g2, g2), (T + 1, T + 0xF)]})
    c2, _s2, written2 = r.produce(w2)
    targets = written2.get("conflict", {}).get("entries", [{}])[0].get("targets")
    out_ok["non-entry"] = c2 not in (0, None) and targets == [{"target_function_entry": g2,
                                                               "target_is_entry": False}]
    code3, _a3, _g3 = pair(T + 0x100, RETF)
    c3, _s3, written3 = r.produce(r.world({**code, **code3}))
    out_ok["two"] = c3 not in (0, None) and len(written3.get("conflict", {}).get("entries",
                                                                                   [])) == 2
    return all(out_ok.values()), str(out_ok)


def case_ld26(r: Run) -> tuple[bool, str]:
    """LD26: G barred (or no other body): no conflict, no entry, no added row; the approved
    fall row stays in rows and is listed as unclassified."""
    code, a, g = pair(T, RETF)
    out, stop = supplement(r, r.world(code, barred=(g,)))
    lone, stop2 = supplement(r, r.world({T: RETF}))
    if out is None or lone is None:
        return False, stop or stop2
    row = [T, a, 1, "fall", [], None]
    ok = (row in out["rows"] and out["approved_fall_rows_unclassified"] == [row]
          and out["fallthrough_links"] == [] and out["added_rows"] == []
          and lone["approved_fall_rows_unclassified"] == [])
    return ok, f"unclassified rows {out['approved_fall_rows_unclassified']}"


def case_ld31(r: Run) -> tuple[bool, str]:
    """LD31: body_end_instructions holds a direct jump and a near return at the end too, with
    bytes and class; the table holds the six kinds alone; nothing where one is barred."""
    h = T + 0x800
    jump_part, ja, jg = pair(T, jmp(T, h))
    ret_part, ra, rg = pair(T + 0x100, RET)
    nop_part, na, _ng = pair(T + 0x200, NOP)
    barred_part, ba, bg = pair(T + 0x300, NOP)
    w = r.world({**jump_part, **ret_part, **nop_part, **barred_part, h: RET}, barred=(bg,))
    out, stop = supplement(r, w)
    if out is None:
        return False, stop
    ends = {e["instruction"]: (e["canonical_class"], e["bytes"], e["owners"])
            for e in out["body_end_instructions"]}
    ok = (ends.get(ja) == ("DIRECT_JUMP", jmp(T, h).hex(), [jg])
          and ends.get(ra) == ("NEAR_RET", "c3", [rg]) and ends.get(na, ("",))[0] == SIX[0]
          and ba not in ends
          and {e["instruction"] for e in out["fallthrough_links"]} == {na}
          and all(e["bytes"] for e in out["fallthrough_links"]))
    return ok, f"{ {hex(k): v[0] for k, v in ends.items()} }"


def case_ld33(r: Run) -> tuple[bool, str]:
    """LD33: an unclassified transfer with a barred function: exit 0, the file written, one
    context entry naming source, target or both; no entry elsewhere; none: the list empty."""
    out_ok = {}
    for name, barred_of in (("source", lambda g: (T,)), ("target", lambda g: (g,)),
                            ("both", lambda g: (T, g))):
        code, a, g = pair(T, RETF)
        out, stop = supplement(r, r.world(code, barred=barred_of(g)))
        if out is None:
            return False, f"{name}: {stop}"
        ctx = out["unclassified_transfer_barred_context"]
        out_ok[name] = (len(ctx) == 1 and ctx[0]["barred"] == name and ctx[0]["bytes"] == "cb"
                        and ctx[0]["instruction"] == a
                        and not out["fallthrough_links"] and not out["added_rows"]
                        and not out["body_end_instructions"])
    none, stop = supplement(r, r.world(pair(T, NOP)[0]))
    out_ok["none"] = none is not None and none["unclassified_transfer_barred_context"] == []
    return all(out_ok.values()), str(out_ok)


def case_ld48(r: Run) -> tuple[bool, str]:
    """LD48: an unclassified transfer into G and a barred function at once: a conflict naming
    both; a falling class there: one link to G, owners G alone."""
    g, bb = T + 0x180, T + 0x1C0
    bodies = {T: [(T, T)], g: [(g, g), (T + 1, T + 0xF)], bb: [(bb, bb), (T + 1, T + 0x8)]}
    c, _s, written = r.produce(r.world({T: RETF, g: RET, bb: RET}, barred=(bb,), bodies=bodies))
    targets = written.get("conflict", {}).get("entries", [{}])[0].get("targets", [])
    named = {t["target_function_entry"] for t in targets}
    out, stop = supplement(r, r.world({T: NOP, g: RET, bb: RET}, barred=(bb,), bodies=bodies))
    if out is None:
        return False, stop
    ok = (c not in (0, None) and "supplement" not in written and named == {g, bb}
          and [(e["target_function_entry"]) for e in out["fallthrough_links"]] == [g]
          and [e["owners"] for e in out["body_end_instructions"]] == [[g]])
    return ok, f"conflict names {sorted(named)}; links {len(out['fallthrough_links'])}"


def run_entry(written: dict, kind: str) -> tuple[list, str]:
    """The `outputs` of the run result, as read from its text (the key order kept)."""
    with open(written["run_path"], encoding="utf-8") as handle:
        run = json.load(handle)
    return run.get("outputs", []), written.get(f"{kind}_path", "")


def case_mf3(r: Run) -> tuple[bool, str]:
    """MF3 (c223): one outputs entry, keys filename, sha256, artifact_type in order, the type
    the link file's own artifact; the run result not listed; no manifest field in the file."""
    code, stop, written = r.produce(r.world(pair(T, NOP)[0]))
    if code != 0 or "supplement" not in written:
        return False, stop or f"exit {code}"
    outputs, path = run_entry(written, "supplement")
    link = written["supplement"]
    entry = outputs[0] if len(outputs) == 1 else {}
    checks = {"keys": list(entry) == ["filename", "sha256", "artifact_type"],
              "type": entry.get("artifact_type") == link["artifact"]
              == "r137_links_supplementary",
              "file": entry.get("filename") == path and entry.get("sha256") == sha256_file(path),
              "not_self": all(e.get("filename") != written["run_path"] for e in outputs),
              "manifest": "run_manifest" in written["run"],
              "link_clean": "run_manifest" not in link and "artifact_type" not in link}
    bad = [k for k, v in checks.items() if not v]
    return not bad, f"entry keys {list(entry)}; failing {bad or 'none'}"


def case_mf4(r: Run) -> tuple[bool, str]:
    """MF4 (c223): a fixture that ends in a conflict report: the entry names that kind."""
    code, stop, written = r.produce(r.world(pair(T, RETF)[0]))
    if "conflict" not in written:
        return False, stop or f"exit {code}, written {sorted(written)}"
    outputs, path = run_entry(written, "conflict")
    entry = outputs[0] if len(outputs) == 1 else {}
    ok = (code == 2 and entry.get("artifact_type") == written["conflict"]["artifact"]
          == "r137_links_supplementary_conflict" and entry.get("filename") == path)
    return ok, f"exit {code}; entry {entry.get('artifact_type')}"


def case_mf5(r: Run) -> tuple[bool, str]:
    """MF5 (c223, r178 (c)): an artifact name outside the two registered names: STOP
    ARTIFACT_TYPE_UNDECLARED, no file written."""
    saved = r.S.SUPPLEMENT
    r.S.SUPPLEMENT = "r137_links_supplementary_unregistered"
    try:
        code, stop, written = r.produce(r.world(pair(T, NOP)[0]))
    finally:
        r.S.SUPPLEMENT = saved
    ok = code is None and "ARTIFACT_TYPE_UNDECLARED" in stop and written.get("files") == []
    return ok, f"exit {code}; stop {stop[:90]!r}; files {written.get('files')}"


def produce_with(r: Run, change: Callable[[dict], dict]) -> tuple[int | None, str, dict]:
    """A run of the copy whose output is changed by `change` before the copy writes it."""
    original = r.S.form_output

    def changed(*args: object, **kwargs: object) -> tuple[str, dict]:
        kind, data = original(*args, **kwargs)
        return kind, change(dict(data))

    r.S.form_output = changed
    try:
        return r.produce(r.world(pair(T, NOP)[0]))
    finally:
        r.S.form_output = original


def case_mf7(r: Run) -> tuple[bool, str]:
    """MF7 (line 1492 (vi), (c229) (3)): an output holding both name fields with different
    values -> STOP, no result; with `artifact` alone -> the entry as MF3."""
    code, stop, written = produce_with(
        r, lambda d: {**d, "artifact_type": "r137_links_supplementary_conflict"})
    both = code is None and written.get("files") == []
    one_code, _s, one = r.produce(r.world(pair(T, NOP)[0]))
    outputs = run_entry(one, "supplement")[0] if one_code == 0 else []
    single = (one_code == 0 and len(outputs) == 1
              and list(outputs[0]) == ["filename", "sha256", "artifact_type"])
    return both and single, f"both: exit {code}, {stop[:60]!r}; one field: entry ok {single}"


def case_mf7b(r: Run) -> tuple[bool, str]:
    """MF7b (line 1495 (ii)): an output holding `artifact_type` alone, or beside an equal
    `artifact` -> STOP, no result (the copy's stricter stop)."""
    seen = {}
    changes = {"beside_equal": lambda d: {**d, "artifact_type": d["artifact"]},
               "alone": lambda d: {**{k: v for k, v in d.items() if k != "artifact"},
                                   "artifact_type": "r137_links_supplementary"}}
    for name, change in changes.items():
        code, _stop, written = produce_with(r, change)
        seen[name] = code is None and written.get("files") == []
    return all(seen.values()), f"stopped with no file: {seen}"


def case_mf6(r: Run) -> tuple[bool, str]:
    """MF6 (c223, r181 (b)): project_modules with desc_flow and its hash; capstone's
    distribution and version; the native library's hash; the library not found: STOP."""
    code, stop, written = r.produce(r.world(pair(T, NOP)[0]))
    if code != 0 or "run" not in written:
        return False, stop or f"exit {code}"
    manifest = written["run"]["run_manifest"]
    capstone = sys.modules["capstone"]
    library = capstone._cs._name
    modules = manifest.get("project_modules", [])
    checks = {"module": len(modules) == 1 and modules[0].get("name") == "desc_flow"
              and modules[0].get("sha256") == sha256_file(desc_flow.__file__),
              "package": manifest.get("third_party_packages", {}).get("capstone")
              == {"distribution": "capstone",
                  "version": importlib.metadata.version("capstone")},
              "native": manifest.get("native_identities", {}).get("capstone", {}).get("sha256")
              == sha256_file(library)}
    sys.modules["capstone"] = types.SimpleNamespace()
    try:
        none_code, none_stop, none_written = r.produce(r.world(pair(T, NOP)[0]))
    finally:
        sys.modules["capstone"] = capstone
    checks["not_found"] = (none_code is None and "native library" in none_stop
                           and none_written.get("files") == [])
    bad = [k for k, v in checks.items() if not v]
    return not bad, f"failing {bad or 'none'}"


class Cases:
    """The case runner with the guard of HISTORY.md line 1409."""

    def __init__(self) -> None:
        self.rows: list[dict] = []

    def run(self, cid: str, thunk: Callable[[], tuple[bool, str]]) -> None:
        """Run one case; a raised error is a FAIL with its text."""
        try:
            ok, detail = thunk()
        except (Exception, SystemExit) as error:  # noqa: BLE001
            # the guard of line 1409: any error in a case's set-up is that case's FAIL
            ok, detail = False, f"set-up raised {type(error).__name__}: {error}"
        self.rows.append({"case": cid, "ok": bool(ok), "detail": str(detail)[:600]})
        print("OK  " if ok else "FAIL", cid, str(detail)[:220])


def run_manifest() -> dict:
    """The run manifest of this run (P14.4 of tools/PYTHON_STYLE.md)."""
    return {"python_version": platform.python_version(), "python_minimum": "3.13",
            "execution_environment": "analysis", "version_specific_dependencies": [],
            "script_sha256": sha256_file(os.path.abspath(__file__)), "third_party_packages": {},
            "native_identities": {}, "external_executables": [
                {"path": PY, "version": "the analysis environment's interpreter",
                 "sha256": sha256_file(PY)},
                {"path": RUFF, "version": "0.17.3 (tools/requirements.txt)",
                 "sha256": sha256_file(RUFF)}]}


def main(argv: list[str] | None = None) -> int:
    """Run every declared case; write the Ledger result unless --no-ledger."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--script", default=COPY)
    parser.add_argument("--generator", default=GENERATOR)
    parser.add_argument("--fixture", default=FIXTURE)
    parser.add_argument("--producer", default=PRODUCER["path"])
    parser.add_argument("--no-ledger", action="store_true")
    args = parser.parse_args(argv)
    PRODUCER["path"] = args.producer
    cases = Cases()
    cases.run("expected-ids", case_expected_ids)
    root = tempfile.mkdtemp(prefix="links_supp_fx_")
    table: dict[str, Callable[[Run], tuple[bool, str]]] = {
        "LAYOUT": case_layout, "LD1": case_ld1, "LD2": case_ld2, "LD3": case_ld3,
        "LD4": case_ld4, "LD5": case_ld5, "LD6": case_ld6, "LD9": case_ld9, "LD10": case_ld10,
        "LD11": case_ld11, "LD12": case_ld12, "LD12b": case_ld12b, "LD14": case_ld14,
        "LD15": case_ld15, "LD16": case_ld16, "LD17": case_ld17, "LD18": case_ld18,
        "LD19": case_ld19, "LD20": case_ld20, "LD25b": case_ld25b, "LD26": case_ld26,
        "LD31": case_ld31, "LD33": case_ld33, "LD48": case_ld48, "MF3": case_mf3,
        "MF4": case_mf4, "MF5": case_mf5, "MF6": case_mf6, "MF7": case_mf7,
        "MF7b": case_mf7b, "LD17s": case_ld17s, "LD17L": case_ld17l}
    try:
        r = Run(load_module(args.script, "r137_links_tool_supplementary_ut"),
                load_module(args.generator, "r137_links_tool_supplementary_gen_ut"),
                load_module(args.fixture, "links_supp_fixture_ut"), root)
        for cid, fn in table.items():
            cases.run(cid, lambda fn=fn: fn(r))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(c["ok"] for c in cases.rows)
    print(f"{passed}/{len(cases.rows)} OK")
    if not args.no_ledger:
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
        result = {"artifact": "r137_links_tool_supplementary_fixture", "utc": stamp,
                  "script": args.script, "script_sha256": sha256_file(args.script),
                  "generator_sha256": sha256_file(args.generator),
                  "fixture_sha256": sha256_file(args.fixture),
                  "statement_sha256": sha256_file(STATEMENT),
                  "expected_files": {t: {"file": f, "sha256": sha256_file(os.path.join(NB, f))}
                                     for t, f in EXPECTED.items()},
                  "declared_cases": DECLARED_CASES, "cases": cases.rows, "passed": passed,
                  "total": len(cases.rows), "outputs": [], "run_manifest": run_manifest()}
        path = os.path.join(LEDGER, f"r137_links_tool_supplementary_fixture_{stamp}.json")
        with open(path, "x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=1)
        print("ledger:", path, sha256_file(path)[:8])
    return 0 if passed == len(cases.rows) == len(DECLARED_CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
