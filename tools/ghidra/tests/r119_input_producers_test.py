"""Fixture test of tools/ghidra/r119_input_producers.py, the three producers of item 164.

Purpose: the NI cases of HISTORY.md line 1484 (vi) (NI1-NI3, NI5-NI9; NI4 superseded) and line
1485 (vi) (NI10-NI12), with NI13 of line 1492 (vi) and NI14, NI15 of line 1495 (ii) (the repair
of N05), Fable-derived, taken through tests/case_lookup.py from
next_batch/expected_cases_b12_line1484_1485.json and expected_cases_b13_line1492_1495.json; NI14
and NI15 use a stand-in decoder that counts its decode calls. Fixtures synthetic:
the dependents records written here; the tool link files formed by the approved producer's row
function over code bytes decoded by the real desc_flow (tests/links_supp_fixture.py); the B2 code
bytes decoded by the real desc_flow. Every case runs in a guard; DECLARED_CASES for the harness.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library, capstone through desc_flow and the project's
    scripts; nothing newer than 3.13.

Inputs: the expected file, the producers script (or a copy of it with --script), the fixture
module. Output: unless --no-ledger, one new file
C:/TSW_Analysis/Ledger/r119_input_producers_fixture_<UTC>.json with the cases, the hashes of the
inputs and run_manifest. Exit 0 when every declared case is OK, else 1.

Command line:
    tools/.venv/Scripts/python.exe -I -B tools/ghidra/tests/r119_input_producers_test.py
        [--script <copy>] [--no-ledger]
"""

import argparse
import contextlib
import datetime
import hashlib
import importlib.util
import io
import json
import os
import platform
import shutil
import struct
import sys
import tempfile
from collections.abc import Callable
from types import ModuleType

HERE = os.path.dirname(os.path.abspath(__file__))
GH = os.path.dirname(HERE)
NB = r"C:\TSW_Analysis\next_batch"
LEDGER = r"C:\TSW_Analysis\Ledger"
SCRIPT = os.path.join(GH, "r119_input_producers.py")
EXPECTED = os.path.join(NB, "expected_cases_b12_line1484_1485.json")
EXPECTED_B13 = os.path.join(NB, "expected_cases_b13_line1492_1495.json")
IDS = {"T_1484_NI": ["NI1", "NI2", "NI3", "NI5", "NI6", "NI7", "NI8", "NI9"],
       "T_1485_NI": ["NI10", "NI11", "NI12"]}
IDS_B13 = {"T_1492_NF": ["NI13"], "T_1495_201": ["NI14", "NI15"]}
DECLARED_CASES = ["expected-ids", "NI1", "NI2", "NI3", "NI5", "NI6", "NI7", "NI8", "NI9", "NI10",
                  "NI11", "NI12", "NI13", "NI14", "NI15", "FORMS"]
if GH not in sys.path:
    sys.path.insert(0, GH)
if HERE not in sys.path:
    sys.path.insert(0, HERE)
# E402 kept (L5): the project's scripts are found only after their folder is on the path
import desc_flow  # noqa: E402
import links_supp_fixture as FX  # noqa: E402

T = 0x401000


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def load_module(path: str, name: str) -> ModuleType:
    """Load a script by path."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def call(at: int, to: int) -> bytes:
    """A direct call at `at` to `to`."""
    return b"\xe8" + struct.pack("<i", to - (at + 5))


def jmp(at: int, to: int) -> bytes:
    """A direct jump at `at` to `to`."""
    return b"\xe9" + struct.pack("<i", to - (at + 5))


class Run:
    """The script under test and a scratch root."""

    def __init__(self, script: ModuleType, root: str) -> None:
        self.S, self.root, self.count = script, root, 0

    def folder(self) -> str:
        """A new empty folder."""
        self.count += 1
        path = os.path.join(self.root, f"d{self.count}")
        os.makedirs(path)
        return path

    def write(self, data: object) -> str:
        """A JSON file in a new folder."""
        path = os.path.join(self.folder(), "data.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return path

    def attempt(self, thunk: Callable[[], object]) -> tuple[object, str]:
        """(value, '') or (None, STOP text)."""
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                return thunk(), ""
        except SystemExit as stop:
            return None, str(stop)

    def world(self, code: dict) -> FX.World:
        """A fixture world with its approved link files."""
        self.count += 1
        return FX.World(self.root, f"w{self.count}", code)

    def freeze(self, **parts: str) -> dict:
        """A fixture freeze record with the hashes given."""
        return {"dependents_record": {"sha256": parts.get("dependents", "")},
                "links": {"tool": {"sha256": parts.get("links", "")}},
                "function_list": {"file_sha256": parts.get("function_list", "")},
                "scripts": {"desc_flow.py": parts.get("desc_flow", "")}}


def dependents(barred: list[str], entries: list[str]) -> dict:
    """A fixture dependents record."""
    return {"artifact": "r137_dependents", "barred": barred,
            "dependents": [{"entry": e, "class": "both", "group": "named", "barred": barred[:1]}
                           for e in entries]}


def case_expected_ids() -> tuple[bool, str]:
    """Every NI id of this test resolves once, live, in its table (two expected files)."""
    import case_lookup
    found = 0
    for path, tables in ((EXPECTED, IDS), (EXPECTED_B13, IDS_B13)):
        for table, ids in tables.items():
            found += len(case_lookup.lookup(case_lookup.load(path),
                                            getattr(case_lookup, table), ids))
    want = sum(len(v) for v in IDS.values()) + sum(len(v) for v in IDS_B13.values())
    return found == want, f"{found} of {want} ids resolve in their tables"


def case_ni1(r: Run) -> tuple[bool, str]:
    """NI1: two barred and three dependents -> the two lists, the record by file and hash."""
    path = r.write(dependents(["0x401000", "0x402000"], ["0x403000", "0x404000", "0x405000"]))
    out, stop = r.attempt(lambda: r.S.produce_barred(r.freeze(dependents=sha256_file(path)), path))
    if out is None:
        return False, stop
    _stem, data, _d = out
    ok = (data["barred"] == ["0x401000", "0x402000"]
          and data["barred_dependent"] == ["0x403000", "0x404000", "0x405000"]
          and data["dependents_record"] == {"file": "data.json", "sha256": sha256_file(path)})
    return ok, f"barred {data['barred']}; dependent {data['barred_dependent']}"


def case_ni2(r: Run) -> tuple[bool, str]:
    """NI2: another hash, or an entry in both lists -> STOP."""
    path = r.write(dependents(["0x401000"], ["0x403000"]))
    _o, stop_hash = r.attempt(lambda: r.S.produce_barred(r.freeze(dependents="0" * 64), path))
    both = r.write(dependents(["0x401000"], ["0x401000"]))
    _o, stop_both = r.attempt(lambda: r.S.produce_barred(
        r.freeze(dependents=sha256_file(both)), both))
    ok = "SHA-256" in stop_hash and "both lists" in stop_both
    return ok, f"{stop_hash[:60]!r}; {stop_both[:60]!r}"


def case_ni3(r: Run) -> tuple[bool, str]:
    """NI3: a key not in the form of the records' `function` field -> STOP."""
    stops = []
    for bad in ("0x00401000", "0X401000", "401000"):
        path = r.write(dependents(["0x401000"], [bad]))
        _o, stop = r.attempt(lambda path=path: r.S.produce_barred(
            r.freeze(dependents=sha256_file(path)), path))
        stops.append("form" in stop)
    return all(stops), f"stopped {stops}"


def callees(r: Run, w: FX.World) -> tuple[object, str]:
    """The callees producer on a world's tool link file."""
    links, fl = w.links["tool"], w.fl
    return r.attempt(lambda: r.S.produce_callees(r.freeze(links=sha256_file(links)), links, fl))


def case_ni5(r: Run) -> tuple[bool, str]:
    """NI5: a call target that is no entry -> left out and counted; a link file not of the tool
    side or not of the given function list -> STOP."""
    g = T + 0x40
    w = r.world({T: call(T, T + 0x80) + b"\xc3", g: b"\xc3"})
    out, stop = callees(r, w)
    if out is None:
        return False, stop
    _s, data, details = out
    counted = details["left_out"]["call_target_not_entry"] == 1 and data == {}
    ghidra = w.links["ghidra"]
    _o, stop_side = r.attempt(lambda: r.S.produce_callees(
        r.freeze(links=sha256_file(ghidra)), ghidra, w.fl))
    other = r.world({T: b"\xc3"})
    links = w.links["tool"]
    _o, stop_list = r.attempt(lambda: r.S.produce_callees(
        r.freeze(links=sha256_file(links)), links, other.fl))
    ok = counted and "NI5" in stop_side and "NI5" in stop_list
    return ok, f"left {details['left_out']}; side {stop_side[:40]!r}; list {stop_list[:40]!r}"


def case_ni10(r: Run) -> tuple[bool, str]:
    """NI10: two calls to entries and one jump to another function's entry outside the body ->
    three callees, two by call and one by jump."""
    g, h, k = T + 0x40, T + 0x60, T + 0x80
    code = call(T, g) + call(T + 5, h) + jmp(T + 10, k)
    out, stop = callees(r, r.world({T: code, g: b"\xc3", h: b"\xc3", k: b"\xc3"}))
    if out is None:
        return False, stop
    _s, data, details = out
    per = details["per_function"].get(f"{T:#x}", {})
    ok = (data.get(f"{T:#x}") == [f"{g:#x}", f"{h:#x}", f"{k:#x}"]
          and per.get("by_call") == [f"{g:#x}", f"{h:#x}"] and per.get("by_jump") == [f"{k:#x}"])
    return ok, f"callees {data.get(f'{T:#x}')}; per {per}"


def case_ni11(r: Run) -> tuple[bool, str]:
    """NI11: a jump into the own body (also at an entry), a jump to a non-entry outside, a cond
    row to another entry -> no callee; each counted under its own heading."""
    g, inner = T + 0x60, T + 0x10
    code = (jmp(T, T + 0x0F) + jmp(T + 5, inner) + jmp(T + 10, T + 0x90) + b"\x74\x00")
    code = code.ljust(0x0F, b"\x90") + b"\x90\xc3"
    je = T + 15 + 2
    code = code[:15] + b"\x0f\x84" + struct.pack("<i", g - (je + 4)) + b"\xc3"
    bodies = {T: [(T, T + len(code) - 1)], inner: [(inner, inner + 1)], g: [(g, g)]}
    w = FX.World(r.root, f"w{r.count + 1}", {T: code, g: b"\xc3"}, (), bodies)
    r.count += 1
    out, stop = callees(r, w)
    if out is None:
        return False, stop
    _s, data, details = out
    left = details["left_out"]
    ok = (f"{T:#x}" not in data and left["jump_target_in_own_body"] >= 2
          and left["jump_target_in_own_body_entry"] >= 1 and left["jump_target_not_entry"] >= 1
          and left["cond_target_entry"] >= 1)
    return ok, f"callees {data.get(f'{T:#x}')}; left {left}"


def case_ni12(r: Run) -> tuple[bool, str]:
    """NI12: an indirect call adds nothing; an entry reached by a call and by a jump stands once
    in the merged list and under both headings."""
    g = T + 0x40
    code = b"\xff\xd0" + call(T + 2, g) + jmp(T + 7, g)
    out, stop = callees(r, r.world({T: code, g: b"\xc3"}))
    if out is None:
        return False, stop
    _s, data, details = out
    per = details["per_function"].get(f"{T:#x}", {})
    ok = (data.get(f"{T:#x}") == [f"{g:#x}"] and per.get("by_call") == [f"{g:#x}"]
          and per.get("by_jump") == [f"{g:#x}"])
    return ok, f"callees {data.get(f'{T:#x}')}; per {per}"


def b2(r: Run, code: bytes) -> tuple[object, str]:
    """The B2 producer on one function of the given bytes."""
    w = r.world({T: code})
    freeze = r.freeze(desc_flow=sha256_file(desc_flow.__file__))
    return r.attempt(lambda: r.S.produce_b2(desc_flow, w.ctx, freeze))


def case_ni6(r: Run) -> tuple[bool, str]:
    """NI6: an alignment by a power-of-two mask, by the mask of all ones, and an `and` with a
    mask that is no power of two -> the first two listed, the count 2."""
    code = b"\x83\xe4\xf0" + b"\x83\xe4\xff" + b"\x83\xe4\xf3" + b"\xc3"
    out, stop = b2(r, code)
    if out is None:
        return False, stop
    entry = out[1]["functions"].get(f"{T:#x}", {})
    ok = entry.get("alignment") == [f"{T:#x}", f"{T + 3:#x}"] and entry.get("and_esp_count") == 2
    return ok, f"entry {entry}"


def case_ni7(r: Run) -> tuple[bool, str]:
    """NI7: lea into esp of each approved form, one indexed, one into another register -> the
    first two under lea_esp."""
    code = b"\x8d\x64\x24\x08" + b"\x8d\x65\xfc" + b"\x8d\x24\x44" + b"\x8d\x44\x24\x08" + b"\xc3"
    out, stop = b2(r, code)
    if out is None:
        return False, stop
    entry = out[1]["functions"].get(f"{T:#x}", {})
    ok = entry.get("lea_esp") == [f"{T:#x}", f"{T + 4:#x}"] and entry.get("lea_esp_count") == 2
    return ok, f"entry {entry}"


def case_ni8(r: Run) -> tuple[bool, str]:
    """NI8: an accepted form where the dataflow holds the position unknown -> listed."""
    code = b"\x89\xc4" + b"\x83\xe4\xf0" + b"\x8d\x64\x24\x04" + b"\xc3"
    out, stop = b2(r, code)
    if out is None:
        return False, stop
    entry = out[1]["functions"].get(f"{T:#x}", {})
    ok = entry.get("alignment") == [f"{T + 2:#x}"] and entry.get("lea_esp") == [f"{T + 5:#x}"]
    return ok, f"entry {entry}"


def case_ni9(r: Run) -> tuple[bool, str]:
    """NI9: a desc_flow.py without the freeze record's hash -> STOP; the file unchanged."""
    before = sha256_file(desc_flow.__file__)
    w = r.world({T: b"\x83\xe4\xf0\xc3"})
    _o, stop = r.attempt(lambda: r.S.produce_b2(desc_flow, w.ctx, r.freeze(desc_flow="0" * 64)))
    ok = "NI9" in stop and sha256_file(desc_flow.__file__) == before
    return ok, f"{stop[:70]!r}; unchanged {sha256_file(desc_flow.__file__) == before}"


def case_ni13(r: Run) -> tuple[bool, str]:
    """NI13 (line 1492 (vi), (c229) (3)): for each producer, an output holding both name fields
    with different values -> STOP, no file written."""
    outputs = {"barred": {"artifact": "r119_barred_input", "artifact_type": "r119_b2_input"},
               "callees": {"artifact": "r119_callees", "artifact_type": "json_result"},
               "b2": {"artifact": "r119_b2_input", "artifact_type": "r119_barred_input"}}
    seen = {}
    for mode, data in outputs.items():
        out_dir = r.folder()
        _o, stop = r.attempt(lambda m=mode, d=data, o=out_dir: r.S.emit(
            o, m, f"r119_{m}_input", d, {}, {"file": "f", "sha256": "0" * 64}))
        seen[mode] = "(c229) (3)" in stop and os.listdir(out_dir) == []
    return all(seen.values()), f"stopped with nothing written: {seen}"


class CountingDecoder:
    """A stand-in for the decoder module: a given file as `__file__`, the real `_full`, and a
    `decode` that counts its calls, passes them on, and may append one byte to its file."""

    def __init__(self, file: str, grow_at_first: bool = False) -> None:
        self.__file__, self.__name__, self.calls = file, "desc_flow", 0
        self.grow, self._full = grow_at_first, desc_flow._full

    def decode(self, ctx: dict, f: int) -> list:
        """Count, grow the file at the first call when asked, pass on."""
        self.calls += 1
        if self.grow and self.calls == 1:
            with open(self.__file__, "ab") as handle:
                handle.write(b"\n")
        return desc_flow.decode(ctx, f)


def case_ni14(r: Run) -> tuple[bool, str]:
    """NI14 (line 1495 (ii)): a stand-in decoder at the real file, a freeze record with another
    hash -> STOP, nothing returned, zero decode calls, the file unchanged."""
    before = sha256_file(desc_flow.__file__)
    stand_in = CountingDecoder(desc_flow.__file__)
    w = r.world({T: b"\x83\xe4\xf0\xc3"})
    out, stop = r.attempt(lambda: r.S.produce_b2(stand_in, w.ctx, r.freeze(desc_flow="0" * 64)))
    ok = (out is None and "NI9" in stop and stand_in.calls == 0
          and sha256_file(desc_flow.__file__) == before)
    return ok, f"returned {out is not None}; decode calls {stand_in.calls}; {stop[:60]!r}"


def case_ni15(r: Run) -> tuple[bool, str]:
    """NI15 (line 1495 (ii)): a copy of desc_flow.py held to its own hash that gains one byte at
    the first decode call -> STOP, nothing returned, at least one call; the real file unchanged."""
    before = sha256_file(desc_flow.__file__)
    copy_path = os.path.join(r.folder(), "desc_flow.py")
    shutil.copyfile(desc_flow.__file__, copy_path)
    stand_in = CountingDecoder(copy_path, grow_at_first=True)
    w = r.world({T: b"\x83\xe4\xf0\xc3"})
    freeze = r.freeze(desc_flow=sha256_file(copy_path))
    out, stop = r.attempt(lambda: r.S.produce_b2(stand_in, w.ctx, freeze))
    ok = (out is None and "NI9" in stop and stand_in.calls >= 1
          and sha256_file(desc_flow.__file__) == before)
    return ok, f"returned {out is not None}; decode calls {stand_in.calls}; {stop[:60]!r}"


def case_forms(r: Run) -> tuple[bool, str]:
    """FORMS (opus-derived): the two form tests of the producer stand verbatim in the final
    desc_flow.py (its lea text test and its exact-mask test): B2's forms are the final tool's."""
    with open(desc_flow.__file__, encoding="utf-8") as handle:
        source = handle.read()
    lea = f'r"{r.S.LEA_FORM.pattern}"' in source
    mask = "exact = shift != 0xffffffff and (shift & (shift + 1)) == 0" in source
    return lea and mask, f"lea text test in desc_flow {lea}; exact-mask test {mask}"


class Cases:
    """The case runner with the guard of HISTORY.md line 1409."""

    def __init__(self) -> None:
        self.rows: list[dict] = []

    def run(self, cid: str, thunk: Callable[[], tuple[bool, str]]) -> None:
        """Run one case in the guard."""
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
            "native_identities": {}, "external_executables": []}


def main(argv: list[str] | None = None) -> int:
    """Run every declared case; write the Ledger result unless --no-ledger."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--script", default=SCRIPT)
    parser.add_argument("--no-ledger", action="store_true")
    args = parser.parse_args(argv)
    cases = Cases()
    cases.run("expected-ids", case_expected_ids)
    root = tempfile.mkdtemp(prefix="r119_inputs_fx_")
    table: dict[str, Callable[[Run], tuple[bool, str]]] = {
        "NI1": case_ni1, "NI2": case_ni2, "NI3": case_ni3, "NI5": case_ni5, "NI6": case_ni6,
        "NI7": case_ni7, "NI8": case_ni8, "NI9": case_ni9, "NI10": case_ni10,
        "NI11": case_ni11, "NI12": case_ni12, "NI13": case_ni13, "NI14": case_ni14,
        "NI15": case_ni15, "FORMS": case_forms}
    try:
        r = Run(load_module(args.script, "r119_input_producers_ut"), root)
        for cid, fn in table.items():
            cases.run(cid, lambda fn=fn: fn(r))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(c["ok"] for c in cases.rows)
    print(f"{passed}/{len(cases.rows)} OK")
    if not args.no_ledger:
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
        result = {"artifact": "r119_input_producers_fixture", "utc": stamp,
                  "script": args.script, "script_sha256": sha256_file(args.script),
                  "fixture_sha256": sha256_file(FX.__file__),
                  "expected_file": {"file": EXPECTED, "sha256": sha256_file(EXPECTED)},
                  "declared_cases": DECLARED_CASES, "cases": cases.rows, "passed": passed,
                  "total": len(cases.rows), "outputs": [], "run_manifest": run_manifest()}
        path = os.path.join(LEDGER, f"r119_input_producers_fixture_{stamp}.json")
        with open(path, "x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=1)
        print("ledger:", path, sha256_file(path)[:8])
    return 0 if passed == len(cases.rows) == len(DECLARED_CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
