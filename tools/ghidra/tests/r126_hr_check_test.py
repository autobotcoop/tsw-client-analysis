"""Fixture test of tools/ghidra/r126_hr_check.py, the check HR (step (c9)).

Purpose: HR1, HR2 (HISTORY.md line 1389 (ix)) and HR3-HR8 (line 1401 (viii)), Fable-derived,
taken from the expected files under C:/TSW_Analysis/next_batch through tests/case_lookup.py
before any case runs; two opus-derived cases: BINDING (a barred file other than the one the
variant result names, a variant input that is no classify result -> STOP) and CREDIT-ABSENT (no
credit record given -> one open item). Fixtures synthetic: classify results in the layout of
tools/ghidra/r119_variants.py written here (opus-derived plumbing). Every case runs in a guard;
DECLARED_CASES for the mutant harness.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses only the standard library; nothing newer than 3.13.

Inputs: the expected files, the script (or a copy with --script).
Output: unless --no-ledger, one new file C:/TSW_Analysis/Ledger/r126_hr_check_fixture_<UTC>.json
with the cases, the hashes and run_manifest. Exit 0 when every declared case is OK, else 1.

Command line:
    tools/.venv/Scripts/python.exe -I -B tools/ghidra/tests/r126_hr_check_test.py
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
import sys
import tempfile
from collections.abc import Callable
from types import ModuleType

HERE = os.path.dirname(os.path.abspath(__file__))
GH = os.path.dirname(HERE)
NB = r"C:\TSW_Analysis\next_batch"
LEDGER = r"C:\TSW_Analysis\Ledger"
SCRIPT = os.path.join(GH, "r126_hr_check.py")
EXPECTED = {"T_1389": "expected_cases_line1389.json", "T_1401": "expected_cases_line1401.json"}
IDS = {"T_1389": ["HR1", "HR2"], "T_1401": ["HR3", "HR4", "HR5", "HR6", "HR7", "HR8"]}
DECLARED_CASES = ["expected-ids", "HR1", "HR2", "HR3", "HR4", "HR5", "HR6", "HR7", "HR8",
                  "BINDING", "CREDIT-ABSENT"]
JOINT = "BOTH_RULES_HAVE_JOINT_EFFECT_WITH_OTHER_V4_CHANGE"
RESTORES = "BOTH_RULES_REQUIRED_FOR_V3_RESTORATION"


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def write_json(path: str, data: object) -> str:
    """Write JSON and return the path."""
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle)
    return path


def load_module(path: str, name: str) -> ModuleType:
    """Load a script by path."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def other_cause(note: str | None) -> dict:
    """A function of OTHER_CAUSE with the four fields of (c129)."""
    first = note is not None
    return {"class": "OTHER_CAUSE", "both_rule_variant_changes_final": first,
            "both_rule_variant_restores_v3": note == RESTORES, "review_required": first,
            "classification_note": note}


class World:
    """One fixture: a classify result, a barred file, a reviews list, a credit record."""

    def __init__(self, root: str, tag: str, script: ModuleType) -> None:
        self.dir = os.path.join(root, tag)
        os.makedirs(self.dir)
        self.S = script

    def files(self, functions: dict, barred: set = frozenset(), dependent: set = frozenset(),
              r132: list | None = None, reviews: list | None = None,
              shortfalls: list | None = None, subclass_extra: list | None = None) -> list:
        """Write the inputs; return the argument list of the script's main."""
        n = len(os.listdir(self.dir))
        bf = write_json(os.path.join(self.dir, f"barred_{n}.json"),
                        {"barred": sorted(barred), "barred_dependent": sorted(dependent)})
        three = {k for k, f in functions.items() if f["class"] in ("ALIGNMENT", "LEA_ESP", "BOTH")}
        subclass = sorted(k for k, f in functions.items() if f["class"] == "OTHER_CAUSE"
                          and f["both_rule_variant_changes_final"])
        variants = {"artifact": "r119_variants", "mode": "classify", "stop": None,
                    "inputs": {"barred": {"path": bf, "sha256": sha256_file(bf)}},
                    "functions": functions, "subclass": subclass,
                    "r132_functions": sorted(r132 or []),
                    "review_list": {"credit_eligible_three_classes":
                                    sorted(three - set(barred) - set(dependent)),
                                    "subclass_apart": sorted(subclass + (subclass_extra or [])),
                                    "r132_apart": sorted(r132 or [])}}
        vf = write_json(os.path.join(self.dir, f"variants_{n}.json"), variants)
        argv = ["--variants", vf, sha256_file(vf), "--barred", bf, sha256_file(bf)]
        if reviews is not None:
            rf = write_json(os.path.join(self.dir, f"reviews_{n}.json"), reviews)
            argv += ["--reviews", rf, sha256_file(rf)]
        if shortfalls is not None:
            cf = write_json(os.path.join(self.dir, f"credit_{n}.json"), {"shortfalls": shortfalls})
            argv += ["--credit", cf, sha256_file(cf)]
        return argv

    def run(self, argv: list) -> tuple[int | None, dict | None, str]:
        """Run main; (exit code or None on a STOP, the result or None, the STOP text)."""
        out = os.path.join(self.dir, f"out_{len(os.listdir(self.dir))}")
        os.makedirs(out)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                code = self.S.main([*argv, "--out-dir", out])
        except SystemExit as stop:
            return None, None, str(stop)
        written = glob.glob(os.path.join(out, "r126_hr_check_*.json"))
        if len(written) != 1:
            return code, None, f"{len(written)} results written"
        with open(written[0], encoding="utf-8") as handle:
            return code, json.load(handle), ""


def missing(result: dict) -> dict[str, str]:
    """{function: group} of the missing reviews."""
    return {m["function"]: m["group"] for m in result["missing_reviews"]}


THREE = {"0xa": {"class": "ALIGNMENT"}, "0xb": {"class": "LEA_ESP"}, "0xc": {"class": "BOTH"}}


def case_expected_ids() -> tuple[bool, str]:
    """Every HR id of this test resolves once, live, in its table."""
    sys.path.insert(0, HERE)
    import case_lookup
    found = 0
    for table, ids in IDS.items():
        cases = case_lookup.lookup(case_lookup.load(os.path.join(NB, EXPECTED[table])),
                                   getattr(case_lookup, table), ids)
        found += len(cases)
    want = sum(len(v) for v in IDS.values())
    return found == want, f"{found} of {want} ids resolve in their tables"


def case_hr1(w: World) -> tuple[bool, str]:
    """HR1: three credit-eligible functions, two reviewed -> fails and names the third."""
    code, res, stop = w.run(w.files(THREE, reviews=["0xa", "0xb"], shortfalls=[]))
    if res is None:
        return False, stop
    return code == 2 and res["passed"] is False and missing(res) == {
        "0xc": "credit_eligible_three_classes"}, str(missing(res))


def case_hr2(w: World) -> tuple[bool, str]:
    """HR2: a barred and a barred-dependent function without a review: no failure, listed."""
    functions = {**THREE, "0xd": {"class": "BOTH"}, "0xe": {"class": "ALIGNMENT"}}
    code, res, stop = w.run(w.files(functions, barred={"0xd"}, dependent={"0xe"},
                                    reviews=["0xa", "0xb", "0xc"], shortfalls=[]))
    if res is None:
        return False, stop
    listed = {x["function"]: (x["barred"], x["barred_dependent"], x["reviewed"])
              for x in res["three_classes_barred_or_dependent"]}
    ok = code == 0 and res["passed"] and listed == {"0xd": (True, False, False),
                                                    "0xe": (False, True, False)}
    return ok, f"exit {code}; listed {listed}"


def case_hr3(w: World) -> tuple[bool, str]:
    """HR3: OTHER_CAUSE outside the subclass unreviewed: no failure; a member of the subclass
    unreviewed, credit-eligible or not -> fails and names it."""
    base = {**THREE, "0xf": other_cause(None)}
    code, res, stop = w.run(w.files(base, reviews=["0xa", "0xb", "0xc"], shortfalls=[]))
    with_member = {**base, "0x10": other_cause(RESTORES), "0x11": other_cause(RESTORES)}
    code2, res2, stop2 = w.run(w.files(with_member, barred={"0x11"},
                                       reviews=["0xa", "0xb", "0xc"], shortfalls=[]))
    if res is None or res2 is None:
        return False, stop or stop2
    ok = (code == 0 and res["passed"] and code2 == 2
          and missing(res2) == {"0x10": "subclass", "0x11": "subclass"})
    return ok, f"outside {code}; member {missing(res2)}"


def case_hr4(w: World) -> tuple[bool, str]:
    """HR4: a barred or barred-dependent member unreviewed -> fails and names it; reviewed ->
    no failure, listed, counted in reviewed and not in credited-reviewed."""
    functions = {**THREE, "0x20": other_cause(RESTORES), "0x21": other_cause(JOINT)}
    reviewed = ["0xa", "0xb", "0xc"]
    code, res, stop = w.run(w.files(functions, barred={"0x20"}, dependent={"0x21"},
                                    reviews=reviewed, shortfalls=[]))
    code2, res2, stop2 = w.run(w.files(functions, barred={"0x20"}, dependent={"0x21"},
                                       reviews=[*reviewed, "0x20", "0x21"], shortfalls=[]))
    if res is None or res2 is None:
        return False, stop or stop2
    f = res2["subclass_figures"]
    ok = (code == 2 and missing(res) == {"0x20": "subclass", "0x21": "subclass"}
          and code2 == 0 and res2["subclass_barred"] == ["0x20"]
          and res2["subclass_barred_dependent"] == ["0x21"]
          and f["reviewed"] == 2 and f["credited_reviewed"] == 0)
    return ok, f"unreviewed {missing(res)}; reviewed figures {f}"


def case_hr5(w: World) -> tuple[bool, str]:
    """HR5: a function of VB6d (joint effect) without a review -> fails and names it."""
    functions = {**THREE, "0x30": other_cause(JOINT)}
    code, res, stop = w.run(w.files(functions, reviews=["0xa", "0xb", "0xc"], shortfalls=[]))
    if res is None:
        return False, stop
    return code == 2 and missing(res) == {"0x30": "subclass"}, str(missing(res))


def case_hr6(w: World) -> tuple[bool, str]:
    """HR6: the five figures with their sums; a member of the subclass in the credited review
    population -> the result's own check fails."""
    functions = {**THREE, "0x40": other_cause(RESTORES), "0x41": other_cause(JOINT),
                 "0x42": other_cause(RESTORES)}
    code, res, stop = w.run(w.files(functions, barred={"0x40"}, dependent={"0x41"},
                                    reviews=["0xa", "0xb", "0xc", "0x40", "0x41", "0x42"],
                                    shortfalls=[]))
    _, _, stop_bad = w.run(w.files(THREE, reviews=["0xa", "0xb", "0xc"], shortfalls=[],
                                   subclass_extra=["0xa"]))
    if res is None:
        return False, stop
    f = res["subclass_figures"]
    ok = (code == 0 and f == {"raw": 3, "barred": 1, "barred_dependent": 1, "neither": 1,
                              "reviewed": 3, "credited_reviewed": 1}
          and f["barred"] + f["barred_dependent"] + f["neither"] == f["raw"]
          and "own check fails" in stop_bad)
    return ok, f"figures {f}; own check: {stop_bad[:80]}"


def case_hr7(w: World) -> tuple[bool, str]:
    """HR7: a function of VB6f (r132) without a review -> fails and names it."""
    code, res, stop = w.run(w.files(THREE, r132=["0x50"], reviews=["0xa", "0xb", "0xc"],
                                    shortfalls=[]))
    if res is None:
        return False, stop
    return code == 2 and missing(res) == {"0x50": "r132"}, str(missing(res))


def case_hr8(w: World) -> tuple[bool, str]:
    """HR8: every open item (a missing review, an unresolved shortfall) check3 false, check4
    true; the whole: the second true while one is open, both false when none is."""
    shortfall = {"kind": "stratum", "stratum": "S1", "required_minimum": 3}
    code, res, stop = w.run(w.files(THREE, reviews=["0xa", "0xb"], shortfalls=[shortfall]))
    code2, res2, stop2 = w.run(w.files(THREE, reviews=["0xa", "0xb", "0xc"], shortfalls=[]))
    if res is None or res2 is None:
        return False, stop or stop2
    kinds = sorted(i["kind"] for i in res["open_items"])
    ok = (kinds == ["MISSING_REVIEW", "UNRESOLVED_CREDITED_SHORTFALL"]
          and all(i["check3_blocker"] is False and i["check4_adoption_blocker"] is True
                  for i in res["open_items"])
          and res["check3_blocker"] is False and res["check4_adoption_blocker"] is True
          and code == 2 and code2 == 0 and res2["open_items"] == []
          and res2["check3_blocker"] is False and res2["check4_adoption_blocker"] is False)
    return ok, f"open {kinds}; whole {res['check4_adoption_blocker']} / " \
               f"{res2['check4_adoption_blocker']}"


def case_binding(w: World) -> tuple[bool, str]:
    """BINDING (opus-derived): another barred file than the variant result's, or a variant
    input that is no classify result -> STOP."""
    argv = w.files(THREE, reviews=["0xa", "0xb", "0xc"], shortfalls=[])
    other = write_json(os.path.join(w.dir, "barred_other.json"),
                       {"barred": ["0xa"], "barred_dependent": []})
    swapped = list(argv)
    swapped[4:6] = [other, sha256_file(other)]
    _, _, stop1 = w.run(swapped)
    variants = json.load(open(argv[1], encoding="utf-8"))  # noqa: SIM115
    variants["mode"] = "run"
    vf = write_json(os.path.join(w.dir, "variants_run.json"), variants)
    run_mode = list(argv)
    run_mode[1:3] = [vf, sha256_file(vf)]
    _, _, stop2 = w.run(run_mode)
    ok = stop1.startswith("[STOP]") and stop2.startswith("[STOP]")
    return ok, f"other barred: {stop1[:60]}; run mode: {stop2[:60]}"


def case_credit_absent(w: World) -> tuple[bool, str]:
    """CREDIT-ABSENT (opus-derived): no credit record given -> one open item, the check fails."""
    code, res, stop = w.run(w.files(THREE, reviews=["0xa", "0xb", "0xc"]))
    if res is None:
        return False, stop
    kinds = [i["kind"] for i in res["open_items"]]
    return code == 2 and kinds == ["CREDIT_RECORD_NOT_GIVEN"], str(kinds)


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
            "native_identities": {}, "external_executables": []}


def main(argv: list[str] | None = None) -> int:
    """Run every declared case; write the Ledger result unless --no-ledger."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--script", default=SCRIPT)
    parser.add_argument("--no-ledger", action="store_true")
    args = parser.parse_args(argv)
    cases = Cases()
    cases.run("expected-ids", case_expected_ids)
    root = tempfile.mkdtemp(prefix="hr_check_fx_")
    table = {"HR1": case_hr1, "HR2": case_hr2, "HR3": case_hr3, "HR4": case_hr4, "HR5": case_hr5,
             "HR6": case_hr6, "HR7": case_hr7, "HR8": case_hr8, "BINDING": case_binding,
             "CREDIT-ABSENT": case_credit_absent}
    try:
        script = load_module(args.script, "r126_hr_check_ut")
        for cid, fn in table.items():
            cases.run(cid, lambda cid=cid, fn=fn: fn(World(root, cid, script)))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    passed = sum(c["ok"] for c in cases.rows)
    print(f"{passed}/{len(cases.rows)} OK")
    if not args.no_ledger:
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
        result = {"artifact": "r126_hr_check_fixture", "utc": stamp, "script": args.script,
                  "script_sha256": sha256_file(args.script),
                  "expected_files": {t: {"file": f, "sha256": sha256_file(os.path.join(NB, f))}
                                     for t, f in EXPECTED.items()},
                  "declared_cases": DECLARED_CASES, "cases": cases.rows, "passed": passed,
                  "total": len(cases.rows), "outputs": [], "run_manifest": run_manifest()}
        path = os.path.join(LEDGER, f"r126_hr_check_fixture_{stamp}.json")
        with open(path, "x", encoding="utf-8") as handle:
            json.dump(result, handle, indent=1)
        print("ledger:", path, sha256_file(path)[:8])
    return 0 if passed == len(cases.rows) == len(DECLARED_CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
