"""READ_ONLY producers of three inputs of the variant script r119_variants.py (item 164).

Purpose: casts (c211), (c219) and (c213) of HISTORY.md lines 1484 and 1485, with (c229) (3) of
line 1492, on the user's words "1 and 2 go" (line 1491). Three modes:
  barred   (c211): from the approved dependents record alone, held to the SHA-256 the freeze
           record names for it: `barred` its list `barred`, `barred_dependent` the `entry` of
           each of its `dependents`, the record named by file and hash; STOP unless the two
           lists are disjoint and every key has the form of the records' `function` field.
  callees  (c219): from the approved tool link file, held to the freeze record's hash, and the
           function list it names: per function the ascending entries that a row of kind `call`
           names as target, or a row of kind `jump` names as target where the target is the entry
           of a function of the list outside the function's own body ranges (by range). The file
           the variant script reads is one merged list per function; the run result states per
           function which came by a call and which by a jump, and counts what was left out:
           call targets that are no entry, jump targets that are no entry, jump targets inside
           the own body (those that are an entry apart), `cond` rows whose target is an entry.
  b2       (c213): the body ranges of the function list decoded through the final desc_flow.py,
           held to the freeze record's hash and unchanged after the run: per function the
           instruction addresses of each rule's form, by form alone whatever the dataflow did
           there: alignment `and esp, imm` whose mask is exact (the final tool's own test, the
           mask of all ones included); lea the two forms the final tool's own text test accepts
           (`lea esp, [esp +- d]`, `lea esp, [ebp +- d]`); and the two counts.
Every output entry (P14.4, P14.6) is checked before any file is written: an output holding both
`artifact` and `artifact_type` with different values is a STOP ((c229) (3), NI13); a name not
registered is a STOP `ARTIFACT_TYPE_UNDECLARED`; an output with neither is `json_result`.
Opus-derived: one script with three modes, the file names, the result layout, the out folder.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library, capstone through desc_flow and the project's
    scripts; nothing newer than 3.13.

Inputs: --freeze-record <file> <sha256> (its `dependents_record`, `links.tool`, `function_list`
and `scripts["desc_flow.py"]`); per mode: barred --dependents <file>; callees --tool-links
<file> --function-list <file>; b2 --function-list <file> (the program through sop_gates).
Outputs (never overwritten), in --out-dir (default C:/TSW_Analysis/descriptions): the input file
(r119_barred_input_<UTC>.json, r119_callees_input_<UTC>.json or r119_b2_input_<UTC>.json) and
the run result r119_input_producer_<mode>_run_<UTC>.json with run_manifest and `outputs`.
Exit 0 written; 1 a STOP (nothing written).

Command line:
    tools/.venv/Scripts/python.exe -I tools/ghidra/r119_input_producers.py --mode barred
        --freeze-record <file> <sha256> --dependents <file> [--out-dir <dir>]
    ... --mode callees --freeze-record <file> <sha256> --tool-links <file> --function-list <file>
    ... --mode b2 --freeze-record <file> <sha256> --function-list <file>
"""

import argparse
import datetime
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import sys
from collections.abc import Callable, Mapping
from types import ModuleType

GH = os.path.dirname(os.path.abspath(__file__))
REGISTERED = ("r119_barred_input", "r119_b2_input")
GENERAL = "json_result"
KEY = re.compile(r"0x[0-9a-f]+")
LEA_FORM = re.compile(r"esp, \[(esp|ebp)(?: [+-] (?:0x[0-9a-f]+|\d+))?\]")


class ProducerStop(SystemExit):
    """A STOP of a producer: the message names the control; nothing is written."""

    def __init__(self, message: str) -> None:
        super().__init__(f"[STOP] r119 input producer: {message}")
        self.message = message


def sha(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def read_json(path: str) -> dict:
    """Read a JSON file."""
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def held(path: str, want: str, what: str) -> dict:
    """The file read, held to the SHA-256 the freeze record names."""
    if not os.path.isfile(path) or sha(path) != want:
        raise ProducerStop(f"{what} does not have the SHA-256 the freeze record names")
    return read_json(path)


def key_form(keys: list[str], what: str) -> None:
    """Every key in the form of the records' `function` field (lowercase hex, no padding)."""
    for k in keys:
        if not isinstance(k, str) or not KEY.fullmatch(k) or f"{int(k, 16):#x}" != k:
            raise ProducerStop(f"{what}: the key {k!r} is not in the form of `function`")


def produce_barred(freeze: dict, dependents_path: str) -> tuple[str, dict, dict]:
    """(c211): the barred input."""
    record = held(dependents_path, freeze["dependents_record"]["sha256"], "the dependents record")
    barred = sorted(record["barred"], key=lambda k: int(k, 16))
    dependent = sorted((d["entry"] for d in record["dependents"]), key=lambda k: int(k, 16))
    key_form(barred, "barred")
    key_form(dependent, "barred_dependent")
    if set(barred) & set(dependent):
        raise ProducerStop("an entry stands in both lists (c211)")
    data = {"artifact": "r119_barred_input", "barred": barred, "barred_dependent": dependent,
            "dependents_record": {"file": os.path.basename(dependents_path),
                                  "sha256": sha(dependents_path)}}
    return "r119_barred_input", data, {"barred": len(barred), "barred_dependent": len(dependent)}


def bodies_of(function_list: dict) -> dict[int, list[tuple[int, int]]]:
    """The body ranges of the list's functions that are not external."""
    return {int(x["entry"], 16): [(int(s, 16), int(e, 16)) for s, e in x["body"]]
            for x in function_list["functions"] if not x["external"]}


def produce_callees(freeze: dict, links_path: str, list_path: str) -> tuple[str, dict, dict]:
    """(c219): the callees input, one merged list per function, and the result's details."""
    links = held(links_path, freeze["links"]["tool"]["sha256"], "the tool link file")
    if links.get("artifact") != "r137_links" or links.get("side") != "tool":
        raise ProducerStop("the link file is not the approved tool link file (NI5)")
    if links.get("function_list_file_sha256") != sha(list_path):
        raise ProducerStop("the link file is not of the given function list (NI5)")
    body = bodies_of(read_json(list_path))
    left = dict.fromkeys(("call_target_not_entry", "jump_target_not_entry",
                          "jump_target_in_own_body", "jump_target_in_own_body_entry",
                          "cond_target_entry"), 0)
    by_call: dict[int, set[int]] = {}
    by_jump: dict[int, set[int]] = {}
    for f, _at, _size, kind, targets, _rest in links["rows"]:
        for t in targets:
            own = any(lo <= t <= hi for lo, hi in body.get(f, []))
            if kind == "call":
                if t in body:
                    by_call.setdefault(f, set()).add(t)
                else:
                    left["call_target_not_entry"] += 1
            elif kind == "jump":
                if own:
                    left["jump_target_in_own_body"] += 1
                    left["jump_target_in_own_body_entry"] += t in body
                elif t in body:
                    by_jump.setdefault(f, set()).add(t)
                else:
                    left["jump_target_not_entry"] += 1
            elif kind == "cond" and t in body:
                left["cond_target_entry"] += 1
    functions = sorted(set(by_call) | set(by_jump))
    data = {f"{f:#x}": [f"{t:#x}" for t in sorted(by_call.get(f, set()) | by_jump.get(f, set()))]
            for f in functions}
    def hexes(found: dict[int, set[int]], f: int) -> list[str]:
        return [f"{t:#x}" for t in sorted(found.get(f, set()))]

    details = {"left_out": left, "functions": len(data),
               "per_function": {f"{f:#x}": {"by_call": hexes(by_call, f),
                                            "by_jump": hexes(by_jump, f)} for f in functions}}
    return "r119_callees_input", data, details


def alignment_form(i: object) -> bool:
    """`and esp, imm` with an exact mask: the final tool's own test (desc_flow, v4 bounded
    alignment: shift = ~mask, exact when shift != 0xffffffff and shift & (shift + 1) == 0)."""
    ops = i.ops
    if i.mn != "and" or len(ops) != 2:
        return False
    if ops[0][0] != "r" or ops[0][1] != "esp" or ops[1][0] != "i":
        return False
    shift = (~(ops[1][1] & 0xffffffff)) & 0xffffffff
    return shift != 0xffffffff and (shift & (shift + 1)) == 0


def lea_form(F: ModuleType, i: object) -> bool:
    """`lea esp, [esp +- d]` or `lea esp, [ebp +- d]`: the final tool's own text test."""
    return (i.mn == "lea" and len(i.ops) == 2 and F._full(i.ops[0]) == "esp"
            and LEA_FORM.fullmatch(i.op) is not None)


def produce_b2(F: ModuleType, ctx: dict, freeze: dict) -> tuple[str, dict, dict]:
    """(c213): per function the addresses of each rule's form and the two counts."""
    want = freeze["scripts"]["desc_flow.py"]
    if sha(F.__file__) != want:
        raise ProducerStop("desc_flow.py does not have the freeze record's hash (NI9)")
    functions: dict[str, dict] = {}
    for f in sorted(ctx["body"]):
        alignment, lea = [], []
        for i in F.decode(ctx, f):
            if alignment_form(i):
                alignment.append(f"{i.a:#x}")
            elif lea_form(F, i):
                lea.append(f"{i.a:#x}")
        if alignment or lea:
            functions[f"{f:#x}"] = {"alignment": alignment, "lea_esp": lea,
                                    "and_esp_count": len(alignment), "lea_esp_count": len(lea)}
    if sha(F.__file__) != want:
        raise ProducerStop("desc_flow.py changed during the run (NI9)")
    data = {"artifact": "r119_b2_input", "functions": functions,
            "decoder": {"file": "desc_flow.py", "sha256": want}}
    return "r119_b2_input", data, {"functions_with_a_form": len(functions)}


def output_type(data: object) -> str:
    """The artifact_type of an output (P14.6, (c229) (3)); STOP before any write."""
    named = data.get("artifact") if isinstance(data, dict) else None
    typed = data.get("artifact_type") if isinstance(data, dict) else None
    if named is not None and typed is not None and named != typed:
        raise ProducerStop(f"the output holds artifact {named!r} and artifact_type {typed!r} "
                           "((c229) (3))")
    value = typed if typed is not None else named
    if value is None:
        return GENERAL
    if value not in REGISTERED:
        raise ProducerStop(f"ARTIFACT_TYPE_UNDECLARED: {value!r} (r178 (c))")
    return value


def run_manifest(decoder: ModuleType | None) -> dict:
    """The run manifest (P14.4); for b2 with r181 (b): desc_flow, capstone and its library."""
    manifest = {"python_version": platform.python_version(), "python_minimum": "3.13",
                "execution_environment": "analysis", "version_specific_dependencies": [],
                "script_sha256": sha(os.path.abspath(__file__)), "third_party_packages": {},
                "native_identities": {}, "external_executables": []}
    if decoder is not None:
        capstone = sys.modules.get("capstone")
        library = getattr(getattr(capstone, "_cs", None), "_name", None)
        if capstone is None or not library or not os.path.isfile(library):
            raise ProducerStop("the native library of capstone is not found (r181 (b))")
        module = os.path.abspath(decoder.__file__)
        manifest["project_modules"] = [{"name": decoder.__name__, "path": module,
                                        "sha256": sha(module)}]
        manifest["third_party_packages"] = {"capstone": {
            "distribution": "capstone", "version": importlib.metadata.version("capstone")}}
        manifest["native_identities"] = {"capstone": {"library": library, "sha256": sha(library)}}
    return manifest


def emit(out_dir: str, mode: str, stem: str, data: dict, details: dict,
         freeze: Mapping[str, str], decoder: ModuleType | None = None) -> int:
    """Check the entry, then write the input file and the run result; return the exit code."""
    utc = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(out_dir, f"{stem}_{utc}.json")
    run_path = os.path.join(out_dir, f"r119_input_producer_{mode}_run_{utc}.json")
    artifact_type = output_type(data)
    manifest = run_manifest(decoder)
    for target in (path, run_path):
        if os.path.exists(target):
            raise ProducerStop(f"{target} exists")
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(data, handle, indent=1)
    with open(run_path, "x", encoding="utf-8") as handle:
        json.dump({"artifact": "r119_input_producer_run", "mode": mode, "utc": utc,
                   "freeze_record": dict(freeze), "details": details,
                   "outputs": [{"filename": path, "sha256": sha(path),
                                "artifact_type": artifact_type}],
                   "run_manifest": manifest}, handle, indent=1)
    print(mode, path, sha(path)[:8])
    return 0


def main(argv: list[str] | None = None) -> int:
    """Read the freeze record, run one mode, write its outputs."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("barred", "callees", "b2"), required=True)
    ap.add_argument("--freeze-record", nargs=2, required=True)
    for k in ("--dependents", "--tool-links", "--function-list"):
        ap.add_argument(k)
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions")
    a = ap.parse_args(argv)
    path, digest = a.freeze_record
    if not os.path.isfile(path) or sha(path) != digest.lower():
        print("[STOP] the freeze record does not have the SHA-256 given; nothing written")
        return 1
    freeze = read_json(path)
    bound = {"file": os.path.basename(path), "sha256": digest.lower()}
    runs: dict[str, Callable[[], tuple[str, dict, dict]]] = {
        "barred": lambda: produce_barred(freeze, a.dependents),
        "callees": lambda: produce_callees(freeze, a.tool_links, a.function_list)}
    if a.mode in runs:
        stem, data, details = runs[a.mode]()
        return emit(a.out_dir, a.mode, stem, data, details, bound)
    sys.path.insert(0, GH)
    import desc_flow as F
    import sop_gates as S
    fl = read_json(a.function_list)
    if sha(a.function_list) != freeze["function_list"]["file_sha256"]:
        raise ProducerStop("the function list is not the freeze record's")
    ctx = S.context()
    ctx["body"] = bodies_of(fl)
    stem, data, details = produce_b2(F, ctx, freeze)
    return emit(a.out_dir, a.mode, stem, data, details, bound, F)


if __name__ == "__main__":
    sys.exit(main())
