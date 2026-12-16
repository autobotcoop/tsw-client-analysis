"""READ_ONLY DIAGNOSTIC: the tool side's supplementary link file of step (c4) (cast (c138)).

Purpose: the producer copy of (c138) (HISTORY.md line 1424), as (c143)-(c145), (c147) (line
1432), (c154), (c156) (line 1438), (c162) (line 1441) and (c174) (line 1456) amend it, formed by
next_batch/r137_links_tool_supplementary_gen.py as the text of the approved producer
tools/ghidra/r137_links_tool.py with stated replacements (option (e) of line 1451). The rows of
the approved rule come from the approved row function `link_rows`, unchanged in what it does,
and are held equal to the approved tool link file row for row and byte for byte; in addition the
file holds the added rows, the table `fallthrough_links` of the fall-throughs between two
non-barred functions, the table `body_end_instructions`, the approved fall rows whose instruction
is an unclassified transfer, and the barred-context list. An unclassified transfer whose holder
and one owner of its next address are not barred gives a conflict report and no supplementary
file. The layout is the saved statement
C:/TSW_Analysis/next_batch/c4_supplementary_layout_statement_r3.json. The output is no link file:
its artifact kind is `r137_links_supplementary`, refused by the approved builder's loader. The
project is not opened.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library, capstone through desc_flow and the project's
    scripts; nothing newer than 3.13.

Inputs: the function list, the bar list, the out-of-body starts file, the approved tool link
file and the approved Ghidra link file, each link file with its SHA-256 (STOP unless the file
has it).
Outputs: <out-dir>/r137_links_tool_supplementary_<UTC>.json, or on a conflict
<out-dir>/r137_links_tool_supplementary_conflict_<UTC>.json; beside it
<out-dir>/r137_links_tool_supplementary_run_<UTC>.json with run_manifest (with
`project_modules` and capstone's native library, (c223)) and `outputs` (each entry
`filename`, `sha256`, `artifact_type`). Never
overwritten. Exit 0 the supplementary file written; 2 a conflict report written; 1 a STOP
(nothing written).

Command line:
    tools/.venv/Scripts/python.exe -I tools/ghidra/r137_links_tool_supplementary.py
        --function-list <fl> --bar-list <appendix> --oob <r137_oob_starts json>
        --tool-links <file> <sha256> --ghidra-links <file> <sha256>
        [--out-dir C:/TSW_Analysis/descriptions]
"""
import argparse
import datetime
import hashlib
import json
import os
import importlib.metadata
import platform
import sys
from types import ModuleType
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import r137_bar
from r137_dependents import Bodies, function_list_sha256, TRANSFER, FALLS

KIND = {"DIRECT_CALL": "call", "NEAR_INDIRECT_CALL": "call", "DIRECT_JUMP": "jump",
        "CONDITIONAL_DIRECT_JUMP": "cond", "LOOP_FAMILY_DIRECT_JUMP": "cond",
        "JECXZ_DIRECT_JUMP": "cond", "NEAR_INDIRECT_JUMP": "nofall", "NEAR_RET": "nofall",
        "NEAR_RET_WITH_CLEANUP": "nofall", "TRAP": "nofall",
        "UNCLASSIFIED_CONTROL_TRANSFER": "fall", "NOT_A_CONTROL_TRANSFER": "fall"}


def sha(p: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(p, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def link_rows(F, ctx, body, barred):
    """[[function, instruction, length, kind, targets, None]] for every function of body
    (ascending)."""
    Bd = Bodies(body)
    rows = []
    for f in sorted(body):
        for i in F.decode(ctx, f):
            kind = KIND.get(i.xc)
            if kind is None:
                raise SystemExit(f"[STOP] links (tool): class {i.xc!r} at {i.a:#x} has no kind")
            targets = [i.target] if kind in TRANSFER and i.target is not None else []
            keep = bool(targets)
            if not keep and kind in FALLS:
                t = i.a + i.size
                keep = not Bd.inbody(f, t) and any(f in barred or g in barred
                                                   for g in Bd.owners(t) - {f})
            if keep:
                rows.append([f, i.a, i.size, kind, targets, None])
    return rows


SIX_KINDS = ("NOT_A_CONTROL_TRANSFER", "DIRECT_CALL", "NEAR_INDIRECT_CALL",
             "CONDITIONAL_DIRECT_JUMP", "LOOP_FAMILY_DIRECT_JUMP", "JECXZ_DIRECT_JUMP")
UNCLASSIFIED = "UNCLASSIFIED_CONTROL_TRANSFER"
SUPPLEMENT = "r137_links_supplementary"
CONFLICT = "r137_links_supplementary_conflict"
REGISTERED = (SUPPLEMENT, CONFLICT)
MARK = "DIAGNOSTIC_ONLY"
CONFLICT_STATUS = "UNCLASSIFIED_TRANSFER_FALLTHROUGH_CONFLICT"
SIDES = ("tool", "ghidra")
APPROVED_PRODUCER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "r137_links_tool.py")


class CopyStop(SystemExit):
    """A STOP of the copy: the message names the control; nothing is written."""

    def __init__(self, message: str) -> None:
        super().__init__(f"[STOP] links (tool, supplementary): {message}")
        self.message = message


def rows_serialised(rows: list) -> bytes:
    """The rows as the approved producer serialises them (compact separators), UTF-8."""
    return json.dumps(rows, separators=(",", ":")).encode("utf-8")


def barred_value(source_barred: bool, every_owner_barred: bool) -> str:
    """(c162): which of the two functions is barred."""
    if source_barred and every_owner_barred:
        return "both"
    return "source" if source_barred else "target"


def instruction_bytes(ctx: dict, address: int, size: int) -> str:
    """The instruction's bytes as lowercase hexadecimal text, from the decoded image."""
    start = address - ctx["B"]
    return bytes(ctx["img"][start:start + size]).hex()


def supplementary_parts(F, ctx: dict, body: dict, barred: set,
                        approved_rows: list) -> dict:
    """(c138), (c144)-(c145), (c154), (c156), (c162), (c174): the added rows, the two tables,
    the barred-context list, the conflict entries and the unclassified approved fall rows."""
    bodies = Bodies(body)
    approved_at = {(r[0], r[1]) for r in approved_rows}
    added, links, body_end, context, conflicts = [], [], [], [], []
    unclassified_at = set()
    for f in sorted(body):
        for i in F.decode(ctx, f):
            if i.xc == UNCLASSIFIED:
                unclassified_at.add((f, i.a))
            t = i.a + i.size
            if bodies.inbody(f, t):
                continue
            every = sorted(bodies.owners(t) - {f})
            if not every:
                continue
            data = instruction_bytes(ctx, i.a, i.size)
            free = [g for g in every if g not in barred]
            if i.xc == UNCLASSIFIED:
                targets = [{"target_function_entry": g, "target_is_entry": t == g} for g in every]
                if f not in barred and free:
                    conflicts.append({"source_function": f, "instruction_address": i.a,
                                      "instruction_length": i.size, "instruction_bytes": data,
                                      "canonical_class": i.xc, "architectural_next_address": t,
                                      "targets": targets})
                else:
                    context.append({"function": f, "instruction": i.a, "length": i.size,
                                    "bytes": data, "canonical_class": i.xc,
                                    "architectural_next_address": t, "targets": targets,
                                    "barred": barred_value(f in barred,
                                                           all(g in barred for g in every))})
                continue
            if f in barred or not free:
                continue
            body_end.append({"function": f, "instruction": i.a, "length": i.size, "bytes": data,
                             "canonical_class": i.xc, "next_address": t, "owners": free})
            if i.xc not in SIX_KINDS:
                continue
            source = "approved" if (f, i.a) in approved_at else "added"
            if source == "added":
                added.append([f, i.a, i.size, KIND[i.xc], [], None])
            links.extend({"function": f, "instruction": i.a, "length": i.size, "bytes": data,
                          "instruction_kind": i.xc, "target_address": t,
                          "target_function_entry": g, "target_is_entry": t == g,
                          "row_source": source, "status": "LINK", "open": False,
                          "architectural_fallthrough_address": t} for g in free)
    unclassified_rows = [r for r in approved_rows
                         if r[3] == "fall" and (r[0], r[1]) in unclassified_at]
    return {"added_rows": added, "fallthrough_links": links, "body_end_instructions": body_end,
            "approved_fall_rows_unclassified": unclassified_rows,
            "unclassified_transfer_barred_context": context, "conflicts": conflicts}


def check_added(added: list, body: dict, barred: set, approved_rows: list) -> None:
    """(c147), LD15: every added row has no direct target, a class that falls through, a next
    address outside its function's body and inside another's, neither function barred, and is
    no approved row."""
    bodies = Bodies(body)
    approved_at = {(r[0], r[1]) for r in approved_rows}
    for f, a, n, kind, targets, ff in added:
        t = a + n
        owners = bodies.owners(t) - {f}
        ok = (not targets and kind in FALLS and ff is None and not bodies.inbody(f, t)
              and bool(owners) and f not in barred and any(g not in barred for g in owners)
              and (f, a) not in approved_at)
        if not ok:
            raise CopyStop(f"the added row at {a:#x} is not a row of (c138) (c147)")


def load_approved(side: str, path: str, want_sha256: str) -> dict:
    """An approved link file pinned by its SHA-256 (LD16)."""
    if not os.path.isfile(path):
        raise CopyStop(f"the approved {side} link file {path} does not exist (LD16)")
    if sha(path) != want_sha256.lower():
        raise CopyStop(f"the approved {side} link file does not have the SHA-256 given")
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if data.get("artifact") != "r137_links" or data.get("side") != side:
        raise CopyStop(f"the {side} input is not an approved link file of that side")
    return data


def check_bindings(approved: dict, bindings: dict, rows: list) -> None:
    """(c139), (c143), (c147): the rows and the bindings against both approved link files."""
    own, other = approved["tool"]["data"], approved["ghidra"]["data"]
    for key, want in bindings.items():
        if own.get(key) != want:
            raise CopyStop(f"the approved tool link file names another {key} (c139)")
    for key in ("function_list_sha256", "function_list_file_sha256", "bar_list_sha256",
                "exe_sha256"):
        if other.get(key) != bindings[key]:
            raise CopyStop(f"the approved ghidra link file names another {key} (c147)")
    if rows != own["rows"]:
        raise CopyStop("the rows of the approved rule are not the approved link file's row for "
                       "row and in order (c139)")
    if rows_serialised(rows) != rows_serialised(own["rows"]):
        raise CopyStop("the rows are not the approved link file's byte for byte (c143)")


def form_output(F, ctx: dict, body: dict, bar, paths: dict, approved: dict,
                utc: str) -> tuple[str, dict]:
    """Every control and the output: ("supplement", file) or ("conflict", report)."""
    barred = set(bar.addresses)
    rows = link_rows(F, ctx, body, barred)
    bindings = {"function_list_sha256": function_list_sha256(body),
                "function_list_file_sha256": sha(paths["function_list"]),
                "bar_list_sha256": bar.sha256, "decoder": "desc_flow.py " + sha(F.__file__),
                "exe_sha256": paths["exe_sha256"], "oob_file_sha256": sha(paths["oob"])}
    check_bindings(approved, bindings, rows)
    parts = supplementary_parts(F, ctx, body, barred, rows)
    check_added(parts["added_rows"], body, barred, rows)
    head = {"side": "tool", "mark": MARK, "utc": utc,
            "producer_sha256": sha(os.path.abspath(__file__)),
            "approved_producer_sha256": sha(APPROVED_PRODUCER),
            "function_list": os.path.basename(paths["function_list"]),
            "function_list_sha256": bindings["function_list_sha256"],
            "function_list_file_sha256": bindings["function_list_file_sha256"],
            "bar_list_sha256": bar.sha256, "decoder": bindings["decoder"],
            "program_sha256": bindings["exe_sha256"],
            "approved_links": {s: {"file": os.path.basename(approved[s]["path"]),
                                   "sha256": approved[s]["sha256"]} for s in SIDES}}
    if parts["conflicts"]:
        return "conflict", {"artifact": CONFLICT, **head, "status": CONFLICT_STATUS,
                            "entries": parts["conflicts"]}
    return "supplement", {
        "artifact": SUPPLEMENT, **head, "fall_through_rows_complete": True, "rows": rows,
        "rows_serialisation_sha256": hashlib.sha256(rows_serialised(rows)).hexdigest(),
        "added_rows": parts["added_rows"], "fallthrough_links": parts["fallthrough_links"],
        "body_end_instructions": parts["body_end_instructions"],
        "approved_fall_rows_unclassified": parts["approved_fall_rows_unclassified"],
        "unclassified_transfer_barred_context": parts["unclassified_transfer_barred_context"],
        "oob_file_sha256": bindings["oob_file_sha256"]}


def run_manifest(decoder: ModuleType) -> dict:
    """The run manifest of this run (P14.4 of tools/PYTHON_STYLE.md with r181 (b), (c223)):
    the decoder module the copy reaches capstone through, capstone's distribution and
    version, and the SHA-256 of the native library loaded; not found -> STOP."""
    capstone = sys.modules.get("capstone")
    library = getattr(getattr(capstone, "_cs", None), "_name", None)
    if capstone is None or not library or not os.path.isfile(library):
        raise CopyStop("the native library of capstone is not found (c223, r181 (b))")
    module = os.path.abspath(decoder.__file__)
    return {"python_version": platform.python_version(), "python_minimum": "3.13",
            "execution_environment": "analysis", "version_specific_dependencies": [],
            "script_sha256": sha(os.path.abspath(__file__)),
            "project_modules": [{"name": decoder.__name__, "path": module,
                                 "sha256": sha(module)}],
            "third_party_packages": {"capstone": {
                "distribution": "capstone",
                "version": importlib.metadata.version("capstone")}},
            "native_identities": {"capstone": {"library": library, "sha256": sha(library)}},
            "external_executables": []}


def produce(F, ctx: dict, body: dict, bar, paths: dict, links: dict,
            out_dir: str) -> int:
    """Load the approved link files, form the output and write it; return the exit code."""
    approved = {s: {"path": links[s][0], "sha256": links[s][1].lower(),
                    "data": load_approved(s, *links[s])} for s in SIDES}
    utc = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    kind, data = form_output(F, ctx, body, bar, paths, approved, utc)
    stem = "r137_links_tool_supplementary" + ("_conflict" if kind == "conflict" else "")
    path = os.path.join(out_dir, f"{stem}_{utc}.json")
    run_path = os.path.join(out_dir, f"r137_links_tool_supplementary_run_{utc}.json")
    for target in (path, run_path):
        if os.path.exists(target):
            raise CopyStop(f"{target} exists")
    artifact_type = data.get("artifact")
    if artifact_type not in REGISTERED or "artifact_type" in data:
        raise CopyStop(f"ARTIFACT_TYPE_UNDECLARED: {artifact_type!r} (c223, r178 (c))")
    manifest = run_manifest(F)
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(data, handle, separators=(",", ":"))
    with open(run_path, "x", encoding="utf-8") as handle:
        json.dump({"artifact": "r137_links_tool_supplementary_run", "utc": utc, "kind": kind,
                   "outputs": [{"filename": path, "sha256": sha(path),
                                "artifact_type": artifact_type}],
                   "run_manifest": manifest}, handle, indent=1)
    print(kind, path, sha(path)[:8])
    return 2 if kind == "conflict" else 0


def main() -> int:
    """Set up the decoder over the program as the approved producer does; produce."""
    ap = argparse.ArgumentParser()
    for k in ("--function-list", "--bar-list", "--oob"):
        ap.add_argument(k, required=True)
    for k in ("--tool-links", "--ghidra-links"):
        ap.add_argument(k, nargs=2, required=True)
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions")
    a = ap.parse_args()
    import desc_flow as F
    import sop_gates as S
    with open(a.function_list, encoding="utf-8") as handle:
        fl = json.load(handle)["functions"]
    proj = {int(x["entry"], 16): x for x in fl if not x["external"]}
    formal = {e: "USER_DEFINED" for e, x in proj.items() if x.get("source") == "USER_DEFINED"}
    bar = r137_bar.load(a.bar_list, a.function_list, formal)
    ctx = S.context()
    ctx["body"] = body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]]
                          for f, x in proj.items() if x.get("body")}
    F.add_relocations(ctx, S.P("TheSecretWorldDX11.exe"))
    F.add_oob_starts(ctx, a.oob, S.LOCKED_SHA256)
    paths = {"function_list": a.function_list, "oob": a.oob, "exe_sha256": S.LOCKED_SHA256}
    links = {"tool": a.tool_links, "ghidra": a.ghidra_links}
    return produce(F, ctx, body, bar, paths, links, a.out_dir)


if __name__ == "__main__":
    sys.exit(main())
