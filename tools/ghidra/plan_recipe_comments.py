r"""Planner for the build-recipe line of 270 library comments that names a wrong script.

Runtime:
    Python: >=3.13
    Environments: pyghidra (tools\.venv313)
    Compatibility: Not supported in the analysis and angr environments.

READ_ONLY; a planner never mutates. Item 432 (HISTORY.md line 2833): the comments of three
libraries say "tools/libbuild.ps1", which did not build them. The names stay; one line of each
comment is replaced and one note is added. All or nothing: at the first check that fails it
prints the address and the reason and writes no plan. Checked for every PROMOTED entry of the
labels in EXPECTED: the logs and their plans by SHA-256, the count of each label, the
function's name and source, and its live comment: own head, closing bar, the wrong line exactly
once and no other recipe line, not corrected before, and equal to the promotion comment, at
most with the Signature line of Rev 1.12 before the closing bar.

Usage (-I, Ghidra GUI closed):
    tools\.venv313\Scripts\python.exe -I tools\ghidra\plan_recipe_comments.py
        --log <commit log> <SHA-256> (once for each log) [--project <folder>]
        [--out-dir <folder>]
Output: recipe_comment_plan_<UTC>.json in the out-dir, its SHA-256 printed.
"""
import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import libgates
from plan_library_withdrawal import GHIDRA, LEDGER, LIVE, digest, load, refuse

SCRIPT = "tools/ghidra/plan_recipe_comments.py"
ARTIFACT, ACTION = "recipe_comment_plan", "CORRECT_RECIPE_LINE"
EXPECTED = {"libjpeg_6b_scaleform": 119, "libpng_1.2.32": 147, "tbb_3.0u8": 4}
KINDS = {"as promoted": 135, "with a later Signature line": 135}
WRONG = "tools/libbuild.ps1"
RECIPE, SIGNATURE, BAR = "  - Build Recipe:", "  - Signature:", "=" * 80
ITEM = "(item 432)."
RECORD = {"function_entry", "name", "label", "log", "action", "old_line", "new_line", "note",
          "kind", "comment_sha256"}


def texts(label: str) -> dict[str, str]:
    """The wrong line, the right line and the note's fixed part of a label."""
    script, settings = libgates.recipe(label), libgates.LIBS[label][4]
    return {"old_line": f"{RECIPE}   {WRONG}: {settings}",
            "new_line": f"{RECIPE}   {script}: {settings}",
            "note": (f"Build Recipe named {WRONG}; the build was made by {script}. Settings, "
                     f"name and match unchanged {ITEM}")}


def comment_problem(comment: str, name: str, old_line: str, new_line: str) -> str | None:
    """Say why a comment may not be corrected, or None."""
    lines = comment.split("\n")
    recipes = [line for line in lines if line.startswith(RECIPE)]
    if new_line in lines or any(line.endswith(ITEM) for line in lines):
        return "the comment is already corrected"
    if lines[:3] != [BAR, f"[Library Match] {name}", BAR]:
        return "the comment's head is not that of this name"
    if lines[-1] != BAR:
        return "the comment does not end with its bar"
    if recipes != [old_line]:
        return f"the wrong line does not stand exactly once ({len(recipes)} recipe lines)"
    return None


def promoted(log_path: str, sha256: str) -> list[dict]:
    """The PROMOTED entries of the labels in one log, each with its promotion comment."""
    log = load(log_path, sha256, "the commit log")
    source = log.get("provenance", {})
    if log.get("artifact_type") != "library_name_log" or source.get("run_mode") != "COMMIT":
        refuse(f"{log_path} is no COMMIT log of library names")
    plan = load(source["plan"], source["plan_sha256"], "the logged plan")
    rows = {row["function_entry"]: row for row in plan["records"]}
    found = []
    for entry in log["entries"]:
        if entry.get("result") != "PROMOTED" or entry.get("library") not in EXPECTED:
            continue
        address, label = entry["function_entry"], entry["library"]
        wrong = texts(label)
        made = libgates.gold_comment(
            rows[address], Path(source["snapshot"]).name, Path(source["plan"]).name,
            source["plan_sha256"], source["generated_utc"], source["script_name"])
        found.append({"function_entry": address, "name": entry["proposed_name"],
                      "label": label, "log": Path(log_path).name, "action": ACTION, **wrong,
                      "made": made.replace(wrong["new_line"], wrong["old_line"])})
    return found


def kind_of(comment: str, made: str) -> str | None:
    """Tell the promotion comment from the one with a later Signature line."""
    if comment == made:
        return "as promoted"
    lines = comment.split("\n")
    if lines[-2].startswith(SIGNATURE) and "\n".join([*lines[:-2], BAR]) == made:
        return "with a later Signature line"
    return None


def check_functions(project: str, records: list[dict]) -> tuple[str, str]:
    """Compare the functions with the records; return the program's name and SHA-256."""
    import pyghidra
    if not pyghidra.started():
        pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType
    opened = GhidraProject.openProject(project, "TSW", True)
    try:
        name = next(iter(opened.getRootFolder().getFiles())).getName()
        program = opened.openProgram("/", name, True)
        sha = (program.getExecutableSHA256() or "").lower()
        space = program.getAddressFactory().getDefaultAddressSpace()
        problem = None
        for record in records:
            function = program.getFunctionManager().getFunctionAt(
                space.getAddress(int(record["function_entry"], 16)))
            if function is None:
                problem = "no function at this address"
            elif str(function.getName(True)) != record["name"]:
                problem = f"the name differs: now {function.getName(True)}"
            elif function.getSymbol().getSource() != SourceType.USER_DEFINED:
                problem = f"the name's source is {function.getSymbol().getSource()}"
            else:
                comment = str(function.getComment() or "")
                problem = comment_problem(comment, record["name"], record["old_line"],
                                          record["new_line"])
                record["kind"] = None if problem else kind_of(comment, record.pop("made"))
                record["comment_sha256"] = digest(comment.encode("utf-8"))
                if not problem and record["kind"] is None:
                    problem = "the comment is not the promotion comment"
            if problem:
                problem = f"{record['function_entry']}: {problem}"
                break
        opened.close(program)
    finally:
        opened.close()
    if problem:
        refuse(problem)
    return name, sha


def main(arguments: list[str] | None = None) -> None:
    """Check everything and write the plan."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", nargs=2, action="append", required=True)
    parser.add_argument("--project", default=str(LIVE))
    parser.add_argument("--out-dir", default=str(LEDGER))
    args = parser.parse_args(arguments)
    records = [record for path, sha256 in args.log for record in promoted(path, sha256)]
    counts = Counter(record["label"] for record in records)
    if counts != EXPECTED or len({r["function_entry"] for r in records}) != len(records):
        refuse(f"the logs hold {dict(counts)}, not {EXPECTED}")
    name, sha = check_functions(args.project, records)
    kinds = Counter(record["kind"] for record in records)
    if kinds != KINDS:
        refuse(f"the comments are {dict(kinds)}, not {KINDS}")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    plan = {"artifact_type": ARTIFACT, "provenance": {
        "program_name": name, "program_sha256": sha, "script_name": SCRIPT,
        "run_mode": "READ_ONLY", "project": args.project, "generated_utc": stamp,
        "logs": args.log, "libgates_sha256": digest(Path(libgates.__file__).read_bytes())},
        "count_verification": {"records": len(records), "labels": dict(counts),
                               "kinds": dict(kinds)},
        "records": records,
        "non_actions": ["no name, source, namespace, signature or type changed",
                        "no other line of the comments changed"]}
    out = Path(args.out_dir, f"{ARTIFACT}_{stamp}.json")
    with out.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(plan, handle, indent=1)
    print(f"plan {out} sha256 {digest(out.read_bytes())}; records {len(records)} "
          f"{dict(counts)} {dict(kinds)}; program sha256 {sha}")


if __name__ == "__main__":
    main()
