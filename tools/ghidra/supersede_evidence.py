r"""Replace the evidence of a standing library name: the block `supersedes` of a plan record.

Runtime:
    Python: >=3.13
    Environments: pyghidra (tools\.venv313) for blocks(); the rest needs no Ghidra
    Compatibility: Imported by plan_library_names.py (--supersede) and commit_library_names.py.

A library name can outlive the build its evidence cites (item 430, r694 section 3). A supersede
plan gives such a name a fresh record; the committer then replaces the plate comment and leaves
the name, its source, the labels and the signature as they are. Each record of such a plan
carries a block with the former symbol, the log that gave the name, the hash of the comment as
it stands in the project, and the code review of the function; the committer copies the block
into its log. The new comment is libgates.gold_comment's text, with nothing added.
A plan holds supersede records or ordinary records, never both.
"""
import glob
import hashlib
import json
import os
import re

import sop_gates as gates

KEY = "supersedes"
PARTS = {"former_symbol", "former_log", "former_log_sha256", "former_comment_sha256",
         "review", "review_sha256"}


def refuse(message: str) -> None:
    """Stop the run."""
    raise SystemExit(f"refused: {message}")


def digest(data: bytes) -> str:
    """SHA-256 of bytes."""
    return hashlib.sha256(data).hexdigest()


def read_review(path: str | None, sha256: str | None) -> str:
    """The text of the code review, if the file is the one given."""
    if not path or not sha256:
        refuse("a supersede plan needs --review and --review-sha256")
    if not os.path.isfile(path):
        refuse(f"no code review at {path}")
    with open(path, "rb") as handle:
        raw = handle.read()
    if digest(raw) != sha256.lower():
        refuse(f"the code review {path} has another SHA-256")
    return raw.decode("utf-8")


def standing_evidence() -> dict[int, tuple[str, str]]:
    """{address: (newest logged symbol, newest log that gave the name)} of library names."""
    found = {}
    for path in sorted(glob.glob(os.path.join(gates.LEDGER,
                                              "library_name_log_*_COMMIT.json"))):
        with open(path, encoding="utf-8") as handle:
            entries = json.load(handle)["entries"]
        for entry in entries:
            if entry.get("result") not in ("PROMOTED", "ALREADY_FORMAL"):
                continue
            address = int(entry["function_entry"], 16)
            log = path if entry["result"] == "PROMOTED" else found.get(address, ("", ""))[1]
            found[address] = (entry["symbol"], log)
    return found


def live_functions(addresses: list[int]) -> dict[int, tuple[str, str, str]]:
    """{address: (full name, source, plate comment)} as the project holds them, read-only."""
    import pyghidra
    if not pyghidra.started():
        pyghidra.start(install_dir=os.path.join(os.environ["USERPROFILE"], "scoop", "apps",
                                                "ghidra", "current"))
    from ghidra.base.project import GhidraProject
    found = {}
    project = GhidraProject.openProject(gates.LIVE, "TSW", True)
    try:
        name = next(iter(project.getRootFolder().getFiles())).getName()
        program = project.openProgram("/", name, True)
        space = program.getAddressFactory().getDefaultAddressSpace()
        for address in addresses:
            function = program.getFunctionManager().getFunctionAt(space.getAddress(address))
            if function is not None:
                found[address] = (str(function.getName(True)),
                                  str(function.getSymbol().getSource()),
                                  str(function.getComment() or ""))
        project.close(program)
    finally:
        project.close()
    return found


def blocks(ctx: dict, records: list[dict], review: str | None, sha256: str | None) -> None:
    """Give every record of a supersede plan its block, or refuse the whole plan."""
    text = read_review(review, sha256)
    formal, evidence = gates._formal_names(ctx), standing_evidence()
    for record in records:
        address = int(record["function_entry"], 16)
        symbol, log = evidence.get(address, ("", ""))
        if address not in formal:
            refuse(f"{address:#x} bears no formal name")
        if record["status"] != "CANDIDATE_PENDING_GATES":
            refuse(f"{address:#x} is no candidate today ({record['status']}): "
                   f"{record['reason']}")
        if formal[address] != record["proposed_name"]:
            refuse(f"{address:#x} bears {formal[address]}, not {record['proposed_name']}")
        if not log:
            refuse(f"{address:#x}: no library name log gave its name")
        if symbol == record["symbol"]:
            refuse(f"{address:#x} has this symbol as its evidence: nothing to supersede")
        if not re.search(rf"\b{address:#x}\b", text, re.IGNORECASE):
            refuse(f"the code review does not name {address:#x}")
    live = live_functions([int(record["function_entry"], 16) for record in records])
    for record in records:
        address = int(record["function_entry"], 16)
        name, source, comment = live.get(address, ("no function", "", ""))
        if (name, source) != (record["proposed_name"], "USER_DEFINED"):
            refuse(f"{address:#x} is {name} ({source}) in the project")
        symbol, log = evidence[address]
        with open(log, "rb") as handle:
            log_sha256 = digest(handle.read())
        record[KEY] = {
            "former_symbol": symbol, "former_log": os.path.basename(log),
            "former_log_sha256": log_sha256,
            "former_comment_sha256": digest(comment.encode("utf-8")),
            "review": os.path.abspath(review), "review_sha256": sha256.lower()}


def check_plan(plan: dict) -> None:
    """Refuse a mixed plan, a block with a part missing and a changed code review."""
    records = plan["records"]
    having = [record for record in records if KEY in record]
    if not having:
        return
    if len(having) != len(records) or plan["count_verification"].get("restore"):
        refuse("the plan holds supersede records and others together")
    for record in having:
        block = record[KEY]
        if set(block) != PARTS or not all(block.values()):
            refuse(f"{record['function_entry']}: the block {KEY} is not complete")
        read_review(block["review"], block["review_sha256"])


def live_problem(name: str, source: str, comment: str, record: dict) -> str | None:
    """Say why the function as it stands is not the one the plan saw, if it is not."""
    if name != record["proposed_name"]:
        return f"supersede: the name is {name}"
    if source != "USER_DEFINED":
        return f"supersede: the name source is {source}"
    if digest(comment.encode("utf-8")) != record[KEY]["former_comment_sha256"]:
        return "supersede: the plate comment is not the one the plan saw"
    return None
