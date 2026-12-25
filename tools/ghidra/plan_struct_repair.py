r"""Plan the repair of structures whose members a second method found wrong. READ_ONLY.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

HISTORY.md line 2692, item 412, part 1; standard library, no Ghidra. Every logged member that
the measurement calls wrong is planned for removal (ground `wrong`), and every unsettled one
that the settled file does not hold as sound (ground `unsettled`). The state before comes from
the COMMIT logs of commit_structs.py; the length after is the end of the last remaining member.
Settled file: {"rows": [{class, offset, verdict "sound", accesses [{function, at, read}]}]},
Opus's readings of unsettled members, each with at least one access read.
Refused, exit code 1, no plan written: a file whose SHA-256 differs; a log of a run that was
not saved; a log or a measurement not
in its form; a member to remove that is not in a log as placed, or has a name; a structure left
without a member; a settled row for a member not unsettled, or without an access.

    plan_struct_repair.py --baseline-sha256 <hex> --program-name <name>
        --measure <json> <sha256> --log <COMMIT log> <sha256> [--log ...]
        [--settled <json> <sha256>] [--out-dir <folder>]

Writes <out-dir>\struct_repair_plan_<UTC>.json (default the Ledger; mode x) and nothing else.
"""

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

SCRIPT = "tools/ghidra/plan_struct_repair.py"
LEDGER = Path(r"C:\TSW_Analysis\Ledger")
VERDICTS = {"sound", "wrong", "unsettled"}


def refuse(reason: str) -> None:
    """Stop without a plan."""
    raise SystemExit(f"refused: {reason}")


def load(name: str, wanted: str, inputs: dict[str, str]) -> dict:
    """Read an input whose SHA-256 is given, and keep both for the plan."""
    raw = Path(name).read_bytes()
    found = hashlib.sha256(raw).hexdigest()
    if found != wanted.lower():
        refuse(f"the SHA-256 of {name} is {found}, not the one given")
    inputs[Path(name).name] = found
    return json.loads(raw)


def verdicts_of(measured: dict) -> dict[tuple[str, str], str]:
    """The verdict of every logged member."""
    found = {}
    for one in measured["members"]:
        if one["group"] == "log":
            if one["verdict"] not in VERDICTS or (one["class"], one["offset"]) in found:
                refuse(f"the measurement's row of {one['class']} {one['offset']}")
            found[one["class"], one["offset"]] = one["verdict"]
    return found


def settled_of(settled: dict, verdicts: dict[tuple[str, str], str]) -> set[tuple[str, str]]:
    """The unsettled members that a recorded reading calls sound."""
    found = set()
    for row in settled["rows"]:
        key = (row["class"], row["offset"])
        if verdicts.get(key) != "unsettled":
            refuse(f"the settled file names {key}, which is {verdicts.get(key)}")
        if row["verdict"] != "sound" or not row["accesses"] or not all(
                one["function"] and one["at"] and one["read"] for one in row["accesses"]):
            refuse(f"the settled row of {key} holds no reading as sound")
        found.add(key)
    return found


def plan_structure(entry: dict, log_name: str, grounds: dict[str, str]) -> dict:
    """One structure of the plan: before, what goes, after."""
    owner, members = entry["class"], entry["members"]
    remove = []
    for one in members:
        if one["offset"] in grounds:
            if one["name"] is not None:
                refuse(f"{owner} {one['offset']} has the name {one['name']}")
            remove.append({"offset": one["offset"], "size": one["size"],
                           "ground": grounds[one["offset"]]})
    if missing := grounds.keys() - {one["offset"] for one in remove}:
        refuse(f"{owner} {sorted(missing)} is not placed in {log_name}")
    rest = [one for one in members if one["offset"] not in grounds]
    if not rest:
        refuse(f"{owner} would keep no member")
    return {"class": owner, "structure": entry["structure"], "log": log_name,
            "before": {"length": entry["size"], "members": members}, "remove": remove,
            "after": {"length": max(int(one["offset"], 16) + one["size"] for one in rest),
                      "member_count": len(rest)}}


def main() -> int:
    """Read, plan, write."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline-sha256", required=True)
    parser.add_argument("--program-name", required=True)
    parser.add_argument("--measure", nargs=2, required=True)
    parser.add_argument("--log", nargs=2, action="append", required=True)
    parser.add_argument("--settled", nargs=2)
    parser.add_argument("--out-dir", type=Path, default=LEDGER)
    args = parser.parse_args()
    inputs: dict[str, str] = {}
    baseline = args.baseline_sha256.lower()
    verdicts = verdicts_of(load(*args.measure, inputs))
    settled = settled_of(load(*args.settled, inputs), verdicts) if args.settled else set()
    grounds: dict[str, dict[str, str]] = {}
    for (owner, offset), verdict in verdicts.items():
        if verdict != "sound" and (owner, offset) not in settled:
            grounds.setdefault(owner, {})[offset] = verdict
    structures = []
    for name, sha in args.log:
        log = load(name, sha, inputs)
        made = log["provenance"]
        if (log["artifact_type"], made["script_name"], made["run_mode"]) != (
                "struct_log", "tools/ghidra/commit_structs.py", "COMMIT") or (
                made["program_sha256"] != baseline):
            refuse(f"{name} is no COMMIT log of commit_structs.py for this program")
        if log.get("count_verification", {}).get("saved") is not True:
            refuse(f"{name} does not say saved: its structures were rolled back")
        structures += [plan_structure(entry, Path(name).name, grounds.pop(entry["class"]))
                       for entry in log["entries"]
                       if entry["result"] == "CREATED" and entry["class"] in grounds]
    if grounds:
        refuse(f"in no log as placed: {sorted(grounds)}")
    counts = {ground: sum(one["ground"] == ground for item in structures
                          for one in item["remove"]) for ground in ("wrong", "unsettled")}
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    plan = {"artifact_type": "struct_repair_plan",
            "provenance": {"program_name": args.program_name, "program_sha256": baseline,
                           "script_name": SCRIPT, "run_mode": "READ_ONLY",
                           "script_sha256": hashlib.sha256(
                               Path(__file__).read_bytes()).hexdigest(),
                           "generated_utc": stamp, "inputs": inputs},
            "count_verification": {"structures": len(structures), **counts},
            "structures": sorted(structures, key=lambda item: item["class"])}
    raw = json.dumps(plan, indent=1).encode("utf-8")
    target = args.out_dir / f"struct_repair_plan_{stamp}.json"
    with target.open("xb") as handle:
        handle.write(raw)
    for item in plan["structures"]:
        print(f"{item['class']}: {item['before']['length']:#x} -> "
              f"{item['after']['length']:#x}; out "
              + ", ".join(f"{one['offset']} ({one['ground']})" for one in item["remove"]))
    print(plan["count_verification"])
    print(f"plan: {target}\nplan sha256: {hashlib.sha256(raw).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
