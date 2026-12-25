"""Recheck of every standing name that rests on compiled-vtable evidence. Read-only.

The gate code passes over a function that has a name, so a repair of the gates never shows
whether an older name would still be given. Here the names whose last commit has the kind
cvtable are hidden in memory and each function is judged as a new candidate by the code of
today. A name comes back whole when the kind, the name and the status are the same and all
five gates pass.

    vtable_names_recheck.py            judge, save a result; exit 1 if a name is not whole
    vtable_names_recheck.py --latest   does the newest result still hold for the code, the
                                       commit logs and the review rows of today? exit 1 if not

Every run has a control: the names of two functions are exchanged, and exactly those two
must be reported. A name that does not come back is a question, not a verdict: nothing is
renamed or withdrawn by this file. No SOP evidence.
Result: C:\\TSW_Analysis\\Ledger\\vtable_names_recheck_<UTC>.json.
Runtime: Python >=3.13; environment: analysis.
"""

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(r"C:\TSW_Analysis")
LEDGER = ROOT / "Ledger"
sys.path.insert(0, str(Path(__file__).parent))
import sop_gates as gates  # noqa: E402  (needs the folder above)

KIND = "cvtable"
CACHES = ("_cvt", "_sim", "_s0")
STEM = "vtable_names_recheck_"


def sha(path: Path) -> str:
    """The SHA-256 of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def logs() -> list[Path]:
    """The logs of the committed changes, oldest first."""
    return sorted(LEDGER.glob("*_log_*_COMMIT.json"), key=lambda p: p.name.split("_log_")[-1])


def last_kinds() -> dict[int, str]:
    """Entry -> the kind of its last promotion."""
    found = {}
    for path in logs():
        for entry in json.loads(path.read_text("utf-8")).get("entries", []):
            if entry.get("function_entry") and entry.get("result") == "PROMOTED":
                found[int(entry["function_entry"], 16)] = entry.get("kind")
    return found


def digest(value: object) -> str:
    """A hash of a value that JSON can hold."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def code() -> dict[str, str]:
    """Every file of the project that this run has loaded."""
    held = {}
    for module in list(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name and Path(name).is_relative_to(ROOT) and ".venv" not in name:
            held[str(Path(name).relative_to(ROOT))] = sha(Path(name))
    return dict(sorted(held.items()))


def inputs() -> dict[str, str]:
    """What a result depends on besides the code."""
    return {"commit logs": digest([p.name for p in logs()]),
            "review rows": digest(sorted(gates.read_reviews().items()))}


def problem(record: dict, name: str) -> list | None:
    """Why a name does not come back whole; None when it does."""
    preview = record["gate_preview"]
    if (record["kind"] == KIND and record["status"] == "CANDIDATE_PENDING_GATES"
            and record["proposed_name"] == name and len(preview) == 5
            and all(gates.gate_ok(k, v) for k, v in preview.items())):
        return None
    return [record["kind"], record["status"], record["reason"][:200], record["proposed_name"],
            {k: v.get("result") for k, v in preview.items()}]


def latest() -> int:
    """Compare the newest result with the files of today."""
    results = sorted(LEDGER.glob(f"{STEM}*.json"))
    if not results:
        print("no result")
        return 1
    held = json.loads(results[-1].read_text("utf-8"))
    changed = [n for n, value in held["code"].items()
               if not (ROOT / n).is_file() or sha(ROOT / n) != value]
    changed += [n for n, value in inputs().items() if held["inputs"].get(n) != value]
    print(results[-1].name, "whole:", held["passed"], "changed since:", changed or "nothing")
    return int(bool(changed) or not held["passed"])


def main() -> int:
    """Judge and save, or look at the newest result."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--latest", action="store_true")
    if parser.parse_args().latest:
        return latest()
    ctx, reviews, kinds = gates.context(), gates.read_reviews(), last_kinds()
    names = gates._formal_names(ctx)
    group = sorted(a for a in names if kinds.get(a) == KIND)
    kept = {a: names.pop(a) for a in group}
    for key in CACHES:
        ctx.pop(key, None)
    records = {a: gates.evaluate(ctx, a, reviews[a]) for a in group if a in reviews}
    failing = {a: ["no review row"] for a in group if a not in reviews}
    failing |= {a: why for a, r in records.items() if (why := problem(r, kept[a]))}
    first, second = [a for a in group if a not in failing][:2]
    changed = kept | {first: kept[second], second: kept[first]}
    told = {a for a, r in records.items() if problem(r, changed[a])}
    control = told == {first, second} | (set(failing) & set(records))
    result = {"names": len(group), "come back whole": len(group) - len(failing),
              "not whole": {hex(a): why for a, why in failing.items()},
              "control, two names exchanged": control,
              "passed": bool(group) and not failing and control,
              "inputs": inputs(), "code": code()}
    data = json.dumps(result, indent=1, default=str).encode()
    out = LEDGER / f"{STEM}{datetime.now(UTC):%Y%m%dT%H%M%SZ}.json"
    with out.open("xb") as handle:
        handle.write(data)
    print(json.dumps({k: v for k, v in result.items() if k != "code"}, indent=1)[:4000])
    print("code files:", len(result["code"]))
    print(out, hashlib.sha256(data).hexdigest()[:8])
    return int(not result["passed"])


if __name__ == "__main__":
    sys.exit(main())
