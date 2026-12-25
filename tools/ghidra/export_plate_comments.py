r"""Write out plate comments as they stand in the project. READ_ONLY.

Runtime:
    Python: >=3.13
    Environments: pyghidra (tools\.venv313)
    Compatibility: Not supported in the analysis and angr environments.

For plan_fold_quarantine.py --comments (item 434, PC13): the logs of the older Lua names hold
no comment, so the planner takes the one that stands in the project.
  tools\.venv313\Scripts\python.exe -I tools\ghidra\export_plate_comments.py
      --only 0x401000[,...] [--project FOLDER] [--out-dir FOLDER]
Writes <out-dir, default C:\TSW_Analysis\Ledger>\plate_comment_export_<UTC>.json and prints
its SHA-256. An address without a function, or a function without a comment, stops the run.
The file holds comments that our own committers wrote; no game text.
"""
import argparse
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

LIVE = Path(__file__).resolve().parents[2] / "ghidra_project"
LEDGER = Path(r"C:\TSW_Analysis\Ledger")
GHIDRA = Path(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/export_plate_comments.py"


def main(arguments: list[str] | None = None) -> None:
    """Read the comments and write the file."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", required=True)
    parser.add_argument("--project", type=Path, default=LIVE)
    parser.add_argument("--out-dir", type=Path, default=LEDGER)
    args = parser.parse_args(arguments)
    asked = sorted({int(part, 16) for part in args.only.split(",") if part.strip()})
    import pyghidra
    if not pyghidra.started():
        pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    project = GhidraProject.openProject(str(args.project), "TSW", True)
    try:
        name = next(iter(project.getRootFolder().getFiles())).getName()
        program = project.openProgram("/", name, True)
        sha256 = str(program.getExecutableSHA256() or "").lower()
        space = program.getAddressFactory().getDefaultAddressSpace()
        functions = {a: program.getFunctionManager().getFunctionAt(space.getAddress(a))
                     for a in asked}
        comments = {f"{a:#x}": str(f.getComment()) for a, f in functions.items()
                    if f is not None and f.getComment()}
        project.close(program)
    finally:
        project.close()
    missing = [f"{a:#x}" for a in asked if f"{a:#x}" not in comments]
    if missing:
        raise SystemExit(f"refused: no function or no comment at {missing}; nothing written")
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    raw = json.dumps({
        "artifact_type": "plate_comment_export", "script_name": SCRIPT,
        "run_mode": "READ_ONLY",
        "program_name": str(name), "program_sha256": sha256, "generated_utc": stamp,
        "project": str(args.project), "comments": comments}, indent=1).encode("utf-8")
    out = args.out_dir / f"plate_comment_export_{stamp}.json"
    with out.open("xb") as handle:
        handle.write(raw)
    print(f"{len(comments)} comments: {out}\nsha256: {hashlib.sha256(raw).hexdigest()}")


if __name__ == "__main__":
    main()
