"""The scan of ST396 and ST397: who reads the kind "assert_source_component" (item 344).

    python -I source_component_scan.py [<root>]

It loads no tool and reads every *.py under the root (default: the tools folder), folders
whose name begins with .venv left out. Three lists of file names:
  KIND   the file holds the literal of the kind
  READS  it holds descriptions_ or "--export" (with its quote marks), and the facts of a record
         taken by an index or by get(), in double quote marks: the two patterns of probe N52
  PLATE  it holds the header literal of a description plate comment; that literal is put
         together from two parts here, so that this file does not hold it itself
Limits: a reader is seen only by these spellings; what a file does with the facts is not seen.
Printed: the three lists. No file is written.
"""
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[2]
KIND = "assert_source_component"
EXPORTS = ("descriptions_", '"--export"')
FACTS = ('["facts"]', 'get("facts"')
PLATE = "[Description" + " Only]"


def scan(root):
    """Return {list name: sorted file names} for the files under a root."""
    lists = {"KIND": [], "READS": [], "PLATE": []}
    for path in Path(root).rglob("*.py"):
        parts = path.relative_to(root).parts
        if any(part.startswith(".venv") for part in parts):
            continue
        text, name = path.read_text(encoding="utf-8", errors="replace"), "\\".join(parts)
        if KIND in text:
            lists["KIND"].append(name)
        if any(one in text for one in EXPORTS) and any(one in text for one in FACTS):
            lists["READS"].append(name)
        if PLATE in text:
            lists["PLATE"].append(name)
    return {name: sorted(found) for name, found in lists.items()}


if __name__ == "__main__":
    for key, names in scan(sys.argv[1] if len(sys.argv) > 1 else TOOLS).items():
        print(key, *names, sep="\n  ")
