"""Put the sources of matched/ back into the folders that are compiled together.

Arguments: TARGET [GROUP ...]

Without a group, all groups of groups.json are written. A group that needs a changed header of
Microsoft's gets a file NOT_GIVEN_OUT.txt with the names; MICROSOFT_CHANGES.md says how to
make them from your own copy.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).parent


def main() -> int:
    """Write the folders asked for."""
    if len(sys.argv) == 1:
        print(__doc__)
        return 1
    groups = json.loads((HERE / "groups.json").read_text(encoding="utf-8"))
    target = Path(sys.argv[1])
    wanted = sys.argv[2:] or list(groups)
    unknown = [name for name in wanted if name not in groups]
    if unknown:
        print("no such group:", ", ".join(unknown))
        return 1
    for name in wanted:
        folder = target / name
        if folder.exists():
            print(folder, "exists already; nothing written there")
            return 1
        folder.mkdir(parents=True)
        for inner, source in groups[name]["files"].items():
            path = folder / inner
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((HERE / "sources" / source).read_bytes())
        missing = groups[name].get("not given out")
        if missing:
            text = "\n".join(missing) + "\n"
            (folder / "NOT_GIVEN_OUT.txt").write_text(text, encoding="utf-8")
    print("groups written:", len(wanted))
    return 0


if __name__ == "__main__":
    sys.exit(main())
