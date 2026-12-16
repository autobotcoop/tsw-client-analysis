"""Fixture worlds of the tool-side producer copy (step (c4), LD cases; opus-derived plumbing).

Purpose: one synthetic program per world: code bytes at given addresses in an image decoded by
the real tools/ghidra/desc_flow.decode, explicit function bodies, a bar list, an out-of-body
starts file and both approved link files. The approved tool link file is formed by the approved
producer's own row function `link_rows` of tools/ghidra/r137_links_tool.py, loaded unchanged with
its SHA-256 held (LD12b of HISTORY.md line 1451); it is never written by hand. The approved Ghidra
link file holds the same rows with no recorded fall-through. Used by
tools/ghidra/tests/r137_links_tool_supplementary_test.py.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Uses the standard library, capstone through desc_flow and the project's
    scripts; nothing newer than 3.13.

Inputs: none on disk but the approved producer and the project's scripts. Outputs: the files of
each world under the folder the caller gives.
"""

import hashlib
import importlib.util
import json
import os
import sys
from collections.abc import Iterable, Mapping
from types import ModuleType

GH = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if GH not in sys.path:
    sys.path.insert(0, GH)
# E402 kept (L5): the project's scripts are found only after their folder is on the path
import desc_flow  # noqa: E402
import r137_bar  # noqa: E402
import r137_dependents  # noqa: E402

BASE = 0x400000
APPROVED_PRODUCER = os.path.join(GH, "r137_links_tool.py")
APPROVED_SHA256 = "81470aa6237397634bd2b346d2f8d8afe9595e8eca49265a29ac6237608c9050"
EXE = "e" * 64
STATUS = "FUNCTION_BOUNDARY_INPUT_DEFECT"
# a barred function far from every fixture's code, so that no bar list is empty (r137_bar)
SENTINEL = BASE + 0xF000


def sha256_file(path: str) -> str:
    """Return the hex SHA-256 of a file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def approved_producer() -> ModuleType:
    """The approved producer, loaded unchanged; its SHA-256 must be the one of before."""
    if sha256_file(APPROVED_PRODUCER) != APPROVED_SHA256:
        raise RuntimeError("the approved producer does not have its SHA-256 of before")
    spec = importlib.util.spec_from_file_location("r137_links_tool_approved", APPROVED_PRODUCER)
    if spec is None or spec.loader is None:
        raise RuntimeError("the approved producer cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_json(path: str, data: object) -> str:
    """Write JSON compactly (as the producers do) and return the path."""
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, separators=(",", ":"))
    return path


class World:
    """One synthetic program: code, bodies, bar list, out-of-body file, approved link files."""

    def __init__(self, root: str, tag: str, code: Mapping[int, bytes],
                 barred: Iterable[int] = (),
                 bodies: Mapping[int, list[tuple[int, int]]] | None = None) -> None:
        self.dir = os.path.join(root, tag)
        os.makedirs(self.dir)
        self.code = {**dict(code), SENTINEL: b"\xc3"}
        img = bytearray(0x10000)
        for address, data in self.code.items():
            img[address - BASE:address - BASE + len(data)] = data
        given = dict(bodies or {})
        self.body = {e: given.get(e, [(e, e + len(data) - 1)]) for e, data in self.code.items()}
        self.body.update({e: rs for e, rs in given.items() if e not in self.body})
        self.barred = {*barred, SENTINEL}
        self.ctx = {"img": img, "B": BASE, "body": self.body}
        functions = [{"entry": f"{e:#x}", "source": "DEFAULT", "external": False,
                      "body": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in rs]}
                     for e, rs in sorted(self.body.items())]
        self.fl = write_json(self.path("function_list.json"), {"functions": functions})
        self.bar_path = write_json(self.path("bar.json"), {"entries": [
            {"function_entry": f"{b:#x}", "input_status": STATUS, "reason": "fixture"}
            for b in sorted(self.barred)]})
        self.bar = r137_bar.load(self.bar_path, self.fl, {})
        self.oob = write_json(self.path("oob.json"), {"fixture": tag})
        self.rows = approved_producer().link_rows(desc_flow, self.ctx, self.body, self.barred)
        self.links: dict[str, str] = {}
        self.write_links()

    def path(self, name: str) -> str:
        """A file of this world."""
        return os.path.join(self.dir, name)

    def link_file(self, side: str, rows: list, **override: object) -> dict:
        """The approved link file of a side, as the approved producers write it."""
        data = {"artifact": "r137_links", "side": side, "utc": "20261124T000000Z",
                "function_list": "function_list.json",
                "function_list_sha256": r137_dependents.function_list_sha256(self.body),
                "function_list_file_sha256": sha256_file(self.fl),
                "bar_list_sha256": self.bar.sha256,
                "producer_sha256": APPROVED_SHA256 if side == "tool" else "g" * 64,
                "decoder": ("desc_flow.py " + sha256_file(desc_flow.__file__)
                            if side == "tool" else "ghidra-fixture"),
                "exe_sha256": EXE, "functions": len(self.body), "rows_count": len(rows),
                "rows": rows}
        if side == "tool":
            data["oob_file_sha256"] = sha256_file(self.oob)
        data.update(override)
        return data

    def write_links(self, tool: dict | None = None, ghidra: dict | None = None) -> None:
        """Write both approved link files (the formed ones unless others are given)."""
        tool = tool or self.link_file("tool", self.rows)
        ghidra = ghidra or self.link_file("ghidra", [list(r) for r in self.rows])
        count = len(os.listdir(self.dir))
        self.links = {"tool": write_json(self.path(f"links_tool_{count}.json"), tool),
                      "ghidra": write_json(self.path(f"links_ghidra_{count}.json"), ghidra)}

    def paths(self) -> dict:
        """The paths argument of the copy's produce()."""
        return {"function_list": self.fl, "oob": self.oob, "exe_sha256": EXE}

    def link_args(self) -> dict:
        """The links argument of the copy's produce(): {side: (path, SHA-256)}."""
        return {s: (p, sha256_file(p)) for s, p in self.links.items()}
