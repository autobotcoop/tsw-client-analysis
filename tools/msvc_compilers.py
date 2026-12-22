"""Start the Microsoft compilers the client and its libraries were built with.

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

A module without a command line; it writes nothing itself. The compilers are unpacked, not
installed, under C:\\Tools:
  VC10  Visual C++ 2010 SP1 (16.00.40219.01), the compiler of the client
  VC8   Visual C++ 2005 SP1 (14.00.50727.762), for libpng and Scaleform's libjpeg
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import run_manifest

TOOLS = Path(r"C:\Tools")
VS10, SDK = TOOLS / "vc2010" / "VS10", TOOLS / "vc2010" / "SDK71"
VC8_FOLDER = (TOOLS / "vc2005" / "SOURCEDIR" / "Microsoft SDKs" / "Windows" / "v6.0" / "VC")
MISSING_HEADERS = TOOLS / "vc2010" / "shim"  # an empty ammintrin.h; KB2519277 leaves it out


@dataclass(frozen=True)
class Compiler:
    """A compiler with the folders it needs."""

    program: Path
    programs: tuple[Path, ...]
    headers: tuple[Path, ...]
    libraries: tuple[Path, ...] = ()

    def run(self, arguments: Iterable[str], folder: Path | None = None, *,
            program: str | None = None) -> subprocess.CompletedProcess[bytes]:
        """Run the compiler, or another program beside it, and return its output."""
        path = self.program.with_name(program) if program else self.program
        environment = dict(os.environ)
        environment["PATH"] = os.pathsep.join([*map(str, self.programs), os.environ["PATH"]])
        environment["INCLUDE"] = os.pathsep.join(map(str, self.headers))
        environment["LIB"] = os.pathsep.join(map(str, self.libraries))
        return subprocess.run([str(path), *arguments], capture_output=True, check=False,
                              cwd=folder, env=environment)

    def identity(self, program: str | None = None) -> dict[str, str]:
        """Return path, version and hash of the compiler, or of a program beside it."""
        path = self.program.with_name(program) if program else self.program
        result = self.run([], program=program)
        banner = (result.stdout + result.stderr).decode("latin-1")
        if not (version := re.search(r"Version (\d+(?:\.\d+)+)", banner)):
            raise ValueError(f"{path} names no version")
        return {"path": str(path), "version": version[1], "sha256": run_manifest.sha256(path)}


VC10 = Compiler(
    VS10 / "VC" / "bin" / "cl.exe", (VS10 / "VC" / "bin", VS10 / "Common7" / "IDE"),
    (VS10 / "VC" / "include", SDK / "Include"), (VS10 / "VC" / "lib", SDK / "Lib"))
VC8 = Compiler(VC8_FOLDER / "Bin" / "cl.exe", (VC8_FOLDER / "Bin",),
               (VC8_FOLDER / "Include", SDK / "Include"))
