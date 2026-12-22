"""Make the run manifest that a result file carries (PYTHON_STYLE.md, P14.4).

Runtime:
    Python: >=3.13
    Environments: analysis
    Compatibility: Does not require Python features newer than 3.13.

READ_ONLY; a module without a command line, for scripts that run in the analysis environment
and declare Python 3.13. It reads the files it names by their hash.
"""

from __future__ import annotations

import hashlib
import platform
from collections.abc import Iterable, Mapping
from importlib import metadata
from pathlib import Path
from types import ModuleType
from typing import Any


def sha256(path: Path) -> str:
    """Return the SHA-256 of a file."""
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def native_library(package: str) -> dict[str, str]:
    """Return name and hash of the one native library of an installed package."""
    files = [Path(file.locate()) for file in metadata.files(package) or []
             if file.suffix == ".dll"]
    if len(files) != 1:
        raise ValueError(f"{package}: {len(files)} native libraries")
    return {"library": files[0].name, "sha256": sha256(files[0])}


def make_manifest(script: str, packages: Iterable[str] = (), *,
                  native: Iterable[str] = (), modules: Iterable[ModuleType] = (),
                  executables: Iterable[Mapping[str, str]] = ()) -> dict[str, Any]:
    """Return the manifest of a script, given as its __file__.

    packages: third-party packages it imports; native: those of them with a native library;
    modules: project modules through which it decodes code; executables: programs it starts.
    """
    manifest: dict[str, Any] = {
        "python_version": platform.python_version(), "python_minimum": "3.13",
        "execution_environment": "analysis", "version_specific_dependencies": [],
        "script_sha256": sha256(Path(script)),
        "third_party_packages": {
            name: {"distribution": name, "version": metadata.version(name)}
            for name in packages}}
    if paths := [(module.__name__, Path(module.__file__)) for module in modules]:
        manifest["project_modules"] = [
            {"name": name, "path": str(path), "sha256": sha256(path)}
            for name, path in paths]
    manifest["native_identities"] = {name: native_library(name) for name in native}
    manifest["external_executables"] = [dict(program) for program in executables]
    return manifest
