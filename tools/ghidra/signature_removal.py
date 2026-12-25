r"""The signature of a function that loses its name goes with the name (r696, item 434).

Runtime:
    Python: >=3.13
    Environments: pyghidra (tools\.venv313)
    Compatibility: Not supported in the analysis and angr environments.

Used by the committers that take a name back, on functions of a project they opened. A
signature we applied (source USER_DEFINED) is taken off only when the newest saved
lib_signature COMMIT log with APPLIED for the function explains it: that entry's
after_signature is the live prototype. It is cleared to Ghidra's defaults whatever stood
before (the user's "Clear the signature"); the earlier prototype stays as text in the entry.
Any other signature that is not Ghidra's default state (imported, set by the analysis, or a
calling convention alone) is cleared too, with what stood before in the entry. Data types are
not touched. A thunk shows its target's signature and has none of its own: clearing it would
change the target, which keeps its name (probe N151), so nothing is done on a thunk.
"""
import json
from pathlib import Path

LINE = "  - Signature:"
UNKNOWN = "unknown"


def applied(ledger: str | Path) -> dict[int, tuple[str, dict]]:
    """The newest saved APPLIED entry of each function, with the name of its log."""
    found = {}
    for path in sorted(Path(ledger).glob("lib_signature_log_*_COMMIT.json")):
        log = json.loads(path.read_text("utf-8-sig"))
        if log["count_verification"].get("saved") is not True:
            continue
        for entry in log["entries"]:
            if entry.get("result") == "APPLIED":
                found[int(entry["function_entry"], 16)] = (path.name, entry)
    return found


def prototype(function: object) -> str:
    """The prototype in the form the signature logs hold."""
    return str(function.getSignature().getPrototypeString())


def is_default(function: object) -> bool:
    """Whether nothing of a signature is set."""
    return (str(function.getSignatureSource()) == "DEFAULT" and not function.hasVarArgs()
            and not function.getParameterCount() and not function.hasCustomVariableStorage()
            and str(function.getReturnType().getName()) == "undefined"
            and str(function.getCallingConventionName()) == UNKNOWN)


def planned(function: object, logs: dict[int, tuple[str, dict]]
            ) -> tuple[dict | None, str | None]:
    """What the entry says of the signature, None when none is set; and why to refuse."""
    if function.isThunk():
        return None, None
    source = str(function.getSignatureSource())
    noted = any(line.startswith(LINE)
                for line in str(function.getComment() or "").splitlines())
    before = {"signature_before": prototype(function), "signature_source_before": source,
              "signature_convention_before": str(function.getCallingConventionName())}
    if source != "USER_DEFINED" and not noted:
        return (None if is_default(function) else before), None
    name, entry = logs.get(int(function.getEntryPoint().getOffset()), (None, None))
    if entry is None:
        return None, "it carries a signature that no saved signature log explains (r696)"
    if source != "USER_DEFINED" or entry["after_signature"] != before["signature_before"]:
        return None, f"its signature is not the one {name} applied (r696)"
    return before | {"signature_log": name,
                     "signature_before_ours": entry["before_signature"]}, None


def after(name: str) -> str:
    """The prototype a cleared function will have, for a dry run."""
    return f"undefined {name}(void)"


def clear(function: object) -> str:
    """Set the signature to Ghidra's defaults, check it, and return the prototype."""
    from ghidra.program.model.data import DataType
    from ghidra.program.model.listing import Function
    from ghidra.program.model.symbol import SourceType
    from java.util import ArrayList
    function.setCustomVariableStorage(False)
    function.setVarArgs(False)
    function.replaceParameters(
        ArrayList(), Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, True,
        SourceType.DEFAULT)
    function.setReturnType(DataType.DEFAULT, SourceType.DEFAULT)
    function.setCallingConvention(UNKNOWN)
    function.setSignatureSource(SourceType.DEFAULT)
    if not is_default(function):
        raise RuntimeError(f"the signature is not cleared at {function.getEntryPoint()}: "
                           f"{prototype(function)}")
    return prototype(function)
