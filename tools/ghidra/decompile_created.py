# @runtime PyGhidra
"""Decompile the functions created by commit_function_creation.py and add them to decomp_raw (local analysis files,
never in git). READ_ONLY on the Ghidra project (opened read-only; close the GUI first).

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\decompile_created.py --log <function_creation_log_..._COMMIT.json>
      [--timeout 60]

For every entry with result CREATED: decompiles the function from the live project and writes
decomp_raw/functions/<addr>.c with a header in the same layout as the rea export (first line names this script).
Addresses that already have an index entry are left alone. decomp_raw/decompile-index.json gets one entry per new
file (status written or failed, body ranges from the project, file SHA-256); the previous index is kept as
decompile-index.before-created-<UTC>.json.
"""
import os, sys, json, shutil, hashlib, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/decompile_created.py"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--log", required=True); ap.add_argument("--timeout", type=int, default=60)
    a = ap.parse_args()
    lg = json.load(open(a.log, encoding="utf-8"))
    if lg.get("artifact_type") != "function_creation_log" or lg["provenance"]["run_mode"] != "COMMIT":
        raise SystemExit("refused: not a COMMIT function_creation_log")
    created = [int(e["entry"], 16) for e in lg["entries"] if e.get("result") == "CREATED"]
    ipath = S.P("decomp_raw", "decompile-index.json")
    idx = json.load(open(ipath, encoding="utf-8-sig"))
    known = {int(f["address"], 16) for f in idx["functions"] if f["address"].startswith("0x")}
    todo = [x for x in created if x not in known]
    print(f"created {len(created):,}; already in the index {len(created) - len(todo):,}; to decompile {len(todo):,}")

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.util.task import ConsoleTaskMonitor
    proj = GhidraProject.openProject(S.LIVE, "TSW", True)
    new, failed = [], 0
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
        if (prog.getExecutableSHA256() or "").lower() != S.LOCKED_SHA256: raise SystemExit("refused: program SHA-256 mismatch")
        space = prog.getAddressFactory().getDefaultAddressSpace()
        fm = prog.getFunctionManager()
        di = DecompInterface(); di.setOptions(DecompileOptions()); di.openProgram(prog)
        mon = ConsoleTaskMonitor()
        version = str(prog.getMetadata().get("Created With Ghidra Version") or "12.1.4")
        for n, x in enumerate(todo):
            f = fm.getFunctionAt(space.getAddress(x))
            if f is None: continue
            ranges = [(r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()) for r in f.getBody().getAddressRanges()]
            res = di.decompileFunction(f, a.timeout, mon)
            ok = res is not None and res.decompileCompleted() and res.getDecompiledFunction() is not None
            code = res.getDecompiledFunction().getC() if ok else None
            rel = f"functions/{x:#x}.c"
            entry = {"address": f"{x:#x}", "name": f.getName(), "status": "written" if ok else "failed",
                     "relative_path": rel if ok else None, "sha256": None,
                     "body": {"available": True, "ranges": [{"start": f"{s:#x}", "end": f"{e:#x}"} for s, e in ranges],
                              "non_contiguous": len(ranges) > 1},
                     "limitations": [f"decompiled by {SCRIPT} from the Ghidra project after SOP function creation"]}
            if ok:
                head = [f"// {SCRIPT}", f"// name: {f.getName()}", f"// address: {x:#x}", "// body: available",
                        "// range: " + ", ".join(f"{s:#x}-{e:#x}" for s, e in ranges) + " inclusive",
                        f"// non_contiguous: {'true' if len(ranges) > 1 else 'false'}",
                        f"// provider: Ghidra {version} (ghidra project TSW, read-only)",
                        "// limitations: function created by tools/ghidra/commit_function_creation.py (default name); "
                        "Pseudocode is Ghidra decompiler output, not original source.",
                        "// pseudocode: provider-specific; not original source", "", ""]
                text = "\n".join(head) + code
                path = S.P("decomp_raw", "functions", f"{x:#x}.c")
                if os.path.exists(path): raise SystemExit(f"refused: {path} exists but has no index entry")
                open(path, "w", encoding="utf-8", newline="\n").write(text)
                entry["sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
            else:
                failed += 1
                entry["error"] = (res.getErrorMessage() if res is not None else "no result")[:300]
            new.append(entry)
            if (n + 1) % 1000 == 0: print(f"   {n + 1:,} / {len(todo):,}")
        di.dispose()
        proj.close(prog)
    finally:
        proj.close()
    backup = S.P("decomp_raw", f"decompile-index.before-created-{S.utc_stamp()}.json")
    shutil.copy2(ipath, backup)
    idx["functions"] += new                          # appended; existing entries keep their order
    json.dump(idx, open(ipath, "w", encoding="utf-8"), indent=1)
    print(f"written {len(new) - failed:,}, failed {failed:,}; index now {len(idx['functions']):,} entries (backup {os.path.basename(backup)})")


if __name__ == "__main__":
    main()
