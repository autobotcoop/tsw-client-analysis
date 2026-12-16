"""Export the decompiled C of every function from the Ghidra project, in the decomp_raw layout the tools expect.

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\export_decompile.py [--out DIR] [--limit N] [--timeout SEC]

Writes DIR/functions/0x<addr>.c (a 12-line "// key: value" header, then the pseudocode) and DIR/decompile-index.json
({"functions": [{address, name, status, relative_path, body: {ranges: [{start, end}]}}]}), the same layout as the
original export made with REA decompile_all. Default DIR: decomp_raw (refuses to overwrite a non-empty folder).
Opens ghidra_project/TSW.gpr read-only; close the Ghidra GUI first. A full export of ~77,000 functions takes hours;
--limit N exports only the first N functions (for a test).
Because the project carries our names, the output already uses them (no make_named_copy.py step needed for names
that are in the project).
"""
import os, sys, json
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
a = sys.argv[1:]
OUT = a[a.index("--out") + 1] if "--out" in a else os.path.join(PROJ, "decomp_raw")
LIMIT = int(a[a.index("--limit") + 1]) if "--limit" in a else None
TIMEOUT = int(a[a.index("--timeout") + 1]) if "--timeout" in a else 60
fdir = os.path.join(OUT, "functions")
if os.path.isdir(fdir) and os.listdir(fdir):
    sys.exit(f"{fdir} is not empty; choose another --out or delete it first")
os.makedirs(fdir, exist_ok=True)

import pyghidra
pyghidra.start(install_dir=GHIDRA)
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import TaskMonitor

proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", True)
index, stats = [], {"written": 0, "failed": 0, "external": 0}
try:
    prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
    dec = DecompInterface(); dec.openProgram(prog)
    mon = TaskMonitor.DUMMY
    for n, f in enumerate(prog.getFunctionManager().getFunctions(True)):
        if LIMIT is not None and n >= LIMIT: break
        addr = f.getEntryPoint().getOffset()
        rec = {"address": hex(addr), "name": f.getName(True)}
        if f.isExternal() or f.isThunk() and f.getThunkedFunction(True).isExternal():
            rec["status"] = "external"; stats["external"] += 1; index.append(rec); continue
        ranges = [{"start": hex(r.getMinAddress().getOffset()), "end": hex(r.getMaxAddress().getOffset())}
                  for r in f.getBody().getAddressRanges()]
        rec["body"] = {"ranges": ranges}
        res = dec.decompileFunction(f, TIMEOUT, mon)
        if res is None or not res.decompileCompleted():
            rec["status"] = "failed"; stats["failed"] += 1; index.append(rec); continue
        code = res.getDecompiledFunction().getC()
        rel = f"functions/{hex(addr)}.c"
        header = [
            "// ghidra export_decompile.py",
            f"// name: {f.getName(True)}",
            f"// address: {hex(addr)}",
            "// body: available",
            "// range: " + ", ".join(f"{r['start']}-{r['end']}" for r in ranges) + " inclusive",
            f"// non_contiguous: {'true' if len(ranges) > 1 else 'false'}",
            "// provider: Ghidra (pyghidra DecompInterface)",
            "// analysis_profile: ghidra_project/TSW.gpr",
            "// limitations: Ghidra decompiler output, not original source.",
            "// pseudocode: provider-specific; not original source",
            "", "",
        ]
        with open(os.path.join(OUT, rel), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(header) + code)
        rec.update(status="written", relative_path=rel); stats["written"] += 1
        index.append(rec)
    dec.dispose()
    proj.close(prog)
finally:
    proj.close()
json.dump({"provider": "Ghidra export_decompile.py", "functions": index},
          open(os.path.join(OUT, "decompile-index.json"), "w", encoding="utf-8"), indent=0)
print(f"written {stats['written']}, failed {stats['failed']}, external {stats['external']} -> {OUT}")
