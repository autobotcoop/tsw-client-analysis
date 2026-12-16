"""Exact function-name counts from the Ghidra project, for tools/census.py --ghidra (prints one JSON line).
Run with the Python 3.13 venv and -I; the Ghidra GUI must be closed (the project is opened read-only)."""
import os, json, collections
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
import pyghidra
pyghidra.start(install_dir=GHIDRA)
from ghidra.base.project import GhidraProject
proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", True)
try:
    prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
    src = collections.Counter(); top_ns = collections.Counter(); funcom_default = 0; total = 0
    for f in prog.getFunctionManager().getFunctions(True):
        total += 1
        s = str(f.getSymbol().getSource()); src[s] += 1
        if s == "USER_DEFINED":
            ns = f.getParentNamespace().getName(True)
            top_ns[ns.split("::")[0] if ns != "Global" else "(global)"] += 1
        a = f.getEntryPoint().getOffset()
        if s == "DEFAULT" and 0x401000 <= a < 0x10a0e20: funcom_default += 1
    labels = prog.getSymbolTable().getNumSymbols()
    proj.close(prog)
finally:
    proj.close()
print(json.dumps({"total": total, "by_source": src, "user_namespaces": top_ns, "funcom_range_default": funcom_default,
                  "symbols": labels}))
