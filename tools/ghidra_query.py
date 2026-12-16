"""Query the Ghidra 12.2 project (ghidra_project/TSW.gpr) read-only through pyghidra.

Run with the Python 3.13 venv:  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra_query.py refs 0x632d30
Commands:
  refs ADDR      references TO an address (callers / data refs), with the containing function
  func ADDR      the function containing ADDR (name, entry, size)
Close the Ghidra GUI first (the project is opened read-only, but Ghidra locks projects that are open).
"""
import os, sys
PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")

import pyghidra
pyghidra.start(install_dir=GHIDRA)
from ghidra.base.project import GhidraProject

proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", True)
try:
    files = list(proj.getRootFolder().getFiles())
    prog = proj.openProgram("/", files[0].getName(), True)
    af = prog.getAddressFactory(); fm = prog.getFunctionManager(); rm = prog.getReferenceManager()
    cmd, arg = sys.argv[1], sys.argv[2]
    addr = af.getDefaultAddressSpace().getAddress(int(arg, 16))
    if cmd == "refs":
        for ref in rm.getReferencesTo(addr):
            src = ref.getFromAddress(); f = fm.getFunctionContaining(src)
            print(f"{src}  {ref.getReferenceType()}  in {f.getName() if f else '?'} @ {f.getEntryPoint() if f else ''}")
    elif cmd == "func":
        f = fm.getFunctionContaining(addr)
        print(f.getName(), f.getEntryPoint(), f.getBody().getNumAddresses() if f else None)
    proj.close(prog)
finally:
    proj.close()
