"""Name game functions called by the ActionScript native handlers (one level outward), read-only analysis.

Run:  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\as_callee_names.py
For each AS native handler in as_names.tsv (AS::<Pkg>::<Class>::<Method>), take its direct callees in the Ghidra
project and keep the "eligible" ones: Funcom code (0x401000-0x10a0e20), still default/analysis-named, not thunks,
not shared helpers (called by more than MAX_HANDLERS distinct handlers) and with at most MAX_CALLERS callers overall. A handler with exactly one eligible
callee is a thin wrapper: the callee is named ASImpl::<Pkg>::<Class>::<Method>. If two handlers would give one
callee different names, it is skipped. Writes tools/ghidra/as_impl_names.tsv (as_names.tsv format).
"""
import os, collections
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
FUNCOM = (0x401000, 0x10a0e20)
MAX_HANDLERS = 2
MAX_CALLERS = 3          # total distinct callers in the program: generic helpers have many, implementations few

handlers = {}
for line in open(os.path.join(PROJ, "tools", "ghidra", "as_names.tsv"), encoding="utf-8"):
    if line.startswith("#") or not line.strip(): continue
    a, ns, name, comment = line.rstrip("\n").split("\t", 3)
    if comment.startswith("Native handler for AS"):
        handlers[int(a, 16)] = (ns, name)
named_elsewhere = set()
for fn in ("as_names.tsv", "net_names.tsv"):
    for line in open(os.path.join(PROJ, "tools", "ghidra", fn), encoding="utf-8"):
        if line.startswith("#") or not line.strip(): continue
        named_elsewhere.add(int(line.split("\t", 1)[0], 16))

import pyghidra
pyghidra.start(install_dir=GHIDRA)
from ghidra.base.project import GhidraProject
from ghidra.program.model.symbol import SourceType
from ghidra.util.task import TaskMonitor

proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", True)
try:
    prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
    fm = prog.getFunctionManager(); space = prog.getAddressFactory().getDefaultAddressSpace()
    mon = TaskMonitor.DUMMY
    def eligible(f):
        a = f.getEntryPoint().getOffset()
        if not (FUNCOM[0] <= a < FUNCOM[1]) or a in named_elsewhere: return False
        if f.isThunk() or f.isExternal(): return False
        if f.getSymbol().getSource() not in (SourceType.DEFAULT, SourceType.ANALYSIS): return False
        return len(list(f.getCallingFunctions(mon))) <= MAX_CALLERS
    callees = {}                                  # handler addr -> [eligible callee addrs]
    used_by = collections.defaultdict(set)        # callee addr -> handler addrs
    for ha in handlers:
        f = fm.getFunctionAt(space.getAddress(ha))
        if f is None: continue
        cs = [c for c in f.getCalledFunctions(mon) if eligible(c)]
        callees[ha] = [c.getEntryPoint().getOffset() for c in cs]
        for c in callees[ha]: used_by[c].add(ha)
    proposals = collections.defaultdict(set)
    multi = 0
    for ha, cs in callees.items():
        cs = [c for c in cs if len(used_by[c]) <= MAX_HANDLERS]
        if len(cs) == 1:
            ns, name = handlers[ha]
            proposals[cs[0]].add((ns.replace("AS::", "ASImpl::", 1), name, ha))
        elif len(cs) > 1:
            multi += 1
    rows, conflicts = [], 0
    for c, props in sorted(proposals.items()):
        names = {(ns, n) for ns, n, _ in props}
        if len(names) != 1: conflicts += 1; continue
        ns, n = names.pop()
        srcs = ", ".join(hex(h) for _, _, h in sorted(props, key=lambda x: x[2]))
        rows.append((c, ns, n, f"Called by the AS native handler(s) {srcs} ({ns.replace('ASImpl::', 'AS::', 1)}::{n}); "
                               f"named as its implementation (tools/ghidra/as_callee_names.py)."))
    proj.close(prog)
finally:
    proj.close()

out = os.path.join(PROJ, "tools", "ghidra", "as_impl_names.tsv")
with open(out, "w", encoding="utf-8") as f:
    f.write("# address\tnamespace\tname\tcomment\n")
    for c, ns, n, cm in rows: f.write(f"{c:#x}\t{ns}\t{n}\t{cm}\n")
shared = sum(1 for c, hs in used_by.items() if len(hs) > MAX_HANDLERS)
print(f"handlers {len(handlers)}; with callees {len(callees)}; shared helpers skipped {shared}; "
      f"handlers with several eligible callees (skipped) {multi}; name conflicts skipped {conflicts}; proposals {len(rows)} -> {out}")
