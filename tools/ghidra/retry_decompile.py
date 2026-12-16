"""Retry decompiling specific functions with a long deadline (read-only on ghidra_project/TSW.gpr).

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\retry_decompile.py --out DIR [--timeout SEC] ADDR [ADDR ...]

Writes DIR/0x<addr>.c (header in the decomp_raw format, then the pseudocode) and prints status and time per
function. The project carries our names, so the output uses them. Close the Ghidra GUI first.
"""
import os, sys, time
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
a = sys.argv[1:]
OUT = a[a.index("--out") + 1]; TIMEOUT = int(a[a.index("--timeout") + 1]) if "--timeout" in a else 600
addrs = [x for i, x in enumerate(a) if x.startswith("0x") and a[i - 1] not in ("--out", "--timeout")]
os.makedirs(OUT, exist_ok=True)

import pyghidra
pyghidra.start(install_dir=GHIDRA)
from ghidra.base.project import GhidraProject
from ghidra.app.decompiler import DecompInterface, DecompileOptions
from ghidra.util.task import TaskMonitor

proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", True)
try:
    prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
    dec = DecompInterface()
    opts = DecompileOptions(); opts.setMaxPayloadMBytes(512); opts.setMaxInstructions(500000)
    dec.setOptions(opts); dec.openProgram(prog)
    space = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager()
    for s in addrs:
        f = fm.getFunctionAt(space.getAddress(int(s, 16)))
        if f is None: print(f"{s}: no function"); continue
        t = time.time()
        res = dec.decompileFunction(f, TIMEOUT, TaskMonitor.DUMMY)
        dt = time.time() - t
        if res is None or not res.decompileCompleted():
            msg = res.getErrorMessage().strip().splitlines()[0] if res is not None and res.getErrorMessage() else "no result"
            print(f"{s}: FAILED after {dt:.0f}s: {msg[:120]}"); continue
        code = res.getDecompiledFunction().getC()
        rng = ", ".join(f"0x{r.getMinAddress().getOffset():x}-0x{r.getMaxAddress().getOffset():x}" for r in f.getBody().getAddressRanges())
        header = ["// ghidra retry_decompile.py (Ghidra 12.2, names from ghidra_project applied)", f"// name: {f.getName(True)}",
                  f"// address: {s}", "// body: available", f"// range: {rng} inclusive",
                  f"// non_contiguous: {'true' if ',' in rng else 'false'}", "// provider: Ghidra 12.2 (pyghidra DecompInterface)",
                  f"// analysis_profile: retry with a {TIMEOUT}s deadline", "// limitations: Ghidra decompiler output, not original source.",
                  "// pseudocode: provider-specific; not original source", "", ""]
        open(os.path.join(OUT, f"{s}.c"), "w", encoding="utf-8", newline="\n").write("\n".join(header) + code)
        print(f"{s}: ok in {dt:.0f}s, {code.count(chr(10))} lines")
    dec.dispose(); proj.close(prog)
finally:
    proj.close()
