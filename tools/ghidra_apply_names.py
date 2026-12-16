"""Apply name lists to the Ghidra 12.2 project (ghidra_project/TSW.gpr) through pyghidra.

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra_apply_names.py [--dry-run] [--force-comments] [--force-names] tools/ghidra/net_names.tsv tools/ghidra/stat_labels.tsv

TSV format (as_names.tsv): address, namespace ("A::B"), name, comment.
- Function at the address: renamed (namespace created) only if its current name is DEFAULT or ANALYSIS sourced, so
  user-set names (e.g. the ActionScript names) are kept. Plate comment added only if none exists.
- Name "<default>" (corrections only; namespace column = the wrong full name): reset the function to Ghidra's default
  name, only while it still carries that wrong name; its plate comment is replaced with the row's comment.
- No function at the address (data, e.g. stat objects): a primary label is created unless a user label exists;
  the comment is set as an end-of-line comment if none exists.
Back up the project first and close the Ghidra GUI.
"""
import os, sys
# RETIRED (2026-11-09): bulk name application breaks the three-anchor rule (NAMING.md, SOP-REV-001).
# Names now go into the project only through a READ_ONLY planner + an approved committer.
sys.exit("ghidra_apply_names.py is retired: bulk naming violates the three-anchor rule (see NAMING.md). Nothing was changed.")
PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
DRY = "--dry-run" in sys.argv
FORCE_COMMENTS = "--force-comments" in sys.argv
FORCE_NAMES = "--force-names" in sys.argv         # rename even user-defined names (only for targeted corrections)   # replace existing plate/EOL comments with the list's (for corrections)
files = [a for a in sys.argv[1:] if not a.startswith("--")]

import pyghidra
pyghidra.start(install_dir=GHIDRA)
from ghidra.base.project import GhidraProject
from ghidra.program.model.symbol import SourceType
from ghidra.program.model.listing import CodeUnit
from ghidra.app.util import NamespaceUtils

entries = []
for fn in files:
    for line in open(os.path.join(PROJ, fn) if not os.path.isabs(fn) else fn, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line or line.startswith("#"): continue
        a, ns, name, comment = (line.split("\t") + ["", "", "", ""])[:4]
        entries.append((int(a, 16), ns, name, comment))

proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", DRY)
stats = {"renamed": 0, "kept_user_name": 0, "labelled": 0, "kept_user_label": 0, "plate": 0, "eol": 0, "no_address": 0}
try:
    pname = list(proj.getRootFolder().getFiles())[0].getName()
    prog = proj.openProgram("/", pname, DRY)
    space = prog.getAddressFactory().getDefaultAddressSpace()
    fm, st, listing = prog.getFunctionManager(), prog.getSymbolTable(), prog.getListing()
    tx = prog.startTransaction("Apply networking/data names")
    ok = False
    try:
        for a, ns_path, name, comment in entries:
            addr = space.getAddress(a)
            if not prog.getMemory().contains(addr):
                stats["no_address"] += 1; continue
            ns = NamespaceUtils.createNamespaceHierarchy(ns_path, prog.getGlobalNamespace(), prog, SourceType.USER_DEFINED) \
                if ns_path and name != "<default>" and not DRY else prog.getGlobalNamespace()
            f = fm.getFunctionAt(addr)
            if name == "<default>":                    # corrections: remove a wrong name (ns_path = that wrong full name)
                if f is None or f.getName(True) != ns_path:
                    stats["reset_not_needed"] = stats.get("reset_not_needed", 0) + 1; continue
                if not DRY:
                    from ghidra.program.model.symbol import SymbolUtilities
                    f.setParentNamespace(prog.getGlobalNamespace())
                    try:
                        f.setName(SymbolUtilities.getDefaultFunctionName(addr), SourceType.DEFAULT)
                    except Exception:
                        f.setName(None, SourceType.DEFAULT)
                    if comment: f.setComment(comment)
                stats["renamed"] += 1
                continue
            if f is not None:
                src = f.getSymbol().getSource()
                if FORCE_NAMES or src in (SourceType.DEFAULT, SourceType.ANALYSIS):
                    if not DRY:
                        f.setParentNamespace(ns); f.setName(name, SourceType.USER_DEFINED)
                    stats["renamed"] += 1
                else:
                    stats["kept_user_name"] += 1
                if comment and (FORCE_COMMENTS or not f.getComment()):
                    if not DRY: f.setComment(comment)
                    stats["plate"] += 1
            else:
                prim = st.getPrimarySymbol(addr)
                if prim is not None and prim.getSource() not in (SourceType.DEFAULT, SourceType.ANALYSIS):
                    stats["kept_user_label"] += 1
                else:
                    if not DRY:
                        s = st.createLabel(addr, name, ns, SourceType.USER_DEFINED); s.setPrimary()
                    stats["labelled"] += 1
                if comment and (FORCE_COMMENTS or listing.getComment(CodeUnit.EOL_COMMENT, addr) is None):
                    if not DRY: listing.setComment(addr, CodeUnit.EOL_COMMENT, comment)
                    stats["eol"] += 1
        ok = True
    finally:
        prog.endTransaction(tx, ok and not DRY)
    if not DRY and ok:
        proj.save(prog)
    proj.close(prog)
finally:
    proj.close()
print(("DRY RUN: " if DRY else "") + ", ".join(f"{k} {v}" for k, v in stats.items()))
