"""READ_ONLY: the Ghidra project's function list for the description layer (SOP-REV-001 Rev 1.36 Section 2A; the
"environment" block is the analysis-state part of the Rev 1.37 DRAFT manifest: Ghidra release, language and compiler
specification, SHA-256 of the program's analysis options, the project folder's signature and content hash, and the
latest verified snapshot with the same signature).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\export_function_list.py

Writes C:\\TSW_Analysis\\descriptions\\function_list_<UTC>.json: for every function in the project (entry point order) its
entry, the source of its name symbol (DEFAULT / ANALYSIS / IMPORTED / USER_DEFINED), the thunk and external flags and
its body ranges. No names are written (formal names come from the COMMIT logs; describe_functions.py checks that the
USER_DEFINED set equals them). The project is opened read-only; close the Ghidra GUI first.

Fixture projects only (AMENDMENT 2 of HISTORY.md line 257, cases E1x-E3x):
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\export_function_list.py --project <folder> --project-name <name>
        --out-dir <folder>
opens that project read-only and writes function_list_<UTC>.json into --out-dir (required; the default descriptions
folder is refused), with `fixture_project` (the folder) and the fixture program's own SHA-256 as `exe_sha256`, so
describe_functions.py refuses such a list (its exe check). Without --project the run is the game run as before."""
import os, sys, json, hashlib, datetime, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
OUT = r"C:\TSW_Analysis\descriptions"
LOCKED_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"


def tree_state(path):
    """SOP Rev 1.37 manifest: the snapshot check's (files, bytes) signature of the project folder (lock files excluded)
    and a content hash (SHA-256 over the sorted relative paths and each file's SHA-256)."""
    files, total, h = 0, 0, hashlib.sha256()
    for d, _, fs in sorted(os.walk(path)):
        for f in sorted(fs):
            if ".lock" in f.lower(): continue
            p = os.path.join(d, f); files += 1; total += os.path.getsize(p)
            fh = hashlib.sha256()
            with open(p, "rb") as fp:
                for chunk in iter(lambda: fp.read(1 << 20), b""): fh.update(chunk)
            h.update(f"{os.path.relpath(p, path)}\t{fh.hexdigest()}\n".encode())
    return {"files": files, "bytes": total, "content_sha256": h.hexdigest()}


def matching_snapshot(sig):
    """The latest C:\\TSW_Analysis\\ghidra_project_backup_* whose (files, bytes) signature equals the project's."""
    root = os.path.dirname(PROJ); best = None
    for n in sorted(os.listdir(root)):
        if not n.startswith("ghidra_project_backup_"): continue
        files = total = 0
        for d, _, fs in os.walk(os.path.join(root, n)):
            for f in fs:
                if ".lock" in f.lower(): continue
                files += 1; total += os.path.getsize(os.path.join(d, f))
        if (files, total) == (sig["files"], sig["bytes"]): best = n
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", help="a fixture project folder (fixture runs only); without it the game project is opened")
    ap.add_argument("--project-name", default="TSW"); ap.add_argument("--out-dir")
    a = ap.parse_args(); fixture = a.project is not None
    if fixture:
        if not a.out_dir: raise SystemExit("[STOP] --out-dir is required with --project (fixture runs never write into the descriptions folder)")
        if os.path.normcase(os.path.abspath(a.out_dir)) == os.path.normcase(os.path.abspath(OUT)):
            raise SystemExit("[STOP] a fixture run may not write into the descriptions folder")
        project_dir, project_name, out_dir = os.path.abspath(a.project), a.project_name, a.out_dir
    else:
        if a.out_dir or a.project_name != "TSW": raise SystemExit("[STOP] --out-dir / --project-name are for fixture runs (--project) only")
        exe = hashlib.sha256(open(os.path.join(PROJ, "TheSecretWorldDX11.exe"), "rb").read()).hexdigest()
        if exe != LOCKED_SHA256:
            raise SystemExit(f"[SCHEMA_MISMATCH] exe SHA-256 {exe} != locked {LOCKED_SHA256}; stopping")
        project_dir, project_name, out_dir = os.path.join(PROJ, "ghidra_project"), "TSW", OUT
    tree = tree_state(project_dir)                                 # before opening (the open creates lock files only)
    tree["matching_snapshot"] = None if fixture else matching_snapshot(tree)
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.framework import Application
    proj = GhidraProject.openProject(project_dir, project_name, True)
    fns = []
    try:
        name = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", name, True)
        if fixture: exe = (prog.getExecutableSHA256() or "").lower()      # the fixture program's own hash (E3x)
        # headless, analyzer options are registered only once the analysis manager exists (no analysis runs; the
        # program is read-only and is not saved)
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager
        AutoAnalysisManager.getAnalysisManager(prog)
        analyzers = {}
        for cat in ("Analyzers", "Decompiler", "Specification Extensions"):
            opts = prog.getOptions(cat)
            for n in opts.getOptionNames(): analyzers[f"{cat}/{n}"] = str(opts.getObject(n, None))
        env = {"ghidra_release": str(Application.getApplicationVersion()),
               "language_id": str(prog.getLanguageID()), "compiler_spec_id": str(prog.getCompilerSpec().getCompilerSpecID()),
               "analysis_options_sha256": hashlib.sha256(json.dumps(analyzers, sort_keys=True).encode()).hexdigest(),
               "analysis_options_count": len(analyzers), "project_tree": tree}
        for f in prog.getFunctionManager().getFunctions(True):
            fns.append({"entry": f"{f.getEntryPoint().getOffset():#x}", "source": str(f.getSymbol().getSource()),
                        "thunk": bool(f.isThunk()), "external": bool(f.isExternal()),
                        "body": [[f"{r.getMinAddress().getOffset():#x}", f"{r.getMaxAddress().getOffset():#x}"]
                                 for r in f.getBody().getAddressRanges()]})
        proj.close(prog)
    finally:
        proj.close()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"function_list_{stamp}.json")
    doc = {"exe_sha256": exe, "program": name, "exported_utc": stamp,
           "tool_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(),
           "environment": env, "functions": fns}
    if fixture: doc = {"fixture_project": project_dir, **doc}
    json.dump(doc, open(path, "w", encoding="utf-8"), indent=0)
    print(f"{len(fns)} functions\n{path}\nsha256 {hashlib.sha256(open(path, 'rb').read()).hexdigest()}")


if __name__ == "__main__":
    main()
