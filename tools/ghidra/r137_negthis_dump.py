"""READ_ONLY: full-function Ghidra dump for the negative-`this` control strata of check 3 (r137_negthis.py; reading r22
of 2026-11-15).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_negthis_dump.py [--entries <file>]

Per function, from Ghidra's own disassembly (SLEIGH), never Capstone: every instruction of the body in address order
(address, length, bytes, mnemonic, operand texts, register inputs / outputs from getInputObjects / getResultObjects,
flow type, fall-through, flows) and the body ranges. --entries: a text file with one hex entry per line (the records
that state `this` at entry, r22); without it every non-external function. An entry in the file that is no function
stops the run with a list. The instruction form is r137_d10_dump._full plus the flows (same mechanism, r16).

Writes C:\\TSW_Analysis\\descriptions\\r137_negthis_dump_<UTC>.jsonl: one JSON line per function, then one trailer
line {"trailer": ...} with exe_sha256, function_list_sha256 of the whole program (r137_d10_dump.function_list_sha256),
the entries file's SHA-256 (or null), counts, Ghidra release and the dumper's SHA-256. Local only (game code). The
project is opened read-only; close the Ghidra GUI first."""
import os, sys, json, hashlib, datetime, argparse
GH = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, GH)
import r137_d10_dump as DD
KIND = "r137-negthis-dump-1"


def dump_function(prog, f, Register):
    listing = prog.getListing()
    body = f.getBody()
    ranges = [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in body.getAddressRanges()]
    ins = []
    it = listing.getInstructions(body, True)
    while it.hasNext():
        j = it.next()
        ins.append(DD._full(j, Register) + [[x.getOffset() for x in (j.getFlows() or [])]])
    return {"e": f.getEntryPoint().getOffset(), "body": ranges, "ins": ins}


def dump_program(prog, Register, path, exe, entries=None, entries_sha=None, extra=None):
    from ghidra.framework import Application
    fm = prog.getFunctionManager(); bodies = {}; n = 0; ni = 0
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for f in fm.getFunctions(True):
            if f.isExternal(): continue
            e = f.getEntryPoint().getOffset()
            bodies[e] = [(r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()) for r in f.getBody().getAddressRanges()]
            if entries is not None and e not in entries: continue
            d = dump_function(prog, f, Register); ni += len(d["ins"])
            fh.write(json.dumps(d, separators=(",", ":")) + "\n"); n += 1
            if n % 5000 == 0: print(f"  {n} functions", flush=True)
        missing = sorted(set(entries or ()) - set(bodies))
        if missing:
            raise SystemExit(f"[STOP] {len(missing)} entries are no function: " + ", ".join(f"{x:#x}" for x in missing[:50]))
        tr = {"kind": KIND, "exe_sha256": exe, "functions": n, "instructions": ni,
              "function_list_sha256": DD.function_list_sha256(bodies), "entries_sha256": entries_sha,
              "ghidra_release": f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}",
              "processor_language": f"{prog.getLanguageID()} {prog.getLanguage().getVersion()}.{prog.getLanguage().getMinorVersion()}",
              "dumper_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(),
              "instruction_form_sha256": hashlib.sha256(open(DD.__file__, "rb").read()).hexdigest(), **(extra or {})}
        fh.write(json.dumps({"trailer": tr}, separators=(",", ":")) + "\n")
    return tr


def load(path):
    fns, tr = {}, None
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            d = json.loads(line)
            if "trailer" in d: tr = d["trailer"]; continue
            if tr is not None: raise SystemExit(f"[STOP] {path}: line after the trailer")
            fns[d["e"]] = d
    if tr is None or tr.get("kind") != KIND or tr.get("functions") != len(fns):
        raise SystemExit(f"[STOP] {path}: trailer missing or count differs")
    return fns, tr


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--entries"); a = ap.parse_args()
    exe = hashlib.sha256(open(os.path.join(DD.PROJ, "TheSecretWorldDX11.exe"), "rb").read()).hexdigest()
    if exe != DD.LOCKED_SHA256: raise SystemExit(f"[SCHEMA_MISMATCH] exe SHA-256 {exe}")
    entries = esha = None
    if a.entries:
        raw = open(a.entries, "rb").read(); esha = hashlib.sha256(raw).hexdigest()
        entries = {int(x, 16) for x in raw.decode().split()}
    import pyghidra
    pyghidra.start(install_dir=DD.GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.lang import Register
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(DD.OUT, f"r137_negthis_dump_{stamp}.jsonl")
    proj = GhidraProject.openProject(os.path.join(DD.PROJ, "ghidra_project"), "TSW", True)
    try:
        name = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", name, True)
        tr = dump_program(prog, Register, path, exe, entries, esha, {"utc": stamp})
        proj.close(prog)
    finally:
        proj.close()
    print(f"{tr['functions']} functions, {tr['instructions']} instructions dumped; function list "
          f"{tr['function_list_sha256'][:8]}\n{path}\nSHA-256 {hashlib.sha256(open(path, 'rb').read()).hexdigest()}")


if __name__ == "__main__":
    main()
