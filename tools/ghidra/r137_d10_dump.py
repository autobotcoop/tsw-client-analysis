"""READ_ONLY: Ghidra dump for the independent D10 entry scan of check 3 (r137_d10.py; reading r16 of 2026-11-15).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_d10_dump.py

Every non-external function of the program is dumped (no MAX_FUNCS cut; the population check against the export is
the driver's: a population function missing here stops it with a list). Per function, from Ghidra's own disassembly
(SLEIGH), never Capstone:
  run   the instructions from the declared entry along contiguous fall-through inside the body, in full: address,
        length, bytes, mnemonic, operand texts, register inputs / outputs (Instruction.getInputObjects /
        getResultObjects, implicit operands included), flow type, fall-through. The run ends after an instruction
        with no fall-through ("no_fallthrough"), before an address outside the body ("gap") or without an
        instruction ("no_instruction"), at CAP instructions ("cap"), or at a fall-through that is not the next
        address ("ff_not_contiguous"); "entry_not_decoded" when the entry holds no instruction. The scan stops with a
        list if it would pass the end of a run that is not a gap, so the cut can only stop, never decide.
  xfer  every instruction of the body whose flow type is not FALL_THROUGH: address, mnemonic, operand texts, flow
        type, flows (the scan finds the direct-jump targets here).
  body  the body ranges; n_ins the instruction count of the body.
The dump mechanism follows r137_verify_dump.py (allowed by r16); the function list hash is the definition of
r137_oob_starts.function_list_sha256, written out here (no import of the export pipeline).

Writes C:\\TSW_Analysis\\descriptions\\r137_d10_dump_<UTC>.jsonl: one JSON line per function, then one trailer line
{"trailer": ...} with exe_sha256, function_list_sha256, counts, Ghidra release and the dumper's SHA-256. Local only
(game code). The project is opened read-only; close the Ghidra GUI first."""
import os, sys, json, hashlib, datetime
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
OUT = r"C:\TSW_Analysis\descriptions"
LOCKED_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
CAP = 512
KIND = "r137-d10-dump-1"


def function_list_sha256(bodies):
    """bodies: {entry: [(lo, hi inclusive)]} (same definition as r137_oob_starts.function_list_sha256)."""
    return hashlib.sha256("\n".join(f"{e:#x}:" + ",".join(f"{lo:#x}-{hi:#x}" for lo, hi in sorted(r))
                                    for e, r in sorted(bodies.items())).encode()).hexdigest()


def _full(i, Register):
    rin = [str(o.getName()) for o in i.getInputObjects() if isinstance(o, Register)]
    rout = [str(o.getName()) for o in i.getResultObjects() if isinstance(o, Register)]
    ff = i.getFallThrough()
    return [i.getAddress().getOffset(), i.getLength(), bytes([x & 0xff for x in i.getBytes()]).hex(),
            str(i.getMnemonicString()), [str(i.getDefaultOperandRepresentation(k)) for k in range(i.getNumOperands())],
            rin, rout, str(i.getFlowType()), ff.getOffset() if ff is not None else None]


def dump_function(prog, f, Register):
    listing = prog.getListing(); sp = prog.getAddressFactory().getDefaultAddressSpace()
    body = f.getBody(); e = f.getEntryPoint().getOffset()
    ranges = [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in body.getAddressRanges()]
    in_body = lambda x: any(lo <= x <= hi for lo, hi in ranges)
    run, why = [], None
    i = listing.getInstructionAt(sp.getAddress(e))
    if i is None: why = "entry_not_decoded"
    while i is not None:
        run.append(_full(i, Register))
        ff = i.getFallThrough()
        if ff is None: why = "no_fallthrough"; break
        x = i.getAddress().getOffset() + i.getLength()
        if ff.getOffset() != x: why = "ff_not_contiguous"; break
        if not in_body(x): why = "gap"; break
        if len(run) >= CAP: why = "cap"; break
        i = listing.getInstructionAt(sp.getAddress(x))
        if i is None: why = "no_instruction"
    xfer, n = [], 0
    it = listing.getInstructions(body, True)
    while it.hasNext():
        j = it.next(); n += 1
        ft = str(j.getFlowType())
        if ft != "FALL_THROUGH":
            xfer.append([j.getAddress().getOffset(), str(j.getMnemonicString()),
                         [str(j.getDefaultOperandRepresentation(k)) for k in range(j.getNumOperands())], ft,
                         [x.getOffset() for x in (j.getFlows() or [])]])
    return {"e": e, "body": ranges, "n_ins": n, "run": run, "run_end": why, "xfer": xfer}


def dump_program(prog, Register, path, exe, extra=None):
    """Writes the JSONL dump of every non-external function of `prog` to `path`; returns the trailer."""
    from ghidra.framework import Application
    fm = prog.getFunctionManager(); bodies = {}; n = 0; cut = 0
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for f in fm.getFunctions(True):
            if f.isExternal(): continue
            d = dump_function(prog, f, Register)
            bodies[d["e"]] = [tuple(r) for r in d["body"]]
            cut += d["run_end"] == "cap"
            fh.write(json.dumps(d, separators=(",", ":")) + "\n"); n += 1
            if n % 5000 == 0: print(f"  {n} functions", flush=True)
        tr = {"kind": KIND, "exe_sha256": exe, "functions": n, "runs_cut_at_cap": cut, "cap": CAP,
              "function_list_sha256": function_list_sha256(bodies),
              "ghidra_release": f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}",
              "processor_language": f"{prog.getLanguageID()} {prog.getLanguage().getVersion()}.{prog.getLanguage().getMinorVersion()}",
              "dumper_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(), **(extra or {})}
        fh.write(json.dumps({"trailer": tr}, separators=(",", ":")) + "\n")
    return tr


def load(path):
    """({entry: function record}, trailer) of a dump file; stops if the trailer is missing."""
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
    exe = hashlib.sha256(open(os.path.join(PROJ, "TheSecretWorldDX11.exe"), "rb").read()).hexdigest()
    if exe != LOCKED_SHA256: raise SystemExit(f"[SCHEMA_MISMATCH] exe SHA-256 {exe}")
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.lang import Register
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(OUT, f"r137_d10_dump_{stamp}.jsonl")
    proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", True)
    try:
        name = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", name, True)
        tr = dump_program(prog, Register, path, exe, {"utc": stamp})
        proj.close(prog)
    finally:
        proj.close()
    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    print(f"{tr['functions']} functions dumped ({tr['runs_cut_at_cap']} runs cut at {CAP}); function list "
          f"{tr['function_list_sha256'][:8]}\n{path}\nSHA-256 {sha}")


if __name__ == "__main__":
    main()
