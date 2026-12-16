"""READ_ONLY: out-of-body instruction starts for the description tool (SOP Rev 1.37 DRAFT, reviewer's decision of
2026-11-13 on the source of an external non-entry entrypoint, option A).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_oob_starts.py

Writes the start address of every instruction Ghidra has decoded that lies in no recognized function body, sorted
and unique, with `instruction_start_count` and the seven provenance fields. Nothing else about an instruction is
exported (no opcode, operands, classification, target, relationship, disposition or reason): the tool decodes each
start itself and applies its own rule. This exporter is separate from the verifier's index exporter
(r137_verify_index.py) and shares no output with it.

function_list_sha256: SHA-256 of the lines `<entry>:<lo>-<hi>,<lo>-<hi>...` (0x-hex, body ranges ascending, inclusive
ends) of every non-external function with a body, ascending by entry, joined by \\n. The consumer recomputes it from
its own function list and stops on a difference.

Output: C:\\TSW_Analysis\\descriptions\\r137_oob_starts_<UTC>.json (local only). `content_sha256` covers everything but
the time stamp. The project is opened read-only; close the Ghidra GUI first."""
import os, json, hashlib, datetime
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
OUT = r"C:\TSW_Analysis\descriptions"
LOCKED_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
SCHEMA_VERSION = "r137-oob-starts-1"


def function_list_sha256(bodies):
    """bodies: {entry: [(lo, hi inclusive)]}."""
    return hashlib.sha256("\n".join(f"{e:#x}:" + ",".join(f"{lo:#x}-{hi:#x}" for lo, hi in sorted(r))
                                    for e, r in sorted(bodies.items())).encode()).hexdigest()


def collect(prog, Application, AddressSet, exe):
    """The export body of one open program (everything but the time stamp and the content hash)."""
    fm = prog.getFunctionManager(); listing = prog.getListing()
    union = AddressSet(); bodies = {}
    for f in fm.getFunctions(True):
        if f.isExternal(): continue
        b = f.getBody()
        r = [(x.getMinAddress().getOffset(), x.getMaxAddress().getOffset()) for x in b.getAddressRanges()]
        if not r: continue
        bodies[f.getEntryPoint().getOffset()] = r; union.add(b)
    starts = []; total = 0
    it = listing.getInstructions(True)
    while it.hasNext():
        a = it.next().getAddress(); total += 1
        if a.isMemoryAddress() and not union.contains(a): starts.append(a.getOffset())
    starts = sorted(set(starts))
    body = {"artifact": "out-of-body instruction starts", "target_sha256": exe,
            "function_list_sha256": function_list_sha256(bodies), "functions_with_a_body": len(bodies),
            "ghidra_release": f"{Application.getApplicationVersion()} {Application.getApplicationReleaseName()}",
            "processor_language": f"{prog.getLanguageID()} {prog.getLanguage().getVersion()}.{prog.getLanguage().getMinorVersion()}",
            "compiler_specification": str(prog.getCompilerSpec().getCompilerSpecID()),
            "exporter_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest(),
            "schema_version": SCHEMA_VERSION, "decoded_instructions_in_program": total,
            "instruction_start_count": len(starts), "instruction_start": starts}
    return body


def main():
    exe = hashlib.sha256(open(os.path.join(PROJ, "TheSecretWorldDX11.exe"), "rb").read()).hexdigest()
    if exe != LOCKED_SHA256: raise SystemExit(f"[SCHEMA_MISMATCH] exe SHA-256 {exe}")
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.framework import Application
    from ghidra.program.model.address import AddressSet
    proj = GhidraProject.openProject(os.path.join(PROJ, "ghidra_project"), "TSW", True)
    try:
        name = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", name, True)
        body = collect(prog, Application, AddressSet, exe)
        proj.close(prog)
    finally:
        proj.close()
    sha = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = os.path.join(OUT, f"r137_oob_starts_{stamp}.json")
    json.dump({"utc": stamp, "content_sha256": sha, **body}, open(path, "w", encoding="utf-8"))
    print(f"decoded instructions {body['decoded_instructions_in_program']}; out-of-body starts {body['instruction_start_count']}; "
          f"functions with a body {body['functions_with_a_body']}\n"
          f"function_list_sha256 {body['function_list_sha256']}\ncontent_sha256 {sha}\n{path}")


if __name__ == "__main__":
    main()
