"""READ_ONLY: the Ghidra project's link file for the dependents record (step (5) part 5d of HISTORY.md line 970's
NEXT; r81 (c): "the program-wide Ghidra/project link set"; DEP10; the form is that of tools/ghidra/r137_dependents.py,
side `ghidra`). The project is opened read-only (close the Ghidra GUI first); links only, no instruction dump.

Kinds from the instruction's own flow type (its prototype's, before any flow override: cast (c10) defines falling
through by the instruction's class; the DEP8 control of 2026-11-16 found 8,050 instructions whose overridden flow type
differs from their own, among them a short jmp the project types as a call): a call (UNCONDITIONAL_CALL, CONDITIONAL_CALL, CALL_TERMINATOR, COMPUTED_CALL,
COMPUTED_CALL_TERMINATOR) -> call (falls through whatever an override says, cast (c10)); a computed jump -> nofall; a
conditional jump -> cond; any other jump (UNCONDITIONAL_JUMP, JUMP_TERMINATOR) -> jump; a terminal flow (RETURN,
TERMINATOR) -> nofall; FALL_THROUGH and every other -> fall. Direct targets: the flows of a non-computed call or jump.
Rows (DEP10): the rows of A-6c (every instruction with a direct target), and a row for every instruction that falls
through whose next address, by class (a + length) or as the project records it (getFallThrough), lies outside its
function's body and inside another function's body where one of the two is barred; no other fall-through row.
The project's functions and bodies must equal the function list's (else STOP, DEP7).

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_links_ghidra.py --function-list <fl> --bar-list <appendix>
        [--project C:\\TSW_Analysis\\ghidra_work\\ghidra_project --name TSW] [--out-dir C:\\TSW_Analysis\\descriptions]
Writes <out-dir>\\r137_links_ghidra_<UTC>.json (never overwrites)."""
import os, sys, json, hashlib, argparse, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import r137_bar
from r137_dependents import Bodies, function_list_sha256, TRANSFER, FALLS

GHIDRA = os.path.join(os.environ.get("USERPROFILE", ""), "scoop", "apps", "ghidra", "current")
LOCKED_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def kind_of(ft):
    if ft.isCall(): return "call"
    if ft.isJump():
        if ft.isComputed(): return "nofall"
        return "cond" if ft.isConditional() else "jump"
    if ft.isTerminal(): return "nofall"
    return "fall"


def program_bodies(prog):
    return {f.getEntryPoint().getOffset(): sorted((r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()) for r in f.getBody().getAddressRanges())
            for f in prog.getFunctionManager().getFunctions(True) if not f.isExternal()}


def link_rows(prog, body, barred):
    """[[function, instruction, length, kind, targets, recorded fall-through or None]]; body = the function list's."""
    got = program_bodies(prog)
    want = {e: sorted(tuple(r) for r in rs) for e, rs in body.items()}
    if got != want:
        only_p = sorted(set(got) - set(want)); only_l = sorted(set(want) - set(got)); diff = sorted(e for e in set(got) & set(want) if got[e] != want[e])
        raise SystemExit(f"[STOP] links (ghidra): the project's functions differ from the function list (DEP7): only in project {len(only_p)}, "
                         f"only in list {len(only_l)}, body differs {len(diff)}; first {[hex(x) for x in (only_p + only_l + diff)[:5]]}")
    Bd = Bodies(body); rows = []; listing = prog.getListing(); fm = prog.getFunctionManager()
    for f in fm.getFunctions(True):
        if f.isExternal(): continue
        e = f.getEntryPoint().getOffset(); it = listing.getInstructions(f.getBody(), True)
        while it.hasNext():
            i = it.next(); ft = i.getPrototype().getFlowType(i.getInstructionContext())     # the instruction's own class, before any override (c10)
            kind = kind_of(ft); a = i.getAddress().getOffset(); n = i.getLength()
            targets = []
            if kind in TRANSFER and not ft.isComputed():
                targets = sorted({t.getOffset() for t in (i.getFlows() or []) if t.isMemoryAddress()})
            ffa = i.getFallThrough(); ff = ffa.getOffset() if ffa is not None else None
            keep = bool(targets)
            if not keep and kind in FALLS:
                for t in {a + n} | ({ff} if ff is not None else set()):
                    if not Bd.inbody(e, t) and any(e in barred or g in barred for g in Bd.owners(t) - {e}): keep = True
            if keep: rows.append([e, a, n, kind, targets, ff])
    rows.sort(key=lambda r: (r[0], r[1]))
    return rows


def link_file(rows, fl_path, body, bar, decoder, extra):
    return dict({"artifact": "r137_links", "side": "ghidra", "function_list": os.path.basename(fl_path),
                 "function_list_sha256": function_list_sha256(body), "function_list_file_sha256": sha(fl_path),
                 "bar_list_sha256": bar.sha256, "producer_sha256": sha(os.path.abspath(__file__)), "decoder": decoder,
                 "functions": len(body), "rows_count": len(rows), "rows": rows}, **extra)


def main():
    ap = argparse.ArgumentParser()
    for k in ("--function-list", "--bar-list"): ap.add_argument(k, required=True)
    ap.add_argument("--project", default=r"C:\TSW_Analysis\ghidra_work\ghidra_project"); ap.add_argument("--name", default="TSW")
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions"); a = ap.parse_args()
    if os.path.exists(os.path.join(a.project, a.name + ".lock")): raise SystemExit("[STOP] the project is open (lock file): close the Ghidra GUI")
    fl = json.load(open(a.function_list, encoding="utf-8"))["functions"]
    proj_fl = {int(x["entry"], 16): x for x in fl if not x["external"]}
    formal = {e: "USER_DEFINED" for e, x in proj_fl.items() if x.get("source") == "USER_DEFINED"}
    bar = r137_bar.load(a.bar_list, a.function_list, formal)
    body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]] for f, x in proj_fl.items() if x.get("body")}
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.framework import Application
    proj = GhidraProject.openProject(a.project, a.name, True)
    try:
        name = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", name, True)
        try:
            exe = prog.getExecutableSHA256()
            if exe != LOCKED_SHA256: raise SystemExit(f"[STOP] program SHA-256 {exe} is not the locked target")
            rows = link_rows(prog, body, set(bar.addresses))
            decoder = f"Ghidra {Application.getApplicationVersion()} {prog.getLanguageID()} {prog.getCompilerSpec().getCompilerSpecID()}"
        finally:
            proj.close(prog)
    finally:
        proj.close()
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = link_file(rows, a.function_list, body, bar, decoder, {"utc": utc, "exe_sha256": LOCKED_SHA256, "project": a.project})
    p = os.path.join(a.out_dir, f"r137_links_ghidra_{utc}.json")
    if os.path.exists(p): raise SystemExit(f"[STOP] {p} exists")
    json.dump(out, open(p, "w", encoding="utf-8"), separators=(",", ":"))
    print(f"ghidra links: {len(body)} functions, {len(rows)} rows"); print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
