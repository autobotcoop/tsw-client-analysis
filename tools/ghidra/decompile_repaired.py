# @runtime PyGhidra
"""Re-decompile the functions a committer of the Rev 1.37 correction round changed, and refresh their decomp_raw files and
index entries (local analysis files, never in git). READ_ONLY on the Ghidra project (opened read-only; close the GUI).
Cast of HISTORY.md line 1127 ("ONE Fable call on the user's word for option (b) and on the packet request DONE"), option
(b) of line 1123 on the user's word of line 1126, the two points of line 1129; cases DR1-DR10 of tools/ghidra/bar_expected.json.

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\decompile_repaired.py --log <COMMIT log> --log-sha256 <its SHA-256> [--timeout 60]
  Fixture projects only: --project <folder> --project-name <name> --decomp-root <folder> --strings-index <file> --out-dir <folder>
                         [--test-hook decompile-fail|literal|touch-project]
  The three test hooks are refused without a fixture project: decompile-fail (the second decompile taken as failed),
  literal (a string literal added to the new text), touch-project (writes a file into the fixture project's folder after
  the writes, so that the project hash differs; DR8b).

One COMMIT log per run, pinned by its full SHA-256 (DR1), of one of two kinds: the body kind (a saved COMMIT log of
commit_body_repair.py: its one function) or the flow kind (a saved COMMIT log of the present commit_noreturn_fix.py: the
distinct callers of its reset sites and the plan's `proof.function`, each once, ascending; DR2' of HISTORY.md line 1151, the
ruling on r99). Before the project is opened, the flow kind STOPs unless `flag_clear` and `entries_and_bodies_equal` are true
in both check blocks of the log, the log's reset and left-unchanged sites together are the plan's sites each once, every
reset site is a plan site with a caller, and no target is the caller of a site left unchanged (DR2', DR11). Every function of
the result holds `refresh_reasons`, `body_range_changed`, `flow_metadata_changed` and `index_ranges_updated` (DR11).
The log form of 2026-11-11 (a key named in OLD_FORM_KEYS, or a noreturn log
without `reset_sites`) is refused by name. Before anything is written: the project is held to the state the log records (DR3),
the index and the string index to the old file (DR4), and every function is decompiled and its string literal set held
equal to the old file's (DR5); all of it for every function of the log first, then the writes (DR6); no file is skipped
(DR7); the project's content hash is compared before and after, and the result holds no pseudocode and no literal (DR8).
Exit codes: 0 every function written and verified; 2 refused (DR1); 3 STOP, nothing written into the decomp folder;
1 a failure after a write, or a changed project.
Result: <out-dir, default C:\\TSW_Analysis\\Ledger>\\decompile_repaired_<UTC>.json (never overwritten; written for a refusal and a STOP too).

The kind list (HISTORY.md line 1168 ("Reviewer ruling on r100 and r101 RECORDED") (x), LR1-LR7; casts (c66)-(c68), (c75)):
  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\decompile_repaired.py --list <disposition file> <its SHA-256>
                                                  [--write --rehearsal <rehearsal result> <its SHA-256>]
  Fixture projects only, besides the arguments above: --rulings-dir <folder> (where the list's two ruling files lie).
The targets are exactly the addresses of part A of the pinned disposition file (artifact r137_r100_disposition; its two ruling
files present with the SHA-256 it names). `--list` and `--log` exclude each other. Without `--write` the run is a rehearsal:
everything is checked and decompiled, nothing is written under the decomp root or to the string index, and the result
(verdict `rehearsal held`) holds per function the SHA-256 of the file it would write. `--write` needs `--rehearsal` of this list,
of this script, with that verdict and with the index, string-index and project hashes as they are now; a write STOPs before
any write unless every file it would write has the rehearsal's SHA-256. Before the project is opened, the three hashes must be
the list's `measurement` hashes and every target must hold DR4 and the counts of its row (LR2). Every target is decompiled with
the measurement's timeout of 60 seconds before any write; one that does not complete, or a new text whose literal count is not
the row's `new`, STOPs with nothing written (LR3). The relation of the old and new literal sets (and of the sets without
comments) per function and in totals (LR4); the writes in the order of LR5, the string index by LR6, the read-back of LR7."""
import os, re, sys, json, shutil, hashlib, argparse, datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
from commit_noreturn_fix import tree_hash
from r137_text_freshness import without_comments                    # the comment removal of TF6 (the sets without comments, LR4)

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/decompile_repaired.py"
MARK = "// pseudocode: provider-specific; not original source"
LIT = re.compile(r'"((?:[^"\\\n]|\\.){1,400})"')                    # tools/build_string_index.py line 10
BODY_LOG = ("body_repair_log", "tools/ghidra/commit_body_repair.py")
FLOW_LOG = ("noreturn_fix_log", "tools/ghidra/commit_noreturn_fix.py")
FLOW_ACTIONS = ("CLEAR_NO_RETURN_AND_RESET_OVERRIDES", "CLEAR_NO_RETURN_AND_RESET_SAFE_OVERRIDES")
OLD_FORM_KEYS = ("callers", "count_verification")                     # the log form of 2026-11-11 (refused by name, DR1)
sha_b = lambda b: hashlib.sha256(b).hexdigest()
sha = lambda p: sha_b(open(p, "rb").read())
hx = lambda v: f"{v:#x}"


class Refused(Exception): pass          # exit 2 (DR1)
class Stop(Exception): pass             # exit 3 (DR2-DR6, nothing written)


def literals(text):
    """the string literal set of a decomp file's pseudocode part, formed as tools/build_string_index.py lines 10 and 14 form it"""
    return set(LIT.findall(text.split(MARK, 1)[-1]))


def merged(rs):
    out = []
    for lo, hi in sorted(rs):
        if out and lo <= out[-1][1] + 1: out[-1][1] = max(out[-1][1], hi)
        else: out.append([lo, hi])
    return out


def check_log(log_path, log_sha, fixture_project):
    """DR1: the log, its kind and its plan; refused before the project is opened."""
    if not log_sha: raise Refused("refused: --log-sha256 is required (DR1)")
    raw = open(log_path, "rb").read()
    if sha_b(raw) != log_sha.lower(): raise Refused(f"refused: the log's SHA-256 {sha_b(raw)[:8]} is not the one given (DR1)")
    lg = json.loads(raw.decode("utf-8"))
    if any(k in lg for k in OLD_FORM_KEYS): raise Refused("refused: a log of the form of 2026-11-11 (a key of that form) is not taken (DR1)")
    pair = (lg.get("artifact_type"), lg.get("script_name"))
    if pair == BODY_LOG: kind = "body"
    elif pair == FLOW_LOG:
        if "reset_sites" not in lg: raise Refused("refused: a noreturn log without reset_sites is of the form of 2026-11-11 (DR1)")
        if lg.get("action") not in FLOW_ACTIONS: raise Refused(f"refused: the log's action {lg.get('action')} is not one the committer accepts (DR1)")
        kind = "flow"
    else: raise Refused(f"refused: the log is of neither kind ({pair}) (DR1)")
    if lg.get("run_mode") != "COMMIT": raise Refused("refused: not a COMMIT log (DR1)")
    if lg.get("saved") is not True: raise Refused("refused: the log does not say saved (DR1)")
    if lg.get("failure") is not None: raise Refused("refused: the log records a failure (DR1)")
    if not (lg.get("checks_inside_checkpoint") or {}).get("all"): raise Refused("refused: the checks inside the checkpoint are not all true (DR1)")
    if not (lg.get("reopen_verification") or {}).get("all"): raise Refused("refused: the reopen verification is not all true (DR1)")
    if lg.get("test_hook") is not None: raise Refused("refused: the log was made with a test hook (DR1)")
    fp = lg.get("fixture_project")
    if fixture_project is None:
        if fp is not None: raise Refused("refused: a fixture log given without --project (DR1)")
    elif fp is None or os.path.normcase(os.path.abspath(fp)) != os.path.normcase(os.path.abspath(fixture_project)):
        raise Refused("refused: the log's fixture_project is not --project (DR1)")
    pp = lg.get("plan")
    if not pp or not os.path.isfile(pp): raise Refused("refused: the plan file the log names is missing (DR1)")
    if sha(pp) != str(lg.get("plan_sha256", "")).lower(): raise Refused("refused: the plan file does not have the SHA-256 the log names (DR1)")
    return lg, kind, json.load(open(pp, encoding="utf-8")), sha_b(raw)


R_BODY, R_RESET, R_FLAG = "body ranges changed by the body repair", "call-site flow override reset", "non-returning flow flag cleared"


def functions_of(kind, lg, plan):
    """DR2' / DR11: the functions to refresh -> {address: [refresh reasons]}, ascending; every STOP before the project is opened."""
    if kind == "body":
        f = int(lg["function"], 16)
        if int(plan["function"], 16) != f: raise Stop("STOP: the log's function is not the plan's (DR2')")
        return {f: [R_BODY]}
    for blk in ("checks_inside_checkpoint", "reopen_verification"):
        b = lg.get(blk) or {}
        if b.get("flag_clear") is not True: raise Stop(f"STOP: flag_clear is not true in the log's {blk} (DR2')")
        if b.get("entries_and_bodies_equal") is not True: raise Stop(f"STOP: entries_and_bodies_equal is not true in the log's {blk} (DR11)")
    sites = {int(s["call"], 16): s for s in plan["call_sites"]}
    callers = set()
    for r in lg["reset_sites"]:
        s = sites.get(int(r, 16))
        if s is None or not s.get("caller"): raise Stop(f"STOP: the reset site {r} is not a plan site with a caller (DR2')")
        callers.add(int(s["caller"], 16))
    left = [int(x, 16) for x in lg.get("left_unchanged_sites") or []]
    both = [int(x, 16) for x in lg["reset_sites"]] + left
    if sorted(both) != sorted(sites) or len(both) != len(set(both)):
        raise Stop("STOP: the log's reset and left-unchanged sites together are not the plan's call sites, each once (DR2')")
    left_callers = {int(sites[x]["caller"], 16) for x in left if sites[x].get("caller")}
    out = {}
    for c in callers: out.setdefault(c, []).append(R_RESET)
    out.setdefault(int(plan["proof"]["function"], 16), []).append(R_FLAG)
    for t in out:
        if t in left_callers: raise Stop(f"STOP: the target {hx(t)} is the caller of a site left unchanged (DR2')")
    return {k: out[k] for k in sorted(out)}


# ---- the kind list (HISTORY.md line 1168 (x), LR1-LR7) ------------------------------------------------------------------
class AfterWrite(Exception): pass       # exit 1: a failure after the first write of the kind list (nothing retried, nothing restored)
class Done(Exception): pass             # the kind list has finished; the log path of main() is not taken


LIST_ARTIFACT = "r137_r100_disposition"
RULINGS_DIR = r"C:\TSW_Analysis\SOP"
LIST_TIMEOUT = 60                                                     # the measurement's timeout (LR3)
R_LIST = "string-literal set differs in the code (r100 A)"
RELATIONS = ("UNCHANGED", "ADDED", "REMOVED", "REPLACED")
STATE_KEYS = ("index_sha256", "strings_index_sha256", "project_content_hash")


def relation(old, new):
    """LR4 / cast (c67): the relation of the old set to the new one, with the counts `added` and `removed` and `same_count`"""
    old, new = set(old), set(new)
    added, removed = len(new - old), len(old - new)
    word = "UNCHANGED" if not added and not removed else "ADDED" if not removed else "REMOVED" if not added else "REPLACED"
    return {"relation": word, "added": added, "removed": removed, "same_count": len(old) == len(new)}


def relation_totals(rels, n):
    """LR4: the totals by relation word; they must add up to the n targets, else STOP"""
    tot = {w: sum(1 for r in rels if r["relation"] == w) for w in RELATIONS}
    if sum(tot.values()) != n: raise Stop(f"STOP: the totals by relation add up to {sum(tot.values())}, not to the {n} targets (LR4)")
    return tot


def set_sha(items):
    """LR4: the SHA-256 of a set, of its sorted items joined by line feeds"""
    return sha_b("\n".join(sorted(items)).encode("utf-8"))


def string_index_update(strings, new_sets):
    """LR6: {literal: [addresses]} and {address: new set} -> the new {literal: [addresses]}. Every target address leaves every
    literal its new set lacks and is appended to every literal of its new set (a new literal appended as a new key); a literal
    that this leaves with no address is removed; the items of every other address are unchanged. Stated in the code, not a
    reading: a key that held no address before is kept as it is."""
    adds = {}
    for ad in new_sets:
        for lit in sorted(new_sets[ad]): adds.setdefault(lit, []).append(ad)
    out = {}
    for lit, ads in strings.items():
        kept = [ad for ad in ads if ad not in new_sets or lit in new_sets[ad]]
        for ad in adds.get(lit, ()):
            if ad not in kept: kept.append(ad)
        if kept or not ads: out[lit] = kept
    for lit, ads in adds.items():
        if lit not in strings: out[lit] = list(ads)
    return out


def manifest_holds(before, after, changed):
    """LR7: two manifests {path: SHA-256} of the files under `functions`: exactly the paths `changed` differ, none added, none removed"""
    return set(before) == set(after) and {k for k in before if before[k] != after[k]} == set(changed)


def functions_manifest(root):
    fdir = os.path.join(root, "functions")
    return {fn: sha(os.path.join(fdir, fn)) for fn in sorted(os.listdir(fdir)) if os.path.isfile(os.path.join(fdir, fn))}


def check_list(list_path, list_sha, rulings_dir):
    """LR1: the disposition file and its two ruling files; -> (file, {address: row counts} ascending, SHA-256)"""
    if not list_sha: raise Refused("refused: --list needs the disposition file and its SHA-256 (LR1)")
    blob = open(list_path, "rb").read()
    if sha_b(blob) != str(list_sha).lower(): raise Refused(f"refused: the disposition file's SHA-256 {sha_b(blob)[:8]} is not the one given (LR1)")
    d = json.loads(blob.decode("utf-8"))
    if d.get("artifact") != LIST_ARTIFACT: raise Refused(f"refused: the list's artifact is {str(d.get('artifact'))[:40]!r}, not {LIST_ARTIFACT} (LR1)")
    rl = d.get("rulings")
    if not isinstance(rl, list) or len(rl) != 2: raise Refused("refused: the list does not name two ruling files (LR1)")
    for r in rl:
        rp = os.path.join(rulings_dir, os.path.basename(str(r.get("file"))))
        if not os.path.isfile(rp): raise Refused(f"refused: the ruling file {os.path.basename(str(r.get('file')))} of the list is missing (LR1)")
        if sha(rp) != str(r.get("sha256")).lower(): raise Refused(f"refused: the ruling file {os.path.basename(rp)} does not have the SHA-256 the list names (LR1)")
    pa = (d.get("parts") or {}).get("A") or {}
    if pa.get("action") != "refresh" or not pa.get("addresses"): raise Refused("refused: the list holds no part A to refresh (LR1)")
    rows = {}
    for it in pa["addresses"]:
        lc = it.get("literal_counts")
        if not isinstance(lc, dict) or not all(isinstance(lc.get(k), int) for k in ("stored", "string_index", "new")):
            raise Refused(f"refused: the row of {it.get('address')} in part A lacks its three literal counts (LR1)")
        f = int(it["address"], 16)
        if f in rows: raise Refused(f"refused: {hx(f)} stands twice in part A (LR1)")
        rows[f] = {k: lc[k] for k in ("stored", "string_index", "new")}
    m = d.get("measurement") or {}
    if not all(m.get(k) for k in STATE_KEYS): raise Refused("refused: the list's measurement lacks one of its three hashes (LR1)")
    return d, {k: rows[k] for k in sorted(rows)}, sha_b(blob)


def check_rehearsal(pair, list_sha, now, fixture_project):
    """LR1: the rehearsal a write is held to"""
    blob = open(pair[0], "rb").read()
    if sha_b(blob) != pair[1].lower(): raise Refused(f"refused: the rehearsal's SHA-256 {sha_b(blob)[:8]} is not the one given (LR1)")
    r = json.loads(blob.decode("utf-8"))
    if r.get("artifact") != "decompile_repaired" or r.get("kind") != "list" or r.get("mode") != "rehearsal": raise Refused("refused: not a rehearsal of the kind list (LR1)")
    if (r.get("list") or {}).get("sha256") != list_sha: raise Refused("refused: the rehearsal is not of this list (LR1)")
    if r.get("script_sha256") != sha(os.path.abspath(__file__)): raise Refused("refused: the rehearsal is not of this script (LR1)")
    if r.get("verdict") != "rehearsal held": raise Refused("refused: the rehearsal's verdict is not `rehearsal held` (LR1)")
    if r.get("state_before") != now: raise Refused("refused: the index, string-index or project hash is not the rehearsal's (LR1)")
    if r.get("fixture_project") != fixture_project: raise Refused("refused: the rehearsal is of another project (LR1)")
    return r


def list_kind(a, res, fixture, utc):
    """the kind list; raises Done when finished (verdict and exit code in res), Refused, Stop or AfterWrite"""
    if a.log_sha256: raise Refused("refused: --log-sha256 belongs to the log kinds (LR1)")
    if a.timeout != LIST_TIMEOUT: raise Refused(f"refused: the kind list decompiles with the measurement's timeout of {LIST_TIMEOUT} seconds alone (LR3)")
    if a.write and not a.rehearsal: raise Refused("refused: --write needs --rehearsal <result> <its SHA-256> (LR1)")
    if a.rehearsal and not a.write: raise Refused("refused: --rehearsal is taken only with --write (LR1)")
    if a.rulings_dir and not fixture: raise Refused("refused: --rulings-dir only on a fixture project")
    d, rows, list_sha = check_list(a.list[0], a.list[1], a.rulings_dir or RULINGS_DIR)
    targets = list(rows)
    res.update(kind="list", mode="write" if a.write else "rehearsal", list={"file": os.path.abspath(a.list[0]), "sha256": list_sha},
               rulings=d["rulings"], targets=len(targets))
    root = a.decomp_root or S.P("decomp_raw"); sidx_path = a.strings_index or S.P("strings_index.json")
    ipath = os.path.join(root, "decompile-index.json"); proj_dir = a.project or S.LIVE
    idx_raw = open(ipath, "rb").read(); sidx_raw = open(sidx_path, "rb").read()
    now = {"index_sha256": sha_b(idx_raw), "strings_index_sha256": sha_b(sidx_raw), "project_content_hash": tree_hash(proj_dir)}
    res["state_before"] = now
    reh = check_rehearsal(a.rehearsal, list_sha, now, res["fixture_project"]) if a.write else None
    if a.write: res["rehearsal"] = {"file": os.path.basename(a.rehearsal[0]), "sha256": a.rehearsal[1].lower()}
    # LR2: the store and the project as measured; every target as its row
    meas = d["measurement"]
    for k in STATE_KEYS:
        if now[k] != str(meas.get(k)).lower(): raise Stop(f"STOP: the {k} is not the measurement's; the store or project is not as measured (LR2)")
    idx = json.loads(idx_raw.decode("utf-8-sig")); sfull = json.loads(sidx_raw.decode("utf-8")); strings = sfull["strings"]
    want = {hx(f) for f in targets}; listed = {ad: set() for ad in want}; at = {}
    for lit, ads in strings.items():
        for ad in ads:
            if ad in listed: listed[ad].add(lit)
    for k, e in enumerate(idx["functions"]):
        if e.get("address") in want: at.setdefault(e["address"], []).append(k)
    old = {}
    for f in targets:
        ad = hx(f); fp = os.path.join(root, "functions", f"{ad}.c")
        if len(at.get(ad, [])) != 1: raise Stop(f"STOP: the index holds {len(at.get(ad, []))} entries for {ad} (LR2, DR4)")
        if not os.path.isfile(fp): raise Stop(f"STOP: no stored file for {ad} (LR2, DR4)")
        stored = open(fp, encoding="utf-8", errors="replace").read()
        if MARK not in stored.splitlines(): raise Stop(f"STOP: the stored file of {ad} lacks the pseudocode line (LR2, DR4)")
        ent = idx["functions"][at[ad][0]]
        if ent.get("sha256") != sha(fp): raise Stop(f"STOP: the index entry of {ad} does not hold the stored file's SHA-256 (LR2, DR4)")
        s_set = literals(stored)
        if s_set != listed[ad]: raise Stop(f"STOP: the string index does not list the stored file's set for {ad} ({len(s_set)} / {len(listed[ad])}) (LR2, DR4)")
        if len(s_set) != rows[f]["stored"] or len(listed[ad]) != rows[f]["string_index"]:
            raise Stop(f"STOP: the stored and listed counts of {ad} ({len(s_set)}, {len(listed[ad])}) are not the row's (LR2)")
        old[f] = {"path": fp, "text": stored, "sha256": sha(fp), "entry": at[ad][0], "S": s_set, "X": set(listed[ad]),
                  "Sc": literals(MARK + "\n" + without_comments(stored.split(MARK, 1)[-1], collapse=False)),
                  "index_ranges": [[r["start"], r["end"]] for r in ent.get("body", {}).get("ranges", [])]}
    # LR3: every target decompiled before any write
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.util.task import ConsoleTaskMonitor
    proj = GhidraProject.openProject(proj_dir, a.project_name if fixture else "TSW", True)
    new = {}
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
        try:
            psha = (prog.getExecutableSHA256() or "").lower(); res["program_sha256"] = psha
            if not fixture and psha != S.LOCKED_SHA256: raise Stop("STOP: the program's SHA-256 is not the locked one (LR3)")
            sp = prog.getAddressFactory().getDefaultAddressSpace(); fm = prog.getFunctionManager()
            version = str(prog.getMetadata().get("Created With Ghidra Version") or "unknown")
            di = DecompInterface(); di.setOptions(DecompileOptions()); di.openProgram(prog); mon = ConsoleTaskMonitor()
            try:
                for n, f in enumerate(targets):
                    g = fm.getFunctionAt(sp.getAddress(f))
                    if g is None: raise Stop(f"STOP: {hx(f)} is no function in the project (LR3)")
                    dr = di.decompileFunction(g, LIST_TIMEOUT, mon)
                    complete = dr is not None and dr.decompileCompleted() and dr.getDecompiledFunction() is not None
                    if a.test_hook == "decompile-fail" and n == 1: complete = False
                    if not complete: raise Stop(f"STOP: the decompile of {hx(f)} did not complete within {LIST_TIMEOUT} s; nothing written (LR3)")
                    code = dr.getDecompiledFunction().getC()
                    if a.test_hook == "literal": code += '\n/* hook */ char *hook_literal = "added by the test hook";\n'
                    n_set = literals(MARK + "\n" + code)
                    if len(n_set) != rows[f]["new"]: raise Stop(f"STOP: the new text of {hx(f)} holds {len(n_set)} literals, its row {rows[f]['new']}; nothing written (LR3)")
                    new[f] = {"name": str(g.getName()), "c": code, "N": n_set, "Nc": literals(MARK + "\n" + without_comments(code, collapse=False)),
                              "ranges": [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in g.getBody().getAddressRanges()]}
            finally:
                di.dispose()
        finally:
            proj.close(prog)
    finally:
        proj.close()
    # LR4: the sets and the relations
    for f in targets:
        new[f]["rel"] = relation(old[f]["S"], new[f]["N"]); new[f]["code_rel"] = relation(old[f]["Sc"], new[f]["Nc"])
    res["totals"] = {"relation": relation_totals([new[f]["rel"] for f in targets], len(targets)),
                     "code_set_relation": relation_totals([new[f]["code_rel"] for f in targets], len(targets))}
    lim = (f"refreshed by {SCRIPT} from the list {os.path.basename(a.list[0])} (SHA-256 {list_sha}, kind list) "
           f"under the ruling {d['rulings'][0]['file']} (SHA-256 {d['rulings'][0]['sha256']})")
    files = {}
    for f in targets:
        rg = new[f]["ranges"]
        head = [f"// {SCRIPT}", f"// name: {new[f]['name']}", f"// address: {hx(f)}", "// body: available",
                "// range: " + ", ".join(f"{hx(lo)}-{hx(hi)}" for lo, hi in rg) + " inclusive",
                f"// non_contiguous: {'true' if len(rg) > 1 else 'false'}",
                f"// provider: Ghidra {version} (ghidra project {a.project_name if fixture else 'TSW'}, read-only)",
                f"// limitations: {lim}; Pseudocode is Ghidra decompiler output, not original source.", MARK, "", ""]
        if any('"' in l for l in head): raise Stop(f"STOP: a header line of {hx(f)} would hold a double quotation mark (LR5)")
        files[f] = ("\n".join(head) + new[f]["c"]).encode("utf-8")
    def fn_row(f, written):
        o, w = old[f], new[f]
        ranges_moved = sorted([int(lo, 16), int(hi, 16)] for lo, hi in o["index_ranges"]) != sorted(w["ranges"])
        row = {"address": hx(f), "body_ranges": [[hx(lo), hx(hi)] for lo, hi in w["ranges"]], "index_ranges_before": o["index_ranges"],
               "old_sha256": o["sha256"], "new_file_sha256": sha_b(files[f]),
               "literal_counts": {"stored": len(o["S"]), "new": len(w["N"]), "string_index_old": len(o["X"]), "string_index_new": len(w["N"])},
               "set_sha256": {"stored": set_sha(o["S"]), "new": set_sha(w["N"]), "string_index_old": set_sha(o["X"]), "string_index_new": set_sha(w["N"])},
               "relation": w["rel"], "code_set_relation": w["code_rel"],
               "literals_equal": {"old_file_vs_string_index": True, "new_text_vs_old_file": w["N"] == o["S"]},
               "refresh_reasons": [R_LIST], "body_range_changed": False, "flow_metadata_changed": False,
               "index_ranges_updated": ranges_moved,
               "text_unchanged": o["text"].replace("\r\n", "\n").split(MARK, 1)[-1].lstrip("\n") == w["c"].replace("\r\n", "\n").lstrip("\n")}
        if written: row["backup"] = written[f]
        return row
    if not a.write:                                                    # the rehearsal: nothing written
        if a.test_hook == "touch-project": open(os.path.join(proj_dir, "touched_by_test_hook.txt"), "w").write("x")
        after = {"index_sha256": sha(ipath), "strings_index_sha256": sha(sidx_path), "project_content_hash": tree_hash(proj_dir)}
        res["functions"] = [fn_row(f, None) for f in targets]
        res["state_after"] = after; res["project_unchanged"] = after["project_content_hash"] == now["project_content_hash"]
        res["store_unchanged"] = after["index_sha256"] == now["index_sha256"] and after["strings_index_sha256"] == now["strings_index_sha256"]
        if res["project_unchanged"] and res["store_unchanged"]: res["verdict"] = "rehearsal held"; res["_rc"] = 0
        else: res["verdict"] = "FAILURE in the rehearsal: the project or the store changed"; res["_rc"] = 1
        raise Done()
    # the write, held to its rehearsal (LR7)
    rf = {x.get("address"): x.get("new_file_sha256") for x in reh.get("functions") or []}
    if sorted(rf) != sorted(hx(f) for f in targets): raise Stop("STOP: the rehearsal's functions are not the targets (LR7)")
    for f in targets:
        if rf[hx(f)] != sha_b(files[f]): raise Stop(f"STOP: the file of {hx(f)} is not the one the rehearsal formed; nothing written (LR7)")
    # LR5: every name formed first
    bkdir = os.path.join(root, "functions_before_refresh"); sdir = os.path.join(root, "refresh_literal_sets")
    backups = {}
    for f in targets:
        bname = f"{hx(f)}_{old[f]['sha256'][:8]}.c"; bpath = os.path.join(bkdir, bname)
        if os.path.exists(bpath) and open(bpath, "rb").read() != open(old[f]["path"], "rb").read():
            raise Stop(f"STOP: the backup {bname} exists with other content (LR5, DR6)")
        backups[f] = bname
    ibak = os.path.join(root, f"decompile-index.before-refresh-{utc}.json")
    sbak = os.path.join(root, f"strings_index.before-refresh-{utc}.json")
    spath = os.path.join(sdir, f"decompile_repaired_{utc}.sets.json")
    for p in (ibak, sbak, spath):
        if os.path.exists(p): raise Stop(f"STOP: the name {os.path.basename(p)} exists (LR5)")
    new_strings = string_index_update(strings, {hx(f): new[f]["N"] for f in targets})
    sets_doc = {"artifact": "decompile_repaired_literal_sets", "result": f"decompile_repaired_{utc}.json", "list_sha256": list_sha,
                "functions": {hx(f): {"stored": sorted(old[f]["S"]), "new": sorted(new[f]["N"]), "string_index_old": sorted(old[f]["X"]),
                                      "string_index_new": sorted(new[f]["N"]), "stored_code": sorted(old[f]["Sc"]), "new_code": sorted(new[f]["Nc"])}
                              for f in targets}}
    other_before = {}
    for lit, ads in strings.items():
        for ad in ads:
            if ad not in want: other_before.setdefault(ad, set()).add(lit)
    man_before = functions_manifest(root)
    tree_before = {os.path.relpath(os.path.join(dp, fn), root): sha(os.path.join(dp, fn)) for dp, _, fns in os.walk(root) for fn in fns} if fixture else None
    before_entries = json.loads(json.dumps(idx["functions"]))
    try:
        os.makedirs(bkdir, exist_ok=True)
        for f in targets:
            bpath = os.path.join(bkdir, backups[f])
            if not os.path.isfile(bpath): shutil.copyfile(old[f]["path"], bpath)
        open(ibak, "xb").write(idx_raw)
        open(sbak, "xb").write(sidx_raw)
        os.makedirs(sdir, exist_ok=True)
        open(spath, "x", encoding="utf-8", newline="\n").write(json.dumps(sets_doc, indent=1))
        for f in targets:
            open(old[f]["path"], "wb").write(files[f])
            rg = new[f]["ranges"]
            idx["functions"][old[f]["entry"]] = {"address": hx(f), "name": new[f]["name"], "status": "written", "relative_path": f"functions/{hx(f)}.c",
                                                 "sha256": sha_b(files[f]), "body": {"available": True, "ranges": [{"start": hx(lo), "end": hx(hi)} for lo, hi in rg],
                                                                                    "non_contiguous": len(rg) > 1},
                                                 "limitations": [lim]}
        itmp = ipath + ".tmp_refresh"
        open(itmp, "w", encoding="utf-8", newline="\n").write(json.dumps(idx, indent=1)); os.replace(itmp, ipath)
        sdoc = dict(sfull); sdoc["strings"] = new_strings
        stmp = sidx_path + ".tmp_refresh"
        open(stmp, "w").write(json.dumps(sdoc)); os.replace(stmp, sidx_path)        # as tools/build_string_index.py writes it
    except Exception as e:
        raise AfterWrite(f"{type(e).__name__}: {str(e)[:200]}")
    # LR7: the read-back
    idx2 = json.load(open(ipath, encoding="utf-8-sig")); s2 = json.load(open(sidx_path, encoding="utf-8"))
    listed2, other_after = {ad: set() for ad in want}, {}
    for lit, ads in s2["strings"].items():
        for ad in ads:
            if ad in want: listed2[ad].add(lit)
            else: other_after.setdefault(ad, set()).add(lit)
    written = {old[f]["entry"] for f in targets}
    rb = {"files_match_entries": all(idx2["functions"][old[f]["entry"]]["sha256"] == sha(old[f]["path"]) for f in targets),
          "entry_ranges_are_project": all([[int(r["start"], 16), int(r["end"], 16)] for r in idx2["functions"][old[f]["entry"]]["body"]["ranges"]] == new[f]["ranges"] for f in targets),
          "other_entries_equal": all(e == before_entries[k] for k, e in enumerate(idx2["functions"]) if k not in written) and len(idx2["functions"]) == len(before_entries),
          "string_index_matches_files": all(listed2[hx(f)] == literals(open(old[f]["path"], encoding="utf-8", errors="replace").read()) for f in targets),
          "other_addresses_equal": other_after == other_before,
          "labels_equal": s2.get("labels") == sfull.get("labels") and "labels" in s2,
          "store_manifest": manifest_holds(man_before, functions_manifest(root), [f"{hx(f)}.c" for f in targets])}
    if fixture:                                                        # the read-back of today on a fixture: no other file under the root changed
        tree_after = {os.path.relpath(os.path.join(dp, fn), root): sha(os.path.join(dp, fn)) for dp, _, fns in os.walk(root) for fn in fns}
        ours = {os.path.relpath(p, root) for p in [old[f]["path"] for f in targets] + [os.path.join(bkdir, backups[f]) for f in targets] + [ipath, ibak, sbak, spath, sidx_path]}
        rb["other_files_equal"] = all(tree_after.get(k) == v for k, v in tree_before.items() if k not in ours) and set(tree_after) - set(tree_before) <= ours
    if a.test_hook == "touch-project": open(os.path.join(proj_dir, "touched_by_test_hook.txt"), "w").write("x")   # fixture only
    hash_after = tree_hash(proj_dir)
    res["index"] = {"sha256_before": sha_b(idx_raw), "sha256_after": sha(ipath), "entries_before": len(before_entries), "entries_after": len(idx2["functions"]),
                    "backup": ibak, "other_entries_equal": rb["other_entries_equal"]}
    res["strings_index"] = {"sha256_before": sha_b(sidx_raw), "sha256_after": sha(sidx_path), "backup": sbak}
    res["sets_file"] = {"file": spath, "sha256": sha(spath)}
    res["read_back"] = rb; res["project_unchanged"] = hash_after == now["project_content_hash"]
    res["functions"] = [fn_row(f, backups) for f in targets]
    if not res["project_unchanged"] or not all(rb.values()):
        res["verdict"] = "FAILURE after the write: " + ("the project changed; " if not res["project_unchanged"] else "") + ", ".join(k for k, v in rb.items() if not v)
        res["_rc"] = 1
    else:
        res["verdict"] = "written and verified"; res["_rc"] = 0
    raise Done()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log"); ap.add_argument("--log-sha256"); ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--list", nargs=2, metavar=("DISPOSITION_FILE", "SHA256")); ap.add_argument("--write", action="store_true")
    ap.add_argument("--rehearsal", nargs=2, metavar=("REHEARSAL_RESULT", "SHA256")); ap.add_argument("--rulings-dir")
    ap.add_argument("--project"); ap.add_argument("--project-name", default="TSW"); ap.add_argument("--decomp-root"); ap.add_argument("--strings-index")
    ap.add_argument("--out-dir", default=S.LEDGER)
    ap.add_argument("--test-hook", choices=("decompile-fail", "literal", "touch-project"))   # touch-project: opus-derived (DR8b), fixture only
    a = ap.parse_args()
    fixture = a.project is not None
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    res = {"artifact": "decompile_repaired", "script": SCRIPT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc,
           "log": os.path.abspath(a.log) if a.log else None, "log_sha256": None, "kind": None, "fixture_project": os.path.abspath(a.project) if fixture else None,
           "functions": [], "verdict": None}
    out_path = os.path.join(a.out_dir, f"decompile_repaired_{utc}.json")
    rc = 0
    try:
        if a.test_hook and not fixture: raise Refused("refused: --test-hook only on a fixture project")
        if fixture and not (a.decomp_root and a.strings_index): raise Refused("refused: a fixture run needs --decomp-root and --strings-index")
        if not fixture and (a.decomp_root or a.strings_index): raise Refused("refused: --decomp-root / --strings-index only on a fixture project")
        if (a.log is None) == (a.list is None): raise Refused("refused: exactly one of --log and --list is given; they exclude each other (LR1)")
        if a.list is not None: list_kind(a, res, fixture, utc)
        if a.write or a.rehearsal or a.rulings_dir: raise Refused("refused: --write, --rehearsal and --rulings-dir belong to the kind list (LR1)")
        lg, kind, plan, log_sha = check_log(a.log, a.log_sha256, a.project)
        res.update(log_sha256=log_sha, kind=kind, plan={"file": lg["plan"], "sha256": lg["plan_sha256"]}, program_sha256=lg["program_sha256"])
        parts = functions_of(kind, lg, plan); targets = list(parts)
        root = a.decomp_root or S.P("decomp_raw"); sidx_path = a.strings_index or S.P("strings_index.json")
        ipath = os.path.join(root, "decompile-index.json")
        idx_raw = open(ipath, "rb").read(); idx = json.loads(idx_raw.decode("utf-8-sig"))
        sidx = json.load(open(sidx_path, encoding="utf-8"))["strings"]
        listed = {hx(f): set() for f in targets}
        for lit, addrs in sidx.items():
            for ad in addrs:
                if ad in listed: listed[ad].add(lit)
        # DR4: the stored state, every function
        old = {}
        for f in targets:
            p = os.path.join(root, "functions", f"{hx(f)}.c")
            if not os.path.isfile(p): raise Stop(f"STOP: no old file for {hx(f)} (DR4)")
            text = open(p, encoding="utf-8", errors="replace").read()
            if MARK not in text.splitlines(): raise Stop(f"STOP: the old file of {hx(f)} has no pseudocode line (DR4)")
            ents = [k for k, e in enumerate(idx["functions"]) if e.get("address") == hx(f)]
            if len(ents) != 1: raise Stop(f"STOP: the index holds {len(ents)} entries for {hx(f)} (DR4)")
            if idx["functions"][ents[0]].get("sha256") != sha(p): raise Stop(f"STOP: the index sha256 of {hx(f)} is not the old file's (DR4)")
            lit_old = literals(text)
            if lit_old != listed[hx(f)]: raise Stop(f"STOP: the string index does not list the old file's literals for {hx(f)} ({len(lit_old)} / {len(listed[hx(f)])}) (DR4)")
            old[f] = {"path": p, "text": text, "sha256": sha(p), "entry": ents[0], "literals": lit_old,
                      "index_ranges": [[e["start"], e["end"]] for e in idx["functions"][ents[0]].get("body", {}).get("ranges", [])]}
        proj_dir = a.project or S.LIVE
        hash_before = tree_hash(proj_dir)
        import pyghidra
        pyghidra.start(install_dir=GHIDRA)
        from ghidra.base.project import GhidraProject
        from ghidra.app.decompiler import DecompInterface, DecompileOptions
        from ghidra.util.task import ConsoleTaskMonitor
        proj = GhidraProject.openProject(proj_dir, a.project_name if fixture else "TSW", True)
        new = {}
        try:
            prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
            try:
                psha = (prog.getExecutableSHA256() or "").lower()
                if psha != str(lg["program_sha256"]).lower(): raise Stop("STOP: the program's SHA-256 is not the log's (DR3)")
                if not fixture and psha != S.LOCKED_SHA256: raise Stop("STOP: the program's SHA-256 is not the locked one (DR3)")
                sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda v: sp.getAddress(v)
                fm, listing = prog.getFunctionManager(), prog.getListing()
                body_of = lambda g: [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in g.getBody().getAddressRanges()]
                # DR3: the project in the state the log records
                if kind == "body":
                    g = fm.getFunctionAt(A(targets[0]))
                    want = merged([[int(x, 16), int(y, 16)] for x, y in plan["old_body"]] + [[int(x, 16), int(y, 16)] for x, y in lg["add_ranges"]])
                    if g is None or body_of(g) != want: raise Stop(f"STOP: the body of {hx(targets[0])} is not the plan's old body and the log's added ranges (DR3)")
                else:
                    t = fm.getFunctionAt(A(int(plan["proof"]["function"], 16)))
                    if t is None or t.hasNoReturn(): raise Stop("STOP: the function of the plan's proof is flagged non-returning or missing (DR3)")
                    for r in lg["reset_sites"]:
                        ins = listing.getInstructionAt(A(int(r, 16)))
                        if ins is None or str(ins.getFlowOverride()) != "NONE": raise Stop(f"STOP: the reset call {r} does not have the flow override NONE (DR3)")
                    for f in targets:
                        if fm.getFunctionAt(A(f)) is None: raise Stop(f"STOP: the caller {hx(f)} is no function (DR3)")
                # DR5: decompile every function before anything is written; literal sets equal
                di = DecompInterface(); di.setOptions(DecompileOptions()); di.openProgram(prog); mon = ConsoleTaskMonitor()
                version = str(prog.getMetadata().get("Created With Ghidra Version") or "unknown")
                try:
                    for n, f in enumerate(targets):
                        g = fm.getFunctionAt(A(f))
                        r = di.decompileFunction(g, a.timeout, mon)
                        ok = r is not None and r.decompileCompleted() and r.getDecompiledFunction() is not None
                        if a.test_hook == "decompile-fail" and n == 1: ok = False
                        if not ok: raise Stop(f"STOP: the decompile of {hx(f)} did not complete (DR5)")
                        c = r.getDecompiledFunction().getC()
                        if a.test_hook == "literal": c += '\n/* hook */ char *hook_literal = "added by the test hook";\n'
                        lit_new = literals(MARK + "\n" + c)
                        if lit_new != old[f]["literals"]:
                            raise Stop(f"STOP: the literal set of {hx(f)} changed (old file {len(old[f]['literals'])}, new text {len(lit_new)}) (DR5)")
                        new[f] = {"name": str(g.getName()), "ranges": body_of(g), "c": c, "literals": lit_new}
                finally:
                    di.dispose()
            finally:
                proj.close(prog)
        finally:
            proj.close()
        # DR6: the writes, only now; every backup name first
        bdir = os.path.join(root, "functions_before_refresh")
        plan_w = []
        for f in targets:
            bname = f"{hx(f)}_{old[f]['sha256'][:8]}.c"; bpath = os.path.join(bdir, bname)
            if os.path.exists(bpath) and open(bpath, "rb").read() != open(old[f]["path"], "rb").read():
                raise Stop(f"STOP: the backup {bname} exists with other content (DR6)")
            rng = new[f]["ranges"]
            head = [f"// {SCRIPT}", f"// name: {new[f]['name']}", f"// address: {hx(f)}", "// body: available",
                    "// range: " + ", ".join(f"{hx(lo)}-{hx(hi)}" for lo, hi in rng) + " inclusive",
                    f"// non_contiguous: {'true' if len(rng) > 1 else 'false'}",
                    f"// provider: Ghidra {version} (ghidra project {a.project_name if fixture else 'TSW'}, read-only)",
                    f"// limitations: refreshed by {SCRIPT} from the COMMIT log {os.path.basename(a.log)} (SHA-256 {log_sha}, kind {kind}); "
                    "Pseudocode is Ghidra decompiler output, not original source.", MARK, "", ""]
            if any('"' in l for l in head): raise Stop(f"STOP: a header line of {hx(f)} would hold a double quotation mark (DR6)")
            plan_w.append((f, bpath, bname, "\n".join(head) + new[f]["c"]))
        decomp_before = {os.path.relpath(os.path.join(dp, fn), root): sha(os.path.join(dp, fn)) for dp, _, fns in os.walk(root) for fn in fns} if fixture else None
        os.makedirs(bdir, exist_ok=True)
        ibak = os.path.join(root, f"decompile-index.before-refresh-{utc}.json")
        if os.path.exists(ibak): raise Stop("STOP: the index backup name exists (DR6)")
        open(ibak, "xb").write(idx_raw)
        before_entries = json.loads(json.dumps(idx["functions"]))
        rc = 1                                                   # from here a failure is one after a write
        for f, bpath, bname, text in plan_w:
            if not os.path.exists(bpath): shutil.copyfile(old[f]["path"], bpath)
            data = text.encode("utf-8")
            open(old[f]["path"], "wb").write(data)
            rng = new[f]["ranges"]
            idx["functions"][old[f]["entry"]] = {"address": hx(f), "name": new[f]["name"], "status": "written", "relative_path": f"functions/{hx(f)}.c",
                                                 "sha256": sha_b(data), "body": {"available": True, "ranges": [{"start": hx(lo), "end": hx(hi)} for lo, hi in rng],
                                                                                 "non_contiguous": len(rng) > 1},
                                                 "limitations": [f"refreshed by {SCRIPT} from the COMMIT log {os.path.basename(a.log)} (SHA-256 {log_sha}, kind {kind})"]}
        tmp = ipath + ".tmp_refresh"
        open(tmp, "w", encoding="utf-8", newline="\n").write(json.dumps(idx, indent=1)); os.replace(tmp, ipath)
        # read back
        idx2 = json.load(open(ipath, encoding="utf-8-sig"))
        written = {old[f]["entry"] for f in targets}
        rb = {"files_match_entries": all(idx2["functions"][old[f]["entry"]]["sha256"] == sha(old[f]["path"]) for f in targets),
              "entry_ranges_are_project": all([[int(r["start"], 16), int(r["end"], 16)] for r in idx2["functions"][old[f]["entry"]]["body"]["ranges"]] == new[f]["ranges"] for f in targets),
              "other_entries_equal": all(e == before_entries[k] for k, e in enumerate(idx2["functions"]) if k not in written) and len(idx2["functions"]) == len(before_entries)}
        if fixture:
            after = {os.path.relpath(os.path.join(dp, fn), root): sha(os.path.join(dp, fn)) for dp, _, fns in os.walk(root) for fn in fns}
            mine = {os.path.relpath(old[f]["path"], root) for f in targets} | {os.path.relpath(p, root) for _, p, _, _ in plan_w} | {"decompile-index.json", os.path.relpath(ibak, root)}
            rb["other_files_equal"] = all(after.get(k) == v for k, v in decomp_before.items() if k not in mine) and set(after) - set(decomp_before) <= mine
        if a.test_hook == "touch-project": open(os.path.join(proj_dir, "touched_by_test_hook.txt"), "w").write("x")   # DR8b, fixture only
        hash_after = tree_hash(proj_dir)
        res["index"] = {"sha256_before": sha_b(idx_raw), "sha256_after": sha(ipath), "entries_before": len(before_entries), "entries_after": len(idx2["functions"]),
                        "backup": ibak, "other_entries_equal": rb["other_entries_equal"]}
        res["read_back"] = rb; res["project_unchanged"] = hash_before == hash_after
        for f, bpath, bname, text in plan_w:
            res["functions"].append({"address": hx(f), "body_ranges": [[hx(lo), hx(hi)] for lo, hi in new[f]["ranges"]], "index_ranges_before": old[f]["index_ranges"],
                                     "old_sha256": old[f]["sha256"], "new_sha256": sha(old[f]["path"]), "backup": bname,
                                     "literal_counts": {"old_file": len(old[f]["literals"]), "string_index": len(listed[hx(f)]), "new_text": len(new[f]["literals"])},
                                     "literals_equal": {"old_file_vs_string_index": True, "new_text_vs_old_file": True},
                                     "refresh_reasons": parts[f], "body_range_changed": kind == "body", "flow_metadata_changed": kind == "flow",
                                     "index_ranges_updated": sorted([int(lo, 16), int(hi, 16)] for lo, hi in old[f]["index_ranges"]) != sorted(new[f]["ranges"]),
                                     "text_unchanged": old[f]["text"].replace("\r\n", "\n").split(MARK, 1)[-1].lstrip("\n") == new[f]["c"].replace("\r\n", "\n").lstrip("\n")})
        if not res["project_unchanged"] or not all(rb.values()):
            res["verdict"] = "FAILURE after the write: " + ("the project changed; " if not res["project_unchanged"] else "") + \
                             ", ".join(k for k, v in rb.items() if not v); rc = 1
        else:
            res["verdict"] = "written and verified"; rc = 0
    except Done:
        rc = res.pop("_rc")
    except AfterWrite as e:
        res["verdict"] = f"FAILURE after the write: {e}"; rc = 1
    except Refused as e:
        res["verdict"] = str(e); rc = 2
    except Stop as e:
        res["verdict"] = str(e); rc = 3 if rc == 0 else rc
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(res, open(out_path, "x", encoding="utf-8"), indent=1)
    print(res["verdict"]); print("result:", out_path)
    sys.exit(rc)


if __name__ == "__main__":
    main()
