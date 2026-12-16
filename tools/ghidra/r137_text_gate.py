"""READ_ONLY: the gate on the refreshed decompiled texts of the Rev 1.37 correction round (cases TG1-TG5 of
tools/ghidra/bar_expected.json, table of HISTORY.md line 1146 (xi); TG1', TG3', TG5', TG7, TG8 of the table of HISTORY.md line 1151
(viii), TG3 superseded by TG3'; the rulings on r95 and r98, `C:\\TSW_Analysis\\SOP\\Rev1.37_reviewer_r95_r98_repaired_bodies_rulings_20261117.txt`,
and on r99, `C:\\TSW_Analysis\\SOP\\Rev1.37_reviewer_r99_flow_correction_functions_rulings_20261117.txt`). Opens no project, writes only
its record.

  mode refresh:  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_text_gate.py refresh
                     --pair <COMMIT log> <its SHA-256> <refresh result> <its SHA-256> [--pair ...] [--flow-scope <scope file> <SHA-256>]
  mode freeze:   tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_text_gate.py freeze --pair ... [--pair ...] --flow-scope <file> <SHA-256>
                     --function-list <file> <SHA-256> --fl-compare <result of R4b> <SHA-256> --freshness <merged result of TF8> <SHA-256>
                     --list-pair <disposition file> <SHA-256> <list result> <SHA-256> --repair <disposition file> <SHA-256> <repair result> <SHA-256>
                     --attempts <table> <SHA-256> --population <result> <SHA-256> --characterization <merge> <SHA-256>
                     --rulings <R1> <SHA-256> <R2> <SHA-256> <R3> <SHA-256> <R4> <SHA-256>          (TG4', TG12-TG19)
  fixture only:  --project-dir <fixture project folder> --decomp-root <folder> --strings-index <file> --ledger-dir <folder>
  both:          [--out-dir <folder, default C:\\TSW_Analysis\\Ledger>]

TG1 / TG1' the pairs: every file has the SHA-256 given (else refused); a log given in two pairs -> refused; each log is a saved
    COMMIT log of its kind as decompile_repaired.check_log (DR1) holds it; each result is a decompile_repaired result of that log,
    `fixture_project` null on the game (the fixture project on a fixture), verdict `written and verified`, `project_unchanged`
    true, every key of `read_back` true, both keys of `literals_equal` true for every function (else STOP). The Ledger scan:
    every file of the Ledger folder whose name ends in `_COMMIT.json` must be the log of one pair, unless the stamp in its name is
    not later than 20261115T213046Z, or its `run_mode` is READ_ONLY, or it is of another project (on the game: `fixture_project`
    present and not null; on a fixture: not the fixture project); a file lacking `run_mode`, `saved` or `fixture_project` is held
    like any other; a name without a stamp or a file that is not JSON -> STOP.
TG2 every function of every result, the files as they stand: one index entry; the file's SHA-256 is the result's `new_sha256`
    and the entry's; the entry's ranges are the result's `body_ranges`; the file's first line is the refresh tool's; the backup
    exists with `old_sha256`; the string index lists exactly the file's literal set. Two results for one function: ordered by
    `utc`, chained by their hashes; only the latest is held to the files (every backup is held).
TG7 (both modes) the flow completeness, by the gate's own code (not by a function of the refresh tool): for each flow pair,
    `flag_clear`, `entries_and_bodies_equal` and `other_flags_equal` true in both check blocks of the log; the log's reset and
    left-unchanged sites together the plan's sites, each once; C = the distinct callers of the reset sites by the plan, F = the
    plan's `proof.function`. C and F of all flow pairs, with their reasons, are exactly the scope file's `flow_refresh`; each flow
    result's functions are exactly its C and F; in mode freeze every scope address is a function of a flow result (a freeze with
    no flow pair stops) and none differs in the comparison.
TG8 the scope file (`--flow-scope`, artifact r137_r99_scope): another SHA-256 -> refused; required in mode freeze, required in mode
    refresh when a pair is of the flow kind, refused in mode refresh when none is. No result names an address of `not_applicable`;
    each such address is, by a flow log and its plan, the caller of a site left unchanged and of no reset site; in mode freeze it
    does not differ in the comparison and the merged result holds its row under `targeted_refresh_not_applicable` (TF11).
TG3' (freeze) the body completeness: the comparison (step9_fl_compare, no stop, its `new` the given function list) names as
    differing exactly the functions of the body pairs' results; a body result names exactly its log's function; every refreshed
    function's entry ranges are the function list's body.
TG4 (freeze) the merged result of r137_text_freshness.py: verdict `complete`, `controls_all_equal` true with every refreshed
    function an equal control, its index and string-index hashes the files' now, its `project_content_hash` the tree_hash
    (commit_noreturn_fix.py) of the project folder now; `disposition_required` empty and `counts.other` zero -> `freeze may be
    written`; else STOP `disposition required` with both counts. No argument turns a STOP into a pass.
TG5 / TG5' the record Ledger\\r137_text_gate_<mode>_<UTC>.json (never overwritten; written for a refusal and a STOP too): the mode,
    the script's SHA-256, the pairs, per function the address, kind, backup, prior and new hash, ranges, the four record keys
    formed by the gate (a result's own key must equal it; a flow result must hold all four), `supersession` (with
    `entry_names_log`: the index entry's `limitations` names the log by file and full SHA-256, else STOP) and `controls` (the
    five lines of the ruling on r95 / r99, line 91-105); `completeness` (body, flow); `flow_scope`; `not_refreshed`; `store`
    (index, string index, store_files_sha256: the SHA-256 of the sorted lines "<path from the decomp root, with /> <SHA-256>" of
    every file under `functions`, LF-joined with a final LF); in mode freeze the function list, the comparison and the merged
    result with its counts and gap counts; the verdict. No pseudocode, no literal, no name.
TG10 (mode refresh; HISTORY.md line 1168 (x)) --list-pair <disposition file> <SHA-256> <list result> <SHA-256>: the result is a write of the kind list
    of this list, `written and verified`, `project_unchanged` true, every key of `read_back` true, its rehearsal present beside it with
    the SHA-256 it names; its functions exactly part A (read from the list by the gate's own code); TG2 for every function (the
    file held to the result's `new_file_sha256`); the sets file of the SHA-256 the result names, the four set SHA-256 and both
    relations formed again from it by the gate's own code equal the result's, its new index set the set of the file as it stands;
    the entry names the list and the first ruling file by name and full SHA-256 (`entry_names_list`); the four record keys of
    LR7; `controls` with the fifth key `literal_sets_recorded_old_and_new`. --repair <disposition file> <SHA-256> <repair result>
    <SHA-256>: `repaired and verified` of this list, its targets exactly part C, every target's file of the result's and the entry's
    SHA-256 and the string index listing exactly its set; the record's `repair` holds the count of targets and `held`. Of the module
    decompile_repaired the gate uses check_log, Refused and literals alone (TG7s).
TG4' (freeze; HISTORY.md line 1203 (ix), the ruling on r107-r109, R4 = `C:\\TSW_Analysis\\SOP\\Rev1.37_reviewer_step7_return_r107_r108_r109_rulings_20261118.txt`;
    supersedes TG4 in its last rule) required beside the arguments above: one --list-pair and a --repair of the same disposition file
    (as in mode refresh), --attempts, --population, --characterization and --rulings; one missing, or another SHA-256 -> refused.
    TG4 holds up to and with the three hashes, the functions of the list pair among the controls that must be present and equal;
    the repair is held as TG10 holds it; TG3' holds the entry ranges of every refreshed function, those of the list pair too. The
    rule on the list and the class `other` is replaced: TG12-TG18 all hold -> `freeze may be written`, exit 0; else STOP naming the
    case. Each case sets one of the eight requirement keys of R4 113-133 (REQ; TG18 sets the key of R4 129 with TG17, opus-derived).
TG12 the four ruling files pinned; the disposition file names R1 and R2 and the marking names R3 by those SHA-256; lines 15, 51 and
    107 of R4 hold `r107: (a)`, `r108: (b)` and `r109: (a)`. TG13 the merged result's list is exactly part B and part D; every row
    of B in its rows file has `literal_change` comments_only. TG14 the table (complete, of the disposition file, with the merged
    result's three hashes) and its row of part D: completed, both interruption keys false, the table's configuration hash, body,
    literals and code literals equal, three equal counts, class `identifier_only` (else STOP, back to Fable); the store holds the
    entry written, its file and exactly its set; the merged row `not_decompiled`; the final row of R4 143-153, no key `status`.
TG15 every address of part E: one row with the status of R4 167, not completed, `string_items` none; no written entry, no file,
    no string-index item; the outcome word by rule (MEMORY_LIMIT_EXCEEDED: that word with the wrapper's flag and not the host's;
    DECOMPILER_DID_NOT_COMPLETE: no word, started, not completed, neither flag); any other row -> STOP. TG16 the marking the table
    names: every row marked and `final_freeze_disposition` false, none of its files a result the table was formed from; the record
    holds the count, the marking and `historical only`, no status of those runs. TG17 the population (complete, no unexpected
    transition, of the given merged result, table and disposition file; `other` = its third metadata count + its class) and the
    characterization (complete, of that population, the three hashes of now, the class's number, 0 changed, 0 not decompiled,
    primary kinds that add up); every row of the class has `code_literals_equal` true. TG18 the script hashes of the measurement's
    artifacts are those of r137_text_freshness.py and r137_text_population.py as they stand. TG19 the record's
    `freeze.text_disposition`: requirements, rulings, r108_disposition, part_b, final_rows (D, then E in the list's order),
    host_interrupted_rows, stale_text_metadata, substantive_drift, invalid_configuration_attempts and inputs; on a STOP the
    requirement that failed is false. No pseudocode, no literal, no message text and no name.
Exit codes: 0 pass; 2 refused; 3 STOP."""
import os, re, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import sop_gates as S
import decompile_repaired as DR
from commit_noreturn_fix import tree_hash

ARTIFACT = "r137_text_gate"
ROUND_STAMP = "20261115T213046Z"                      # the snapshot taken before the round (TG1)
STAMP = re.compile(r"_(\d{8}T\d{6}Z)_COMMIT\.json$")
REFRESH_HEAD = "// tools/ghidra/decompile_repaired.py"
MERGE_ARTIFACT = "r137_text_freshness_merge"
SCOPE_ARTIFACT = "r137_r99_scope"
R_BODY, R_RESET, R_FLAG = "body ranges changed by the body repair", "call-site flow override reset", "non-returning flow flag cleared"
REC_KEYS = ("refresh_reasons", "body_range_changed", "flow_metadata_changed", "index_ranges_updated")
CONTROL_KEYS = ("post_commit_text_from_project", "index_entry_matches_text_hash", "index_ranges_match_final_function_list",
                "prior_file_retained_with_supersession_link", "literal_set_equals_prior_or_stop")
NA_KEYS = ("targeted_refresh", "reason", "full_store_freshness_measurement")
sha_b = lambda b: hashlib.sha256(b).hexdigest()
sha = lambda p: sha_b(open(p, "rb").read())
norm = lambda p: os.path.normcase(os.path.abspath(p))
ints = lambda rs: sorted([int(lo, 16), int(hi, 16)] for lo, hi in rs)
hx = lambda v: f"{v:#x}"


class Refused(Exception): pass          # exit 2
class Stop(Exception): pass             # exit 3


def store_files_sha256(root):
    lines = []
    for dp, _, fns in os.walk(os.path.join(root, "functions")):
        for fn in fns:
            p = os.path.join(dp, fn); lines.append(f"{os.path.relpath(p, root).replace(os.sep, '/')} {sha(p)}")
    return sha_b(("\n".join(sorted(lines)) + "\n").encode("utf-8"))


def store_hashes(root, sidx_path):
    """the three hashes of TG5, formed again by the freeze writer (FR12) and the hold check (FR13)"""
    return {"index_sha256": sha(os.path.join(root, "decompile-index.json")), "strings_index_sha256": sha(sidx_path),
            "store_files_sha256": store_files_sha256(root)}


def pin(path, want, what):
    if not os.path.isfile(path): raise Refused(f"refused: the {what} {os.path.basename(path)} is missing (TG1)")
    if sha(path) != str(want).lower(): raise Refused(f"refused: the {what} {os.path.basename(path)} does not have the SHA-256 given (TG1)")


def check_pairs(pairs, fixture_project):
    """TG1 without the scan: -> list of pair dicts (log, kind, plan, result)"""
    for lp, ls, rp, rs in pairs:
        pin(lp, ls, "log"); pin(rp, rs, "result")
    logs = [norm(lp) for lp, _, _, _ in pairs]; lshas = [ls.lower() for _, ls, _, _ in pairs]
    if len(set(logs)) != len(logs) or len(set(lshas)) != len(lshas): raise Refused("refused: a log is given in two pairs (TG1)")
    out = []
    for lp, ls, rp, rs in pairs:
        try: lg, kind, plan, log_sha = DR.check_log(lp, ls, fixture_project)
        except DR.Refused as e: raise Stop(f"STOP: the log {os.path.basename(lp)} is not a saved COMMIT log of its kind ({e}) (TG1)")
        r = json.load(open(rp, encoding="utf-8")); n = os.path.basename(rp)
        if r.get("artifact") != "decompile_repaired": raise Stop(f"STOP: {n} is not a decompile_repaired result (TG1)")
        if str(r.get("log_sha256", "")).lower() != log_sha: raise Stop(f"STOP: {n} is the result of another log (TG1)")
        fp = r.get("fixture_project")
        if fixture_project is None:
            if fp is not None: raise Stop(f"STOP: {n} is a result on a fixture project (TG1)")
        elif fp is None or norm(fp) != norm(fixture_project): raise Stop(f"STOP: {n} is not a result on the fixture project (TG1)")
        if r.get("verdict") != "written and verified": raise Stop(f"STOP: {n} has another verdict (TG1)")
        if r.get("project_unchanged") is not True: raise Stop(f"STOP: {n}: project_unchanged is not true (TG1)")
        rb = r.get("read_back") or {}
        if not rb or not all(v is True for v in rb.values()): raise Stop(f"STOP: {n}: a key of read_back is not true (TG1)")
        fs = r.get("functions") or []
        if not fs: raise Stop(f"STOP: {n} names no function (TG1)")
        for f in fs:
            le = f.get("literals_equal") or {}
            if not (le.get("old_file_vs_string_index") is True and le.get("new_text_vs_old_file") is True):
                raise Stop(f"STOP: {n}: a key of literals_equal of {f.get('address')} is not true (TG1)")
        out.append({"log": lp, "log_sha256": log_sha, "kind": kind, "lg": lg, "plan": plan, "result": rp, "result_sha256": sha(rp), "r": r})
    return out


def scan_ledger(ledger_dir, pair_logs, fixture_project):
    """TG1', the Ledger scan -> {"required": [...], "passed_over": n}"""
    want = {norm(p) for p in pair_logs}; req, over = [], 0
    for fn in sorted(os.listdir(ledger_dir)):
        if not fn.endswith("_COMMIT.json"): continue
        m = STAMP.search(fn)
        if not m: raise Stop(f"STOP: the COMMIT log {fn} has no time stamp in its name (TG1')")
        if m.group(1) <= ROUND_STAMP: over += 1; continue
        p = os.path.join(ledger_dir, fn)
        try: d = json.load(open(p, encoding="utf-8"))
        except (ValueError, UnicodeDecodeError): raise Stop(f"STOP: the COMMIT log {fn} cannot be read as JSON (TG1')")
        if not isinstance(d, dict): raise Stop(f"STOP: the COMMIT log {fn} is not a JSON object (TG1')")
        if d.get("run_mode") == "READ_ONLY": over += 1; continue
        fp = d.get("fixture_project")
        own = fp is None if fixture_project is None else (fp is not None and norm(fp) == norm(fixture_project))
        if not own: over += 1; continue
        if norm(p) not in want: raise Stop(f"STOP: the COMMIT log {fn} of the round is the log of no pair (TG1')")
        req.append(fn)
    return {"required": req, "passed_over": over}


def check_store(pairs, root, sidx_path):
    """TG2 -> (latest result per function, the index)"""
    idx = json.load(open(os.path.join(root, "decompile-index.json"), encoding="utf-8-sig"))["functions"]
    sidx = json.load(open(sidx_path, encoding="utf-8"))["strings"]
    by_fn = {}
    for p in pairs:
        for f in p["r"]["functions"]:
            by_fn.setdefault(f["address"], []).append((p["r"].get("utc"), p, f))
    latest = {}
    for ad, hist in sorted(by_fn.items()):
        utcs = [u for u, _, _ in hist]
        if None in utcs or len(set(utcs)) != len(utcs): raise Stop(f"STOP: the results for {ad} cannot be ordered by their utc (TG2)")
        hist.sort(key=lambda t: t[0])
        for (_, _, a), (_, _, b) in zip(hist, hist[1:]):
            if b["old_sha256"] != a["new_sha256"]: raise Stop(f"STOP: two results for {ad} do not chain (TG2)")
        for _, _, f in hist:
            bp = os.path.join(root, "functions_before_refresh", f["backup"])
            if not os.path.isfile(bp): raise Stop(f"STOP: the backup of {ad} is missing (TG2)")
            if sha(bp) != f["old_sha256"]: raise Stop(f"STOP: the backup of {ad} does not have the result's old_sha256 (TG2)")
        _, p, f = hist[-1]; latest[ad] = (p, f)
        ents = [e for e in idx if e.get("address") == ad]
        if len(ents) != 1: raise Stop(f"STOP: the index holds {len(ents)} entries for {ad} (TG2)")
        e = ents[0]; fp = os.path.join(root, "functions", f"{ad}.c")
        if not os.path.isfile(fp): raise Stop(f"STOP: the file of {ad} is missing (TG2)")
        fs = sha(fp)
        if fs != f["new_sha256"]: raise Stop(f"STOP: the file of {ad} is not the result's new_sha256 (TG2)")
        if e.get("sha256") != fs: raise Stop(f"STOP: the index entry of {ad} names another text (TG2)")
        er = sorted([int(r["start"], 16), int(r["end"], 16)] for r in (e.get("body") or {}).get("ranges", []))
        if er != ints(f["body_ranges"]): raise Stop(f"STOP: the index entry's ranges of {ad} are not the result's (TG2)")
        text = open(fp, encoding="utf-8", errors="replace").read()
        if text.split("\n", 1)[0].rstrip("\r") != REFRESH_HEAD: raise Stop(f"STOP: the file of {ad} is not one the refresh tool wrote (TG2)")
        listed = {lit for lit, ads in sidx.items() if ad in ads}
        if DR.literals(text) != listed: raise Stop(f"STOP: the string index does not list the literal set of the file of {ad} (TG2)")
    return latest, idx


def flow_sets(lg, plan, name):
    """TG7, the gate's own reading of one flow log and its plan -> (C, F, left callers with their site counts)"""
    for blk in ("checks_inside_checkpoint", "reopen_verification"):
        b = lg.get(blk) or {}
        for k in ("flag_clear", "entries_and_bodies_equal", "other_flags_equal"):
            if b.get(k) is not True: raise Stop(f"STOP: {k} is not true in the {blk} of the log {name} (TG7)")
    sites = {}
    for s in plan.get("call_sites") or []:
        sites[int(s["call"], 16)] = s
    reset = [int(x, 16) for x in lg.get("reset_sites") or []]; left = [int(x, 16) for x in lg.get("left_unchanged_sites") or []]
    if sorted(reset + left) != sorted(sites) or len(reset + left) != len(set(reset + left)):
        raise Stop(f"STOP: the reset and left-unchanged sites of the log {name} together are not its plan's sites, each once (TG7)")
    C = set()
    for x in reset:
        c = sites[x].get("caller")
        if not c: raise Stop(f"STOP: a reset site of the log {name} has no caller in its plan (TG7)")
        C.add(int(c, 16))
    L = {}
    for x in left:
        c = sites[x].get("caller")
        if c: L[int(c, 16)] = L.get(int(c, 16), 0) + 1
    return C, int(plan["proof"]["function"], 16), L


def flow_parts(pairs, mode):
    """TG7, first part: the gate's own sets of every flow pair -> (reasons per address, left callers with site counts, reset callers)"""
    fps = [p for p in pairs if p["kind"] == "flow"]
    if mode == "freeze" and not fps: raise Stop("STOP: a freeze with no flow pair (TG7)")
    parts, left, resets = {}, {}, set()
    for p in fps:
        C, F, L = flow_sets(p["lg"], p["plan"], os.path.basename(p["log"]))
        mine = {}
        for c in C: mine.setdefault(c, []).append(R_RESET)
        mine.setdefault(F, []).append(R_FLAG)
        for k, v in mine.items(): parts[k] = sorted(set(parts.get(k, []) + v))
        for k, v in L.items(): left[k] = left.get(k, 0) + v
        resets |= C
        p["parts"] = mine
    return parts, left, resets


def check_flow(pairs, scope, mode, cmp, parts):
    """TG7, second part -> the record's completeness.flow"""
    fps = [p for p in pairs if p["kind"] == "flow"]
    for p in fps:
        got = {int(f["address"], 16) for f in p["r"]["functions"]}
        if got != set(p["parts"]):
            raise Stop(f"STOP: the functions of the result {os.path.basename(p['result'])} are not the callers of its reset sites and its plan's proof.function "
                       f"({len(set(p['parts']) - got)} missing, {len(got - set(p['parts']))} more) (TG7)")
    if scope is None:
        return {"held": None, "note": "no flow pair in mode refresh; no scope file"}
    sc = {int(r["address"], 16): sorted(r["reasons"]) for r in scope["flow_refresh"]}
    if set(sc) != set(parts):
        raise Stop(f"STOP: the scope file's flow_refresh is not the addresses the logs change ({len(set(parts) - set(sc))} not in the scope, "
                   f"{len(set(sc) - set(parts))} not changed by a log) (TG7)")
    for k in sc:
        if sc[k] != sorted(parts[k]): raise Stop(f"STOP: the scope reasons of {hx(k)} are not its part in the correction (TG7)")
    refreshed = {int(f["address"], 16) for p in fps for f in p["r"]["functions"]}
    if mode == "freeze":
        if not set(sc) <= refreshed: raise Stop("STOP: an address of the scope is the function of no flow result (TG7)")
        if {int(x, 16) for x in cmp["added_ranges"]} & set(sc): raise Stop("STOP: an address of the scope differs in the comparison (TG7)")
    return {"changed_by_logs": [hx(k) for k in sorted(parts)], "scope": [hx(k) for k in sorted(sc)], "refreshed": [hx(k) for k in sorted(refreshed)], "held": True}


def check_scope(pairs, scope, left, resets, mode, cmp, merged):
    """TG8 -> the record's not_refreshed"""
    named = {int(f["address"], 16) for p in pairs for f in p["r"]["functions"]}
    rows = []
    for r in scope["not_applicable"]:
        a = int(r["address"], 16)
        if a not in left or a in resets: raise Stop(f"STOP: {r['address']} is not, by a flow log and its plan, the caller of a site left unchanged and of no reset site (TG8)")
        if a in named: raise Stop(f"STOP: a result names {r['address']}, which the scope file marks as not applicable (TG8)")
        row = {"address": hx(a), **{k: r[k] for k in NA_KEYS}, "sites_left_unchanged": left[a], "on_bar_list": "held by the freeze writer (FR14)"}
        if mode == "freeze":
            if a in {int(x, 16) for x in cmp["added_ranges"]}: raise Stop(f"STOP: {r['address']} differs in the comparison (TG8)")
            ms = [x for x in merged.get("targeted_refresh_not_applicable") or [] if int(x.get("address", "0x0"), 16) == a]
            if len(ms) != 1 or not isinstance(ms[0].get("row"), dict): raise Stop(f"STOP: the merged result holds no row for {r['address']} (TG8)")
            row["row"] = {k: ms[0]["row"].get(k) for k in ("class", "body_equal", "literals_equal", "literal_change")}
        rows.append(row)
    return rows


def check_body(pairs, idx, fl_path, cmp, allp=None):
    """TG3' (freeze) -> the record's completeness.body; the ranges of every refreshed function, those of the list pair too (TG4')"""
    if cmp.get("artifact") != "step9_fl_compare" or cmp.get("stop") is not None or "added_ranges" not in cmp:
        raise Stop("STOP: the comparison is not a step9_fl_compare result without a stop (TG3')")
    if str((cmp.get("new") or {}).get("sha256", "")).lower() != sha(fl_path): raise Stop("STOP: the comparison is not of the given function list (TG3')")
    body_fns = set()
    for p in pairs:
        if p["kind"] != "body": continue
        fs = {f["address"] for f in p["r"]["functions"]}
        if fs != {hx(int(p["lg"]["function"], 16))}: raise Stop(f"STOP: the body result {os.path.basename(p['result'])} does not name exactly its log's function (TG3')")
        body_fns |= fs
    differ = set(cmp["added_ranges"])
    if differ != body_fns:
        raise Stop(f"STOP: the functions that differ in the comparison are not the functions of the body pairs "
                   f"({len(differ - body_fns)} without a pair, {len(body_fns - differ)} not differing) (TG3')")
    fl = {x["entry"]: x for x in json.load(open(fl_path, encoding="utf-8"))["functions"]}
    ent = {e.get("address"): e for e in idx}
    for p in (allp if allp is not None else pairs):
        for f in p["r"]["functions"]:
            ad = f["address"]
            if ad not in fl: raise Stop(f"STOP: {ad} is not in the function list (TG3')")
            er = sorted([int(r["start"], 16), int(r["end"], 16)] for r in (ent[ad].get("body") or {}).get("ranges", []))
            if er != ints(fl[ad].get("body") or []): raise Stop(f"STOP: the index entry's ranges of {ad} are not the function list's body (TG3')")
    return {"differing": sorted(differ), "body_pair_functions": sorted(body_fns), "held": True}


def function_rows(pairs, latest, idx, mode):
    """TG5': per function of every result -> rows; a result's own record key against the gate's value; the supersession link"""
    ent = {e.get("address"): e for e in idx}
    rows = []
    for p in pairs:
        for f in p["r"]["functions"]:
            ad = int(f["address"], 16)
            if p["kind"] == "body": want = {"refresh_reasons": [R_BODY], "body_range_changed": True, "flow_metadata_changed": False}
            elif p["kind"] == "list": want = {"refresh_reasons": [R_LIST], "body_range_changed": False, "flow_metadata_changed": False}      # TG10, the keys of LR7
            else: want = {"refresh_reasons": sorted(p["parts"][ad]), "body_range_changed": False, "flow_metadata_changed": True}
            if p["kind"] == "list" and not all(k in f for k in REC_KEYS): raise Stop(f"STOP: the list result's function {f['address']} lacks a record key (TG10)")
            want["index_ranges_updated"] = ints(f.get("index_ranges_before") or []) != ints(f["body_ranges"])
            if p["kind"] == "flow" and not all(k in f for k in REC_KEYS): raise Stop(f"STOP: the flow result's function {f['address']} lacks a record key (TG5')")
            for k in REC_KEYS:
                if k in f and (sorted(f[k]) if k == "refresh_reasons" else f[k]) != want[k]:
                    raise Stop(f"STOP: the result's {k} of {f['address']} is not the gate's value (TG5')")
            is_latest = latest.get(f["address"], (None, None))[1] is f
            lname, lsha = os.path.basename(p["log"]), p["log_sha256"]
            if is_latest:
                lim = " ".join(str(x) for x in (ent[f["address"]].get("limitations") or []))
                if p["kind"] == "list":
                    r0 = ((p["list"].get("rulings") or [{}])[0]) or {}
                    if not all(str(x) in lim for x in (lname, lsha, "kind list", r0.get("file"), r0.get("sha256"))):
                        raise Stop(f"STOP: the index entry of {f['address']} does not name its list and the first ruling file, each by name and full SHA-256 (TG10)")
                if not (lname in lim and lsha in lim): raise Stop(f"STOP: the index entry of {f['address']} does not name its log by file and SHA-256 (TG5')")
            if p["kind"] == "list":
                sup = {"kept_file": f["backup"], "prior_sha256": f["old_sha256"], "list": {"file": lname, "sha256": lsha}, "new_sha256": f["new_sha256"],
                       "entry_names_list": True if is_latest else "not the latest refresh of the function"}
            else:
                sup = {"kept_file": f["backup"], "prior_sha256": f["old_sha256"], "log": {"file": lname, "sha256": lsha}, "new_sha256": f["new_sha256"],
                       "entry_names_log": True if is_latest else "not the latest refresh of the function"}
            ctl = {"post_commit_text_from_project": "at the refresh; at the freeze by TG4" if mode == "refresh" else None,
                   "index_entry_matches_text_hash": True if is_latest else "superseded by a later refresh of the function",
                   "index_ranges_match_final_function_list": "not checked in mode refresh" if mode == "refresh" else True,
                   "prior_file_retained_with_supersession_link": True}
            if p["kind"] == "list": ctl["literal_sets_recorded_old_and_new"] = True        # TG10: the fifth line, the literal line replaced (c66)
            else: ctl["literal_set_equals_prior_or_stop"] = True
            rows.append({"address": f["address"], "kind": p["kind"], "log": lname, "backup": f["backup"], "prior_sha256": f["old_sha256"],
                         "new_sha256": f["new_sha256"], "ranges": f["body_ranges"], **want, "supersession": sup, "controls": ctl})
    return rows


# ---- TG10 (HISTORY.md line 1168 (x)): the list pair of the refresh of part A and the repair of part C, mode refresh -------------
LIST_ARTIFACT = "r137_r100_disposition"
R_LIST = "string-literal set differs in the code (r100 A)"
LIST_CONTROL_KEYS = CONTROL_KEYS[:4] + ("literal_sets_recorded_old_and_new",)


def set_sha_of(items):
    """the SHA-256 of a set, of its sorted items joined by line feeds (formed by the gate's own code)"""
    return sha_b("\n".join(sorted(items)).encode("utf-8"))


def relation_of(old, new):
    """the relation of cast (c67), formed by the gate's own code"""
    old, new = set(old), set(new)
    added, removed = len(new - old), len(old - new)
    word = "UNCHANGED" if not added and not removed else "ADDED" if not removed else "REMOVED" if not added else "REPLACED"
    return {"relation": word, "added": added, "removed": removed, "same_count": len(old) == len(new)}


def pin10(path, want, what):
    if not os.path.isfile(path) or sha(path) != str(want).lower(): raise Refused(f"refused: the {what} {os.path.basename(path)} is missing or does not have the SHA-256 given (TG10)")


def part_of_list(d, part):
    """the addresses of one part of the disposition file, read by the gate's own code"""
    return [hx(int(x["address"], 16)) for x in ((d.get("parts") or {}).get(part) or {}).get("addresses", [])]


def check_list_pair(lp, ls, rp, rs, fixture_project, root):
    """TG10: the list result of the refresh of part A -> a pair dict as check_pairs gives (kind list)"""
    pin10(lp, ls, "disposition file"); pin10(rp, rs, "list result")
    d = json.load(open(lp, encoding="utf-8")); r = json.load(open(rp, encoding="utf-8")); n = os.path.basename(rp)
    if d.get("artifact") != LIST_ARTIFACT: raise Stop(f"STOP: {os.path.basename(lp)} is not a disposition file (TG10)")
    if r.get("artifact") != "decompile_repaired" or r.get("kind") != "list" or r.get("mode") != "write": raise Stop(f"STOP: {n} is not a write of the kind list (TG10)")
    if (r.get("list") or {}).get("sha256") != str(ls).lower(): raise Stop(f"STOP: {n} is the result of another list (TG10)")
    fp = r.get("fixture_project")
    if fixture_project is None:
        if fp is not None: raise Stop(f"STOP: {n} is a result on a fixture project (TG10)")
    elif fp is None or norm(fp) != norm(fixture_project): raise Stop(f"STOP: {n} is not a result on the fixture project (TG10)")
    if r.get("verdict") != "written and verified": raise Stop(f"STOP: {n} has another verdict (TG10)")
    if r.get("project_unchanged") is not True: raise Stop(f"STOP: {n}: project_unchanged is not true (TG10)")
    rb = r.get("read_back") or {}
    if not rb or not all(v is True for v in rb.values()): raise Stop(f"STOP: {n}: a key of read_back is not true (TG10)")
    rh = r.get("rehearsal") or {}; rhp = os.path.join(os.path.dirname(rp), os.path.basename(str(rh.get("file"))))
    if not rh.get("file") or not os.path.isfile(rhp) or sha(rhp) != str(rh.get("sha256")).lower(): raise Stop(f"STOP: the rehearsal of {n} is not present with the SHA-256 it names (TG10)")
    A = part_of_list(d, "A"); fns = [f.get("address") for f in r.get("functions") or []]
    if sorted(fns) != sorted(A) or len(fns) != len(set(fns)):
        raise Stop(f"STOP: the functions of {n} are not part A ({len(set(A) - set(fns))} missing, {len(set(fns) - set(A))} more) (TG10)")
    sf = r.get("sets_file") or {}; sp = str(sf.get("file") or "")
    if not os.path.isfile(sp) or sha(sp) != str(sf.get("sha256")).lower(): raise Stop(f"STOP: the sets file of {n} does not have the SHA-256 it names (TG10)")
    sd = json.load(open(sp, encoding="utf-8")).get("functions") or {}
    view = []
    for f in r["functions"]:
        s = sd.get(f["address"])
        if not isinstance(s, dict): raise Stop(f"STOP: the sets file holds no sets for {f['address']} (TG10)")
        four = {k: set_sha_of(s.get(k) or []) for k in ("stored", "new", "string_index_old", "string_index_new")}
        if four != f.get("set_sha256"): raise Stop(f"STOP: the set SHA-256 of {f['address']} in the result are not the sets file's (TG10)")
        if relation_of(s.get("stored") or [], s.get("new") or []) != f.get("relation") or relation_of(s.get("stored_code") or [], s.get("new_code") or []) != f.get("code_set_relation"):
            raise Stop(f"STOP: a relation of {f['address']} in the result is not the sets file's (TG10)")
        text = open(os.path.join(root, "functions", f"{f['address']}.c"), encoding="utf-8", errors="replace").read() if os.path.isfile(os.path.join(root, "functions", f"{f['address']}.c")) else ""
        if set(s.get("string_index_new") or []) != DR.literals(text): raise Stop(f"STOP: the new index set of {f['address']} is not the set of its file as it stands (TG10)")
        view.append(dict(f, new_sha256=f.get("new_file_sha256")))         # TG2 holds the file to `new_sha256`; the list kind names it new_file_sha256
    return {"log": lp, "log_sha256": str(ls).lower(), "kind": "list", "list": d, "result": rp, "result_sha256": sha(rp), "r": dict(r, functions=view),
            "sets_file": {"file": os.path.basename(sp), "sha256": sha(sp)}}


def check_repair(lp, ls, rp, rs, root, sidx_path, idx):
    """TG10: the repair of part C -> the record's `repair`"""
    pin10(lp, ls, "disposition file"); pin10(rp, rs, "repair result")
    d = json.load(open(lp, encoding="utf-8")); r = json.load(open(rp, encoding="utf-8")); n = os.path.basename(rp)
    if d.get("artifact") != LIST_ARTIFACT: raise Stop(f"STOP: {os.path.basename(lp)} is not a disposition file (TG10)")
    if r.get("artifact") != "r137_string_index_repair" or r.get("verdict") != "repaired and verified" or (r.get("list") or {}).get("sha256") != str(ls).lower():
        raise Stop(f"STOP: {n} is not a repair of this list, repaired and verified (TG10)")
    C = part_of_list(d, "C"); rows = r.get("rows") or []
    got = [x.get("address") for x in rows]
    if sorted(got) != sorted(C) or len(got) != len(set(got)): raise Stop(f"STOP: the targets of {n} are not part C (TG10)")
    sidx = json.load(open(sidx_path, encoding="utf-8"))["strings"]
    listed = {ad: set() for ad in C}
    for lit, ads in sidx.items():
        for ad in ads:
            if ad in listed: listed[ad].add(lit)
    ent = {}
    for e in idx: ent.setdefault(e.get("address"), []).append(e)
    for x in rows:
        ad = x["address"]; es = ent.get(ad, [])
        if len(es) != 1: raise Stop(f"STOP: the index holds {len(es)} entries for the target {ad} of the repair (TG10)")
        fp = os.path.join(root, *str(es[0].get("relative_path") or f"functions/{ad}.c").split("/"))
        fs = sha(fp) if os.path.isfile(fp) else None
        if fs is None or fs != x.get("file_sha256_after") or fs != es[0].get("sha256"): raise Stop(f"STOP: the stored file of {ad} is not the one of the repair and of its entry (TG10)")
        if listed[ad] != DR.literals(open(fp, encoding="utf-8", errors="replace").read()): raise Stop(f"STOP: the string index does not list exactly the file's set for {ad} (TG10)")
    return {"list": {"file": os.path.basename(lp), "sha256": str(ls).lower()}, "result": {"file": n, "sha256": sha(rp)}, "targets": len(C), "held": True}


def check_current(m, root, sidx_path, project_dir):
    """TG4' (freeze), R4 113: the merged result complete, its three hashes those of now -> the three hashes"""
    if m.get("artifact") != MERGE_ARTIFACT or m.get("verdict") != "complete": raise Stop("STOP: the merged result is not a complete merge (TG4')")
    if m.get("index_sha256") != sha(os.path.join(root, "decompile-index.json")): raise Stop("STOP: the index changed after the measurement (TG4')")
    if m.get("strings_index_sha256") != sha(sidx_path): raise Stop("STOP: the string index changed after the measurement (TG4')")
    if m.get("project_content_hash") != tree_hash(project_dir): raise Stop("STOP: the project folder changed after the measurement (TG4')")
    return {k: m[k] for k in ("index_sha256", "strings_index_sha256", "project_content_hash")}


def check_controls(allp, m):
    """TG4' (freeze), R4 115: the controls all equal, every refreshed function an equal control, those of the list pair too -> (list count, other)"""
    if m.get("controls_all_equal") is not True: raise Stop("STOP: the merged result's controls are not all equal (TG4')")
    ctl = {c.get("address"): c for c in m.get("controls") or []}
    for p in allp:
        for f in p["r"]["functions"]:
            c = ctl.get(f["address"])
            if c is None: raise Stop(f"STOP: {f['address']} is not among the merged result's controls (TG4')")
            if c.get("equal") is not True: raise Stop(f"STOP: the control {f['address']} is not equal (TG4')")
    disp = m.get("disposition_required"); other = (m.get("counts") or {}).get("other")
    if not isinstance(disp, list) or not isinstance(other, int): raise Stop("STOP: the merged result has no disposition list or no count `other` (TG4')")
    return len(disp), other


# ---- TG12-TG19 (HISTORY.md line 1203 (ix)): the disposition of R4 in mode freeze --------------------------------------------------
FRESHNESS_SCRIPT = os.path.join(GH, "r137_text_freshness.py")        # TG18
POPULATION_SCRIPT = os.path.join(GH, "r137_text_population.py")
TABLE_ARTIFACT, MARK_ARTIFACT = "r137_text_freshness_attempts", "r137_text_freshness_attempts_invalid"
POP_ARTIFACT, CHARZ_ARTIFACT = "r137_text_population", "r137_text_characterization_merge"
REQ = (("current_project_index_string_index_hashes", 113), ("refresh_index_repair_controls_equal", 115),
       ("part_b_comment_only_literal_differences_accepted_and_recorded", 117), ("part_d_conforming_attempt_completed", 119),
       ("part_e_final_status_outcome_rows", 127), ("substantive_drift_characterization_current", 129),
       ("r108_disposition_pinned_by_hash", 131), ("invalid_configuration_attempts_historical_only", 133))
R4_LINES = {15: "r107: (a)", 51: "r108: (b)", 107: "r109: (a)"}
ST_E, ST_HOST, MARK_WORD = "NO_STORED_TEXT_AND_NOT_REDECOMPILED", "HOST_INTERRUPTED_NO_ATTEMPT_RESULT", "ATTEMPT_INVALID_CONFIGURATION"
W_MEM, W_DNC = "MEMORY_LIMIT_EXCEEDED", "DECOMPILER_DID_NOT_COMPLETE"
KINDS = ("statement_count", "other", "operator_punctuation", "number", "type_cast")
na = lambda a: hx(int(str(a), 16))


def pinx(path, want, what, tag):
    if not os.path.isfile(path) or sha(path) != str(want).lower(): raise Refused(f"refused: the {what} {os.path.basename(path)} is missing or does not have the SHA-256 given ({tag})")


def held(td, key, fn, *args):
    """TG19: one requirement of R4 113-133 (REQ): fn stops -> the key false and the STOP passed on; else true unless already false"""
    if td is None: return fn(*args)
    try: v = fn(*args)
    except Stop:
        td["requirements"][key] = False; raise
    if td["requirements"][key] is not False: td["requirements"][key] = True
    return v


def rows_of(m_path, m):
    """the merged result's rows file, by the SHA-256 it names -> {address: [rows]}"""
    rf = m.get("rows_file") or {}; p = os.path.join(os.path.dirname(m_path), os.path.basename(str(rf.get("file"))))
    if not rf.get("file") or not os.path.isfile(p) or sha(p) != str(rf.get("sha256")).lower(): raise Stop("STOP: the merged result's rows file is missing or does not have the SHA-256 it names (TG13)")
    out = {}
    for ln in open(p, encoding="utf-8"):
        if ln.strip():                                                         # TG13-x, TG13-y1 - TG13-y3 (HISTORY.md line 1253)
            r = json.loads(ln); ra = str(r.get("address"))
            try: k = na(ra)
            except ValueError:
                if r.get("status") == "external" and ra.startswith("EXTERNAL:0x") and ra[11:] and all(c in "0123456789abcdefABCDEF" for c in ra[11:]): continue
                raise Stop("STOP: a row of the merged result's rows file has an address that is no hex number and is not an external row (TG13)")
            out.setdefault(k, []).append(r)
    return out


def check_part_b(disp, m, rows, R1):
    """TG13 -> the record's part_b"""
    B, D = part_of_list(disp, "B"), part_of_list(disp, "D")
    got = [na(x.get("address")) for x in m.get("disposition_required") or []]
    if sorted(got) != sorted(set(B) | set(D)) or len(got) != len(set(got)):
        raise Stop(f"STOP: the merged result's list for disposition is not exactly part B and part D ({len((set(B) | set(D)) - set(got))} missing, {len(set(got) - set(B) - set(D))} more) (TG13)")
    for ad in B:
        rs = rows.get(ad) or []
        if len(rs) != 1 or rs[0].get("literal_change") != "comments_only": raise Stop(f"STOP: the row of {ad} of part B does not have literal_change comments_only (TG13)")
    return {"count": len(B), "addresses": sorted(B), "addresses_sha256": set_sha_of(B), "disposition": "keep and report",
            "ruling": {"id": "R1", "file": R1[0], "sha256": R1[1], "lines": [51, 67]}, "accepted_and_recorded": True}


def check_part_d(disp, t, disp_sha, m, rows, root, sidx_path, idx):
    """TG14: the table and its row of part D -> the final row of R4 143-153"""
    if t.get("artifact") != TABLE_ARTIFACT or t.get("verdict") != "complete": raise Stop("STOP: the table is not a complete table of the attempts (TG14)")
    if str((t.get("list") or {}).get("sha256")).lower() != disp_sha: raise Stop("STOP: the table is not of the disposition file (TG14)")
    pins = t.get("pins") or {}
    for k, mk in (("index_sha256", "index_sha256"), ("index_sha256_after", "index_sha256"), ("strings_index_sha256", "strings_index_sha256"),
                  ("strings_index_sha256_after", "strings_index_sha256"), ("project_content_hash_before", "project_content_hash"), ("project_content_hash_after", "project_content_hash")):
        if pins.get(k) != m.get(mk): raise Stop(f"STOP: the table's {k} is not the merged result's (TG14)")
    D = part_of_list(disp, "D")
    if len(D) != 1: raise Stop("STOP: part D does not hold one address (TG14)")
    ad = D[0]; rs = [r for r in t.get("rows") or [] if r.get("part") == "D"]
    if len(rs) != 1 or na(rs[0].get("address")) != ad: raise Stop(f"STOP: the table holds no single row of part D for {ad} (TG14)")
    r = rs[0]; at = r.get("attempt") or {}
    if at.get("completed") is not True or at.get("decompiler_completed") is not True: raise Stop(f"STOP: the attempt of {ad} did not complete; the ruling gives no word for it, back to Fable (TG14)")
    if at.get("host_interruption") is not False or at.get("memory_wrapper_interruption") is not False: raise Stop(f"STOP: an interruption key of the attempt of {ad} is not false (TG14)")
    if not t.get("configuration_sha256") or at.get("configuration_sha256") != t.get("configuration_sha256"): raise Stop(f"STOP: the attempt of {ad} is not of the table's configuration (TG14)")
    for k in ("body_equal", "literals_equal", "code_literals_equal"):
        if r.get(k) is not True: raise Stop(f"STOP: {k} of the row of {ad} is not true (TG14)")
    lc = r.get("literal_counts") or {}; vals = [lc.get(k) for k in ("stored", "string_index", "new")]
    if not all(isinstance(v, int) for v in vals) or len(set(vals)) != 1: raise Stop(f"STOP: the three literal counts of {ad} are not equal (TG14)")
    if r.get("class") != "identifier_only": raise Stop(f"STOP: the completed attempt of {ad} is of a class other than identifier_only; the ruling gives no word for it, back to Fable (TG14)")
    es = [e for e in idx if e.get("address") == ad]
    if len(es) != 1 or es[0].get("status") != "written": raise Stop(f"STOP: the store holds no single written entry for {ad} (TG14)")
    fp = os.path.join(root, *str(es[0].get("relative_path") or f"functions/{ad}.c").split("/"))
    if not os.path.isfile(fp) or sha(fp) != es[0].get("sha256"): raise Stop(f"STOP: the stored file of {ad} does not have its entry's SHA-256 (TG14)")
    sidx = json.load(open(sidx_path, encoding="utf-8"))["strings"]
    listed = {lit for lit, ads in sidx.items() if ad in ads}
    if listed != DR.literals(open(fp, encoding="utf-8", errors="replace").read()) or len(listed) != vals[0]:
        raise Stop(f"STOP: the string index does not list exactly the file's set of {ad} in the row's number (TG14)")
    mr = rows.get(ad) or []
    if len(mr) != 1 or mr[0].get("class") != "not_decompiled": raise Stop(f"STOP: the merged result's row of {ad} does not have the class not_decompiled (TG14)")
    return {"function_entry": ad, "part": "D", "attempt_outcome": "CONFORMING_REDECOMPILE_COMPLETED",
            "measurement_60s_result": "NOT_FORMED_WITHIN_MEASUREMENT_DEADLINE", "text_drift_class": "IDENTIFIERS_ONLY",
            "body_ranges_equal": True, "literal_set_equal": True, "string_items": "retained",
            "evidence": {"seconds": at.get("seconds"), "peak_memory_bytes": at.get("peak_memory_bytes"), "memory_limit_bytes": at.get("memory_limit_bytes"),
                         "literal_counts": {k: lc.get(k) for k in ("stored", "string_index", "new")}, "configuration_sha256": at.get("configuration_sha256")}}


def check_part_e(disp, t, root, sidx_path, idx):
    """TG15 -> the final rows of part E in the list's order"""
    E = part_of_list(disp, "E"); trs = {}
    for r in t.get("rows") or []:
        if r.get("part") == "E": trs.setdefault(na(r.get("address")), []).append(r)
    if set(trs) - set(E): raise Stop("STOP: the table holds a row of part E for an address that is not in part E (TG15)")
    sidx = json.load(open(sidx_path, encoding="utf-8"))["strings"]
    out = []
    for ad in E:
        rs = trs.get(ad) or []
        if len(rs) != 1: raise Stop(f"STOP: {ad} of part E has {len(rs)} rows in the table (TG15)")
        r = rs[0]; at = r.get("attempt") or {}
        if r.get("status") != ST_E: raise Stop(f"STOP: the row of {ad} does not have the status of R4 167 (TG15)")
        if at.get("completed") is not False: raise Stop(f"STOP: the attempt of {ad} of part E completed (TG15)")
        if r.get("string_items") != "none": raise Stop(f"STOP: the row of {ad} does not have string_items none (TG15)")
        es = [e for e in idx if e.get("address") == ad]
        if any(e.get("status") == "written" for e in es): raise Stop(f"STOP: the store holds a written entry for {ad} of part E (TG15)")
        if os.path.exists(os.path.join(root, "functions", f"{ad}.c")) or any(e.get("relative_path") and os.path.exists(os.path.join(root, *str(e["relative_path"]).split("/"))) for e in es):
            raise Stop(f"STOP: a stored file stands for {ad} of part E (TG15)")
        if any(ad in ads for ads in sidx.values()): raise Stop(f"STOP: the string index lists an item for {ad} of part E (TG15)")
        host, mem = at.get("host_interruption"), at.get("memory_wrapper_interruption")
        row = {"function_entry": ad, "part": "E", "status": ST_E}
        if r.get("attempt_outcome") == W_MEM and mem is True and host is False:
            row.update(attempt_outcome=W_MEM, string_items="none", retry_permitted=False, configured_memory_limit_bytes=at.get("memory_limit_bytes"),
                       observed_peak_memory_bytes=at.get("peak_memory_bytes"), elapsed_seconds=at.get("seconds"), deadline_reached=at.get("deadline_reached"),
                       host_interrupted=host)
        elif r.get("attempt_outcome") is None and at.get("decompiler_started") is True and at.get("decompiler_completed") is False and host is False and mem is False:
            row.update(attempt_outcome=W_DNC, string_items="none", retry_permitted=False,
                       evidence={"seconds": at.get("seconds"), "peak_memory_bytes": at.get("peak_memory_bytes"), "deadline_reached": at.get("deadline_reached"),
                                 "message_present": at.get("message_present"), "message_sha256": at.get("message_sha256"), "message_bytes": at.get("message_bytes")})
        else: raise Stop(f"STOP: the row of {ad} is of no outcome word of the ruling (TG15)")
        out.append(row)
    return out


def check_marking(t, t_path):
    """TG16 -> (the marking, the record's invalid_configuration_attempts)"""
    iv = t.get("invalid_configuration_runs") or {}; p = os.path.join(os.path.dirname(t_path), os.path.basename(str(iv.get("file"))))
    if not iv.get("file") or not os.path.isfile(p) or sha(p) != str(iv.get("sha256")).lower(): raise Stop("STOP: the marking the table names is missing or does not have its SHA-256 (TG16)")
    mk = json.load(open(p, encoding="utf-8")); rows = mk.get("rows") or []
    if mk.get("artifact") != MARK_ARTIFACT or not rows: raise Stop("STOP: the file the table names is not a marking with rows (TG16)")
    for r in rows:
        if r.get("attempt_status") != MARK_WORD or r.get("final_freeze_disposition") is not False: raise Stop("STOP: a row of the marking is not marked with final_freeze_disposition false (TG16)")
    used_f = {str(x.get("file")) for x in t.get("attempts") or []}; used_s = {str(x.get("sha256")).lower() for x in t.get("attempts") or []}
    if any(str(r.get("file")) in used_f or str(r.get("sha256")).lower() in used_s for r in rows): raise Stop("STOP: the table was formed from a result the marking marks (TG16)")
    return mk, {"count": len(rows), "marking": {"file": os.path.basename(p), "sha256": sha(p)}, "role": "historical only"}


def check_rulings(R, disp, mk):
    """TG12 -> (rulings, r108_disposition); R = [(name, path, SHA-256)] of R1-R4, pinned before"""
    s = {n: h for n, _, h in R}
    named = {str(x.get("sha256")).lower() for x in disp.get("rulings") or []}
    if not {s["R1"], s["R2"]} <= named: raise Stop("STOP: the disposition file does not name R1 and R2 by their SHA-256 (TG12)")
    if str((mk.get("ruling") or {}).get("sha256")).lower() != s["R3"]: raise Stop("STOP: the marking does not name R3 by its SHA-256 (TG12)")
    lines = open(R[3][1], encoding="utf-8", errors="replace").read().split("\n")
    for n, want in R4_LINES.items():
        if len(lines) < n or want not in lines[n - 1]: raise Stop(f"STOP: line {n} of R4 does not hold `{want}` (TG12)")
    return ([{"id": n, "file": os.path.basename(p), "sha256": h} for n, p, h in R],
            {"option": "(b)", "file": os.path.basename(R[3][1]), "sha256": s["R4"], "line": 51})


def check_class(pop, pop_sha, ch, m, m_sha, t_sha, disp_sha, rows, now):
    """TG17 -> (stale_text_metadata, substantive_drift)"""
    if pop.get("artifact") != POP_ARTIFACT or pop.get("verdict") != "complete": raise Stop("STOP: the population is not a complete population (TG17)")
    if (pop.get("transitions") or {}).get("unexpected") != 0 or pop.get("unexpected"): raise Stop("STOP: the population holds an unexpected transition (TG17)")
    inp = pop.get("inputs") or {}
    for k, want, what in (("second", m_sha, "merged result"), ("attempts", t_sha, "table"), ("list", disp_sha, "disposition file")):
        if str((inp.get(k) or {}).get("sha256")).lower() != want: raise Stop(f"STOP: the population is not of the given {what} (TG17)")
    sm = pop.get("stale_text_metadata") or {}; cls = pop.get("substantive_class") or {}
    co, io, oic, n = sm.get("comment_only"), sm.get("identifier_only"), sm.get("other_comment_and_identifier"), cls.get("count")
    addrs = [na(x) for x in cls.get("addresses") or []]
    if not all(isinstance(v, int) for v in (co, io, oic, n)) or len(addrs) != n or len(set(addrs)) != n: raise Stop("STOP: the population's counts are not whole or its class is not its count (TG17)")
    if pop.get("stale_text_metadata_total") != co + io + oic: raise Stop("STOP: the population's metadata total is not the sum of its three counts (TG17)")
    if (m.get("counts") or {}).get("other") != oic + n: raise Stop("STOP: the merged result's count other is not the population's third metadata count and its class together (TG17)")
    if ch.get("artifact") != CHARZ_ARTIFACT or ch.get("verdict") != "complete": raise Stop("STOP: the characterization is not a complete merge (TG17)")
    cp = ch.get("pins") or {}
    if str((cp.get("population") or {}).get("sha256")).lower() != pop_sha: raise Stop("STOP: the characterization is not of the given population (TG17)")
    for k, nk in (("index_sha256", "index_sha256"), ("index_sha256_after", "index_sha256"), ("strings_index_sha256", "strings_index_sha256"),
                  ("strings_index_sha256_after", "strings_index_sha256"), ("project_content_hash_before", "project_content_hash"), ("project_content_hash_after", "project_content_hash")):
        if cp.get(k) != now[nk]: raise Stop(f"STOP: the characterization's {k} is not that of now (TG17)")
    if ch.get("population") != n or (cp.get("population") or {}).get("count") != n: raise Stop("STOP: the characterization's population is not the class's number (TG17)")
    if ch.get("class_changed") != 0 or ch.get("not_decompiled") != 0: raise Stop("STOP: the characterization has a changed class or a function not decompiled (TG17)")
    pk = ch.get("primary_kinds") or {}
    if set(pk) != set(KINDS) or not all(isinstance(pk[k], int) for k in KINDS) or sum(pk[k] for k in KINDS) != n: raise Stop("STOP: the characterization's primary kinds do not add up to the class (TG17)")
    for ad in addrs:
        rs = rows.get(ad) or []
        if len(rs) != 1 or rs[0].get("code_literals_equal") is not True: raise Stop(f"STOP: the row of {ad} of the class does not have code_literals_equal true (TG17)")
    stale = {"comments_only": co, "identifiers_only": io, "comments_and_identifiers_only": oic, "total": co + io + oic}
    drift = {"count": n, "primary_kinds": {k: pk[k] for k in KINDS}, "functions_per_kind": ch.get("functions_per_kind"), "not_aligned": ch.get("not_aligned"),
             "code_literal_sets_equal": True, "refreshed": False, "stored_text_class": "SUBSTANTIVE_DRIFT"}
    return stale, drift


def check_scripts(m, t, mk, ch, pop):
    """TG18: the measurement's artifacts by the scripts as they stand"""
    fs, ps = sha(FRESHNESS_SCRIPT), sha(POPULATION_SCRIPT)
    for what, d in (("merged result", m), ("table", t), ("marking", mk), ("characterization", ch)):
        if d.get("script_sha256") != fs: raise Stop(f"STOP: the {what} is not of r137_text_freshness.py as it stands (TG18)")
    if pop.get("script_sha256") != ps: raise Stop("STOP: the population is not of r137_text_population.py as it stands (TG18)")


def gate(argv=None, utc=None):
    ap = argparse.ArgumentParser(); ap.add_argument("mode", choices=("refresh", "freeze"))
    ap.add_argument("--pair", nargs=4, action="append", required=True, metavar=("LOG", "LOG_SHA256", "RESULT", "RESULT_SHA256"))
    ap.add_argument("--flow-scope", nargs=2)
    ap.add_argument("--list-pair", nargs=4, action="append", metavar=("LIST", "LIST_SHA256", "RESULT", "RESULT_SHA256"))      # TG10
    ap.add_argument("--repair", nargs=4, metavar=("LIST", "LIST_SHA256", "RESULT", "RESULT_SHA256"))                           # TG10
    ap.add_argument("--function-list", nargs=2); ap.add_argument("--fl-compare", nargs=2); ap.add_argument("--freshness", nargs=2)
    ap.add_argument("--attempts", nargs=2); ap.add_argument("--population", nargs=2); ap.add_argument("--characterization", nargs=2)       # TG4'
    ap.add_argument("--rulings", nargs=8, metavar=("R1", "R1_SHA256", "R2", "R2_SHA256", "R3", "R3_SHA256", "R4", "R4_SHA256"))         # TG12
    ap.add_argument("--project-dir"); ap.add_argument("--decomp-root"); ap.add_argument("--strings-index"); ap.add_argument("--ledger-dir")
    ap.add_argument("--out-dir", default=S.LEDGER)
    a = ap.parse_args(argv)
    utc = utc or datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = os.path.join(a.out_dir, f"{ARTIFACT}_{a.mode}_{utc}.json")
    if os.path.exists(out_path):
        print(f"refused: the record {os.path.basename(out_path)} exists (TG5)"); return 2, None
    fixture = a.project_dir is not None
    rec = {"artifact": ARTIFACT, "mode": a.mode, "utc": utc, "script_sha256": sha(os.path.abspath(__file__)),
           "fixture_project": os.path.abspath(a.project_dir) if fixture else None, "pairs": [], "list_pairs": [], "repair": None, "functions": [], "scan": None, "store": None,
           "flow_scope": None, "not_refreshed": [], "completeness": {"body": "not checked in mode refresh" if a.mode == "refresh" else None, "flow": None},
           "freeze": None, "verdict": None, "reason": None}
    rc = 0
    try:
        if fixture and not (a.decomp_root and a.strings_index and a.ledger_dir): raise Refused("refused: a fixture run needs --decomp-root, --strings-index and --ledger-dir")
        if not fixture and (a.decomp_root or a.strings_index or a.ledger_dir): raise Refused("refused: --decomp-root / --strings-index / --ledger-dir only with --project-dir")
        fz = (a.function_list, a.fl_compare, a.freshness)
        if a.mode == "freeze" and not all(fz): raise Refused("refused: mode freeze needs --function-list, --fl-compare and --freshness")
        if a.mode == "refresh" and any(fz): raise Refused("refused: --function-list / --fl-compare / --freshness only in mode freeze")
        if a.mode == "freeze" and not a.flow_scope: raise Refused("refused: mode freeze needs --flow-scope (TG8)")
        fz2 = (a.attempts, a.population, a.characterization, a.rulings)
        if a.mode == "freeze" and not (a.list_pair and a.repair and all(fz2)):
            raise Refused("refused: mode freeze needs --list-pair, --repair, --attempts, --population, --characterization and --rulings (TG4')")
        if a.mode == "refresh" and any(fz2): raise Refused("refused: --attempts / --population / --characterization / --rulings only in mode freeze (TG4')")
        if a.mode == "freeze" and (len(a.list_pair) != 1 or a.list_pair[0][1].lower() != a.repair[1].lower()):
            raise Refused("refused: mode freeze takes one --list-pair and a --repair of the same disposition file (TG4')")
        root = a.decomp_root or S.P("decomp_raw"); sidx = a.strings_index or S.P("strings_index.json")
        ledger = a.ledger_dir or S.LEDGER; proj = a.project_dir or S.LIVE
        td = None
        if a.mode == "freeze":
            pin(a.function_list[0], a.function_list[1], "function list"); pin(a.fl_compare[0], a.fl_compare[1], "comparison")
            pin(a.freshness[0], a.freshness[1], "merged result")
            pinx(a.attempts[0], a.attempts[1], "table", "TG14"); pinx(a.population[0], a.population[1], "population", "TG17")
            pinx(a.characterization[0], a.characterization[1], "characterization", "TG17")
            R = [(f"R{i + 1}", a.rulings[2 * i], a.rulings[2 * i + 1].lower()) for i in range(4)]
            for n_, p_, s_ in R: pinx(p_, s_, f"ruling file {n_}", "TG12")
            td = {"requirements": {k: None for k, _ in REQ}, "requirement_lines": {k: ln for k, ln in REQ}, "rulings": None, "r108_disposition": None,
                  "part_b": None, "final_rows": None, "host_interrupted_rows": None, "host_interrupted_statement": None, "stale_text_metadata": None,
                  "substantive_drift": None, "invalid_configuration_attempts": None, "inputs": None}
            rec["freeze"] = {"text_disposition": td}
        scope = None
        if a.flow_scope:
            if not os.path.isfile(a.flow_scope[0]) or sha(a.flow_scope[0]) != a.flow_scope[1].lower(): raise Refused("refused: the scope file does not have the SHA-256 given (TG8)")
            scope = json.load(open(a.flow_scope[0], encoding="utf-8"))
            if scope.get("artifact") != SCOPE_ARTIFACT: raise Refused("refused: the scope file is not an r137_r99_scope file (TG8)")
            rec["flow_scope"] = {"file": os.path.basename(a.flow_scope[0]), "sha256": sha(a.flow_scope[0])}
        pairs = check_pairs([tuple(x) for x in a.pair], a.project_dir)
        has_flow = any(p["kind"] == "flow" for p in pairs)
        if a.mode == "refresh" and has_flow and scope is None: raise Refused("refused: a flow pair in mode refresh needs --flow-scope (TG8)")
        if a.mode == "refresh" and not has_flow and scope is not None: raise Refused("refused: --flow-scope with body pairs alone in mode refresh (TG8)")
        rec["pairs"] = [{"log": {"file": os.path.basename(p["log"]), "sha256": p["log_sha256"]}, "kind": p["kind"],
                         "result": {"file": os.path.basename(p["result"]), "sha256": p["result_sha256"]}} for p in pairs]
        lpairs = [check_list_pair(*x, a.project_dir, root) for x in (a.list_pair or [])]                                          # TG10
        allp = pairs + lpairs
        rec["list_pairs"] = [{"list": {"file": os.path.basename(p["log"]), "sha256": p["log_sha256"]}, "kind": "list",
                              "result": {"file": os.path.basename(p["result"]), "sha256": p["result_sha256"]}, "sets_file": p["sets_file"]} for p in lpairs]
        rec["scan"] = scan_ledger(ledger, [p["log"] for p in pairs], a.project_dir)
        cmp = m = None
        if a.mode == "freeze":
            cmp = json.load(open(a.fl_compare[0], encoding="utf-8")); m = json.load(open(a.freshness[0], encoding="utf-8"))
            if not isinstance(cmp.get("added_ranges"), dict): raise Stop("STOP: the comparison has no added_ranges (TG3')")
        parts, left, resets = flow_parts(pairs, a.mode)                                   # TG7: the gate's own sets
        if scope is not None: rec["not_refreshed"] = check_scope(allp, scope, left, resets, a.mode, cmp, m)       # TG8
        rec["completeness"]["flow"] = check_flow(pairs, scope, a.mode, cmp, parts)       # TG7
        latest, idx = check_store(allp, root, sidx)                                        # TG2
        if a.repair: rec["repair"] = held(td, REQ[1][0], check_repair, *a.repair, root, sidx, idx)                    # TG10; TG4' in mode freeze
        if a.mode == "freeze": rec["completeness"]["body"] = check_body(pairs, idx, a.function_list[0], cmp, allp)   # TG3' (TG4': the list pair too)
        rec["functions"] = function_rows(allp, latest, idx, a.mode)                       # TG5', TG10
        verdict = "refresh held"
        if a.mode == "freeze":
            rec["freeze"].update({"function_list": {"file": os.path.basename(a.function_list[0]), "file_sha256": sha(a.function_list[0])},
                                  "fl_compare": {"file": os.path.basename(a.fl_compare[0]), "sha256": sha(a.fl_compare[0]), "differing": sorted(cmp["added_ranges"])},
                                  "freshness": {"file": os.path.basename(a.freshness[0]), "sha256": sha(a.freshness[0]), "counts": m.get("counts"), "gap": m.get("gap")}})
            nm = lambda p: {"file": os.path.basename(p), "sha256": sha(p)}
            td["inputs"] = {"merged_result": nm(a.freshness[0]), "table": nm(a.attempts[0]), "marking": None, "population": nm(a.population[0]),
                            "characterization": nm(a.characterization[0]), "disposition_file": nm(a.list_pair[0][0]), "list_result": nm(a.list_pair[0][2]),
                            "repair_result": nm(a.repair[2])}
            m_sha, t_sha, disp_sha = sha(a.freshness[0]), sha(a.attempts[0]), sha(a.list_pair[0][0])
            disp = json.load(open(a.list_pair[0][0], encoding="utf-8")); t = json.load(open(a.attempts[0], encoding="utf-8"))
            pop = json.load(open(a.population[0], encoding="utf-8")); ch = json.load(open(a.characterization[0], encoding="utf-8"))
            now = held(td, REQ[0][0], check_current, m, root, sidx, proj)                                       # TG4', R4 113
            nd, other = held(td, REQ[1][0], check_controls, allp, m)                                            # TG4', R4 115
            for r in rec["functions"]: r["controls"]["post_commit_text_from_project"] = True
            rec["freeze"]["disposition_required_count"] = nd; rec["freeze"]["other_count"] = other
            rows = held(td, REQ[2][0], rows_of, a.freshness[0], m)
            td["part_b"] = held(td, REQ[2][0], check_part_b, disp, m, rows, (os.path.basename(R[0][1]), R[0][2]))   # TG13, R4 117
            d_row = held(td, REQ[3][0], check_part_d, disp, t, disp_sha, m, rows, root, sidx, idx)              # TG14, R4 119-125
            e_rows = held(td, REQ[4][0], check_part_e, disp, t, root, sidx, idx)                                # TG15, R4 127
            td["final_rows"] = [d_row] + e_rows
            td["host_interrupted_rows"] = []; td["host_interrupted_statement"] = f"no row has the status {ST_HOST}"
            mk, td["invalid_configuration_attempts"] = held(td, REQ[7][0], check_marking, t, a.attempts[0])     # TG16, R4 133
            td["inputs"]["marking"] = td["invalid_configuration_attempts"]["marking"]
            td["rulings"], td["r108_disposition"] = held(td, REQ[6][0], check_rulings, R, disp, mk)              # TG12, R4 131
            td["stale_text_metadata"], td["substantive_drift"] = held(td, REQ[5][0], check_class, pop, sha(a.population[0]), ch, m, m_sha, t_sha, disp_sha, rows, now)   # TG17, R4 129
            held(td, REQ[5][0], check_scripts, m, t, mk, ch, pop)                                              # TG18 (the key of R4 129)
            if not all(v is True for v in td["requirements"].values()): raise Stop("STOP: a requirement of R4 113-133 is not true (TG4')")
            verdict = "freeze may be written"
        rec["store"] = store_hashes(root, sidx)
        rec["verdict"] = verdict
    except Refused as e:
        rec["verdict"] = "refused"; rec["reason"] = str(e); rc = 2
    except Stop as e:
        rec["verdict"] = "disposition required" if str(e).startswith("disposition required") else "STOP"; rec["reason"] = str(e); rc = 3
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(rec, open(out_path, "x", encoding="utf-8"), indent=1)
    print(f"{rec['verdict']}" + (f": {rec['reason']}" if rec["reason"] else "")); print("record:", out_path, sha(out_path)[:8])
    return rc, out_path


if __name__ == "__main__":
    sys.exit(gate()[0])
