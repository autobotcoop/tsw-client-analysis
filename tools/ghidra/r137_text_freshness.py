# @runtime PyGhidra (the shard); the merge needs no Ghidra
"""READ_ONLY: the full-store freshness measurement of the decompiled-text store before the freeze (the ruling on r98 (b),
`C:\\TSW_Analysis\\SOP\\Rev1.37_reviewer_r95_r98_repaired_bodies_rulings_20261117.txt` lines 119-153; casts (c51)-(c55) and cases
TF1-TF10 of tools/ghidra/bar_expected.json, table of HISTORY.md line 1146 (xi)). Nothing is written under the decomp root; no
result, row or console line holds pseudocode, a literal or a name.

  a shard:   $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
             tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_text_freshness.py --shard <i> <n>
                 --refreshed <decompile_repaired result> <its SHA-256> [--refreshed ...] [--timeout 60] [--out-dir <folder>]
             fixture only: --project <folder> --project-name <name> --decomp-root <folder> --strings-index <file>
                 [--test-hook decompile-fail|touch-project]   (refused without --project; touch-project is opus-derived, as DR8b)
  the merge: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_text_freshness.py --merge <shard result> ... --gap <gap105.json> <its SHA-256>
                 --scope <tools\\ghidra\\r137_r99_scope.json> <its SHA-256> [--out-dir <folder>]

  an attempt (HISTORY.md line 1168 (x), LA1-LA4; cast (c71)): tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_text_freshness.py
                 --attempt <disposition file> <its SHA-256> --address <one address of part D or E> [--out-dir <folder>]
             one function per process, READ_ONLY, with the list's `long_deadline_seconds` (`--timeout` refused); the pins of TF1. D: the
             row as a shard forms it (form_row) with `attempt` and, if it completes, `returned_for_disposition` (literals unequal);
             if not, the status NOT_DECOMPILED_AT_FREEZE with the ruling's lines word for word. E: if it completes, the counts and the
             `evaluation` of LA3; if not, NO_STORED_TEXT_AND_NOT_REDECOMPILED with its lines. Fixture hooks besides those of a shard:
             literal and comment-literal (opus-derived; a literal in the code or in a comment alone appended to the new text).
  the table: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_text_freshness.py --attempt-merge <conforming result> ...
                 --invalid <marking result> <sha> --wrapper <memwatch result> <sha> ... [--stopped <address> memory <driver record> <sha>]
                 [--stopped <address> host <driver record> <sha> <console file or none>] ...   (LA5', supersedes LA5)
  the marking: ... --attempt-invalid <attempt result of the first round> ...   (LA9; ATTEMPT_INVALID_CONFIGURATION, cast (c77))
  the conforming attempt (HISTORY.md line 1188 (ix), LA7, LA8; casts (c78), (c79)): --attempt as above, its decompiler alone with the two
             limits of the ruling (512 MB, 500000 instructions; constants); `attempt` records the configuration and its SHA-256, start
             and end, the decompiler result's flags (deadline reached, started, completed), whether a message came with its SHA-256 and
             length (never its text), both interruption keys false; one console line "attempt call <address> <UTC> <configuration
             SHA-256>" before the call. Fixture hooks small-limit (the instruction limit 1) and deadline (the flag set as the decompiler
             would); every mode records `decompiler_limits`.
  the characterization (CH1-CH5; cast (c73)): ... --shard <i> <n> --characterize <population result> <its SHA-256> [fixture arguments]
             and --characterize-merge <shard result> ...; the population is the result's `substantive_class.addresses` (artifact
             r137_text_population, verdict complete: the interface the population script of TF14 writes); counts only.

TF11 (HISTORY.md line 1151 (viii)) the merge and the function that is not refreshed: --scope is required (another SHA-256 -> refused);
    an address of `not_applicable` among the functions of the --refreshed results -> STOP; an address of `flow_refresh` that is not
    among the controls -> `control failed`; the merged result holds `flow_scope` and `targeted_refresh_not_applicable` (per address
    the scope's three values word for word and `row`: class, function_exists, body_equal, literals_equal, literal_change); no row
    for such an address -> STOP.
TF12 (line 1151) a row of the class `other` also holds `comment_and_identifier` (with comments removed as for `comment_only`, the
    token counts equal and the rule of `identifier_only` at every place); the merge counts `other_comment_and_identifier` and
    `other_rest`, which must add up to `other`, else STOP. The class, the list and the count `other` do not change.

TF1 a shard's pins: the program's SHA-256 (the locked one on the game), the script's SHA-256, i and n, the SHA-256 of the index
    and of the string index before and after, the project's content hash (tree_hash of commit_noreturn_fix.py) before and after
    (unequal -> exit 1; so is a changed index or string index), the Ghidra version, the timeout. The decompiler is called as
    decompile_repaired.py calls it: DecompInterface with DecompileOptions(), decompileFunction(f, timeout, monitor), completed
    when decompileCompleted() and getDecompiledFunction() is not None, the text getC().
TF2 every index entry gives one row, in the index's order; the entry at position k (from 0) belongs to the shard with
    k mod n = i - 1; every row holds `function_exists`; status written -> TF3-TF6; external -> class `external`, nothing
    decompiled; failed -> class `no_stored_text`, decompiled if the function exists (`completed`, `new_literal_count`); any
    other status -> STOP. An address with two entries -> both rows carry `duplicate_entry`.
TF3 a written entry: the file (`relative_path` under the decomp root) exists, has the entry's SHA-256 and holds the pseudocode
    line; else class `store_inconsistent` (with `fault`), nothing compared.
TF4 no function at the address -> class `no_function`, nothing decompiled; else `body_equal` (the entry's ranges are the
    project's body).
TF5 a decompile that does not complete -> `not_decompiled`; else classify(): `text_equal`, `comment_only`, `identifier_only`
    or `other` (see classify; the token comparison is made on the two texts as they stand, comments included: Opus's reading,
    the literal and harder one, named in the batch record of (b4)).
TF6 S (stored file), X (string index for the address), N (new text), formed as tools/build_string_index.py forms them;
    `literals_equal` = N == S and S == X; `code_literals_equal` = S and N without comments equal; `literal_change` none,
    string_index, comments_only or code.
TF7 every function of every --refreshed result (SHA-256 given, verdict `written and verified`) lies in the index (else STOP);
    its row is a control, equal when `text_equal`, `body_equal` and `literals_equal`; the shard lists the controls it holds.
TF8 the merge: refused unless every shard 1..n is given once and all agree in every pin but i; the rows are the index's
    entries, each once; counts that must add up (else STOP); `disposition_required`; `controls_all_equal`; the gap counts on the
    present state beside the figures of the gap file (`index_entries_without_function` beside `index_body_functions_missing_now`,
    `functions_without_entry` beside `unexplained`: the two figures of HISTORY.md line 1124, "18 entries that are no function any
    more" and "123 functions without an entry"); verdict `complete`, or `control failed` (exit 3). Rows in a file beside the result.
TF9 nothing written under the decomp root (the out-dir may not lie in it); no output holds pseudocode, a literal or a name.
Exit codes: 0; 2 refused; 3 STOP; 1 a changed project or store."""
import os, re, sys, json, time, hashlib, argparse, datetime, collections
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import sop_gates as S
from commit_noreturn_fix import tree_hash

GHIDRA = os.path.join(os.environ.get("USERPROFILE", ""), "scoop", "apps", "ghidra", "current")
SHARD_ARTIFACT, MERGE_ARTIFACT = "r137_text_freshness_shard", "r137_text_freshness_merge"
MARK = "// pseudocode: provider-specific; not original source"
LIT = re.compile(r'"((?:[^"\\\n]|\\.){1,400})"')                    # tools/build_string_index.py line 10
W = set("auto break case char const continue default do double else enum extern float for goto if int long register return short signed "
        "sizeof static struct switch typedef union unsigned void volatile while bool true false byte word dword qword uchar ushort uint ulong "
        "longlong ulonglong wchar_t code float10 undefined undefined1 undefined2 undefined4 undefined8".split())
CLASSES = ("external", "no_stored_text", "store_inconsistent", "no_function", "not_decompiled", "text_equal", "comment_only", "identifier_only", "other")
CHANGES = ("none", "string_index", "comments_only", "code")
PINS = ("artifact", "script_sha256", "n", "program_sha256", "index_sha256", "strings_index_sha256", "index_sha256_after", "strings_index_sha256_after",
        "project_content_hash_before", "project_content_hash_after", "ghidra_version", "timeout", "refreshed", "entries_total", "fixture_project", "test_hook")
sha_b = lambda b: hashlib.sha256(b).hexdigest()
sha = lambda p: sha_b(open(p, "rb").read())
hx = lambda v: f"{v:#x}"


class Refused(Exception): pass          # exit 2
class Stop(Exception): pass             # exit 3


# ---- the text, pure functions (TF5, TF6) -------------------------------------------------------------------------------
def _scan(t):
    """-> list of (kind, text): kind in str, chr, cmt, ws, code (one character at a time for code)"""
    out, i, n = [], 0, len(t)
    while i < n:
        c = t[i]
        if c in "\"'":
            j = i + 1
            while j < n and t[j] != c and t[j] != "\n":
                j += 2 if t[j] == "\\" else 1
            j = min(j + 1, n); out.append(("str" if c == '"' else "chr", t[i:j])); i = j
        elif t.startswith("/*", i):
            j = t.find("*/", i + 2); j = n if j < 0 else j + 2; out.append(("cmt", t[i:j])); i = j
        elif t.startswith("//", i):
            j = t.find("\n", i); j = n if j < 0 else j; out.append(("cmt", t[i:j])); i = j
        elif c.isspace():
            j = i
            while j < n and t[j].isspace(): j += 1
            out.append(("ws", t[i:j])); i = j
        else:
            out.append(("code", c)); i += 1
    return out


def without_comments(t, collapse=True):
    """comments removed outside string and character literals; with collapse, every run of white space outside literals one blank"""
    parts = []
    for k, s in _scan(t):
        if k == "cmt": parts.append(" " if collapse else "")
        elif k == "ws" and collapse: parts.append(" ")
        else: parts.append(s)
    r = "".join(parts)
    return re.sub(r" {2,}", " ", r).strip() if collapse else r


TOKEN = re.compile(r'[A-Za-z_][A-Za-z0-9_]*|[0-9][A-Za-z0-9_.]*|"(?:[^"\\\n]|\\.)*"?|\'(?:[^\'\\\n]|\\.)*\'?|\S')


def tokens(t):
    return [(("id" if re.match(r"[A-Za-z_]", m) else "num" if m[0].isdigit() else "lit" if m[0] in "\"'" else "ch"), m) for m in TOKEN.findall(t)]


def prep(t):
    return t.replace("\r\n", "\n").replace("\r", "\n").lstrip("\n")


def same_but_identifiers(ta, tb):
    return len(ta) == len(tb) and all(x == y or (x[0] == "id" and y[0] == "id" and x[1] not in W and y[1] not in W) for x, y in zip(ta, tb))


def classify(stored, new):
    """TF5 on the stored pseudocode (the part after the pseudocode line) and the new text"""
    a, b = prep(stored), prep(new)
    if a == b: return "text_equal"
    if without_comments(a) == without_comments(b): return "comment_only"
    if same_but_identifiers(tokens(a), tokens(b)): return "identifier_only"
    return "other"


def comment_and_identifier(stored, new):
    """TF12: for a row of the class `other`: with comments removed as for `comment_only`, the rule of `identifier_only` holds"""
    a, b = without_comments(prep(stored)), without_comments(prep(new))
    return same_but_identifiers(tokens(a), tokens(b))


def literals(t):
    return set(LIT.findall(t))


def literal_row(stored_part, listed, new):
    """TF6 -> the row's literal fields"""
    Sx, X, N = literals(stored_part), set(listed), literals(new)
    Sc, Nc = literals(without_comments(stored_part, collapse=False)), literals(without_comments(new, collapse=False))
    eq = N == Sx and Sx == X
    ch = "none" if eq else "string_index" if Sx != X else "comments_only" if Sc == Nc else "code"
    return {"literal_counts": {"stored": len(Sx), "string_index": len(X), "new": len(N)}, "literals_equal": eq, "code_literals_equal": Sc == Nc, "literal_change": ch}


# ---- one entry's row (TF2-TF6, TF12), the shard's and the attempt's (LA1) ----------------------------------------------
def form_row(k, e, g, root, listed, decompile, dup):
    """the row of the index entry e at position k; g the function at its address or None; decompile(g) -> the new text or None.
    -> (row, the stored pseudocode part or None, the new text or None)"""
    ad = e.get("address"); st = e["status"]; part = c = None
    row = {"pos": k, "address": ad, "status": st, "function_exists": g is not None, "duplicate_entry": dup}
    if st == "external": row["class"] = "external"
    elif st == "failed":
        row["class"] = "no_stored_text"
        if g is not None:
            c = decompile(g); row["completed"] = c is not None; row["new_literal_count"] = len(literals(c)) if c is not None else None
    else:
        fp = os.path.join(root, *(e.get("relative_path") or f"functions/{ad}.c").split("/"))
        fault = None
        if not os.path.isfile(fp): fault = "file missing"
        else:
            raw = open(fp, "rb").read()
            if sha_b(raw) != e.get("sha256"): fault = "file SHA-256 is not the entry's"
            else:
                text = raw.decode("utf-8", errors="replace")
                if MARK not in text.splitlines(): fault = "no pseudocode line"
        if fault: row["class"] = "store_inconsistent"; row["fault"] = fault
        elif g is None: row["class"] = "no_function"
        else:
            body = sorted([r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in g.getBody().getAddressRanges())
            row["body_equal"] = sorted([int(r["start"], 16), int(r["end"], 16)] for r in (e.get("body") or {}).get("ranges", [])) == body
            c = decompile(g)
            if c is None: row["class"] = "not_decompiled"
            else:
                part = text.split(MARK, 1)[-1]
                row["class"] = classify(part, c)
                if row["class"] == "other": row["comment_and_identifier"] = comment_and_identifier(part, c)
                row.update(literal_row(part, listed.get(ad, set()), c))
    return row, part, c


# ---- a shard -----------------------------------------------------------------------------------------------------------
def shard(a, utc):
    fixture = a.project is not None
    res = {"artifact": SHARD_ARTIFACT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc, "i": a.shard[0], "n": a.shard[1],
           "fixture_project": os.path.abspath(a.project) if fixture else None, "test_hook": a.test_hook, "timeout": a.timeout, "verdict": None}
    tag = f"shard_{a.shard[0]}of{a.shard[1]}_{utc}"
    out_path = os.path.join(a.out_dir, f"r137_text_freshness_{tag}.json"); rows_path = os.path.join(a.out_dir, f"r137_text_freshness_{tag}.rows.jsonl")
    rc = 0
    try:
        i, n = a.shard
        if not (n >= 1 and 1 <= i <= n): raise Refused("refused: --shard needs 1 <= i <= n (TF2)")
        if a.test_hook and not fixture: raise Refused("refused: --test-hook only on a fixture project")
        if fixture and not (a.decomp_root and a.strings_index): raise Refused("refused: a fixture run needs --decomp-root and --strings-index")
        if not fixture and (a.decomp_root or a.strings_index): raise Refused("refused: --decomp-root / --strings-index only on a fixture project")
        root = os.path.abspath(a.decomp_root or S.P("decomp_raw")); sidx_path = a.strings_index or S.P("strings_index.json")
        if os.path.normcase(os.path.abspath(a.out_dir)).startswith(os.path.normcase(root) + os.sep) or os.path.normcase(os.path.abspath(a.out_dir)) == os.path.normcase(root):
            raise Refused("refused: the out-dir lies in the decomp root (TF9)")
        if os.path.exists(out_path) or os.path.exists(rows_path): raise Refused("refused: the result name exists")
        refreshed = []
        for p, h in (a.refreshed or []):
            if sha(p) != h.lower(): raise Refused(f"refused: the refresh result {os.path.basename(p)} does not have the SHA-256 given (TF7)")
            r = json.load(open(p, encoding="utf-8"))
            if r.get("artifact") != "decompile_repaired" or r.get("verdict") != "written and verified":
                raise Refused(f"refused: {os.path.basename(p)} is not a refresh result written and verified (TF7)")
            refreshed.append({"file": os.path.basename(p), "sha256": h.lower(), "functions": [f["address"] for f in r.get("functions", [])]})
        res["refreshed"] = refreshed
        ipath = os.path.join(root, "decompile-index.json")
        res["index_sha256"] = sha(ipath); res["strings_index_sha256"] = sha(sidx_path)
        idx = json.load(open(ipath, encoding="utf-8-sig"))["functions"]; res["entries_total"] = len(idx)
        listed = collections.defaultdict(set)
        for lit, ads in json.load(open(sidx_path, encoding="utf-8"))["strings"].items():
            for ad in ads: listed[ad].add(lit)
        count = collections.Counter(e.get("address") for e in idx)
        pos_of = {}
        for k, e in enumerate(idx): pos_of.setdefault(e.get("address"), []).append(k)
        want_ctl = []
        for r in refreshed:
            for ad in r["functions"]:
                if ad not in pos_of: raise Stop(f"STOP: the refreshed function {ad} is not in the index (TF7)")
                want_ctl.append(ad)
        mine = [k for k in range(len(idx)) if k % n == i - 1]
        for k in mine:
            st = idx[k].get("status")
            if st not in ("written", "external", "failed"): raise Stop(f"STOP: the index entry at position {k} has the status {str(st)[:20]!r} (TF2)")
        proj_dir = a.project or S.LIVE
        res["project_content_hash_before"] = tree_hash(proj_dir)
        import pyghidra
        pyghidra.start(install_dir=GHIDRA)
        from ghidra.base.project import GhidraProject
        from ghidra.app.decompiler import DecompInterface, DecompileOptions
        from ghidra.util.task import ConsoleTaskMonitor
        from ghidra.framework import Application
        res["ghidra_version"] = str(Application.getApplicationVersion())
        proj = GhidraProject.openProject(proj_dir, a.project_name if fixture else "TSW", True)
        rows, controls = [], []
        try:
            prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
            try:
                psha = (prog.getExecutableSHA256() or "").lower(); res["program_sha256"] = psha
                if not fixture and psha != S.LOCKED_SHA256: raise Stop("STOP: the program's SHA-256 is not the locked one (TF1)")
                af = prog.getAddressFactory(); sp = af.getDefaultAddressSpace(); fm = prog.getFunctionManager()
                def addr(ad):
                    try: return sp.getAddress(int(ad, 16)) if ad.startswith("0x") else af.getAddress(ad)
                    except Exception: return None
                def func(ad):
                    x = addr(ad); return fm.getFunctionAt(x) if x is not None else None
                opts = DecompileOptions()                                                           # LA7: a shard's limits recorded, not set
                res["decompiler_limits"] = {"max_payload_mbytes": int(opts.getMaxPayloadMBytes()), "max_instructions": int(opts.getMaxInstructions())}
                di = DecompInterface(); di.setOptions(opts); di.openProgram(prog); mon = ConsoleTaskMonitor()
                def decompile(g):
                    r = di.decompileFunction(g, a.timeout, mon)
                    ok = r is not None and r.decompileCompleted() and r.getDecompiledFunction() is not None
                    if a.test_hook == "decompile-fail": ok = False
                    return r.getDecompiledFunction().getC() if ok else None
                try:
                    for k in mine:
                        e = idx[k]; ad = e.get("address"); g = func(ad)
                        row = form_row(k, e, g, root, listed, decompile, count[ad] > 1)[0]
                        if ad in want_ctl:
                            controls.append({"address": ad, "pos": k, "equal": row.get("class") == "text_equal" and row.get("body_equal") is True and row.get("literals_equal") is True})
                        rows.append(row)
                    if i == 1:
                        have = set(count)
                        res["functions_without_entry"] = sum(1 for g in fm.getFunctions(True) if not g.isExternal() and hx(g.getEntryPoint().getOffset()) not in have)
                finally:
                    di.dispose()
            finally:
                proj.close(prog)
        finally:
            proj.close()
        if a.test_hook == "touch-project": open(os.path.join(proj_dir, "touched_by_test_hook.txt"), "w").write("x")
        res["project_content_hash_after"] = tree_hash(proj_dir)
        res["index_sha256_after"] = sha(ipath); res["strings_index_sha256_after"] = sha(sidx_path)
        os.makedirs(a.out_dir, exist_ok=True)
        with open(rows_path, "x", encoding="utf-8", newline="\n") as f:
            for row in rows: f.write(json.dumps(row, sort_keys=True) + "\n")
        res["rows_file"] = {"file": os.path.basename(rows_path), "sha256": sha(rows_path)}; res["rows"] = len(rows)
        res["controls"] = controls
        res["class_counts"] = dict(collections.Counter(r["class"] for r in rows))
        changed = [k for k, (x, y) in {"project": (res["project_content_hash_before"], res["project_content_hash_after"]),
                                       "index": (res["index_sha256"], res["index_sha256_after"]),
                                       "string index": (res["strings_index_sha256"], res["strings_index_sha256_after"])}.items() if x != y]
        if changed: res["verdict"] = "CHANGED during the run: " + ", ".join(changed); rc = 1
        else: res["verdict"] = "complete"
    except Refused as e: res["verdict"] = str(e); rc = 2
    except Stop as e: res["verdict"] = str(e); rc = 3
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(res, open(out_path, "x", encoding="utf-8"), indent=1)
    print(f"shard {a.shard[0]}/{a.shard[1]}: {res['verdict']}; rows {res.get('rows')}; classes {res.get('class_counts')}"); print("result:", out_path)
    return rc, out_path


# ---- the merge ---------------------------------------------------------------------------------------------------------
def merge(a, utc):
    out_path = os.path.join(a.out_dir, f"r137_text_freshness_merge_{utc}.json"); rows_path = os.path.join(a.out_dir, f"r137_text_freshness_merge_{utc}.rows.jsonl")
    res = {"artifact": MERGE_ARTIFACT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc, "verdict": None}
    rc = 0
    try:
        if os.path.exists(out_path) or os.path.exists(rows_path): raise Refused("refused: the result name exists")
        gp, gh = a.gap
        if sha(gp) != gh.lower(): raise Refused("refused: the gap file does not have the SHA-256 given (TF8)")
        gap = json.load(open(gp, encoding="utf-8"))
        if not a.scope: raise Refused("refused: the merge needs --scope (TF11)")
        scp, sch = a.scope
        if not os.path.isfile(scp) or sha(scp) != sch.lower(): raise Refused("refused: the scope file does not have the SHA-256 given (TF11)")
        scope = json.load(open(scp, encoding="utf-8"))
        if scope.get("artifact") != "r137_r99_scope": raise Refused("refused: the scope file is not an r137_r99_scope file (TF11)")
        sh = [(p, json.load(open(p, encoding="utf-8"))) for p in a.merge]
        for p, d in sh:
            if d.get("artifact") != SHARD_ARTIFACT or d.get("verdict") != "complete": raise Refused(f"refused: {os.path.basename(p)} is not a complete shard (TF8)")
        n = sh[0][1].get("n"); got = sorted(d.get("i") for _, d in sh)
        if got != list(range(1, n + 1)): raise Refused(f"refused: the shards given are {got}, not 1 to {n} each once (TF8)")
        for k in PINS:
            if len({json.dumps(d.get(k), sort_keys=True) for _, d in sh}) != 1: raise Refused(f"refused: the shards differ in the pin {k} (TF8)")
        ref = sh[0][1]
        rows = []
        for p, d in sh:
            rp = os.path.join(os.path.dirname(p), d["rows_file"]["file"])
            if sha(rp) != d["rows_file"]["sha256"]: raise Refused(f"refused: the rows file of {os.path.basename(p)} does not have its SHA-256 (TF8)")
            part = [json.loads(l) for l in open(rp, encoding="utf-8")]
            if len(part) != d.get("rows") or any(r["pos"] % n != d["i"] - 1 for r in part): raise Stop(f"STOP: the rows of {os.path.basename(p)} are not its shard's (TF8)")
            rows += part
        rows.sort(key=lambda r: r["pos"])
        if [r["pos"] for r in rows] != list(range(ref["entries_total"])): raise Stop("STOP: the rows are not the index's entries, each once (TF8)")
        cc = collections.Counter(r["class"] for r in rows)
        if set(cc) - set(CLASSES): raise Stop("STOP: a row has an unknown class (TF8)")
        counts = {c: cc.get(c, 0) for c in CLASSES}
        counts["entries"] = len(rows)
        counts["compared"] = sum(counts[c] for c in ("text_equal", "comment_only", "identifier_only", "other"))
        counts["stale_text_metadata"] = counts["comment_only"] + counts["identifier_only"]
        counts["body_equal_false"] = sum(1 for r in rows if r.get("body_equal") is False)
        counts["duplicate_entry_rows"] = sum(1 for r in rows if r.get("duplicate_entry"))
        lc = collections.Counter(r["literal_change"] for r in rows if "literal_change" in r)
        counts["literal_change"] = {c: lc.get(c, 0) for c in CHANGES}
        counts["other_comment_and_identifier"] = sum(1 for r in rows if r["class"] == "other" and r.get("comment_and_identifier") is True)
        counts["other_rest"] = sum(1 for r in rows if r["class"] == "other" and r.get("comment_and_identifier") is False)
        if counts["other_comment_and_identifier"] + counts["other_rest"] != counts["other"]: raise Stop("STOP: the split of the class other does not add up (TF12)")
        if counts["entries"] != sum(counts[c] for c in ("external", "no_stored_text", "store_inconsistent", "no_function", "not_decompiled")) + counts["compared"] \
                or sum(counts["literal_change"].values()) != counts["compared"] or set(lc) - set(CHANGES):
            raise Stop("STOP: the counts do not add up (TF8)")
        disp = collections.OrderedDict()
        for r in rows:
            why = []
            if r.get("literals_equal") is False: why.append("literals_equal false")
            if r["class"] == "not_decompiled": why.append("not_decompiled")
            if r["class"] == "store_inconsistent": why.append("store_inconsistent")
            if r.get("duplicate_entry"): why.append("duplicate_entry")
            if r["class"] == "no_stored_text" and (r.get("new_literal_count") or 0) > 0: why.append("no_stored_text with a literal")
            if why:
                d_ = disp.setdefault(r["address"], {"address": r["address"], "reasons": []})
                d_["reasons"] += [w for w in why if w not in d_["reasons"]]
        ctl = [c for _, d in sh for c in d.get("controls", [])]
        want = sorted(ad for r in ref["refreshed"] for ad in r["functions"])
        all_eq = sorted(c["address"] for c in ctl) == sorted(set(want)) and len(ctl) == len(set(want)) and all(c["equal"] for c in ctl)
        # TF11: the scope's addresses
        na_rows = []
        for x in scope["not_applicable"]:
            ad = hx(int(x["address"], 16))
            if ad in set(want): raise Stop(f"STOP: {ad}, which the scope file marks as not applicable, is a function of a refresh result (TF11)")
            rr = [r for r in rows if r["address"] == ad]
            if not rr: raise Stop(f"STOP: no row for {ad}, which the scope file marks as not applicable (TF11)")
            na_rows.append({"address": ad, **{k: x[k] for k in ("targeted_refresh", "reason", "full_store_freshness_measurement")},
                            "row": {k: rr[0].get(k) for k in ("class", "function_exists", "body_equal", "literals_equal", "literal_change")}})
        ctl_ads = {c["address"] for c in ctl}
        if any(hx(int(x["address"], 16)) not in ctl_ads for x in scope["flow_refresh"]): all_eq = False
        ewf = sum(1 for r in rows if r["status"] != "external" and r["function_exists"] is False)
        fwe = ref.get("functions_without_entry") if ref["i"] == 1 else [d for _, d in sh if d["i"] == 1][0].get("functions_without_entry")
        g1, g2 = gap.get("index_body_functions_missing_now"), gap.get("unexplained")
        os.makedirs(a.out_dir, exist_ok=True)
        with open(rows_path, "x", encoding="utf-8", newline="\n") as f:
            for r in rows: f.write(json.dumps(r, sort_keys=True) + "\n")
        res.update({"shards": [{"file": os.path.basename(p), "sha256": sha(p), "i": d["i"]} for p, d in sorted(sh, key=lambda t: t[1]["i"])], "n": n,
                    "index_sha256": ref["index_sha256"], "strings_index_sha256": ref["strings_index_sha256"], "project_content_hash": ref["project_content_hash_after"],
                    "program_sha256": ref["program_sha256"], "ghidra_version": ref["ghidra_version"], "timeout": ref["timeout"], "refreshed": ref["refreshed"],
                    "gap_file": {"file": os.path.basename(gp), "sha256": gh.lower()}, "counts": counts,
                    "flow_scope": {"file": os.path.basename(scp), "sha256": sha(scp)}, "targeted_refresh_not_applicable": na_rows,
                    "disposition_required": list(disp.values()), "controls": [{"address": c["address"], "equal": c["equal"]} for c in sorted(ctl, key=lambda c: c["pos"])],
                    "controls_all_equal": all_eq,
                    "gap": {"index_entries_without_function": {"now": ewf, "gap_file": g1, "equal": ewf == g1},
                            "functions_without_entry": {"now": fwe, "gap_file": g2, "equal": fwe == g2}},
                    "rows_file": {"file": os.path.basename(rows_path), "sha256": sha(rows_path)}})
        if all_eq: res["verdict"] = "complete"
        else: res["verdict"] = "control failed"; rc = 3
    except Refused as e: res["verdict"] = str(e); rc = 2
    except Stop as e: res["verdict"] = str(e); rc = 3
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(res, open(out_path, "x", encoding="utf-8"), indent=1)
    c = res.get("counts") or {}
    print(f"merge: {res['verdict']}; entries {c.get('entries')}, compared {c.get('compared')}, other {c.get('other')}, disposition {len(res.get('disposition_required') or [])}")
    print("result:", out_path)
    return rc, out_path


# ---- the attempts of parts D and E, the characterization (HISTORY.md line 1168 (x): LA1-LA5, CH1-CH5) ---------------------
ATTEMPT_ARTIFACT, ATTEMPTS_ARTIFACT = "r137_text_freshness_attempt", "r137_text_freshness_attempts"
CHAR_ARTIFACT, CHAR_MERGE_ARTIFACT = "r137_text_characterization_shard", "r137_text_characterization_merge"
POPULATION_ARTIFACT = "r137_text_population"
LIST_ARTIFACT = "r137_r100_disposition"
# the statuses word for word (Rev1.37_reviewer_r100_r101_freshness_measurement_rulings_20261117.txt lines 141-145 and 173-177) and the
# four lines of Rev1.37_reviewer_r100_r101_attachment_disposition_rulings_20261117.txt lines 91-97 (cast (c71))
D_NOT_DONE = "NOT_DECOMPILED_AT_FREEZE"; E_NOT_DONE = "NO_STORED_TEXT_AND_NOT_REDECOMPILED"
RULING_LINES_D = ["status: NOT_DECOMPILED_AT_FREEZE", "string items: none", "no new string fact may be emitted"]
RULING_LINES_E = ["status: NO_STORED_TEXT_AND_NOT_REDECOMPILED", "string items: none", "recorded as an existing fail-closed limitation"]
RULING_LINES_R2 = ["no stored refresh", "no new string-index items", "no string fact emitted", "explicit fail-closed status retained"]
ATTEMPT_PINS = ("artifact", "script_sha256", "program_sha256", "index_sha256", "strings_index_sha256", "index_sha256_after", "strings_index_sha256_after",
                "project_content_hash_before", "project_content_hash_after", "ghidra_version", "timeout", "list", "list_d_e", "list_d", "fixture_project")
# the conforming attempt (HISTORY.md line 1188 (ix), LA7-LA9, LA5'; casts (c77)-(c81)): the two limits of the ruling R3
# (Rev1.37_reviewer_r104_r105_r102_longer_deadline_attempts_rulings_20261118.txt lines 79 and 81), constants of the attempt mode alone
ATTEMPT_MAX_PAYLOAD_MBYTES, ATTEMPT_MAX_INSTRUCTIONS = 512, 500000
INVALID_ARTIFACT = "r137_text_freshness_attempts_invalid"
INVALID_WORD = "ATTEMPT_INVALID_CONFIGURATION"; HOST_WORD = "HOST_INTERRUPTED_NO_ATTEMPT_RESULT"; MEMORY_WORD = "MEMORY_LIMIT_EXCEEDED"
R3 = {"file": "Rev1.37_reviewer_r104_r105_r102_longer_deadline_attempts_rulings_20261118.txt",
      "sha256": "7776c8bb00011c111fff13cc176efa622b28315cf649451367f7d496b39e8c9b", "lines": [23, 51]}
WRAPPER_LIMIT_BYTES = 21474836480                                   # 20 GB, the plan's memory wrapper (R3 line 185)
CALL_LINE = re.compile(r"^attempt call (\S+) (\d{8}T\d{6}Z) ([0-9a-f]{64})\s*$", re.M)
CHAR_PINS = ("artifact", "script_sha256", "n", "program_sha256", "index_sha256", "strings_index_sha256", "index_sha256_after", "strings_index_sha256_after",
             "project_content_hash_before", "project_content_hash_after", "ghidra_version", "timeout", "population", "fixture_project", "test_hook", "align_token_limit")
KINDS = ("statement_count", "other", "operator_punctuation", "number", "type_cast")            # the order of the primary kind (CH3)
TYPE_WORDS = W - set("auto break case continue default do else extern for goto if register return sizeof static switch typedef while true false".split())
ALIGN_TOKEN_LIMIT = 20000                      # the two token lists together; above it a row is `not_aligned` (CH3; the value is Opus's)
PLACEHOLDER = "\x00identifier"


def evaluate_new_text(c, listed_count):
    """LA3: a completed attempt of part E -> the counts and the evaluation by the disposition logic of parts A to C"""
    n_all, n_code = len(literals(c)), len(literals(without_comments(c, collapse=False)))
    ev = "string_index" if listed_count > 0 else "code" if n_code > 0 else "comments_only" if n_all > 0 else "none"
    return {"new_literal_count": n_all, "new_code_literal_count": n_code, "string_index_count": listed_count, "evaluation": ev}


def kind_tokens(t):
    """CH3: comments removed as for comment_only, the tokens of TF5, every identifier outside W one placeholder"""
    return [("id", PLACEHOLDER) if k == "id" and m not in W else (k, m) for k, m in tokens(without_comments(prep(t)))]


def characterize(stored, new):
    """CH3 on two texts -> {"kinds": [...] in the order of KINDS, "primary": a kind or None, "not_aligned": bool}"""
    import difflib
    a, b = kind_tokens(stored), kind_tokens(new)
    if len(a) + len(b) > ALIGN_TOKEN_LIMIT: return {"kinds": ["other"], "primary": "other", "not_aligned": True}
    found = set()
    if sum(1 for _, m in a if m == ";") != sum(1 for _, m in b if m == ";"): found.add("statement_count")
    sm = difflib.SequenceMatcher(None, [m for _, m in a], [m for _, m in b], autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal": continue
        for stretch in (a[i1:i2], b[j1:j2]):
            if not stretch: continue
            words = [m for _, m in stretch]
            if any(w in TYPE_WORDS for w in words) and all(w in TYPE_WORDS or w in ("(", ")", "*") for w in words):
                found.add("type_cast"); continue
            for k, m in stretch:
                if k == "id" and m in TYPE_WORDS: found.add("type_cast")
                elif k == "num": found.add("number")
                elif k == "ch": found.add("operator_punctuation")
                else: found.add("other")
    kinds = [k for k in KINDS if k in found]
    return {"kinds": kinds, "primary": kinds[0] if kinds else None, "not_aligned": False}


def _store_and_project(a, fixture, res):
    """the store's paths and the pins before the project is opened (TF1, TF9)"""
    if a.test_hook and not fixture: raise Refused("refused: --test-hook only on a fixture project")
    if fixture and not (a.decomp_root and a.strings_index): raise Refused("refused: a fixture run needs --decomp-root and --strings-index")
    if not fixture and (a.decomp_root or a.strings_index): raise Refused("refused: --decomp-root / --strings-index only on a fixture project")
    root = os.path.abspath(a.decomp_root or S.P("decomp_raw")); sidx_path = a.strings_index or S.P("strings_index.json")
    od = os.path.normcase(os.path.abspath(a.out_dir))
    if od == os.path.normcase(root) or od.startswith(os.path.normcase(root) + os.sep): raise Refused("refused: the out-dir lies in the decomp root (TF9)")
    ipath = os.path.join(root, "decompile-index.json")
    res["index_sha256"] = sha(ipath); res["strings_index_sha256"] = sha(sidx_path)
    idx = json.load(open(ipath, encoding="utf-8-sig"))["functions"]
    listed = collections.defaultdict(set)
    for lit, ads in json.load(open(sidx_path, encoding="utf-8"))["strings"].items():
        for ad in ads: listed[ad].add(lit)
    proj_dir = a.project or S.LIVE
    res["project_content_hash_before"] = tree_hash(proj_dir)
    return root, sidx_path, ipath, idx, listed, proj_dir


def _with_program(a, fixture, res, proj_dir, timeout, body, last=None):
    """opens the project read-only, holds the program's SHA-256 (TF1) and calls body(func, decompile) with the decompiler of TF1;
    with `last` (the attempt mode alone, LA7, LA8) the two limits of the ruling are set and the decompiler result's flags of the call
    are kept in `last`; every mode records the limits its decompiler has in `res["decompiler_limits"]`"""
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.app.decompiler import DecompInterface, DecompileOptions
    from ghidra.util.task import ConsoleTaskMonitor
    from ghidra.framework import Application
    res["ghidra_version"] = str(Application.getApplicationVersion())
    proj = GhidraProject.openProject(proj_dir, a.project_name if fixture else "TSW", True)
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
        try:
            psha = (prog.getExecutableSHA256() or "").lower(); res["program_sha256"] = psha
            if not fixture and psha != S.LOCKED_SHA256: raise Stop("STOP: the program's SHA-256 is not the locked one (TF1)")
            af = prog.getAddressFactory(); sp = af.getDefaultAddressSpace(); fm = prog.getFunctionManager()
            def func(ad):
                try: x = sp.getAddress(int(ad, 16)) if ad.startswith("0x") else af.getAddress(ad)
                except Exception: return None
                return fm.getFunctionAt(x) if x is not None else None
            opts = DecompileOptions()
            if last is not None:                                                                    # LA7
                opts.setMaxPayloadMBytes(ATTEMPT_MAX_PAYLOAD_MBYTES)
                opts.setMaxInstructions(1 if a.test_hook == "small-limit" else ATTEMPT_MAX_INSTRUCTIONS)
            res["decompiler_limits"] = {"max_payload_mbytes": int(opts.getMaxPayloadMBytes()), "max_instructions": int(opts.getMaxInstructions())}
            if last is not None:
                cfg = {"deadline_seconds": timeout, **res["decompiler_limits"]}
                last.update(configuration=cfg, configuration_sha256=sha_b(json.dumps(cfg, sort_keys=True).encode("utf-8")))
            di = DecompInterface(); di.setOptions(opts); di.openProgram(prog); mon = ConsoleTaskMonitor()
            def decompile(g):
                if last is not None:                                                                # LA8: the call line
                    last["start_utc"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                    print(f"attempt call {last['address']} {last['start_utc']} {last['configuration_sha256']}", flush=True)
                r = di.decompileFunction(g, timeout, mon)
                ok = r is not None and r.decompileCompleted() and r.getDecompiledFunction() is not None
                if last is not None:                                                                # LA8: the result's own flags
                    msg = (r.getErrorMessage() if r is not None else None) or ""
                    last.update(end_utc=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
                                deadline_reached=bool(r is not None and r.isTimedOut()) or a.test_hook == "deadline",
                                decompiler_started=bool(r is not None and not r.failedToStart()),
                                decompiler_completed=bool(r is not None and r.decompileCompleted()) and a.test_hook != "deadline",
                                message_present=bool(msg), message_sha256=sha_b(msg.encode("utf-8")) if msg else None,
                                message_bytes=len(msg.encode("utf-8")) if msg else None)
                    if a.test_hook == "deadline": ok = False
                if a.test_hook == "decompile-fail": ok = False
                if not ok: return None
                c = r.getDecompiledFunction().getC()
                if a.test_hook == "literal": c += '\n  hook_literal = "added by the test hook";\n'
                if a.test_hook == "comment-literal": c += '\n/* "added by the test hook" */\n'
                return c
            try: return body(func, decompile)
            finally: di.dispose()
        finally:
            proj.close(prog)
    finally:
        proj.close()


def _pins_after(a, res, ipath, sidx_path, proj_dir):
    if a.test_hook == "touch-project": open(os.path.join(proj_dir, "touched_by_test_hook.txt"), "w").write("x")
    res["project_content_hash_after"] = tree_hash(proj_dir)
    res["index_sha256_after"] = sha(ipath); res["strings_index_sha256_after"] = sha(sidx_path)
    return [k for k, (x, y) in {"project": (res["project_content_hash_before"], res["project_content_hash_after"]),
                                "index": (res["index_sha256"], res["index_sha256_after"]),
                                "string index": (res["strings_index_sha256"], res["strings_index_sha256_after"])}.items() if x != y]


def attempt(a, utc):
    """LA1-LA4: one longer-deadline read-only attempt of one function of part D or E of a pinned disposition file"""
    fixture = a.project is not None
    res = {"artifact": ATTEMPT_ARTIFACT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc,
           "fixture_project": os.path.abspath(a.project) if fixture else None, "test_hook": a.test_hook, "verdict": None}
    tag = "".join(ch if ch.isalnum() else "_" for ch in str(a.address))
    out_path = os.path.join(a.out_dir, f"r137_text_freshness_attempt_{tag}_{utc}.json")
    rc = 0
    try:
        if a.timeout is not None: raise Refused("refused: --timeout is not taken with --attempt; the deadline is the list's long_deadline_seconds (LA1)")
        if os.path.exists(out_path): raise Refused("refused: the result name exists")
        lp, lh = a.attempt
        if not os.path.isfile(lp) or sha(lp) != lh.lower(): raise Refused("refused: the disposition file does not have the SHA-256 given (LA1)")
        d = json.load(open(lp, encoding="utf-8"))
        if d.get("artifact") != LIST_ARTIFACT: raise Refused(f"refused: the list is not an {LIST_ARTIFACT} file (LA1)")
        deadline = d.get("long_deadline_seconds")
        if not isinstance(deadline, int) or deadline <= 0: raise Refused("refused: the list has no long_deadline_seconds (LA1)")
        parts = d.get("parts") or {}
        ofpart = lambda p: [hx(int(x["address"], 16)) for x in (parts.get(p) or {}).get("addresses", [])]
        ad = hx(int(a.address, 16)) if str(a.address).lower().startswith("0x") else str(a.address)
        part = "D" if ad in ofpart("D") else "E" if ad in ofpart("E") else None
        if part is None: raise Refused(f"refused: {ad} is not an address of part D or E of the list (LA1)")
        res.update(list={"file": os.path.basename(lp), "sha256": lh.lower()}, list_d_e=ofpart("D") + ofpart("E"), list_d=ofpart("D"), address=ad, part=part, timeout=deadline)
        root, sidx_path, ipath, idx, listed, proj_dir = _store_and_project(a, fixture, res)
        ents = [(k, e) for k, e in enumerate(idx) if e.get("address") == ad]
        want_status = "written" if part == "D" else "failed"
        if len(ents) != 1 or ents[0][1].get("status") != want_status:
            raise Stop(f"STOP: {ad} has not exactly one index entry of the status {want_status} (LA1)")
        k, e = ents[0]
        last = {"address": ad, "start_utc": None, "end_utc": None, "deadline_reached": None, "decompiler_started": False, "decompiler_completed": False,
                "message_present": False, "message_sha256": None, "message_bytes": None}
        def body(func, decompile):
            g = func(ad)
            if g is None: raise Stop(f"STOP: {ad} is no function in the project (LA1)")
            t0 = time.time()
            row, part_text, c = form_row(k, e, g, root, listed, decompile, False)
            return row, c, round(time.time() - t0, 3)
        row, c, secs = _with_program(a, fixture, res, proj_dir, deadline, body, last)
        row["entry_status"] = e.get("status"); row["part"] = part
        flags = {k_: last[k_] for k_ in ("configuration", "configuration_sha256", "start_utc", "end_utc", "deadline_reached", "decompiler_started",
                                          "decompiler_completed", "message_present", "message_sha256", "message_bytes")}
        flags.update(host_interruption=False, memory_wrapper_interruption=False)                 # LA8
        if part == "D":
            if row["class"] in ("store_inconsistent", "no_function"): raise Stop(f"STOP: the stored file of {ad} is not as listed: {row['class']} (LA1)")
            done = row["class"] != "not_decompiled"
            row["attempt"] = {"deadline_seconds": deadline, "seconds": secs, "completed": done, **flags}
            if done: row["returned_for_disposition"] = row.get("literals_equal") is False                                  # LA1
            else:                                                                                                           # LA2
                row.update(status=D_NOT_DONE, string_items="none", new_string_fact=False, stored_refresh=False, new_string_index_items=False,
                           ruling_lines=RULING_LINES_D + RULING_LINES_R2)
        else:
            done = c is not None
            row["attempt"] = {"deadline_seconds": deadline, "seconds": secs, "completed": done, **flags}
            if done:                                                                                                        # LA3
                row.update(evaluate_new_text(c, len(listed.get(ad, set()))))
                row["returned_for_disposition"] = row["evaluation"] != "none"
            else:                                                                                                           # LA4
                row.update(status=E_NOT_DONE, string_items="none", limitation="existing fail-closed limitation", new_string_fact=False,
                           stored_refresh=False, new_string_index_items=False, ruling_lines=RULING_LINES_E + RULING_LINES_R2)
        res["row"] = row
        changed = _pins_after(a, res, ipath, sidx_path, proj_dir)
        if changed: res["verdict"] = "CHANGED during the run: " + ", ".join(changed); rc = 1
        else: res["verdict"] = "complete"
    except Refused as e_: res["verdict"] = str(e_); rc = 2
    except Stop as e_: res["verdict"] = str(e_); rc = 3
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(res, open(out_path, "x", encoding="utf-8"), indent=1)
    print(f"attempt {res.get('address')}: {res['verdict']}"); print("result:", out_path)
    return rc, out_path


def outcome_of(row):
    if row.get("status") == HOST_WORD: return "no attempt result"
    return f"{row['part']} {'completed' if row['attempt']['completed'] else 'not completed'}"


def attempt_invalid(a, utc):
    """LA9 (cast (c77)): the nine results of the first round marked ATTEMPT_INVALID_CONFIGURATION; the result files are not changed"""
    out_path = os.path.join(a.out_dir, f"{INVALID_ARTIFACT}_{utc}.json")
    res = {"artifact": INVALID_ARTIFACT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc, "ruling": R3, "verdict": None}
    rc = 0
    try:
        if os.path.exists(out_path): raise Refused("refused: the result name exists")
        rows, seen = [], set()
        for p in a.attempt_invalid:
            d = json.load(open(p, encoding="utf-8")); w = d.get("row") or {}
            if d.get("artifact") != ATTEMPT_ARTIFACT or d.get("verdict") != "complete": raise Refused(f"refused: {os.path.basename(p)} is not a complete attempt result (LA9)")
            if "configuration" in (w.get("attempt") or {}): raise Refused(f"refused: {os.path.basename(p)} is a conforming attempt (LA9)")
            if d.get("address") in seen: raise Refused(f"refused: the address {d.get('address')} is given twice (LA9)")
            seen.add(d.get("address"))
            rows.append({"file": os.path.basename(p), "sha256": sha(p), "address": d.get("address"), "part": d.get("part"), "attempt_status": INVALID_WORD,
                         "script_status_provisional": w.get("status"), "final_freeze_disposition": False})
        res.update(rows=rows, count=len(rows)); res["verdict"] = "complete"
    except Refused as e: res["verdict"] = str(e); rc = 2
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(res, open(out_path, "x", encoding="utf-8"), indent=1)
    print(f"marking: {res['verdict']}; rows {res.get('count')}"); print("result:", out_path)
    return rc, out_path


def _pinned(p, h, what):
    if not os.path.isfile(p) or sha(p) != str(h).lower(): raise Refused(f"refused: {what} {os.path.basename(p)} does not have the SHA-256 given (LA5')")
    return json.load(open(p, encoding="utf-8"))


def _wrapper_address(w, list_sha):
    """the address a wrapper result's command names for --attempt of the list, or None"""
    c = [str(x) for x in (w.get("command") or [])]
    if "--attempt" not in c or "--address" not in c or list_sha not in c: return None
    i = c.index("--address")
    return hx(int(c[i + 1], 16)) if i + 1 < len(c) and c[i + 1].lower().startswith("0x") else None


def _call_line(console, ad):
    """the attempt's call line in a console file (LA8): (start_utc, configuration_sha256) or None"""
    if not console: return None
    m = [x for x in CALL_LINE.finditer(open(console, encoding="utf-8", errors="replace").read()) if x.group(1) == ad]
    return (m[-1].group(2), m[-1].group(3)) if m else None


def _secs(u0, u1):
    f = lambda u: datetime.datetime.strptime(u, "%Y%m%dT%H%M%SZ")
    return (f(u1) - f(u0)).total_seconds()


def attempt_merge(a, utc):
    """LA5' (supersedes LA5): the table of the conforming attempts, the stops by the wrapper and by the host, the marking"""
    out_path = os.path.join(a.out_dir, f"r137_text_freshness_attempts_{utc}.json")
    res = {"artifact": ATTEMPTS_ARTIFACT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc, "verdict": None}
    rc = 0
    try:
        if os.path.exists(out_path): raise Refused("refused: the result name exists")
        if not a.invalid: raise Refused("refused: --attempt-merge needs --invalid <marking result> <its SHA-256> (LA5')")
        inv = _pinned(a.invalid[0], a.invalid[1], "the marking result")
        if inv.get("artifact") != INVALID_ARTIFACT or inv.get("verdict") != "complete": raise Refused("refused: the marking result is not complete (LA5')")
        rs = [(p, json.load(open(p, encoding="utf-8"))) for p in a.attempt_merge]
        for p, d in rs:
            if d.get("artifact") != ATTEMPT_ARTIFACT or d.get("verdict") != "complete": raise Refused(f"refused: {os.path.basename(p)} is not a complete attempt (LA5)")
            if "configuration" not in ((d.get("row") or {}).get("attempt") or {}): raise Refused(f"refused: {os.path.basename(p)} is not a conforming attempt (LA5')")
        for k in ATTEMPT_PINS:
            if len({json.dumps(d.get(k), sort_keys=True) for _, d in rs}) != 1: raise Refused(f"refused: the attempts differ in the pin {k} (LA5)")
        if len({d["row"]["attempt"]["configuration_sha256"] for _, d in rs}) != 1: raise Refused("refused: the attempts differ in the configuration (LA5')")
        lst = rs[0][1]["list"]; want = list(rs[0][1]["list_d_e"]); list_sha = lst["sha256"]; list_d = set(rs[0][1].get("list_d") or [])
        stops = []
        for s in (a.stopped or []):
            if len(s) < 4 or s[1] not in ("memory", "host") or (s[1] == "memory" and len(s) != 4) or (s[1] == "host" and len(s) != 5):
                raise Refused("refused: --stopped <address> memory <driver record> <sha> | <address> host <driver record> <sha> <console file or none> (LA5')")
            stops.append((hx(int(s[0], 16)), s[1], s[2], s[3], (s[4] if len(s) == 5 and s[4] != "none" else None)))
        res_ads = [d_["address"] for _, d_ in rs]; stop_ads = [x[0] for x in stops]
        if set(res_ads) & set(stop_ads): raise Refused(f"refused: an address in a result and in a stop: {sorted(set(res_ads) & set(stop_ads))} (LA5')")
        got = res_ads + stop_ads
        if sorted(got) != sorted(want) or len(got) != len(set(got)): raise Refused(f"refused: the attempts hold {len(got)} addresses, not every address of D and E once ({len(want)}) (LA5)")
        wr = {}
        for wp, wh in (a.wrapper or []):
            w = _pinned(wp, wh, "the wrapper result"); wa = _wrapper_address(w, list_sha)
            if wa is None or wa not in want: raise Refused(f"refused: the wrapper result {os.path.basename(wp)} names no address of D and E for --attempt of this list (LA5')")
            if wa in wr: raise Refused(f"refused: two wrapper results for {wa} (LA5')")
            if w.get("limit_bytes") != WRAPPER_LIMIT_BYTES: raise Refused(f"refused: the wrapper result of {wa} has the limit {w.get('limit_bytes')} (LA5')")
            wr[wa] = (os.path.basename(wp), wh.lower(), w)
        dirs = {os.path.dirname(os.path.abspath(p)) for p, _ in rs}
        def no_later_result(ad, since):
            tag = "".join(ch if ch.isalnum() else "_" for ch in ad)
            for dd in dirs:
                for f in os.listdir(dd):
                    m = re.match(rf"r137_text_freshness_attempt_{re.escape(tag)}_(\d{{8}}T\d{{6}}Z)\.json$", f)
                    if m and m.group(1) >= since: raise Refused(f"refused: a result of the tool exists for the stopped address {ad} ({f}) (LA5')")
        rows = []
        for p, d in rs:
            ad = d["address"]; w = wr.get(ad)
            if w is None: raise Refused(f"refused: no wrapper result for the result of {ad} (LA5')")
            if w[2].get("stopped") is not False or str(w[2].get("utc")) < str(d["row"]["attempt"].get("start_utc")): raise Refused(f"refused: the wrapper result of {ad} does not fit its result (LA5')")
            r = json.loads(json.dumps(d["row"])); r["attempt"].update(peak_memory_bytes=w[2].get("peak_job_memory_bytes"), memory_limit_bytes=w[2].get("limit_bytes"))
            r["attempt_outcome"] = None; r["wrapper_result"] = {"file": w[0], "sha256": w[1]}; rows.append(r)
        for ad, kind, dp, dh, console in stops:
            dr = _pinned(dp, dh, "the driver record")
            if hx(int(str((dr.get("fills") or {}).get("<address>", "0x0")), 16)) != ad: raise Refused(f"refused: the driver record {os.path.basename(dp)} does not name {ad} (LA5')")
            ran = [x for x in (dr.get("runs") or []) if x.get("exit") is not None]
            if kind == "memory":
                w = wr.get(ad)
                if w is None or len(ran) != 1: raise Refused(f"refused: the stop by the wrapper of {ad} needs one wrapper result and one run row (LA5')")
                row_ = ran[0]
                if w[2].get("stopped") is not True or w[2].get("exit_code") != row_.get("exit") or str(w[2].get("utc")) < str(row_.get("start")):
                    raise Refused(f"refused: the wrapper result of {ad} does not fit its stop (LA5')")
                if not os.path.isfile(row_.get("log") or "") or sha(row_["log"]) != row_.get("log_sha256"): raise Refused(f"refused: the console file of {ad} does not have the SHA-256 of its driver row (LA5')")
                no_later_result(ad, str(row_.get("start")))
                cl = _call_line(row_["log"], ad); wend = str(w[2].get("utc"))
                st = {"attempt_outcome": MEMORY_WORD, "wrapper_result": {"file": w[0], "sha256": w[1]},
                      "attempt": {"completed": False, "decompiler_completed": False, "memory_wrapper_interruption": True, "host_interruption": False,
                                  "decompiler_started": cl is not None, "start_utc": cl[0] if cl else None, "configuration_sha256": cl[1] if cl else None,
                                  "end_utc": wend, "seconds": w[2].get("seconds"),
                                  "deadline_reached": (_secs(cl[0], wend) >= rs[0][1]["timeout"]) if cl else None,
                                  "memory_limit_bytes": w[2].get("limit_bytes"), "peak_memory_bytes": w[2].get("peak_job_memory_bytes"),
                                  "message_present": None, "message_sha256": None, "message_bytes": None}}
                st_word = None
            else:
                if ran or ad in wr: raise Refused(f"refused: the stop of the kind host of {ad} has a run row or a wrapper result (LA5')")
                no_later_result(ad, str(dr.get("utc")))
                cl = _call_line(console, ad)
                st = {"attempt_outcome": None, "console": {"file": os.path.basename(console), "sha256": sha(console)} if console else None,
                      "attempt": {"completed": False, "host_interruption": True, "memory_wrapper_interruption": False, "decompiler_started": cl is not None if console else None,
                                  "start_utc": cl[0] if cl else None, "configuration_sha256": cl[1] if cl else None, "end_utc": None, "seconds": None,
                                  "deadline_reached": None, "decompiler_completed": None, "peak_memory_bytes": None,
                                  "message_present": None, "message_sha256": None, "message_bytes": None}}
                st_word = HOST_WORD
            part = "D" if ad in list_d else "E"
            r = {"address": ad, "part": part, "driver_record": {"file": os.path.basename(dp), "sha256": dh.lower()}, "stopped": kind, **st}
            if st_word == HOST_WORD: r.update(status=HOST_WORD, string_items="none", further_retry=False)
            else: r.update(status=D_NOT_DONE if part == "D" else E_NOT_DONE, string_items="none", further_retry=False,
                           new_string_fact=False, stored_refresh=False, new_string_index_items=False)
            rows.append(r)
        rows = sorted(rows, key=lambda r: want.index(r["address"]))
        outs = collections.Counter(outcome_of(r) for r in rows)
        counts = {o: outs.get(o, 0) for o in ("D completed", "D not completed", "E completed", "E not completed", "no attempt result")}
        if sum(counts.values()) != len(want): raise Stop(f"STOP: the counts by outcome add up to {sum(counts.values())}, not {len(want)} (LA5)")
        res.update(list=lst, attempts=[{"file": os.path.basename(p), "sha256": sha(p), "address": d_["address"], "test_hook": d_.get("test_hook")} for p, d_ in rs],
                   pins={k: rs[0][1].get(k) for k in ATTEMPT_PINS}, configuration_sha256=rs[0][1]["row"]["attempt"]["configuration_sha256"],
                   invalid_configuration_runs={"file": os.path.basename(a.invalid[0]), "sha256": a.invalid[1].lower(), "rows": inv.get("rows")},
                   rows=rows, counts_by_outcome=counts, total=len(want),
                   returned_for_disposition=[r["address"] for r in rows if r.get("returned_for_disposition") is True])
        res["verdict"] = "complete"
    except Refused as e: res["verdict"] = str(e); rc = 2
    except Stop as e: res["verdict"] = str(e); rc = 3
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(res, open(out_path, "x", encoding="utf-8"), indent=1)
    print(f"attempts: {res['verdict']}; {res.get('counts_by_outcome')}"); print("result:", out_path)
    return rc, out_path


def characterize_shard(a, utc):
    """CH1-CH3, CH5: one shard of the characterization of the substantive class of a pinned population result"""
    fixture = a.project is not None
    res = {"artifact": CHAR_ARTIFACT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc, "i": a.shard[0], "n": a.shard[1],
           "fixture_project": os.path.abspath(a.project) if fixture else None, "test_hook": a.test_hook, "timeout": a.timeout,
           "align_token_limit": ALIGN_TOKEN_LIMIT, "verdict": None}
    tag = f"shard_{a.shard[0]}of{a.shard[1]}_{utc}"
    out_path = os.path.join(a.out_dir, f"r137_text_characterization_{tag}.json"); rows_path = os.path.join(a.out_dir, f"r137_text_characterization_{tag}.rows.jsonl")
    rc = 0
    try:
        i, n = a.shard
        if not (n >= 1 and 1 <= i <= n): raise Refused("refused: --shard needs 1 <= i <= n (CH1)")
        if a.refreshed: raise Refused("refused: --refreshed belongs to the measurement's shard, not to --characterize (CH1)")
        if a.test_hook in ("literal", "comment-literal"): raise Refused("refused: the hooks literal and comment-literal belong to --attempt")
        if os.path.exists(out_path) or os.path.exists(rows_path): raise Refused("refused: the result name exists")
        pp, ph = a.characterize
        if not os.path.isfile(pp) or sha(pp) != ph.lower(): raise Refused("refused: the population result does not have the SHA-256 given (CH1)")
        pop = json.load(open(pp, encoding="utf-8"))
        if pop.get("artifact") != POPULATION_ARTIFACT or pop.get("verdict") != "complete": raise Refused(f"refused: not a complete {POPULATION_ARTIFACT} result (CH1)")
        population = list((pop.get("substantive_class") or {}).get("addresses") or [])
        if len(population) != len(set(population)): raise Refused("refused: the population holds an address twice (CH1)")
        res["population"] = {"file": os.path.basename(pp), "sha256": ph.lower(), "count": len(population)}
        root, sidx_path, ipath, idx, listed, proj_dir = _store_and_project(a, fixture, res)
        at = collections.defaultdict(list)
        for k, e in enumerate(idx): at[e.get("address")].append(k)
        mine = [(p, ad) for p, ad in enumerate(population) if p % n == i - 1]
        for _, ad in mine:
            if len(at.get(ad, [])) != 1: raise Stop(f"STOP: {ad} of the population has not exactly one index entry (CH1)")
        def body(func, decompile):
            out = []
            for p, ad in mine:
                k = at[ad][0]; e = idx[k]; g = func(ad)
                row, part, c = form_row(k, e, g, root, listed, decompile, False)
                r = {"pos": p, "address": ad}
                if row["class"] == "not_decompiled" or (row["class"] == "no_stored_text" and c is None): r["recheck"] = "not_decompiled"
                elif row["class"] != "other" or row.get("comment_and_identifier") is not False: r["recheck"] = "class changed"
                else: r.update(characterize(part, c)); r["recheck"] = None
                out.append(r)
            return out
        rows = _with_program(a, fixture, res, proj_dir, a.timeout, body)
        res["decompiled"] = len(mine)
        changed = _pins_after(a, res, ipath, sidx_path, proj_dir)
        os.makedirs(a.out_dir, exist_ok=True)
        with open(rows_path, "x", encoding="utf-8", newline="\n") as f:
            for r in rows: f.write(json.dumps(r, sort_keys=True) + "\n")
        res["rows_file"] = {"file": os.path.basename(rows_path), "sha256": sha(rows_path)}; res["rows"] = len(rows)
        if changed: res["verdict"] = "CHANGED during the run: " + ", ".join(changed); rc = 1
        else: res["verdict"] = "complete"
    except Refused as e: res["verdict"] = str(e); rc = 2
    except Stop as e: res["verdict"] = str(e); rc = 3
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(res, open(out_path, "x", encoding="utf-8"), indent=1)
    print(f"characterization shard {a.shard[0]}/{a.shard[1]}: {res['verdict']}; rows {res.get('rows')}"); print("result:", out_path)
    return rc, out_path


def characterize_merge(a, utc):
    """CH4: the counts of the characterization"""
    out_path = os.path.join(a.out_dir, f"r137_text_characterization_merge_{utc}.json")
    res = {"artifact": CHAR_MERGE_ARTIFACT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc, "verdict": None}
    rc = 0
    try:
        if os.path.exists(out_path): raise Refused("refused: the result name exists")
        sh = [(p, json.load(open(p, encoding="utf-8"))) for p in a.characterize_merge]
        for p, d in sh:
            if d.get("artifact") != CHAR_ARTIFACT or d.get("verdict") != "complete": raise Refused(f"refused: {os.path.basename(p)} is not a complete characterization shard (CH4)")
        n = sh[0][1].get("n"); shards_got = sorted(d.get("i") for _, d in sh)
        if shards_got != list(range(1, n + 1)): raise Refused(f"refused: the shards given are {shards_got}, not 1 to {n} each once (CH4)")
        for k in CHAR_PINS:
            if len(set(json.dumps(d.get(k), sort_keys=True) for _, d in sh)) > 1: raise Refused(f"refused: the shards differ in the pin {k} (CH4)")
        rows = []
        for p, d in sh:
            rp = os.path.join(os.path.dirname(p), d["rows_file"]["file"])
            if sha(rp) != d["rows_file"]["sha256"]: raise Refused(f"refused: the rows file of {os.path.basename(p)} does not have its SHA-256 (CH4)")
            rows += [json.loads(l) for l in open(rp, encoding="utf-8") if l.strip()]
        total = sh[0][1]["population"]["count"]
        if sorted(r["pos"] for r in rows) != list(range(total)): raise Stop("STOP: the rows are not the population, each once (CH4)")
        sub = [r for r in rows if r.get("recheck") is None]
        per_kind = {k: sum(1 for r in sub if k in r.get("kinds", [])) for k in KINDS}
        combos = collections.Counter("+".join(r.get("kinds", [])) or "(none)" for r in sub)
        primary = {k: sum(1 for r in sub if r.get("primary") == k) for k in KINDS}
        cc = sum(1 for r in rows if r.get("recheck") == "class changed"); nd = sum(1 for r in rows if r.get("recheck") == "not_decompiled")
        na = sum(1 for r in sub if r.get("not_aligned") is True)
        if sum(primary.values()) + cc + nd != total: raise Stop(f"STOP: the primary kinds and the two recheck counts add up to {sum(primary.values()) + cc + nd}, not {total} (CH4)")
        res.update(shards=[{"file": os.path.basename(p), "sha256": sha(p), "i": d["i"]} for p, d in sorted(sh, key=lambda t: t[1]["i"])], n=n,
                   pins={k: sh[0][1].get(k) for k in CHAR_PINS}, population=total, functions_per_kind=per_kind,
                   combinations=dict(sorted(combos.items())), primary_kinds=primary, class_changed=cc, not_decompiled=nd, not_aligned=na)
        res["verdict"] = "complete"
    except Refused as e: res["verdict"] = str(e); rc = 2
    except Stop as e: res["verdict"] = str(e); rc = 3
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(res, open(out_path, "x", encoding="utf-8"), indent=1)
    print(f"characterization merge: {res['verdict']}; primary {res.get('primary_kinds')}"); print("result:", out_path)
    return rc, out_path


def main(argv=None, utc=None):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True); g.add_argument("--shard", nargs=2, type=int); g.add_argument("--merge", nargs="+")
    g.add_argument("--attempt", nargs=2, metavar=("DISPOSITION_FILE", "SHA256")); g.add_argument("--attempt-merge", nargs="+")
    g.add_argument("--characterize-merge", nargs="+"); g.add_argument("--attempt-invalid", nargs="+")
    ap.add_argument("--invalid", nargs=2); ap.add_argument("--wrapper", nargs=2, action="append"); ap.add_argument("--stopped", nargs="+", action="append")
    ap.add_argument("--characterize", nargs=2, metavar=("POPULATION_RESULT", "SHA256")); ap.add_argument("--address")
    ap.add_argument("--refreshed", nargs=2, action="append"); ap.add_argument("--timeout", type=int); ap.add_argument("--gap", nargs=2)
    ap.add_argument("--scope", nargs=2)
    ap.add_argument("--project"); ap.add_argument("--project-name", default="TSW"); ap.add_argument("--decomp-root"); ap.add_argument("--strings-index")
    ap.add_argument("--test-hook", choices=("decompile-fail", "touch-project", "literal", "comment-literal", "small-limit", "deadline")); ap.add_argument("--out-dir", default=S.LEDGER)
    a = ap.parse_args(argv)
    utc = utc or datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if (a.invalid or a.wrapper or a.stopped) and not a.attempt_merge: print("refused: --invalid / --wrapper / --stopped belong to --attempt-merge"); return 2, None
    if a.test_hook in ("small-limit", "deadline") and not a.attempt: print("refused: the hooks small-limit and deadline belong to --attempt"); return 2, None
    if a.attempt_invalid:
        if a.refreshed or a.gap or a.scope or a.characterize or a.project or a.test_hook or a.timeout is not None or a.address:
            print("refused: --attempt-invalid takes its results alone"); return 2, None
        return attempt_invalid(a, utc)
    if a.attempt:
        if not a.address: print("refused: --attempt needs --address"); return 2, None
        if a.refreshed or a.gap or a.scope or a.characterize: print("refused: --refreshed / --gap / --scope / --characterize do not belong to --attempt"); return 2, None
        return attempt(a, utc)
    if a.address: print("refused: --address belongs to --attempt"); return 2, None
    if a.attempt_merge or a.characterize_merge:
        if a.refreshed or a.gap or a.scope or a.characterize or a.project or a.test_hook or a.timeout is not None:
            print("refused: a merge of attempts or of the characterization takes its results alone"); return 2, None
        return attempt_merge(a, utc) if a.attempt_merge else characterize_merge(a, utc)
    if a.timeout is None: a.timeout = 60
    if a.characterize:
        if not a.shard or a.gap or a.scope: print("refused: --characterize goes with --shard alone"); return 2, None
        return characterize_shard(a, utc)
    if a.test_hook in ("literal", "comment-literal"): print("refused: the hooks literal and comment-literal belong to --attempt"); return 2, None
    if a.merge:
        if not a.gap: print("refused: --merge needs --gap"); return 2, None
        if a.refreshed or a.project or a.test_hook: print("refused: --refreshed / --project / --test-hook belong to a shard"); return 2, None
        return merge(a, utc)
    if a.gap or a.scope: print("refused: --gap / --scope belong to the merge"); return 2, None
    return shard(a, utc)


if __name__ == "__main__":
    sys.exit(main()[0])
