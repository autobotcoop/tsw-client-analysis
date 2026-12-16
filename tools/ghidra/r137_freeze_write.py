"""READ_ONLY on its inputs: the freeze-record writer of step (9) (case FR7 of tools/ghidra/bar_expected.json, HISTORY.md
line 1002 (vi), with the note "then FR8"; cast (c16) of line 970; R6 of line 249; the order decision (o1) of line 1095).
Writes ONE freeze record (artifact r137_freeze_record, the keys r137_freeze.py reads) after the measurement runs of (9):
  bar_list         the appendix: file, SHA-256, its entries E1-E7 with their statuses as the loader reads them on the given
                   function list; STOP unless the SHA-256 equals the one recorded at step (8) (the field
                   `bar_list_sha256_recorded_at_step_8` of next_batch\\kfix_appendix_write.json, given with its SHA-256) (FR7);
  function_list    file, file SHA-256, the SHA-256 of its entries (r137_dependents' definition);
  links            the tool and the Ghidra link file, each file and SHA-256 ((c16): both link sets);
  dependents_record  the approved record, file and SHA-256; it must name the given function list, bar list and link files;
  draft            the DRAFT as the file stands (line 1095 (ii));
  scripts          the SHA-256 of the helper r137_bar.py, the membership scripts r137_strata.py, r137_d10.py, r137_negthis.py,
                   r137_oob_starts.py (line 257), the selection script r137_validation.py, the dump scripts (line 216),
                   the pipeline (desc_flow.py, describe_functions.py, r137_verify.py, r137_credit.py) and the library
                   files line 246 freezes (libsig.py, libgates.py, sop_gates.py, fold_gates.py);
  libmatch_candidates  the SHA-256 of tools/ghidra/libmatch_candidates.tsv and the SEH prolog set libsig.seh_prologs reads
                   from it (line 246);
  sources          the record line for each field.
FR9 (HISTORY.md line 1102 (ix)): `scripts` holds, beside the listed files, every module of tools\\ghidra in the static import
closure (import_closure below: `import x`, `from x import ...` at level 0, and importlib.import_module / __import__ with a
constant name; resolved to <folder>\\<name>.py) of the listed files, of r137_verify_index.py, r137_sample_adjust.py,
r137_freeze.py, r137_freeze_check.py and of every script given with --also (the scripts of tools\\ghidra Opus names for the
plan of (10)); a module of the closure that cannot be parsed, or a name found in more than one folder -> STOP.
FR11 (HISTORY.md line 1103 (vii)): the listed files hold r137_earlier_files.py and r137_a5_export.py, and the record holds the
list file tools\\ghidra\\r137_earlier_files.json with its SHA-256 under `earlier_files_list`.
FR12 (HISTORY.md line 1146 (xi)): a required --text-gate <record> <SHA-256>: STOP unless the file has that SHA-256, the artifact
r137_text_gate, the mode freeze, the verdict `freeze may be written`, the file SHA-256 of the given function list, and unless the
three store hashes of TG5 (r137_text_gate.store_hashes: the index, the string index, store_files_sha256) are those of the store
now, formed again here. The record holds them under `text_store` with the gate record's name and SHA-256; r137_text_gate.py,
r137_text_freshness.py and decompile_repaired.py stand among the listed scripts (FR12_SCRIPTS), so that FR9 takes their closure.
FR14 (HISTORY.md line 1151 (viii)): STOP unless the gate record holds `flow_scope` and the scope file (tools\\ghidra\\<its name>) has
that SHA-256 now, and unless every address of the gate record's `not_refreshed` is an entry of the bar list as the writer loads it;
`text_store` holds the scope file's name and SHA-256 under `flow_scope` and `not_refreshed_on_bar_list` true.
FR12' (HISTORY.md line 1203 (ix); supersedes FR12 in what it asks of the gate record; castings of line 1209 (iii)): FR12 and FR14 hold, and
STOP unless the gate record holds `freeze.text_disposition` with the eight requirement keys of r137_text_gate.REQ, each the JSON value
true (null, false, a missing key, a number or a string -> STOP); every file under its `inputs` (looked for in the gate record's folder)
and `rulings` (in C:\\TSW_Analysis\\SOP) has now the SHA-256 named (a file not there -> STOP); the project content hash, formed again
by the gate's function (tree_hash, imported through r137_text_gate), is the merged result's; the final rows are as many as parts D and E
of the disposition file hold. FR15 (line 1203 (ix)): the freeze record holds `text_disposition`, equal as JSON to the gate record's
block, and the project content hash under `text_store`; r137_text_population.py, r137_string_index_repair.py and r137_current_text.py
stand among the listed scripts (FR15_SCRIPTS), so that FR9 takes their closure.
The record is never overwritten; a second freeze record is not to be written (line 1095 (o3)).
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_freeze_write.py --function-list <fl> --bar-list <appendix>
        --step8-record <kfix_appendix_write.json> <sha> --tool-links <file> --ghidra-links <file> --dependents <record> <sha>
        --draft <DRAFT> --text-gate <r137_text_gate record> <sha> [--also <script of tools\\ghidra> ...] [--out-dir C:\\TSW_Analysis\\Ledger]
Writes <out-dir>\\r137_freeze_record_<UTC>.json."""
import os, sys, ast, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import r137_bar, r137_dependents as DEP, r137_text_gate as TG
ARTIFACT = "r137_freeze_record"
FROZEN_SCRIPTS = ["r137_bar.py", "r137_strata.py", "r137_d10.py", "r137_negthis.py", "r137_oob_starts.py", "r137_validation.py",
                  "r137_verify_dump.py", "r137_d10_dump.py", "r137_negthis_dump.py", "desc_flow.py", "describe_functions.py",
                  "r137_verify.py", "r137_credit.py", "libsig.py", "libgates.py", "sop_gates.py", "fold_gates.py"]
ENTRY_SCRIPTS = ["r137_verify_index.py", "r137_sample_adjust.py", "r137_freeze.py", "r137_freeze_check.py"]     # FR9
FR11_SCRIPTS = ["r137_earlier_files.py", "r137_a5_export.py"]                                                   # FR11
FR12_SCRIPTS = ["r137_text_gate.py", "r137_text_freshness.py", "decompile_repaired.py"]                           # FR12
FR15_SCRIPTS = ["r137_text_population.py", "r137_string_index_repair.py", "r137_current_text.py"]                # FR15
RULINGS_DIR = r"C:\TSW_Analysis\SOP"                                                                             # FR12' (line 1209 (iii) (2))
LIBMATCH = os.path.join(GH, "libmatch_candidates.tsv")
EARLIER_LIST = os.path.join(GH, "r137_earlier_files.json")
SOURCES = {"bar_list": "HISTORY.md line 249 R6; line 970 (c16); FR7 (line 1002)", "function_list": "line 970 (c16)", "links": "line 970 (c16)",
           "dependents_record": "line 970 (c16)", "draft": "line 249 R6, as the file stands (line 1095 (ii))",
           "scripts": "line 216 (B-7), line 249 R6, line 257, line 246; the import closure FR9 (line 1102 (ix)); FR11 (line 1103 (vii))",
           "libmatch_candidates": "line 246, line 249 R6", "earlier_files_list": "FR11 (line 1103 (vii))", "text_store": "FR12 (line 1146 (xi)); FR12', FR15 (line 1203 (ix))",
           "text_disposition": "FR15 (line 1203 (ix))"}
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"


class FreezeWriteStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] freeze writer: {msg}"); self.msg = msg


def _imported_names(path):
    try: tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
    except (SyntaxError, UnicodeDecodeError, ValueError) as e: raise FreezeWriteStop(f"{path}: a module of the closure cannot be parsed ({e.__class__.__name__}) (FR9)")
    names = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import): names |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module: names.add(n.module.split(".")[0])
        elif isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
            f = n.func; fn = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else None)
            if fn in ("import_module", "__import__"): names.add(n.args[0].value.split(".")[0])
    return names


def import_closure(files, folders):
    """FR9: the static import closure of `files` over the modules of `folders` -> sorted list of module paths (the given files
    included). A file or module that cannot be parsed, or a name found in more than one folder -> FreezeWriteStop."""
    seen, todo = set(), [os.path.abspath(f) for f in files]
    while todo:
        p = todo.pop()
        if p in seen: continue
        if not os.path.isfile(p): raise FreezeWriteStop(f"{p}: not found (FR9)")
        seen.add(p)
        for nm in sorted(_imported_names(p)):
            hits = [os.path.abspath(os.path.join(fo, nm + ".py")) for fo in folders if os.path.isfile(os.path.join(fo, nm + ".py"))]
            if len(hits) > 1: raise FreezeWriteStop(f"module {nm} found in more than one folder: {hits} (FR9)")
            if hits and hits[0] not in seen: todo.append(hits[0])
    return sorted(seen)


def frozen_scripts(gh=GH, listed=None, also=()):
    listed = list(listed if listed is not None else FROZEN_SCRIPTS + ENTRY_SCRIPTS + FR11_SCRIPTS + FR12_SCRIPTS + FR15_SCRIPTS) + [os.path.basename(x) for x in also]
    clo = import_closure([os.path.join(gh, n) for n in listed], [gh])
    names = [os.path.basename(p) for p in clo]
    return {n: sha(os.path.join(gh, n)) for n in sorted(names)}, listed, sorted(set(names) - set(listed))


def text_store(gate_path, gate_sha, fl_path, decomp_root=None, strings_index=None, bar_entries=(), scope_path=None, inputs_dir=None, rulings_dir=None,
               project_dir=None):
    """FR12 / FR14 / FR12' -> (the record's `text_store`, the copy of the gate record's `text_disposition` (FR15)); else FreezeWriteStop"""
    if not gate_path: raise FreezeWriteStop("no --text-gate record (FR12)")
    if not os.path.isfile(gate_path) or sha(gate_path) != str(gate_sha).lower(): raise FreezeWriteStop("the text gate record does not have the SHA-256 given (FR12)")
    g = json.load(open(gate_path, encoding="utf-8"))
    if g.get("artifact") != TG.ARTIFACT or g.get("mode") != "freeze": raise FreezeWriteStop("the text gate record is not a record of the mode freeze (FR12)")
    if g.get("verdict") != "freeze may be written": raise FreezeWriteStop(f"the text gate's verdict is {str(g.get('verdict'))[:40]!r} (FR12)")
    if ((g.get("freeze") or {}).get("function_list") or {}).get("file_sha256") != sha(fl_path): raise FreezeWriteStop("the text gate record is of another function list (FR12)")
    now = TG.store_hashes(decomp_root or TG.S.P("decomp_raw"), strings_index or TG.S.P("strings_index.json"))
    for k in ("index_sha256", "strings_index_sha256", "store_files_sha256"):
        if (g.get("store") or {}).get(k) != now[k]: raise FreezeWriteStop(f"the store changed after the text gate: {k} (FR12)")
    fs = g.get("flow_scope") or {}
    if not fs.get("file") or not fs.get("sha256"): raise FreezeWriteStop("the text gate record holds no flow_scope (FR14)")
    sp = scope_path or os.path.join(GH, fs["file"])
    if not os.path.isfile(sp) or sha(sp) != fs["sha256"]: raise FreezeWriteStop("the scope file does not have the SHA-256 the gate record names (FR14)")
    on_bar = {int(e) for e in bar_entries}
    for r in g.get("not_refreshed") or []:
        if int(r["address"], 16) not in on_bar: raise FreezeWriteStop(f"the not-refreshed address {r['address']} is not an entry of the bar list (FR14)")
    td = (g.get("freeze") or {}).get("text_disposition")                                                       # FR12'
    if not isinstance(td, dict): raise FreezeWriteStop("the text gate record holds no freeze.text_disposition (FR12')")
    req = td.get("requirements") if isinstance(td.get("requirements"), dict) else {}
    for k, _ in TG.REQ:
        if k not in req: raise FreezeWriteStop(f"the requirement {k} is missing from the text gate record (FR12')")
        if req[k] is not True: raise FreezeWriteStop(f"the requirement {k} is not true in the text gate record (FR12')")
    ins, rls = td.get("inputs"), td.get("rulings")
    if not isinstance(ins, dict) or not ins or not isinstance(rls, list) or not rls: raise FreezeWriteStop("the text gate record names no inputs or no rulings (FR12')")
    idir = inputs_dir or os.path.dirname(os.path.abspath(gate_path)); rdir = rulings_dir or RULINGS_DIR
    for d_, x in [(idir, v) for v in ins.values()] + [(rdir, v) for v in rls]:
        if not isinstance(x, dict) or not x.get("file"): raise FreezeWriteStop("an input or a ruling of the text gate record is named without its file (FR12')")
        p = os.path.join(d_, os.path.basename(str(x["file"])))
        if not os.path.isfile(p): raise FreezeWriteStop(f"the named file {os.path.basename(p)} is not in its folder (FR12')")
        if sha(p) != str(x.get("sha256")).lower(): raise FreezeWriteStop(f"the named file {os.path.basename(p)} does not have the SHA-256 the text gate record names (FR12')")
    m = json.load(open(os.path.join(idir, os.path.basename(str((ins.get("merged_result") or {}).get("file")))), encoding="utf-8"))
    pch = TG.tree_hash(project_dir or TG.S.LIVE)
    if pch != m.get("project_content_hash"): raise FreezeWriteStop("the project content hash of now is not the merged result's (FR12')")
    disp = json.load(open(os.path.join(idir, os.path.basename(str((ins.get("disposition_file") or {}).get("file")))), encoding="utf-8"))
    if len(td.get("final_rows") or []) != len(TG.part_of_list(disp, "D")) + len(TG.part_of_list(disp, "E")):
        raise FreezeWriteStop("the final rows are not as many as parts D and E of the disposition file hold (FR12')")
    ts = dict({"gate_record": {"file": os.path.basename(gate_path), "sha256": sha(gate_path)}}, **now,
              flow_scope={"file": os.path.basename(sp), "sha256": sha(sp)}, not_refreshed_on_bar_list=True, project_content_hash=pch)
    return ts, json.loads(json.dumps(td))


def form(fl_path, bar_path, step8_path, step8_sha, tool_path, ghidra_path, dep_path, dep_sha, draft_path, text_gate=None, text_gate_sha=None, gh=GH,
         libmatch=LIBMATCH, listed=None, also=(), earlier_list=EARLIER_LIST, decomp_root=None, strings_index=None, scope_path=None, inputs_dir=None,
         rulings_dir=None, project_dir=None):
    if sha(step8_path) != step8_sha.lower(): raise FreezeWriteStop("the step (8) record does not have the SHA-256 given (FR7)")
    rec8 = json.load(open(step8_path, encoding="utf-8"))
    want = rec8.get("bar_list_sha256_recorded_at_step_8")
    if not want or sha(bar_path) != want: raise FreezeWriteStop(f"the bar list is {sha(bar_path)[:8]}, not the hash recorded at (8) {str(want)[:8]} (FR7)")
    fl = json.load(open(fl_path, encoding="utf-8"))["functions"]
    proj = {int(x["entry"], 16): x for x in fl if not x["external"]}
    formal = {e: "USER_DEFINED" for e, x in proj.items() if x.get("source") == "USER_DEFINED"}
    body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]] for f, x in proj.items() if x.get("body")}
    bar = r137_bar.load(bar_path, fl_path, formal)
    if sha(dep_path) != dep_sha.lower(): raise FreezeWriteStop("the dependents record does not have the SHA-256 given (c16)")
    dep = json.load(open(dep_path, encoding="utf-8"))
    flc = DEP.function_list_sha256(body)
    for k, v in (("function_list_sha256", flc), ("function_list_file_sha256", sha(fl_path)), ("bar_list_sha256", bar.sha256),
                 ("tool_links_sha256", sha(tool_path)), ("ghidra_links_sha256", sha(ghidra_path))):
        if dep.get(k) != v: raise FreezeWriteStop(f"the dependents record names another {k} (c16)")
    import libsig
    seh = sorted(libsig.seh_prologs({}))
    scripts, listed_, added = frozen_scripts(gh, listed, also)
    ts, td = text_store(text_gate, text_gate_sha, fl_path, decomp_root, strings_index, [e for e, _, _ in bar.entries], scope_path, inputs_dir, rulings_dir, project_dir)
    return {"artifact": ARTIFACT,
            "bar_list": {"file": os.path.basename(bar_path), "sha256": bar.sha256,
                         "recorded_at_step_8": {"file": os.path.basename(step8_path), "sha256": sha(step8_path), "value": want},
                         "entries": [{"entry": hx(e), "input_status": s} for e, s, _ in bar.entries]},
            "function_list": {"file": os.path.basename(fl_path), "file_sha256": sha(fl_path), "entries_sha256": flc},
            "links": {"tool": {"file": os.path.basename(tool_path), "sha256": sha(tool_path)},
                      "ghidra": {"file": os.path.basename(ghidra_path), "sha256": sha(ghidra_path)}},
            "dependents_record": {"file": os.path.basename(dep_path), "sha256": sha(dep_path), "total": dep.get("total")},
            "draft": {"file": os.path.basename(draft_path), "sha256": sha(draft_path)},
            "scripts": scripts, "scripts_listed": listed_, "scripts_added_by_closure": added,
            "libmatch_candidates": {"file": os.path.basename(libmatch), "sha256": sha(libmatch), "seh_prolog_set": [hx(a) for a in seh]},
            "earlier_files_list": {"file": os.path.basename(earlier_list), "sha256": sha(earlier_list)},
            "text_store": ts,
            "text_disposition": td,
            "sources": SOURCES}


def main():
    ap = argparse.ArgumentParser()
    for k in ("--function-list", "--bar-list", "--tool-links", "--ghidra-links", "--draft"): ap.add_argument(k, required=True)
    ap.add_argument("--step8-record", nargs=2, required=True); ap.add_argument("--dependents", nargs=2, required=True)
    ap.add_argument("--text-gate", nargs=2, required=True)
    ap.add_argument("--also", nargs="*", default=[]); ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args()
    rec = form(a.function_list, a.bar_list, a.step8_record[0], a.step8_record[1], a.tool_links, a.ghidra_links, a.dependents[0], a.dependents[1], a.draft,
               text_gate=a.text_gate[0], text_gate_sha=a.text_gate[1], also=a.also)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rec = dict(rec, utc=utc, writer_sha256=sha(os.path.abspath(__file__)))
    p = os.path.join(a.out_dir, f"r137_freeze_record_{utc}.json")
    if os.path.exists(p): raise FreezeWriteStop(f"{p} exists")
    json.dump(rec, open(p, "x", encoding="utf-8"), indent=1)
    print(f"freeze record: bar list {rec['bar_list']['sha256'][:8]} ({len(rec['bar_list']['entries'])} entries), function list {rec['function_list']['file_sha256'][:8]}, "
          f"dependents {rec['dependents_record']['sha256'][:8]}, {len(rec['scripts'])} scripts"); print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
