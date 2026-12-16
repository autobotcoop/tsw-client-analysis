"""READ_ONLY: the check FR8 of tools/ghidra/bar_expected.json (HISTORY.md line 1095 (vi); (c16) of line 970; (o1)), run after
the freeze-record writer (FR7): the approved dependents record, both link files, the diagnostic record, the cast-difference
record of (9) and every R4 result of (9) are held to the freeze record. Every field of theirs that names the function list
(its file SHA-256 or the SHA-256 of its entries), the bar list, a link file or the dependents record must carry the value
the freeze record names -> else STOP; a file that names none of them -> STOP; no result is formed again.
The table of which field of which artifact names which input is Opus's (`opus-derived`, FIELDS below):
  r137_dependents            function_list_sha256, function_list_file_sha256, bar_list_sha256, tool_links_sha256, ghidra_links_sha256
  r137_links                 function_list_sha256, function_list_file_sha256, bar_list_sha256; and its own SHA-256 is the
                             freeze record's link file of its side
  override_typed_diagnostic  inputs: function_list_file_sha256, bar_list_file_sha256, tool_links_sha256,
                             approved_ghidra_links_sha256, approved_dependents_record_sha256; the nested
                             diagnostic_dependents_record: function_list_sha256, function_list_file_sha256, bar_list_sha256,
                             tool_links_sha256 (its ghidra_links_sha256 is the temporary file's and is not held)
  cast_difference            inputs.dependents.sha256
  r4_gap, r4_reloc, r4_m1, r4_b5, r4_cost  inputs: function_list_sha256, function_list_file_sha256, bar_list_sha256,
                             dependents_sha256, tool_links_sha256, ghidra_links_sha256 (those present)
  r4_summ (the summary dump, known by its keys s, d, desc_flow_sha256, function_list_file_sha256)  function_list_file_sha256
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_freeze_check.py --freeze-record <rec> <sha> --artifacts <file> ...
--hold (FR10, HISTORY.md line 1102 (ix); FR11, line 1103 (vii)) instead of --artifacts: every file under the record's `scripts`
(by name in tools\\ghidra), libmatch_candidates.tsv and the list file `earlier_files_list` have the SHA-256 the record names, and
the SEH prolog set libsig.seh_prologs reads is the record's -> else STOP (back to Fable and the user). Runs at (9-10) after the
suites and the sweep, and at (10) before the export, before the draw, before check 4 and after it.
FR13 (HISTORY.md line 1146 (xi)), part of --hold: the three hashes of the record's `text_store` (the index, the string index and
store_files_sha256, r137_text_gate.store_hashes) are formed again and equal the record's -> else STOP; a record without
`text_store` -> STOP. FR14 (HISTORY.md line 1151 (viii)), part of --hold: the SHA-256 of the scope file `text_store.flow_scope`
names (tools\\ghidra\\<its name>) is formed again and equals the record's -> else STOP.
Writes C:\\TSW_Analysis\\Ledger\\r137_freeze_check_<UTC>.json unless --no-ledger; exit 1 on a STOP."""
import os, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import r137_freeze as FZ
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
FL_E, FL_F, BAR, TL, GL, DEPR = "function_list.entries_sha256", "function_list.file_sha256", "bar_list.sha256", "links.tool.sha256", "links.ghidra.sha256", "dependents_record.sha256"
R4 = [("inputs.function_list_sha256", FL_E), ("inputs.function_list_file_sha256", FL_F), ("inputs.bar_list_sha256", BAR),
      ("inputs.dependents_sha256", DEPR), ("inputs.tool_links_sha256", TL), ("inputs.ghidra_links_sha256", GL)]
FIELDS = {"r137_dependents": [("function_list_sha256", FL_E), ("function_list_file_sha256", FL_F), ("bar_list_sha256", BAR),
                              ("tool_links_sha256", TL), ("ghidra_links_sha256", GL)],
          "r137_links": [("function_list_sha256", FL_E), ("function_list_file_sha256", FL_F), ("bar_list_sha256", BAR)],
          "override_typed_diagnostic": [("inputs.function_list_file_sha256", FL_F), ("inputs.bar_list_file_sha256", BAR), ("inputs.tool_links_sha256", TL),
                                        ("inputs.approved_ghidra_links_sha256", GL), ("inputs.approved_dependents_record_sha256", DEPR),
                                        ("diagnostic_dependents_record.function_list_sha256", FL_E), ("diagnostic_dependents_record.function_list_file_sha256", FL_F),
                                        ("diagnostic_dependents_record.bar_list_sha256", BAR), ("diagnostic_dependents_record.tool_links_sha256", TL)],
          "cast_difference": [("inputs.dependents.sha256", DEPR)],
          "r4_summ": [("function_list_file_sha256", FL_F)],
          **{k: R4 for k in ("r4_gap", "r4_reloc", "r4_m1", "r4_b5", "r4_cost")}}


def kind_of(d):
    """The artifact kind; the summary dump of r4_summ.py carries no `artifact` key and is known by its own keys (opus-derived,
    the row Fable's line 1102 (i) (4) asks for)."""
    k = d.get("artifact") or d.get("artifact_type")
    if k: return k
    if {"s", "d", "desc_flow_sha256", "function_list_file_sha256"} <= set(d): return "r4_summ"
    return None


class FreezeCheckStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] FR8: {msg}"); self.msg = msg


def get(d, path):
    for k in path.split("."):
        if not isinstance(d, dict) or k not in d: return None
        d = d[k]
    return d


def check_artifact(path, fr):
    d = json.load(open(path, encoding="utf-8")); kind = kind_of(d)
    if kind not in FIELDS: raise FreezeCheckStop(f"{os.path.basename(path)}: artifact {kind!r} is not in the table")
    named = []
    for field, fkey in FIELDS[kind]:
        v = get(d, field)
        if v is None: continue
        want = get(fr, fkey)
        if str(v).lower() != str(want).lower(): raise FreezeCheckStop(f"{os.path.basename(path)}: {field} is {str(v)[:12]}, the freeze record names {str(want)[:12]}")
        named.append(field)
    if kind == "r137_links":
        side = d.get("side"); want = get(fr, TL if side == "tool" else GL)
        if sha(path) != want: raise FreezeCheckStop(f"{os.path.basename(path)}: the {side} link file is not the freeze record's")
        named.append("own SHA-256")
    if not named: raise FreezeCheckStop(f"{os.path.basename(path)}: names none of the frozen inputs")
    return {"file": os.path.basename(path), "sha256": sha(path), "artifact": kind, "fields_held": named}


class FreezeHoldStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] FR10: {msg}"); self.msg = msg


class FreezeTextStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] FR13: {msg}"); self.msg = msg


def hold_text(fr, decomp_root=None, strings_index=None, scope_path=None):
    """FR13 / FR14: the store and the scope file as the freeze record names them -> list of held items; else FreezeTextStop."""
    import r137_text_gate as TG
    ts = fr.get("text_store")
    if not ts: raise FreezeTextStop("the freeze record has no text_store")
    now = TG.store_hashes(decomp_root or TG.S.P("decomp_raw"), strings_index or TG.S.P("strings_index.json"))
    held = []
    for k in ("index_sha256", "strings_index_sha256", "store_files_sha256"):
        if ts.get(k) != now[k]: raise FreezeTextStop(f"{k} is {now[k][:8]}, the record names {str(ts.get(k))[:8]}")
        held.append(k)
    fs = ts.get("flow_scope") or {}
    sp = scope_path or os.path.join(GH, fs.get("file") or "r137_r99_scope.json")
    if not fs.get("sha256") or not os.path.isfile(sp) or sha(sp) != fs["sha256"]: raise FreezeTextStop("the scope file does not have the SHA-256 the record names (FR14)")
    held.append("flow_scope")
    return held


def hold(fr, gh=GH, libmatch=None, earlier_list=None, decomp_root=None, strings_index=None, scope_path=None):
    """FR10 / FR11 / FR13: the frozen files unchanged since the record -> list of held items; else FreezeHoldStop / FreezeTextStop."""
    held = []
    for n, h in sorted((fr.get("scripts") or {}).items()):
        p = os.path.join(gh, n)
        if not os.path.isfile(p): raise FreezeHoldStop(f"the frozen script {n} is missing")
        if sha(p) != h: raise FreezeHoldStop(f"the frozen script {n} is {sha(p)[:8]}, the record names {h[:8]}")
        held.append(n)
    lm = fr.get("libmatch_candidates") or {}
    lp = libmatch or os.path.join(gh, lm.get("file") or "libmatch_candidates.tsv")
    if not os.path.isfile(lp) or sha(lp) != lm.get("sha256"): raise FreezeHoldStop(f"{os.path.basename(lp)} does not have the record's SHA-256")
    import libsig
    if [f"{a:#x}" for a in sorted(libsig.seh_prologs({}))] != lm.get("seh_prolog_set"): raise FreezeHoldStop("the SEH prolog set is not the record's")
    held.append(os.path.basename(lp))
    el = fr.get("earlier_files_list") or {}
    ep = earlier_list or os.path.join(gh, el.get("file") or "r137_earlier_files.json")
    if not el.get("sha256") or not os.path.isfile(ep) or sha(ep) != el["sha256"]: raise FreezeHoldStop(f"the earlier-files list {os.path.basename(ep)} does not have the record's SHA-256 (FR11)")
    held.append(os.path.basename(ep))
    held += hold_text(fr, decomp_root, strings_index, scope_path)
    return held


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--freeze-record", nargs=2, required=True); g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--artifacts", nargs="+"); g.add_argument("--hold", action="store_true")
    ap.add_argument("--no-ledger", action="store_true"); a = ap.parse_args()
    fr, ref = FZ.load(a.freeze_record[0], a.freeze_record[1])
    out = {"artifact": "r137_freeze_check", "utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
           "script_sha256": sha(os.path.abspath(__file__)), "freeze_record": ref, "mode": "hold (FR10)" if a.hold else "artifacts (FR8)", "held": [], "stop": None}
    rc = 0
    try:
        if a.hold: out["held"] = hold(fr)
        else:
            for p in a.artifacts: out["held"].append(check_artifact(p, fr))
    except (FreezeCheckStop, FreezeHoldStop, FreezeTextStop) as e:
        out["stop"] = e.msg; rc = 1
    if not a.no_ledger:
        p = os.path.join(r"C:\TSW_Analysis\Ledger", f"r137_freeze_check_{out['utc']}.json"); json.dump(out, open(p, "x", encoding="utf-8"), indent=1); print("ledger:", p)
    print(f"{out['mode']}: held {len(out['held'])}; stop: {out['stop']}"); sys.exit(rc)


if __name__ == "__main__":
    main()
