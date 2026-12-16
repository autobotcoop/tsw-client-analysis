"""READ_ONLY DIAGNOSTIC: the override-typed dependents difference of reviewer ruling r92 (a) (ruling file
C:\\TSW_Analysis\\SOP\\Rev1.37_reviewer_r92_cast_difference_record_rulings_20261116.txt 552aaa18; casts (c36)-(c38); cases
DG1-DG5 of tools/ghidra/bar_expected.json, HISTORY.md line 1080). This is the ONE file in which the class from a flow
override is formed (by that ruling); every producer, builder and verifier keeps the instruction's own class.

  DG1 listing   the project opened read-only (STOP at a lock file, at a program of another SHA-256, and at functions or
                bodies that differ from the function list, as the Ghidra link producer stops); for every instruction of a
                function body whose project flow type differs from its own flow type (the prototype's), one entry: length,
                both flow type names, the flow override, `decoded_kind` and `project_kind` (the producer's own `kind_of`,
                imported), `kind_changes`, and `row_decoded` / `row_project` (the row the rule of DEP10 gives under each
                type, or null). Given the approved Ghidra link file, every `row_decoded` must equal that file's row for the
                function and instruction (or be null where it has none), else STOP. Artifact `override_typed_listing`,
                mark DIAGNOSTIC_ONLY.
  DG2 retype    a pure function of the approved link rows and the listing: the approved rows with the row of every
                listed instruction taken out and its `row_project` put in where not null; rows changed in kind, added,
                removed and the entries leaving the rows as they are, adding up to the number listed.
  DG3 build     the listing and the approved dependents record must name the function list and the bar list of the
                approved Ghidra link file, the record's `ghidra_links_sha256` that file's SHA-256, and the SHA-256 of
                r137_dependents.py the record's `script_sha256`; the diagnostic rows are written as a link file into a
                temporary folder of the script's own, the unchanged builder `build` runs with the approved function list,
                bar list and tool link file and that file as the Ghidra side, the folder is deleted, and ONE record is
                written: artifact `override_typed_diagnostic`, `DIAGNOSTIC_ONLY` = lines 61-69 of the ruling file cut by
                line with its SHA-256, the inputs, the listing counts, the changed / added / removed rows, the temporary
                file's SHA-256, the second dependents record whole under `diagnostic_dependents_record`, `difference`,
                `difference_count` (approved total minus diagnostic total) and `historical` (exactly the one entry
                0x9013a0, dependent in the diagnostic record only).
The record is not used for credit, draw membership, closure traversal in a tool or the verifier, or naming (ruling
lines 61-69); its artifact name is no dependents record and no link file, so every tool that takes one stops on it (DG5).
    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_override_diagnostic.py --function-list <fl> --bar-list <appendix>
        --tool-links <tool link file> --ghidra-links <approved Ghidra link file> --dependents <approved record>
        --dependents-sha256 <sha> [--project C:\\TSW_Analysis\\ghidra_work\\ghidra_project --name TSW] [--out-dir C:\\TSW_Analysis\\descriptions]
Writes <out-dir>\\override_typed_listing_<UTC>.json and <out-dir>\\override_typed_diagnostic_<UTC>.json (never overwrites)."""
import os, sys, json, shutil, hashlib, argparse, datetime, tempfile, collections
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import r137_bar, r137_dependents as DEP, r137_links_ghidra as LG
RULING = r"C:\TSW_Analysis\SOP\Rev1.37_reviewer_r92_cast_difference_record_rulings_20261116.txt"; RULING_PIN = "552aaa18"
NOT_USED_LINES = (61, 69)
HISTORICAL_ENTRY = 0x9013a0
MARK = "DIAGNOSTIC_ONLY"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"


class DiagStop(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] override diagnostic: {msg}"); self.msg = msg


def open_checks(project_dir, name, exe_sha256, want_sha256, check_lock=True):
    """DG1: the GUI lock and the program's SHA-256. After the script has opened the project itself the lock file is its
    own, so main checks the lock before opening and only the SHA-256 after (check_lock=False)."""
    if check_lock and os.path.exists(os.path.join(project_dir, name + ".lock")): raise DiagStop("the project is open (lock file): close the Ghidra GUI (DG1)")
    if exe_sha256 != want_sha256: raise DiagStop(f"program SHA-256 {exe_sha256} is not {want_sha256} (DG1)")


def row_under(ft, e, i, Bd, barred):
    """the row the rule of DEP10 gives for instruction i of function e under flow type ft (r137_links_ghidra.link_rows,
    per instruction), or None"""
    kind = LG.kind_of(ft); a = i.getAddress().getOffset(); n = i.getLength()
    targets = []
    if kind in DEP.TRANSFER and not ft.isComputed():
        targets = sorted({t.getOffset() for t in (i.getFlows() or []) if t.isMemoryAddress()})
    ffa = i.getFallThrough(); ff = ffa.getOffset() if ffa is not None else None
    keep = bool(targets)
    if not keep and kind in DEP.FALLS:
        for t in {a + n} | ({ff} if ff is not None else set()):
            if not Bd.inbody(e, t) and any(e in barred or g in barred for g in Bd.owners(t) - {e}): keep = True
    return [e, a, n, kind, targets, ff] if keep else None


def listing(prog, body, barred):
    """DG1: the entries of every instruction whose project flow type differs from its own"""
    got = LG.program_bodies(prog)
    want = {e: sorted(tuple(r) for r in rs) for e, rs in body.items()}
    if got != want: raise DiagStop("the project's functions or bodies differ from the function list (DG1, DEP7)")
    Bd = DEP.Bodies(body); out = []; lst = prog.getListing()
    for f in prog.getFunctionManager().getFunctions(True):
        if f.isExternal(): continue
        e = f.getEntryPoint().getOffset(); it = lst.getInstructions(f.getBody(), True)
        while it.hasNext():
            i = it.next(); own = i.getPrototype().getFlowType(i.getInstructionContext()); proj = i.getFlowType()
            if str(own) == str(proj): continue
            decoded_kind = LG.kind_of(own); project_kind = LG.kind_of(proj)
            out.append({"function": e, "instruction": i.getAddress().getOffset(), "length": i.getLength(),
                        "own_flow_type": str(own), "project_flow_type": str(proj), "flow_override": str(i.getFlowOverride()),
                        "decoded_kind": decoded_kind, "project_kind": project_kind, "kind_changes": decoded_kind != project_kind,
                        "row_decoded": row_under(own, e, i, Bd, barred), "row_project": row_under(proj, e, i, Bd, barred)})
    out.sort(key=lambda x: (x["function"], x["instruction"]))
    return out


def check_listing_against_approved(entries, approved_rows):
    """DG1: every row_decoded equals the approved file's row for the function and instruction, or is null where it has none"""
    by = {(int(r[0]), int(r[1])): [int(r[0]), int(r[1]), int(r[2]), r[3], [int(t) for t in r[4]], None if r[5] is None else int(r[5])] for r in approved_rows}
    for x in entries:
        want = by.get((x["function"], x["instruction"]))
        if x["row_decoded"] != want:
            raise DiagStop(f"row_decoded of {hx(x['instruction'])} differs from the approved Ghidra link file's row (DG1)")
    return True


def listing_counts(entries):
    pairs = collections.Counter(f"{x['decoded_kind']}->{x['project_kind']}" for x in entries)
    out = {"entries": len(entries), "kind_changes": sum(1 for x in entries if x["kind_changes"]), "per_kind_pair": dict(sorted(pairs.items()))}
    assert sum(pairs.values()) == len(entries)
    return out


def retype(approved_rows, entries):
    """DG2: (diagnostic rows, {changed_in_kind, added, removed, unchanged}) adding up to the number listed"""
    listed = {(x["function"], x["instruction"]) for x in entries}
    rows = [list(r) for r in approved_rows if (int(r[0]), int(r[1])) not in listed]
    rows += [list(x["row_project"]) for x in entries if x["row_project"] is not None]
    rows.sort(key=lambda r: (int(r[0]), int(r[1])))
    parts = {"changed_in_kind": [], "added": [], "removed": [], "unchanged": []}
    for x in entries:
        d, p = x["row_decoded"], x["row_project"]
        if d is None and p is None or d == p: parts["unchanged"].append(x)
        elif d is None: parts["added"].append(x)
        elif p is None: parts["removed"].append(x)
        elif d[:3] == p[:3] and d[4:] == p[4:] and d[3] != p[3]: parts["changed_in_kind"].append(x)
        else: raise DiagStop(f"the row of {hx(x['instruction'])} differs in more than its kind (DG2)")
    assert sum(len(v) for v in parts.values()) == len(entries)
    return rows, parts


def not_used_lines():
    h = sha(RULING)
    if not h.startswith(RULING_PIN): raise DiagStop(f"ruling file {h[:8]} is not the pinned {RULING_PIN} (DG3)")
    lines = open(RULING, encoding="utf-8").read().split("\n")
    return {"file": os.path.basename(RULING), "sha256": h, "lines": f"{NOT_USED_LINES[0]}-{NOT_USED_LINES[1]}",
            "text": lines[NOT_USED_LINES[0] - 1:NOT_USED_LINES[1]]}


def compare(approved, diag):
    """the entries dependent in exactly one of the two records; difference_count; historical"""
    a = {d["entry"]: d for d in approved["dependents"]}; g = {d["entry"]: d for d in diag["dependents"]}
    diff = []
    for e in sorted(set(a) ^ set(g), key=lambda x: int(x, 16)):
        d, held = (g[e], "diagnostic") if e in g else (a[e], "approved")
        diff.append({"entry": e, "held_by": held, "class": d["class"], "group": d["group"], "barred": d["barred"]})
    historical = len(diff) == 1 and int(diff[0]["entry"], 16) == HISTORICAL_ENTRY and diff[0]["held_by"] == "diagnostic"
    return diff, approved["total"] - diag["total"], historical


def second_build(fl_path, bar_path, tool_path, ghidra_path, dep_path, entries, listing_meta):
    """DG3: the checks, the temporary diagnostic link file, the unchanged builder, the ONE record (without utc / name)"""
    approved_link = json.load(open(ghidra_path, encoding="utf-8"))
    rec = json.load(open(dep_path, encoding="utf-8"))
    if rec.get("artifact") != "r137_dependents": raise DiagStop("the approved record is not a dependents record (DG3)")
    for k in ("function_list_sha256", "bar_list_sha256"):
        if listing_meta.get(k) != approved_link.get(k) or rec.get(k) != approved_link.get(k):
            raise DiagStop(f"the listing or the approved record names another {k} than the approved Ghidra link file (DG3)")
    if rec.get("ghidra_links_sha256") != sha(ghidra_path): raise DiagStop("the approved record is of another Ghidra link file (DG3)")
    if rec.get("tool_links_sha256") != sha(tool_path): raise DiagStop("the approved record is of another tool link file (DG3)")
    if rec.get("function_list_file_sha256") != sha(fl_path): raise DiagStop("the approved record is of another function list file (DG3)")
    if rec.get("script_sha256") != sha(DEP.__file__): raise DiagStop("the builder r137_dependents.py is not the one of the approved record (DG3)")
    check_listing_against_approved(entries, approved_link["rows"])
    rows, parts = retype(approved_link["rows"], entries)
    tmp = tempfile.mkdtemp(prefix="override_diag_")
    try:
        tp = os.path.join(tmp, "diagnostic_ghidra_links.json")
        json.dump(dict(approved_link, rows=rows, rows_count=len(rows)), open(tp, "w", encoding="utf-8"), separators=(",", ":"))
        tsha = sha(tp)
        rec2 = DEP.build(fl_path, bar_path, tool_path, tp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    diff, dcount, historical = compare(rec, rec2)
    row = lambda x: {"function": hx(x["function"]), "instruction": hx(x["instruction"]), "row_decoded": x["row_decoded"], "row_project": x["row_project"]}
    return {"artifact": "override_typed_diagnostic", "DIAGNOSTIC_ONLY": not_used_lines(),
            "inputs": {"function_list": os.path.basename(fl_path), "function_list_file_sha256": sha(fl_path),
                       "bar_list": os.path.basename(bar_path), "bar_list_file_sha256": sha(bar_path),
                       "tool_links": os.path.basename(tool_path), "tool_links_sha256": sha(tool_path),
                       "approved_ghidra_links": os.path.basename(ghidra_path), "approved_ghidra_links_sha256": sha(ghidra_path),
                       "approved_dependents_record": os.path.basename(dep_path), "approved_dependents_record_sha256": sha(dep_path),
                       "builder_sha256": sha(DEP.__file__), "listing": listing_meta.get("name"), "listing_sha256": listing_meta.get("sha256")},
            "listing_counts": listing_counts(entries),
            "rows_changed_in_kind": [row(x) for x in parts["changed_in_kind"]], "rows_added": [row(x) for x in parts["added"]],
            "rows_removed": [row(x) for x in parts["removed"]], "entries_leaving_rows_unchanged": len(parts["unchanged"]),
            "temporary_folder": tmp, "temporary_link_file_sha256": tsha,
            "diagnostic_dependents_record": rec2, "difference": diff, "difference_count": dcount, "historical": historical}


def listing_file(entries, project, exe_sha, fl_path, body, bar, utc):
    return {"artifact": "override_typed_listing", "mark": MARK, "utc": utc, "project": project, "program_sha256": exe_sha,
            "function_list": os.path.basename(fl_path), "function_list_file_sha256": sha(fl_path),
            "function_list_sha256": DEP.function_list_sha256(body), "bar_list_sha256": bar.sha256,
            "counts": listing_counts(entries), "entries": entries}


def main():
    ap = argparse.ArgumentParser()
    for k in ("--function-list", "--bar-list", "--tool-links", "--ghidra-links", "--dependents", "--dependents-sha256"): ap.add_argument(k, required=True)
    ap.add_argument("--project", default=r"C:\TSW_Analysis\ghidra_work\ghidra_project"); ap.add_argument("--name", default="TSW")
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\descriptions"); a = ap.parse_args()
    if sha(a.dependents) != a.dependents_sha256.lower(): raise DiagStop("the approved dependents record is not the pinned one (DG3)")
    if os.path.exists(os.path.join(a.project, a.name + ".lock")): raise DiagStop("the project is open (lock file): close the Ghidra GUI (DG1)")
    fl = json.load(open(a.function_list, encoding="utf-8"))["functions"]
    proj_fl = {int(x["entry"], 16): x for x in fl if not x["external"]}
    formal = {e: "USER_DEFINED" for e, x in proj_fl.items() if x.get("source") == "USER_DEFINED"}
    bar = r137_bar.load(a.bar_list, a.function_list, formal)
    body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]] for f, x in proj_fl.items() if x.get("body")}
    import pyghidra
    pyghidra.start(install_dir=LG.GHIDRA)
    from ghidra.base.project import GhidraProject
    proj = GhidraProject.openProject(a.project, a.name, True)
    try:
        name = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", name, True)
        try:
            exe = prog.getExecutableSHA256(); open_checks(a.project, a.name, exe, LG.LOCKED_SHA256, check_lock=False)
            entries = listing(prog, body, set(bar.addresses))
        finally:
            proj.close(prog)
    finally:
        proj.close()
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lp = os.path.join(a.out_dir, f"override_typed_listing_{utc}.json"); rp = os.path.join(a.out_dir, f"override_typed_diagnostic_{utc}.json")
    for p in (lp, rp):
        if os.path.exists(p): raise DiagStop(f"{p} exists")
    lf = listing_file(entries, a.project, exe, a.function_list, body, bar, utc)
    json.dump(lf, open(lp, "x", encoding="utf-8"), indent=1)
    meta = {"function_list_sha256": lf["function_list_sha256"], "bar_list_sha256": lf["bar_list_sha256"], "name": os.path.basename(lp), "sha256": sha(lp)}
    rec = second_build(a.function_list, a.bar_list, a.tool_links, a.ghidra_links, a.dependents, entries, meta)
    rec = dict(rec, utc=utc, script_sha256=sha(os.path.abspath(__file__)))
    json.dump(rec, open(rp, "x", encoding="utf-8"), indent=1)
    c = rec["listing_counts"]
    print(f"listing: {c['entries']} entries, kind changes {c['kind_changes']}, {c['per_kind_pair']}")
    print(f"rows changed in kind {len(rec['rows_changed_in_kind'])}, added {len(rec['rows_added'])}, removed {len(rec['rows_removed'])}, unchanged {rec['entries_leaving_rows_unchanged']}")
    print(f"difference {rec['difference_count']} ({len(rec['difference'])} entries): {[(d['entry'], d['held_by']) for d in rec['difference']][:10]}; historical {rec['historical']}")
    print(lp, sha(lp)[:8]); print(rp, sha(rp)[:8])


if __name__ == "__main__":
    main()
