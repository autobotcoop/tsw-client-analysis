# @runtime PyGhidra
"""READ_ONLY: the reader's route of the ruling on r108 (b) (R4 = `C:\\TSW_Analysis\\SOP\\Rev1.37_reviewer_step7_return_r107_r108_r109_rulings_20261118.txt`
lines 51-85; cast (c90) and cases RR1-RR7 of tools/ghidra/bar_expected.json, table of HISTORY.md line 1203 (ix); r113 (b) and r112 (a) taken
as conduct by the user's word of HISTORY.md line 1205). For one function whose stored text is of the substantive-drift class it forms
the present text from the present project, read-only, writes it as a local file outside the decomp root and the repository, and
writes a review record; the stored text, the index, the string index and the project are not written. No record or console line
holds pseudocode, a literal or a name.

    $env:JAVA_HOME = "$env:USERPROFILE\\scoop\\apps\\temurin25-jdk\\current"
    tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\r137_current_text.py --population <population result> <its SHA-256>
        --merged <merged result> <its SHA-256> --address <a> --purpose <naming_aid | human_code_review | validation_hand_review | cited_workflow>
        --text-dir <folder outside the decomp root and the repository> [--out-dir <folder, default C:\\TSW_Analysis\\Ledger>]
    fixture only (the arguments of the measurement): --project <folder> --project-name <name> --decomp-root <folder> --strings-index <file>
        [--test-hook decompile-fail | touch-project]   (touch-project is opus-derived, as in r137_text_freshness.py)

RR1 the pins: refused (exit 2) on another SHA-256, a population that is not complete or does not name the merged result, a purpose
    outside the four; STOP (exit 3) before the project is opened unless the index hash, the string-index hash and the project content
    hash are the merged result's.
RR2 an address of the population's class -> `stored_text_class` SUBSTANTIVE_DRIFT; any other address -> nothing is decompiled, the record
    holds the measurement's class of its row and `current_decompilation_required` false, exit 0.
RR3 the function decompiled as the characterization decompiled it (r137_text_freshness.py's _with_program and form_row, imported; the
    merged result's timeout); the text written to <text-dir>\\<address>_<first 8 of its SHA-256>.c (a folder in the decomp root or the
    repository -> refused; a file of that name with other content -> STOP); a text that does not form -> `current text not formed`, exit 1.
RR4 the record Ledger\\r137_review_text_<address>_<UTC>.json (never overwritten): function_entry, stored_text_class,
    current_decompilation_sha256 (of the bytes written), current_decompiler_provider_version (the fields of r113 (b)),
    stored_and_current_string_literal_sets_equal with code_level_equal beside it, the purpose, the stored file's SHA-256, the text
    file's name, the pins, the verdict `current text given`.
RR5 both comparisons as the measurement forms them (TF6: the stored part's and the new text's literal sets, with comments and
    without); a difference in the code -> `literal set differs in the code`, exit 1; in comments alone -> recorded, exit 0.
RR6 the index hash, the string-index hash, the hash of the lines of path and SHA-256 of every file under `functions`
    (r137_text_gate.store_files_sha256) and the project content hash equal before and after, else exit 1.
Exit codes: 0; 1 (RR3, RR5, RR6); 2 refused; 3 STOP."""
import os, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import sop_gates as S
import r137_text_freshness as TF
from r137_text_gate import store_files_sha256

ARTIFACT = "r137_review_text"
PURPOSES = ("naming_aid", "human_code_review", "validation_hand_review", "cited_workflow")      # R4 59-65
REPO = os.path.dirname(os.path.dirname(GH))
POPULATION_ARTIFACT, MERGE_ARTIFACT = "r137_text_population", "r137_text_freshness_merge"
INTERFACE = "ghidra.app.decompiler.DecompInterface.decompileFunction with DecompileOptions() as constructed (r137_text_freshness._with_program)"
sha_b = lambda b: hashlib.sha256(b).hexdigest()
sha = lambda p: sha_b(open(p, "rb").read())
hx = lambda v: f"{v:#x}"
under = lambda p, d: os.path.normcase(os.path.abspath(p)) == os.path.normcase(os.path.abspath(d)) or \
    os.path.normcase(os.path.abspath(p)).startswith(os.path.normcase(os.path.abspath(d)) + os.sep)


class Refused(Exception): pass          # exit 2
class Stop(Exception): pass             # exit 3


def versions(prog):
    """r113 (b): the version fields, read from the running application and the program"""
    import importlib.metadata
    from ghidra.framework import Application
    from ghidra.app.decompiler import DecompileOptions
    from java.lang import System
    o = DecompileOptions(); vals, unread = {}, []
    for m in o.getClass().getMethods():
        n = str(m.getName())
        if m.getParameterCount() == 0 and (n.startswith("get") or n.startswith("is")) and str(m.getDeclaringClass().getName()) == "ghidra.app.decompiler.DecompileOptions":
            try: vals[n] = str(m.invoke(o))
            except Exception: unread.append(n)
    try:
        exe = str(Application.getOSFile("Decompiler", "decompile.exe").getAbsolutePath()); exe_rec = {"file": os.path.basename(exe), "sha256": sha(exe)}
        lang = prog.getLanguage()
        v = {"ghidra_version": str(Application.getApplicationVersion()), "application_release_name": str(Application.getApplicationReleaseName()),
             "application_build_date": str(Application.getBuildDate()), "route_script_sha256": sha(os.path.abspath(__file__)),
             "decompiler_options_sha256": sha_b(json.dumps(vals, sort_keys=True).encode("utf-8")), "decompiler_options_read": len(vals),
             "decompiler_options_unreadable": sorted(unread), "decompiler_executable": exe_rec,
             "language_id": str(prog.getLanguageID().getIdAsString()), "language_version": f"{lang.getVersion()}.{lang.getMinorVersion()}",
             "compiler_spec_id": str(prog.getCompilerSpec().getCompilerSpecID().getIdAsString()),
             "pyghidra_version": importlib.metadata.version("pyghidra"), "java_version": str(System.getProperty("java.version")),
             "provider": {"route_script": "tools/ghidra/r137_current_text.py", "interface": INTERFACE}}
    except Exception as e:
        raise Stop(f"STOP: a version field of r113 (b) cannot be read ({type(e).__name__}); back to Fable (RR4)")
    return v


def main(argv=None, utc=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--population", nargs=2, required=True); ap.add_argument("--merged", nargs=2, required=True)
    ap.add_argument("--address", required=True); ap.add_argument("--purpose", required=True); ap.add_argument("--text-dir", required=True)
    ap.add_argument("--out-dir", default=S.LEDGER)
    ap.add_argument("--project"); ap.add_argument("--project-name", default="TSW"); ap.add_argument("--decomp-root"); ap.add_argument("--strings-index")
    ap.add_argument("--test-hook", choices=("decompile-fail", "touch-project"))
    a = ap.parse_args(argv)
    utc = utc or datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    fixture = a.project is not None
    tag = "".join(ch if ch.isalnum() else "_" for ch in str(a.address))
    out_path = os.path.join(a.out_dir, f"{ARTIFACT}_{tag}_{utc}.json")
    rec = {"artifact": ARTIFACT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc, "function_entry": None, "purpose": a.purpose,
           "fixture_project": os.path.abspath(a.project) if fixture else None, "test_hook": a.test_hook, "stored_text_class": None,
           "current_decompilation_required": None, "verdict": None}
    rc = 0
    try:
        if os.path.exists(out_path): raise Refused(f"refused: the record {os.path.basename(out_path)} exists (RR4)")
        if a.purpose not in PURPOSES: raise Refused("refused: the purpose is not one of the four of R4 59-65 (RR1)")
        (pp, ph), (mp, mh) = a.population, a.merged
        if not os.path.isfile(pp) or sha(pp) != ph.lower(): raise Refused("refused: the population result does not have the SHA-256 given (RR1)")
        if not os.path.isfile(mp) or sha(mp) != mh.lower(): raise Refused("refused: the merged result does not have the SHA-256 given (RR1)")
        pop = json.load(open(pp, encoding="utf-8")); m = json.load(open(mp, encoding="utf-8"))
        if pop.get("artifact") != POPULATION_ARTIFACT or pop.get("verdict") != "complete": raise Refused("refused: the population is not a complete population (RR1)")
        if str(((pop.get("inputs") or {}).get("second") or {}).get("sha256")).lower() != mh.lower(): raise Refused("refused: the population does not name the merged result (RR1)")
        if m.get("artifact") != MERGE_ARTIFACT or m.get("verdict") != "complete": raise Refused("refused: the merged result is not a complete merge (RR1)")
        root = os.path.abspath(a.decomp_root or S.P("decomp_raw"))
        if under(a.text_dir, root) or under(a.text_dir, REPO): raise Refused("refused: the text folder lies in the decomp root or the repository (RR3)")
        ad = hx(int(a.address, 16)); rec["function_entry"] = ad
        res = {}
        root, sidx_path, ipath, idx, listed, proj_dir = TF._store_and_project(a, fixture, res)
        rec["pins"] = {"population": {"file": os.path.basename(pp), "sha256": ph.lower()}, "merged_result": {"file": os.path.basename(mp), "sha256": mh.lower()},
                       "index_sha256": res["index_sha256"], "strings_index_sha256": res["strings_index_sha256"],
                       "project_content_hash_before": res["project_content_hash_before"], "store_files_sha256_before": store_files_sha256(root)}
        for k, mk in (("index_sha256", "index_sha256"), ("strings_index_sha256", "strings_index_sha256"), ("project_content_hash_before", "project_content_hash")):
            if res[k] != m.get(mk): raise Stop(f"STOP: the {mk} of now is not the merged result's; the project is not opened (RR1)")
        rf = m.get("rows_file") or {}; rp = os.path.join(os.path.dirname(mp), os.path.basename(str(rf.get("file"))))
        if not rf.get("file") or not os.path.isfile(rp) or sha(rp) != str(rf.get("sha256")).lower(): raise Stop("STOP: the merged result's rows file is missing or does not have its SHA-256 (RR2)")
        mrow = []
        for r in ((json.loads(x) for x in open(rp, encoding="utf-8") if x.strip()) if ad else ()):   # RR2-x, RR2-y (HISTORY.md line 1244)
            ra = str(r.get("address"))
            try: rv = int(ra, 16)
            except ValueError:
                if r.get("status") == "external" and ra.startswith("EXTERNAL:0x") and ra[11:] and all(c in "0123456789abcdefABCDEF" for c in ra[11:]): continue
                raise Stop("STOP: a row of the rows file has an address that is no hex number and is not an external row (RR2)")
            if hx(rv) == ad: mrow.append(r)
        if len(mrow) != 1: raise Refused(f"refused: {ad} is not one entry of the measurement (RR2)")
        rec["measurement_class"] = mrow[0].get("class")
        klass = {hx(int(x, 16)) for x in (pop.get("substantive_class") or {}).get("addresses") or []}
        if ad not in klass:                                                                     # RR2: nothing decompiled
            rec.update(current_decompilation_required=False, verdict="no current text required")
        else:
            rec.update(stored_text_class="SUBSTANTIVE_DRIFT", current_decompilation_required=True)
            ents = [(k, e) for k, e in enumerate(idx) if e.get("address") == ad]
            if len(ents) != 1 or ents[0][1].get("status") != "written": raise Stop(f"STOP: {ad} has not exactly one written index entry (RR2)")
            k, e = ents[0]
            def body(func, decompile):
                g = func(ad)
                if g is None: raise Stop(f"STOP: {ad} is no function in the project (RR3)")
                v = versions(g.getProgram())
                row, part, c = TF.form_row(k, e, g, root, listed, decompile, False)
                return v, row, part, c
            v, row, part, c = TF._with_program(a, fixture, res, proj_dir, int(m.get("timeout") or 60), body)
            rec["current_decompiler_provider_version"] = v; rec["stored_file_sha256"] = e.get("sha256")
            if row["class"] == "store_inconsistent": raise Stop(f"STOP: the stored file of {ad} is not as its entry names it (RR3)")
            if c is None:
                rec["verdict"] = "current text not formed"; rc = 1                              # RR3: no review on the stored text, back to Fable
            else:
                data = c.encode("utf-8"); h = sha_b(data); fn = f"{ad}_{h[:8]}.c"; tp = os.path.join(a.text_dir, fn)
                if os.path.exists(tp) and sha(tp) != h: raise Stop(f"STOP: a text file {fn} with other content exists (RR3)")
                os.makedirs(a.text_dir, exist_ok=True)
                if not os.path.exists(tp): open(tp, "xb").write(data)
                rec.update(current_decompilation_sha256=sha(tp), text_file=fn)
                s_eq = TF.literals(part) == TF.literals(c)                                      # RR5, TF6: with comments
                c_eq = row["code_literals_equal"]                                               # without comments
                rec.update(stored_and_current_string_literal_sets_equal=s_eq, code_level_equal=c_eq,
                           measurement_literal_fields={"literals_equal": row["literals_equal"], "literal_change": row["literal_change"]})
                if not c_eq: rec["verdict"] = "literal set differs in the code"; rc = 1        # back to Fable
                else: rec["verdict"] = "current text given"
        changed = TF._pins_after(a, res, ipath, sidx_path, proj_dir)                             # RR6
        sf_after = store_files_sha256(root)
        if sf_after != rec["pins"]["store_files_sha256_before"]: changed.append("files under functions")
        rec["pins"].update(index_sha256_after=res["index_sha256_after"], strings_index_sha256_after=res["strings_index_sha256_after"],
                           project_content_hash_after=res["project_content_hash_after"], store_files_sha256_after=sf_after,
                           program_sha256=res.get("program_sha256"), decompiler_limits=res.get("decompiler_limits"))
        if changed: rec["verdict"] = "CHANGED during the run: " + ", ".join(changed); rc = 1
    except Refused as e: rec["verdict"] = str(e); rc = 2
    except Stop as e: rec["verdict"] = str(e); rc = 3
    except TF.Refused as e: rec["verdict"] = str(e); rc = 2
    except TF.Stop as e: rec["verdict"] = str(e); rc = 3
    os.makedirs(a.out_dir, exist_ok=True)
    if not os.path.exists(out_path):
        json.dump(rec, open(out_path, "x", encoding="utf-8"), indent=1)
    print(f"review text {rec.get('function_entry')}: {rec['verdict']}"); print("record:", out_path)
    return rc, out_path


if __name__ == "__main__":
    sys.exit(main()[0])
