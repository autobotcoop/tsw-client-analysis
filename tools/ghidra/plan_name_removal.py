# @runtime PyGhidra
"""SOP-REV-001 Phase 5 planner (READ_ONLY): list every function in the Ghidra project that carries a name from our
name lists, with its SOP Section 8 status, the anchor evidence found, and the planned action RESET_TO_DEFAULT.

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\plan_name_removal.py

Reads (never writes) ghidra_project/TSW.gpr; close the Ghidra GUI and any other script using the project first.
Writes C:\\TSW_Analysis\\Ledger\\name_removal_plan_<UTC timestamp>.json and prints the counts.

Inputs
  - the Ghidra program (opened read-only); its executable SHA-256 must equal the locked binary hash, else it stops
  - name lists, both the working copy and the committed HEAD version (the project was named from HEAD):
    tools/ghidra/{corrections,as_names,net_names,as_impl_names,debug_names,rtti_names,ctor_names,source_names}.tsv
  - evidence: the exe (RTTI vtables, vtable stores), strings_index.json, tools/ghidra/capture_classes.json
"Ours" = a USER_DEFINED function name that equals a name in one of those lists. Other user-defined names are only
listed under not_from_lists and are not touched. A function with a formal name
today stands there too, marked has_formal_name.

Status rules (SOP Section 8 and the Phase 5 tree, applied literally):
  QUARANTINED_SHARED_ICF   the address is bound from more than one distinct (class, vtable offset, slot), or its own
                           strings reference more than one .cpp file (the SOP tree treats both as a collision,
                           whether the cause is folding or inheritance)
  CANDIDATE_PENDING_GATES  exactly one (class, slot) vtable binding, not ICF
  [UNRESOLVED]             everything else; the reason names the missing anchors
No name here has had its decompiled code read, Phase 7 gates run, or a user COMMIT, so every record's action is
RESET_TO_DEFAULT. Anchors (SOP Section 2.2): Identity = RTTI vtable of the claimed class or the function's own log
string naming it; Source = the function's own .cpp path string (inside that file's address cluster); Mechanical = the
class's vtable-store sequence in the function, or a byte-exact capture decode of the message it reads. Registration
and call-graph evidence is recorded under other_evidence and not mapped to an anchor.
"""
import os, re, sys, json, hashlib, subprocess, datetime, collections, importlib.util, io, contextlib

PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
P = lambda *a: os.path.join(PROJ, *a)
GH = P("tools", "ghidra")
GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
LEDGER = r"C:\TSW_Analysis\Ledger"
LOCKED_SHA256 = "03210db99f45306e61dbdeefe32293cd298dda546532bf918ba2aec8ecf1c87d"
LISTS = ["corrections.tsv", "as_names.tsv", "net_names.tsv", "as_impl_names.tsv", "debug_names.tsv",
         "rtti_names.tsv", "ctor_names.tsv", "source_names.tsv"]
SCRIPT = "tools/ghidra/plan_name_removal.py"
sys.path.insert(0, GH)
import sop_gates as S


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    with contextlib.redirect_stdout(io.StringIO()):
        spec.loader.exec_module(m)          # the generators write their lists only when run as main
    return m


def list_versions():
    """{full name: set(list file)} from the working copies and the HEAD versions; plus input provenance."""
    head = subprocess.run(["git", "-C", PROJ, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    names, inputs = collections.defaultdict(set), []
    for fn in LISTS:
        texts = []
        work = open(os.path.join(GH, fn), "rb").read()
        texts.append(("working copy", work))
        r = subprocess.run(["git", "-C", PROJ, "show", f"HEAD:tools/ghidra/{fn}"], capture_output=True)
        if r.returncode == 0: texts.append((f"HEAD {head}", r.stdout))
        for ver, raw in texts:
            inputs.append({"file": f"tools/ghidra/{fn}", "version": ver, "sha256": hashlib.sha256(raw).hexdigest()})
            for line in raw.decode("utf-8").splitlines():
                if line.startswith("#") or not line.strip(): continue
                a, ns, name = (line.split("\t") + ["", ""])[:3]
                if name == "<default>":
                    names[ns].add(fn)                 # a wrong name being removed: still ours
                else:
                    names[f"{ns}::{name}" if ns else name].add(fn)
    return names, inputs


def norm(cls):
    c = cls.split("::")[-1]
    c = re.sub(r"_[a-zA-Z]$", "", c)
    return c.replace("_", "").lower()


def run_planner():
    rn = load_module("rn", os.path.join(GH, "rtti_names.py"))
    cd = load_module("cd", os.path.join(GH, "ctor_dtor_names.py"))
    dn = load_module("dn", os.path.join(GH, "debug_string_names.py"))
    sf = load_module("sf", os.path.join(GH, "source_file_names.py"))
    nn = load_module("nn", os.path.join(GH, "build_net_names.py"))
    capf = os.path.join(GH, "capture_classes.json")
    cap = json.load(open(capf, encoding="utf-8-sig")) if os.path.exists(capf) else {"classes": {}}
    cap_ok = {c for c, v in cap["classes"].items() if v.get("total") and v.get("exact") == v.get("total")}
    names, inputs = list_versions()
    formal = S._formal_names({})
    asmap = json.load(open(P("as_native_map.json"), encoding="utf-8-sig"))["classes"]
    as_reg = set()
    for c in asmap:
        as_reg |= {int(f, 16) for f in c.get("class_decl_functions") or []}
        as_reg |= {int(m["handler"], 16) for m in c.get("methods", []) if m.get("status") == "resolved" and m.get("handler")}

    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    from ghidra.program.model.symbol import SourceType

    proj = GhidraProject.openProject(P("ghidra_project"), "TSW", False)
    try:
        pname = list(proj.getRootFolder().getFiles())[0].getName()
        prog = proj.openProgram("/", pname, True)                      # read-only
        sha = (prog.getExecutableSHA256() or "").lower()
        if sha != LOCKED_SHA256:
            raise SystemExit(f"[SCHEMA_MISMATCH] program SHA-256 {sha} != locked {LOCKED_SHA256}; stopping")
        records, not_ours, user_defined = [], [], 0
        for f in prog.getFunctionManager().getFunctions(True):
            if f.getSymbol().getSource() != SourceType.USER_DEFINED: continue
            user_defined += 1
            a = f.getEntryPoint().getOffset(); full = f.getName(True)
            if full not in names or a in formal:
                row = {"function_entry": f"{a:08X}", "current_name": full}
                if full in names: row["has_formal_name"] = True
                not_ours.append(row); continue
            lists = sorted(names[full])
            ns = full.rsplit("::", 1)[0] if "::" in full else ""
            cls = ns.split("::")[-1] if ns else ""
            # --- evidence ---
            binds = sorted({(c, o, s) for c, o, s in rn.vt_slots.get(a, ())})
            stems = sorted(sf.files_of.get(a, ()))
            strong = sorted(n for n in dn.cand.get(a, ()) if len(dn.users[n]) == 1 and not dn.assert_only(a, n))
            identity, source, mechanical, other = [], [], [], []
            if cls and any(norm(c) == norm(cls) for c, _, _ in binds):
                identity.append(f"RTTI vtable of {cls}")
            for s in strong:
                if s == full or s.split("::")[-2:] == full.split("::")[-2:] or \
                   ("::" in s and cls and norm(s.rsplit("::", 1)[0]) == norm(cls)):
                    identity.append(f"own log string '{s}('")
            if ns.startswith("Src::"):
                stem = ns.split("::", 1)[1].lower()
                if stem in stems and a in sf.home.get(stem, ()): source.append(f"own path string {stem}.cpp, in its cluster")
            elif len(stems) == 1 and a in sf.home.get(stems[0], ()):
                source.append(f"own path string {stems[0]}.cpp, in its cluster")
            ok = cd.order_kind.get(a)
            if ok and cls and norm(ok[1]) == norm(cls):
                mechanical.append(f"vtable-store sequence of {ok[1]} ({ok[0]})")
            o = nn.origin.get(a, "")
            if o.startswith("iir:") and o[4:] in cap_ok:
                mechanical.append(f"byte-exact capture decode of {o[4:]}")
            if a in as_reg: other.append("UI registration binds this handler")
            if cd.call_kind.get(a): other.append(f"call evidence: {cd.call_kind[a]}")
            if "as_impl_names.tsv" in lists: other.append("single candidate callee of a UI handler")
            # --- status ---
            missing = [k for k, v in (("Identity", identity), ("Source", source), ("Mechanical", mechanical)) if not v]
            if len(binds) > 1 or len(stems) > 1:
                status = "QUARANTINED_SHARED_ICF"
                reason = (f"bound from {len(binds)} distinct (class, offset, slot)" if len(binds) > 1 else "") + \
                         ("; " if len(binds) > 1 and len(stems) > 1 else "") + \
                         (f"references {len(stems)} .cpp files" if len(stems) > 1 else "")
            elif len(binds) == 1:
                status = "CANDIDATE_PENDING_GATES"
                reason = f"single vtable binding {binds[0][0]} slot {binds[0][2]}" + \
                         (f"; missing anchors: {', '.join(missing)}" if missing else "; all three anchors present")
            else:
                status = "[UNRESOLVED]"
                reason = f"missing anchors: {', '.join(missing)}" if missing else "all three anchors present"
            reason += "; decompiled code not read, Phase 7 gates not run, no COMMIT"
            records.append({"function_entry": f"{a:08X}", "current_name": full, "name_lists": lists,
                            "status": status, "reason": reason, "action": "RESET_TO_DEFAULT",
                            "anchors": {"identity": identity, "source": source, "mechanical": mechanical},
                            "other_evidence": other,
                            "vtable_bindings": [f"{c}+{o:x}[{s}]" for c, o, s in binds][:8],
                            "source_files": stems})
        proj.close(prog)
    finally:
        proj.close()

    by_list = collections.Counter(r["name_lists"][0] for r in records)
    by_status = collections.Counter(r["status"] for r in records)
    by_anchor = collections.Counter("".join(k[0].upper() if r["anchors"][k] else "-" for k in ("identity", "source", "mechanical"))
                                    for r in records)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    plan = {
        "artifact_type": "name_removal_plan",
        "provenance": {"program_name": pname, "program_sha256": sha, "script_name": SCRIPT, "run_mode": "READ_ONLY",
                       "project": P("ghidra_project", "TSW.gpr"), "generated_utc": stamp, "inputs": inputs},
        "scope": {"phase": "5", "objective": "list every function named from our name lists, with SOP status, for reset "
                  "to the default name by a separate committer", "mutation_policy": "READ_ONLY"},
        "count_verification": {"user_defined_functions": user_defined, "records": len(records),
                               "not_from_lists": len(not_ours), "records_by_first_list": dict(by_list),
                               "records_by_status": dict(by_status),
                               "records_by_anchor_pattern_ISM": dict(by_anchor),
                               "accounting_matches": user_defined == len(records) + len(not_ours)},
        "records": records,
        "not_from_lists": not_ours,
        "non_actions": ["no Ghidra change (read-only)", "comments, data labels and namespaces are not listed",
                        "names not equal to a list name are not planned for reset",
                        "anchor mapping of registration / call-graph evidence is left to the user"],
    }
    os.makedirs(LEDGER, exist_ok=True)
    out = os.path.join(LEDGER, f"name_removal_plan_{stamp}.json")
    raw = json.dumps(plan, indent=1).encode("utf-8")
    open(out, "wb").write(raw)
    print(f"program {pname}  sha256 {sha}  run_mode READ_ONLY")
    print(f"user-defined function names: {user_defined:,}; from our lists (records): {len(records):,}; "
          f"not from lists: {len(not_ours):,}; accounting matches: {user_defined == len(records) + len(not_ours)}")
    print("records by first list: " + ", ".join(f"{k} {v:,}" for k, v in by_list.most_common()))
    print("records by status: " + ", ".join(f"{k} {v:,}" for k, v in by_status.most_common()))
    print("anchor pattern (Identity/Source/Mechanical): " + ", ".join(f"{k} {v:,}" for k, v in by_anchor.most_common()))
    print(f"plan: {out}\nplan sha256: {hashlib.sha256(raw).hexdigest()}")


if __name__ == "__main__":
    run_planner()
