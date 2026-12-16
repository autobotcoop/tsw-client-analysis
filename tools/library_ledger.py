"""READ_ONLY with respect to the exe and the Ghidra project: checks LIBRARY_LEDGER.json (the library-candidate ledger,
a working convention outside the SOP status vocabulary; see the file's `convention`).

  tools\\.venv\\Scripts\\python.exe -I tools\\library_ledger.py            check: fields, labels, rules, derived counts
  tools\\.venv\\Scripts\\python.exe -I tools\\library_ledger.py --update   rewrite each entry's `derived` block
  tools\\.venv\\Scripts\\python.exe -I tools\\library_ledger.py --feed     list the entries that may feed a naming workflow

The derived counts come from the library naming / quarantine commit logs (C:\\TSW_Analysis\\Ledger\\library_*_COMMIT.json;
the latest log entry of an address decides its state) and the object column of tools/ghidra/libmatch_candidates.tsv.
Only VERIFIED_FUNCTION_MATCH entries are listed by --feed. Nothing here names a function."""
import sys, os, re, json, glob, hashlib, collections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = os.path.join(ROOT, "LIBRARY_LEDGER.json")
TSV = os.path.join(ROOT, "tools", "ghidra", "libmatch_candidates.tsv")
LOGS = r"C:\TSW_Analysis\Ledger"
LABELS = ("SCREENED_COMPONENT", "SOURCE_CANDIDATE", "BUILD_CANDIDATE", "REJECTED_SOURCE_OR_BUILD", "VERIFIED_OBJECT_PLACEMENT",
          "VERIFIED_FUNCTION_MATCH", "LOCAL_PATCH_HYPOTHESIS", "FAMILY_CONFIRMED_VERSION_UNRESOLVED")
ENTRY_LABELS = tuple(l for l in LABELS if l != "LOCAL_PATCH_HYPOTHESIS")       # a patch hypothesis lives inside an entry
REQUIRED = ("component_id", "component_family", "candidate_version_or_range", "claim", "label", "naming_workflow", "log_labels",
            "linkage", "candidate_source_location", "evidence_observed", "compiler_build_assumptions", "candidate_confidence",
            "source_archive_sha256", "build_recipe", "rejected", "patch_hypotheses", "notes_on_local_modifications")
PATCH_REQUIRED = ("label", "candidate_source", "difference_location", "target_behavior", "candidate_behavior", "patch_hypothesis",
                  "evidence", "in_build_recipe")
WORKFLOWS = ("library_match", "generated_protobuf")
HEX64 = re.compile(r"[0-9A-Fa-f]{64}")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def log_state():
    """{address: (state, log label)} from the commit logs in time order; state NAMED or QUARANTINED."""
    logs = sorted(glob.glob(os.path.join(LOGS, "library_*_COMMIT.json")), key=lambda p: re.search(r"_(\d{8}T\d{6}Z)_", p).group(1))
    if not logs: raise SystemExit(f"[STOP] no library commit logs in {LOGS}")
    st = {}
    for p in logs:
        for e in json.load(open(p, encoding="utf-8"))["entries"]:
            a = int(e["function_entry"], 16)
            if "quarantine" in os.path.basename(p): st[a] = ("QUARANTINED", st.get(a, (None, None))[1])
            elif e.get("result") == "PROMOTED": st[a] = ("NAMED", e["library"])
    return st, logs


def tsv_objects():
    """{address: {library label: object}} from the candidates file."""
    out = {}
    for line in open(TSV, encoding="utf-8"):
        if line.startswith("#") or line.startswith("address\t"): continue
        c = line.rstrip("\n").split("\t")
        out[int(c[0], 16)] = dict(zip(c[2].split(","), c[3].split(",")))
    return out


def derive(entries):
    st, logs = log_state(); obj = tsv_objects()
    by_label = collections.defaultdict(list)
    for a, (s, lab) in st.items(): by_label[(s, lab)].append(a)
    res = {}
    for e in entries:
        named = sorted(a for lab in e["log_labels"] for a in by_label.get(("NAMED", lab), []))
        quar = sorted(a for lab in e["log_labels"] for a in by_label.get(("QUARANTINED", lab), []))
        # a `<build>_headers` label (template / header code instantiated in that build's objects) is listed in the
        # candidates file under the build's own label
        o = lambda a, lab: obj.get(a, {}).get(lab) or obj.get(a, {}).get(lab[:-len("_headers")] if lab.endswith("_headers") else None)
        objs = collections.Counter(o(a, lab) for lab in e["log_labels"] for a in by_label.get(("NAMED", lab), []))
        no_obj = objs.pop(None, 0)
        res[e["component_id"]] = {"verified_function_count": len(named), "quarantined_count": len(quar),
                                  "matched_object_count": len(objs), "verified_objects": dict(sorted(objs.items())),
                                  "functions_without_candidate_object": no_obj}
    known = {lab for e in entries for lab in e["log_labels"]}
    unclaimed = sorted({lab for (_, lab) in by_label if lab not in known})
    meta = {"commit_logs": len(logs), "candidates_tsv_sha256": sha(TSV), "log_labels_without_entry": unclaimed}
    return res, meta


def check(L):
    bad = []
    if tuple(L.get("labels", ())) != LABELS: bad.append("labels list differs from the convention")
    ids = [e.get("component_id") for e in L["entries"]]
    if len(ids) != len(set(ids)): bad.append("duplicate component_id")
    seen_labels = collections.Counter()
    for e in L["entries"]:
        cid = e.get("component_id", "?")
        for k in REQUIRED:
            if k not in e: bad.append(f"{cid}: missing {k}")
        lab = e.get("label")
        if lab not in ENTRY_LABELS: bad.append(f"{cid}: label {lab!r} not an entry label"); continue
        for lab_ in e.get("log_labels", []):
            if lab_ in seen_labels: bad.append(f"{cid}: log label {lab_} also in another entry")
            seen_labels[lab_] += 1
        h = e.get("source_archive_sha256")
        if h is not None and not HEX64.fullmatch(h): bad.append(f"{cid}: source_archive_sha256 is not a SHA-256")
        if lab == "VERIFIED_FUNCTION_MATCH":
            if e.get("naming_workflow") not in WORKFLOWS: bad.append(f"{cid}: VERIFIED_FUNCTION_MATCH needs a naming_workflow of {WORKFLOWS}")
            if not e.get("log_labels"): bad.append(f"{cid}: VERIFIED_FUNCTION_MATCH needs log_labels")
            if not e.get("build_recipe"): bad.append(f"{cid}: VERIFIED_FUNCTION_MATCH needs a build_recipe")
            if e.get("naming_workflow") == "library_match" and h is None and not e.get("source_inputs_sha256"):
                bad.append(f"{cid}: a library match needs source_archive_sha256 or source_inputs_sha256")
            if (e.get("derived") or {}).get("verified_function_count", 0) <= 0: bad.append(f"{cid}: no verified function in the logs")
        else:
            if e.get("naming_workflow") is not None: bad.append(f"{cid}: only VERIFIED_FUNCTION_MATCH may carry a naming_workflow")
            if e.get("log_labels"): bad.append(f"{cid}: only VERIFIED_FUNCTION_MATCH may carry log_labels")
        if lab == "FAMILY_CONFIRMED_VERSION_UNRESOLVED" and not e.get("reason_version_unresolved"):
            bad.append(f"{cid}: FAMILY_CONFIRMED_VERSION_UNRESOLVED needs reason_version_unresolved")
        if lab == "REJECTED_SOURCE_OR_BUILD" and not e.get("rejection_reason"): bad.append(f"{cid}: rejected entry needs rejection_reason")
        for r in e.get("rejected", []):
            if not r.get("candidate") or not r.get("reason"): bad.append(f"{cid}: rejected item needs candidate and reason")
        for p in e.get("patch_hypotheses", []):
            miss = [k for k in PATCH_REQUIRED if k not in p]
            if miss: bad.append(f"{cid}: patch hypothesis missing {miss}")
            if p.get("label") != "LOCAL_PATCH_HYPOTHESIS": bad.append(f"{cid}: patch hypothesis label must be LOCAL_PATCH_HYPOTHESIS")
            if type(p.get("in_build_recipe")) is not bool: bad.append(f"{cid}: in_build_recipe must be true or false")
    return bad


def main():
    L = json.load(open(LEDGER, encoding="utf-8"))
    res, meta = derive(L["entries"])
    if "--update" in sys.argv:
        for e in L["entries"]: e["derived"] = res[e["component_id"]]
        L["derived_meta"] = meta
        json.dump(L, open(LEDGER, "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False); open(LEDGER, "a").write("\n")
        print("derived blocks written")
    stale = [e["component_id"] for e in L["entries"] if e.get("derived") != res[e["component_id"]]]
    if L.get("derived_meta") != meta: stale.append("derived_meta")
    bad = check(L) + [f"derived block not current: {s} (run --update)" for s in stale]
    if meta["log_labels_without_entry"]: bad.append(f"log labels without a ledger entry: {meta['log_labels_without_entry']}")
    cnt = collections.Counter(e["label"] for e in L["entries"])
    print("entries", len(L["entries"]), dict(sorted(cnt.items())))
    print("verified functions", sum(r["verified_function_count"] for r in res.values()), "| quarantined",
          sum(r["quarantined_count"] for r in res.values()), "| verified objects", sum(r["matched_object_count"] for r in res.values()))
    if "--feed" in sys.argv:
        for e in L["entries"]:
            if e["label"] == "VERIFIED_FUNCTION_MATCH":
                print(f"  FEED {e['component_id']:<20} {e['naming_workflow']:<19} {', '.join(e['log_labels'])}")
    for b in bad: print("PROBLEM", b)
    print("OK" if not bad else f"{len(bad)} problem(s)")
    sys.exit(0 if not bad else 1)


if __name__ == "__main__":
    main()
