"""READ_ONLY on the store: the disposition file of the ruling on r100 and r101 (case DL1 of HISTORY.md line 1168 (x); casts (c66),
(c69)-(c71)), written once from the merged result of the full-store freshness measurement and its rows file, both pinned by SHA-256.
The file `Ledger\\r137_r100_disposition_<UTC>.json` holds: `artifact` r137_r100_disposition; `rulings`, the two ruling files by name and
full SHA-256; `measurement`, the merged result's name and SHA-256, its rows file's SHA-256, its index hash, string-index hash and project
content hash; `parts` A (`refresh`; the rows with `literal_change` code), B (`keep and report`; comments_only), C (`repair string
index`; string_index), D (`longer-deadline attempt`; the row of the class not_decompiled) and E (`longer-deadline attempt`; the rows of
the class no_stored_text), every address with the three literal counts of its row where the row has them; `obsolete_entries`, the
addresses of the rows of the class no_function; `long_deadline_seconds` 600 with its source, the header line of the stored file of the
address of D. STOP (nothing written, exit code 1) unless the parts hold the expected numbers of addresses (694, 77, 268, 1 and 10 on the
game; `--expect` for a fixture), are disjoint, A to D together are the addresses of `disposition_required`, no part holds an obsolete
entry, and the stored file of the address of D holds the header line. No literal and no name is written.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_r100_disposition.py --merge <merged result> <sha256>
        --ruling <ruling file 1> <sha256> --ruling <ruling file 2> <sha256> [--decomp-root <folder>] [--out-dir <folder>]
        [--expect <A> <B> <C> <D> <E>]
Exit codes: 0 written; 1 STOP; 2 refused (a pin)."""
import os, sys, json, hashlib, argparse, datetime

GAME_COUNTS = (694, 77, 268, 1, 10)
HEADER_LINE = "// analysis_profile: retry with a 600s deadline"
LONG_DEADLINE = 600
LEDGER = r"C:\TSW_Analysis\Ledger"; DECOMP = r"C:\TSW_Analysis\ghidra_work\decomp_raw"
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


class Stop(Exception): pass
class Refused(Exception): pass


def build(merge_path, merge_sha, rulings, decomp_root, expect):
    if not os.path.isfile(merge_path) or sha(merge_path) != merge_sha.lower(): raise Refused("refused: the merged result does not have the SHA-256 given")
    for p, h in rulings:
        if not os.path.isfile(p) or sha(p) != h.lower(): raise Refused(f"refused: the ruling file {os.path.basename(p)} does not have the SHA-256 given")
    if len(rulings) != 2: raise Refused("refused: two ruling files are needed")
    m = json.load(open(merge_path, encoding="utf-8"))
    if m.get("artifact") != "r137_text_freshness_merge" or m.get("verdict") != "complete": raise Refused("refused: not a complete merged result")
    rp = os.path.join(os.path.dirname(merge_path), m["rows_file"]["file"])
    if not os.path.isfile(rp) or sha(rp) != m["rows_file"]["sha256"]: raise Refused("refused: the rows file does not have the SHA-256 the merged result names")
    rows = [json.loads(l) for l in open(rp, encoding="utf-8") if l.strip()]
    sel = {"A": lambda r: r.get("literal_change") == "code", "B": lambda r: r.get("literal_change") == "comments_only",
           "C": lambda r: r.get("literal_change") == "string_index", "D": lambda r: r.get("class") == "not_decompiled",
           "E": lambda r: r.get("class") == "no_stored_text"}
    action = {"A": "refresh", "B": "keep and report", "C": "repair string index", "D": "longer-deadline attempt", "E": "longer-deadline attempt"}
    parts = {}
    for k in "ABCDE":
        lst = []
        for r in rows:
            if sel[k](r):
                item = {"address": r["address"]}
                if isinstance(r.get("literal_counts"), dict): item["literal_counts"] = {x: r["literal_counts"].get(x) for x in ("stored", "string_index", "new")}
                lst.append(item)
        parts[k] = {"action": action[k], "addresses": lst}
    got = tuple(len(parts[k]["addresses"]) for k in "ABCDE")
    if got != tuple(expect): raise Stop(f"STOP: the parts hold {got}, not {tuple(expect)} (DL1)")
    sets = {k: [x["address"] for x in parts[k]["addresses"]] for k in "ABCDE"}
    allp = [a for k in "ABCDE" for a in sets[k]]
    if len(allp) != len(set(allp)): raise Stop("STOP: the parts are not disjoint (DL1)")
    disp = sorted(x["address"] for x in m.get("disposition_required") or [])
    if sorted(sets["A"] + sets["B"] + sets["C"] + sets["D"]) != disp: raise Stop("STOP: A to D together are not the addresses of disposition_required (DL1)")
    obsolete = sorted({r["address"] for r in rows if r.get("class") == "no_function"})
    if set(allp) & set(obsolete): raise Stop(f"STOP: a part holds an obsolete entry: {sorted(set(allp) & set(obsolete))[:5]} (DL1)")
    idx = json.load(open(os.path.join(decomp_root, "decompile-index.json"), encoding="utf-8"))
    ents = [e for e in idx["functions"] if e.get("address") in sets["D"]]
    if len(ents) != 1 or not ents[0].get("relative_path"): raise Stop("STOP: the address of D has not exactly one index entry with a stored file (DL1)")
    fp = os.path.join(decomp_root, *ents[0]["relative_path"].split("/"))
    head = [l.rstrip("\r\n") for l in open(fp, encoding="utf-8", errors="replace")][:40] if os.path.isfile(fp) else []
    if HEADER_LINE not in head: raise Stop("STOP: the stored file of the address of D does not hold the header line of the deadline (DL1)")
    return {"artifact": "r137_r100_disposition",
            "rulings": [{"file": os.path.basename(p), "sha256": sha(p)} for p, _ in rulings],
            "measurement": {"file": os.path.basename(merge_path), "sha256": merge_sha.lower(), "rows_sha256": m["rows_file"]["sha256"],
                            "index_sha256": m.get("index_sha256"), "strings_index_sha256": m.get("strings_index_sha256"),
                            "project_content_hash": m.get("project_content_hash")},
            "parts": parts, "counts": dict(zip("ABCDE", got)), "obsolete_entries": obsolete,
            "long_deadline_seconds": LONG_DEADLINE,
            "long_deadline_source": {"address": sets["D"][0], "file": ents[0]["relative_path"], "header_line": HEADER_LINE}}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--merge", nargs=2, required=True); ap.add_argument("--ruling", nargs=2, action="append", default=[])
    ap.add_argument("--decomp-root", default=DECOMP); ap.add_argument("--out-dir", default=LEDGER); ap.add_argument("--expect", nargs=5, type=int, default=list(GAME_COUNTS))
    a = ap.parse_args()
    try:
        d = build(a.merge[0], a.merge[1], [tuple(x) for x in a.ruling], a.decomp_root, a.expect)
    except Refused as e: print(str(e)); sys.exit(2)
    except Stop as e: print(str(e)); sys.exit(1)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    d = {"utc": utc, "script_sha256": sha(os.path.abspath(__file__)), **d}
    os.makedirs(a.out_dir, exist_ok=True)
    out = os.path.join(a.out_dir, f"r137_r100_disposition_{utc}.json")
    json.dump(d, open(out, "x", encoding="utf-8"), indent=1)
    print("written; parts", d["counts"], "| obsolete", len(d["obsolete_entries"])); print(out, sha(out)[:8]); sys.exit(0)


if __name__ == "__main__":
    main()
