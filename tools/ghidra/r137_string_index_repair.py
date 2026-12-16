"""The repair of part C of the ruling on r100 and r101 (cases SR1-SR5 of HISTORY.md line 1168 ("Reviewer ruling on r100 and r101
RECORDED") (x); cast (c70)): for every address of part C of a pinned disposition file, the string-index entry is made exactly the
stored file's string-literal set, items added and removed by the rules of LR6. Opens no project; writes the string index alone
(and, on a write, a copy of it beside it and the sets file under the decomp root); the index and every stored file are read only.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_string_index_repair.py --list <disposition file> <its SHA-256>
                                              [--write --rehearsal <rehearsal result> <its SHA-256>]
    Fixtures only: --decomp-root <folder> --strings-index <file> --rulings-dir <folder> (all three together) [--out-dir <folder>]
                   [--test-hook touch-file] (opus-derived: a stored file changed after the write, so that SR5's check of the
                   files can be seen to fail)

SR1 the list's pins as LR1 (its SHA-256, `artifact` r137_r100_disposition, its two ruling files present with the SHA-256 it
    names); the targets are exactly part C; a target among the list's `obsolete_entries` -> STOP. Without `--write` a rehearsal
    (verdict `rehearsal held`, nothing written); `--write` only with `--rehearsal` of this list, of this script, with that
    verdict and with the index and string-index hashes as they are now; a write STOPs before any write unless every target's
    new set has the rehearsal's SHA-256.
SR2 per target: one index entry, of the status `written`; the file of the entry's hash with the pseudocode line; the counts of
    the stored set S and of the listed set X equal to the row's; S not X. Else STOP, nothing written.
SR3 the listed set of every target becomes S (missing items added, stale items removed; LR6 by `decompile_repaired.string_index_update`).
SR4 per address: the file's SHA-256 before and after, the counts of X before and after, `added`, `removed`, the SHA-256 of both
    sets and the fault by the counts (`index lists nothing`, `index lists more`, `index lists fewer`, `same count, other set`);
    the sets in `<decomp root>\\refresh_literal_sets\\r137_string_index_repair_<UTC>.sets.json`; the totals by fault, which must add
    up to the targets, else STOP; no literal in the result.
SR5 a copy of the string index beside it first (`strings_index.before-repair-<UTC>.json`); after the write every target's listed
    set is S, every other address's items and `labels` equal, the index's SHA-256 equal, the manifest of `functions` equal line
    for line; the verdict `repaired and verified`.
Exit codes: 0 rehearsal held / repaired and verified; 2 refused; 3 STOP, nothing written; 1 a failure after a write (nothing retried,
nothing restored). Result: <out-dir, default C:\\TSW_Analysis\\Ledger>\\r137_string_index_repair_<UTC>.json (never overwritten)."""
import os, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import sop_gates as S
from decompile_repaired import string_index_update, literals, set_sha, functions_manifest, MARK, LIST_ARTIFACT, RULINGS_DIR

ARTIFACT = "r137_string_index_repair"
FAULTS = ("index lists nothing", "index lists more", "index lists fewer", "same count, other set")
sha_b = lambda b: hashlib.sha256(b).hexdigest()
sha = lambda p: sha_b(open(p, "rb").read())


class Refused(Exception): pass          # exit 2
class Stop(Exception): pass             # exit 3, nothing written
class AfterWrite(Exception): pass       # exit 1


def fault(stored, listed):
    """SR4: the fault of an entry by the counts (S is not X)"""
    if not listed: return FAULTS[0]
    if len(listed) > len(stored): return FAULTS[1]
    if len(listed) < len(stored): return FAULTS[2]
    return FAULTS[3]


def fault_totals(rows, n):
    tot = {w: sum(1 for r in rows if r["fault"] == w) for w in FAULTS}
    if sum(tot.values()) != n: raise Stop(f"STOP: the totals by fault add up to {sum(tot.values())}, not to the {n} targets (SR4)")
    return tot


def check_list(path, given, rulings_dir):
    """SR1: the pins as LR1; -> (file, {address: row counts} in the list's order, SHA-256)"""
    blob = open(path, "rb").read()
    if sha_b(blob) != str(given).lower(): raise Refused(f"refused: the disposition file's SHA-256 {sha_b(blob)[:8]} is not the one given (SR1)")
    d = json.loads(blob.decode("utf-8"))
    if d.get("artifact") != LIST_ARTIFACT: raise Refused(f"refused: the list's artifact is {str(d.get('artifact'))[:40]!r}, not {LIST_ARTIFACT} (SR1)")
    rl = d.get("rulings")
    if not isinstance(rl, list) or len(rl) != 2: raise Refused("refused: the list does not name two ruling files (SR1)")
    for r in rl:
        rp = os.path.join(rulings_dir, os.path.basename(str(r.get("file"))))
        if not os.path.isfile(rp): raise Refused(f"refused: the ruling file {os.path.basename(rp)} of the list is missing (SR1)")
        if sha(rp) != str(r.get("sha256")).lower(): raise Refused(f"refused: the ruling file {os.path.basename(rp)} does not have the SHA-256 the list names (SR1)")
    pc = (d.get("parts") or {}).get("C") or {}
    if pc.get("action") != "repair string index" or not pc.get("addresses"): raise Refused("refused: the list holds no part C to repair (SR1)")
    rows = {}
    for it in pc["addresses"]:
        lc = it.get("literal_counts")
        if not isinstance(lc, dict) or not all(isinstance(lc.get(k), int) for k in ("stored", "string_index")):
            raise Refused(f"refused: the row of {it.get('address')} in part C lacks its literal counts (SR1)")
        ad = str(it["address"])
        if ad in rows: raise Refused(f"refused: {ad} stands twice in part C (SR1)")
        rows[ad] = {"stored": lc["stored"], "string_index": lc["string_index"]}
    obsolete = set(d.get("obsolete_entries") or [])
    hit = sorted(set(rows) & obsolete)
    if hit: raise Stop(f"STOP: {len(hit)} target(s) of part C among the list's obsolete entries, first {hit[0]} (SR1)")
    return d, rows, sha_b(blob)


def run(a, res, utc):
    fixture = a.decomp_root is not None
    if (a.decomp_root is None) != (a.strings_index is None) or (a.decomp_root is None) != (a.rulings_dir is None):
        raise Refused("refused: --decomp-root, --strings-index and --rulings-dir are given together, on fixtures alone")
    if a.test_hook and not fixture: raise Refused("refused: --test-hook only on a fixture store")
    if a.write and not a.rehearsal: raise Refused("refused: --write needs --rehearsal <result> <its SHA-256> (SR1)")
    if a.rehearsal and not a.write: raise Refused("refused: --rehearsal is taken only with --write (SR1)")
    d, rows, list_sha = check_list(a.list[0], a.list[1], a.rulings_dir or RULINGS_DIR)
    targets = list(rows)
    root = os.path.abspath(a.decomp_root or S.P("decomp_raw")); sidx_path = os.path.abspath(a.strings_index or S.P("strings_index.json"))
    ipath = os.path.join(root, "decompile-index.json")
    res.update(mode="write" if a.write else "rehearsal", fixture=fixture, list={"file": os.path.abspath(a.list[0]), "sha256": list_sha},
               rulings=d["rulings"], targets=len(targets))
    idx_raw = open(ipath, "rb").read(); sidx_raw = open(sidx_path, "rb").read()
    now = {"index_sha256": sha_b(idx_raw), "strings_index_sha256": sha_b(sidx_raw)}
    res["state_before"] = now
    reh = None
    if a.write:
        blob = open(a.rehearsal[0], "rb").read()
        if sha_b(blob) != a.rehearsal[1].lower(): raise Refused(f"refused: the rehearsal's SHA-256 {sha_b(blob)[:8]} is not the one given (SR1)")
        reh = json.loads(blob.decode("utf-8"))
        if reh.get("artifact") != ARTIFACT or reh.get("mode") != "rehearsal": raise Refused("refused: not a rehearsal of the repair (SR1)")
        if (reh.get("list") or {}).get("sha256") != list_sha: raise Refused("refused: the rehearsal is not of this list (SR1)")
        if reh.get("script_sha256") != sha(os.path.abspath(__file__)): raise Refused("refused: the rehearsal is not of this script (SR1)")
        if reh.get("verdict") != "rehearsal held": raise Refused("refused: the rehearsal's verdict is not `rehearsal held` (SR1)")
        if reh.get("state_before") != now: raise Refused("refused: the index or string-index hash is not the rehearsal's (SR1)")
        if reh.get("fixture") != fixture: raise Refused("refused: the rehearsal is of another store (SR1)")
        res["rehearsal"] = {"file": os.path.basename(a.rehearsal[0]), "sha256": a.rehearsal[1].lower()}
    # SR2: the state of every target
    idx = json.loads(idx_raw.decode("utf-8-sig")); sfull = json.loads(sidx_raw.decode("utf-8")); strings = sfull["strings"]
    want = set(targets); listed = {ad: set() for ad in targets}; at = {}
    for lit, ads in strings.items():
        for ad in ads:
            if ad in listed: listed[ad].add(lit)
    for k, e in enumerate(idx["functions"]):
        if e.get("address") in want: at.setdefault(e["address"], []).append(k)
    st = {}
    for ad in targets:
        ents = at.get(ad, [])
        if len(ents) != 1: raise Stop(f"STOP: the index holds {len(ents)} entries for {ad} (SR2)")
        e = idx["functions"][ents[0]]
        if e.get("status") != "written": raise Stop(f"STOP: the index entry of {ad} is not of the status written (SR2)")
        fp = os.path.join(root, *str(e.get("relative_path") or "").split("/"))
        if not e.get("relative_path") or not os.path.isfile(fp): raise Stop(f"STOP: the stored file of {ad} is missing (SR2)")
        if sha(fp) != e.get("sha256"): raise Stop(f"STOP: the stored file of {ad} does not have the entry's SHA-256 (SR2)")
        text = open(fp, encoding="utf-8", errors="replace").read()
        if MARK not in text.splitlines(): raise Stop(f"STOP: the stored file of {ad} lacks the pseudocode line (SR2)")
        s_set, x_set = literals(text), listed[ad]
        if len(s_set) != rows[ad]["stored"] or len(x_set) != rows[ad]["string_index"]:
            raise Stop(f"STOP: the stored and listed counts of {ad} ({len(s_set)}, {len(x_set)}) are not the row's (SR2)")
        if s_set == x_set: raise Stop(f"STOP: the string index already lists the stored file's set for {ad} (SR2)")
        st[ad] = {"path": fp, "file_sha256": e["sha256"], "S": s_set, "X": set(x_set)}
    # SR3 and SR4, formed before any write
    new_strings = string_index_update(strings, {ad: st[ad]["S"] for ad in targets})
    out_rows = []
    for ad in targets:
        S_, X_ = st[ad]["S"], st[ad]["X"]
        out_rows.append({"address": ad, "file_sha256_before": st[ad]["file_sha256"], "listed_count_before": len(X_), "listed_count_after": len(S_),
                         "stored_count": len(S_), "added": len(S_ - X_), "removed": len(X_ - S_),
                         "set_sha256_before": set_sha(X_), "set_sha256_after": set_sha(S_), "fault": fault(S_, X_)})
    res["totals_by_fault"] = fault_totals(out_rows, len(targets))
    if not a.write:
        res["rows"] = out_rows
        after = {"index_sha256": sha(ipath), "strings_index_sha256": sha(sidx_path)}
        res["state_after"] = after; res["store_unchanged"] = after == now
        if res["store_unchanged"]: res["verdict"] = "rehearsal held"; return 0
        res["verdict"] = "FAILURE in the rehearsal: the store changed"; return 1
    rr = {r.get("address"): r.get("set_sha256_after") for r in reh.get("rows") or []}
    if sorted(rr) != sorted(targets): raise Stop("STOP: the rehearsal's addresses are not the targets (SR1)")
    for r in out_rows:
        if rr[r["address"]] != r["set_sha256_after"]: raise Stop(f"STOP: the new set of {r['address']} is not the one the rehearsal formed; nothing written (SR1)")
    # SR5: every name formed first, then the copy, the sets file, the string index
    sbak = os.path.join(os.path.dirname(sidx_path), f"strings_index.before-repair-{utc}.json")
    sdir = os.path.join(root, "refresh_literal_sets"); spath = os.path.join(sdir, f"{ARTIFACT}_{utc}.sets.json")
    for p in (sbak, spath):
        if os.path.exists(p): raise Stop(f"STOP: the name {os.path.basename(p)} exists (SR5)")
    other_before = {}
    for lit, ads in strings.items():
        for ad in ads:
            if ad not in want: other_before.setdefault(ad, set()).add(lit)
    man_before = functions_manifest(root)
    sets_doc = {"artifact": f"{ARTIFACT}_literal_sets", "result": f"{ARTIFACT}_{utc}.json", "list_sha256": list_sha,
                "functions": {ad: {"stored": sorted(st[ad]["S"]), "string_index_old": sorted(st[ad]["X"]), "string_index_new": sorted(st[ad]["S"])} for ad in targets}}
    try:
        open(sbak, "xb").write(sidx_raw)
        os.makedirs(sdir, exist_ok=True)
        open(spath, "x", encoding="utf-8", newline="\n").write(json.dumps(sets_doc, indent=1))
        sdoc = dict(sfull); sdoc["strings"] = new_strings
        tmp = sidx_path + ".tmp_repair"
        open(tmp, "w").write(json.dumps(sdoc)); os.replace(tmp, sidx_path)          # as tools/build_string_index.py writes it
    except Exception as e:
        raise AfterWrite(f"{type(e).__name__}: {str(e)[:200]}")
    if a.test_hook == "touch-file": open(st[targets[0]]["path"], "a").write("\n")       # fixture only (opus-derived): a stored file changed
    s2 = json.load(open(sidx_path, encoding="utf-8"))
    listed2, other_after = {ad: set() for ad in targets}, {}
    for lit, ads in s2["strings"].items():
        for ad in ads:
            if ad in want: listed2[ad].add(lit)
            else: other_after.setdefault(ad, set()).add(lit)
    for r in out_rows:
        r["file_sha256_after"] = sha(st[r["address"]]["path"]); r["file_unchanged"] = r["file_sha256_after"] == r["file_sha256_before"]
    rb = {"targets_listed_as_stored": all(listed2[ad] == st[ad]["S"] for ad in targets),
          "files_unchanged": all(r["file_unchanged"] for r in out_rows),
          "other_addresses_equal": other_after == other_before,
          "labels_equal": "labels" in s2 and s2.get("labels") == sfull.get("labels"),
          "index_unchanged": sha(ipath) == now["index_sha256"],
          "store_manifest_equal": functions_manifest(root) == man_before}
    res["rows"] = out_rows; res["read_back"] = rb
    res["strings_index"] = {"sha256_before": now["strings_index_sha256"], "sha256_after": sha(sidx_path), "backup": sbak}
    res["sets_file"] = {"file": spath, "sha256": sha(spath)}
    if all(rb.values()): res["verdict"] = "repaired and verified"; return 0
    res["verdict"] = "FAILURE after the write: " + ", ".join(k for k, v in rb.items() if not v); return 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", nargs=2, required=True, metavar=("DISPOSITION_FILE", "SHA256")); ap.add_argument("--write", action="store_true")
    ap.add_argument("--rehearsal", nargs=2, metavar=("REHEARSAL_RESULT", "SHA256"))
    ap.add_argument("--decomp-root"); ap.add_argument("--strings-index"); ap.add_argument("--rulings-dir"); ap.add_argument("--out-dir", default=S.LEDGER)
    ap.add_argument("--test-hook", choices=("touch-file",))           # fixture only, opus-derived: a stored file changed after the write
    a = ap.parse_args(argv)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    res = {"artifact": ARTIFACT, "script": "tools/ghidra/r137_string_index_repair.py", "script_sha256": sha(os.path.abspath(__file__)), "utc": utc, "verdict": None}
    out_path = os.path.join(a.out_dir, f"{ARTIFACT}_{utc}.json")
    try: rc = run(a, res, utc)
    except Refused as e: res["verdict"] = str(e); rc = 2
    except Stop as e: res["verdict"] = str(e); rc = 3
    except AfterWrite as e: res["verdict"] = f"FAILURE after the write: {e}"; rc = 1
    os.makedirs(a.out_dir, exist_ok=True)
    json.dump(res, open(out_path, "x", encoding="utf-8"), indent=1)
    print(res["verdict"]); print("result:", out_path)
    return rc


if __name__ == "__main__":
    sys.exit(main())
