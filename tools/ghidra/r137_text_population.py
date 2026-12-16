"""READ_ONLY: the transitions between the two full-store freshness measurements and the final population (case TF14 of HISTORY.md
line 1168 ("Reviewer ruling on r100 and r101 RECORDED") (x); casts (c72), (c73)). Opens no project and reads no stored text; reads
the two merged results with their rows, the disposition file, the result of the refresh of part A, the result of the repair of
part C and the table of the attempts of parts D and E, each pinned by its SHA-256.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_text_population.py --first <merge> <sha256> --second <merge> <sha256>
        --list <disposition file> <sha256> --refresh <decompile_repaired result> <sha256> --repair <r137_string_index_repair result> <sha256>
        --attempts <r137_text_freshness_attempts result> <sha256> [--out-dir <folder>]

Pins (refused, exit 2): every file with its SHA-256; both merges complete (`r137_text_freshness_merge`) with their rows files of the
SHA-256 they name; the first merge is the measurement the disposition file names; the refresh is of the kind list, `written and
verified`, of this list; the repair `repaired and verified` of this list; the table complete and of this list.
Per address the row before (first) and after (second), by the index position; expected transitions: an address of A -> class
`text_equal`, `body_equal` true, `literal_change` none; of C -> the class unchanged, `literal_change` none; of B -> class,
`body_equal` and `literal_change` unchanged; every other row -> class, `body_equal` and `literal_change` unchanged. Every other
transition is listed by address under `unexpected` (no STOP).
The final population (from the second measurement): A, B, C by its `literal_change`; D and E with the attempt's outcome; the
stale-text metadata in three counts (`comment_only`, `identifier_only`, the rows of `other` with `comment_and_identifier` true); the
substantive class (the rows of `other` with that key false) with its addresses (`substantive_class.addresses`, the population that
`r137_text_freshness.py --characterize` reads). Sums, else STOP (exit 3): the transitions add up to the entries; the three
metadata counts, the substantive class and `text_equal` add up to the compared rows. No literal and no name is written.
Result: <out-dir, default C:\\TSW_Analysis\\Ledger>\\r137_text_population_<UTC>.json (never overwritten)."""
import os, sys, json, hashlib, argparse, datetime, collections
LEDGER = r"C:\TSW_Analysis\Ledger"
ARTIFACT = "r137_text_population"
COMPARED = ("text_equal", "comment_only", "identifier_only", "other")
TRANSITIONS = ("A refreshed", "B unchanged", "C repaired", "unchanged", "unexpected")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


class Refused(Exception): pass
class Stop(Exception): pass


def pinned(pair, what):
    p, h = pair
    if not os.path.isfile(p) or sha(p) != h.lower(): raise Refused(f"refused: the {what} does not have the SHA-256 given (TF14)")
    return json.load(open(p, encoding="utf-8"))


def merge_rows(pair, what):
    m = pinned(pair, what)
    if m.get("artifact") != "r137_text_freshness_merge" or m.get("verdict") != "complete": raise Refused(f"refused: the {what} is not a complete merged result (TF14)")
    rp = os.path.join(os.path.dirname(pair[0]), m["rows_file"]["file"])
    if not os.path.isfile(rp) or sha(rp) != m["rows_file"]["sha256"]: raise Refused(f"refused: the rows file of the {what} does not have its SHA-256 (TF14)")
    return m, [json.loads(l) for l in open(rp, encoding="utf-8") if l.strip()]


def key3(r): return (r.get("class"), r.get("body_equal"), r.get("literal_change"))


def transition(part, b, a):
    """TF14: the transition of one row; part is A, B, C or None"""
    if b.get("address") != a.get("address"): return "unexpected"
    if part == "A": return "A refreshed" if (a.get("class"), a.get("body_equal"), a.get("literal_change")) == ("text_equal", True, "none") else "unexpected"
    if part == "C": return "C repaired" if a.get("class") == b.get("class") and a.get("literal_change") == "none" else "unexpected"
    if part == "B": return "B unchanged" if key3(a) == key3(b) else "unexpected"
    return "unchanged" if key3(a) == key3(b) else "unexpected"


def population(rows_after):
    """the stale-text metadata and the substantive class of one row set"""
    meta = {"comment_only": sum(1 for r in rows_after if r.get("class") == "comment_only"),
            "identifier_only": sum(1 for r in rows_after if r.get("class") == "identifier_only"),
            "other_comment_and_identifier": sum(1 for r in rows_after if r.get("class") == "other" and r.get("comment_and_identifier") is True)}
    subst = [r["address"] for r in rows_after if r.get("class") == "other" and r.get("comment_and_identifier") is False]
    return meta, subst


def build(a):
    lst = pinned(a.list, "disposition file")
    if lst.get("artifact") != "r137_r100_disposition": raise Refused("refused: not a disposition file (TF14)")
    list_sha = a.list[1].lower()
    m1, rows1 = merge_rows(a.first, "first merged result")
    m2, rows2 = merge_rows(a.second, "second merged result")
    if (lst.get("measurement") or {}).get("sha256") != a.first[1].lower(): raise Refused("refused: the first merged result is not the measurement the disposition file names (TF14)")
    if a.first[1].lower() == a.second[1].lower(): raise Refused("refused: the second merged result is the first (TF14)")
    ref = pinned(a.refresh, "refresh result")
    if ref.get("artifact") != "decompile_repaired" or ref.get("kind") != "list" or ref.get("verdict") != "written and verified" or (ref.get("list") or {}).get("sha256") != list_sha:
        raise Refused("refused: the refresh result is not the written and verified kind list of this list (TF14)")
    rep = pinned(a.repair, "repair result")
    if rep.get("artifact") != "r137_string_index_repair" or rep.get("verdict") != "repaired and verified" or (rep.get("list") or {}).get("sha256") != list_sha:
        raise Refused("refused: the repair result is not repaired and verified for this list (TF14)")
    att = pinned(a.attempts, "table of the attempts")
    if att.get("artifact") != "r137_text_freshness_attempts" or att.get("verdict") != "complete" or (att.get("list") or {}).get("sha256") != list_sha:
        raise Refused("refused: the table of the attempts is not complete for this list (TF14)")
    parts = {k: [x["address"] for x in ((lst.get("parts") or {}).get(k) or {}).get("addresses", [])] for k in "ABCDE"}
    part_of = {ad: k for k in "ABC" for ad in parts[k]}
    if sorted(f["address"] for f in ref.get("functions", [])) != sorted(parts["A"]): raise Refused("refused: the refresh's functions are not part A (TF14)")
    if sorted(r["address"] for r in rep.get("rows", [])) != sorted(parts["C"]): raise Refused("refused: the repair's addresses are not part C (TF14)")
    if sorted(r["address"] for r in att.get("rows", [])) != sorted(parts["D"] + parts["E"]): raise Refused("refused: the table's addresses are not parts D and E (TF14)")
    by1 = {r["pos"]: r for r in rows1}; by2 = {r["pos"]: r for r in rows2}
    if len(by1) != len(rows1) or len(by2) != len(rows2) or sorted(by1) != sorted(by2): raise Stop("STOP: the two row sets are not of the same index positions, each once (TF14)")
    trans, unexpected = collections.Counter(), []
    for pos in sorted(by1):
        b, af = by1[pos], by2[pos]
        t = transition(part_of.get(b.get("address")), b, af)
        trans[t] += 1
        if t == "unexpected":
            unexpected.append({"pos": pos, "address": af.get("address"), "part": part_of.get(b.get("address")),
                               "before": dict(zip(("class", "body_equal", "literal_change"), key3(b))), "after": dict(zip(("class", "body_equal", "literal_change"), key3(af)))})
    counts = {t: trans.get(t, 0) for t in TRANSITIONS}
    if sum(counts.values()) != len(rows2): raise Stop(f"STOP: the transitions add up to {sum(counts.values())}, not to the {len(rows2)} entries (TF14)")
    meta, subst = population(rows2)
    cls2 = collections.Counter(r.get("class") for r in rows2)
    compared = sum(cls2.get(c, 0) for c in COMPARED)
    if sum(meta.values()) + len(subst) + cls2.get("text_equal", 0) != compared:
        raise Stop(f"STOP: the metadata, the substantive class and text_equal add up to {sum(meta.values()) + len(subst) + cls2.get('text_equal', 0)}, not to the {compared} compared rows (TF14)")
    lc2 = {}
    for r in rows2: lc2.setdefault(r["address"], r.get("literal_change"))
    final = {k: dict(collections.Counter(str(lc2.get(ad)) for ad in parts[k])) for k in "ABC"}
    outc = {r["address"]: f"{r['part']} {'completed' if r['attempt']['completed'] else 'not completed'}" for r in att["rows"]}
    final["D"] = dict(collections.Counter(outc[ad] for ad in parts["D"])); final["E"] = dict(collections.Counter(outc[ad] for ad in parts["E"]))
    return {"inputs": {"first": {"file": os.path.basename(a.first[0]), "sha256": a.first[1].lower()}, "second": {"file": os.path.basename(a.second[0]), "sha256": a.second[1].lower()},
                       "list": {"file": os.path.basename(a.list[0]), "sha256": list_sha}, "refresh": {"file": os.path.basename(a.refresh[0]), "sha256": a.refresh[1].lower()},
                       "repair": {"file": os.path.basename(a.repair[0]), "sha256": a.repair[1].lower()}, "attempts": {"file": os.path.basename(a.attempts[0]), "sha256": a.attempts[1].lower()}},
            "entries": len(rows2), "transitions": counts, "unexpected": unexpected, "compared": compared, "text_equal": cls2.get("text_equal", 0),
            "stale_text_metadata": meta, "stale_text_metadata_total": sum(meta.values()), "final_by_part": final,
            "substantive_class": {"count": len(subst), "addresses": subst}}


def main(argv=None):
    ap = argparse.ArgumentParser()
    for k in ("first", "second", "list", "refresh", "repair", "attempts"): ap.add_argument(f"--{k}", nargs=2, required=True)
    ap.add_argument("--out-dir", default=LEDGER); a = ap.parse_args(argv)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    res = {"artifact": ARTIFACT, "script_sha256": sha(os.path.abspath(__file__)), "utc": utc, "verdict": None}
    try: res.update(build(a)); res["verdict"] = "complete"; rc = 0
    except Refused as e: res["verdict"] = str(e); rc = 2
    except Stop as e: res["verdict"] = str(e); rc = 3
    os.makedirs(a.out_dir, exist_ok=True)
    out = os.path.join(a.out_dir, f"{ARTIFACT}_{utc}.json"); json.dump(res, open(out, "x", encoding="utf-8"), indent=1)
    print(f"population: {res['verdict']}; transitions {res.get('transitions')}; substantive {(res.get('substantive_class') or {}).get('count')}"); print("result:", out)
    return rc


if __name__ == "__main__":
    sys.exit(main())
