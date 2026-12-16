"""READ_ONLY listing of r117 (cast (c100) of HISTORY.md line 1386; cases RD1-RD3 of that line, table T_1386 of
tools\\ghidra\\tests\\case_lookup.py): "the one row is listed by its function entry with the three lines of R9 281-285, found by a new
read-only script on the pins of the count". The rows of the review table (reviews.tsv) whose address is in the population's
substantive class and whose `reviewed` date is before the ruling day, and whose decomp_sha256 differs from the SHA-256 of the stored
file now, are listed, each by its function entry with the three lines cut by line from the ruling file (R9 lines 281, 283, 285, each
held to the reviewer's words, else STOP); no name, no notes, no text, no hash of a stored file is written. A row dated on the day or
after it is not listed (RD2). STOP (RD3) when the number listed is not --expect, or when a listed entry is a PROMOTED entry of a COMMIT
log given. No review is read or made again.
Inputs and forms as next_batch\\step9_r112_count.py (the count of r112 (a)) holds them, by the same pins: --population, --reviews,
--day-ruling with --ruling-date (the date in its name), --log (any number), --store (by name, default
C:\\TSW_Analysis\\ghidra_work\\decomp_raw\\functions, file `<0x-hex>.c`); and --text-ruling (the R9 file) for the three lines.
Opus-derived: the argument names, the output layout, the STOP on a promoted entry read from COMMIT logs alone.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\step9_r117_listing.py --population <f> <sha> --reviews <f> <sha>
        --day-ruling <f> <sha> --ruling-date YYYY-MM-DD --text-ruling <R9> <sha> [--log <f> <sha> ...] --expect N
        [--store <folder>] --out-dir <folder>
Writes <out-dir>\\step9_r117_listing_<UTC>.json (mode x). Exit 0 written; 1 STOP (nothing written); 2 a pin not met."""
import os, re, sys, json, hashlib, argparse, datetime
LINES = {281: "historical review text differs from current stored text", 283: "not a retroactive naming reversal", 285: "not final R4 review credit"}
LOG_RE = re.compile(r"^promotion_log_(\d{8})T\d{6}Z_(READ_ONLY|COMMIT)\.json$")
HEXNUM = re.compile(r"^(0[xX])?[0-9a-fA-F]+$"); HEX64 = re.compile(r"^[0-9a-fA-F]{64}$"); DATE10 = re.compile(r"^\d{4}-\d{2}-\d{2}$")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


class Stop(Exception):
    pass


def hexnum(s, what):
    if not HEXNUM.match(str(s)): raise Stop(f"{what}: not a hex number")
    return int(str(s), 16)


def day(s, what):
    t = str(s)[:10]
    if not DATE10.match(t): raise Stop(f"{what}: does not begin with YYYY-MM-DD")
    try: return datetime.date.fromisoformat(t)
    except ValueError: raise Stop(f"{what}: does not begin with a calendar date")


def listing(a, rd, text_lines):
    three = []
    for ln, words in LINES.items():
        if ln > len(text_lines) or text_lines[ln - 1].strip() != words: raise Stop(f"the ruling file's line {ln} does not hold {words!r}")
        three.append(text_lines[ln - 1].strip())
    sc = json.load(open(a.population[0], encoding="utf-8")).get("substantive_class")
    if not isinstance(sc, dict) or not isinstance(sc.get("addresses"), list): raise Stop("population: no substantive_class with addresses")
    cls = {hexnum(x, "population address") for x in sc["addresses"]}
    rows = {}
    for ln in open(a.reviews[0], encoding="utf-8-sig"):
        if ln.startswith("#") or not ln.strip(): continue
        f = ln.rstrip("\n").split("\t")
        if len(f) != 6: raise Stop("reviews.tsv: a row with a column count other than 6")
        ad = hexnum(f[0], "reviews.tsv address")
        if not HEX64.match(f[1]): raise Stop("reviews.tsv: a decomp_sha256 that is not 64 hex digits")
        if ad in rows: raise Stop("reviews.tsv: a second row for one address")
        rows[ad] = (f[1].lower(), day(f[2], "reviews.tsv reviewed"))
    promoted = set()
    for p, _ in a.log:
        mm = LOG_RE.match(os.path.basename(p))
        if not mm: raise Stop("log: a file name with no stamp or ending in neither mode")
        if mm.group(2) != "COMMIT": continue
        for e in json.load(open(p, encoding="utf-8")).get("entries") or []:
            if e.get("result") == "PROMOTED": promoted.add(hexnum(e["function_entry"], "log function_entry"))
    counts = {"class_rows_before": 0, "hash_equal": 0, "hash_differs": 0, "no_stored_file": 0, "class_rows_on_day_or_after": 0}
    listed = []
    for ad in sorted(rows):
        if ad not in cls: continue
        h, d = rows[ad]
        if d >= rd: counts["class_rows_on_day_or_after"] += 1; continue
        counts["class_rows_before"] += 1
        p = os.path.join(a.store, f"{ad:#x}.c"); s = sha(p) if os.path.isfile(p) else None
        if s is None: counts["no_stored_file"] += 1; continue
        if s == h: counts["hash_equal"] += 1; continue
        counts["hash_differs"] += 1
        listed.append({"function_entry": f"{ad:#x}", "lines": list(three)})
    if len(listed) != a.expect: raise Stop(f"{len(listed)} rows listed, not {a.expect} (RD3)")
    both = [r["function_entry"] for r in listed if int(r["function_entry"], 16) in promoted]
    if both: raise Stop(f"a listed entry is among the promoted addresses: {both} (RD3)")
    return listed, counts


def main():
    ap = argparse.ArgumentParser()
    for k in ("population", "reviews", "day-ruling", "text-ruling"): ap.add_argument("--" + k, nargs=2, required=True)
    ap.add_argument("--ruling-date", required=True); ap.add_argument("--log", nargs=2, action="append", default=[])
    ap.add_argument("--expect", type=int, required=True); ap.add_argument("--store", default=r"C:\TSW_Analysis\ghidra_work\decomp_raw\functions")
    ap.add_argument("--out-dir", required=True); a = ap.parse_args()
    for p, h in [a.population, a.reviews, a.day_ruling, a.text_ruling] + a.log:
        if not os.path.isfile(p) or sha(p) != h.lower(): print(f"[REFUSED] {os.path.basename(p)} does not have the SHA-256 given"); sys.exit(2)
    m = re.search(r"(\d{8})", os.path.basename(a.day_ruling[0]))
    if not DATE10.match(a.ruling_date) or not m or m.group(1) != a.ruling_date.replace("-", ""):
        print("[REFUSED] --ruling-date is not the date in the day ruling file's name"); sys.exit(2)
    try:
        listed, counts = listing(a, datetime.date.fromisoformat(a.ruling_date), open(a.text_ruling[0], encoding="utf-8").read().splitlines())
    except Stop as e:
        print(f"[STOP] {e}"); sys.exit(1)
    os.makedirs(a.out_dir, exist_ok=True)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = os.path.join(a.out_dir, f"step9_r117_listing_{utc}.json")
    inp = lambda x: {"file": x[0], "sha256": x[1].lower()}
    json.dump({"artifact": "step9_r117_listing", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)),
               "inputs": {"population": inp(a.population), "reviews": inp(a.reviews), "day_ruling": inp(a.day_ruling), "ruling_date": a.ruling_date,
                          "text_ruling": inp(a.text_ruling), "logs": [inp(x) for x in a.log], "store": a.store, "expect": a.expect},
               "counts": counts, "listed": listed}, open(out, "x", encoding="utf-8"), indent=1)
    print(out, sha(out)); print("counts", counts, "listed", len(listed))


if __name__ == "__main__":
    main()
