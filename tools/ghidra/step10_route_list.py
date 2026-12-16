"""READ_ONLY list script and checks of step (c5) of HISTORY.md line 1401 NEXT: the list of the route's runs at review time (cast (c107) of
HISTORY.md line 1386, item 146, points (2) and (5)) and the screen check of cast (c105); cases RV1-RV3 and SC1 of
next_batch\\expected_cases_line1386.json (T_1386), Fable-derived.
--list (RV1, (c107) (2)): every member of a hand-review population that is of the class SUBSTANTIVE_DRIFT (the population's
  `substantive_class`) gets one run with its purpose; a member outside the class gets none and is counted (in the class + outside it = the
  population); a member of the class that stands in part D or part E of the disposition file -> STOP, back to Fable ((c87): no function of
  parts D or E is run).
--check (RV2, RV3, (c107) (5)): every review record of a class function must cite a route record of the same address with the verdict
  `current text given`; no route record, a route record of another address, or another verdict -> STOP each; and the rows of reviews.tsv of
  the class dated on the ruling day or after it with no such route record are counted: a count above 0 -> the check fails.
--screen (SC1, (c105)): none of the six listed addresses has a review row of reviews.tsv or a PROMOTED entry of a COMMIT log dated on the
  screen day or after it, else the check fails naming the address.
Opus-derived (stated in the batch record): the name and place, the arguments, the member and review-record files (JSON lists), the six-address
file ({"screen_date", "addresses"}), the four purposes of the route (as tools\\ghidra\\r137_current_text.py has them), the screen's day
counted as "after" (the harder side), the result layout.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\step10_route_list.py --list --population <f> <sha> --disposition <f> <sha> --members <f> <sha>
    ... --check --population <f> <sha> --reviews <f> <sha> --review-records <f> <sha> --route-records <f> ... --ruling-date YYYY-MM-DD
    ... --screen --six <f> <sha> --reviews <f> <sha> [--log <f> <sha> ...]
    [--out-dir <dir, default C:\\TSW_Analysis\\Ledger>]
Writes <out-dir>\\step10_route_list_<mode>_<UTC>.json in every case (never overwrites); exit 0 pass, 1 fail or STOP, 2 a pin not met."""
import os, re, sys, json, hashlib, argparse, datetime
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
HEXNUM = re.compile(r"^(0[xX])?[0-9a-fA-F]+$"); HEX64 = re.compile(r"^[0-9a-fA-F]{64}$"); DATE10 = re.compile(r"^\d{4}-\d{2}-\d{2}$")
LOG_RE = re.compile(r"^promotion_log_(\d{8})T\d{6}Z_(READ_ONLY|COMMIT)\.json$")
PURPOSES = ("naming_aid", "human_code_review", "validation_hand_review", "cited_workflow")
VERDICT = "current text given"


class Stop(Exception):
    pass


class Pin(Exception):
    pass


def hexnum(s, what):
    if not HEXNUM.match(str(s)): raise Stop(f"{what}: not a hex number")
    return int(str(s), 16)


def day(s, what):
    t = str(s)[:10]
    if not DATE10.match(t): raise Stop(f"{what}: does not begin with YYYY-MM-DD")
    try: return datetime.date.fromisoformat(t)
    except ValueError: raise Stop(f"{what}: does not begin with a calendar date")


def pinned(p, h, what):
    if not p or not os.path.isfile(p) or sha(p) != str(h).lower(): raise Pin(f"{what} does not have the SHA-256 given")
    return {"path": os.path.abspath(p), "sha256": sha(p)}


def substantive(path):
    sc = json.load(open(path, encoding="utf-8")).get("substantive_class")
    if not isinstance(sc, dict) or not isinstance(sc.get("addresses"), list): raise Stop("population: no substantive_class with addresses")
    return {hexnum(x, "population address") for x in sc["addresses"]}


def reviews(path):
    rows = {}
    for ln in open(path, encoding="utf-8-sig"):
        if ln.startswith("#") or not ln.strip(): continue
        f = ln.rstrip("\n").split("\t")
        if len(f) != 6: raise Stop("reviews.tsv: a row with a column count other than 6")
        ad = hexnum(f[0], "reviews.tsv address")
        if not HEX64.match(f[1]): raise Stop("reviews.tsv: a decomp_sha256 that is not 64 hex digits")
        if ad in rows: raise Stop("reviews.tsv: a second row for one address")
        rows[ad] = day(f[2], "reviews.tsv reviewed")
    return rows


def list_mode(a, rec):
    rec["inputs"] = {"population": pinned(*a.population, "the population"), "disposition": pinned(*a.disposition, "the disposition file"),
                     "members": pinned(*a.members, "the members file")}
    cls = substantive(a.population[0])
    parts = json.load(open(a.disposition[0], encoding="utf-8")).get("parts") or {}
    if "D" not in parts or "E" not in parts: raise Stop("disposition file: no parts D and E")
    de = {hexnum(x, "part address") for k in ("D", "E") for x in (parts[k].get("addresses") or [])}
    members = json.load(open(a.members[0], encoding="utf-8"))
    runs, outside, seen = [], [], set()
    for m in members:
        ad = hexnum(m.get("address"), "member address"); pu = m.get("purpose")
        if pu not in PURPOSES: raise Stop(f"member {ad:#x}: purpose {pu!r} is not one of the route's four")
        if ad in seen: raise Stop(f"member {ad:#x} given twice")
        seen.add(ad)
        if ad in cls:
            if ad in de: raise Stop(f"member {ad:#x} is of the class and of part D or E: no run, back to Fable (RV1, (c87))")
            runs.append({"address": f"{ad:#x}", "purpose": pu})
        else: outside.append(f"{ad:#x}")
    rec.update(runs=runs, outside_count=len(outside), outside=outside, population=len(members))
    if len(runs) + len(outside) != len(members): raise Stop("in the class + outside it is not the population")


def check_mode(a, rec):
    rec["inputs"] = {"population": pinned(*a.population, "the population"), "reviews": pinned(*a.reviews, "reviews.tsv"),
                     "review_records": pinned(*a.review_records, "the review-records file")}
    cls = substantive(a.population[0]); rows = reviews(a.reviews[0]); rd = day(a.ruling_date, "--ruling-date")
    routes = {}
    for p in a.route_records or []:
        d = json.load(open(p, encoding="utf-8")); routes[os.path.abspath(p)] = d
    rec["route_records"] = [{"path": p, "sha256": sha(p), "function_entry": d.get("function_entry"), "verdict": d.get("verdict")} for p, d in routes.items()]
    given = {hexnum(d.get("function_entry"), "route function_entry") for d in routes.values() if d.get("function_entry") and d.get("verdict") == VERDICT}
    checked = []
    for r in json.load(open(a.review_records[0], encoding="utf-8")):
        ad = hexnum(r.get("address"), "review address")
        if ad not in cls: continue
        rp = r.get("route_record")
        if not rp or os.path.abspath(rp) not in routes: raise Stop(f"review of {ad:#x}: no route record (RV2)")
        d = routes[os.path.abspath(rp)]
        if not d.get("function_entry") or hexnum(d["function_entry"], "route function_entry") != ad: raise Stop(f"review of {ad:#x}: the route record is of another address (RV2)")
        if d.get("verdict") != VERDICT: raise Stop(f"review of {ad:#x}: the route record's verdict is {d.get('verdict')!r} (RV2)")
        checked.append(f"{ad:#x}")
    late = [f"{ad:#x}" for ad, dd in sorted(rows.items()) if ad in cls and dd >= rd and ad not in given]
    rec.update(reviews_checked=checked, rows_on_or_after_without_route=late, count_without_route=len(late))
    if late: raise Stop(f"{len(late)} row(s) of the class dated on the ruling day or after it without a route record (RV3)")


def screen_mode(a, rec):
    rec["inputs"] = {"six": pinned(*a.six, "the six-address file"), "reviews": pinned(*a.reviews, "reviews.tsv"),
                     "logs": [pinned(p, h, "a log") for p, h in a.log or []]}
    six = json.load(open(a.six[0], encoding="utf-8")); sd = day(six.get("screen_date"), "screen_date")
    adds = [hexnum(x, "six address") for x in six.get("addresses") or []]
    if len(adds) != 6 or len(set(adds)) != 6: raise Stop("the six-address file does not hold six distinct addresses")
    rows = reviews(a.reviews[0]); found = []
    for ad in adds:
        if ad in rows and rows[ad] >= sd: found.append({"address": f"{ad:#x}", "kind": "review row", "date": rows[ad].isoformat()})
    for p, _ in a.log or []:
        mm = LOG_RE.match(os.path.basename(p))
        if not mm: raise Stop("log: a file name with no stamp or ending in neither mode")
        if mm.group(2) != "COMMIT": continue
        ld = datetime.date(int(mm.group(1)[:4]), int(mm.group(1)[4:6]), int(mm.group(1)[6:]))
        for e in json.load(open(p, encoding="utf-8")).get("entries") or []:
            if e.get("result") == "PROMOTED" and hexnum(e.get("function_entry"), "log function_entry") in adds and ld >= sd:
                found.append({"address": f"{hexnum(e['function_entry'], 'x'):#x}", "kind": "promotion entry", "date": ld.isoformat()})
    rec.update(screen_date=sd.isoformat(), found=found)
    if found: raise Stop("a listed address has a review row or a promotion entry dated on the screen day or after it (SC1): " + ", ".join(f["address"] for f in found))


def main(argv=None):
    ap = argparse.ArgumentParser(); g = ap.add_mutually_exclusive_group(required=True)
    for m in ("--list", "--check", "--screen"): g.add_argument(m, action="store_true")
    for k in ("--population", "--disposition", "--members", "--reviews", "--review-records", "--six"): ap.add_argument(k, nargs=2)
    ap.add_argument("--route-records", nargs="*"); ap.add_argument("--log", nargs=2, action="append"); ap.add_argument("--ruling-date")
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger"); a = ap.parse_args(argv)
    mode = "list" if a.list else "check" if a.check else "screen"
    rec = {"artifact": "step10_route_list", "mode": mode, "utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
           "script_sha256": sha(os.path.abspath(__file__)), "basis": "casts (c105), (c107) of HISTORY.md line 1386; RV1-RV3, SC1; opus-derived layout",
           "verdict": None, "reason": None}
    rc = 1
    try:
        {"list": list_mode, "check": check_mode, "screen": screen_mode}[mode](a, rec)
        rec["verdict"] = "pass"; rc = 0
    except Pin as e:
        rec["verdict"] = "refused"; rec["reason"] = str(e); rc = 2
    except Stop as e:
        rec["verdict"] = "fail"; rec["reason"] = str(e)
    except Exception as e:
        rec["verdict"] = "fail"; rec["reason"] = f"{type(e).__name__}: {e}"
    os.makedirs(a.out_dir, exist_ok=True)
    out = os.path.join(a.out_dir, f"step10_route_list_{mode}_{rec['utc']}.json"); n = 1
    while os.path.exists(out): out = os.path.join(a.out_dir, f"step10_route_list_{mode}_{rec['utc']}_{n}.json"); n += 1
    json.dump(rec, open(out, "x", encoding="utf-8"), indent=1)
    print(rec["verdict"], rec["reason"] or ""); print(out, sha(out)[:8]); return rc, out


if __name__ == "__main__":
    sys.exit(main()[0])
