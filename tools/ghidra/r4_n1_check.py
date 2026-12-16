"""READ_ONLY: N1 of tools/ghidra/bar_expected.json (TABLE O, hand review / spot check): next_batch\\spot_check_draw.py is
not changed; a saved assertion that none of the bar list's entries is among its drawn entries or in its population.
The draw's population is the functions whose last committed state is a USER_DEFINED name (its docstring); the result
next_batch\\spot_check_draw.json stores the drawn entries and only the population's size, and is not rerun (it is a
cited result). So the population test is made on the definition: a bar-list entry carries no formal name (r137_bar L5,
checked by the loader against the function list's USER_DEFINED names), and it must not be USER_DEFINED in the given
function list; the drawn test is made on the stored entries.
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r4_n1_check.py --function-list <fl> --bar-list <appendix> [--draw <spot_check_draw.json>]
Writes C:\\TSW_Analysis\\Ledger\\n1_check_<UTC>.json; exit 1 when a bar-list entry is drawn or in the population."""
import os, sys, json, hashlib, argparse, datetime
GH = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, GH)
import r137_bar
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def check(draw, fl, bar_addresses):
    named = {int(x["entry"], 16) for x in fl["functions"] if x.get("source") == "USER_DEFINED"}
    drawn = {int(d["function_entry"], 16) for d in draw["drawn"]}
    return {"drawn_entries": len(drawn), "barred_drawn": sorted(f"{e:#x}" for e in drawn & bar_addresses),
            "barred_in_population": sorted(f"{e:#x}" for e in named & bar_addresses), "population_size_stored": draw.get("candidates")}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--function-list", required=True); ap.add_argument("--bar-list", required=True)
    ap.add_argument("--draw", default=r"C:\TSW_Analysis\next_batch\spot_check_draw.json"); a = ap.parse_args()
    fl = json.load(open(a.function_list, encoding="utf-8"))
    formal = {int(x["entry"], 16): "USER_DEFINED" for x in fl["functions"] if x.get("source") == "USER_DEFINED"}
    bar = r137_bar.load(a.bar_list, a.function_list, formal)
    r = check(json.load(open(a.draw, encoding="utf-8")), fl, set(bar.addresses))
    ok = not r["barred_drawn"] and not r["barred_in_population"]
    res = dict(r, utc=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"), script_sha256=sha(os.path.abspath(__file__)),
               draw_sha256=sha(a.draw), function_list_sha256_file=sha(a.function_list), bar_list_sha256=bar.sha256, n1="PASS" if ok else "FAIL")
    p = os.path.join(r"C:\TSW_Analysis\Ledger", f"n1_check_{res['utc']}.json"); json.dump(res, open(p, "x"), indent=1)
    print("N1", res["n1"], r); print(p, sha(p)[:8]); sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
