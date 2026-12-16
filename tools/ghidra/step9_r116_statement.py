"""READ_ONLY check and statement record of r116 (casts (c98) and (c99) of HISTORY.md line 1386; cases RF1-RF5 of that line, table
T_1386 of tools\\ghidra\\tests\\case_lookup.py).
(c98) / RF1-RF3: the two figures that the cast-lines result lists with no cast line (`cast_line` "none") stand in the B-5 result with
the kind `function_level_derived` and credited = raw - barred - barred_dependent (the counts of the two lists); another kind or the
arithmetic not holding -> STOP. No figure kind is entered anywhere and `r4_figures.py` is not read or changed.
RF5: the B-5 result holds exactly three external-entry context figures of the kind `code_location`, else STOP. Opus-derived: they are
identified by the name prefix "external direct-transfer records: " (the B-5 result's own names; the reviewer's words "three external-
entry context figures", R9 lines 201-203).
(c99) / RF4: no measurement; the block of R9 lines 195-203 is cut from the ruling file by line into the statement record, with the status
NOT_FORMED_AT_STEP_9 for the figure; the record is validated before it is written: the figure's entry holds exactly the keys figure,
status, block, ruling_lines, every value a string, the status NOT_FORMED_AT_STEP_9 and the block holding that word; a number, a null or a
zero under the figure -> STOP.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\step9_r116_statement.py --b5 <r4_b5 result> <sha256>
        --cast-lines <cast-lines result> <sha256> --ruling <R9 ruling file> <sha256> --out-dir <folder>
Writes <out-dir>\\step9_r116_statement_<UTC>.json (mode x). Exit 0 written; 1 STOP (nothing written); 2 a pin not met."""
import os, sys, json, hashlib, argparse, datetime
FIGURE = "catch-continuation-by-location cast figure"; STATUS = "NOT_FORMED_AT_STEP_9"; BLOCK_LINES = (195, 203)
CONTEXT_PREFIX = "external direct-transfer records: "
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


class Stop(Exception):
    pass


def function_figures(b5, cast_lines):
    names = [r["name"] for r in cast_lines["rows"] if r.get("cast_line") == "none"]
    if len(names) != 2: raise Stop(f"{len(names)} figures without a cast line, not two")
    out = []
    for n in names:
        fs = [f for f in b5["figures"] if f["name"] == n]
        if len(fs) != 1: raise Stop(f"{n}: {len(fs)} figures of that name in the B-5 result")
        f = fs[0]
        if f.get("figure_kind") != "function_level_derived": raise Stop(f"{n}: kind {f.get('figure_kind')!r}, not function_level_derived (RF2)")
        nb, nd = len(f["barred"]), len(f["barred_dependent"])
        if f["credited"] != f["raw"] - nb - nd: raise Stop(f"{n}: credited {f['credited']} != raw {f['raw']} - barred {nb} - barred_dependent {nd} (RF3)")
        out.append({"name": n, "kind": f["figure_kind"], "raw": f["raw"], "barred": nb, "barred_dependent": nd, "credited": f["credited"]})
    return out


def context_figures(b5):
    cs = [f["name"] for f in b5["figures"] if f.get("figure_kind") == "code_location" and f["name"].startswith(CONTEXT_PREFIX)]
    if len(cs) != 3: raise Stop(f"{len(cs)} external-entry context figures of the kind code_location, not three (RF5)")
    return cs


def statement(ruling_lines):
    a, b = BLOCK_LINES
    if len(ruling_lines) < b: raise Stop(f"the ruling file has fewer than {b} lines")
    block = "\n".join(ruling_lines[a - 1:b])
    return {"figure": FIGURE, "status": STATUS, "block": block, "ruling_lines": f"{a}-{b}"}


def validate_statement(st):
    if set(st) != {"figure", "status", "block", "ruling_lines"}: raise Stop(f"the statement's keys are {sorted(st)} (RF4)")
    for k, v in st.items():
        if not isinstance(v, str) or isinstance(v, bool): raise Stop(f"the statement's {k} is not text: {v!r} (RF4: no number, null or zero)")
    if st["status"] != STATUS or STATUS not in st["block"]: raise Stop("the status NOT_FORMED_AT_STEP_9 is not held (RF4)")
    return True


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--b5", nargs=2, required=True); ap.add_argument("--cast-lines", nargs=2, required=True)
    ap.add_argument("--ruling", nargs=2, required=True); ap.add_argument("--out-dir", required=True); a = ap.parse_args()
    for p, s in (a.b5, a.cast_lines, a.ruling):
        if sha(p) != s.lower(): print(f"[REFUSED] {p} does not have the SHA-256 given"); sys.exit(2)
    try:
        b5 = json.load(open(a.b5[0], encoding="utf-8")); cl = json.load(open(a.cast_lines[0], encoding="utf-8"))
        ff = function_figures(b5, cl); cf = context_figures(b5)
        st = statement(open(a.ruling[0], encoding="utf-8").read().splitlines()); validate_statement(st)
    except Stop as e:
        print(f"[STOP] {e}"); sys.exit(1)
    os.makedirs(a.out_dir, exist_ok=True)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = os.path.join(a.out_dir, f"step9_r116_statement_{utc}.json")
    json.dump({"artifact": "step9_r116_statement", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)),
               "inputs": {"b5": {"file": a.b5[0], "sha256": a.b5[1].lower()}, "cast_lines": {"file": a.cast_lines[0], "sha256": a.cast_lines[1].lower()},
                          "ruling": {"file": a.ruling[0], "sha256": a.ruling[1].lower()}},
               "function_figures": ff, "context_figures": cf, "statement": st}, open(out, "x", encoding="utf-8"), indent=1)
    print(out, sha(out))
    for f in ff: print(f"  {f['name']}: raw {f['raw']} - barred {f['barred']} - barred_dependent {f['barred_dependent']} = credited {f['credited']}")
    print("  context figures:", len(cf)); print("  statement:", st["status"])


if __name__ == "__main__":
    main()
