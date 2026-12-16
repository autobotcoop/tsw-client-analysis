"""READ_ONLY generator of the dispositions file of D1 (cast (c96) of HISTORY.md line 1386; case DS1 of that line, table T_1386 of
tools\\ghidra\\tests\\case_lookup.py): five entries, (c18) at R9 line 45, (c20) at 69, (c32) at 99, (c33) at 111, (c34) at 123, each with
the list hash that the cast-difference record of (9) holds for its row under `returned_to_reviewer`, the ruling file by name and full
SHA-256 and the line; no entry for (c17) (R9 line 135). For each entry the line named must hold "**Accept as reported.**" for (c18) and
"**Choose (a): approved cast stands.**" for the others, and the nearest line above it that starts with "###" must name that cast (as
"`(cNN)`"); else STOP. Entry keys as tools\\ghidra\\cast_difference.py apply_dispositions() reads them (cast_identifier,
affected_elements_sha256, ruling_file, sha256, line). Opus-derived: the output layout, the STOP on a missing or doubled row of
`returned_to_reviewer`.
    tools\\.venv\\Scripts\\python.exe -I -B tools\\ghidra\\step9_d1_dispositions.py --record <cast_difference record> <sha256>
        --ruling <ruling file> <sha256> --out-dir <folder>
Writes <out-dir>\\dispositions_d1_<UTC>.json (mode x). Exit 0 written; 1 STOP (nothing written); 2 a pin not met (nothing written)."""
import os, sys, json, hashlib, argparse, datetime
ACCEPT = "**Accept as reported.**"; CHOOSE = "**Choose (a): approved cast stands.**"
ENTRIES = [("(c18)", 45, ACCEPT), ("(c20)", 69, CHOOSE), ("(c32)", 99, CHOOSE), ("(c33)", 111, CHOOSE), ("(c34)", 123, CHOOSE)]
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


class Stop(Exception):
    pass


def build(record, ruling_lines, ruling_path, ruling_sha):
    if any(c == "(c17)" for c, _, _ in ENTRIES): raise Stop("an entry for (c17) (R9 line 135: it remains open until Check 4)")
    returned = {}
    for r in record.get("returned_to_reviewer", []):
        returned.setdefault(r["cast_identifier"], []).append(r["affected_elements_sha256"])
    out = []
    for cid, ln, words in ENTRIES:
        if ln > len(ruling_lines): raise Stop(f"{cid}: the ruling file has no line {ln}")
        if ruling_lines[ln - 1].strip() != words: raise Stop(f"{cid}: line {ln} does not hold {words!r}")
        head = next((ruling_lines[k] for k in range(ln - 2, -1, -1) if ruling_lines[k].startswith("###")), None)
        if head is None or f"`{cid}`" not in head: raise Stop(f"{cid}: the nearest heading above line {ln} does not name the cast: {head!r}")
        hs = returned.get(cid, [])
        if len(hs) != 1: raise Stop(f"{cid}: {len(hs)} rows of returned_to_reviewer in the record")
        h = hs[0]
        out.append({"cast_identifier": cid, "affected_elements_sha256": h, "ruling_file": os.path.basename(ruling_path), "sha256": ruling_sha, "line": ln})
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--record", nargs=2, required=True); ap.add_argument("--ruling", nargs=2, required=True)
    ap.add_argument("--out-dir", required=True); a = ap.parse_args()
    for p, s in (a.record, a.ruling):
        if sha(p) != s.lower(): print(f"[REFUSED] {p} does not have the SHA-256 given"); sys.exit(2)
    try:
        entries = build(json.load(open(a.record[0], encoding="utf-8")), open(a.ruling[0], encoding="utf-8").read().splitlines(),
                        a.ruling[0], a.ruling[1].lower())
    except Stop as e:
        print(f"[STOP] {e}"); sys.exit(1)
    os.makedirs(a.out_dir, exist_ok=True)
    utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = os.path.join(a.out_dir, f"dispositions_d1_{utc}.json")
    json.dump({"artifact": "dispositions_d1", "utc": utc, "script_sha256": sha(os.path.abspath(__file__)),
               "record": {"file": os.path.basename(a.record[0]), "sha256": a.record[1].lower()},
               "ruling": {"file": a.ruling[0], "sha256": a.ruling[1].lower()}, "entries": entries}, open(out, "x", encoding="utf-8"), indent=1)
    print(out, sha(out)); print("entries:", ", ".join(e["cast_identifier"] for e in entries))


if __name__ == "__main__":
    main()
