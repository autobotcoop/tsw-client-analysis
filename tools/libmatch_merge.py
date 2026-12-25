"""Merge library byte-match results (tools/libmatch.py outputs) into one candidate list (READ_ONLY).

  tools\\.venv\\Scripts\\python.exe -I tools\\libmatch_merge.py --out tools\\ghidra\\libmatch_candidates.tsv LABEL=RESULT.json [...]

Takes, from each result, the unique matches whose identity is single or resolved by relocations, and every symbol of
the identified member (compiler labels starting with '$' are skipped). Writes one row per exe address:
address, symbol, library label, object, section bytes, relocation targets agreeing / disagreeing with the majority\ntarget of their symbol, status, position, reason.

Status: CANDIDATE_PENDING_GATES when exactly one symbol name is claimed for the address by all inputs and the address
is a function start in the decompile index; [UNRESOLVED] otherwise, with the reason (two inputs claim different names,
or the address is inside another function / outside every function, e.g. a secondary entry
point of an assembly routine; or a withdrawal COMMIT log took this name off this address, SOP
Rev 1.40). These are candidates only: SOP-REV-001 Rev 1.6 has no anchor type for a library
byte match, so nothing here may be applied as a name before the user decides how library
matches are treated (LIBRARY_MATCH.md).
"""
import os, sys, json, bisect, argparse, collections
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra"))
import libgates
import sop_gates as S


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); ap.add_argument("inputs", nargs="+")
    a = ap.parse_args()
    ctx = S.context(); body = ctx["body"]; starts = set(body)
    ranges = sorted((s, e, f) for f, rs in body.items() for s, e in rs); r0 = [r[0] for r in ranges]
    def position(v):
        if v in starts: return "function start"
        k = bisect.bisect_right(r0, v) - 1
        return "inside another function" if k >= 0 and ranges[k][0] <= v <= ranges[k][1] else "outside every function"
    claims = collections.defaultdict(list); sha = {}
    for spec in a.inputs:
        label, path = spec.split("=", 1)
        d = json.load(open(path, encoding="utf-8"))
        if d.get("sha256") != S.LOCKED_SHA256: raise SystemExit(f"[SCHEMA_MISMATCH] {path} is for another exe")
        sha[label] = d["input_sha256"]
        for p in d["patterns"]:
            if p["status"] != "unique" or not p.get("resolved"): continue
            mem = next(m for m in p["members"] if [n for _, n in m["symbols"]] == list(p["resolved"]))
            for off, name in mem["symbols"]:
                if name.startswith("$"): continue
                claims[int(p["va"], 16) + off].append((name, label, mem["obj"], p["length"], mem.get("reloc_agree") or 0,
                                                       mem.get("reloc_disagree") or 0))
    rows, c, gone = [], collections.Counter(), libgates.withdrawn()
    for va in sorted(claims):
        names = sorted({c_[0] for c_ in claims[va]})
        pos = position(va)
        libs = ",".join(sorted({c_[1] for c_ in claims[va]})); objs = ",".join(sorted({c_[2] for c_ in claims[va]}))[:120]
        length = max(c_[3] for c_ in claims[va]); agree = max(c_[4] for c_ in claims[va]); dis = max(c_[5] for c_ in claims[va])
        if len(names) > 1: st, why = "[UNRESOLVED]", "several names claimed: " + " | ".join(names)[:200]
        elif (va, names[0]) in gone:
            st, why = "[UNRESOLVED]", f"withdrawn by {gone[va, names[0]]}"
        elif pos != "function start": st, why = "[UNRESOLVED]", pos
        else: st, why = "CANDIDATE_PENDING_GATES", "unique masked byte match; relocation targets consistent"
        c[(st, why if st == "[UNRESOLVED]" and not why.startswith("several") else ("several names" if st == "[UNRESOLVED]" else ""))] += 1
        rows.append(f"{va:#010x}\t{names[0] if len(names) == 1 else '|'.join(names)}\t{libs}\t{objs}\t{length}\t{agree}\t{dis}\t{st}\t{pos}\t{why}")
    with open(a.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("# Library byte-match candidates (tools/libmatch.py + tools/libmatch_merge.py); READ_ONLY output.\n")
        f.write(f"# program TheSecretWorldDX11.exe sha256 {S.LOCKED_SHA256}\n")
        for label, h in sha.items(): f.write(f"# input {label}: " + "; ".join(f"{k} {v}" for k, v in h.items())[:2000] + "\n")
        f.write("# Not applicable as names until the user decides how SOP-REV-001 treats library matches (LIBRARY_MATCH.md).\n")
        f.write("address\tsymbol\tlibrary\tobject\tsection_bytes\treloc_agree\treloc_disagree\tstatus\tposition\treason\n")
        f.write("\n".join(rows) + "\n")
    per = collections.Counter()
    for va in claims:
        for l in {c_[1] for c_ in claims[va]}: per[l] += 1
    print("addresses:", len(claims), "| by input:", dict(per))
    for k, v in sorted(c.items(), key=str): print(f"   {v:6d}  {k[0]} {k[1]}")
    print("wrote", a.out)


if __name__ == "__main__":
    main()
