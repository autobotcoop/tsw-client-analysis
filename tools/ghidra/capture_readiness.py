"""READ_ONLY: will a capture of each Gate-3-blocked proxy decode exactly? (Run before a capture session.)

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\capture_readiness.py

For every proxy that passes every automatic anchor and gate except Gate 3 (its method never seen in a capture), compare
  (a) the argument layout tools/rpc_args.py would decode (catalog signature -> kinds, or a hand-written override) with
  (b) the writes the proxy's own code performs, in code order:
        0x895f90 raw write (size = the first of its two pushes; variable for string bytes)
        0x899ce0 ID32, 0x45f010 u64, 0x4fc0e0 u32 vector ((n+1)*1009 count, n x u32)
        0x62ae40 / 0x62aec0 the pairs and items of a GearData (rpc_args._gear_data); 0x835780 a StrStrMap
        string = w16 0x45efc0 (length < 0x8000) | w16(0xffff), w16(0x1ff), w32 0x4428e0 (longer), then the raw bytes
Statuses: MATCH (sizes and writers agree write for write: the capture will decode exactly), WRITES DIFFER, NO LAYOUT
(a parameter type rpc_args cannot read: the method stays unhandled), override (hand-written layout, not compared).
The comparison is by size and writer, so a u32/f32 or u8/bool mix-up is not detected (it does not change exactness).
Memory: about 1 GB (the evidence context). Writes C:\\TSW_Analysis\\Ledger\\capture_readiness_<UTC>.json.
"""
import os, sys, re, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sop_gates as S
import rpc_args as R

WRITER_CALLS = {0x899ce0: "id32", 0x45f010: "u64", 0x45efc0: "w16", 0x4428e0: "w32", 0x4fc0e0: "u32list",
                0x62ae40: "gear_pairs", 0x62aec0: "gear_items", 0x835780: "strstrmap",
                0x8999a0: "blob", 0x4c2b00: "u32map", 0x4c2810: "id32list", 0x45ee60: "u64list",
                0x8996a0: "blob", 0x4c2c40: "strlist", 0x590ef0: "strstrmap", 0x4fae50: "tradepostsearch",
                0xf3f400: "tradepostsearchproject", 0x500260: "guildmember", 0x4ffa50: "guild", 0x45eef0: "fbfriends",
                0x4c2890: "guildcommonranking", 0x4c2960: "guildranking", 0x477040: "paintball", 0x4fa2e0: "pvpmatchinfo",
                0x835a70: "playfieldinstancelist", 0x4c2a70: "tradepostresult", 0x9ebad0: "tradepostresultproject",
                0x4fb510: "communityserveroptions", 0x717b20: "itemprice"}
EXPECT = {"u8": [("raw", 1)], "u16": [("raw", 2)], "u32": [("raw", 4)], "f32": [("raw", 4)], "f64": [("raw", 8)],
          "u64": [("u64",)], "id32": [("id32",)], "u32list": [("u32list",)], "str": [("str",)],
          "geardata": [("str",), ("gear_pairs",), ("gear_items",)], "strstrmap": [("strstrmap",)],
          "blob": [("blob",)], "u32map": [("u32map",)], "id32list": [("id32list",)], "u64list": [("u64list",)],
          "strlist": [("strlist",)], "tradepostsearch": [("tradepostsearch",)],
          "tradepostsearchproject": [("tradepostsearchproject",)]}
EXPECT.update({k: [(k,)] for k in ("guildmember", "guild", "fbfriends", "guildcommonranking", "guildranking", "paintball",
                                    "pvpmatchinfo", "playfieldinstancelist", "tradepostresult", "tradepostresultproject",
                                    "communityserveroptions", "itemprice")})


def writes(ctx, a):
    ins = S.instructions(ctx, a); out = []
    for k, i in enumerate(ins):
        if i.mnemonic != "call" or not re.fullmatch(r"0x[0-9a-f]+", i.op_str): continue
        t = int(i.op_str, 16)
        if t == 0x895f90:
            prev = max([n for n in range(k) if ins[n].mnemonic == "call"] or [-1])
            ps = [j.op_str for j in ins[prev + 1:k] if j.mnemonic == "push"]
            out.append(("raw", int(ps[-2], 0) if len(ps) >= 2 and re.fullmatch(r"0x[0-9a-f]+|\d+", ps[-2]) else None))
        elif t in WRITER_CALLS:
            out.append((WRITER_CALLS[t],))
    toks = [x[0] if x[0] != "raw" else f"raw{x[1]}" for x in out]
    res, k = [], 0
    while k < len(out):
        if toks[k:k + 5] == ["w16", "w16", "w16", "w32", "rawNone"]: res.append(("str",)); k += 5; continue
        res.append(out[k]); k += 1
    return res


def main():
    ctx = S.context()
    rows = []
    for a in sorted(ctx["body"]):
        if not S.proxy_string(ctx, a): continue
        dpath = S.P("decomp_raw", "functions", f"{a:#x}.c")
        if not os.path.exists(dpath): continue
        r = S.evaluate(ctx, a, {"decomp_sha256": S.sha256_file(dpath), "reviewed": "(readiness)", "call_sites": [],
                                "notes": "", "wire_payload": []})
        fails = [k for k, v in r["gate_preview"].items() if not S.gate_ok(k, v)]
        miss = [k for k, v in r["anchors"].items() if not v]
        if miss or fails != ["3_byte_sum"] or r["status"] != "CANDIDATE_PENDING_GATES": continue
        ev = r["gate_preview"]["3_byte_sum"]["evidence"]
        method = ev.split(".", 1)[1]
        mid = int(r["gate_preview"]["5_uniqueness"]["method_id"], 16)
        cands = [(i, n, e) for i, d in R.CAT["client_to_server"].items() for n, e in d.items()
                 if n == method and isinstance(e.get("message_id"), str) and int(e["message_id"], 0) == mid]
        w = writes(ctx, a)
        row = {"address": f"{a:#x}", "name": r["proposed_name"], "rpc": ev, "method_id": f"{mid:#x}",
               "writes": [list(x) for x in w]}
        if len(cands) != 1:
            row["status"] = f"catalog: {len(cands)} entries with this name and id"; rows.append(row); continue
        ci, cn, ce = cands[0]
        row["params"] = ce.get("params")
        if R.OVERRIDES.get(f"{ci.replace('Proxy', '')}.{cn}"):
            row["status"] = "override"; rows.append(row); continue
        lay, _ = R.layout_for("C->S", ce)
        if lay is None:
            bad = [p for p in R._split_params(re.sub(r"/\*.*?\*/", " ", ce.get("params") or "")) if R.params_layout(p) is None]
            row.update(status="NO LAYOUT", unsupported=bad); rows.append(row); continue
        expect = [x for _, kind in lay for x in EXPECT.get(kind, [(kind,)])]
        row["expected"] = [list(x) for x in expect]
        row["status"] = "MATCH" if w == expect else "WRITES DIFFER"
        rows.append(row)
    c = collections.Counter(x["status"] for x in rows)
    print(f"proxies blocked only by Gate 3: {len(rows)}; " + ", ".join(f"{k} {v}" for k, v in c.most_common()))
    types = collections.Counter(re.sub(r"\s*\w+$", "", p.strip()) for x in rows for p in x.get("unsupported", []))
    if types: print("unsupported parameter types: " + "; ".join(f"{t} x{n}" for t, n in types.most_common()))
    for x in rows:
        if x["status"] == "WRITES DIFFER": print(f"   DIFFER {x['rpc']}: code {x['writes']} vs layout {x['expected']}")
    out = os.path.join(S.LEDGER, f"capture_readiness_{S.utc_stamp()}.json")
    json.dump({"artifact_type": "capture_readiness", "run_mode": "READ_ONLY", "counts": dict(c), "proxies": rows},
              open(out, "w", encoding="utf-8"), indent=1)
    print(f"report: {out}")


if __name__ == "__main__":
    main()
