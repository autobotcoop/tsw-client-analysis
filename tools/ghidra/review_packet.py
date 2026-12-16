"""SOP code-review helper (READ_ONLY apart from tools/ghidra/reviews.tsv).

  Print review packets (everything needed to read a function in full):
    python -I tools/ghidra/review_packet.py 0x45c780 [0x... ...]
  Record a review after reading the code (stores the decompiled file's SHA-256 with it):
    python -I tools/ghidra/review_packet.py --record 0x45c780 --reviewed "2026-11-09 (assistant, full code read)"
        --wire "u32 nCharacterInstance" --notes "what the code does" [--call-sites 0x52b9c0,...]
  Screen candidates by kind (automatic anchors and gates, no review; for batching):
    python -I tools/ghidra/review_packet.py --screen proxy [--limit 40]
  Screen all game-evidence kinds (step 9 of every committing batch; cascade report against the previous result):
    python -I tools/ghidra/review_packet.py --screen all [--limit 40] [--baseline <earlier screen_all JSON>]
  Refresh the capture counts (local captures needed; writes counts only):
    python -I tools/ghidra/review_packet.py --refresh-captures [captures folder]

A packet shows: the decompiled file and its SHA-256, the function's own strings, RTTI vtable bindings, .cpp paths and
assert lines, `ret N`, calls to serializer / stream primitives, the proxy send hash, direct callers with the pushes
before each call, the current review (if any), the automatic gate preview, and the full decompiled code.
"""
import os, re, sys, json, struct, collections, argparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S


def direct_callers(ctx, target):
    """Direct `call rel32` sites of target with the pushes since the caller's previous call."""
    img, B = ctx["img"], ctx["B"]
    text = next(s for s in ctx["rn"].pe.sections if s.Name.rstrip(b"\0") == b".text")
    t0, t1 = text.VirtualAddress, text.VirtualAddress + text.Misc_VirtualSize
    out, o = [], t0
    while True:
        o = img.find(b"\xe8", o, t1)
        if o == -1: break
        if B + o + 5 + struct.unpack_from("<i", img, o + 1)[0] == target:
            site = B + o; caller = S.containing(ctx, site)
            pushes = None
            if caller:
                cins = S.instructions(ctx, caller)
                k = next((n for n, i in enumerate(cins) if i.address == site), None)
                if k is not None:
                    prev = max([n for n in range(k) if cins[n].mnemonic == "call"] or [-1])
                    pushes = sum(1 for j in cins[prev + 1:k] if j.mnemonic == "push")
            out.append((site, caller, pushes))
        o += 1
    return out


def packet(ctx, a, reviews):
    dpath = S.P("decomp_raw", "functions", f"{a:#x}.c")
    print("=" * 100)
    print(f"FUNCTION {a:#010x}   decompiled file {os.path.relpath(dpath, S.PROJ)}  sha256 {S.sha256_file(dpath)}")
    ins = S.instructions(ctx, a)
    print("own strings:"); [print(f"   {s.strip()[:150]!r}") for s in ctx["own"][a]]
    binds = sorted({(c, o, s) for c, o, s in ctx["rn"].vt_slots.get(a, ())})
    print("RTTI vtable bindings: " + ("; ".join(f"{c} +{o:#x} slot {s} (vtable slots {len(ctx['rn'].prim_vt.get(c, []))})"
                                                for c, o, s in binds) or "none"))
    rets = sorted({i.op_str or "0" for i in ins if i.mnemonic in ("ret", "retn")})
    print(f"returns: {rets}")
    calls = collections.Counter()
    for i in ins:
        if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str):
            t = int(i.op_str, 16)
            if t in S.WRITERS: calls[f"{t:#x} {S.WRITERS[t]}"] += 1
            elif t in S.READERS: calls[f"{t:#x} {S.READERS[t]}"] += 1
            elif t == S.ASSERT_HANDLER: calls[f"{t:#x} assert handler"] += 1
    print("primitive calls: " + (", ".join(f"{k} x{v}" for k, v in sorted(calls.items())) or "none"))
    h, site = S.send_hash(ctx, a, ins)
    if h is not None: print(f"send: vtable slot 0 at {site}, method hash {h:#010x}, functions with this hash "
                            f"{[hex(x) for x in ctx['proxy_hashes'].get(h, [])]}")
    hops, unproven = S.direct_hops(ctx, a)
    print(f"proven direct hops ({len(hops)}; {len(unproven)} raw byte matches not instructions): " +
          ", ".join(f"{h['kind']} {h['site']} in {h['caller']}" + (f" ({h['pushes']} pushes, add esp {4 * h['cleanup']})"
                                                                   if h["kind"] == "call" else "") for h in hops[:12]))
    rv = reviews.get(a)
    print("review: " + (f"{rv['reviewed']}; sha {rv['decomp_sha256'][:16]}...; notes: {rv['notes']}" if rv else "none"))
    pre = S.evaluate(ctx, a, rv or {"decomp_sha256": S.sha256_file(dpath), "reviewed": "(not reviewed)",
                                    "call_sites": [], "notes": "", "wire_payload": []})
    print(f"proposed name: {pre['proposed_name']} ({pre['kind']}); status {pre['status']}")
    for k, v in pre["anchors"].items(): print(f"   {k}: " + ("; ".join(v) or "MISSING"))
    for k, v in pre["gate_preview"].items():
        print(f"   gate {k}: {v['result']}" + (f" (pass condition: {v['pass_condition']})" if v.get("pass_condition") else ""))
    if pre.get("review_flag"): print(f"   REVIEW FLAG: {pre['review_flag']}")
    print("-" * 100 + "\n" + open(dpath, encoding="utf-8", errors="replace").read())


def screen_uihandler(ctx, limit):
    """SOP Rev 1.32/1.34: refusals, standing validation, and the automatic gates of every registered candidate."""
    ui = S._uihandler(ctx)
    if not ui["inputs"]: raise SystemExit(f"missing inputs: {S.AS_BINDINGS} or {S.AS_MAP}")
    ref = collections.Counter(re.sub(r"declarations of \w+ in", "declarations of M in", re.sub(r" \((?!no Identity|Rev).*\)$", "", r))
                              for r in ui["refused"].values())
    print(f"inputs {ui['inputs']}")
    print(f"registered handlers {len(ui['pred']) + len(ui['refused'])}: candidates {len(ui['pred'])} in "
          f"{ui['validation']['classes']} classes; refused {len(ui['refused'])}")
    for k, v in ref.most_common(): print(f"   refused {v:4d}  {k}")
    v = ui["validation"]
    print(f"standing validation: template kind agrees {v['kind_agree']}, disagrees {v['kind_disagree']}; instance class "
          f"agrees {v['class_agree']}, disagrees {v['class_disagree']}; corroborated by a clue {v['corroborated']}")
    st, ok, by_cls = collections.Counter(), [], collections.Counter()
    for a, p in sorted(ui["pred"].items()):
        dpath = S.P("decomp_raw", "functions", f"{a:#x}.c")
        if not os.path.exists(dpath) or a not in ctx["body"]: st["not decompiled yet"] += 1; continue
        r = S.evaluate(ctx, a, {"decomp_sha256": S.sha256_file(dpath), "reviewed": "(screen)", "call_sites": [],
                                "notes": "", "wire_payload": []})
        if r["kind"] != "uihandler": st[f"routed elsewhere: {r['status']} {r['reason'][:60]}"] += 1; continue
        fails = [k for k, g in r["gate_preview"].items() if not S.gate_ok(k, g)]
        if r["status"] != "CANDIDATE_PENDING_GATES": st[f"status {r['status']}"] += 1; continue
        if fails:
            st["gate 1: " + (r["gate_preview"]["1_arity"]["failure"] or "?").split(":")[0] if fails == ["1_arity"] else f"failing {fails}"] += 1
            continue
        flag = r["gate_preview"]["1_arity"]["pass_condition"]
        st["PASS (" + flag + ")"] += 1; ok.append((a, r["proposed_name"])); by_cls[p["X"]] += 1
    for k, n in st.most_common(): print(f"   {n:4d}  {k}")
    print(f"pass every automatic anchor and gate: {len(ok)} in {len(by_cls)} classes (each still needs a full code read)")
    for c, n in sorted(by_cls.items(), key=lambda x: (x[1], x[0]))[:limit]: print(f"   {n:3d}  asc::{c}")


def _claims(ctx):
    """Every address an adopted game-evidence kind claims, with the kinds that claim it."""
    cand = collections.defaultdict(set)
    for k, fn in [("uihandler", S._uihandler), ("cvtable", S._cvtable), ("ddtor", S._ddtor), ("handler", S._handler),
                  ("ctordtor", S._ctordtor), ("simscreen", S._simscreen)]:
        for a in fn(ctx)["pred"]: cand[a].add(k)
    for a in ctx["body"]:
        own = ctx["own"][a]
        if any(S.DISPATCH_RE.match(s) for s in own): cand[a].add("dispatcher")
        if S.proxy_string(ctx, a): cand[a].add("proxy")
        if any("::ReadSubClass(" in s for s in own): cand[a].add("reader")
        if any(S.log_methods(s) for s in own) and any(re.search(r"\.cpp", s, re.I) for s in own): cand[a].add("callgraph")
        if ctx["rn"].vt_slots.get(a) and S._override_source(ctx, a): cand[a].add("override")
    return cand


def screen_all(ctx, limit, baseline=None):
    """All kinds (step 9 of every committing batch): every function without a formal name that an adopted
    game-evidence kind claims, through sop_gates.evaluate (fold check included). Writes the local result
    (addresses and gate results only) to the Ledger and reports candidates that pass now but did not pass in the
    previous result (cascades). Library and Lua pipelines are not part of this screen."""
    import glob
    formal, reviews = S._formal_names(ctx), S.read_reviews()
    cand = _claims(ctx)
    open_ = sorted(a for a in cand if a not in formal)
    print(f"formal names {len(formal)}; claimed addresses {len(cand)}; without a formal name {len(open_)}")
    rows, tally = [], collections.Counter()
    for a in open_:
        claims = sorted(cand[a])
        dpath = S.P("decomp_raw", "functions", f"{a:#x}.c")
        if not os.path.exists(dpath) or a not in ctx["body"]:
            tally[("not decompiled", ",".join(claims))] += 1; continue
        sha = S.sha256_file(dpath)
        try:
            r = S.evaluate(ctx, a, {"decomp_sha256": sha, "reviewed": "(screen)", "call_sites": [], "notes": "",
                                    "wire_payload": []})
        except Exception as e:
            tally[("error", type(e).__name__)] += 1
            rows.append({"a": f"{a:#x}", "kind": None, "claims": claims, "pass": False, "status": "error",
                         "name": None, "fails": [], "missing": [], "review": None, "flag": "", "fold": None,
                         "reason": f"{type(e).__name__}: {e}"[:160]}); continue
        fails = [k for k, v in r["gate_preview"].items() if not S.gate_ok(k, v)]
        miss = [k for k, v in r["anchors"].items() if not v]
        ok = not fails and not miss and r["status"] == "CANDIDATE_PENDING_GATES"
        rv = reviews.get(a)
        tally[(r["kind"], "PASS" if ok else r["status"])] += 1
        rows.append({"a": f"{a:#x}", "kind": r["kind"], "claims": claims, "pass": ok, "status": r["status"],
                     "name": r["proposed_name"], "fails": fails, "missing": miss,
                     "review": "none" if not rv else ("current" if rv["decomp_sha256"] == sha else "stale"),
                     "flag": r.get("review_flag") or "",
                     "fold": (r["gate_preview"].get("5_uniqueness") or {}).get("fold_check", {}).get("verdict"),
                     "reason": (r.get("reason") or "")[:160]})
    nd = sum(n for (k, _), n in tally.items() if k == "not decompiled")
    print(f"evaluated {len(rows)}; not decompiled {nd}")
    print("tally by kind and status:")
    for (k, s), n in sorted(tally.items(), key=lambda x: (str(x[0][0]), -x[1])): print(f"   {str(k):14s} {s:40s} {n:6d}")
    passing = [r for r in rows if r["pass"]]
    pc = collections.Counter((r["kind"], r["review"], bool(r["flag"])) for r in passing)
    print(f"PASS {len(passing)} by kind, review state, review flag (each still needs a full code read):")
    for (k, rvw, fl), n in sorted(pc.items()): print(f"   {k:12s} review {rvw:8s} {'REVIEW FLAG' if fl else '':11s} {n:5d}")
    for r in passing[:limit]:
        print(f"   PASS {r['a']:>10s}  {r['kind']:10s} review {r['review']:8s} {r['name']}"
              + (f"   REVIEW FLAG: {r['flag']}" if r["flag"] else ""))
    if len(passing) > limit: print(f"   ... {len(passing) - limit} more (--limit)")
    prev = baseline or max(glob.glob(os.path.join(S.LEDGER, "screen_all_*.json")), default=None)
    out = os.path.join(S.LEDGER, f"screen_all_{S.utc_stamp()}.json")
    json.dump(rows, open(out, "w", encoding="utf-8"), indent=0)
    if prev:
        before = {r["a"]: r for r in json.load(open(prev, encoding="utf-8")) if r.get("pass")}
        new = [r for r in passing if r["a"] not in before]
        gone = sorted(set(before) - {r["a"] for r in passing})
        named = [a for a in gone if int(a, 16) in formal]
        print(f"cascade report against {prev}: previous PASS {len(before)}; pass now but not before: {len(new)}; "
              f"no longer pass: {len(gone)} (formal name since: {len(named)}, other: {len(gone) - len(named)})")
        for r in new: print(f"   NEW PASS {r['a']:>10s}  {r['kind']:10s} review {r['review']:8s} {r['name']}"
                            + (f"   REVIEW FLAG: {r['flag']}" if r["flag"] else ""))
        for a in gone:
            if a not in named: print(f"   NO LONGER PASSES {a}  {before[a]['name']}")
    else:
        print("cascade report: no previous screen_all result in the Ledger (pass --baseline)")
    print(f"screen written to {out}")


def screen(ctx, kind, limit, baseline=None):
    if kind == "all": return screen_all(ctx, limit, baseline)
    if kind == "uihandler": return screen_uihandler(ctx, limit)
    rows, why, results = [], collections.Counter(), []
    for a in sorted(ctx["body"]):
        if kind == "proxy" and not S.proxy_string(ctx, a): continue
        if kind == "reader" and not any(s for s in ctx["own"][a] if "::ReadSubClass(" in s): continue
        if kind == "callgraph" and (S.proxy_string(ctx, a) or any("::ReadSubClass(" in s for s in ctx["own"][a])
                                    or not any(S.log_methods(s) for s in ctx["own"][a])
                                    or not any(re.search(r"\.cpp", s, re.I) for s in ctx["own"][a])): continue
        dpath = S.P("decomp_raw", "functions", f"{a:#x}.c")
        if not os.path.exists(dpath): continue
        r = S.evaluate(ctx, a, {"decomp_sha256": S.sha256_file(dpath), "reviewed": "(screen)", "call_sites": [],
                                "notes": "", "wire_payload": []})
        if kind == "callgraph": results.append(r)
        fails = [k for k, v in r["gate_preview"].items() if not S.gate_ok(k, v)]
        miss = [k for k, v in r["anchors"].items() if not v]
        for k in fails: why[f"{k} {r['gate_preview'][k]['result']}"] += 1
        for k in miss: why[f"missing {k}"] += 1
        rows.append((not fails and not miss and r["status"] == "CANDIDATE_PENDING_GATES", a, r["proposed_name"], fails, miss))
    ok = [r for r in rows if r[0]]
    print(f"{kind} candidates: {len(rows)}; pass every automatic anchor and gate: {len(ok)} (each still needs a code review)")
    print("failures: " + ", ".join(f"{k} {v}" for k, v in why.most_common()))
    for r in ok[:limit]: print(f"   PASS {r[1]:#x}  {r[2]}")
    if kind == "callgraph":          # local screen result (addresses and gate results only), not in git
        out = os.path.join(S.LEDGER, f"screen_callgraph_{S.utc_stamp()}.json")
        json.dump([{"function_entry": r["function_entry"], "proposed_name": r["proposed_name"], "status": r["status"],
                    "reason": r["reason"], "gates": {k: v["result"] for k, v in r["gate_preview"].items()},
                    "missing": [k for k, v in r["anchors"].items() if not v]} for r in results],
                  open(out, "w", encoding="utf-8"), indent=1)
        print(f"screen written to {out}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("addrs", nargs="*")
    ap.add_argument("--record"); ap.add_argument("--reviewed"); ap.add_argument("--wire", default="")
    ap.add_argument("--notes"); ap.add_argument("--call-sites", default="")
    ap.add_argument("--screen", choices=["proxy", "reader", "callgraph", "uihandler", "all"]); ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--baseline", help="--screen all: earlier screen_all JSON for the cascade report "
                                       "(default: the latest screen_all_*.json in the Ledger)")
    ap.add_argument("--refresh-captures", nargs="?", const=S.DEFAULT_CAPS)
    a = ap.parse_args()
    if a.refresh_captures:
        print("PassBlob classes %d, client RPC methods %d, captures %d" % S.refresh_capture_counts(a.refresh_captures))
        return
    if a.record:
        if not a.reviewed or not a.notes: raise SystemExit("--record needs --reviewed and --notes")
        sha = S.record_review(int(a.record, 16), a.reviewed, [int(x, 16) for x in a.call_sites.split(",") if x.strip()],
                              [x.strip() for x in a.wire.split(" | ") if x.strip()], a.notes)
        print(f"recorded review of {a.record} (decompiled file sha256 {sha}) in {os.path.relpath(S.REVIEWS_TSV, S.PROJ)}")
        return
    ctx = S.context()
    if a.screen: screen(ctx, a.screen, a.limit, a.baseline); return
    reviews = S.read_reviews()
    for x in a.addrs: packet(ctx, int(x, 16), reviews)


if __name__ == "__main__":
    main()
