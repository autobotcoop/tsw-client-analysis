"""READ_ONLY: the dependents record of the Rev 1.37 validation (step (5) part 5c of HISTORY.md line 970's NEXT; the
reviewer's rulings r81 (c) and r85 (b), 9918fc7f; Fable's casts (c1), (c9)-(c12); case table DEP1-DEP10 in
tools/ghidra/bar_expected.json, verbatim there). The record M7c reads (tools/ghidra/r4_figures.py).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_dependents.py --function-list <fl.json> --bar-list <appendix>
        --tool-links <links.json> --ghidra-links <links.json> [--out-dir C:\\TSW_Analysis\\Ledger]

Inputs. Two link files of the same form (artifact `r137_links`; written by the producers of part 5d), one per side:
  side, function_list_sha256 (content hash, the definition below), function_list_file_sha256, bar_list_sha256,
  producer_sha256, decoder (the decoder's identity: desc_flow.py SHA-256 for the tool, the Ghidra release for Ghidra),
  rows: [source function entry, instruction address, length, kind, [direct targets], recorded fall-through or null]
  kind: call (direct or indirect call: falls through, whatever an override or the callee's status says, c10),
        jump (direct unconditional jump: no fall-through), cond (conditional direct jump, loop family, jecxz: falls
        through), nofall (return, trap, indirect jump), fall (any other instruction: falls through).
  A producer writes every instruction with a direct target, and every instruction that falls through and whose next
  address (a + length, and the recorded fall-through if it differs) lies outside its function's body and inside the
  body of another function where one of the two is barred (DEP10); no other fall-through row.
Rules (cast (c1) with (c10)): E-links are direct calls / jumps / conditional jumps to a function's entry; C(X) is X and
everything reached over E-links (also through a barred function). X depends on a barred B when
  B is in C(X) (an E-link, or a fall-through from a function of C(X) into B's entry, r85 [283-285]);
  a function F of C(X), F not B, transfers directly, or falls through, to an address of B's body that is not B's entry
  (into_barred, [289-291]);
  an instruction of B's body transfers directly to a non-entry address of the body of a function F of C(X), F not B,
  or falls through into F's body at any address, F's entry included (out_of_barred, [297]; cast (c11)).
No other fall-through is a link (c12); non-entry transfers into a non-barred body are counted, not followed (c3).
Classes (c9): dependent under each set alone `both`; under one set alone `tool_only` / `ghidra_only`; only over a
path that mixes the sets `union_only`. Groups (as A-6b): `with_record` (non-barred, unnamed) and `named`
(USER_DEFINED); a barred function is in no class. Stops (DEP7): a link file of another function list (content or file
hash), of another bar list, or of the wrong side."""
import os, sys, json, bisect, hashlib, argparse, datetime, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import r137_bar

KINDS = ("call", "jump", "cond", "nofall", "fall")
TRANSFER = {"call", "jump", "cond"}
FALLS = {"call", "cond", "fall"}
CLASSES = ("both", "tool_only", "ghidra_only", "union_only")
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
hx = lambda a: f"{a:#x}"


class DependentsError(SystemExit):
    def __init__(self, msg): super().__init__(f"[STOP] dependents: {msg}"); self.msg = msg


def function_list_sha256(bodies):
    """bodies: {entry: [(lo, hi inclusive)]}; the definition of r137_d10_dump / r137_oob_starts / desc_flow."""
    return hashlib.sha256("\n".join(f"{e:#x}:" + ",".join(f"{lo:#x}-{hi:#x}" for lo, hi in sorted(r))
                                    for e, r in sorted(bodies.items())).encode()).hexdigest()


class Bodies:
    def __init__(self, body):
        self.body = body
        self.rng = sorted((lo, hi, f) for f, rs in body.items() for lo, hi in rs); self.starts = [r[0] for r in self.rng]
        self.maxlen = max((hi - lo for lo, hi, _ in self.rng), default=0)

    def owners(self, a):
        out = set(); j = bisect.bisect_right(self.starts, a) - 1
        while j >= 0 and self.rng[j][0] >= a - self.maxlen:
            lo, hi, f = self.rng[j]
            if lo <= a <= hi: out.add(f)
            j -= 1
        return out

    def inbody(self, f, a): return any(lo <= a <= hi for lo, hi in self.body.get(f, ()))


def links_of(rows, B, barred, side):
    """The links of one side: E-adjacency, sources per barred function, fall-through link records."""
    adj = collections.defaultdict(set); src = collections.defaultdict(set); out_at_entry = collections.defaultdict(set)
    ft_links, not_followed = [], 0
    for f, a, n, kind, targets, ff in rows:
        if kind not in KINDS: raise DependentsError(f"{side}: row {hx(a)} has kind {kind!r}")
        if kind in TRANSFER:
            for t in targets:
                if t in B.body: adj[f].add(t)                                      # E-link (also into a barred entry)
                for g in B.owners(t) - {f}:
                    if t == g: continue
                    if g in barred: src[g].add(("into", f))                         # into_barred [20-21]
                    if f in barred: src[f].add(("out", g))                          # out_of_barred [22-23]
                    if g not in barred and f not in barred: not_followed += 1       # (c3): counted, not followed
        if kind in FALLS:
            nexts = {a + n} | ({ff} if ff is not None else set())
            for t in sorted(nexts):
                if B.inbody(f, t): continue
                for g in B.owners(t) - {f}:
                    if not (f in barred or g in barred): continue                   # (c12): no other fall-through
                    if g in barred:
                        if t == g: adj[f].add(g); d, ent = "into_barred", True      # (1): as an E-link [283-285]
                        else: src[g].add(("into", f)); d, ent = "into_barred", False  # (2) [289-291]
                        ft_links.append({"source_function": hx(f), "source_instruction": hx(a), "barred_function": hx(g),
                                         "target_function": hx(g), "target_address": hx(t), "kind": "FALL_THROUGH",
                                         "at_entry": ent, "direction": d, "side": side})
                    if f in barred:                                                  # (3) [297], (c11): entry included
                        if t == g: out_at_entry[f].add(g)
                        else: src[f].add(("out", g))
                        ft_links.append({"source_function": hx(f), "source_instruction": hx(a), "barred_function": hx(f),
                                         "target_function": hx(g), "target_address": hx(t), "kind": "FALL_THROUGH",
                                         "at_entry": t == g, "direction": "out_of_barred", "side": side})
    return {"adj": adj, "src": src, "ft": ft_links, "not_followed": not_followed, "out_at_entry": out_at_entry}


def dependents(sides, barred, skip_out_at_entry=False):
    """{barred B: set of functions X with a dependency on B} over the union of the given sides' links."""
    rev = collections.defaultdict(set)
    for s in sides:
        for f, ts in s["adj"].items():
            for t in ts: rev[t].add(f)
    def reach_to(targets):
        seen, work = set(targets), list(targets)
        while work:
            x = work.pop()
            for p in rev[x]:
                if p not in seen: seen.add(p); work.append(p)
        return seen
    per = {}
    for b in sorted(barred):
        seeds = {b}
        for s in sides:
            seeds |= {g for _, g in s["src"].get(b, ())}
            if not skip_out_at_entry: seeds |= s["out_at_entry"].get(b, set())
        per[b] = reach_to(seeds)
    return per


def load_links(path, side, fl_content, fl_file, bar_sha):
    d = json.load(open(path, encoding="utf-8"))
    if d.get("artifact") != "r137_links": raise DependentsError(f"{os.path.basename(path)} is not a link file (DEP7)")
    if d.get("side") != side: raise DependentsError(f"{os.path.basename(path)} is the {d.get('side')} side, not {side} (DEP7)")
    for k, want in (("function_list_sha256", fl_content), ("function_list_file_sha256", fl_file), ("bar_list_sha256", bar_sha)):
        if d.get(k) != want: raise DependentsError(f"{side} link file {k} {d.get(k)} differs from the given {want} (DEP7)")
    rows = [(int(r[0]), int(r[1]), int(r[2]), r[3], [int(t) for t in r[4]], None if r[5] is None else int(r[5])) for r in d["rows"]]
    return d, rows


def build(fl_path, bar_path, tool_path, ghidra_path):
    fl = json.load(open(fl_path, encoding="utf-8"))["functions"]
    proj = {int(x["entry"], 16): x for x in fl if not x["external"]}
    formal = {e for e, x in proj.items() if x.get("source") == "USER_DEFINED"}
    body = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]] for f, x in proj.items() if x.get("body")}
    bar = r137_bar.load(bar_path, fl_path, {e: "USER_DEFINED" for e in formal}); barred = set(bar.addresses)
    flc, flf = function_list_sha256(body), sha(fl_path)
    td, trows = load_links(tool_path, "tool", flc, flf, bar.sha256)
    gd, grows = load_links(ghidra_path, "ghidra", flc, flf, bar.sha256)
    B = Bodies(body)
    T, G = links_of(trows, B, barred, "tool"), links_of(grows, B, barred, "ghidra")
    pt, pg, pu = dependents([T], barred), dependents([G], barred), dependents([T, G], barred)
    pu_no11 = dependents([T, G], barred, skip_out_at_entry=True)
    U = lambda per: set().union(*per.values()) - barred
    Dt, Dg, Du, Du11 = U(pt), U(pg), U(pu), U(pu_no11)
    cls = {x: ("both" if x in Dt and x in Dg else "tool_only" if x in Dt else "ghidra_only" if x in Dg else "union_only") for x in Du}
    group = lambda x: "named" if x in formal else "with_record"
    counts = {g: {c: sum(1 for x, k in cls.items() if k == c and group(x) == g) for c in CLASSES} for g in ("with_record", "named")}
    for g in counts: counts[g]["total"] = sum(counts[g][c] for c in CLASSES)
    deps = [{"entry": hx(x), "class": cls[x], "group": group(x), "barred": [hx(b) for b in sorted(barred) if x in pu[b]]} for x in sorted(Du)]
    rec = {"artifact": "r137_dependents", "utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
           "script_sha256": sha(os.path.abspath(__file__)), "function_list": os.path.basename(fl_path),
           "function_list_sha256": flc, "function_list_file_sha256": flf, "bar_list_file": os.path.basename(bar_path),
           "bar_list_sha256": bar.sha256, "barred": [hx(b) for b in sorted(barred)],
           "tool_links_file": os.path.basename(tool_path), "tool_links_sha256": sha(tool_path), "tool_decoder": td.get("decoder"),
           "tool_producer_sha256": td.get("producer_sha256"),
           "ghidra_links_file": os.path.basename(ghidra_path), "ghidra_links_sha256": sha(ghidra_path), "ghidra_decoder": gd.get("decoder"),
           "ghidra_producer_sha256": gd.get("producer_sha256"),
           "population": {"with_record": len(set(proj) - formal - barred), "named": len(formal)},
           "counts": counts, "total": len(Du),
           "per_barred": {hx(b): {"with_record": len((pu[b] - barred) - formal), "named": len(pu[b] & formal)} for b in sorted(barred)},
           "dependent_by_out_of_barred_fall_through_at_entry_only": [hx(x) for x in sorted(Du - Du11)],
           "non_entry_transfers_not_followed": {"tool": T["not_followed"], "ghidra": G["not_followed"]},
           "fall_through_links": sorted(T["ft"] + G["ft"], key=lambda r: (r["side"], int(r["source_instruction"], 16), r["target_function"])),
           "not_both_for_fable": [d["entry"] for d in deps if d["class"] != "both"],
           "dependents": deps}
    assert sum(counts[g]["total"] for g in counts) == len(Du) and not (Du & barred)
    return rec


def main():
    ap = argparse.ArgumentParser()
    for k in ("--function-list", "--bar-list", "--tool-links", "--ghidra-links"): ap.add_argument(k, required=True)
    ap.add_argument("--out-dir", default=r"C:\TSW_Analysis\Ledger")
    a = ap.parse_args()
    rec = build(a.function_list, a.bar_list, a.tool_links, a.ghidra_links)
    p = os.path.join(a.out_dir, f"r137_dependents_{rec['utc']}.json")
    if os.path.exists(p): raise DependentsError(f"{p} exists")
    json.dump(rec, open(p, "w", encoding="utf-8"), indent=1)
    c = rec["counts"]
    print(f"dependents: with_record {c['with_record']['total']} {dict((k, c['with_record'][k]) for k in CLASSES)}; "
          f"named {c['named']['total']} {dict((k, c['named'][k]) for k in CLASSES)}; fall-through links {len(rec['fall_through_links'])}")
    print(p, sha(p)[:8])


if __name__ == "__main__":
    main()
