"""Folding review, batch 3 (READ_ONLY): address-context scan of every committed formal name in the game.

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\fold_scan.py

Runs tools/ghidra/fold_context.py (validated on VC++ 2010 ground-truth programs: groundtruth_icf/gt_eval.py, 0 wrong
required) on TheSecretWorldDX11.exe for every current formal name (COMMIT logs minus quarantines), with its scope:

  FOLD_PROOF   the image puts the body to use as another function (fold_context's rules: VT/TH binding in an unrelated
               or base class, two slots of one table, derived binding at a foreign slot, RTTI-less code-stored table
               while the scope has RTTI)
  UNDECIDED    a binding class that cannot be compared (template / anonymous stand-in names)
  CONSISTENT   no visible fold; signals listed
Game-only contexts, reported as SIGNALs (the ground-truth programs do not model them, so they are never a proof here):
  UI2  the address is registered as a UI handler by more than one class or under more than one name (as_bindings.json)
  UIx  the address is registered as a UI handler asc::X::M while its formal name is something else
  callers by class: direct call/jump sites (sop_gates.call_index), the formal-name scope or vtable class of each caller
Risk lists (blind spots by construction, not quarantine grounds):
  direct-only  no vtable, thunk, data or UI context and no address taken in code: only direct calls reach it, so a
               fold would not be visible
  address-taken-in-code  the same, but code takes its address (push/mov of the address, e.g. a Lua registration):
               which function the code meant is not visible either
  base-only    a class's own virtual also bound in derived classes at the same slot: an identical derived override
               would look like inheritance
The previous fold sweep (batch 2, Ledger\\fold_sweep_*.json) is compared: its PROOF/RULE findings vs this scan's.
Writes C:\\TSW_Analysis\\Ledger\\fold_scan_<UTC>.json (local: holds game class names). No Ghidra access."""
import os, re, sys, json, glob, bisect, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import fold_context as FC
import fold_sweep as FS

SCRIPT = "tools/ghidra/fold_scan.py"


def main():
    ctx = S.context(); rn = ctx["rn"]; names = S._formal_names(ctx)
    kinds, quar = FS.committed_kinds()
    img = FC.Image(S.P("TheSecretWorldDX11.exe"))
    # ---- sanity: this RTTI scan against rtti_names.py (same Complete Object Locators, same classes) ----
    mine = {(c, o, vt) for vt, c, o, _ in img.vtables}
    theirs = {(c, o) for f, bs in rn.vt_slots.items() for c, o, _ in bs}
    sanity = {"vtables": len(img.vtables), "classes": len(img.bases), "rtti_names_classes": len(rn.bases),
              "classes_missing_vs_rtti_names": sorted(set(rn.bases) - set(img.bases))[:10],
              "bound_functions": len(img.slot_of), "rtti_names_bound_functions": len(rn.vt_slots),
              "functions_bound_here_not_there": sum(1 for f in img.slot_of if f not in rn.vt_slots),
              "functions_bound_there_not_here": sum(1 for f in rn.vt_slots if f not in img.slot_of),
              "thunks": sum(len(v) for v in img.thunks_to.values()), "code_stored_tables": len(img.stored_starts())}
    print("sanity:", json.dumps(sanity))
    # ---- game-only contexts ----
    ui = collections.defaultdict(set)
    if os.path.exists(S.AS_BINDINGS):
        for b in json.load(open(S.AS_BINDINGS, encoding="utf-8"))["bindings"]:
            if b["handler"]:
                cs = b["cpp_class"] if isinstance(b["cpp_class"], list) else [b["cpp_class"]]
                ui[int(b["handler"], 16)].add((tuple(sorted(c for c in cs if c)), b["name"]))
    calls = S.call_index(ctx)
    iv = sorted((s, e, f) for f, rs in ctx["body"].items() for s, e in rs)
    starts = [x[0] for x in iv]

    def containing(va):
        i = bisect.bisect_right(starts, va) - 1
        while i >= 0 and iv[i][0] > va - 0x100000:
            if iv[i][0] <= va <= iv[i][1]: return iv[i][2]
            i -= 1
        return None

    def caller_class(f):
        if f in names: return S._split_last(names[f])[0] or "(global)"
        cs = sorted({c for c, _, _ in rn.vt_slots.get(f, ())})
        return cs[0] if len(cs) == 1 else None

    recs, tally, risk = [], collections.defaultdict(collections.Counter), collections.defaultdict(list)
    for a, name in sorted(names.items()):
        kind = kinds.get(a, ("?",))[0]
        scope, meth = S._split_last(name or "")
        cx = img.contexts(a)
        v, F = img.verdict(a, scope, cx)
        F = [list(f[:3]) for f in F]
        regs = ui.get(a, set())
        if len(regs) > 1:
            F.append(["SIGNAL", "UI2", f"registered as a UI handler {len(regs)} ways: {sorted(regs)[:3]}"])
        for cs, m in regs:
            if not any(f"asc::{c}::{m}" == name for c in cs):
                F.append(["SIGNAL", "UIx", f"registered as UI handler {list(cs)}::{m}, named {name}"]); break
        sites = calls.get(a, [])
        callers = [containing(s) for s, _ in sites]
        ccls = collections.Counter(caller_class(f) if f else None for f in callers)
        structural = [k for k, _ in cx]
        code_refs = sum(1 for s in img.refs.get(a, ()) if img.in_exec(s))
        if not structural and not regs:
            risk["address-taken-in-code" if code_refs else "direct-only"].append(f"{a:#x}")
        own_b = [d for k, d in cx if k in ("VT", "TH") and img.relation(scope, d["class"]) == "own"]
        der_b = [d for k, d in cx if k in ("VT", "TH") and img.relation(scope, d["class"]) == "derived"]
        if own_b and der_b and v == "CONSISTENT": risk["base-only"].append(f"{a:#x}")
        tally[kind][v] += 1
        for f in F: tally[kind][f"{f[0]} {f[1]}"] += 1
        rec = {"function_entry": f"{a:#x}", "kind": kind, "name": name, "verdict": v, "findings": F,
               "contexts": [[k, {x: (f"{y:#x}" if isinstance(y, int) and x in ("table", "thunk", "at", "run_start",
                                                                                  "catchable_type", "via_thunk") else y)
                                 for x, y in d.items()}] for k, d in cx][:40],
               "direct_sites": len(sites), "code_address_refs": code_refs, "caller_classes": [[k, n] for k, n in ccls.most_common(8)]}
        if v != "CONSISTENT" or any(f[0] != "SIGNAL" or f[1] in ("UI2", "UIx", "RLn", "DONLY", "CT") for f in F):
            recs.append(rec)
    # ---- compare with batch 2 ----
    sw = sorted(glob.glob(os.path.join(S.LEDGER, "fold_sweep_*.json")))
    cmp_ = {}
    if sw:
        prev = json.load(open(sw[-1], encoding="utf-8"))
        p2 = {r["function_entry"]: sorted({f"{f[1]} {f[0]}" for f in r["findings"] if f[1] in ("RULE", "PROOF")})
              for r in prev["records"] if any(f[1] in ("RULE", "PROOF") for f in r["findings"])}
        p3 = {r["function_entry"] for r in recs if r["verdict"] == "FOLD_PROOF"}
        cmp_ = {"sweep": os.path.basename(sw[-1]), "batch2_rule_or_proof": len(p2), "batch3_fold_proof": len(p3),
                "both": sorted(set(p2) & p3), "batch2_only": {a: p2[a] for a in sorted(set(p2) - p3)},
                "batch3_only": sorted(p3 - set(p2))}
    out = os.path.join(S.LEDGER, f"fold_scan_{S.utc_stamp()}.json")
    rep = {"artifact_type": "fold_scan", "script_name": SCRIPT, "run_mode": "READ_ONLY", "program_sha256": S.LOCKED_SHA256,
           "generated_utc": S.utc_stamp(), "names_checked": len(names), "sanity": sanity,
           "tally": {k: dict(v) for k, v in tally.items()}, "risk": {k: v for k, v in risk.items()},
           "risk_counts": {k: len(v) for k, v in risk.items()}, "compare_batch2": cmp_, "records": recs}
    json.dump(rep, open(out, "w", encoding="utf-8"), indent=1, default=list)
    print(f"{'kind':26} {'names':>6} {'PROOF':>6} {'UNDEC':>6}  signals")
    for k, t in sorted(tally.items(), key=lambda kv: -sum(kv[1][x] for x in ("CONSISTENT", "FOLD_PROOF", "UNDECIDED"))):
        n = t["CONSISTENT"] + t["FOLD_PROOF"] + t["UNDECIDED"]
        sig = {x[7:]: y for x, y in t.items() if x.startswith("SIGNAL ")}
        print(f"{k:26} {n:6} {t['FOLD_PROOF']:6} {t['UNDECIDED']:6}  {sig}")
    print("FOLD_PROOF records:")
    for r in recs:
        if r["verdict"] == "FOLD_PROOF":
            print(f"  {r['function_entry']} [{r['kind']}] {r['name']}")
            for f in r["findings"]:
                if f[0] == "PROOF": print(f"      {f[1]}: {f[2]}")
    print("UNDECIDED:", sum(1 for r in recs if r["verdict"] == "UNDECIDED"))
    print("risk counts:", rep["risk_counts"])
    print("compare with batch 2:", json.dumps({k: (v if not isinstance(v, (list, dict)) or len(v) < 12 else f"{len(v)} items") for k, v in cmp_.items()}))
    print("report:", out)


if __name__ == "__main__":
    main()
