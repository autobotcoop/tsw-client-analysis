"""SOP-REV-001 planner (READ_ONLY): plate comments for the vtordisp thunks of formally named RPC handlers (SOP Rev 1.28,
Decision point 2 of 2026-11-11: a thunk keeps Ghidra's default name and receives a plate comment stating the fact; it
is not counted as a formal name).

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\plan_thunk_comments.py

For every handler X that the RPC handler rule (sop_gates._handler, owner rule Rev 1.29) predicts and that carries the
formal name <owner>::<Method>, every vtordisp thunk on a path to X becomes a record: the classes whose handler tables
hold it (class, table offset, slot), its adjustment, X and its name, the dispatcher. A thunk that already carries a
formal name, or that the rule reaches for more than one handler, is not planned. Does not open the Ghidra project.
Writes C:\\TSW_Analysis\\Ledger\\thunk_comment_plan_<UTC>.json and prints its SHA-256; commit_thunk_comments.py consumes it.
"""
import os, sys, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

SCRIPT = "tools/ghidra/plan_thunk_comments.py"


def main():
    ctx = S.context(); rn = ctx["rn"]; names = S._formal_names(ctx); h = S._handler(ctx)
    thunks = collections.defaultdict(list)
    skipped = collections.Counter()
    for x, ps in sorted(h["pred"].items()):
        owner = S._handler_owner(rn, sorted({p["class"] for p in ps})); ms = {p["method"] for p in ps}
        if len(ms) != 1 or not owner or names.get(x) != f"{owner}::{next(iter(ms))}":
            skipped["handler not formally named as owner::method"] += 1; continue
        for p in ps: thunks[p["thunk"]].append(dict(p, handler_name=names[x]))
    recs = []
    for t, ps in sorted(thunks.items()):
        targets = {p["target"] for p in ps}
        if len(targets) != 1: skipped["thunk reaches several handlers"] += 1; continue
        if t in names: skipped["thunk already formally named"] += 1; continue
        p0 = ps[0]
        recs.append({"function_entry": f"{t:#x}", "handler": f"{p0['target']:#x}", "handler_name": p0["handler_name"],
                     "adjust": f"{p0['adjust']:#x}", "dispatcher": f"{p0['dispatcher']:#x}",
                     "dispatch": f"{p0['interface']}Dispatch_t::Dispatch{p0['method']}", "base": p0["base"],
                     "slot": p0["slot"], "tables": sorted({(p["class"], f"{p['table_offset']:#x}") for p in ps}),
                     "vtable_bindings": [list(b) for b in sorted(set(rn.vt_slots.get(t, ())))],
                     "action": "SET_PLATE_COMMENT"})
    stamp = S.utc_stamp()
    plan = {"artifact_type": "thunk_comment_plan", "script_name": SCRIPT, "run_mode": "READ_ONLY",
            "program_sha256": ctx["sha"], "generated_utc": stamp,
            "rule": "SOP Rev 1.28 Decision point 2: vtordisp thunks keep the default name and get a plate comment",
            "count_verification": {"thunks": len(recs), "skipped": dict(skipped),
                                   "handlers": len({r["handler"] for r in recs})},
            "records": recs, "non_actions": ["no names changed", "not counted as formal names", "no other comment touched"]}
    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"thunk_comment_plan_{stamp}.json")
    json.dump(plan, open(out, "w", encoding="utf-8"), indent=1)
    print(f"program sha256 {ctx['sha']}  run_mode READ_ONLY")
    print(f"thunks {len(recs)} for {plan['count_verification']['handlers']} handlers; skipped {dict(skipped)}")
    print("plan:", out); print("plan sha256:", S.sha256_file(out))


if __name__ == "__main__":
    main()
