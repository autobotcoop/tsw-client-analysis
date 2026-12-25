# @runtime PyGhidra
"""SOP-REV-001 Phase 5 planner (READ_ONLY): promotion plan for reviewed candidates.

  python -I tools/ghidra/plan_promotion.py [--only 0x737f30,0x9a9d50]

Plans every function in tools/ghidra/reviews.tsv (or only the listed ones). Works from the exe and the analysis files
(it does not open the Ghidra project). Anchors, gates and names come from tools/ghidra/sop_gates.py (see its
docstring and NAMING.md). Every record's status is CANDIDATE_PENDING_GATES or [UNRESOLVED] (SOP Phase 5: a planner
never emits "ready"); tools/ghidra/commit_promotion.py re-runs the gates at commit time.
--round-trip <file>: the saved result for template classes (Amendment V, clause 5); without
it every such row stays [UNRESOLVED], and the plan lists the rows that wait for it alone.
Writes C:\\TSW_Analysis\\Ledger\\promotion_plan_<UTC>.json and prints the results and the plan's SHA-256.
"""
import os, sys, json, hashlib, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import fold_gates as FG
import template_ddtor as T

SCRIPT = "tools/ghidra/plan_promotion.py"


def run_planner():
    ap = argparse.ArgumentParser(); ap.add_argument("--only", default="")
    ap.add_argument("--round-trip", default="")
    a = ap.parse_args()
    reviews = S.read_reviews()
    only = [int(x, 16) for x in a.only.split(",") if x.strip()]
    targets = only or sorted(reviews)
    missing = [x for x in targets if x not in reviews]
    if missing: raise SystemExit(f"refused: no review for {[hex(x) for x in missing]} (read the code, then record it)")
    standing = FG.standing()                          # SOP Rev 1.35 standing validation: stops without a 0-wrong result
    ctx = S.context()
    if a.round_trip: ctx["round_trip"] = a.round_trip
    allrecs = [S.evaluate(ctx, x, reviews[x]) for x in targets]
    # SOP Rev 1.35: a candidate with a fold proof is QUARANTINED_SHARED_ICF and is kept out of the plan
    folded = [r for r in allrecs if r["status"] == S.FOLD_STATUS]
    records = [r for r in allrecs if r["status"] != S.FOLD_STATUS]
    stamp = S.utc_stamp()
    plan = {"artifact_type": "promotion_plan",
            "provenance": {"program_name": "TheSecretWorldDX11.exe", "program_sha256": ctx["sha"], "script_name": SCRIPT,
                           "run_mode": "READ_ONLY", "generated_utc": stamp,
                           "reviews_sha256": S.sha256_file(S.REVIEWS_TSV), "fold_standing": standing},
            "scope": {"phase": "5", "objective": "promotion plan for reviewed candidates", "mutation_policy": "READ_ONLY"},
            "count_verification": {"planned": len(targets), "records": len(records),
                                   "fold_quarantined": [{"function_entry": r["function_entry"], "name": r["proposed_name"],
                                                         "reason": r["reason"]} for r in folded],
                                   "by_status": dict(collections.Counter(r["status"] for r in records)),
                                   "all_gates_pass": sum(S.all_gates_pass(r) for r in records),
                                   "accounting_matches": len(targets) == len(records) + len(folded)},
            "records": records,
            "non_actions": ["no Ghidra change", "no data types, structures or signatures (Phase 6)",
                            "gates are a preview; the committer re-runs them"]}
    # Amendment V: the named builds (clause 7), and the rows that wait for clause 5 alone
    if any(r["facts"].get("amendment_v") for r in allrecs):
        T.require_builds(standing)
        plan["count_verification"]["for_round_trip"] = [
            {"function_entry": r["function_entry"], "proposed_name": r["proposed_name"],
             "decorated_name": r["facts"]["amendment_v"]["decorated_name"]}
            for r in records if T.for_round_trip(r, S.gate_ok)]
    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"promotion_plan_{stamp}.json")
    raw = json.dumps(plan, indent=1).encode("utf-8"); open(out, "wb").write(raw)
    print(f"program TheSecretWorldDX11.exe  sha256 {ctx['sha']}  run_mode READ_ONLY")
    for r in records:
        print(f"{r['function_entry']}  {r['proposed_name']}  [{r['kind']}]  {r['status']}")
        for k, v in r["anchors"].items(): print(f"   {k}: " + ("; ".join(v) or "MISSING"))
        for k, v in r["gate_preview"].items():
            print(f"   gate {k}: {v['result']}" + (f" (pass condition: {v['pass_condition']})" if v.get("pass_condition") else ""))
        if r.get("review_flag"): print(f"   REVIEW FLAG: {r['review_flag']}")
        print(f"   reason: {r['reason']}")
    for r in folded: print(f"{r['function_entry']}  {r['proposed_name']}  KEPT OUT: {r['status']}: {r['reason']}")
    print(f"fold standing validation: {standing['groundtruth_result']} (fold_context.py {standing['fold_context_sha256'][:16]}..., 0 wrong)")
    cv = plan["count_verification"]
    print(f"records {cv['records']}; by status {cv['by_status']}; all gates pass {cv['all_gates_pass']}")
    print(f"plan: {out}\nplan sha256: {hashlib.sha256(raw).hexdigest()}")


if __name__ == "__main__":
    run_planner()
