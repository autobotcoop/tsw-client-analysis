"""SOP-REV-001 planner (READ_ONLY): formal names for Lua-registered game functions (evidence kind 'Lua binding', SOP
Rev 1.11, user decision 2026-11-10; luagates.py).

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\plan_lua_names.py

Reads the exe (hash-locked), the decompile index, tools/ghidra/libmatch_candidates.tsv (the Lua API functions) and
tools/ghidra/reviews.tsv (code reviews); does not open the Ghidra project. Every lua_pushcclosure registration of a
non-library function becomes a record: CANDIDATE_PENDING_GATES (all anchors, gates and a current code review) with the
name LuaApi::<table>::<name>, or [UNRESOLVED] with the reason. Writes C:\\TSW_Analysis\\Ledger\\lua_name_plan_<UTC>.json
and prints its SHA-256. commit_lua_names.py re-runs the evaluation.
"""
import os, sys, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import luagates as G
import fold_gates as FG

SCRIPT = "tools/ghidra/plan_lua_names.py"


def main():
    standing = FG.standing()                          # SOP Rev 1.35 standing validation
    ctx = S.context()
    recs = G.evaluate_all(ctx)
    stamp = S.utc_stamp()
    by_status = collections.Counter(r["status"] for r in recs)
    why = collections.Counter(r["reason"].split(" (")[0].split(":")[0] for r in recs if r["status"] == "[UNRESOLVED]")
    per_table = collections.Counter(r["table"] for r in recs if r["status"] == "CANDIDATE_PENDING_GATES")
    plan = {"artifact_type": "lua_name_plan",
            "provenance": {"program_name": "TheSecretWorldDX11.exe", "program_sha256": ctx["sha"], "script_name": SCRIPT,
                           "run_mode": "READ_ONLY", "generated_utc": stamp, "input_sha256": G.input_hashes(),
                           "fold_standing": standing},
            "scope": "formal names LuaApi::<table>::<name> for Lua-registered game functions (evidence kind 'Lua binding', SOP Rev 1.11)",
            "count_verification": {"records": len(recs), "by_status": dict(by_status), "unresolved_by_reason": dict(why),
                                   "candidates_by_table": dict(per_table)},
            "records": recs,
            "non_actions": ["no data types, structures or signatures", "no functions created",
                            "library functions registered with Lua keep their library names",
                            "metamethods and undocumented registrations not named"]}
    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"lua_name_plan_{stamp}.json")
    json.dump(plan, open(out, "w", encoding="utf-8"), indent=1)
    print(f"program TheSecretWorldDX11.exe  sha256 {ctx['sha']}  run_mode READ_ONLY")
    print(f"records {len(recs)}: {dict(by_status)}")
    print(f"candidates by table: {dict(per_table)}")
    print(f"unresolved by reason: {dict(why)}")
    print(f"plan: {out}")
    print(f"plan sha256: {S.sha256_file(out)}")


if __name__ == "__main__":
    main()
