"""SOP-REV-001 planner (READ_ONLY): correct the plate comments of committed Lua-binding names (user decision
2026-11-10, option 1: keep the names, correct the comments).

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\plan_lua_comments.py --log <lua_name_log_..._COMMIT.json>

The first Lua commit wrote "Lua Name: <table>.<name> (script-facing name ...)". For the tables Character, Playfield,
Engine and Dynel that is wrong: their registering functions fill a table that the caller stores as the Lua global
Legacy_<table>. For every PROMOTED entry of the commit log this planner finds the global (luagates.publication) and
plans to replace that one line with two: the Lua name in its documented table, and the Lua global with the site that
stores it. Does not open the Ghidra project. Writes C:\\TSW_Analysis\\Ledger\\lua_comment_plan_<UTC>.json.
"""
import os, sys, json, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import luagates as G

SCRIPT = "tools/ghidra/plan_lua_comments.py"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--log", required=True)
    a = ap.parse_args()
    log = json.load(open(a.log, encoding="utf-8"))
    if log.get("artifact_type") != "lua_name_log" or log["provenance"]["run_mode"] != "COMMIT":
        raise SystemExit("[SCHEMA_MISMATCH] not a COMMIT log of commit_lua_names.py")
    plan = json.load(open(log["provenance"]["plan"], encoding="utf-8"))
    if S.sha256_file(log["provenance"]["plan"]) != log["provenance"]["plan_sha256"]:
        raise SystemExit("refused: the committed plan file changed since the commit")
    byentry = {r["function_entry"]: r for r in plan["records"] if r["status"] == "CANDIDATE_PENDING_GATES"}
    ctx = S.context(); api, _ = G.lua_api()
    pubs, recs = {}, []
    for e in log["entries"]:
        if e.get("result") != "PROMOTED": continue
        r = byentry[e["function_entry"]]
        rf = r["registering_function"]
        if rf not in pubs: pubs[rf] = G.publication(ctx, api, int(rf, 16))
        p = pubs[rf]
        rr = dict(r, lua_global={"how": p[0], "name": p[1], "site": p[2], "by": p[3]} if p else None)
        old = f"  - Lua Name:       {r['table']}.{r['lua_name']} (script-facing name; the C++ name is unknown)"
        recs.append({"function_entry": r["function_entry"], "proposed_name": r["proposed_name"], "old_line": old,
                     "new_lines": G.lua_name_lines(rr), "lua_global": rr["lua_global"],
                     "status": "CANDIDATE_PENDING_GATES" if p else "[UNRESOLVED]",
                     "reason": "" if p else "Lua global not proven"})
    stamp = S.utc_stamp()
    by_status = collections.Counter(r["status"] for r in recs)
    by_global = collections.Counter((r["lua_global"] or {}).get("name") for r in recs)
    out_plan = {"artifact_type": "lua_comment_plan",
                "provenance": {"program_name": "TheSecretWorldDX11.exe", "program_sha256": ctx["sha"], "script_name": SCRIPT,
                               "run_mode": "READ_ONLY", "generated_utc": stamp, "commit_log": a.log,
                               "commit_log_sha256": S.sha256_file(a.log), "luagates_sha256": S.sha256_file(G.INPUTS["luagates.py"])},
                "scope": "replace the 'Lua Name' line of committed [Lua Binding] plate comments with the documented table and the Lua global",
                "count_verification": {"records": len(recs), "by_status": dict(by_status), "by_global": dict(by_global)},
                "records": recs,
                "non_actions": ["no names changed", "no other comment lines changed except one correction note",
                                "no data types or signatures"]}
    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"lua_comment_plan_{stamp}.json")
    json.dump(out_plan, open(out, "w", encoding="utf-8"), indent=1)
    print(f"program TheSecretWorldDX11.exe  sha256 {ctx['sha']}  run_mode READ_ONLY")
    print(f"records {len(recs)}: {dict(by_status)}; by global {dict(by_global)}")
    print(f"plan: {out}")
    print(f"plan sha256: {S.sha256_file(out)}")


if __name__ == "__main__":
    main()
