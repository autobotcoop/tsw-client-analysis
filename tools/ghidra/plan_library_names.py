"""SOP-REV-001 planner (READ_ONLY): formal names for library matches (evidence kind decided 2026-11-10; libgates.py).

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\plan_library_names.py [--exclude 0x...,0x...] [--only 0x...,0x...]
                                                                          [--restore]
  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\plan_library_names.py --supersede
      --only 0x...,0x... --review <file> --review-sha256 <hex>

Reads the library match results (C:\\Tools\\libsrc\\build\\final\\*\\match.json, written by tools/libbuild.ps1) and the
analysis files; does not open the Ghidra project. Every claimed address becomes a record: CANDIDATE_PENDING_GATES
(strict cut, all anchors, gates pass, no SOP Rev 1.35 fold proof), QUARANTINED_SHARED_ICF (a fold proof) or
[UNRESOLVED] with the reason. --only keeps the records of the listed addresses.
--restore (SOP Rev 1.35, Phase 5 "Fold proofs", Restore; needs --only): every listed address must carry a library name
quarantined by a library_quarantine COMMIT log and not re-established since; its record must be a candidate today
(every library gate as for a new candidate, and no fold ground holding) under exactly the former name. The plan records,
per address, the former name, the quarantine log and the SHA-256 of the quarantine note the committer must find.
--supersede (r694, section 3; needs --only and the code review): every listed address must
bear the proposed name already, on the evidence of another compiled symbol; each record
carries the block of supersede_evidence.py. Only this option opens the project (read-only).
Every plan records the SOP Rev 1.35 standing validation (fold_gates.standing) and stops without it.
Writes C:\\TSW_Analysis\\Ledger\\library_name_plan_<UTC>.json and prints its SHA-256. commit_library_names.py re-runs the
gates.
"""
import os, re, sys, json, glob, hashlib, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import libgates as L
import fold_gates as FG
import supersede_evidence as SE

SCRIPT = "tools/ghidra/plan_library_names.py"


def quarantined_now():
    """address -> (former name, quarantine log, quarantine note) for library names quarantined and not re-established
    since (COMMIT logs in time order)."""
    stamp_of = lambda p: re.search(r"_log_(\d{8}T\d{6}Z)_COMMIT\.json$", p).group(1)
    state = {}
    for p in sorted(glob.glob(os.path.join(S.LEDGER, "*_log_*_COMMIT.json")), key=lambda p: (stamp_of(p), p)):
        b = os.path.basename(p)
        for e in json.load(open(p, encoding="utf-8")).get("entries", []):
            if not e.get("function_entry"): continue
            va = int(e["function_entry"], 16); res = str(e.get("result", "")).upper()
            if res == "PROMOTED": state.pop(va, None)
            elif res == "QUARANTINED" and b.startswith("library_quarantine_log_") \
                    and (b, va) not in S.WITHDRAWN_ENTRIES:
                state[va] = (e.get("before_name"), b, e.get("after_plate_comment") or "")
    return state


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--exclude", default=""); ap.add_argument("--only", default="")
    ap.add_argument("--restore", action="store_true")
    ap.add_argument("--supersede", action="store_true")
    ap.add_argument("--review")
    ap.add_argument("--review-sha256")
    a = ap.parse_args()
    exclude = frozenset(int(x, 16) for x in a.exclude.split(",") if x.strip())
    only = [int(x, 16) for x in a.only.split(",") if x.strip()]
    if a.restore and not only: raise SystemExit("refused: --restore needs --only")
    if a.supersede and (not only or a.restore):
        raise SystemExit("refused: --supersede needs --only and goes without --restore")
    standing = FG.standing()                          # SOP Rev 1.35 standing validation
    ctx = S.context()
    recs = L.evaluate_all(ctx, exclude, frozenset(only) if a.restore else frozenset())
    if only:
        by = {int(r["function_entry"], 16): r for r in recs}
        missing = [hex(x) for x in only if x not in by]
        if missing: raise SystemExit(f"refused: no library claim at {missing}")
        recs = [by[x] for x in only]
    checks = [(r["function_entry"],
               r["gate_preview"].get("5_uniqueness", {}).get("fold_check", {})) for r in recs]
    FG.stop_on_holds([(va, check["ground2_held"]) for va, check in checks
                      if check.get("ground2") == "HELD"])
    restore = {}
    if a.restore:
        q = quarantined_now()
        for r in recs:
            va = int(r["function_entry"], 16)
            if va not in q: raise SystemExit(f"refused: {va:#x} carries no quarantined library name")
            former, log, note = q[va]
            if r["status"] != "CANDIDATE_PENDING_GATES" or r["proposed_name"] != former:
                raise SystemExit(f"refused: {va:#x} is not a candidate under its former name today "
                                 f"({r['status']}, {r['proposed_name']}; former {former}): {r['reason']}")
            g2 = FG.ground2(r["library"], r["symbol"], va)
            restore[r["function_entry"]] = {
                "former_name": former, "quarantined_by": log,
                "quarantine_note_sha256": hashlib.sha256(note.encode("utf-8")).hexdigest(),
                "fold_grounds_today": {"ground1": FG.ground1(ctx, va, former)["verdict"],
                                       "ground2": g2["result"],
                                       "ground2_checked": g2["checked"],
                                       "ground2_says": g2.get("says"),
                                       "ground3": FG.ground3(ctx, va)}}
    if a.supersede:
        SE.blocks(ctx, recs, a.review, a.review_sha256)
    stamp = S.utc_stamp()
    by_status = collections.Counter(r["status"] for r in recs)
    why = collections.Counter(r["reason"].split(":")[0].split(" (")[0] for r in recs if r["status"] != "CANDIDATE_PENDING_GATES")
    per_lib = collections.Counter(r["library"] for r in recs if r["status"] == "CANDIDATE_PENDING_GATES")
    cv = {"records": len(recs), "by_status": dict(by_status), "unresolved_by_reason": dict(why),
          "candidates_by_library": dict(per_lib), "excluded": sorted(f"{x:#x}" for x in exclude),
          "only": [f"{x:#x}" for x in only]}
    if a.restore: cv["restore"] = restore
    plan = {"artifact_type": "library_name_plan",
            "provenance": {"program_name": "TheSecretWorldDX11.exe", "program_sha256": ctx["sha"], "script_name": SCRIPT,
                           "run_mode": "READ_ONLY", "generated_utc": stamp, "input_sha256": L.input_hashes(),
                           "libnames_sha256": S.sha256_file(S.P("tools", "libnames.py")),
                           "libgates_sha256": S.sha256_file(S.P("tools", "ghidra", "libgates.py")),
                           "fold_standing": standing},
            "scope": ("restore of quarantined library names (SOP Rev 1.35, Restore)" if a.restore else
                      "formal names for strict library matches (evidence kind 'library', user decision 2026-11-10)"),
            "count_verification": cv,
            "records": recs,
            "non_actions": ["no data types, structures or signatures", "no functions created", "EH stubs not named",
                            "overloaded / same-named functions not named (Gate 5)",
                            "fold-proven bodies not named (SOP Rev 1.35)"]}
    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"library_name_plan_{stamp}.json")
    json.dump(plan, open(out, "w", encoding="utf-8"), indent=1)
    print(f"program TheSecretWorldDX11.exe  sha256 {ctx['sha']}  run_mode READ_ONLY")
    print(f"fold standing validation: {standing['groundtruth_result']} (fold_context.py {standing['fold_context_sha256'][:16]}..., 0 wrong)")
    print(f"records {len(recs)}: {dict(by_status)}")
    print(f"candidates by library: {dict(per_lib)}")
    print(f"not candidates, by reason: {dict(why)}")
    for k, v in restore.items():
        print(f"RESTORE {k}  {v['former_name']}  (quarantined by {v['quarantined_by']}); today: ground 1 "
              f"{v['fold_grounds_today']['ground1']}, ground 2 {v['fold_grounds_today']['ground2']}, ground 3 holds "
              f"{v['fold_grounds_today']['ground3']['holds']} (fit {list(v['fold_grounds_today']['ground3']['fit'])[:2]}, "
              f"ruled out {[x[0] for x in v['fold_grounds_today']['ground3']['ruled_out']]})")
    print(f"plan: {out}")
    print(f"plan sha256: {S.sha256_file(out)}")


if __name__ == "__main__":
    main()
