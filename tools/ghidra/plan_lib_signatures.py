"""SOP-REV-001 planner (READ_ONLY): source signatures for formally named library matches (SOP Rev 1.12; libsig.py).

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\plan_lib_signatures.py --lib lua_5.1.4

Reads the exe (hash-locked), the library's signatures file (tools/libprotos.py) and tools/ghidra/libmatch_candidates.tsv;
does not open the Ghidra project. Every library match of the library becomes a record: CANDIDATE_PENDING_GATES (external
linkage, Gate 1 passed) or [UNRESOLVED] with the reason. Writes C:\\TSW_Analysis\\Ledger\\lib_signature_plan_<UTC>.json.
"""
import os, sys, json, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import libsig as G

SCRIPT = "tools/ghidra/plan_lib_signatures.py"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--lib", required=True)
    a = ap.parse_args()
    ctx = S.context()
    recs, sig = G.evaluate(ctx, a.lib)
    stamp = S.utc_stamp()
    by_status = collections.Counter(r["status"] for r in recs)
    why = collections.Counter(r["reason"].split(":")[0].split(" (")[0] for r in recs if r["status"] == "[UNRESOLVED]")
    plan = {"artifact_type": "lib_signature_plan",
            "provenance": {"program_name": "TheSecretWorldDX11.exe", "program_sha256": ctx["sha"], "script_name": SCRIPT,
                           "run_mode": "READ_ONLY", "generated_utc": stamp, "library": a.lib, "input_sha256": G.inputs(a.lib)},
            "scope": f"source signatures for formally named {a.lib} matches (SOP Rev 1.12)",
            "count_verification": {"records": len(recs), "by_status": dict(by_status), "unresolved_by_reason": dict(why),
                                   "compiler_layouts": len(sig["layouts"]), "anonymous_layouts": len(sig["anonymous_layouts"])},
            "records": recs,
            "non_actions": ["no names changed", "file-local functions not typed", "no game functions typed"]}
    os.makedirs(S.LEDGER, exist_ok=True)
    out = os.path.join(S.LEDGER, f"lib_signature_plan_{stamp}.json")
    json.dump(plan, open(out, "w", encoding="utf-8"), indent=1)
    print(f"program TheSecretWorldDX11.exe  sha256 {ctx['sha']}  run_mode READ_ONLY  library {a.lib}")
    print(f"records {len(recs)}: {dict(by_status)}")
    print(f"unresolved by reason: {dict(why)}")
    print(f"plan: {out}")
    print(f"plan sha256: {S.sha256_file(out)}")


if __name__ == "__main__":
    main()
