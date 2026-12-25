"""SOP-REV-001 planner (READ_ONLY): quarantine committed game-evidence names whose body is proven folded (SOP Rev 1.35,
Phase 5 "Fold proofs", Committed names; every kind except library names, which go through plan_library_quarantine.py).

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\plan_fold_quarantine.py --only 0xe52ca0[,...]

For each listed address: the current formal name and the COMMIT log that gave it (its evidence kind and the plate comment
it wrote); fold ground 1 (address context, tools/ghidra/fold_context.py via fold_gates.ground1) re-run now on the
name's scope. A proof -> action QUARANTINE_RESET, status QUARANTINED_SHARED_ICF: commit_fold_quarantine.py gives the
function Ghidra's default name in the global namespace and replaces its plate comment with a quarantine note listing
every use of the body (SOP Section 2A form). The record holds the SHA-256 of the plate comment the promotion wrote; the
committer refuses when the function's comment differs (fail closed). No proof -> action NONE.
The plan records the Rev 1.35 standing validation (fold_gates.standing) and stops without it.
The logs of the 130 Lua names of 2026-11 hold no comment. For such a name --comments gives
a file of export_plate_comments.py and its SHA-256: the comment as it stands in the project is
taken if it begins with the head of that name's Lua comment, and the record says so.
Writes C:\\TSW_Analysis\\Ledger\\fold_quarantine_plan_<UTC>.json and prints its SHA-256. No Ghidra access.
"""
import os, re, sys, json, glob, argparse, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import fold_gates as FG

SCRIPT = "tools/ghidra/plan_fold_quarantine.py"
BAR = "=" * 80                           # the first line of a plate comment


def committed_entry(va):
    """(log name, entry) of the latest PROMOTED entry for va (COMMIT logs in time order)."""
    stamp_of = lambda p: re.search(r"_log_(\d{8}T\d{6}Z)_COMMIT\.json$", p).group(1)
    best = None
    for p in sorted(glob.glob(os.path.join(S.LEDGER, "*_log_*_COMMIT.json")), key=lambda p: (stamp_of(p), p)):
        for e in json.load(open(p, encoding="utf-8")).get("entries", []):
            if e.get("function_entry") and int(e["function_entry"], 16) == va and str(e.get("result", "")).upper() == "PROMOTED":
                best = (os.path.basename(p), e)
    return best


def exported(path, sha256):
    """{address: comment} of an export of the live plate comments; refuses any other file."""
    raw = open(path, "rb").read()
    if hashlib.sha256(raw).hexdigest() != sha256.lower():
        raise SystemExit(f"refused: {path} has another SHA-256 than the one given")
    data = json.loads(raw.decode("utf-8"))
    if data.get("artifact_type") != "plate_comment_export" \
       or data.get("program_sha256") != S.LOCKED_SHA256:
        raise SystemExit(f"refused: {path} is no plate comment export of this program")
    return {int(va, 16): text for va, text in data["comments"].items()}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--only", required=True)
    ap.add_argument("--comments", nargs=2, metavar=("JSON", "SHA256"))
    a = ap.parse_args()
    live = exported(*a.comments) if a.comments else {}
    want = sorted({int(x, 16) for x in a.only.split(",") if x.strip()})
    standing = FG.standing()                          # SOP Rev 1.35 standing validation
    ctx = S.context(); formal = S._formal_names(ctx)
    recs = []
    for va in want:
        r = {"function_entry": f"{va:#x}"}
        ce = committed_entry(va)
        if va not in formal or ce is None:
            r.update(action="NONE", reason="no current formal name at this address"); recs.append(r); continue
        log, e = ce
        kind = "library" if log.startswith("library_name_log_") else "lua" if log.startswith("lua_name_log_") else e.get("kind") or "?"
        if kind == "library":
            r.update(action="NONE", reason="a library name: use plan_library_quarantine.py"); recs.append(r); continue
        name = formal[va]
        comment, source = e.get("after_plate_comment"), None
        if not comment and kind == "lua" and live.get(va):
            if not live[va].startswith(f"{BAR}\n[Lua Binding] {name}\n"):
                raise SystemExit(f"refused: the exported comment at {va:#x} is not "
                                 f"that of the Lua name {name}")
            comment, source = live[va], {
                "comment_source": "live export", "comment_export": a.comments[0],
                "comment_export_sha256": a.comments[1].lower()}
        if not comment:
            raise SystemExit(f"refused: the COMMIT log {log} records no plate comment for {va:#x}; the committer's "
                             "precondition cannot be stated")
        g1 = FG.ground1(ctx, va, name)
        r.update(current_name=name, kind=kind, committed_by=log,
                 expected_comment_sha256=hashlib.sha256(comment.encode("utf-8")).hexdigest(),
                 ground1={k: g1[k] for k in ("verdict", "holds", "scope", "proofs",
                 "undecided", "signals")},
                 **(source or {}))
        if g1["holds"]:
            r.update(action="QUARANTINE_RESET", status=FG.STATUS,
                     grounds_held=["ground 1 (address context): " + p for p in g1["proofs"]], uses=FG.uses(ctx, va),
                     reason="SOP Rev 1.35 fold proof (ground 1)")
        else:
            r.update(action="NONE", reason=f"ground 1 does not hold ({g1['verdict']})")
        recs.append(r)
    stamp = S.utc_stamp()
    out = os.path.join(S.LEDGER, f"fold_quarantine_plan_{stamp}.json")
    plan = {"artifact_type": "fold_quarantine_plan", "script_name": SCRIPT, "run_mode": "READ_ONLY",
            "program_name": "TheSecretWorldDX11.exe", "program_sha256": ctx["sha"], "generated_utc": stamp,
            "fold_standing": standing, "records": recs,
            "count_verification": {"listed": len(want), "quarantine": sum(r["action"] == "QUARANTINE_RESET" for r in recs),
                                   "none": sum(r["action"] == "NONE" for r in recs)}}
    raw = json.dumps(plan, indent=1).encode("utf-8"); open(out, "wb").write(raw)
    print(f"program TheSecretWorldDX11.exe  sha256 {ctx['sha']}  run_mode READ_ONLY")
    print(f"fold standing validation: {standing['groundtruth_result']} (fold_context.py {standing['fold_context_sha256'][:16]}..., 0 wrong)")
    for r in recs:
        print(f"{r['function_entry']}  {r.get('current_name', '-')}  [{r.get('kind', '-')}]  -> {r['action']}: {r['reason']}")
        for h in r.get("grounds_held", []): print(f"   {h}")
        for u in r.get("uses", []): print(f"   use: {u}")
    print(f"plan: {out}\nplan sha256: {hashlib.sha256(raw).hexdigest()}")


if __name__ == "__main__":
    main()
