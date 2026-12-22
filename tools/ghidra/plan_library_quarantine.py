"""SOP-REV-001 planner (READ_ONLY): quarantine committed library names that turn out to sit on folded code.

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\plan_library_quarantine.py --only 0x108ddd0[,...]
  or --all-committed in the place of --only: every address with a PROMOTED entry in those logs

For each listed address the planner re-checks, from the exe and the library-name COMMIT logs:
  - the address carries a current library name (latest PROMOTED entry of library_name_log_*_COMMIT, still the formal
    name today);
  - withdrawal (2026-11-11): a vtable the compiled code references lands on another class's vtable per the RTTI
    (libgates._vtable_check): the Mechanical anchor fails -> WITHDRAW_RESET, status [UNRESOLVED];
  - otherwise the SOP Rev 1.35 fold grounds (Phase 5, "Fold proofs"; tools/ghidra/fold_gates.py):
      ground 1  address context (fold_context.py): bound in an unrelated or base class's vtable, two slots of one
                table, a derived binding at a foreign slot, or a code-stored table without RTTI while the scope has RTTI
                (ground 1 contains the earlier Rev 1.7 Gate 2 test: a binding in an unrelated class);
      ground 2  the linker folds the committed symbol with a different compiled symbol placed nowhere else (icf logs);
      ground 3  two library builds claim the bytes under different symbols and each claim fits its relocation targets
                (replaces the earlier byte-claim ground, which did not test the targets).
    Any ground holding -> QUARANTINE_RESET, status QUARANTINED_SHARED_ICF: the name goes back to Ghidra's default name
    and the [Library Match] plate comment is replaced by a quarantine note that lists every use of the body (SOP
    Section 2A form for folded bodies).
The plan records the Rev 1.35 standing validation (fold_gates.standing) and stops without it.
Writes C:\\TSW_Analysis\\Ledger\\library_quarantine_plan_<UTC>.json; commit_library_quarantine.py consumes it.
"""
import os, sys, json, glob, argparse, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import libgates as L
import fold_gates as FG

SCRIPT = "tools/ghidra/plan_library_quarantine.py"
# Reference builds recorded in tools/libbuild.ps1 for SOP Rev 1.31 but not merged into the byte-match candidates: the
# Rev 1.28 re-check ("when a further library build is matched, committed library names are re-checked") covers them too.
# (fold_sweep.reference_claims_with_targets reads them, with their relocation targets, for ground 3.)
REFERENCE_BUILDS = {"luabind_0.9.1_assert": r"C:\Tools\libsrc\build\final\luabind_assert\match.json",
                    "dxut11_jun2010": r"C:\Tools\libsrc\build\final\dxut11\match.json"}


def main():
    ap = argparse.ArgumentParser(); which = ap.add_mutually_exclusive_group(required=True)
    which.add_argument("--only"); which.add_argument("--all-committed", action="store_true")
    a = ap.parse_args()
    want = {int(x, 16) for x in (a.only or "").split(",") if x.strip()}
    standing = FG.standing()                          # SOP Rev 1.35 standing validation
    ctx = S.context(); claims = L.load_claims(ctx); formal = S._formal_names(ctx)
    named = {}
    for p in sorted(glob.glob(os.path.join(S.LEDGER, "library_name_log_*_COMMIT.json"))):
        for e in json.load(open(p, encoding="utf-8")).get("entries", []):
            if e.get("result") == "PROMOTED":
                named[int(e["function_entry"], 16)] = (e.get("proposed_name") or e.get("name"), e.get("library"),
                                                       e.get("symbol"), os.path.basename(p))
    if a.all_committed: want = set(named)
    recs = []
    for va in sorted(want):
        r = {"function_entry": f"{va:#x}"}
        if va not in named or formal.get(va) != named[va][0]:
            r.update(action="NONE", reason="no current library name at this address"); recs.append(r); continue
        name, lib, sym, log = named[va]
        r.update(current_name=name, committed_by=log, library=lib, symbol=sym)
        vtbad = [m for c in claims.get(va, []) for m in c.get("vtable_mismatch", [])]
        g1 = FG.ground1(ctx, va, name); g2 = FG.ground2(lib, sym, va); g3 = FG.ground3(ctx, va)
        r["grounds"] = {"ground1": {k: g1[k] for k in ("verdict", "holds", "scope", "proofs", "undecided")},
                        "ground2": g2, "ground3": g3}
        if vtbad and not g1["holds"]:
            r.update(action="WITHDRAW_RESET", status="[UNRESOLVED]", vtable_mismatch=vtbad,
                     reason=("Rev 1.7 strict cut fails: a vtable the compiled code references lands on another class's "
                             "vtable in the exe (" + "; ".join(vtbad) + "). The byte match masks the address, and the "
                             "cross-check did not compare vtable targets with the RTTI until 2026-11-11 (libgates.py)."))
        elif g1["holds"] or g2["holds"] or g3["holds"]:
            held = []
            if g1["holds"]: held.append("ground 1 (address context): " + "; ".join(g1["proofs"][:4]))
            if g2["holds"]: held.append(f"ground 2 (linker fold): the VC++ 2010 linker (/OPT:ICF) folds {sym} with "
                                        + ", ".join(g2["others"][:4]) + f" (logs {', '.join(g2['logs'])}, controls passed)")
            if g3["holds"]: held.append("ground 3 (byte claims): the same bytes are claimed under "
                                        + " | ".join(f"{s} ({', '.join(l)})" for s, l in g3["fit"].items())
                                        + "; each claim fits its relocation targets")
            r.update(action="QUARANTINE_RESET", status="QUARANTINED_SHARED_ICF", grounds_held=held, uses=FG.uses(ctx, va),
                     reason="SOP Rev 1.35 fold proof: " + " / ".join(h.split(":")[0] for h in held))
        elif g2["result"] == "HELD":  # on record without a stop (r581 (b))
            r.update(action="NONE", reason="ground 2 held: " + FG.held_text(g2["held"]))
        else:
            apart = "".join(f"; {lab} not represented ({state})"
                            for lab, state in g2["not_represented"].items())
            r.update(action="NONE", reason=f"no fold ground holds (ground 1 {g1['verdict']}, ground 2 {g2['result']}: "
                                           f"{g2['says']}: {', '.join(g2['checked'])}{apart}; "
                                           f"ground 3 holds {g3['holds']})")
        recs.append(r)
    out = os.path.join(S.LEDGER, f"library_quarantine_plan_{S.utc_stamp()}.json")
    plan = {"artifact_type": "library_quarantine_plan", "script_name": SCRIPT, "run_mode": "READ_ONLY",
            "program_sha256": S.LOCKED_SHA256, "generated_utc": S.utc_stamp(), "fold_standing": standing, "records": recs}
    json.dump(plan, open(out, "w", encoding="utf-8"), indent=1)
    print(f"fold standing validation: {standing['groundtruth_result']} (fold_context.py {standing['fold_context_sha256'][:16]}..., 0 wrong)")
    for r in recs:
        print(f"{r['function_entry']}  {r.get('current_name', '-')}  -> {r['action']}")
        for h in r.get("grounds_held", []): print(f"   {h[:220]}")
        if r["action"] != "QUARANTINE_RESET": print(f"   {r['reason'][:220]}")
    print("plan:", out); print("plan sha256:", hashlib.sha256(open(out, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
