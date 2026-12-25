"""SOP Rev 1.35, Phase 5 "Fold proofs": the three grounds, the standing validation, the uses.

Runtime:
    Python: >=3.13
    Environments: analysis; pyghidra
    Compatibility: Does not require Python features newer than 3.13.

READ_ONLY: no Ghidra access, no writes. A module for import; run alone it does nothing.

Used by the promotion paths (sop_gates.evaluate, libgates.evaluate_all, luagates.evaluate_all),
by the quarantine planners (plan_fold_quarantine.py for game-evidence names,
plan_library_quarantine.py for library names) and by the library restore
(plan_library_names.py --restore).

  ground 1  address context (every kind): fold_context.Image.verdict on the name's scope;
            FOLD_PROOF holds.
  ground 2  linker fold (library names): in a link that represents its body
            (icf_folds.Links.state), the compiled symbol is in a /OPT:ICF fold group
            (tools/libicf.ps1 logs, each usable as icf_folds.read_log says) with a different
            compiled symbol that the byte matcher placed at no other game address (FOLDED, as
            tools/ghidra/icf_folds.py classifies).
  ground 3  byte claims under different symbols (library names): two library builds (reference
            builds included) claim the address's bytes under different compiled symbols and
            each claim fits the relocation targets (no disagreeing patched target; every
            target address that carries a formal name carries the name of that claim's
            target). A claim without tested targets (a 'multiple' placement) neither fits nor
            is ruled out.
  standing  the latest C:\\TSW_Analysis\\Ledger\\fold_groundtruth_*.json for the current
            SHA-256 of fold_context.py must report 0 wrong over at least 8 builds; otherwise
            every plan stops.
"""
import collections
import glob
import hashlib
import json
import os
import re
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

LEDGER = r"C:\TSW_Analysis\Ledger"
FC_PATH = os.path.join(HERE, "fold_context.py")
GT_GLOB = os.path.join(LEDGER, "fold_groundtruth_*.json")
MIN_GT_BUILDS = 8
STATUS = "QUARANTINED_SHARED_ICF"


def _sha(p: str) -> str:
    """Return the SHA-256 of a file."""
    with open(p, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def scanner_sha() -> str:
    """Return the SHA-256 of fold_context.py."""
    return _sha(FC_PATH)


def standing() -> dict[str, Any]:
    """Rev 1.35 standing validation; returns the record to store in a plan, or stops."""
    sha = scanner_sha()
    for p in sorted(glob.glob(GT_GLOB), reverse=True):
        with open(p, encoding="utf-8") as handle:
            d = json.load(handle)
        if d.get("fold_context_sha256") != sha:
            continue
        if d.get("total_wrong") != 0 or d.get("build_count", 0) < MIN_GT_BUILDS:
            raise SystemExit("refused (SOP Rev 1.35 standing validation): "
                             f"{os.path.basename(p)} for fold_context.py "
                             f"{sha[:16]}... has {d.get('total_wrong')} wrong over "
                             f"{d.get('build_count')} builds")
        return {"fold_context_sha256": sha, "groundtruth_result": os.path.basename(p),
                "total_wrong": 0, "builds": d["build_count"],
                "gt_eval_sha256": d.get("gt_eval_sha256")}
    raise SystemExit("refused (SOP Rev 1.35 standing validation): no ground-truth result for "
                     f"fold_context.py {sha[:16]}...; run "
                     "tools/ghidra/groundtruth_icf/gt_eval.py over the 8 recorded builds")


# ---- ground 1 -------------------------------------------------------------------------------
def image(ctx: dict[str, Any]) -> Any:
    """Return the fold_context.Image of the client, kept in ctx."""
    if "_fold_img" not in ctx:
        # imported here: standing() needs only the standard library
        import sop_gates as S
        import fold_context as FC
        ctx["_fold_img"] = FC.Image(S.P("TheSecretWorldDX11.exe"))
    return ctx["_fold_img"]


def split_scope(name: str | None) -> str | None:
    """Return the scope of a name, without its last part, or None if it has no scope."""
    import sop_gates as S
    return S._split_last(name or "")[0]


def ground1(ctx: dict[str, Any], a: int, name: str | None) -> dict[str, Any]:
    """Return the verdict of the address context on the scope of a name."""
    img = image(ctx)
    scope = split_scope(name)
    v, F = img.verdict(a, scope)
    return {"ground": 1, "verdict": v, "holds": v == "FOLD_PROOF", "scope": scope,
            "proofs": [f[2] for f in F if f[0] == "PROOF"],
            "undecided": [f[2] for f in F if f[0] == "UNDECIDED"],
            "signals": [f[2] for f in F if f[0] == "SIGNAL"]}


def uses(ctx: dict[str, Any], a: int) -> list[str]:
    """Every known use of the body at a (SOP Section 2A form for folded bodies): each vtable
    slot and thunk, each code-stored table, each data reference, each UI registration; direct
    call sites as a count and the formally named callers."""
    import sop_gates as S
    img = image(ctx)
    out = []
    for k, d in img.contexts(a):
        if k == "VT":
            out.append(f"vtable slot: {d['class']} +{d['offset']:#x} slot {d['slot']} "
                       f"(table {d['table']:#x})")
        elif k == "TH":
            out.append(f"{d['thunk_kind']} thunk {d['thunk']:#x} in {d['class']} "
                       f"+{d['offset']:#x} slot {d['slot']}")
        elif k == "RL":
            out.append(f"entry {d['slot']} of the code-stored table {d['table']:#x} "
                       "without RTTI"
                       + (f" (via thunk {d['via_thunk']:#x})" if "via_thunk" in d else ""))
        elif k == "CT":
            out.append("copy function of the CatchableType at "
                       f"{d['catchable_type']:#x} ({d['type']})")
        else:
            out.append(f"data pointer at {d['at']:#x}")
    if os.path.exists(S.AS_BINDINGS):
        if "_fold_ui" not in ctx:
            ui = collections.defaultdict(set)
            with open(S.AS_BINDINGS, encoding="utf-8") as handle:
                bindings = json.load(handle)["bindings"]
            for b in bindings:
                if b["handler"]:
                    cs = (b["cpp_class"] if isinstance(b["cpp_class"], list)
                          else [b["cpp_class"]])
                    ui[int(b["handler"], 16)].add(
                        (",".join(sorted(c for c in cs if c)), b["name"], b["site"]))
            ctx["_fold_ui"] = ui
        for c, m, site in sorted(ctx["_fold_ui"].get(a, ())):
            out.append(f"UI registration at {site}: {c}::{m}")
    sites = S.call_index(ctx).get(a, [])
    names = S._formal_names(ctx)
    named = (sorted({names[f] for f in (S.containing(ctx, s) for s, _ in sites) if f in names})
             if len(sites) <= 400 else None)
    out.append(f"direct call/jump sites: {len(sites)}"
               + (f"; formally named callers: {named}" if named else
                  "" if named is not None else " (callers not listed above 400 sites)"))
    return out


# ---- ground 2 -------------------------------------------------------------------------------
_ICF = {}


def _icf() -> dict[str, Any]:
    """Return the usable fold logs, their links and the placed symbols, read once."""
    if _ICF:
        return _ICF
    import icf_folds as I
    status, logs, sha, unusable = {}, {}, {}, {}
    for d in sorted(glob.glob(os.path.join(I.ICF, "*", "link.txt"))):
        lab = os.path.basename(os.path.dirname(d))
        with open(d, encoding="ascii") as handle:
            t = handle.read().strip()
        groups, why = I.read_log(os.path.dirname(d))
        if why:                        # used only when every condition holds
            unusable[lab] = why
            continue
        status[lab] = t
        p = os.path.join(I.ICF, lab, "icf.log")
        logs[lab] = groups
        sha[lab] = _sha(p)
    index = {lab: collections.defaultdict(list) for lab in logs}
    for lab, gs in logs.items():
        for i, g in enumerate(gs):
            for s, _ in g:
                index[lab][s].append(i)
    place = collections.defaultdict(set)
    for mj in I.BUILD_MATCH.values():
        with open(mj, encoding="utf-8") as handle:
            patterns = json.load(handle)["patterns"]
        for q in patterns:
            if q["status"] in ("unique", "multiple") and q["va"] is not None:
                va = q["va"] if isinstance(q["va"], int) else int(str(q["va"]), 16)
                for n in q["names"]:
                    place[n].add(va)
    _ICF.update(I=I, status=status, logs=logs, index=index, place=place, sha=sha,
                unusable=unusable, links=I.Links(logs))
    return _ICF


def ground2(label: str, symbol: str, va: int) -> dict[str, Any]:
    """{'result': NO_FOLD | SAME_SYMBOL | GAME_SEPARATE | FOLDED | HELD, 'holds', 'others',
    'logs', 'checked', 'not_represented', 'held', 'uncounted', 'says'} for the compiled symbol
    of library label `label` at game address va (icf_folds.Links.answer). `checked` lists the
    links that represent the claim's body and hold nothing against it, `logs` those with a hit
    that counts; `says` words a negative result. HELD is neither a proof nor a negative result.
    Stops for a label without a build and for a log that is missing or not usable."""
    D = _icf()
    # the name I stays: the mutants GM1 to GM3 plant text that uses it here
    I = D["I"]  # noqa: E741
    b = I.LABEL_BUILD.get(label)
    if b is None:
        raise SystemExit("refused (SOP Phase 5 fold proofs, ground 2): the library label "
                         f"{label} has no build in icf_folds.LABEL_BUILD, so no linker fold "
                         "log can be checked for it")
    for lab in I.applicable_logs(b):   # item 376: every log the claim uses must have passed
        if lab not in D["logs"]:
            raise SystemExit("refused (SOP Phase 5 fold proofs, ground 2): the linker fold "
                             f"log {lab} is missing or not usable "
                             f"({D['unusable'].get(lab, 'missing')}; "
                             f"{os.path.join(I.ICF, lab)}); needed for {label}")
    found = D["links"].answer(label, symbol, va)
    return {**found, "log_sha256": {lab: D["sha"][lab] for lab in found["logs"]},
            "log_status": {lab: D["status"][lab] for lab in found["logs"]}}


def held_text(held: Mapping[str, str]) -> str:
    """Name each link of a hold with its reason."""
    return "; ".join(f"{lab}: {why}" for lab, why in held.items())


def stop_on_holds(rows: Sequence[tuple[str, Mapping[str, str]]]) -> None:
    """Stop a plan with a held claim (item 376, part 3); rows are (address, held links)."""
    if rows:
        raise SystemExit("refused (SOP Phase 5 fold proofs, ground 2): the claim is held, so "
                         "the plan does not proceed as written; leave it out or resolve it: "
                         + " | ".join(f"{va}: {held_text(held)}" for va, held in rows))


# ---- ground 3 -------------------------------------------------------------------------------
def _claims(ctx: dict[str, Any]) -> tuple[Any, Any]:
    """Return the claims of the library builds and of the reference builds, kept in ctx."""
    if "_fold_claims" not in ctx:
        import libgates as L
        import fold_sweep as FS
        ctx["_fold_claims"] = (L.load_claims(ctx), FS.reference_claims_with_targets())
    return ctx["_fold_claims"]


def _readable(ctx: dict[str, Any], syms: Iterable[str]) -> Callable[[str], str]:
    """Return a function that gives the readable name of a symbol; the names stay in ctx."""
    import libgates as L
    cache = ctx.setdefault("_fold_readable", {})
    need = sorted({s for s in syms if s not in cache and len(s) < 1000})
    if need:
        cache.update({s: (v or {}).get("name") or s
                      for s, v in L.N.ghidra_names(need).items()})
    return lambda s: cache.get(s, s)


def ground3(ctx: dict[str, Any], va: int,
            names: Mapping[int, str] | None = None) -> dict[str, Any]:
    """{'holds', 'fit': {symbol: [libraries]}, 'untested': {symbol: [libraries]},
    'ruled_out': [[lib, symbol, why]]}."""
    import sop_gates as S
    claims, refc = _claims(ctx)
    cl = claims.get(va, []) + refc.get(va, [])
    names = S._formal_names(ctx) if names is None else names

    def ws(s: str | None) -> str:
        return re.sub(r"\s+", "", s or "")

    # item 376: a file-local target is "object:symbol"; the object is no part of its name
    def bare(s: str) -> str:
        return s.rpartition(":")[2]

    rname = (_readable(ctx, [bare(t[0]) for c in cl for t in c.get("targets") or []])
             if len({c["symbol"] for c in cl}) > 1 else (lambda s: s))
    fit, untested, out = collections.defaultdict(set), collections.defaultdict(set), []
    for c in cl:
        if c.get("targets") is None:
            untested[c["symbol"]].add(c["library"])
            continue
        why = []
        if c.get("reloc_disagree"):
            why.append(f"{c['reloc_disagree']} disagreeing target(s)")
        if len({x["symbol"] for x in cl}) > 1:
            for t in c.get("targets") or []:
                tv = int(t[1], 16) if isinstance(t[1], str) else t[1]
                nm = names.get(tv)
                tn = rname(bare(t[0]))
                if nm and ws(nm) != ws(tn) and not tn.startswith(("?", "_")):
                    why.append(f"target {tv:#x} is {nm}, not {tn}")
        if why:
            out.append([c["library"], c["symbol"], why[:2]])
        else:
            fit[c["symbol"]].add(c["library"])
    libs = {x for v in fit.values() for x in v}
    return {"ground": 3, "holds": len(fit) > 1 and len(libs) > 1,
            "fit": {k: sorted(v) for k, v in fit.items()},
            "untested": {k: sorted(v) for k, v in untested.items()}, "ruled_out": out}


# ---- quarantine note (SOP Section 2A form for folded bodies) --------------------------------
def quarantine_note(r: Mapping[str, Any], kind_label: str, snapshot: str, plan_name: str,
                    plan_sha: str, stamp: str, script: str,
                    standing_rec: Mapping[str, Any]) -> str:
    """Plate comment that replaces a formal-name comment on quarantine (Rev 1.35; Rev 1.36
    Section 2A form): the former name, the fold grounds that hold, every use of the body by
    address and context, the ambiguity, the status, the validation and the integrity metadata.
    r needs current_name, committed_by, grounds_held, uses."""
    bar = "=" * 80
    return (f"{bar}\n[QUARANTINED_SHARED_ICF] folded body: no single name is claimed\n{bar}\n"
            f"FORMER NAME:\n  - {r['current_name']} ({kind_label}, committed by "
            f"{r['committed_by']})\n"
            "FOLD PROOF (SOP Rev 1.35, Phase 5 \"Fold proofs\"):\n"
            + "".join(f"  - {h}\n" for h in r["grounds_held"]) +
            "USES (by address and context, SOP Section 2A):\n"
            + "".join(f"  - {u}\n" for u in r["uses"]) +
            "AMBIGUITY:\n  - One body serves more than one function; the default name is kept "
            "and no name is claimed.\n"
            "STATUS:\n  - QUARANTINED_SHARED_ICF (SOP Section 8)\n"
            "VALIDATION:\n  - fold_context.py sha256 "
            f"{standing_rec['fold_context_sha256']}; ground truth "
            f"{standing_rec['groundtruth_result']}: 0 wrong over {standing_rec['builds']} "
            "builds\n"
            f"INTEGRITY METADATA:\n  - Snapshot:  {snapshot}\n"
            f"  - Plan:      {plan_name} (sha256 {plan_sha})\n"
            f"  - Committed: {stamp} by {script} after the user's COMMIT\n{bar}")
