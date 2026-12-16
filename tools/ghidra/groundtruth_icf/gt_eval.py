"""Ground-truth validation of the address-context scanner (tools/ghidra/fold_context.py) on VC++ 2010 test programs.

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\groundtruth_icf\\gt_eval.py [-v] <dir> [<dir> ...]   (-v: every fold row)

Each <dir> holds gt_icf.exe/.map and gt_noicf.exe/.map of one build. The scanner reads only gt_icf.exe. Every code symbol
of the ICF map (CRT included; thunk symbols excluded, they are never named) is taken in turn as the name of its address.
Answer key: the ICF map lists every folded symbol at the shared address; partners of a name are the other symbols there
(the scalar/vector deleting destructor pair of one class is one function, not a fold).

  FOLD_PROOF  right if the name has a partner, WRONG otherwise
  CONSISTENT  right if no partner; a partner is a MISS. A miss is WRONG when the partner is visible to the rules: the
              partner's own contexts in the NOICF build (same scanner) prove a fold against the name's scope. Otherwise
              it is a known blind spot (direct-call-only, identical derived override, data table only).
  UNDECIDED   refused (no claim)
Also checked against the maps: every RTTI vtable the scanner finds starts at a ??_7 symbol of the same class, its slot
entries are code symbols, and every thunk the scanner decodes sits at a thunk symbol of the target's method.
Exit code 1 when anything is WRONG or a map check fails."""
import os, re, sys, json, hashlib, datetime, collections
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fold_context as FC

THUNK = re.compile(r"@@(\$[0-9A-Z]|[GHOPWX][0-9A-P])")


def read_map(path):
    out = []                                         # (va, symbol, object, is_code)
    for line in open(path, encoding="latin1"):
        m = re.match(r"\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s+(?:f\s+)?(?:i\s+)?(.*)$", line, re.I)
        if m: out.append((int(m.group(3), 16), m.group(2), m.group(4).strip(), m.group(1) == "0001"))
    return out


def parse(sym):
    """(scope, member) of a mangled symbol; scope '<template>' when it is not comparable; None for non-C++ names."""
    if not sym.startswith("?"): return ("", sym)
    if "?$" in sym: return ("<template>", None)
    if sym.startswith("??_"): member, rest = "??_" + sym[3], sym[4:]
    elif sym.startswith("??"): member, rest = "??" + sym[2], sym[3:]
    else:
        member, _, rest = sym[1:].partition("@")
    names, parts = [member], []
    for p in rest.split("@@", 1)[0].split("@"):
        if not p: continue
        if p.isdigit(): p = names[int(p)] if int(p) < len(names) else p
        names.append(p); parts.append(p)
    return ("::".join(reversed(parts)), member)


def alias(a, b):
    """Same function under two symbols: the scalar and vector deleting destructor of one class."""
    (sa, ma), (sb, mb) = parse(a), parse(b)
    return sa == sb and {ma, mb} <= {"??_G", "??_E"}


def evaluate(d):
    icf = FC.Image(os.path.join(d, "gt_icf.exe")); noicf = FC.Image(os.path.join(d, "gt_noicf.exe"))
    mi, mn = read_map(os.path.join(d, "gt_icf.map")), read_map(os.path.join(d, "gt_noicf.map"))
    checks = collections.Counter(); bad = []
    # ---- map checks: RTTI vtables, thunks ----
    for img, mp, tag in ((icf, mi, "icf"), (noicf, mn, "noicf")):
        at = collections.defaultdict(list); code_at = {va for va, s, o, code in mp if code}
        for va, s, o, code in mp: at[va].append(s)
        for vt, cls, off, ents in img.vtables:
            vs = [s for s in at.get(vt, []) if s.startswith("??_7")]
            ok = any(FC._normc(parse(s)[0]) == FC._normc(cls) or (parse(s)[0] == "<template>" and FC._STANDIN.search(cls)) for s in vs)
            checks[f"{tag} vtable class agrees" if ok else f"{tag} vtable class DISAGREES"] += 1
            if not ok: bad.append(f"{tag} vtable {vt:#x} {cls}: map {vs}")
            for e in ents:
                if e not in code_at:
                    checks[f"{tag} vtable entry without a code symbol"] += 1; bad.append(f"{tag} entry {e:#x} in {vt:#x}")
        for T in {t for ts in img.thunks_to.values() for t in ts}:
            tgt, kind, adj = img.thunk(T)
            ts = [s for s in at.get(T, []) if THUNK.search(s)]
            tm = {parse(s)[1] for s in at.get(tgt, [])}
            ok = bool(ts) and any(parse(s)[1] in tm for s in ts)
            checks[f"{tag} thunk agrees" if ok else f"{tag} thunk DISAGREES"] += 1
            if not ok: bad.append(f"{tag} thunk {T:#x} -> {tgt:#x}: map {at.get(T)} / {at.get(tgt)}")
    # ---- verdicts ----
    by_va = collections.defaultdict(list)
    for va, s, o, code in mi:
        if code: by_va[va].append((s, o))
    noicf_at = {(s, o): va for va, s, o, code in mn if code}
    res = collections.Counter(); rows = []
    for X, syms in sorted(by_va.items()):
        ctxs = icf.contexts(X)
        for s, o in syms:
            if THUNK.search(s): continue
            scope, member = parse(s)
            partners = [(p, po) for p, po in syms if (p, po) != (s, o) and not alias(s, p) and p != s]
            v, F = icf.verdict(X, scope, ctxs)
            if v == "FOLD_PROOF":
                r = "right" if partners else "WRONG (no partner)"
            elif v == "UNDECIDED":
                r = "refused" + (" (folded)" if partners else "")
            elif not partners:
                r = "right"
            else:
                vis = []
                for p, po in partners:
                    Xp = noicf_at.get((p, po))
                    if Xp is not None and noicf.verdict(Xp, scope)[0] == "FOLD_PROOF": vis.append(p)
                r = f"WRONG (missed visible partner {vis[:2]})" if vis else "blind spot (partner not visible to the rules)"
            res[f"{v} / {r.split(' (')[0]}"] += 1
            # right reason: the binding or table a proof cites holds a partner (not the name) in the NOICF build
            pctx = None
            for f in F:
                if f[0] != "PROOF": continue
                if pctx is None:
                    pctx = [c for p, po in partners if noicf_at.get((p, po)) is not None
                            for c in noicf.contexts(noicf_at[(p, po)])]
                d = f[3]
                if f[1] == "RL":
                    ok = any(k == "RL" and c["slot"] == d["slot"] for k, c in pctx)
                elif f[1] == "SLOTS":
                    ok = any(k == "VT" and FC._normc(c["class"]) == FC._normc(d["class"]) and c["offset"] == d["offset"]
                             and c["slot"] in d["slots"] for k, c in pctx)
                else:
                    ok = any(k in ("VT", "TH") and c["class"] == d["class"] and c["offset"] == d["offset"]
                             and c["slot"] == d["slot"] for k, c in pctx)
                res[f"  proof code {f[1]} ({'right reason' if ok else 'WRONG reason'})"] += 1
                if not ok: r += f" | WRONG reason for {f[1]}: {f[2]}"
            if VERBOSE and (partners or v != "CONSISTENT") or "WRONG" in r:
                rows.append(f"  {X:#x} {s[:60]:60} {v:11} {r}  partners={[p[:40] for p, _ in partners][:3]}"
                            + "".join(f"\n        {f[0]} {f[1]}: {f[2]}" for f in F if f[0] != "SIGNAL"))
    # ---- negative control: the NOICF build has no folds, so every FOLD_PROOF there is wrong ----
    for va, s, o, code in mn:
        if not code or THUNK.search(s): continue
        v, F = noicf.verdict(va, parse(s)[0])
        k = "noicf control: FOLD_PROOF (WRONG)" if v == "FOLD_PROOF" else f"noicf control: {v}"
        res[k] += 1
        if v == "FOLD_PROOF": rows.append(f"  NOICF {va:#x} {s[:60]} " + "; ".join(f[2] for f in F if f[0] == "PROOF"))
    return checks, bad, res, rows


VERBOSE = "-v" in sys.argv


LEDGER = r"C:\TSW_Analysis\Ledger"
_sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()


def main():
    """Evaluates every build directory given and writes the SOP Rev 1.35 standing-validation result
    C:\\TSW_Analysis\\Ledger\\fold_groundtruth_<UTC>.json, keyed by the SHA-256 of fold_context.py it tested."""
    wrong = 0; builds = []
    for d in [a for a in sys.argv[1:] if a != "-v"]:
        checks, bad, res, rows = evaluate(d)
        print(f"== {d}")
        print("map checks:", dict(checks))
        for b in bad[:20]: print("  BAD", b)
        print("verdicts:", dict(sorted(res.items())))
        for r in rows: print(r)
        w = len(bad) + sum(n for k, n in res.items() if "WRONG" in k)
        wrong += w
        builds.append({"dir": os.path.relpath(os.path.abspath(d), os.path.dirname(os.path.abspath(__file__))),
                       "exe_sha256": {f: _sha(os.path.join(d, f)) for f in ("gt_icf.exe", "gt_noicf.exe")},
                       "map_checks": dict(checks), "verdicts": dict(sorted(res.items())), "wrong": w})
    print("TOTAL WRONG:", wrong)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = os.path.join(LEDGER, f"fold_groundtruth_{stamp}.json")
    json.dump({"artifact_type": "fold_groundtruth", "script_name": "tools/ghidra/groundtruth_icf/gt_eval.py",
               "run_mode": "READ_ONLY", "generated_utc": stamp,
               "fold_context_sha256": _sha(FC.__file__), "gt_eval_sha256": _sha(os.path.abspath(__file__)),
               "builds": builds, "build_count": len(builds), "total_wrong": wrong}, open(out, "w", encoding="utf-8"), indent=1)
    print("result:", out)
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
