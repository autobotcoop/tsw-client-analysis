"""Folding review, batch 2 (READ_ONLY): one sweep of every existing fold check over all committed formal names.

  tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\fold_sweep.py

Every current formal name (COMMIT logs minus quarantines, sop_gates._formal_names) is grouped by the evidence kind that
committed it (library_name / lua_name logs; promotion logs carry the kind) and re-checked today with the fold checks the
SOP and the tools already contain, plus the batch 1 linker folds. Each finding has a code and one of three strengths:

  RULE      an adopted rule of the name's own kind fails today (the check that would refuse or quarantine the name if
            it were planned now). Batch 4 inputs.
  PROOF     the body demonstrably serves another function (another class's vtable, another compiled symbol with the
            same relocation targets), but no adopted rule of this kind tests it. Needs the user's ruling.
  SIGNAL    a fold indication that proves nothing alone; listed for batch 3 and the user.

Kind checks (RULE):
  L1 library   Rev 1.7 Gate 2, all(): bound in a vtable of a class neither the symbol's class nor derived from it
  L2 library   byte-identical code claimed under different symbols by more than one library build, reference builds
               included (plan_library_quarantine ground 3); only claims that also fit the relocation targets count
               (0 disagreeing targets, and every target address that carries a formal name carries the target's name).
               A twin that the targets rule out is reported as L2x (SIGNAL): masked-identical code, not a fold.
  L3 library   a vtable the compiled code references lands on another class's vtable (ground 2; a withdrawal ground)
  L4 library   FOLDED in the latest icf_fold_report (tools/ghidra/icf_folds.py, batch 1)
  LUA lua      Rev 1.11: one relocation (the registration push), no direct call/jump, registered once, no vtable binding
  CV  cvtable / simscreen   Rev 1.23 / 1.31: exactly one vtable binding; cvtable also: not stored in data more often
               than bound (sop_gates._data_refs, which counts raw values; see D below)
  DD  ddtor    Rev 1.19: slot 0 of one class's primary vtable only; no binding in an unrelated class
  CD  ctordtor Rev 1.18: not bound in a vtable; a destructor is the first call of deleting destructors of its own class
               or of classes derived from it only (derived classes calling the base destructor directly is
               inheritance: CDd, SIGNAL)
  OV  override Rev 1.17: bound in one class's vtables, one primary binding
  HD  handler  Rev 1.28-1.30: one method; no folded thunk; not bound in a vtable
  UI  uihandler Rev 1.32/1.34: still a prediction today (registered by one class under one name, not vtable-bound,
               stored in data at most once)
  proxy / dispatcher / callgraph: no kind-specific fold check (the name comes from a string inside the body)
Every kind:
  U1 (SIGNAL)  bound in a vtable of a class unrelated to the name's scope, for kinds whose rule does not test it
  D  relocated data references outside RTTI vtables, classified:
       D-rttiless (PROOF)  slot of a table that code stores as a vtable (mov [reg(+off)], table) and that has no RTTI
                           Complete Object Locator; for kinds without a data rule
       D-catch      CatchableType copy function (expected for exception copy constructors; no finding)
       D-other (SIGNAL)    any other relocated pointer (function tables such as luaL_Reg, callbacks)
  U3 (SIGNAL)  another evidence kind predicts a different name for the same address (two identities on one body)
The quarantined addresses (library_quarantine logs) are re-checked with L2 too, for the record.
Writes C:\\TSW_Analysis\\Ledger\\fold_sweep_<UTC>.json (local: holds game class names) and prints counts by kind.
No Ghidra access, no writes outside the Ledger.
"""
import os, re, sys, json, glob, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S
import libgates as L
import luagates as LG
import plan_library_quarantine as PLQ

SCRIPT = "tools/ghidra/fold_sweep.py"
ws = lambda s: re.sub(r"\s+", "", s or "")
normc = lambda s: (s or "").replace(" ", "").replace("_", "").replace("class", "").replace("struct", "")


def committed_kinds():
    """address -> (kind, name, log, library, symbol) of the latest PROMOTED entry, and the quarantine entries."""
    out, quar = {}, {}
    for p in sorted(glob.glob(os.path.join(S.LEDGER, "*_log_*_COMMIT.json"))):
        t = os.path.basename(p).split("_log_")[0]
        for e in json.load(open(p, encoding="utf-8")).get("entries", []):
            if not e.get("function_entry"): continue
            if t == "library_quarantine" and e.get("result") == "QUARANTINED":
                quar[int(e["function_entry"], 16)] = (e.get("before_name"), os.path.basename(p)); continue
            if str(e.get("result", "")).upper() != "PROMOTED": continue
            k = {"library_name": "library", "lua_name": "lua"}.get(t) or e.get("kind") or "promotion (no kind field)"
            out[int(e["function_entry"], 16)] = (k, e.get("proposed_name") or e.get("name"), os.path.basename(p),
                                                 e.get("library"), e.get("symbol"))
    return out, quar


def reference_claims_with_targets():
    """{address: [claim]} from the Rev 1.31 reference builds (plan_library_quarantine.REFERENCE_BUILDS), read as
    libgates.load_claims reads the merged builds (unique, resolved patterns: symbol, relocation targets, disagreeing
    targets); 'multiple' placements (several game addresses) are added without targets ('targets': None), as
    plan_library_quarantine.reference_claims counts them too."""
    out = collections.defaultdict(list)
    for lab, path in PLQ.REFERENCE_BUILDS.items():
        if not os.path.exists(path): continue
        d = json.load(open(path, encoding="utf-8"))
        for p in d["patterns"]:
            if p["status"] not in ("unique", "multiple") or p["va"] is None: continue
            va = p["va"] if isinstance(p["va"], int) else int(str(p["va"]), 16)
            mem = next((m for m in p.get("members") or [] if [n for _, n in m["symbols"]] == list(p.get("resolved") or [])), None)
            if p["status"] == "unique" and mem:
                for off, name in mem["symbols"]:
                    if name.startswith("$"): continue
                    out[va + off].append({"library": lab, "symbol": name, "reloc_disagree": mem.get("reloc_disagree") or 0,
                                          "targets": mem.get("targets") or []})
            else:
                out[va].extend({"library": lab, "symbol": s, "reloc_disagree": 0, "targets": None} for s in p["names"])
    return out


def main():
    ctx = S.context(); rn = ctx["rn"]; u = rn.u; names = S._formal_names(ctx); body = ctx["body"]
    kinds, quar = committed_kinds()
    cur = {a: kinds[a] for a, n in names.items() if a in kinds and kinds[a][1] == n}
    missing = sorted(a for a in names if a not in cur)
    if missing: sys.exit(f"{len(missing)} formal names without a matching COMMIT entry, e.g. {[hex(a) for a in missing[:5]]}")
    print(f"formal names: {len(cur)}", dict(collections.Counter(k for k, *_ in cur.values())))

    # ---- evidence shared by the checks -----------------------------------------------------------------------------
    claims = L.load_claims(ctx); refc = reference_claims_with_targets()
    # target symbols are demangled only where the relocation-target test can matter: addresses with claims under more
    # than one symbol (merged and reference builds together)
    multi = {a for a in set(claims) | set(refc) if len({c["symbol"] for c in claims.get(a, []) + refc.get(a, [])}) > 1}
    allsyms = sorted({c["symbol"] for cs in claims.values() for c in cs} | {c["symbol"] for cs in refc.values() for c in cs}
                     | {t[0] for a in multi for c in claims.get(a, []) + refc.get(a, []) for t in c.get("targets") or []
                        if len(t[0]) < 1000})
    readable = L.N.ghidra_names(allsyms)
    rname = lambda s: (readable.get(s) or {}).get("name") or s
    icf_files = sorted(glob.glob(os.path.join(S.LEDGER, "icf_fold_report_*.json")))
    icf = json.load(open(icf_files[-1], encoding="utf-8")) if icf_files else {"records": []}
    icf_by = {int(r["function_entry"], 16): r for r in icf["records"]}
    raw_dref = S._data_refs(ctx)
    relocs = LG.relocations(ctx); calls = S.call_index(ctx)
    exe_secs = [(rn.B + s.VirtualAddress, rn.B + s.VirtualAddress + s.Misc_VirtualSize) for s in rn.pe.sections
                if s.Characteristics & 0x20000000]
    in_code = lambda v: any(a0 <= v < a1 for a0, a1 in exe_secs)
    cd = S._ctordtor(ctx); dd = S._ddtor(ctx); cv = S._cvtable(ctx); hnd = S._handler(ctx); sim = S._simscreen(ctx)
    ui = S._uihandler(ctx)
    first_all = collections.defaultdict(set)              # deleting destructors at slot 0 (shared ones included)
    for F, Ds in cd["slot0"].items():
        X = next((int(i.op_str, 16) for i in sorted(S.instructions(ctx, F), key=lambda i: i.address)
                  if i.mnemonic == "call" and re.fullmatch(r"0x[0-9a-f]+", i.op_str)), None)
        if X: first_all[X] |= set(Ds)
    lua = collections.defaultdict(list)
    for r in LG.evaluate_all(ctx):
        if r["function_entry"]: lua[int(r["function_entry"], 16)].append(r)

    def related(scope, c):
        return bool(scope) and (normc(scope) == normc(c) or any(normc(scope) == normc(x) for x in rn.bases.get(c, ())))

    def col_class(v):
        """RTTI class whose Complete Object Locator pointer sits at v - 4, else None."""
        col = u(v - 4)
        if not col or not (rn.r0 <= col < rn.r1) or u(col) != 0: return None
        try: td = rn.td_name(u(col + 12))
        except Exception: td = None
        return rn.demangle(td) if td else None

    def classify(h):
        """(class, detail) of one relocated data reference at h."""
        st = h
        while h - st < 0x2000:
            c = col_class(st)
            if c: return "rtti_vtable", {"class": c, "table": f"{st:#x}", "slot": (h - st) // 4}
            if u(st - 4) in body: st -= 4
            else: break
        try:
            if rn.td_name(u(h - 0x14)): return "catch", {"catchable_type": f"{h - 0x18:#x}"}
        except Exception:
            pass
        stores = []
        for r in relocs.get(st, []):
            if not in_code(r): continue
            f = S.containing(ctx, r)
            for i in (S.instructions(ctx, f) if f else []):
                if i.address <= r < i.address + i.size and i.mnemonic == "mov" and i.op_str.startswith("dword ptr [") \
                        and i.op_str.endswith(f", {st:#x}"):
                    stores.append(f"{i.address:#x} in {f:#x}: mov {i.op_str}")
        if stores:
            return "rttiless", {"table": f"{st:#x}", "slot": (h - st) // 4, "stored_by": stores[:3], "stores": len(stores)}
        return "other", {"run_start": f"{st:#x}", "slot": (h - st) // 4}

    def data_refs(a):
        out = collections.defaultdict(list)
        for h in relocs.get(a, []):
            if in_code(h): continue
            k, d = classify(h); d["at"] = f"{h:#x}"; out[k].append(d)
        return out

    def l2(a):
        """(fitting symbols {sym: libs}, ruled-out claims [(lib, sym, why)]) for the claims at a."""
        fit, out = collections.defaultdict(set), []
        for c in claims.get(a, []) + refc.get(a, []):
            why = []
            if c.get("targets") is None:                   # a 'multiple' reference placement: targets not tested
                fit[c["symbol"]].add(c["library"] + " (targets not tested)"); continue
            if c.get("reloc_disagree"): why.append(f"{c['reloc_disagree']} disagreeing target(s)")
            for t in c.get("targets") or []:
                tv = int(t[1], 16) if isinstance(t[1], str) else t[1]
                nm = names.get(tv)
                if nm and ws(nm) != ws(rname(t[0])) and not rname(t[0]).startswith(("?", "_")):
                    why.append(f"target {tv:#x} is {nm}, not {rname(t[0])}")
            if why: out.append((c["library"], c["symbol"], why[:2]))
            else: fit[c["symbol"]].add(c["library"])
        return fit, out

    def predictions(a):
        p = {}
        if a in cv["pred"]: p["cvtable"] = cv["pred"][a]["name"]
        if a in dd["pred"]: f, D, _ = dd["pred"][a]; p["ddtor"] = f"{D}::{S._DD_FORM[f]}"
        if a in cd["pred"]:
            k, D = cd["pred"][a]; sh = re.sub(r"<.*$", "", D.rsplit("::", 1)[-1])
            p["ctordtor"] = f"{D}::{sh}" if k == "ctor" else f"{D}::~{sh}"
        if a in hnd["pred"]:
            ps = hnd["pred"][a]; ms = {q["method"] for q in ps}
            ow = S._handler_owner(rn, sorted({q["class"] for q in ps}))
            p["handler"] = f"{ow}::{next(iter(ms))}" if ow and len(ms) == 1 else f"(several methods: {sorted(ms)})"
        if a in sim["pred"]: p["simscreen"] = sim["pred"][a]["name"]
        if a in ui["pred"]: p["uihandler"] = f"asc::{ui['pred'][a]['X']}::{ui['pred'][a]['M']}"
        ov = S._override_source(ctx, a)
        if ov:
            D, k, hits = ov; ms = sorted({h[2] for h in hits})
            p["override"] = f"{D}::{ms[0]}" if len(ms) == 1 else f"(several base methods: {ms})"
        fit, _ = l2(a)
        if fit: p["library"] = rname(next(iter(fit))) if len(fit) == 1 else f"(several: {sorted(rname(s) for s in fit)})"
        return p

    recs, tally = [], collections.defaultdict(collections.Counter)
    for a, (kind, name, log, lib, sym) in sorted(cur.items()):
        scope, meth = S._split_last(name or "")
        binds = sorted(set(rn.vt_slots.get(a, ()))); bcls = sorted({b[0] for b in binds})
        unrelated = [c for c in bcls if not related(scope, c)]
        F = []                                             # (code, strength, text)
        add = lambda code, strength, text: F.append((code, strength, text))
        drefs = data_refs(a)
        # ---- kind rules ----
        if kind == "library":
            if unrelated: add("L1", "RULE", f"bound in vtable(s) of unrelated class(es) {unrelated[:4]}")
            fit, out = l2(a); libs = sorted({x for v in fit.values() for x in v})
            if len(fit) > 1 and len(libs) > 1: add("L2", "RULE", f"{len(fit)} symbols fit, from {libs}: {sorted(fit)[:3]}")
            elif len(fit) > 1: add("L2s", "SIGNAL", f"{len(fit)} symbols from one build {libs}: {sorted(fit)[:3]}")
            for lb, sy, why in out:
                if sy != sym: add("L2x", "SIGNAL", f"twin {lb} {sy[:80]} ruled out by relocation targets ({'; '.join(why)})")
            vm = [m for c in claims.get(a, []) for m in c.get("vtable_mismatch", [])]
            if vm: add("L3", "RULE", f"vtable target mismatch: {vm[:2]}")
            if not claims.get(a) and not refc.get(a): add("L0", "SIGNAL", "no current unique byte-match claim at this address")
            ir = icf_by.get(a)
            if ir and ir["result"] == "FOLDED": add("L4", "RULE", f"linker fold with {ir['other_symbols'][:3]} ({', '.join(ir['logs'])})")
            elif ir and ir["result"] == "GAME_SEPARATE": add("L4s", "SIGNAL", "linker folds it, the game keeps the bodies apart")
        elif kind == "lua":
            rs = lua.get(a, []); nrel = len(relocs.get(a, [])); ndir = len(calls.get(a, []))
            if len(rs) != 1: add("LUA", "RULE", f"registered {len(rs)} times")
            if nrel != 1 or ndir: add("LUA", "RULE", f"{nrel} relocated references, {ndir} direct calls/jumps (expected 1 / 0)")
            if binds: add("LUA", "RULE", f"bound in vtable(s) {bcls[:4]}")
        elif kind in ("cvtable", "simscreen"):
            if len(binds) > 1: add("CV", "RULE", f"bound at {len(binds)} vtable slots {binds[:3]}")
            if kind == "cvtable" and raw_dref.get(a, 0) > len(binds): add("CV", "RULE", f"value occurs {raw_dref[a]} times in data, bound {len(binds)}")
        elif kind == "ddtor":
            Ds = cd["slot0"].get(a, set())
            if len(Ds) != 1: add("DD", "RULE", f"slot 0 of {len(Ds)} classes' primary vtables {sorted(Ds)[:4]}")
            if unrelated: add("DD", "RULE", f"also bound in vtable(s) of {unrelated[:4]}")
        elif kind == "ctordtor":
            if binds: add("CD", "RULE", f"bound in vtable(s) {bcls[:4]}")
            if meth.startswith("~"):
                Ds = first_all.get(a, set()); bad = sorted(D for D in Ds if not related(scope, D))
                if bad: add("CD", "RULE", f"first call of deleting destructors of unrelated class(es) {bad[:4]}")
                elif len(Ds) > 1: add("CDd", "SIGNAL", f"first call of the deleting destructors of {len(Ds)} classes, all {scope} or derived from it (inheritance)")
                elif not Ds: add("CD0", "SIGNAL", "no slot-0 deleting destructor calls it first today")
        elif kind == "override":
            if len(bcls) != 1: add("OV", "RULE", f"bound in the vtables of {len(bcls)} classes {bcls[:4]}")
            elif len([b for b in binds if b[1] == 0]) != 1: add("OV", "RULE", f"{len([b for b in binds if b[1] == 0])} primary bindings")
        elif kind == "handler":
            ps = hnd["pred"].get(a, [])
            if not ps: add("HD", "RULE", "no longer reached by any dispatcher path")
            elif len({q["method"] for q in ps}) > 1: add("HD", "RULE", f"reached for methods {sorted({q['method'] for q in ps})}")
            if hnd["blocked"].get(a): add("HD", "RULE", f"also reached through a folded thunk from {hnd['blocked'][a]}")
            if binds: add("HD", "RULE", f"bound in vtable(s) {bcls[:4]}")
        elif kind == "uihandler":
            if a not in ui["pred"]: add("UI", "RULE", f"Rev 1.32/1.34 refuses it today: {ui['refused'].get(a, 'not registered')}")
        # ---- every kind ----
        if unrelated and kind in ("proxy", "dispatcher", "callgraph", "lua", "uihandler", "promotion (no kind field)"):
            add("U1", "SIGNAL", f"bound in vtable(s) of class(es) unrelated to {scope or '(global)'}: {unrelated[:4]}")
        # a class with RTTI has a Complete Object Locator before every vtable of its own, so a code-stored table without
        # one belongs to another class; when the name's scope has no RTTI (e.g. the CRT's undname node classes) the
        # table may be its own
        scope_rtti = bool(scope) and any(normc(scope) == normc(c) for c in rn.prim_vt)
        for d in drefs.get("rttiless", []):
            add("D-rttiless" if scope_rtti else "D-rttiless-noRTTIscope", "PROOF" if scope_rtti and kind != "cvtable" else "SIGNAL",
                f"entry {d['slot']} of the function-pointer run starting at table {d['table']} (no RTTI), which code stores as a "
                f"vtable ({d['stores']} instruction(s), e.g. {d['stored_by'][0]})")
        if drefs.get("other"):
            add("D-other", "SIGNAL", f"{len(drefs['other'])} other relocated data pointer(s), e.g. at {drefs['other'][0]['at']}")
        pr = predictions(a)
        diff = {k: v for k, v in pr.items() if k != kind and ws(v) != ws(name)}
        if diff: add("U3", "SIGNAL", "other kinds predict " + "; ".join(f"{k}: {v}" for k, v in sorted(diff.items())))
        tally[kind]["names"] += 1
        for st in ("RULE", "PROOF", "SIGNAL"): tally[kind][st] += any(f[1] == st for f in F)
        if F:
            recs.append({"function_entry": f"{a:#x}", "kind": kind, "name": name, "committed_by": log, "library": lib,
                         "symbol": sym, "vtable_bindings": [list(b) for b in binds],
                         "data_refs": {k: v for k, v in drefs.items()}, "findings": [list(f) for f in F],
                         "other_kind_predictions": pr})
    # ---- quarantined addresses, for the record ----
    qrec = []
    for a, (bn, log) in sorted(quar.items()):
        fit, out = l2(a); libs = sorted({x for v in fit.values() for x in v})
        ir = icf_by.get(a)
        qrec.append({"function_entry": f"{a:#x}", "quarantined_name": bn, "log": log, "fitting_symbols": sorted(fit),
                     "fitting_libraries": libs, "ruled_out": out, "l2_today": len(fit) > 1 and len(libs) > 1,
                     "unrelated_vtable_classes": [c for c in sorted({b[0] for b in rn.vt_slots.get(a, ())})
                                                  if not related(S._split_last(bn or "")[0], c)]})
    by_check = collections.Counter((r["kind"], f[0], f[1]) for r in recs for f in r["findings"])
    out = os.path.join(S.LEDGER, f"fold_sweep_{S.utc_stamp()}.json")
    rep = {"artifact_type": "fold_sweep", "script_name": SCRIPT, "run_mode": "READ_ONLY", "program_sha256": S.LOCKED_SHA256,
           "generated_utc": S.utc_stamp(), "icf_report": os.path.basename(icf_files[-1]) if icf_files else None,
           "reference_builds": sorted(PLQ.REFERENCE_BUILDS), "names_checked": len(cur),
           "standing": {"handler_validation": hnd["validation"][:2], "handler_invariant": hnd["invariant"][:2],
                        "ui_validation": {k: v for k, v in ui["validation"].items() if k in ("kind_disagree", "class_disagree")},
                        "ddtor_validation": {k: v for k, v in S.ddtor_validation(ctx).items() if k != "examples"},
                        "ctordtor_validation": {k: v for k, v in S.ctordtor_validation(ctx).items() if k in ("agree", "disagree", "not_predicted", "multi_dtor")},
                        "cvtable_validation": cv["validation"][:2], "override_validation": S.override_validation(ctx)[:2],
                        "simscreen_validation": sim["validation"][:2]},
           "tally": {k: dict(v) for k, v in tally.items()},
           "by_check": [[k, c, s, n] for (k, c, s), n in sorted(by_check.items())], "records": recs, "quarantined": qrec}
    json.dump(rep, open(out, "w", encoding="utf-8"), indent=1, default=list)
    print(f"{'kind':26} {'names':>6} {'RULE':>5} {'PROOF':>5} {'SIGNAL':>6}")
    for k, v in sorted(tally.items(), key=lambda kv: -kv[1]["names"]):
        print(f"{k:26} {v['names']:6} {v['RULE']:5} {v['PROOF']:5} {v['SIGNAL']:6}")
    print("by check (kind, code, strength, names):")
    for (k, c, s), n in sorted(by_check.items()): print(f"  {k:12} {c:11} {s:6} {n}")
    print("quarantined addresses, L2 today:", sum(q["l2_today"] for q in qrec), "of", len(qrec))
    print("standing:", json.dumps(rep["standing"], default=list))
    print("report:", out)


if __name__ == "__main__":
    main()
