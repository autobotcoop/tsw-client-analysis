# @runtime PyGhidra
"""SOP-REV-001 planner (READ_ONLY; the project is opened read-only): the r57 body repair -- add a span of code that lies
in no function body to the function that jumps to it.

  tools\\.venv313\\Scripts\\python.exe -I tools\\ghidra\\plan_body_repair.py --function <F> --span <T>
      --supp2 <r57_supp2.json> --supp2-sha256 <hex> [--ehcontrol <supp3c_ehowner.json> --ehcontrol-sha256 <hex>]
      [--project <folder> --project-name <name> --out-dir <folder>]      (fixture projects only)

Rulings: r57 (SOP\\Rev1.37_reviewer_r53ii_cut_sites_rulings_20261115.txt lines 13-97), r61 (i)
(SOP\\Rev1.37_reviewer_r59_unowned_code_rulings_20261115.txt lines 155-215), planner rules S-a to S-e (same ruling,
"No objection"); case tables r57 B1-B12 / D1-D6 and r61 (i) with AMENDMENT 1 (expected file
tools/ghidra/body_repair_expected.json). Checks, each recorded; any failure gives action STOP with its reasons:
  B2  [83]  the span begins at T, the target of a direct (non-computed) jump from F's body
  B4  [87]  Ghidra holds an instruction at every reached address and an independent decode (Capstone) gives the same
            instruction length; no undecodable byte before a terminator
  B3  [85]  the reached instructions end before the next boundary (the next function entry or body-range start)
  B11 (S-c) every flow out of a reached instruction goes to the span, to F's body or to a function entry
  S-a       the instructions reached by flow from T form the span; the other bytes up to the next boundary may only be
            padding (listed, left outside); anything else stops (B10)
  B5  [89]  no address of the span lies in a function's body
  B6  [91]  (S-b) no address of the span is a function entry, an external entry point or the target of a call reference
  B7  (S-c) no reference of any type into the span from outside F and the span
  B8 / B13-B17 (r61 (i), AMENDMENT 1) the supplement-2 result (pinned) covers the span for F: class
            EXTENDS_SAME_SYMBOL passes; MATCH_OTHER_SYMBOL passes only with the exception-data result (pinned):
            F's entry CONFIRMED, no failing link, every link true, and a check OK for the handler H at the owning
            symbol's address (other handlers of the record do not matter: B17); no record / NO_MATCH: STOP
  B16       a result file whose SHA-256 is not the pinned one: refused (no plan)
  B18-B21 (AMENDMENT 3 of HISTORY.md line 257, Fable's condition "A-1 passed") MATCH_OTHER_SYMBOL also requires the
            A-1 result (--a1 / --a1-sha256, format of next_batch\\addA1_ehcall.json): no A-1 result -> STOP (B18);
            another hash -> refused (B19, as B16); its `inputs` name the pinned exception-data result's SHA-256,
            `verdict` PASS, an entry for F with next_instruction.direct_call true, one `target` for every entry, else
            STOP (B20); the plan records the three result hashes, the call target's entry and its name source (B19).
            EXTENDS_SAME_SYMBOL does not require it (B21). The plan records the planner's own SHA-256 and a `checks`
            key for B11.
Action ADD_BODY_RANGE: F's body gains exactly the span's range(s); nothing is disassembled (S-e).
Writes <out-dir>\\body_repair_plan_<UTC>.json (default C:\\TSW_Analysis\\Ledger) and prints its SHA-256; exit 0 for an
actionable plan, 3 for a STOP plan, 2 for a refusal (no plan)."""
import os, sys, json, argparse, hashlib, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S

GHIDRA = os.path.join(os.environ["USERPROFILE"], "scoop", "apps", "ghidra", "current")
SCRIPT = "tools/ghidra/plan_body_repair.py"
PAD = [bytes.fromhex(h) for h in ("66 0f 1f 84 00 00 00 00 00", "0f 1f 84 00 00 00 00 00", "0f 1f 80 00 00 00 00",
                                  "8d a4 24 00 00 00 00", "8d 9b 00 00 00 00", "66 0f 1f 44 00 00", "0f 1f 44 00 00",
                                  "0f 1f 40 00", "8d 64 24 00", "0f 1f 00", "8d 40 00", "8d 49 00", "66 90", "8b ff", "cc", "90")]


def is_padding(b):
    i = 0
    while i < len(b):
        for p in PAD:
            if b[i:i + len(p)] == p: i += len(p); break
        else: return False
    return True


def refuse(msg):
    print("refused: " + msg); sys.exit(2)


def a1_passed(a, F_, lib, stops, sha):
    """B18-B20 (AMENDMENT 3): the A-1 result for a MATCH_OTHER_SYMBOL span; True when it passes (B19), else the stops."""
    if not a.a1:
        stops.append("B18: the class is MATCH_OTHER_SYMBOL and no A-1 result is given"); return False
    r = json.load(open(a.a1, encoding="utf-8")); bad = []
    if sha(a.ehcontrol) not in [str(v).lower() for v in (r.get("inputs") or {}).values()]:
        bad.append(f"its inputs {r.get('inputs')} do not name the pinned exception-data result {sha(a.ehcontrol)[:8]}")
    ents = r.get("functions") or []
    ent = next((x for x in ents if int(x["function"], 16) == F_), None)
    if ent is None: bad.append("no entry for F")
    elif not (ent.get("next_instruction") or {}).get("direct_call"): bad.append("F's direct_call is not true")
    if r.get("verdict") != "PASS": bad.append(f"verdict {r.get('verdict')}")
    targets = {(x.get("next_instruction") or {}).get("target") for x in ents}
    if len(targets) != 1: bad.append(f"the entries' targets differ: {sorted(str(t) for t in targets)}")
    if bad:
        stops.append("B20: the A-1 result: " + "; ".join(bad)); return False
    tf = ent["next_instruction"].get("target_function") or {}
    lib["a1_call_target"] = {"entry": tf.get("entry") or ent["next_instruction"]["target"], "name_source": tf.get("source")}
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--function", required=True); ap.add_argument("--span", required=True)
    ap.add_argument("--supp2", required=True); ap.add_argument("--supp2-sha256", required=True)
    ap.add_argument("--ehcontrol"); ap.add_argument("--ehcontrol-sha256")
    ap.add_argument("--a1"); ap.add_argument("--a1-sha256")
    ap.add_argument("--project"); ap.add_argument("--project-name", default="TSW"); ap.add_argument("--out-dir", default=S.LEDGER)
    a = ap.parse_args(); F_, T = int(a.function, 16), int(a.span, 16); fixture = a.project is not None
    sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
    if sha(a.supp2) != a.supp2_sha256.lower(): refuse(f"supplement-2 result SHA-256 {sha(a.supp2)} is not the pinned {a.supp2_sha256} (B16)")
    if a.ehcontrol and (not a.ehcontrol_sha256 or sha(a.ehcontrol) != a.ehcontrol_sha256.lower()):
        refuse(f"exception-data result SHA-256 {sha(a.ehcontrol)} is not the pinned {a.ehcontrol_sha256} (B16)")
    if a.a1 and (not a.a1_sha256 or sha(a.a1) != a.a1_sha256.lower()):
        refuse(f"A-1 result SHA-256 {sha(a.a1)} is not the pinned {a.a1_sha256} (B19)")
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    import pyghidra
    pyghidra.start(install_dir=GHIDRA)
    from ghidra.base.project import GhidraProject
    proj = GhidraProject.openProject(a.project or S.LIVE, a.project_name if fixture else "TSW", True)
    stops, checks, padding = [], {}, []
    try:
        prog = proj.openProgram("/", list(proj.getRootFolder().getFiles())[0].getName(), True)
        psha = (prog.getExecutableSHA256() or "").lower()
        if not fixture and psha != S.LOCKED_SHA256: raise SystemExit("[SCHEMA_MISMATCH] program hash differs")
        fm, listing, rm, mem, st = prog.getFunctionManager(), prog.getListing(), prog.getReferenceManager(), prog.getMemory(), prog.getSymbolTable()
        sp = prog.getAddressFactory().getDefaultAddressSpace(); A = lambda v: sp.getAddress(v)
        f = fm.getFunctionAt(A(F_))
        if f is None: refuse(f"no function at {F_:#x}")
        fbody = f.getBody()
        old_body = [[r.getMinAddress().getOffset(), r.getMaxAddress().getOffset()] for r in fbody.getAddressRanges()]
        # B2 [83]: T is the target of a direct jump from F
        srcs = [i.getAddress().getOffset() for i in listing.getInstructions(fbody, True)
                if i.getFlowType().isJump() and not i.getFlowType().isComputed() and any(t.getOffset() == T for t in (i.getFlows() or []))]
        checks["B2_span_begins_at_direct_jump_target"] = bool(srcs)
        if not srcs: stops.append("B2: T is not the target of a direct jump from F [83]")
        # next boundary: the nearest function entry or body-range start above T
        nxt = None
        it = fm.getFunctions(A(T + 1), True)
        if it.hasNext(): nxt = it.next().getEntryPoint().getOffset()
        for g in fm.getFunctions(True):
            for r in g.getBody().getAddressRanges():
                s0 = r.getMinAddress().getOffset()
                if s0 > T and (nxt is None or s0 < nxt): nxt = s0
        checks["next_boundary"] = None if nxt is None else f"{nxt:#x}"
        if nxt is None: stops.append("B3: no function entry or body range above T: the span's end cannot be checked [85]")
        # reach (S-a), B4, B3, B11
        reached, work, seen, flows_out = {}, [T], set(), []
        while work and not any(x.startswith(("B3", "B4")) for x in stops):
            x = work.pop()
            if x in seen: continue
            seen.add(x)
            if nxt is not None and x >= nxt: stops.append(f"B3: flow from T reaches {x:#x}, at or beyond the next boundary {nxt:#x} [85]"); break
            ins = listing.getInstructionAt(A(x))
            if ins is None: stops.append(f"B4: Ghidra holds no instruction at {x:#x} [87]"); break
            raw = bytes((mem.getByte(A(x + k)) & 0xff) for k in range(16))
            ci = next(md.disasm(raw, x, count=1), None)
            if ci is None or ci.size != ins.getLength(): stops.append(f"B4: the independent decode disagrees at {x:#x} [87]"); break
            end = x + ins.getLength() - 1
            if nxt is not None and end >= nxt: stops.append(f"B3: the instruction at {x:#x} runs up to or across the next boundary {nxt:#x} [85]"); break
            reached[x] = end
            ft = ins.getFlowType()
            if ft.isComputed(): stops.append(f"B11: computed flow at {x:#x} (S-c)"); continue
            if ft.isTerminal() and ins.getMnemonicString().upper().startswith("RET"): continue
            targets = [t.getOffset() for t in (ins.getFlows() or [])]
            if ft.isCall(): targets = []                                  # a call's target is not part of the span
            if not (ft.isJump() and not ft.isConditional()) and not ft.isTerminal():
                work.append(end + 1)                                      # fall-through
            for t in targets:
                if T <= t < (nxt if nxt is not None else t + 1): work.append(t)
                elif fbody.contains(A(t)) or fm.getFunctionAt(A(t)) is not None: flows_out.append({"from": f"{x:#x}", "to": f"{t:#x}"})
                else: stops.append(f"B11: the instruction at {x:#x} leads to {t:#x}: not in the span, not in F's body, not a function entry (S-c)")
        checks["B4_decodable_and_decoders_agree"] = not any(s.startswith("B4") for s in stops)
        checks["B3_span_ends_before_next_boundary"] = not any(s.startswith("B3") for s in stops)
        checks["B11_flows_out_only_to_span_body_or_entry"] = not any(s.startswith("B11") for s in stops)
        # span ranges
        addrs = sorted(a0 for a0 in reached)
        ranges = []
        for a0 in addrs:
            e0 = reached[a0]
            if ranges and a0 <= ranges[-1][1] + 1: ranges[-1][1] = max(ranges[-1][1], e0)
            else: ranges.append([a0, e0])
        # S-a: the other bytes up to the next boundary may only be padding
        if ranges and nxt is not None:
            cur = T
            for lo, hi in ranges + [[nxt, nxt]]:
                if cur < lo:
                    b = bytes((mem.getByte(A(k)) & 0xff) for k in range(cur, lo))
                    if is_padding(b): padding.append([f"{cur:#x}", f"{lo - 1:#x}"])
                    else: stops.append(f"S-a: unreached non-padding bytes {cur:#x}-{lo - 1:#x} (B10)")
                cur = max(cur, hi + 1)
        checks["S_a_unreached_bytes_padding_only"] = not any(s.startswith("S-a") for s in stops)
        span_set = {k for lo, hi in ranges for k in range(lo, hi + 1)}
        # B5 [89], B6 [91] / S-b, B7 / S-c
        in_body = sorted({k for k in span_set if fm.getFunctionContaining(A(k)) is not None})
        if in_body: stops.append(f"B5: {len(in_body)} span address(es) lie in a function's body, first {in_body[0]:#x} [89]")
        checks["B5_overlaps_no_body"] = not in_body
        entry_like = []
        for k in sorted(span_set):
            if fm.getFunctionAt(A(k)) is not None or st.isExternalEntryPoint(A(k)): entry_like.append(f"{k:#x} entry")
            for r in rm.getReferencesTo(A(k)):
                fa = r.getFromAddress()
                if r.getReferenceType().isCall(): entry_like.append(f"{k:#x} call target from {fa}")
                if fa.isMemoryAddress() and not fbody.contains(fa) and fa.getOffset() not in span_set:
                    stops.append(f"B7: a reference into the span at {k:#x} comes from {fa.getOffset():#x}, outside F and the span (S-c)")
        if entry_like: stops.append(f"B6: {entry_like[:4]} (S-b) [91]")
        checks["B6_no_entry_or_call_target_in_span"] = not entry_like
        checks["B7_no_reference_from_outside"] = not any(s.startswith("B7") for s in stops)
        proj.close(prog)
    finally:
        proj.close()
    # B8 / B13-B17: the library-match control
    lib = {"supp2": os.path.abspath(a.supp2), "supp2_sha256": sha(a.supp2),
           "ehcontrol": os.path.abspath(a.ehcontrol) if a.ehcontrol else None, "ehcontrol_sha256": sha(a.ehcontrol) if a.ehcontrol else None,
           "a1": os.path.abspath(a.a1) if a.a1 else None, "a1_sha256": sha(a.a1) if a.a1 else None}
    s2 = json.load(open(a.supp2, encoding="utf-8"))
    cover = None
    if ranges:
        lo, hi = ranges[0][0], ranges[-1][1]
        for reg in s2.get("regions", []):
            if int(reg["function"], 16) != F_: continue
            for rg in reg["ranges"]:
                if int(rg["range"][0], 16) <= lo and int(rg["range"][1], 16) >= hi: cover = (reg, rg)
    if cover is None: stops.append("B8: the supplement-2 result has no record for F covering the span")
    else:
        reg, rg = cover; lib["class"] = rg["class"]
        if rg["class"] == "EXTENDS_SAME_SYMBOL": lib["control"] = "same symbol"
        elif rg["class"] == "MATCH_OTHER_SYMBOL":
            cp = next((c for c in rg["covering_patterns"] if c.get("covers_whole_range")), None)
            H = int(cp["va"], 16) + cp["owning_symbol_offset"] if cp and cp.get("owning_symbol_offset") is not None else None
            lib["owning_symbol"] = cp.get("owning_symbol") if cp else None; lib["H"] = None if H is None else f"{H:#x}"
            if not a.ehcontrol: stops.append("B8: the bytes stand under another symbol and no exception-data result is pinned")
            else:
                eh = json.load(open(a.ehcontrol, encoding="utf-8"))
                ent = next((x for x in eh.get("r61_i", []) if int(x["function"], 16) == F_), None)
                if ent is None: stops.append("B14: the exception-data result has no entry for F [207-215]")
                elif ent.get("verdict") != "CONFIRMED" or ent.get("failing_links") or not all(l.get("holds") for l in ent.get("links", [])):
                    false = [l.get("link") for l in ent.get("links", []) if not l.get("holds")]
                    stops.append(f"B14: F's verdict {ent.get('verdict')}, failing links {ent.get('failing_links')}, links not holding {false} [207-215]")
                else:
                    ck = next((c for c in ent.get("checks", []) if H is not None and int(c["handler"], 16) == H), None)
                    if ck is None: stops.append(f"B15: F is CONFIRMED but holds no check for the handler H {lib['H']}")
                    elif not ck.get("OK"): stops.append(f"B14: the check for H {lib['H']} is not OK [207-215]")
                    elif a1_passed(a, F_, lib, stops, sha):
                        # the control text as before AMENDMENT 3 (the game plans must equal 5da688ca / 905264b1 in every
                        # field they hold); the A-1 result is recorded in its own fields (a1, a1_sha256, a1_call_target)
                        lib["control"] = "exception-data control confirmed (B13 / B17)"
        else: stops.append(f"B8: supplement 2 class {rg['class']} [97]")
    checks["B8_library_match_control"] = "control" in lib
    action = "ADD_BODY_RANGE" if (not stops and ranges) else "STOP"
    if not ranges and not stops: stops.append("no span reached")
    plan = {"artifact_type": "body_repair_plan", "script_name": SCRIPT, "planner_sha256": sha(os.path.abspath(__file__)),
            "run_mode": "READ_ONLY", "program_sha256": psha,
            "fixture_project": os.path.abspath(a.project) if fixture else None, "generated_utc": S.utc_stamp(),
            "function": f"{F_:#x}", "span_start": f"{T:#x}", "jump_sources": [f"{x:#x}" for x in srcs],
            "old_body": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in old_body],
            "add_ranges": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in ranges] if action == "ADD_BODY_RANGE" else [],
            "span_ranges_reached": [[f"{lo:#x}", f"{hi:#x}"] for lo, hi in ranges], "instructions": len(reached),
            "padding_left_outside": padding, "flows_out": flows_out, "checks": checks, "library_match": lib,
            "action": action, "stops": stops}
    os.makedirs(a.out_dir, exist_ok=True)
    out = os.path.join(a.out_dir, f"body_repair_plan_{S.utc_stamp()}.json"); json.dump(plan, open(out, "w", encoding="utf-8"), indent=1)
    print(f"F {F_:#x} span {T:#x}: action {action}; add {plan['add_ranges']}; padding {padding}; stops {stops}")
    print("plan:", out); print("plan sha256:", sha(out))
    sys.exit(0 if action == "ADD_BODY_RANGE" else 3)


if __name__ == "__main__":
    main()
