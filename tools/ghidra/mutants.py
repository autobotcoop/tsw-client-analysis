"""READ_ONLY: negative controls of a fixture / suite as a record (CLAUDE.md "Work split", rule "Mutant runs are
records", adopted 2026-11-15). Each mutant is one exact text replacement in the code under test; the mutated copy is
run against the fixture check and the offline suite in a fresh temporary folder (the repo is never changed; the
checks run with --no-ledger, so nothing is written into the Ledger but this script's own result).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\mutants.py --suite d10 --work <D10 fixture folder>
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\mutants.py --suite negthis --work <negative-this fixture folder>
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\mutants.py --suite select
    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\mutants.py --suite membership

Before the mutants, the unmutated copy must pass every check (baseline); otherwise the run stops. A mutant is caught
when any check exits non-zero. Every replacement text must occur exactly once in the code (else stop). A mutant may be
a list of replacements. A mutant named "EQUIV: ..." is equivalent by construction (the reason is stated beside it): it
must survive, is reported apart and is not counted; if it is caught, the mark is wrong and the run stops. Writes
C:\\TSW_Analysis\\Ledger\\mutants_<suite>_<UTC>.json (target and its SHA-256, runner SHA-256, fixture dump SHA-256,
per mutant: caught and the failing lines); exit 1 if a mutant survives."""
import os, sys, json, shutil, hashlib, argparse, datetime, subprocess, tempfile
GH = os.path.dirname(os.path.abspath(__file__))
LEDGER = r"C:\TSW_Analysis\Ledger"
PY = sys.executable
sha = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()

SUITES = {
    "d10": {
        "target": "r137_d10.py", "fixture_check": "d10_fixture_check.py", "offline": "r137_d10_test.py",
        "copy": ["r137_d10_dump.py", "d10_fixture_expected.json"],
        "mutants": {
            "xadd destination only": ('"CMPXCHG"}\nRMW_EITHER = {"XCHG", "XADD"}', '"CMPXCHG", "XADD"}\nRMW_EITHER = {"XCHG"}'),
            "push ecx is a read": ('if bm == "PUSH" and [o.strip().upper() for o in i["ops"]] == [ECX]:', 'if False:'),
            "no zeroing idiom": ('elif bm in ("XOR", "SUB") and', 'elif False and bm in ("XOR", "SUB") and'),
            "partial not fail-closed": ('elif not disabled and toks & set(PART):', 'elif False:'),
            "implicit not fail-closed": ('elif not disabled and not toks and regs:', 'elif False:'),
            "no jump-target boundary": ('if a in targets: return end("jump_target")', 'if False: return end("jump_target")'),
            "traps not ending": ('if bm in TRAPS: return end("trap")', 'if False: return end("trap")'),
            "full write as read": ('if ECX in i["out"]: return end("full_write")', 'if ECX in i["out"]: return end("read", True)'),
            "unread ecx token as read": ('if ECX in i["in"]: return end("read", True)', 'if True: return end("read", True)'),
            # "BT" added to RMW_DEST alone is an equivalent mutant (the p-code guard rejects bt: no ecx output);
            # the mutant removes the guard as well
            "bt as rmw (p-code guard removed)": (
                '    if not (ECX in i["in"] and ECX in i["out"]): return False\n    if bm in RMW_EITHER: return ECX in ops\n'
                '    if bm == "IMUL": return len(ops) == 2 and ops[0] == ECX\n    return bm in RMW_DEST and ops and ops[0] == ECX',
                '    if bm in RMW_EITHER: return ECX in ops\n'
                '    if bm == "IMUL": return len(ops) == 2 and ops[0] == ECX\n    return (bm in RMW_DEST or bm == "BT") and ops and ops[0] == ECX'),
            "3-operand imul as rmw": ('if bm == "IMUL": return len(ops) == 2 and ops[0] == ECX', 'if bm == "IMUL": return ops[0] == ECX'),
            "no literal flag": ('if ECX in i["in"] and ECX in i["out"]: out.add("_rmw_literal")', 'pass'),
            "disabled scan ignored": ('if d["this"] and d["at"] != s["end_at"]:', 'if True:'),
            # batch A-1 (Q-A4), Fable's mutants m1-m3
            "m1 same-instruction read counts": ('if d["this"] and d["at"] != s["end_at"]:', 'if d["this"]:'),
            "m2 same-instruction read skipped, later read used": (
                '        d = scan(fn, disabled=True)\n',
                '        d = scan(fn, disabled=True)\n        if d["this"] and d["at"] == s["end_at"]:\n'
                '            d = {"this": any(r[0] > s["end_at"] and "ECX" in r[5] for r in fn["run"]), "at": -1}\n'),
            "m3 every read refused after a partial use": ('if d["this"] and d["at"] != s["end_at"]:', 'if False:'),
            "read address not compared": (' or (s["this"] and rt[1] != s["at"])', ''),
            # batch B-2a (r30), Fable's mutants of the CASE TABLE r30 (the flag / count mutants are in "membership")
            "r30 bswap / shld / shrd removed from the destination list": (
                '"RCR", "BSWAP", "BTS", "BTR", "BTC", "SHLD", "SHRD", "CMPXCHG"}', '"RCR", "BTS", "BTR", "BTC", "CMPXCHG"}'),
            # cmpxchg with ecx as source and one-operand imul are rejected by the p-code guard as well (ecx not written),
            # so each mutant removes the guard too, as for bt above
            "r30 cmpxchg admitted with ecx as source (guard removed)": (
                '    if not (ECX in i["in"] and ECX in i["out"]): return False\n    if bm in RMW_EITHER: return ECX in ops\n',
                '    if bm in RMW_EITHER or bm == "CMPXCHG": return ECX in ops\n'),
            "r30 one-operand imul admitted (guard removed)": (
                '    if not (ECX in i["in"] and ECX in i["out"]): return False\n    if bm in RMW_EITHER: return ECX in ops\n'
                '    if bm == "IMUL": return len(ops) == 2 and ops[0] == ECX',
                '    if bm in RMW_EITHER: return ECX in ops\n    if bm == "IMUL": return len(ops) >= 1 and ops[0] == ECX'),
            "r30 16-bit shld form admitted (not fail-closed)": (
                'elif not disabled and toks & set(PART):', 'elif not disabled and toks & set(PART) and bm != "SHLD":'),
            "r30 bswap among the original examples": ('"SAL", "ROL", "ROR", "RCL", "RCR", "XCHG", "XADD",', '"SAL", "ROL", "ROR", "RCL", "RCR", "XCHG", "XADD", "BSWAP",'),
        }},
    "negthis": {
        "target": "r137_negthis.py", "fixture_check": "negthis_fixture_check.py", "offline": "r137_negthis_test.py",
        "copy": ["r137_d10.py", "r137_d10_dump.py", "r137_negthis_dump.py", "negthis_fixture_expected.json"],
        "mutants": {
            "r25 off": ('init = {r: frozenset({OTHER}) for r in GPR}', 'init = {r: frozenset() for r in GPR}'),
            "lea c ignored": ('S[ops[0]] = _shift(S[pm[0]], pm[2]); return S', 'S[ops[0]] = _shift(S[pm[0]], 0); return S'),
            "indirect jmp falls through": ('out = []                                                     # indirect jump', 'out = [nxt]                                                     # indirect jump'),
            "hint as real": ('kind = "hint" if _hint(i) else (', 'kind = ('),
            "seg ignored": ('("seg" if set(pre) & SEG_PREFIX else "real")', '"real"'),
            "s312 off": ('if _s312(at[a], at): raise', 'if False: raise'),
            "reached ignored": ('at, IN = analyse(fn, reached, pr)', 'at, IN = analyse(fn, None, pr)'),
            "MANY as zero": ('adj = any(v[0] == MANY or v[0] != 0 for v in el)', 'adj = any(v[0] != MANY and v[0] != 0 for v in el)'),
            "index ignored": ('or index is not None or disp', 'or disp'),
            "fact exclusion off": ('if a in neg_only: continue', 'pass'),
            "partial no clobber": ('for r in {PARENT[x] for x in i["out"] if x in PARENT}:', 'for r in {x for x in i["out"] if x in GPR}:'),
            "xchg one way": ('S[ops[1]] = _shift(a, 0); return S', 'return S'),
            "copy flag kept": ('        else: out.add((s32(v[0] + c), v[1], False))', '        else: out.add((s32(v[0] + c), v[1], v[2]))'),
            "this check off": ('or not r["signature"]["this_at_entry"]: return res', ': return res'),
            # batch A-2 (ruling Q-A1 / r29), Fable's mutants
            "r29 sign test inverted": ('if t < 0: res["r29"]["excluded_3b"]', 'if t >= 0: res["r29"]["excluded_3b"]'),
            "r29 stated-offset check removed": ('            if t not in stated[a]:\n', '            if False:\n'),
            "r29 call flag counted": ('            offs = {v[0] for v in vals if _tup(v)}', '            offs = {v for v in vals if _tup(v)}'),
            "r29 (2) after (3)": ('            if a in neg_only: continue                                   # r29 (2), before (3)\n', ''),
            "S1 list off": ('if k == "seg": res["seg_excluded"].append({"a": a, "m": at[a]["m"], "base": b, "disp": d}); continue', 'if k == "seg": continue'),
            "S2 mark off": ('**({"mixed": True} if a in mixed else {})', '**{}'),
            # batch B-2b (r31 / r32 / P2), Fable's mutants of the CASE TABLE r31 / r32 / P2
            "B2b call clobbers nothing (old r26)": ('    if r in CALL_CLOBBERS: return frozenset(CLOB if _tup(v) else v for v in vs)\n', ''),
            "B2b clobber state lost at mov": ('S[ops[0]] = _shift(S[ops[1]], 0); return S',
                                              'S[ops[0]] = frozenset(OTHER if v == CLOB else v for v in _shift(S[ops[1]], 0)); return S'),
            "B2b clobber state lost at xchg": ('S[ops[0]] = _shift(b, 0); S[ops[1]] = _shift(a, 0); return S',
                                               'S[ops[0]] = frozenset(OTHER if v == CLOB else v for v in _shift(b, 0)); '
                                               'S[ops[1]] = frozenset(OTHER if v == CLOB else v for v in _shift(a, 0)); return S'),
            "B2b clobber state lost at add / lea": [
                ('S[ops[0]] = _shift(S[pm[0]], pm[2]); return S',
                 'S[ops[0]] = frozenset(OTHER if v == CLOB else v for v in _shift(S[pm[0]], pm[2])); return S'),
                ('c = int(i["ops"][1], 16); S[ops[0]] = _shift(S[ops[0]], c if bm == "ADD" else -c); return S',
                 'c = int(i["ops"][1], 16); S[ops[0]] = frozenset(OTHER if v == CLOB else v for v in _shift(S[ops[0]], c if bm == "ADD" else -c)); return S')],
            "B2b clobbered value with a later adjustment counts as adjusted": (
                '        if not _tup(v): out.add(v)\n', '        if v == CLOB and c: out.add((c, True, False))\n        elif not _tup(v): out.add(v)\n'),
            "B2b pre-call offset survives the clobber as adjusted": (
                'return frozenset(CLOB if _tup(v) else v for v in vs)',
                'return frozenset(x for v in vs for x in (((CLOB,) + (((v[0], True, True),) if v[0] != 0 else ())) if _tup(v) else (v,)))'),
            "B2b ebp clobbered by a call": ('CALL_CLOBBERS = ("EAX", "EDX", "ESP")', 'CALL_CLOBBERS = ("EAX", "EDX", "ESP", "EBP")'),
            "B2b esp kept across a call": ('CALL_CLOBBERS = ("EAX", "EDX", "ESP")', 'CALL_CLOBBERS = ("EAX", "EDX")'),
            "B2b ebx / esi / edi clobbered by a call": ('CALL_CLOBBERS = ("EAX", "EDX", "ESP")', 'CALL_CLOBBERS = ("EAX", "EDX", "ESP", "EBX", "ESI", "EDI")'),
            "B2b ecx clobbered by a call": ('CALL_CLOBBERS = ("EAX", "EDX", "ESP")', 'CALL_CLOBBERS = ("EAX", "EDX", "ESP", "ECX")'),
            "B2b clobber state survives an independent write": ('        S[r] = frozenset({OTHER})\n',
                                                                 '        S[r] = frozenset({OTHER} | ({CLOB} if CLOB in S[r] else set()))\n'),
            "B2b call_on_path reset by a copy": ('        else: out.add((s32(v[0] + c), v[1], False))', '        else: out.add((s32(v[0] + c), False, False))'),
            # alone, dropping CLOB from the stop condition is equivalent (no offset is left, so len(offs) != 1 stops);
            # the mutant also lets CLOB count as offset 0, so the mixed-fact computation runs and must be stopped
            "B2b call-clobbered base at a mixed-fact address does not stop": [
                ('            offs = {v[0] for v in vals if _tup(v)}', '            offs = {v[0] for v in vals if _tup(v)} | ({0} if CLOB in vals else set())'),
                ('if OTHER in vals or CLOB in vals or MANY in offs or len(offs) != 1:      # a call-clobbered', 'if OTHER in vals or MANY in offs or len(offs) != 1:      # a call-clobbered')],
            # batch B-3 (r33 / P1), Fable's mutants of the CASE TABLE r33 (the P1 mark mutant is in "membership",
            # the raw-displacement test of the record strata in "strata"; here the script-side counterpart: t = raw disp)
            "B3 raw displacement used as t": ('        t = s32(next(iter(offs)) + d)\n        if t not in stated[a]:\n            raise StopList(fn["e"], a, f"(r33)',
                                              '        t = d\n        if t not in stated[a]:\n            raise StopList(fn["e"], a, f"(r33)'),
            "B3 mixed-fact stop replaced by omitting the access": (
                'raise StopList(fn["e"], a, "(r33) mixed-fact access: no single constant entry-ecx offset on every path")', 'continue'),
            "B3 only-negative fact run through the computation": (
                '    if not (neg_only or mixed): return res\n    if not r["signature"]',
                '    if not (neg_only or mixed): return res\n    mixed, neg_only = mixed | neg_only, set()\n    if not r["signature"]'),
            "B3 no-negative fact gives membership by its base": ('    for a in sorted(neg_only):\n', '    for a in sorted(neg_only | (set(stated) - mixed)):\n'),
            "B3 sign test of t inverted": ('if t < 0: res[kind(b)].append(a)', 'if t >= 0: res[kind(b)].append(a)'),
            "B3 stated-offset check removed": ('        if t not in stated[a]:\n            raise StopList(fn["e"], a, f"(r33)',
                                               '        if False:\n            raise StopList(fn["e"], a, f"(r33)'),
            "B3 mixed fact tested before the only-negative fact": ('return neg_only, mixed - neg_only, stated', 'return neg_only - mixed, mixed, stated'),
            "B3 base choice inverted": ('kind = lambda b: "direct" if b == "ECX" else "copied_register"', 'kind = lambda b: "copied_register" if b == "ECX" else "direct"'),
            # batch B-4 (r34), Fable's mutants of the CASE TABLE r34
            "B4 pruning on the tool's status alone": (
                '        if vw is None: raise StopList(e, a, f"(r34 / r38) no verifier status for the direct callee {t:#x}")\n'
                '        if tw != vw: raise StopList(e, a, f"(r34 / r38) callee {t:#x}: tool {tw} / verifier {vw}")\n', ''),
            "B4 pruning on the verifier's status alone": [
                ('        if vw is None: raise StopList(e, a, f"(r34 / r38) no verifier status for the direct callee {t:#x}")\n'
                 '        if tw != vw: raise StopList(e, a, f"(r34 / r38) callee {t:#x}: tool {tw} / verifier {vw}")\n', ''),
                ('if tw == PNNR: self.edges.add((a, t)); return True', 'if vw == PNNR: self.edges.add((a, t)); return True')],
            "B4 never pruning": ('if tw == PNNR: self.edges.add((a, t)); return True', 'if False: self.edges.add((a, t)); return True'),
            "B4 disagreement treated as no pruning": ('if tw != vw: raise StopList(e, a, f"(r34 / r38) callee {t:#x}: tool {tw} / verifier {vw}")',
                                                      'if tw != vw: return False'),
            "B4 indirect call pruned": ('out = [] if direct and pr.prune(e, a, i["fl"][0]) else [nxt]',
                                        'out = [] if not direct or pr.prune(e, a, i["fl"][0]) else [nxt]'),
            "B4 missing verifier status treated as agreement": (
                'if vw is None: raise StopList(e, a, f"(r34 / r38) no verifier status for the direct callee {t:#x}")', 'if vw is None: vw = tw'),
            "B4 MAY_RETURN against UNKNOWN not a disagreement": (
                'if tw != vw: raise StopList', 'if tw != vw and {tw, vw} != {"MAY_RETURN", "UNKNOWN"}: raise StopList'),
            "B4 pruned edge not listed": ('if tw == PNNR: self.edges.add((a, t)); return True', 'if tw == PNNR: return True'),
            "B4 unrestricted graph left unpruned": (
                'at_u, IN_u = analyse(fn, None, pr)', 'at_u, IN_u = analyse(fn, None, type("NoPrune", (), {"prune": lambda self, e, a, t: False})())'),
            # pre-freeze ruling r51 / r52 and follow-up r56, Fable's mutants of the CASE TABLES r51 / r52
            "r51 index form lets the base choose": (
                '        if pm and pm[1] is not None:\n            raise StopList(fn["e"], i["a"], "(r51 / r56) form index', '        if False:\n            raise StopList(fn["e"], i["a"], "(r51 / r56) form index'),
            "r51 segment override lets the base choose": (
                '    if set(pre) & SEG_PREFIX or any(":" in op for op in i["ops"] if "[" in op):', '    if False:'),
            "r51 redundant ds not taken as an override": (
                '    if set(pre) & SEG_PREFIX or any(":" in op for op in i["ops"] if "[" in op):',
                # Ghidra also writes the segment into the operand text (DS:[...]), so the mutant drops ds from both checks
                '    if set(pre) & (SEG_PREFIX - {0x3E}) or any(":" in op and not op.upper().split("[")[0].strip().endswith("DS:") for op in i["ops"] if "[" in op):'),
            "r51 stops become silent exclusion (only-negative fact)": (
                '    for a in sorted(neg_only):\n        b, _ = base_at(a); res[kind(b)].append(a)',
                '    for a in sorted(neg_only):\n        try: b, _ = base_at(a)\n        except StopList: continue\n        res[kind(b)].append(a)'),
            "r56 stops become silent exclusion (mixed fact)": (
                '    for a in sorted(mixed):\n        b, d = base_at(a)', '    for a in sorted(mixed):\n        try: b, d = base_at(a)\n        except StopList: continue'),
            "r51 stop only when every fact access is non-plain (T10)": (
                '    for a in sorted(neg_only):\n        b, _ = base_at(a); res[kind(b)].append(a)',
                '    bad = []\n    for a in sorted(neg_only):\n        try: b, _ = base_at(a); res[kind(b)].append(a)\n        except StopList as s: bad.append(s)\n'
                '    if bad and not (res["direct"] or res["copied_register"]): raise bad[0]'),
            # pre-freeze ruling B-r39 and follow-up r54 / r55, Fable's mutants
            "r39 unproven not added (the rule before)": ('        unp = (not adj and not clob) or any(v[1] for v in el)', '        unp = not adj and not clob'),
            "r39 unproven added and adjusted dropped": ('zip(STRATA, (adj, clob, unp))', 'zip(STRATA, (adj and not unp, clob, unp))'),
            "r39 clobbered dropped when unproven is added": ('zip(STRATA, (adj, clob, unp))', 'zip(STRATA, (adj, clob and not unp, unp))'),
            "r39 a call-crossed eax element counted as surviving": ('CALL_CLOBBERS = ("EAX", "EDX", "ESP")', 'CALL_CLOBBERS = ("EDX", "ESP")'),
            "r39 unproven keyed to call since the last copy": ('        unp = (not adj and not clob) or any(v[1] for v in el)', '        unp = (not adj and not clob) or any(v[2] for v in el)'),
            "r39 unproven added to every adjusted candidate": ('        unp = (not adj and not clob) or any(v[1] for v in el)', '        unp = (not adj and not clob) or adj'),
            "r39 unproven only when the net offset is zero": ('        unp = (not adj and not clob) or any(v[1] for v in el)', '        unp = (not adj and not clob) or any(v[1] and v[0] == 0 for v in el)'),
            "r54 (ii) only for a nonzero offset": ('        unp = (not adj and not clob) or any(v[1] for v in el)', '        unp = (not adj and not clob) or any(v[1] and v[0] != 0 for v in el)'),
            "r54 (ii) for every entry-derived element regardless of on_path": ('        unp = (not adj and not clob) or any(v[1] for v in el)', '        unp = (not adj and not clob) or bool(el)'),
            "r55 net zero counted as adjusted": ('adj = any(v[0] == MANY or v[0] != 0 for v in el)', 'adj = any(v[0] == MANY or v[0] != 0 or v[1] for v in el)'),
            "B3 negative fact without this at entry not stopped": (
                '        raise StopList(fn["e"], None, "(stated (f)) negative this fact in a record without this at entry")', '        return res'),
        }},
    "membership": {
        "target": "r137_validation.py", "fixture_check": None, "offline": "r137_membership_test.py", "copy": "ALL_PY",
        "mutants": {
            "Q7 difference not a stop": ('        if diff is not None:\n            stop(f, "r137_d10 (Q7', '        if False:\n            stop(f, "r137_d10 (Q7'),
            "missing D10 function skipped": ('stop(f, "r137_d10_dump", "function missing from the D10 dump"); continue', 'continue'),
            "missing negthis function skipped": ('stop(f, "r137_negthis_dump", "this-at-entry record missing from the negative-this dump"); continue', 'continue'),
            "negthis StopList swallowed": ('stop(f, "r137_negthis (StopList)", _args(s)); continue', 'res = None'),
            "stopped record keeps strata": ('        res = sub = None\n        if r["signature"]["this_at_entry"]:', '        for n in names: members[n].add(f)\n        res = sub = None\n        if r["signature"]["this_at_entry"]:'),
            "function list not compared": ('if tr.get("function_list_sha256") != flsha:', 'if False:'),
            "exe not compared": ('if tr.get("exe_sha256") != S.LOCKED_SHA256:', 'if False:'),
            "rmw literal into strata": ('if n == "_rmw_literal": extra["d10_rmw_literal"].append(f)', 'if False: pass'),
            "Q-A1 mark only for candidate_3c": ('r29.get("excluded_3b") or r29.get("candidate_3c") or', 'r29.get("candidate_3c") or'),
            # batch B-2a (r30), Fable's mutants of the CASE TABLE r30
            "r30 flag always set (record)": ('for f in chosen if fms.get(f) and fms[f]["outside_examples"])', 'for f in chosen if True)'),
            "r30 flag never set (record)": ('for f in chosen if fms.get(f) and fms[f]["outside_examples"])', 'for f in chosen if False)'),
            "r30 flag always set (sheet)": ('if not fm or not fm["outside_examples"]: return ""', 'if not fm: return ""'),
            "r30 flag never set (sheet)": ('if not fm or not fm["outside_examples"]: return ""', 'return ""'),
            "r30 a form count dropped": ('forms = [extra.get("rmw_forms", {}).get(f) for f in pool]', 'forms = [extra.get("rmw_forms", {}).get(f) for f in pool[1:]]'),
            "r30 form keyed by mnemonic only": ('return f"{fm[\'mnemonic\']}/ecx@{fm[\'ecx_position\']}/{fm[\'operands\']}ops"', 'return fm["mnemonic"]'),
            "r30 member without a form counted silently": ('if any(fm is None for fm in forms): raise ValueError', 'forms = [x for x in forms if x]\n    if False: raise ValueError'),
            "r30 form not recorded": ('if "this_by_rmw_ecx" in dn: extra["rmw_forms"][f] = D10.qualifying_form(fd)', 'pass'),
            # batch B-2b (P2), Fable's mutant "base or call data missing from the draw record", in its three forms
            "P2 base missing from the draw record": ('rows = [{"a": f"{c[\'a\']:#x}", "base": c["base"], ', 'rows = [{"a": f"{c[\'a\']:#x}", '),
            "P2 call data missing from the draw record": ('"call_on_path": c["call_on_path"], "call_since_copy": c["call_since_copy"]}\n                for c in ng',
                                                          '}\n                for c in ng'),
            "P2 entries for clobbered / adjusted-only records": ('for c in ng.get("candidates", []) if UNPROVEN in c["reasons"]]', 'for c in ng.get("candidates", [])]'),
            # batch B-3 (r33 / P1 / S17 / S18)
            "B3 P1 mark not set for a sub-stratum decision": (' or (ng or {}).get("sub_decided"))', ')'),
            "B3 S18 list empty": ('        if d: out[f"{f:#x}"] = d', '        pass'),
            "B3 S17 stop off in membership": ('stop(f, "r137_negthis (stated (f))", "negative this fact in a record without this at entry"); continue', 'pass'),
            "B3 sub-strata not added to members": ('if sub["direct"]: members["negative_this_displacement:direct"].add(f)', 'pass'),
            "r39 P2 leaves out a member that is also adjusted (V6)": ('for c in ng.get("candidates", []) if UNPROVEN in c["reasons"]]', 'for c in ng.get("candidates", []) if c["reasons"] == [UNPROVEN]]'),
            "r51 the stop list lacks form, address and fact (T13)": ('stop(f, "r137_negthis (StopList)", _args(s)); continue', 'stop(f, "r137_negthis (StopList)", ""); continue'),
            "P2 sheet line without the flags": ('f"P2: base {c[\'base\']}, call on the path {yn(c[\'call_on_path\'])}, call since the last copy {yn(c[\'call_since_copy\'])}")',
                                                'f"P2: base {c[\'base\']}")'),
        }},
    # batch A-3 (ruling B-H4, P3): the hand-assembled catch order fixture; the check is catch_fixture_check.py
    "catch_tool": {
        "target": "desc_flow.py", "fixture_check": "catch_fixture_check.py", "offline": None, "copy": "ALL_PY",
        "fixture_args": ["--expected", os.path.join(GH, "catch_order_fixture_expected.json")],
        "mutants": {
            # EQUIVALENT by construction: the tool walks the handlers in ascending address order (catch_continuations,
            # `for h in sorted(handlers)`), so its records reach the sort already in handler order
            "EQUIV: handler_address dropped from the tool's sort key": (
                'EE_FIELDS = {"CATCH_CONTINUATION": ("address", "entry_kind", "handler_address")}',
                'EE_FIELDS = {"CATCH_CONTINUATION": ("address", "entry_kind")}'),
            "handler_address dropped + handlers walked descending": [
                ('EE_FIELDS = {"CATCH_CONTINUATION": ("address", "entry_kind", "handler_address")}',
                 'EE_FIELDS = {"CATCH_CONTINUATION": ("address", "entry_kind")}'),
                ('    for h in sorted(handlers):', '    for h in sorted(handlers, reverse=True):')],
            "sorted by handler_address first (tool)": (
                'EE_FIELDS = {"CATCH_CONTINUATION": ("address", "entry_kind", "handler_address")}',
                'EE_FIELDS = {"CATCH_CONTINUATION": ("handler_address", "address", "entry_kind")}'),
        }},
    "catch_verifier": {
        "target": "r137_verify.py", "fixture_check": "catch_fixture_check.py", "offline": None, "copy": "ALL_PY",
        "fixture_args": ["--expected", os.path.join(GH, "catch_order_fixture_expected.json")],
        "mutants": {
            "handler_address dropped from the verifier's sort key": (
                'EE_CATCH_ORDER = ["address", "entry_kind", "handler_address"]', 'EE_CATCH_ORDER = ["address", "entry_kind"]'),
            "sorted by handler_address first (verifier)": (
                'EE_CATCH_ORDER = ["address", "entry_kind", "handler_address"]',
                'EE_CATCH_ORDER = ["handler_address", "address", "entry_kind"]'),
        }},
    # batch B-5 (r35, O1): the tool's bounded alignment only from an entry-rooted position; Fable's three mutants
    "o1": {
        "target": "desc_flow.py", "fixture_check": None, "offline": "o1_test.py", "copy": "ALL_PY", "test_support": ["vfake.py"],
        "mutants": {
            "O1 fix reverted (a child epoch whenever a position exists)": (
                'elif exact and st.pos is not None and self.E.interval(*st.pos)[0] == "E":', 'elif exact and st.pos is not None:'),
            "O1 fix too wide (a child-epoch position treated as unknown)": (
                'elif exact and st.pos is not None and self.E.interval(*st.pos)[0] == "E":', 'elif exact and st.pos is not None and st.pos[0] == "E":'),
            "O1 every and esp an unknown change": (
                'elif exact and st.pos is not None and self.E.interval(*st.pos)[0] == "E":', 'elif False:'),
        }},
    # batch B-3 (r33): the record strata keep the parent only
    "strata": {
        "target": "r137_strata.py", "fixture_check": None, "offline": "r137_strata_test.py", "copy": "ALL_PY",
        "mutants": {
            "B3 raw-displacement test restored (record strata)": (
                '    if _neg_this_offsets(r): out.add("negative_this_displacement")\n',
                '    neg = _neg_this_offsets(r)\n    if neg:\n        out.add("negative_this_displacement")\n'
                '        at = {i.a: i for i in ins}\n        for x in r.get("facts", []):\n'
                '            if x["kind"] != "this_fields": continue\n            for ad in x["addresses"]:\n'
                '                i = at.get(int(ad, 16))\n                if i is None or i.mn == "lea": continue\n'
                '                for o in i.ops:\n'
                '                    if o[0] == "m" and o[1][1] is None and o[1][3] is None and o[1][2] in neg and o[1][0]:\n'
                '                        out.add("negative_this_displacement:direct" if o[1][0] == "ecx" else "negative_this_displacement:copied_register")\n'),
            "B3 parent lost": ('    if _neg_this_offsets(r): out.add("negative_this_displacement")\n', ''),
        }},
    "select": {
        "target": "r137_validation.py", "fixture_check": None, "offline": "r137_select3_test.py", "copy": "ALL_PY",
        "mutants": {
            "r9 off (earlier counts)": ("among = [f for f in first if f in sp]", "among = [f for f in drawn if f in sp]"),
            "added twice": ("                if f in drawn: continue\n", "                if f in first: continue\n"),
            "r8 off (sub awf inherits)": ('"awf": False,\n                                   "counted"', '"awf": awf,\n                                   "counted"'),
            "r8 off (sub disposition)": ('"drawn_for_earlier_sub_strata": len(earlier), "disposition_required": True}', '"drawn_for_earlier_sub_strata": len(earlier), "disposition_required": not awf}'),
            "replacement": ("        drawn = set(first)\n", "        drawn = set(first)\n        first = first[:-1] if subs and len(first) == N else first\n"),
            "subset check off": ("if not sp <= pool: raise", "if False: raise"),
            "undeclared check off": ('if bad: raise ValueError(f"undeclared', 'if False: raise ValueError(f"undeclared'),
            "sub ranked under parent": ("for f in order(sp, sub):", "for f in order(sp, name):"),
            "awf disposition": ('"disposition_required": not awf})', '"disposition_required": True})'),
            # SEL1 (HISTORY.md line 970 (vi), step (2c)): the first is Fable's ("the entries written from the
            # sub-stratum's pool, not from the first N"); the other two are opus-derived
            "SEL1 entries from the sub-stratum's pool": ('"members_among_selected_entries": [ent(f, name) for f in among],',
                                                         '"members_among_selected_entries": [ent(f, name) for f in order(sp, sub)[:len(among)]],'),
            "SEL1 entries ranked under the sub-stratum": ('"members_among_selected_entries": [ent(f, name) for f in among],',
                                                          '"members_among_selected_entries": [ent(f, sub) for f in among],'),
            "SEL1 entries include the added": ('"members_among_selected_entries": [ent(f, name) for f in among],',
                                               '"members_among_selected_entries": [ent(f, name) for f in among + added],'),
        }},
}


def stage(cfg, src_text):
    d = tempfile.mkdtemp(prefix="mutants_"); os.makedirs(os.path.join(d, "tests"))
    files = [f for f in os.listdir(GH) if f.endswith(".py")] if cfg["copy"] == "ALL_PY" else cfg["copy"]
    for f in files:
        if f != cfg["target"]: shutil.copy(os.path.join(GH, f), d)
    if cfg["fixture_check"]: shutil.copy(os.path.join(GH, cfg["fixture_check"]), d)
    if cfg["offline"]: shutil.copy(os.path.join(GH, "tests", cfg["offline"]), os.path.join(d, "tests"))
    for f in cfg.get("test_support", []):          # helper modules of the offline suite (B-5: vfake.py for o1_test.py)
        shutil.copy(os.path.join(GH, "tests", f), os.path.join(d, "tests"))
    open(os.path.join(d, cfg["target"]), "w", encoding="utf-8", newline="").write(src_text)
    return d


def run(cfg, d, work):
    fails, rc = [], 0
    cmds = [[PY, "-I", os.path.join(d, "tests", cfg["offline"])]] if cfg["offline"] else []
    if cfg["fixture_check"]:
        cmds.insert(0, [PY, "-I", os.path.join(d, cfg["fixture_check"]), "--work", work, "--no-ledger"] + cfg.get("fixture_args", []))
    for c in cmds:
        r = subprocess.run(c, capture_output=True, text=True, timeout=1800)
        rc |= r.returncode
        fails += [l[:120] for l in r.stdout.splitlines() if l.startswith("FAIL")]
        if r.returncode and not any(l.startswith("FAIL") for l in r.stdout.splitlines()):
            fails.append("exit %d: %s" % (r.returncode, (r.stderr.strip().splitlines() or [""])[-1][:160]))
    return rc, fails


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--suite", required=True, choices=sorted(SUITES)); ap.add_argument("--work")
    a = ap.parse_args(); cfg = SUITES[a.suite]
    if cfg["fixture_check"] and not a.work: raise SystemExit("[STOP] --work (the built fixture folder) is required")
    tp = os.path.join(GH, cfg["target"]); src = open(tp, encoding="utf-8", newline="").read()
    pairs = lambda m: m if isinstance(m, list) else [m]                 # a mutant: one (old, new) or a list of them

    def mutate(m):
        t = src
        for old, new in pairs(m): t = t.replace(old, new)
        return t
    for name, m in cfg["mutants"].items():
        for old, new in pairs(m):
            if src.count(old) != 1: raise SystemExit(f"[STOP] mutant {name!r}: replacement text occurs {src.count(old)} times")
    dump = None
    if a.work:
        man = json.load(open(os.path.join(a.work, "manifest.json")))
        dump = man.get("dump_sha256") or sha(os.path.join(a.work, man["verifier_dump"]))      # catch fixtures: the verifier dump
    d = stage(cfg, src); rc, fails = run(cfg, d, a.work); shutil.rmtree(d, ignore_errors=True)
    if rc: raise SystemExit(f"[STOP] baseline (unmutated copy) fails: {fails}")
    rows = []
    for name, m in cfg["mutants"].items():
        d = stage(cfg, mutate(m)); rc, fails = run(cfg, d, a.work); shutil.rmtree(d, ignore_errors=True)
        eq = name.startswith("EQUIV:")
        rows.append({"mutant": name, "caught": bool(rc), "failing": fails[:12], **({"equivalent": True} if eq else {})})
        tag = ("SURVIVED (equivalent, expected)" if eq and not rc else "CAUGHT (marked equivalent!)" if eq else
               "CAUGHT  " if rc else "SURVIVED")
        print(f"{tag} {name}" + (f"  [{len(fails)} failing lines]" if rc else ""), flush=True)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    equiv = [r for r in rows if r.get("equivalent")]
    if any(r["caught"] for r in equiv): raise SystemExit("[STOP] a mutant marked equivalent was caught: the mark is wrong")
    rows_eq, rows = equiv, [r for r in rows if not r.get("equivalent")]
    caught = sum(r["caught"] for r in rows)
    res = {"utc": stamp, "suite": a.suite, "target": cfg["target"], "target_sha256": sha(tp),
           "runner_sha256": sha(os.path.abspath(__file__)), "fixture_check": cfg["fixture_check"],
           "fixture_check_sha256": sha(os.path.join(GH, cfg["fixture_check"])) if cfg["fixture_check"] else None,
           "offline": cfg["offline"], "offline_sha256": sha(os.path.join(GH, "tests", cfg["offline"])) if cfg["offline"] else None,
           "work": a.work, "dump_sha256": dump, "baseline_pass": True, "mutants": len(rows), "caught": caught, "rows": rows,
           "equivalent_mutants_survived": rows_eq}
    out = os.path.join(LEDGER, f"mutants_{a.suite}_{stamp}.json"); json.dump(res, open(out, "w", encoding="utf-8"), indent=1)
    print(f"{caught}/{len(rows)} mutants caught; ledger {out}")
    sys.exit(0 if caught == len(rows) else 1)


if __name__ == "__main__":
    main()
