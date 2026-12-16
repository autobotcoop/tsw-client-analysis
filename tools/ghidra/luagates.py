"""SOP-REV-001 Rev 1.11 'Lua-binding evidence' (decided by the user on 2026-11-10): anchors and Phase 7 gates for game
functions that the game registers with Lua. Read-only; shared by plan_lua_names.py and commit_lua_names.py.

A registering function pushes the Lua name as a literal (lua_pushstring / lua_pushlstring), pushes the C function with
lua_pushcclosure and stores it with lua_rawset (or names it with a following lua_setfield). Funcom's documentation
records sit next to each registration (observed 2026-11-10 in all 47 registering functions; addresses are fixed):
  TABLE_REC  0x8637D0  (..., description, table)            once per table, before its functions
  FUNC_REC   0x863990  (help text, Lua name, table)          after each function's registration
  PARAM_REC  0x863B40  (flags, description, type, name)      the function's documented parameters
  RET_REC    0x863CA0  (description, type, name)             the function's documented return values
Anchors:  Identity = Lua name at its one pushcclosure site + the table; Source = FUNC_REC (name and table equal to the
registration's) and the nearest preceding TABLE_REC (same table); Mechanical = exactly one base relocation pointing at
the function, which is the push at its registration site, and no direct call or jump to it.
Gates: 1 Lua C-function shape (EBP frame, no stack access above [ebp+8], every return a plain ret); 2 the same table in
all three records and no RTTI vtable binding; 3, 4 NOT_APPLICABLE; 5 (table, name) registered at one site, the function
registered once. Code review: a reviews.tsv row for the function whose decompiled-file hash is current and whose notes
state a Lua C function without a CONTRADICTION.
"""
import os, re, json, struct, hashlib, collections
import sop_gates as S

TABLE_REC, FUNC_REC, PARAM_REC, RET_REC = 0x8637D0, 0x863990, 0x863B40, 0x863CA0
GLOBALS = 0xffffd8ee                                   # LUA_GLOBALSINDEX (-10002)
LUA_API = ("_lua_pushstring", "_lua_pushlstring", "_lua_pushcclosure", "_lua_setfield", "_lua_rawset", "_lua_settable")
INPUTS = {"libmatch_candidates.tsv": S.P("tools", "ghidra", "libmatch_candidates.tsv"),
          "reviews.tsv": S.REVIEWS_TSV,
          "luagates.py": S.P("tools", "ghidra", "luagates.py")}


def input_hashes():
    return {k: S.sha256_file(v) for k, v in INPUTS.items()}


def lua_api():
    """symbol -> address of the Lua API functions (formal library matches, lua_5.1.4) and the set of all library
    candidate addresses."""
    api, libaddr = {}, set()
    for line in open(INPUTS["libmatch_candidates.tsv"], encoding="utf-8"):
        c = line.rstrip("\n").split("\t")
        if not c[0].startswith("0x") or c[7] != "CANDIDATE_PENDING_GATES": continue
        libaddr.add(int(c[0], 16))
        if c[2] == "lua_5.1.4" and c[1] in LUA_API: api[c[1]] = int(c[0], 16)
    missing = [s for s in LUA_API if s not in api]
    if missing: raise SystemExit(f"[SCHEMA_MISMATCH] Lua API not among the library candidates: {missing}")
    return api, libaddr


def relocations(ctx):
    """target VA -> [VA of each HIGHLOW base relocation whose stored value is that target]."""
    if "_relocs" in ctx: return ctx["_relocs"]
    import pefile
    pe = pefile.PE(S.P("TheSecretWorldDX11.exe"), fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    img, B = ctx["img"], ctx["B"]; out = collections.defaultdict(list)
    for blk in pe.DIRECTORY_ENTRY_BASERELOC:
        for e in blk.entries:
            if e.type == 3: out[struct.unpack_from("<I", img, e.rva)[0]].append(B + e.rva)
    ctx["_relocs"] = out
    return out


def _cstr(ctx, va):
    img, B = ctx["img"], ctx["B"]
    if "_dsec" not in ctx:
        ctx["_dsec"] = [(B + s.VirtualAddress, B + s.VirtualAddress + s.Misc_VirtualSize) for s in ctx["rn"].pe.sections
                        if s.Name.rstrip(b"\0") in (b".rdata", b".data")]
    if not any(a <= va < e for a, e in ctx["_dsec"]): return None
    o = va - B; e = bytes(img[o:o + 512]).find(b"\0")
    s = bytes(img[o:o + e]) if e > 0 else b""
    return s.decode("ascii") if s and all(32 <= c < 127 or c in (9, 10) for c in s) else None


def _calls(ctx, f):
    """[(call address, target or None, [literal strings], [function starts], [other push immediates], push address of
    each function start)] for the calls of function f, arguments taken from the call's argument window."""
    ins = S.instructions(ctx, f); out = []
    for k, i in enumerate(ins):
        if i.mnemonic != "call": continue
        try: t = int(i.op_str, 16)
        except ValueError: t = None
        strs, fns, imms, fpush = [], [], [], []
        for w in S._arg_window(ins, k):
            m = re.search(r"(0x[0-9a-f]+)$", w.op_str)
            if not m or w.mnemonic not in ("push", "mov", "lea"): continue
            v = int(m.group(1), 16); s = _cstr(ctx, v)
            if s is not None: strs.append(s)
            elif v in ctx["body"]: fns.append(v); fpush.append((w.address, w.size))
            elif w.mnemonic == "push": imms.append(v)
        out.append((i.address, t, strs, fns, imms, fpush))
    return out


def publication(ctx, api, rf):
    """How the table filled by registering function rf reaches Lua as a global (found 2026-11-10):
    ("own", name, site, rf)    rf itself stores it: lua_setfield(L, LUA_GLOBALSINDEX, "<name>")
    ("caller", name, site, cf) rf's only caller cf creates the table, calls rf, then stores it into the globals
                               (a call with LUA_GLOBALSINDEX, one literal pushed with lua_pushstring, then lua_settable)
    or None when neither is proven."""
    own = [c for c in _calls(ctx, rf) if c[1] == api["_lua_setfield"] and GLOBALS in c[4] and len(c[2]) == 1]
    if own:
        names = {c[2][0] for c in own}
        return ("own", own[-1][2][0], f"{own[-1][0]:#x}", f"{rf:#x}") if len(names) == 1 else None
    callers = [s for s, k in S.call_index(ctx).get(rf, []) if k == "call"]
    if len(callers) != 1: return None
    cf = S.containing(ctx, callers[0])
    if cf is None: return None
    seq = _calls(ctx, cf)
    k = next((n for n, c in enumerate(seq) if c[0] == callers[0]), None)
    if k is None: return None
    end = next((n for n in range(k + 1, len(seq)) if seq[n][1] == api["_lua_settable"]), None)
    if end is None: return None
    stretch = seq[k + 1:end]
    lits = [c for c in stretch if c[1] in (api["_lua_pushstring"], api["_lua_pushlstring"]) and len(c[2]) == 1]
    if len(lits) != 1 or not any(GLOBALS in c[4] for c in stretch): return None
    if "_regfns" not in ctx:
        ctx["_regfns"] = {S.containing(ctx, s) for s, kk in S.call_index(ctx).get(api["_lua_pushcclosure"], [])}
    if any(c[1] in ctx["_regfns"] and c[1] != rf for c in stretch):
        return None                                   # another registering function inside the stretch: ambiguous
    return ("caller", lits[0][2][0], f"{lits[0][0]:#x}", f"{cf:#x}")


def shape(ctx, f):
    """Gate 1: (ok, detail) for the Lua C-function shape int (lua_State *)."""
    ins = S.instructions(ctx, f)
    if not ins: return False, "no instructions"
    rets = {i.op_str for i in ins if i.mnemonic in ("ret", "retn")}
    frame = len(ins) > 1 and ins[0].mnemonic == "push" and ins[0].op_str == "ebp" and ins[1].mnemonic == "mov" \
        and ins[1].op_str == "ebp, esp"
    if not frame: return False, "no EBP frame (stack access not provable)"
    offs = {int(m.group(1), 16) for i in ins for m in re.finditer(r"\[ebp \+ (0x[0-9a-f]+)\]", i.op_str)}
    if rets != {""}: return False, f"returns {sorted(rets)}"
    if offs - {8}: return False, f"stack access above [ebp+8]: {sorted(hex(x) for x in offs - {8})}"
    return True, "EBP frame; only [ebp+8] read; every return a plain ret"


def review_state(ctx, f, reviews):
    rv = reviews.get(f)
    if rv is None: return False, "no code review"
    cur = S.sha256_file(S.P("decomp_raw", "functions", f"{f:#x}.c"))
    if rv["decomp_sha256"] != cur: return False, "code review stale (decompiled file changed)"
    if not rv["notes"].startswith("Lua C function:"): return False, "code review is not a Lua-binding review"
    if "CONTRADICTION" in rv["notes"]: return False, "code review: behaviour contradicts the help text"
    return True, rv["reviewed"]


def evaluate_all(ctx):
    api, libaddr = lua_api()
    PUSHCC, SETFIELD = api["_lua_pushcclosure"], api["_lua_setfield"]
    PUSHS = {api["_lua_pushstring"], api["_lua_pushlstring"]}
    relocs = relocations(ctx); calls = S.call_index(ctx); reviews = S.read_reviews()
    regfns = sorted({S.containing(ctx, s) for s, k in calls[PUSHCC] if k == "call"} - {None})
    sites = []
    for rf in regfns:
        seq = _calls(ctx, rf)
        idx = [n for n, c in enumerate(seq) if c[1] == PUSHCC]
        for j, n in enumerate(idx):
            addr, _, _, fns, _, fpush = seq[n]
            prev_end = idx[j - 1] if j else -1
            nxt = idx[j + 1] if j + 1 < len(idx) else len(seq)
            r = {"registering_function": f"{rf:#x}", "registration_site": f"{addr:#x}", "function_entry": None,
                 "push_site": None, "lua_name": None, "table": None, "table_record_site": None, "table_description": None,
                 "doc": None, "params": [], "returns": [], "reason": ""}
            if len(fns) == 1:
                r["function_entry"], r["push_site"] = f"{fns[0]:#x}", f"{fpush[0][0]:#x}"
                push_span = (fpush[0][0], fpush[0][0] + fpush[0][1])
            # Lua name: the literal of the push-string call right before (after the previous registration), else the
            # literal of a lua_setfield right after (not into the globals)
            before = [c for c in seq[prev_end + 1:n] if c[1] in (PUSHS | {PUSHCC})]
            if before and before[-1][1] in PUSHS and len(before[-1][2]) == 1: r["lua_name"] = before[-1][2][0]
            else:
                after = next((c for c in seq[n + 1:nxt] if c[1] is not None and c[1] in (SETFIELD, api["_lua_rawset"])), None)
                if after and after[1] == SETFIELD and len(after[2]) == 1 and GLOBALS not in after[4]: r["lua_name"] = after[2][0]
            # the function record with this name between this registration and the next one (records of documented
            # functions that this build does not register may sit in the same stretch); its parameter and return
            # records follow it up to the next function record
            docs = [c for c in seq[n + 1:nxt] if c[1] == FUNC_REC and len(c[2]) == 3]
            mine = [c for c in docs if c[2][1] == r["lua_name"]]
            if len(mine) == 1:
                d = mine[0]; r["doc"] = {"site": f"{d[0]:#x}", "help": d[2][0], "name": d[2][1], "table": d[2][2]}
                nxt_doc = next((c[0] for c in docs if c[0] > d[0]), None)
                own = [c for c in seq[n + 1:nxt] if c[0] > d[0] and (nxt_doc is None or c[0] < nxt_doc)]
                r["params"] = [c[2][-1] for c in own if c[1] == PARAM_REC and c[2]]
                r["returns"] = [c[2][-1] for c in own if c[1] == RET_REC and c[2]]
            elif len(mine) > 1: r["reason"] = f"{len(mine)} function records with this name"
            elif docs: r["reason"] = "function records only for other names"
            trec = [c for c in seq[:n] if c[1] == TABLE_REC and c[2]]
            if trec:
                t = trec[-1]; r["table"] = t[2][-1]; r["table_record_site"] = f"{t[0]:#x}"
                r["table_description"] = t[2][0] if len(t[2]) > 1 else None
            r["_push_span"] = push_span if len(fns) == 1 else None
            sites.append(r)
    # Gate 5 counts over every registration with a name
    pair_n = collections.Counter((r["doc"]["table"] if r["doc"] else r["table"], r["lua_name"]) for r in sites if r["lua_name"])
    fn_n = collections.Counter(r["function_entry"] for r in sites if r["function_entry"])
    recs = []
    for r in sites:
        status, reason = "CANDIDATE_PENDING_GATES", ""
        fe = int(r["function_entry"], 16) if r["function_entry"] else None
        g = {}
        def fail(msg):
            nonlocal status, reason
            if status == "CANDIDATE_PENDING_GATES": status, reason = "[UNRESOLVED]", msg
        if fe is None: fail("function pointer not resolved at the registration")
        elif fe in libaddr: fail("library function (named by its library match)")
        if r["lua_name"] is None: fail("no literal Lua name at the registration")
        if r["doc"] is None: fail(r["reason"] or "no function record")
        elif r["doc"]["name"] != r["lua_name"]: fail("function record names another function")
        if r["table"] is None: fail("no table record (table only in the function record)")
        elif r["doc"] and r["doc"]["table"] != r["table"]: fail("function record and table record name different tables")
        if fe is not None and status == "CANDIDATE_PENDING_GATES":
            refs = relocs.get(fe, []); direct = calls.get(fe, [])
            span = r["_push_span"]
            mech = len(refs) == 1 and span[0] < refs[0] < span[1] and not direct      # the immediate inside the push
            if not mech: fail(f"relocated references {len(refs)}, direct calls/jumps {len(direct)} (expected only the registration push)")
            ok1, d1 = shape(ctx, fe); g["1_arity"] = {"result": "PASS" if ok1 else "FAIL", "detail": d1}
            if not ok1: fail(f"[ARITY_MISMATCH] {d1}")
            bound = bool(ctx["rn"].vt_slots.get(fe))
            g["2_namespace"] = {"result": "FAIL" if bound else "PASS",
                                "detail": "bound in an RTTI vtable" if bound else "registration, function record and table record name the same table"}
            if bound: fail("[NAMESPACE_CONFLICT] bound in an RTTI vtable")
            g["3_byte_sum"] = {"result": "NOT_APPLICABLE", "detail": "no payload"}
            g["4_vtable_bounds"] = {"result": "NOT_APPLICABLE", "detail": "not vtable-bound"}
            dup = pair_n[(r["table"], r["lua_name"])] > 1 or fn_n[r["function_entry"]] > 1
            g["5_uniqueness"] = {"result": "FAIL" if dup else "PASS",
                                 "detail": f"(table, name) registrations {pair_n[(r['table'], r['lua_name'])]}, registrations of the function {fn_n[r['function_entry']]}"}
            if dup: fail("[COLLISION_ALERT] (table, name) or function registered more than once")
            pub = publication(ctx, api, int(r["registering_function"], 16))
            r["lua_global"] = {"how": pub[0], "name": pub[1], "site": pub[2], "by": pub[3]} if pub else None
            okr, dr = review_state(ctx, fe, reviews)
            if not okr: fail(dr)
            r["review"] = dr if okr else None
        r.update(status=status, reason=reason, gate_preview=g,
                 proposed_name=f"LuaApi::{r['table']}::{r['lua_name']}" if status == "CANDIDATE_PENDING_GATES" else None,
                 relocated_references=len(relocs.get(fe, [])) if fe is not None else None)
        r["review"] = r.get("review") if status == "CANDIDATE_PENDING_GATES" else None
        r.setdefault("lua_global", None)
        r.pop("_push_span", None)
        recs.append(r)
    # SOP Rev 1.35 fold ground 1 on every candidate: a proof makes it QUARANTINED_SHARED_ICF (Gate 5 FAIL)
    import fold_gates as FG
    for r in recs:
        if r["status"] != "CANDIDATE_PENDING_GATES" or not r.get("function_entry"): continue
        g1 = FG.ground1(ctx, int(r["function_entry"], 16), r["proposed_name"])
        g5 = r["gate_preview"].setdefault("5_uniqueness", {"result": "PASS"})
        g5["fold_check"] = {"rule": "SOP Rev 1.35 fold ground 1", "verdict": g1["verdict"], "proofs": g1["proofs"][:4]}
        if g1["holds"]:
            g5["result"] = "FAIL"
            r.update(status=FG.STATUS, reason="SOP Rev 1.35 fold proof (ground 1): " + "; ".join(g1["proofs"][:3]), proposed_name=None)
    return recs


def lua_name_lines(rec):
    """The LUA REGISTRATION lines naming the function and the global through which scripts reach its table."""
    g = rec.get("lua_global")
    lines = [f"  - Lua Name:       {rec['lua_name']} in the table documented as {rec['table']} (the C++ name is unknown)"]
    if g is None: lines.append("  - Lua Global:     not proven")
    else:
        who = "the registering function" if g["how"] == "own" else f"its caller {g['by']}"
        lines.append(f"  - Lua Global:     {g['name']} (stored by {who} at {g['site']}); scripts call {g['name']}.{rec['lua_name']}")
    return lines


def gold_comment(rec, snapshot, plan_name, plan_sha, stamp, script, review):
    bar = "=" * 80; g = rec["gate_preview"]; d = rec["doc"]
    lines = [bar, f"[Lua Binding] {rec['proposed_name']}", bar, "LUA REGISTRATION:",
             *lua_name_lines(rec),
             f"  - Registered By:  {rec['registering_function']} (lua_pushcclosure at {rec['registration_site']}, function pushed at {rec['push_site']})",
             f"  - Table Record:   {rec['table_record_site']} ({rec['table']})",
             "", "DOCUMENTATION (Funcom's own records):",
             f"  - Function Record: {d['site']}",
             f"  - Help Text:      {d['help']}",
             f"  - Parameters:     {', '.join(rec['params']) if rec['params'] else '(none documented)'}",
             f"  - Returns:        {', '.join(rec['returns']) if rec['returns'] else '(none documented)'}",
             "", "MECHANICAL:",
             f"  - References:     {rec['relocated_references']} relocated reference (the registration push); no direct calls",
             f"  - Shape:          {g['1_arity']['detail']}",
             "", "INTEGRITY METADATA:",
             f"  - DB Baseline:    snapshot {snapshot}",
             "  - Gates:          arity PASS (Lua C-function shape); namespace PASS; byte sum NOT_APPLICABLE; vtable bounds"
             " NOT_APPLICABLE; uniqueness PASS",
             f"  - Code Review:    {review} (tools/ghidra/reviews.tsv)",
             "  - Evidence Kind:  Lua binding (SOP-REV-001 Rev 1.11, user decision 2026-11-10)",
             f"  - Plan / Commit:  {plan_name} (sha256 {plan_sha[:16]}...), committed {stamp} by {script}", bar]
    return "\n".join(lines)
