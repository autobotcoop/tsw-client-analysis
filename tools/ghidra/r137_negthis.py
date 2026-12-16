"""READ_ONLY: SOP Rev 1.37 DRAFT pre-adoption validation, check 3 -- the three negative-`this` control strata (Q9).

Written from the DRAFT membership paragraph "(Q9)" (R3f1ba 0db44f26, lines 2459-2514; first from R3f1ay 035bf5f3,
lines 2441-2451), the Part A implementation ruling r31 / r32 / P2 (batch B-2b), the ruling
`SOP\\Rev1.37_reviewer_step5c1b_check3_membership_rulings_20261115.txt` Q9 (lines 273-318) and Fable's readings r22..r28
of 2026-11-15 (OPEN_ITEMS.md, under (5c-1b-3); reported with the final validation). The DRAFT: "The three control
strata are computed by the validation script at instruction level, independent of the tracker."

r22  Independence: Ghidra decoding (r137_negthis_dump.py: every instruction of the body, operand texts, p-code register
     inputs / outputs, flow type, flows, bytes) and this module's own code. Imports nothing from desc_flow,
     describe_functions, sop_gates, libsig or r137_verify (r137_d10 is script side: its mnemonic lists are shared).
     The one input from the tool is the reached set of r23.
r23  The script's own graph: fall-through, direct jumps, conditional branches (both), every call falls through, traps
     and returns end a path, an indirect jump has no successor. A candidate is a member only when its access address is
     in the tool's reached set (r137_strata.events()["_reached"]), and paths run only through reached instructions.
     The same analysis on the unrestricted graph lists every access that is a candidate there and not under the reached
     restriction ("dropped": unreached access, or every deriving path through unreached code).
r24  Copies: `mov r32, r32`, `xchg r32, r32` (both ways). Adjustments: `add` / `sub r32, imm`, `inc` / `dec r32`,
     `lea r32, [r' + c]` (any 32-bit base r', any c incl. 0; no index, no segment override, no prefix 67). Every
     other write of a register or a part of it (Ghidra's p-code outputs, mapped to the 32-bit register) gives a value
     that does not come from the entry ecx; a value through the stack too (`push ecx; pop esi` is no copy).
r25  The function entry writes every register except ecx with a value that does not come from the entry ecx.
r26  REPLACED (two-part ruling Q-A6; Part A ruling r31 / r32 / P2; DRAFT 0db44f26 lines 2498-2513). After a call
     eax, edx and esp are clobbered: an entry-derived element there becomes the call-clobbered state, which
     propagates through full-width copies and constant adjustments until a new independent definition (r31; it never
     makes an access adjusted). ecx, ebx, esi, edi and ebp keep their value after a call (unproven, absent an explicit
     local write), with the flags "call on the path" (kept through copies and adjustments) and "call since the last
     copy / adjustment". Every candidate carries its base and both flags (P2: the draw record states them for the
     selected unproven control members).
r27  A real access: every explicit memory operand except `lea`, the hinting `nop` and `prefetch*`; those three with a
     negative displacement on an ecx-derived base are listed ("hint_excluded"). Implicit operands have no displacement.
r29  Ruling 2026-11-15 Q-A1 (= r29, SOP\\Rev1.37_reviewer_unsent_decisions_two_part_rulings_20261115.txt): for an
     access address A, F(A) = the record's `this_fields` facts holding A. (1) no fact of F(A) states a negative
     offset: not in a negative-`this` fact; (2) a fact of F(A) states only negative offsets: excluded (before (3));
     (3) otherwise B's in-value must be exactly one ecx offset c (no OTHER, no MANY; the call flag ignored), t = c + d:
     (3a) t not stated by F(A): stop with a list; (3b) t < 0: excluded, listed (r29.excluded_3b); (3c) t >= 0: a
     candidate, listed (r29.candidate_3c); (3d) any other in-value: stop with a list. The r28 check follows.
S1   An access excluded only by a segment prefix (otherwise a candidate) is listed (seg_excluded).
S2   A dropped access (r23) whose address is in a mixed fact carries the mark "mixed" and is not run through (3).
r28  No normalization: a candidate that is one of the S3.12 memory forms (9B D9 /7, 9B DD /7; the 9B as a prefix byte
     of the instruction or as the one-byte instruction before it) stops the run with a list. Expected count 0.

Value domain (exact for the three predicates): per 32-bit register a set of elements, each OTHER (not from the entry
ecx), CLOB (an entry-ecx derivation destroyed by a call in eax / edx / esp; r31) or (offset, on_path, since_copy) =
entry ecx + offset (mod 2^32, signed) with the two call flags. A set with more than CAP distinct offsets becomes
(MANY, on_path, since_copy): at least two distinct offsets, closed under every adjustment, so it always holds a nonzero offset
(adjusted) and is still ecx-derived (candidate); nothing else is read from it. Paths are joined by union; every
transfer acts on one register's value at a time, so the union over paths is the exact path set (no merge loss).

Segment override: a segment prefix byte (26, 2E, 36, 3E, 64, 65) in the instruction's prefix run, the redundant 3E
included (the text says "no segment override"; stated, not a reading). Index: a scaled register or a second register
inside the brackets."""
import re
import r137_d10 as D

GPR = ("EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI")
PARENT = {r: r for r in GPR}
for _p, _subs in (("EAX", "AL AH AX"), ("ECX", "CL CH CX"), ("EDX", "DL DH DX"), ("EBX", "BL BH BX"),
                  ("ESP", "SP"), ("EBP", "BP"), ("ESI", "SI"), ("EDI", "DI")):
    for _s in _subs.split(): PARENT[_s] = _p
OTHER, MANY, CLOB = "other", "many", "clob"
CALL_CLOBBERS = ("EAX", "EDX", "ESP")          # two-part ruling Q-A6 (eax, edx) and Part A ruling r32 (esp)
CAP = 64
STRATA = ("negative_this_control_adjusted", "negative_this_control_clobbered", "negative_this_control_unproven")
SEG_PREFIX = {0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65}
PREFIX = SEG_PREFIX | {0xF0, 0xF2, 0xF3, 0x66, 0x67}
IMM = re.compile(r"^-?0x[0-9a-fA-F]+$")


class StopList(Exception):
    """The script cannot decide from the dump (args: entry, address, why). The driver lists every one and stops."""


def _rec(r):
    a, n, b, m, ops, rin, rout, ft, ff, fl = r
    return {"a": a, "n": n, "b": bytes.fromhex(b), "m": m.upper(), "bm": D.base_mn(m), "ops": [o.strip() for o in ops],
            "in": set(rin), "out": set(rout), "ft": ft, "ff": ff, "fl": fl}


def prefixes(b):
    k = 0
    while k < len(b) and b[k] in PREFIX: k += 1
    return b[:k], b[k:]


def s32(x):
    x &= 0xFFFFFFFF
    return x - (1 << 32) if x & 0x80000000 else x


def parse_mem(op):
    """(base, index, disp) of a Ghidra memory operand text, None if the operand has no brackets. Stops on a form it
    cannot read."""
    if "[" not in op: return None
    mt = re.fullmatch(r"(?:[a-z0-9 ]+ ptr )?(?:([A-Z]S):)?\[([^\]]*)\]", op.strip())
    if not mt: raise StopList(None, None, f"memory operand not parsed: {op!r}")
    base = index = None; disp = 0
    for t in [t.strip() for t in mt[2].split("+")]:
        if t.upper() in GPR or t.upper() in PARENT:
            if base is None: base = t.upper()
            else: index = t.upper()
        elif re.fullmatch(r"[A-Za-z]+\*0x[0-9a-fA-F]+", t): index = t.split("*")[0].upper()
        elif IMM.match(t): disp += int(t, 16)
        else: raise StopList(None, None, f"memory operand term not parsed: {op!r}")
    return base, index, s32(disp)


def _tup(v): return v not in (OTHER, CLOB)


def _shift(vals, c):
    """A full-width copy (c = 0) or a constant adjustment: an entry-derived element moves by c, keeps "call on the path"
    and clears "call since the last copy / adjustment"; OTHER stays OTHER; the call-clobbered state CLOB propagates
    unchanged through copies and adjustments (r31: "until a new independent definition. It is clobbered.")."""
    out = set()
    for v in vals:
        if not _tup(v): out.add(v)
        elif v[0] == MANY: out.add((MANY, v[1], False))
        else: out.add((s32(v[0] + c), v[1], False))
    return _cap(out)


def _cap(vals):
    offs = {v[0] for v in vals if _tup(v) and v[0] != MANY}
    if len(offs) <= CAP: return frozenset(vals)
    keep = {v for v in vals if not _tup(v)}
    keep |= {(MANY, v[1], v[2]) for v in vals if _tup(v)}
    return frozenset(keep)


def _call(r, vs):
    """A call: in eax, edx and esp an entry-derived element becomes call-clobbered (CLOB); in ecx, ebx, esi, edi and ebp
    it keeps its value with both call flags set (Q-A6, r32: unproven, absent an explicit local write)."""
    if r in CALL_CLOBBERS: return frozenset(CLOB if _tup(v) else v for v in vs)
    return frozenset((v[0], True, True) if _tup(v) else v for v in vs)


def _gpr_ops(i, k):
    ops = [o.upper() for o in i["ops"]]
    return ops if len(ops) == k and all(o in GPR for o in ops) else None


def transfer(i, S):
    """Out-state of instruction i (dict reg -> frozenset)."""
    S = dict(S); bm = i["bm"]; ops = [o.upper() for o in i["ops"]]
    if bm == "CALL":                                                     # Q-A6 / r31 / r32 (r26 replaced)
        return {r: _call(r, vs) for r, vs in S.items()}
    pre, _ = prefixes(i["b"])
    if bm == "MOV" and _gpr_ops(i, 2):
        S[ops[0]] = _shift(S[ops[1]], 0); return S
    if bm == "XCHG" and _gpr_ops(i, 2):
        a, b = S[ops[0]], S[ops[1]]; S[ops[0]] = _shift(b, 0); S[ops[1]] = _shift(a, 0); return S
    if bm == "LEA" and len(ops) == 2 and ops[0] in GPR:
        pm = parse_mem(i["ops"][1])
        if pm and pm[0] in GPR and pm[1] is None and not (set(pre) & (SEG_PREFIX | {0x67})) and ":" not in i["ops"][1]:
            S[ops[0]] = _shift(S[pm[0]], pm[2]); return S
    if bm in ("ADD", "SUB") and len(ops) == 2 and ops[0] in GPR and IMM.match(i["ops"][1]):
        c = int(i["ops"][1], 16); S[ops[0]] = _shift(S[ops[0]], c if bm == "ADD" else -c); return S
    if bm in ("INC", "DEC") and len(ops) == 1 and ops[0] in GPR:
        S[ops[0]] = _shift(S[ops[0]], 1 if bm == "INC" else -1); return S
    for r in {PARENT[x] for x in i["out"] if x in PARENT}:
        S[r] = frozenset({OTHER})
    return S


PNNR = "PROVEN_NO_NORMAL_RETURN"


class Pruner:
    """r34 (Part A implementation ruling, DRAFT 0db44f26 lines 2474-2479; readings r37 / r38): the normal-return status
    of a direct callee comes from both the tool's and the verifier's summaries. tool / verifier: {callee: status word}.
    Both PROVEN_NO_NORMAL_RETURN -> the fall-through is pruned and the edge (call address, callee) recorded; any other
    difference of the three-valued status, or a missing status on either side, stops with a list (r38); otherwise the
    call falls through. Indirect calls are never pruned (DRAFT line 1306). One Pruner per record: every graph the
    script builds uses it, the unrestricted graph behind "dropped" included (stated (d))."""

    def __init__(self, tool, verifier):
        self.tool, self.verifier, self.edges = tool, verifier, set()      # any objects with .get(callee)

    def prune(self, e, a, t):
        tw, vw = self.tool.get(t), self.verifier.get(t)
        if vw is None: raise StopList(e, a, f"(r34 / r38) no verifier status for the direct callee {t:#x}")
        if tw != vw: raise StopList(e, a, f"(r34 / r38) callee {t:#x}: tool {tw} / verifier {vw}")
        if tw == PNNR: self.edges.add((a, t)); return True
        return False


def successors(e, i, at, pr):
    """Instruction successors in the script's graph (r23; r34 pruning by pr); only addresses that are instruction
    starts of the dump."""
    a, bm = i["a"], i["bm"]
    nxt = a + i["n"]
    if bm in D.RETS or bm in D.TRAPS: out = []
    elif bm in D.CALLS:
        t = i["ops"][0] if len(i["ops"]) == 1 else ""
        direct = bool(D.HEX.match(t)) and len(i["fl"]) == 1 and int(t, 16) == i["fl"][0]
        out = [] if direct and pr.prune(e, a, i["fl"][0]) else [nxt]
    elif bm in D.JUMPS:
        t = i["ops"][0] if len(i["ops"]) == 1 else ""
        if D.HEX.match(t):
            if len(i["fl"]) != 1 or int(t, 16) != i["fl"][0]: raise StopList(e, a, f"direct jump {t} vs flows {i['fl']}")
            out = [i["fl"][0]] + ([nxt] if bm in D.COND_J else [])
        else:
            if bm != "JMP": raise StopList(e, a, f"conditional jump without a direct target: {i['ops']}")
            out = []                                                     # indirect jump: no successor (r23)
    elif i["ft"] == "FALL_THROUGH": out = [nxt]
    else: raise StopList(e, a, f"flow type {i['ft']} for {i['m']}, in no list")
    return [s for s in out if s in at]


def analyse(fn, reached, pr):
    """{address: in-state} over the script's graph from the declared entry; reached=None: unrestricted; pr: the
    record's r34 Pruner."""
    ins = [_rec(r) for r in fn["ins"]]
    at = {i["a"]: i for i in ins}
    if reached is not None: at = {a: i for a, i in at.items() if a in reached}
    e = fn["e"]
    if e not in at: return at, {}
    init = {r: frozenset({OTHER}) for r in GPR}; init["ECX"] = frozenset({(0, False, False)})    # r25
    IN = {e: init}; work = [e]
    while work:
        a = work.pop(); out = transfer(at[a], IN[a])
        for s in successors(e, at[a], at, pr):
            if s not in IN: IN[s] = out; work.append(s); continue
            new = {r: _cap(IN[s][r] | out[r]) for r in GPR}
            if new != IN[s]: IN[s] = new; work.append(s)
    return at, IN


def _hint(i):
    return i["bm"] == "NOP" or i["bm"].startswith("PREFETCH")


def _s312(i, at):
    pre, rest = prefixes(i["b"])
    own9b = rest[:1] == b"\x9b"
    if own9b: rest = prefixes(rest[1:])[1]
    if len(rest) < 2 or rest[0] not in (0xD9, 0xDD) or (rest[1] >> 3) & 7 != 7 or rest[1] >> 6 == 3: return False
    prev = at.get(i["a"] - 1)
    return own9b or (prev is not None and prev["b"] == b"\x9b")


def accesses(fn, at, IN):
    """[(address, B, disp, in-value of B, kind)] of the explicit memory operands with a negative displacement, a
    32-bit base and no index, at analysed instructions; kind = "hint" (r27), "seg" (a segment override: no candidate,
    listed by S1) or "real"."""
    out = []
    for a, i in sorted(at.items()):
        if a not in IN or i["bm"] == "LEA": continue
        pre, _ = prefixes(i["b"])
        for op in i["ops"]:
            try: pm = parse_mem(op)
            except StopList as s: raise StopList(fn["e"], a, s.args[2])
            if pm is None: continue
            base, index, disp = pm
            if base not in GPR or index is not None or disp >= 0: continue
            kind = "hint" if _hint(i) else ("seg" if set(pre) & SEG_PREFIX else "real")
            out.append((a, base, disp, IN[a][base], kind))
    return out


def _derived(vals): return any(v != OTHER for v in vals)


def negative_this_fact_addresses(r):
    """Ruling Q-A1 / r29 (2026-11-15): which addresses are "in a negative-`this` fact of the record". A `this_fields`
    fact groups every offset of one access kind with the union of their addresses. Returns (neg_only, mixed, stated):
    neg_only = addresses in a fact stating only negative offsets (r29 (2)); mixed = addresses in a fact stating a
    negative and a non-negative offset and in no negative-only fact (decided by r29 (3) in evaluate); stated =
    {address: set of every offset stated by the facts holding it}."""
    neg_only, mixed, stated = set(), set(), {}
    for x in r.get("facts", []):
        if x["kind"] != "this_fields": continue
        offs = [int(t, 16) for t in re.findall(r"[-+]?0x[0-9a-fA-F]+", x["text"])]
        if not offs: raise StopList(None, None, f"this_fields fact without offsets: {x['text']!r}")
        adds = {int(ad, 16) for ad in x["addresses"]}
        for ad in adds: stated.setdefault(ad, set()).update(offs)
        if all(o < 0 for o in offs): neg_only |= adds
        elif any(o < 0 for o in offs): mixed |= adds
    return neg_only, mixed - neg_only, stated


def _mem_base(fn, i):
    """(base, disp) of the instruction's explicit memory operand with a 32-bit base register (the first one), for the
    sub-strata (r33): stops with a list when the instruction has none or is a `lea`."""
    if i is None: raise StopList(fn["e"], None, "(r33) fact address is not an instruction start of the dump")
    if i["bm"] == "LEA": raise StopList(fn["e"], i["a"], "(r33) fact address is a lea: no memory access")
    # pre-freeze ruling r51 (only-negative fact) and follow-up ruling r56 (mixed fact): a hint, an index register, a
    # segment override, a lea or no qualifying memory operand at a fact address stops with a list before the draw
    if _hint(i): raise StopList(fn["e"], i["a"], "(r51 / r56) form hint: hint instruction at a fact address")
    pre, _ = prefixes(i["b"])
    if set(pre) & SEG_PREFIX or any(":" in op for op in i["ops"] if "[" in op):
        raise StopList(fn["e"], i["a"], "(r51 / r56) form segment: segment override at a fact address")
    for op in i["ops"]:
        try: pm = parse_mem(op)
        except StopList as s: raise StopList(fn["e"], i["a"], s.args[2])
        if pm and pm[1] is not None:
            raise StopList(fn["e"], i["a"], "(r51 / r56) form index: memory operand with an index register at a fact address")
        if pm and pm[0] in GPR: return pm[0], pm[2]
    raise StopList(fn["e"], i["a"], "(r51 / r56) form lea / no qualifying memory operand at a fact address")


def substrata(fn, r, reached, pr):
    """The two sub-strata of `negative_this_displacement` per access (Part A implementation ruling r33, DRAFT 0db44f26
    lines 2464-2469; two-part ruling Q-A2; P1). For each address A in a `this_fields` fact of the record:
      only-negative fact at A (r29 (2) order: before the mixed test) -> negative by the record; the base register of
        A's memory operand chooses `:direct` (ecx) or `:copied_register` (any other); no computation;
      no fact at A with a negative offset -> no sub-stratum membership through A;
      mixed fact at A -> the per-access computation on the tool-reached graph: the base's in-value must be exactly one
        constant entry-ecx offset c on every path (no OTHER, no call-clobbered state, no MANY), t = c + disp must be
        stated for A; t < 0 -> membership by the base; t >= 0 -> none; every such access is listed in "decided" (P1).
    Any case the computation cannot establish stops with a list (r33: "the record is not silently omitted").
    A record with a negative `this` fact that does not state `this` at entry stops (stated (f), fail closed).
    Returns {"direct": [A], "copied_register": [A], "decided": [(A, t, "direct" | "copied_register" | None)]}.
    The computation runs on the graph pruned by pr (r34; batch B-4)."""
    res = {"direct": [], "copied_register": [], "decided": []}
    if "undescribable" in r: return res
    neg_only, mixed, stated = negative_this_fact_addresses(r)
    if not (neg_only or mixed): return res
    if not r["signature"]["this_at_entry"]:
        raise StopList(fn["e"], None, "(stated (f)) negative this fact in a record without this at entry")
    allins = {i["a"]: i for i in map(_rec, fn["ins"])}
    kind = lambda b: "direct" if b == "ECX" else "copied_register"
    texts = lambda a: [x["text"] for x in r.get("facts", []) if x["kind"] == "this_fields" and f"{a:#x}" in x["addresses"]]

    def base_at(a):
        """_mem_base, with the record's fact texts at the address added to a stop (T13: entry, address, form, fact)."""
        try: return _mem_base(fn, allins.get(a))
        except StopList as s: raise StopList(fn["e"], a, f"{s.args[2]}; facts: {'; '.join(texts(a))}")
    for a in sorted(neg_only):
        b, _ = base_at(a); res[kind(b)].append(a)
    if not mixed: return res
    at, IN = analyse(fn, set(reached), pr)
    for a in sorted(mixed):
        b, d = base_at(a)
        # reading open (B-3): an access whose deriving paths run through unreached code reaches the computation with
        # the reached paths only (the controls mark it dropped, S2); r33's stop is applied (fail closed) until ruled
        if a not in IN: raise StopList(fn["e"], a, "(r33) mixed-fact access not in the tool-reached graph")
        vals = IN[a][b]; offs = {v[0] for v in vals if _tup(v)}
        if OTHER in vals or CLOB in vals or MANY in offs or len(offs) != 1:
            raise StopList(fn["e"], a, "(r33) mixed-fact access: no single constant entry-ecx offset on every path")
        t = s32(next(iter(offs)) + d)
        if t not in stated[a]:
            raise StopList(fn["e"], a, f"(r33) mixed-fact access: computed offset {t:#x} not among the stated offsets")
        if t < 0: res[kind(b)].append(a); res["decided"].append((a, t, kind(b)))
        else: res["decided"].append((a, t, None))
    res["direct"].sort(); res["copied_register"].sort()
    return res


def evaluate(fn, r, reached, pr):
    """Q9 for one dumped function, its export record, the tool's reached addresses and the record's r34 Pruner.
    Returns {"members": {stratum: [addresses]}, "candidates": [...], "dropped": [...], "hint_excluded": [...],
    "seg_excluded": [...], "r29": {...}, "pruned_edges": [(call address, callee)]}; empty for a record without `this`
    at entry (Q9(ii)(a)) and for an undescribable record."""
    res = {"members": {s: [] for s in STRATA}, "candidates": [], "dropped": [], "hint_excluded": [], "seg_excluded": [],
           "r29": {"excluded_3b": [], "candidate_3c": []}, "pruned_edges": []}
    if "undescribable" in r or not r["signature"]["this_at_entry"]: return res
    neg_only, mixed, stated = negative_this_fact_addresses(r)
    reached = set(reached)

    def cands(at, IN):
        out = {}
        for a, b, d, vals, kind in accesses(fn, at, IN):
            if not _derived(vals): continue
            if kind in ("hint", "seg"): out[a] = (kind, b, d, vals); continue
            if a in neg_only: continue                                   # r29 (2), before (3)
            out[a] = ("real", b, d, vals)
        return out
    at, IN = analyse(fn, reached, pr)
    mine = cands(at, IN)
    at_u, IN_u = analyse(fn, None, pr)                                   # stated (d): the unrestricted graph is pruned too
    for a, (k, b, d, vals) in sorted(cands(at_u, IN_u).items()):
        if k == "real" and a not in mine:
            res["dropped"].append({"a": a, "why": "unreached access" if a not in reached else "deriving paths through unreached code",
                                   **({"mixed": True} if a in mixed else {})})      # S2: marked, not run through (3)
    for a, (k, b, d, vals) in sorted(mine.items()):
        if k == "hint": res["hint_excluded"].append({"a": a, "m": at[a]["m"], "base": b, "disp": d}); continue
        if k == "seg": res["seg_excluded"].append({"a": a, "m": at[a]["m"], "base": b, "disp": d}); continue    # S1
        if a in mixed:                                                   # r29 (3), ruling Q-A1
            offs = {v[0] for v in vals if _tup(v)}
            if OTHER in vals or CLOB in vals or MANY in offs or len(offs) != 1:      # a call-clobbered element stops too
                raise StopList(fn["e"], a, "(3d) mixed-fact access: B is not exactly one ecx offset on every path")
            t = s32(next(iter(offs)) + d)
            if t not in stated[a]:
                raise StopList(fn["e"], a, f"(3a) mixed-fact access: computed offset {t:#x} not among the stated offsets")
            if t < 0: res["r29"]["excluded_3b"].append(a); continue      # (3b) in a negative-this fact
            res["r29"]["candidate_3c"].append(a)                          # (3c) a candidate
        if _s312(at[a], at): raise StopList(fn["e"], a, "candidate is an S3.12 memory form (r28)")
        el = [v for v in vals if _tup(v)]                                # entry-ecx-derived elements
        adj = any(v[0] == MANY or v[0] != 0 for v in el)                 # r31: only an entry-derived path adjusts
        clob = OTHER in vals or CLOB in vals                             # Q-A5 / Q-A6 / r31 / r32
        # unproven (pre-freeze ruling B-r39, follow-up r54 / r55; DRAFT 614a0c2b lines 2519-2536): neither adjusted nor
        # clobbered, or an entry-derived element reaching the base carries a call on its path (any offset, any of the
        # registers that keep their value across a call; a call-clobbered element is no entry-derived element)
        unp = (not adj and not clob) or any(v[1] for v in el)
        reasons = [s for s, c in zip(STRATA, (adj, clob, unp)) if c]
        res["candidates"].append({"a": a, "base": b, "disp": d, "reasons": reasons, "derived": bool(el),
                                  "call_on_path": any(v[1] for v in el), "call_since_copy": any(v[2] for v in el)})   # P2
        for s in reasons: res["members"][s].append(a)
    res["pruned_edges"] = sorted(pr.edges)                               # r34: listed in the draw record
    return res
