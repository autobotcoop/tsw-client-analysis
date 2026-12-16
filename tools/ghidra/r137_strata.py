"""READ_ONLY: SOP Rev 1.37 DRAFT pre-adoption validation, check 3 -- stratum membership predicates.

Written from the DRAFT paragraph "(Ruling 2026-11-15 on the step 5c-1b paper, Q1 to Q9) Membership." (DRAFT R3f1ay
035bf5f3, check 3; current R3f1ba 0db44f26, lines 2390-2518, whose Part A additions concern Q5 / Q7 / Q9 only) and the
name table before it. Part 1 (batch 5c-1b-1): the record strata, the existing event strata
with the Q1 seed filter, and the tracker-event strata of Q3 to Q6 and Q8. Not yet here: the D10 strata (Q7, an
independent entry scan) and the three negative-`this` control strata (Q9); they follow in parts 2 and 3. The
selection (sub-stratum and shortfall rules) is batch 5c-1c and stays in r137_validation.py.

Membership by an event comes from the tool's own value tracker (desc_flow.run to the fixed point, then every reached
block replayed once from its in-state with desc_flow.Machine; a subclass only records which set_exact / new_root calls
the tool's own step makes). Q1: only reached instructions make members, and the tracker-internal ecx seed ("this") makes
no member where the record does not state `this` at entry (a slot or register holding only "this" is ignored there).

Readings r12..r15 (Fable's decision of 2026-11-15 on R-a..R-d; reported with the final validation, OPEN_ITEMS.md):
  r12  Q3 reaching definitions: every call defines all seven registers (eax, ecx, edx, ebx, esi, edi, ebp); no use of
       the callee's preservation summary (the paper's "same independent pass", r137_validation.reaching_writes).
  r13  call_after_livein_read: "after" = a reached call reachable along the tracker's instruction successors from a
       read address the record itself states in its live-in signature facts (not a fresh desc_flow.live_in run; the
       export lists at most 8 reads per register). A stated address that is not a reached instruction start stops
       the run with a list (StopList).
  r14  Q3 "passed to a call" path walk: per path (a call on some path counts); the marker slot follows the tool's own
       transfer function, and at a join it survives unless the join is an unknown esp change (unequal positions) that
       drops it (keep_ebp_epoch).
  r15  Q8 :temp_slot_in_aligned_area: the slot's epoch is the epoch esp is in immediately before the instruction,
       and that epoch is a bounded child epoch in the sense of Q5 (begun by `and esp, -2^k`, k >= 1, at a known
       position). A slot of an intermediate epoch of a nested alignment, or of an unrelated root, is no member.
Changed against r137_validation.replay (a8a1d85f), as the DRAFT text requires: the Q1 seed filter on every value-based
event; reached instructions only; escapes are the tool's own escape() calls, every one (replay saw only the first escape
on a path, through the one-way `escaped` flag); escape "used" by Q3 (reaching definitions, no 11-instruction window, a
push counts only when a reached call follows while the slot is active); call_after_livein_read by r13.
Text-derived (no reading): child_epoch requires a known position (DRAFT: "`and esp` at an unknown position" is an
unknown esp change), i.e. a position whose epoch is rooted at the entry epoch."""
import collections
import desc_flow as F

EVENT_STRATA = ("partial_or_implicit_write", "kept_across_direct_call", "push_store", "escape_esp", "escape_esp:used",
                "escape_ebp", "escape_ebp:used", "epoch_reset", "merge", "call_after_livein_read",
                "call_removed_slots", "call_removed_slots:ebp_slot", "call_removed_slots:in_child_epoch",
                "child_epoch", "child_epoch:return_through_ebp", "ebp_slot_kept_unknown_esp",
                "lea_esp_esp", "lea_esp_esp:d_zero", "lea_esp_esp:d_nonzero", "lea_esp_ebp", "lea_esp_other",
                "leave_stack_region", "leave_stack_region:bounded_alignment",
                "leave_stack_region:temp_slot_in_aligned_area", "leave_stack_region:exact_restore",
                "leave_stack_region:slot_retained", "leave_stack_region:slot_dropped",
                "leave_stack_region:ebp_saved_value_valid")
RECORD_STRATA = ("register", "register:eax", "register:ebx", "register:edx", "register:esi", "register:edi", "this",
                 "argument", "only_pushed", "register_access", "no_stack_args_register", "tail_entry",
                 "tail_non_entry", "tail_indirect", "negative_this_displacement", "negative_this_displacement:direct",
                 "negative_this_displacement:copied_register")
REG5 = ("eax", "ebx", "edx", "esi", "edi")


class _Rec(F.Machine):
    """desc_flow.Machine unchanged; records each set_exact / new_root call of a step (instrumentation only)."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.log = []

    def set_exact(self, st, epoch, p):
        anc = set(self.E.ancestry(epoch))
        self.log.append(("exact", st.pos, epoch, dict(st.slots), {k: v for k, v in st.slots.items() if k[0] not in anc}))
        super().set_exact(st, epoch, p)

    def new_root(self, st, key):
        self.log.append(("root", key)); super().new_root(st, key)

    def escape(self, st):
        self.log.append(("escape",)); super().escape(st)


def _frame_epoch(st):
    fr = st.regs.get("ebp")
    return fr[1] if isinstance(fr, tuple) and fr[0] == "frame" else None


def _bounded(E, pos):
    """pos lies in a bounded child epoch: not the entry epoch itself, rooted at the entry epoch."""
    return pos is not None and pos[0] != "E" and E.interval(*pos)[0] == "E"


def _known(E, pos):
    return pos is not None and E.interval(*pos)[0] == "E"


def _bounded_child(E, e):
    """Q5: epoch e was begun by a bounded alignment (`and esp, -2^k`, k >= 1) at a known position (its parent's
    position is rooted at the entry epoch). Observation O-5c1b-1 (the tool also made such a child in an unknown root)
    is corrected in desc_flow.py by batch B-5 (ruling r35, tool 58fbc5d9); this predicate followed the text before."""
    return isinstance(e, tuple) and e[0] == "and" and E.info.get(e) is not None and E.interval(e, 0)[0] == "E"


class StopList(Exception):
    """r13: the record states live-in read addresses that are not reached instruction starts (args: the addresses)."""


def _addr_size_prefix(raw, i):
    """True when the legacy prefixes before the opcode hold 67 (address-size override)."""
    b = raw(i.a, i.size)
    for x in b:
        if x == 0x67: return True
        if x not in (0x66, 0xF2, 0xF3, 0xF0, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65): return False
    return False


def lea_esp_class(i, raw, ebp_proven):
    """Q6 strata of one instruction (a set of names); empty for anything that is not `lea esp, m`."""
    if i.mn != "lea" or len(i.ops) != 2 or i.ops[0][0] != "r" or i.ops[0][1] != "esp" or i.ops[1][0] != "m":
        return set()                                     # lea sp, ... is in no lea esp stratum
    base, index, disp, seg, _ = i.ops[1][1]
    if _addr_size_prefix(raw, i) or index is not None or base not in ("esp", "ebp"): return {"lea_esp_other"}
    if base == "esp": return {"lea_esp_esp", "lea_esp_esp:d_zero" if disp == 0 else "lea_esp_esp:d_nonzero"}
    return {"lea_esp_ebp"} | (set() if ebp_proven else {"lea_esp_other"})


CALL_DEFS = frozenset(("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"))     # r12: every call defines all seven


def _defines(i, R):
    return R in i.wr or (F.is_call(i) and R in CALL_DEFS)


def _esp_arg_store(i, R):
    """`mov [esp + d], R` with d >= 0, 32-bit, no index or segment: a store into an esp-relative argument slot."""
    if i.mn != "mov" or len(i.ops) != 2 or i.ops[0][0] != "m" or i.ops[0][3] != 4 or F._full(i.ops[1]) != R: return False
    base, index, disp, seg, _ = i.ops[0][1]
    return base == "esp" and index is None and seg is None and disp >= 0


def events(ins, summ, init, at_entry, raw):
    """{stratum or sub-stratum name: [instruction addresses]} of one function; None when the dataflow did not converge."""
    nr = lambda t: (summ.get(t) or {}).get("returns") is False
    try:
        IN, OUT, (starts, succ, preds, bend), E, reach = F.run(ins, "main", summ.get, init, None, nr)
    except RuntimeError:
        return None
    ok = lambda v: v is not None and not F._pos(v) and (v != "this" or at_entry)      # Q1 seed filter
    slots_ok = lambda st: {k: v for k, v in st.slots.items() if ok(v)}
    ev = collections.defaultdict(list)
    e0 = F._entry(ins)
    # instruction-level successors of the tracker's block graph, reached blocks only
    isucc, joins, reached = {}, set(), set()
    for b in starts:
        if b not in reach: continue
        for k in range(b, bend[b] + 1):
            reached.add(k); isucc[k] = [k + 1] if k < bend[b] else [s for s in succ.get(b, []) if s in reach]
        if len(preds.get(b, [])) > 1 or (b == e0 and preds.get(b)): joins.add(b)
    m = _Rec(ins, "main", summ.get, E)
    pre, post = {}, {}
    escapes = []
    for b in starts:
        if b not in reach: continue
        ps = [OUT[p] for p in preds.get(b, []) if p in OUT]
        if b == e0 and preds.get(b): ps = ps + [F.State({}, {}, ("E", 0), False)]     # the entry state's position
        # merge (existing predicate, Q1 filter): a value kept or dropped at a join
        if len(preds.get(b, [])) > 1:
            if {v for v in list(IN[b].regs.values()) + list(IN[b].slots.values()) if ok(v)} | \
                    {v for s in ps for v in list(s.regs.values()) + list(s.slots.values()) if ok(v)}:
                ev["merge"].append(ins[b].a)
        # Q4 (Part 1): a merge of unequal positions is an unknown esp change
        if b in joins and len({s.pos for s in ps}) > 1:
            fe = _frame_epoch(IN[b])
            if fe is not None and any(k[0] == fe for k in slots_ok(IN[b])): ev["ebp_slot_kept_unknown_esp"].append(ins[b].a)
        cur = IN[b].copy()
        for k in range(b, bend[b] + 1):
            i = ins[k]; before = cur.copy(); esc0 = cur.escaped; pre[k] = before
            m.log = []
            m.step(cur, i)
            post[k] = cur.copy()
            call = F.is_call(i)
            # partial or implicit register writes that end a tracked value (existing predicate, Q1 filter)
            for r, v in before.regs.items():
                if not ok(v): continue
                if r not in cur.regs and not call:
                    full = i.ops and i.ops[0][0] == "r" and i.ops[0][1] == r
                    if not full and r in i.wr: ev["partial_or_implicit_write"].append(i.a)
            if call and i.target is not None:                       # existing predicate, Q1 filter
                s = summ.get(i.target)
                for r in F.SAVED:
                    v = before.regs.get(r)
                    if ok(v) and s and s["pres"][r] and cur.regs.get(r) == v: ev["kept_across_direct_call"].append(i.a)
            if i.mn == "push" and i.ops and i.ops[0][0] == "r":     # existing predicate, Q1 filter
                if ok(before.regs.get(i.ops[0][2])): ev["push_store"].append(i.a)
            if any(x[0] == "escape" for x in m.log):         # every escape the tool's step makes
                fr = before.regs.get("ebp"); frame = isinstance(fr, tuple) and fr[0] == "frame"
                src = [o for o in i.ops if (o[0] == "r" and o[2] in ("esp", "ebp")) or (o[0] == "m" and o[1][0] in ("esp", "ebp"))]
                kind = "escape_ebp" if frame and any((o[0] == "r" and o[2] == "ebp") or (o[0] == "m" and o[1][0] == "ebp") for o in src) else "escape_esp"
                ev[kind].append(i.a); escapes.append((k, kind))
            if before.pos != cur.pos and cur.pos is not None and before.pos is not None and cur.pos[0] != before.pos[0]:
                ev["epoch_reset"].append(i.a)                       # existing predicate
            # Q4 call_removed_slots
            if call and slots_ok(before):
                ev["call_removed_slots"].append(i.a)
                fe = _frame_epoch(before)
                if fe is not None and any(key[0] == fe for key in slots_ok(before)): ev["call_removed_slots:ebp_slot"].append(i.a)
                if _bounded(E, before.pos): ev["call_removed_slots:in_child_epoch"].append(i.a)
            # Q4 ebp_slot_kept_unknown_esp: an instruction-level unknown esp change (a call removes every slot)
            if not call and any(x[0] == "root" for x in m.log):
                fe = _frame_epoch(before)
                if fe is not None and any(key[0] == fe and key in cur.slots for key in slots_ok(before)):
                    ev["ebp_slot_kept_unknown_esp"].append(i.a)
            # Q5 child_epoch: and esp, -2^k (k >= 1) at a known position
            if i.mn == "and" and len(i.ops) == 2 and i.ops[0][0] == "r" and i.ops[0][1] == "esp" and i.ops[1][0] == "i":
                mask = i.ops[1][1] & 0xffffffff; shift = (~mask) & 0xffffffff
                if shift != 0 and shift != 0xffffffff and (shift & (shift + 1)) == 0 and _known(E, before.pos):
                    ev["child_epoch"].append(i.a)
            # Q6 lea esp
            for name in lea_esp_class(i, raw, _frame_epoch(before) is not None): ev[name].append(i.a)
            # Q8 leaving a stack region, Q5 return through ebp
            exact_form = i.sf == "LEAVE" or (i.mn == "mov" and len(i.ops) == 2 and i.ops[0][0] == "r" and i.ops[0][1] == "esp"
                                             and i.ops[1][0] == "r" and i.ops[1][1] == "ebp") or \
                (i.mn == "lea" and len(i.ops) == 2 and i.ops[0][0] == "r" and i.ops[0][1] == "esp" and i.ops[1][0] == "m" and i.ops[1][1][0] == "ebp")
            for x in m.log:
                if x[0] != "exact": continue
                _, old, R, sl_before, region = x
                ancR = E.ancestry(R)
                if old is not None and old[0] in ancR: continue
                a = i.a; ev["leave_stack_region"].append(a)
                sb = {key: v for key, v in sl_before.items() if ok(v)}
                if old is not None and R in E.ancestry(old[0]): ev["leave_stack_region:bounded_alignment"].append(a)
                if old is not None and _bounded_child(E, old[0]) and any(key[0] == old[0] and key not in cur.slots for key in sb):
                    ev["leave_stack_region:temp_slot_in_aligned_area"].append(a)      # r15
                if exact_form: ev["leave_stack_region:exact_restore"].append(a)
                if any(key[0] in ancR and key in cur.slots for key in sb): ev["leave_stack_region:slot_retained"].append(a)
                if any(ok(v) for v in region.values()): ev["leave_stack_region:slot_dropped"].append(a)
                fe = _frame_epoch(before)
                if fe is not None and any(key[0] == fe and key in cur.slots for key in sb): ev["leave_stack_region:ebp_saved_value_valid"].append(a)
                if exact_form and old is not None and _bounded_child(E, old[0]) and E.info[old[0]][0] == R:
                    ev["child_epoch:return_through_ebp"].append(a)
    # Q3 escape used: base of a memory write (reaching definitions) or passed to a call (push / argument-slot store
    # followed by a reached call while the slot is active)
    MK = ("escape-marker",)

    def passed(j, key_after):
        """From instruction j (a push or an esp argument-slot store of the escaped address): does a reached call
        occur while the marker slot is active? key_after(state) gives the slot key after j's step, or None."""
        st0 = pre[j].copy()
        if m.unknown_esp(st0): return False
        st = st0.copy(); m.step(st, ins[j]); key = key_after(st0, st)
        if key is None: return False
        st.slots[key] = MK
        work, seen = [(s, st) for s in isucc.get(j, [])], set()
        while work:
            k, s = work.pop()
            if k in seen: continue
            if k in joins and s.pos != pre[k].pos and key[0] != _frame_epoch(pre[k]): continue   # merge drops it (R-c)
            seen.add(k)
            cur = pre[k].copy(); cur.slots[key] = MK
            if F.is_call(ins[k]): return True
            m.step(cur, ins[k])
            if cur.slots.get(key) != MK: continue
            work.extend((t, cur) for t in isucc.get(k, []))
        return False

    push_key = lambda st0, st: st.pos
    for d, kind in escapes:
        i = ins[d]; used = False
        if i.sf == "PUSH":
            used = passed(d, push_key)
        elif i.mn == "mov" and i.ops and i.ops[0][0] == "m":
            base, index, disp, seg, _ = i.ops[0][1]
            if base == "esp" and index is None and seg is None and disp >= 0 and i.ops[0][3] == 4:
                used = passed(d, lambda st0, st, mm=i.ops[0][1]: m.slot_of(st0, mm))
        else:
            regs = [o[2] for o in i.ops if F._full(o) and o[2] not in ("esp",) and o[2] in i.wr]
            if i.mn == "xchg": regs = [o[2] for o in i.ops if F._full(o) and o[2] != "esp" and not (o[2] == "ebp" and _frame_epoch(pre[d]) is not None)]
            for R in regs:
                work, seen = list(isucc.get(d, [])), set()
                while work and not used:
                    k = work.pop()
                    if k in seen: continue
                    seen.add(k); j = ins[k]
                    if any(o[0] == "m" and o[1][4] and o[1][0] == R for o in j.ops):
                        used = True; break
                    if j.sf == "PUSH" and j.ops and F._full(j.ops[0]) == R and passed(k, push_key): used = True; break
                    if _esp_arg_store(j, R) and passed(k, lambda st0, st, mm=j.ops[0][1]: m.slot_of(st0, mm)): used = True; break
                    if _defines(j, R): continue
                    work.extend(isucc.get(k, []))
                if used: break
        if used: ev[kind + ":used"].append(i.a)
    ev["_reached"] = sorted(ins[k].a for k in reached)
    return ev


def livein_read_addrs(r):
    """r13: the read addresses the record states in its live-in signature facts (not only pushed; the fact text
    "reads <reg> (all or part) before writing it (<n> qualifying read(s)...)", as the earlier predicate took them)."""
    return {int(ad, 16) for x in r.get("facts", []) if x["kind"] == "signature" and "before writing it (" in x["text"]
            for ad in x["addresses"]}


def call_after_livein_read(ins, summ, reads):
    """r13: a reached call reachable along the tracker's successors from one of `reads` (the record's stated live-in
    read addresses). Raises StopList when a stated address is not a reached instruction start."""
    if not reads: return False
    nr = lambda t: (summ.get(t) or {}).get("returns") is False
    starts, succ, preds, bend = F.blocks(ins, nr)
    _, reach = F._rpo(starts, succ, F._entry(ins)) if starts else ([], set())
    isucc = {}
    for b in starts:
        if b not in reach: continue
        for k in range(b, bend[b] + 1): isucc[k] = [k + 1] if k < bend[b] else [s for s in succ.get(b, []) if s in reach]
    off = sorted(set(reads) - {ins[k].a for k in isucc})
    if off: raise StopList(*off)
    work = [k for k in isucc if ins[k].a in reads]; seen = set()
    while work:
        k = work.pop()
        for s in isucc.get(k, []):
            if s in seen: continue
            seen.add(s)
            if F.is_call(ins[s]): return True
            work.append(s)
    return False


def _neg_this_offsets(r):
    return {int(o, 16) for o in (r.get("this_fields") or {}) if int(o, 16) < 0}


def record_strata(r, ins):
    """The record strata of one export record (set of names)."""
    out = set()
    if "undescribable" in r: return out
    sg = r["signature"]; li = sg.get("live_in") or {}
    for reg, v in li.items():
        if v["only_pushed"]: out.add("only_pushed")
        elif reg in REG5: out |= {"register", f"register:{reg}"}             # Q2: the five named registers only
    if r.get("this_fields"): out.add("this")
    if r.get("arg_fields"): out.add("argument")
    if r.get("reg_access"): out.add("register_access")
    if sg.get("stack_arg_slots") == 0 and any(not v["only_pushed"] for v in li.values()): out.add("no_stack_args_register")
    tk = (r.get("structure") or {}).get("tail_kind")
    if tk: out.add({"entry": "tail_entry", "non-entry": "tail_non_entry", "indirect": "tail_indirect"}[tk])
    # the parent only; the two sub-strata are decided per access by the script (r137_negthis.substrata, Part A ruling
    # r33 / two-part ruling Q-A2; batch B-3); the raw-displacement test that stood here is gone
    if _neg_this_offsets(r): out.add("negative_this_displacement")
    return out


def members(r, ins, summ, raw):
    """(set of stratum / sub-stratum names of part 1, event addresses or None when the replay failed)."""
    out = record_strata(r, ins)
    if "undescribable" in r: return out, {}
    sg = r["signature"]; li = sg.get("live_in") or {}
    init = {"ecx": "this"}
    for reg, v in li.items():
        if not v["only_pushed"]: init[reg] = ("in", reg)
    ev = events(ins, summ, init, bool(sg.get("this_at_entry")), raw)
    if ev is None: return out, None
    out |= {k for k, v in ev.items() if v and not k.startswith("_")}
    if any(not v["only_pushed"] for v in li.values()) and call_after_livein_read(ins, summ, livein_read_addrs(r)):
        out.add("call_after_livein_read")                    # may raise StopList (r13): the caller lists and stops
    return out, ev
