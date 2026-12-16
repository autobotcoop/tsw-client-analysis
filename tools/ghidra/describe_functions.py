"""READ_ONLY: deterministic descriptions (facts, not names) for every function without a formal name.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\describe_functions.py --function-list <function_list_<UTC>.json> [--sample 30]

The function list comes from tools/ghidra/export_function_list.py (the Ghidra project's functions and body ranges, read
only). Every function in it without a formal name gets one record (SOP-REV-001 Section 2A, Rev 1.36, with the Rev 1.37
DRAFT rules implemented for its pre-adoption validation); a function the tool cannot describe gets a record with the
reason. Functions with a formal name get none.

Every fact is re-derivable from the exe's bytes by the rule named next to it; nothing is inferred about intent.
  class      RTTI: the function is bound in exactly one class's vtable (class, object offset, slot)
  signature  stack argument slots read (libsig.measured, the Gate 1 measure) and the ret operand(s); this at entry (ecx
             read before it is written in the entry block); registers live on entry other than ecx (desc_flow.live_in,
             a description-only copy of the Rev 1.33 classification) with their qualifying reads, or "only pushed"
  fields     offsets accessed through `this`, argument k, or a live-in register value, by the forward must-dataflow of
             desc_flow (Rev 1.37 DRAFT): fail-closed calls with proven callee summaries, stack slots by epoch and
             position, stack-address escapes, disagreeing merges dropped
  calls      direct callees with a formal name; counts of unnamed direct callees and indirect calls
  callers    direct callers: count and those with a formal name
  strings    string literals the function itself references (from the decompiled export; game text: local only)
  shape      trivial bodies: empty, thunk, constant return, getter
  structure  blocks, cyclomatic complexity, kind, idioms, returns, tail jump (fail-closed target), exception frame
Record fields: numbered facts with their supporting addresses, the unresolved items, the generation date, the
review-sample id; quarantined (folded) bodies list every known use (fold_gates.uses) instead of one class.
Output (game text inside, never commit): C:\\TSW_Analysis\\descriptions\\descriptions_<stamp>.jsonl (one record per line),
descriptions_<stamp>.meta.json (provenance with the dependency and analysis-state manifest, coverage, known limits)
and sample_<review id>.md (the review sample).
Also descriptions_<stamp>.summaries.json: every callee summary (85,974 functions) in the layout of the game dump
drivers, for the comparison with a measured dump. Runtime (ruling QA1 / QA2 of 2026-11-14): recursion limit 100000,
the run in a thread with a 256 MB - 4096 stack, recorded in the metadata; a run that cannot apply them or exceeds the
limit writes no export, only descriptions_<stamp>.FAILED.json (ROOT_CAUSE_RECURSION_LIMIT_EXCEEDED with the entry).
The same exe, names, function list and tool produce byte-identical records on the same UTC date.
It writes nothing to the Ghidra project and does not modify sop_gates.py."""
import os, re, sys, json, glob, hashlib, argparse, datetime, collections, platform, threading
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sop_gates as S, libsig, desc_flow as F, r137_bar, r137_freeze
import capstone
from capstone import x86

# Export entry-point runtime (reviewer's ruling QA1 / QA2, 2026-11-14): the configuration of the game dump drivers and
# the verifier (r137_verify.py). desc_flow is unchanged by it. A run that cannot apply it, or that still exceeds the
# limit, fails closed with a named reason and writes no export (descriptions_<stamp>.FAILED.json only).
RECURSION_LIMIT = 100000
THREAD_STACK = 256 * 1024 * 1024 - 4096
RECURSION_FAIL = "ROOT_CAUSE_RECURSION_LIMIT_EXCEEDED"


class RecursionStop(Exception):
    """A callee summary exceeded the configured recursion limit (QA2): the function entry is known."""
    def __init__(self, f, exc): super().__init__(f"{f:#x}"); self.f, self.exc = f, exc


class CheckedSummaries(F.Summaries):
    """desc_flow.Summaries unchanged; only a RecursionError in one function's summary is named with its entry."""
    def _summarize(self, f, ins):
        try: return super()._summarize(f, ins)
        except RecursionError as e: raise RecursionStop(f, e) from None

OUT = r"C:\TSW_Analysis\descriptions"
GH = os.path.dirname(os.path.abspath(__file__))
ACCESS = {"r": "reads", "w": "writes", "rw": "reads and writes"}       # Rev 1.36 verbs ("updates" until Rev 1.36)
SELECTION_RULE = "r137-select-1"
KNOWN_LIMITS = [
    "The value tracker (Rev 1.37 DRAFT) follows the block graph as a must-analysis and drops a value at writes, calls "
    "without a proven callee summary, stack-address escapes and disagreeing merges, so it under-reports; indirect and "
    "imported calls end every tracked register value; jump tables are not resolved, so their targets start with "
    "nothing tracked and a callee containing one has no summary; every loss point is listed under the record's "
    "unresolved items.",
    "Register facts: a register read only by a callee (passed on untouched) is not seen; ebp is not a register fact; "
    "ecx read only after a call is not `this` at entry; a register live only through `push` is 'only pushed' and is "
    "not a tracked value.",
    "Entry scans and body-range gaps: the registers live on entry and `this at entry` are found on paths from the "
    "declared entry only; a read beyond a gap between body ranges is on no such path. This is a description-only "
    "rule and a deliberate divergence from Gate 1: sop_gates.live_in_registers is unchanged, starts at the lowest "
    "body address and continues across body-range gaps (measure-only item G1b).",
    "A field offset is not tied to a class layout; a live-in register-relative access (`[edi+0x14]`) does not say "
    "that the register points to an object or which parameter it is.",
    "A negative `this` displacement (`reads this -0x4`) is reported only while the tracker proves the base holds the "
    "entry `this`, only for real memory accesses (never `lea`); it is not a class-member claim and not evidence of "
    "multiple inheritance, a secondary base, a vtordisp adjustment or a complete-object boundary. Negative "
    "displacements from argument and live-in values are not reported.",
    "A structural lead says how the code is built, not what it does.",
    "The structural tail-jump fact is suppressed for multi-range bodies or bodies whose declared entry is not the "
    "first instruction in address order. Callee summaries independently analyze reachable terminal transfers and are "
    "not defined by this structural fact.",
    "Blocks are counted from the function's own instructions as the Ghidra project bounds the function.",
    "String literals come from the decompiled export (decomp_raw); a function without a decompile there has no strings "
    "fact, and a decompile of other body ranges is flagged under unresolved items.",
    "RTTI vtable slots are read by rtti_names.py; the class fact is given only when the function sits in exactly one "
    "class's vtables (quarantined bodies list every use instead).",
    "A description is never a name, a name candidate or naming evidence (SOP Section 2A)."]


def _hx(a): return f"{a:#x}"


def this_at_entry(dins):
    """(at_entry, address) by the Rev 1.36 rule with the Rev 1.37 DRAFT v4 text "This at entry" (reviewer ruling D10,
    2026-11-13), on desc_flow.decode instructions: ecx is `this` at entry only when a full-width ecx read occurs before
    any entry-scan boundary. The scan begins at the function entry and stops BEFORE the earliest of (1) an instruction
    that is the target of a direct jump inside the function (j*, loop*, jecxz; the entry itself included, which gives
    an empty scan) and (2) the first jump, call or ret (the boundary instruction is not scanned: `call ecx`,
    `jmp ecx`, `jmp [ecx*4+table]` do not qualify). `push ecx` is not a read (MSVC reserves stack with it); `xor ecx,
    ecx` and `sub ecx, ecx` are pure writes; an instruction naming ecx reads it when Capstone's register-access set
    reads it (a source, a memory base or index, or a read-modify-write destination: `sub ecx, 8`, `or ecx, -1`,
    `inc ecx`), and writes it when it only writes it (`mov ecx, ..`, `pop ecx`, `movmskps ecx, xmm0`,
    `imul ecx, eax, 5`). Fail closed: before a qualifying full-width read, any read or write of cl/ch/cx (e.g.
    `test cl, cl`, `mov cl, [esp+0xc]`, `movzx ecx, cl`) or an instruction with an implicit ecx use and no explicit
    ecx-family operand (rep string instructions, cpuid, pushal) gives not this at entry."""
    inside = {i.a for i in dins}
    leaders = {i.target for i in dins if (F.is_jump(i) or F.is_cond_direct(i)) and i.target in inside}
    # the scan starts at the declared entry (ruling M1.4), not at the lowest address; no instruction at the entry or a
    # body-range gap before a qualifying read ends it (no synthetic fall-through across a gap): not this at entry
    if not getattr(dins, "entry_decoded", True): return False, None
    e0 = F._entry(dins)
    for k in range(e0, len(dins)):
        i = dins[k]
        if k > e0 and F.gap_after(dins, k - 1): return False, None
        if i.a in leaders: return False, None
        mn, op = i.mn, i.op
        if F.is_call(i) or F.is_jump(i) or F.is_cond_direct(i) or F.is_near_return(i) or F.is_unclassified(i): return False, None
        if i.sf == "PUSH" and op == "ecx": continue
        if mn in ("xor", "sub") and op == "ecx, ecx": return False, None
        if re.search(r"\b(cl|cx|ch)\b", op): return False, None
        if re.search(r"\becx\b", op):
            if "ecx" in i.rd: return True, i.a
            if "ecx" in i.wr: return False, None
        elif "ecx" in i.rd or "ecx" in i.wr: return False, None
    return False, None


# Closed role vocabulary: (rule id, callee-name pattern over the function's formally named direct callees, phrase).
CALL_ROLES = [("calls:_CxxThrowException", r"^_CxxThrowException$", "throws a C++ exception"),
              ("calls:lua_*", r"^luaL?_", "uses the Lua C API"),
              ("calls:__RTDynamicCast", r"^__RTDynamicCast$", "performs a dynamic_cast"),
              ("calls:CodedInputStream", r"^google::protobuf::io::CodedInputStream::", "reads protobuf wire data"),
              ("calls:printf family", r"^(s|f|sn|v|vs|vsn|_sn|_vsn)?printf(_s)?$", "formats text (printf family)"),
              ("calls:atexit", r"^atexit$", "registers an exit handler"),
              ("calls:std::_Lockit", r"^std::_Lockit::_Lockit$", "takes the C++ library lock")]


def roles(d):
    """Ordered behaviour roles (verbs), each with the rule that produced it; at most three. RTTI placement is not a
    verb: it goes into the fingerprint (summary)."""
    out = []
    sh = d.get("shape")
    if sh: out.append(("shape", sh))
    for rid, pat, phrase in CALL_ROLES:
        if any(re.search(pat, n) for n in d["calls"]["named"]): out.append((rid, phrase))
    return out[:3]


def _cut(xs, fmt, n=4):
    return ", ".join(fmt(x) for x in xs[:n]) + (f" (+{len(xs) - n} more)" if len(xs) > n else "")


def _signed(o):
    """'0x14' -> '+0x14'; '-0x4' -> '-0x4' (v4: a negative this displacement keeps its sign, never unsigned)."""
    return o if o.startswith("-") else "+" + o


def _fields_verb(tf, who="this"):
    u = [k for k, v in tf.items() if v == "rw"]; w = [k for k, v in tf.items() if v == "w"]; r = [k for k, v in tf.items() if v == "r"]
    f = _signed
    return "; ".join(x for x in (f"reads and writes {who} {_cut(u, f)}" if u else "", f"writes {who} {_cut(w, f)}" if w else "",
                                 f"reads {who} {_cut(r, f)}" if r else "") if x)


def _regs_verb_one(reg, tf):
    out = []
    for code in ("rw", "w", "r"):
        offs = [o for o, v in tf.items() if v == code]
        if offs: out.append(f"{ACCESS[code]} " + _cut(offs, lambda o: f"[{reg}+{o}]"))
    return "; ".join(out)


def _groups(items, one):
    """At most two groups, then '(+N more)' (Rev 1.37 DRAFT summary format)."""
    items = list(items)
    s = "; ".join(one(k, v) for k, v in items[:2])
    return s + (f" (+{len(items) - 2} more)" if len(items) > 2 else "")


def _args_verb(af): return _groups(af.items(), lambda k, f: _fields_verb(f, f"arg{k}"))


def _regs_verb(ra): return _groups(ra.items(), _regs_verb_one)


def lead(d):
    """(kind, text) of the summary's lead: roles > own strings > this fields > argument fields > live-in register
    accesses (Rev 1.37 DRAFT) > structure > 'function'."""
    rs = [p for _, p in roles(d)]
    if rs: return "role", "; ".join(rs)
    if d.get("strings"): return "strings", "refs " + " / ".join(repr(s[:60]) for s in d["strings"][:2])
    if d.get("this_fields"): return "fields", _fields_verb(d["this_fields"])
    if d.get("arg_fields"): return "arg_fields", _args_verb(d["arg_fields"])
    if d.get("reg_access"): return "reg_access", _regs_verb(d["reg_access"])
    s = d.get("structure")
    for _, test, phrase in STRUCT_LEAD:
        if s and test(s): return "structure", phrase
    return "none", "function"


def _tail_text(s, short=True):
    k = s.get("tail_kind")
    if k == "entry": return f"tail jump to {s['tail_name'] or s['tail_target']}"
    if k == "non-entry": return f"tail jump to address {s['tail_target']}; target function unresolved"
    if k == "indirect": return "indirect tail jump; target unresolved"
    return None


def summary(d):
    """One line: what it does (lead), then the fingerprint."""
    kind, head = lead(d)
    sg = d["signature"]; parts = []
    for c in d.get("class", []):
        parts.append(f"slot {c['slot']} of {c['class']}" + (" (stand-in)" if d.get("class_is_rtti_stand_in") else "")
                     + (f" (object offset {c['offset']:#x})" if c["offset"] else ""))
    parts.append(f"{sg['stack_arg_slots']} stack arg" + ("" if sg["stack_arg_slots"] == 1 else "s") if sg["stack_arg_slots"] is not None else "stack args ?")
    li = sg.get("live_in") or {}
    if li: parts.append("live-in " + "/".join(r + (" (pushed)" if v["only_pushed"] else "") for r, v in li.items()))
    if d.get("this_fields") and kind != "fields": parts.append(_fields_verb(d["this_fields"]))
    if d.get("arg_fields") and kind != "arg_fields": parts.append(_args_verb(d["arg_fields"]))
    if d.get("reg_access") and kind != "reg_access": parts.append(_regs_verb(d["reg_access"]))
    parts.append(f"{d['instructions']} instructions")
    st = d.get("structure") or {}
    if st: parts.append(_struct_fp(st))
    c = d["calls"]; tail = _tail_text(st) if st else None
    if c["named"] or c["unnamed"] or c["indirect"]:
        extra = ", ".join(x for x in (f"{c['unnamed']} unnamed" if c["unnamed"] else "", f"{c['indirect']} indirect" if c["indirect"] else "") if x)
        named = ", ".join(re.sub(r"<.*>", "<>", n) for n in c["named"][:4])
        parts.append("calls " + named + (f" (+{extra})" if named and extra else extra))
    if tail: parts.append(tail)
    if not (c["named"] or c["unnamed"] or c["indirect"] or tail): parts.append("leaf")
    n = d["callers"]["count"]
    parts.append(f"{n} direct caller" + ("" if n == 1 else "s") + (" (vtable dispatch)" if n == 0 and d.get("class") else ""))
    if d.get("strings") and kind != "strings": parts.append("refs " + " / ".join(repr(s[:60]) for s in d["strings"][:2]))
    return head + " · " + " · ".join(parts)


class _CI:
    """One Capstone instruction for the structural tests: `mnemonic` of a control transfer is its token from the closed
    mapping (desc_flow.flow_token; reviewer's ruling PREFIXED_NEAR_RET_CLASSIFICATION, 2026-11-13), so `repz ret` is
    `ret`, and a control transfer outside the mapping is F.UNCLASSIFIED_TOKEN (a block end with no successor, no ret,
    no tail-jump fact); other instructions keep the rendered mnemonic. `text` is the rendered mnemonic (display).
    `xc` is the canonical class (step 3 text S3.11: every control-flow test uses it, never the spelling). `jt`: the
    switch test of S3.11 (ruling Q4 of 2026-11-14 on the step 3a-2 paper): NEAR_INDIRECT_JUMP with a memory operand
    that has an index register with scale 4, from the structured operand, never from the operand text."""
    __slots__ = ("address", "size", "op_str", "mnemonic", "text", "xc", "jt")

    def __init__(self, i):
        self.address, self.size, self.op_str, self.text = i.address, i.size, i.op_str, i.mnemonic
        self.mnemonic = F.flow_token(i)[0] or i.mnemonic
        t = int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None
        self.xc = F.xclass_of(self.mnemonic, i.op_str, t)
        self.jt = False
        if self.xc == "NEAR_INDIRECT_JUMP":
            try: ops = list(i.operands)
            except capstone.CsError:
                d = next(F._MD.disasm(bytes(i.bytes), i.address, 1), None)
                if d is None or d.size != i.size: raise RuntimeError(f"cannot re-decode the instruction at {i.address:#x}")
                ops = list(d.operands)
            self.jt = any(o.type == x86.X86_OP_MEM and o.mem.index != 0 and o.mem.scale == 4 for o in ops)


def _canon(ins):
    return ins if (not ins or isinstance(ins[0], _CI)) else [_CI(i) for i in ins]


def _entry_index(f, ins):
    """Index (in address order) of the instruction at the declared entry `f`; None when no instruction starts there
    (reviewer's ruling 2026-11-13: nothing stands in for a missing entry instruction)."""
    return next((k for k, i in enumerate(ins) if i.address == f), None)


def _entry_window(ins, start, n=4):
    """The SEH-prolog window: the instruction at the declared entry and up to the next n-1 consecutively decoded
    instructions of the same contiguous body range (not continued through a gap, not following branch targets)."""
    if start is None: return []
    out = [ins[start]]
    for i in ins[start + 1:start + n]:
        if i.address != out[-1].address + out[-1].size: break
        out.append(i)
    return out


def _one_range_entry_first(ctx, f, ins):
    """The tail-jump fact's condition: the function body is one contiguous range and the declared entry is the first
    instruction in it."""
    rs = sorted(ctx.get("body", {}).get(f, []))
    return bool(rs) and all(a[1] + 1 == b[0] for a, b in zip(rs, rs[1:])) and bool(ins) and ins[0].address == f


STRUCT_TRAPS = ("int3", "ud2", "hlt")      # ruling B2B-5: fixed list; not broadened without a measured amendment


def structure(ctx, f, ins, entries, names):
    """Structural facts from the instructions alone (no names, no meaning), Rev 1.22, plus the fail-closed tail jump
    of Rev 1.37 DRAFT (tail_kind entry / non-entry / indirect, tail_target, tail_name). Reviewer's rulings on the declared entry,
    2026-11-13: the declared entry `f` is a leader and the loop search starts at its block; blocks and cyclomatic
    complexity are counted over the whole body; the SEH-prolog window is `_entry_window`; the tail-jump fact is given
    only for a body of one contiguous range with the entry first; with no instruction at the entry there is no kind
    and no window result (`entry_missing`), only the whole-body facts; a block ends at a body-range gap and has no
    fall-through edge across it (the next address-ordered instruction is not a successor)."""
    if not ins: return {}
    ins = _canon(ins)
    addrs = {i.address for i in ins}
    tgt = lambda i: int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None
    start = _entry_index(f, ins)
    lead = {ins[0].address} | ({f} if start is not None else set())
    gap = lambda k: k + 1 < len(ins) and ins[k + 1].address != ins[k].address + ins[k].size
    # Leaders (reviewer's rulings B2B-1 / B2B-5, 2026-11-13): the declared entry; targets of direct internal jumps;
    # the decoded instruction following a jump, ret or approved trap form (STRUCT_TRAPS, a fixed list); the first
    # decoded instruction after a sequential-decoding discontinuity (body-range gap or undecoded bytes in a range).
    for k, i in enumerate(ins):
        # jumps by the mapping's token sets (ruling LOOP_FAMILY_EDGE_MISSING, 2026-11-13: loop / loope / loopne are
        # conditional direct jumps for every structural fact), never by a prefix of the token text
        if F.is_jump(i) or F.is_cond_direct(i) or F.is_near_return(i) or F.is_trap(i) or F.is_unclassified(i):
            t = tgt(i)
            if t in addrs: lead.add(t)
            if k + 1 < len(ins): lead.add(ins[k + 1].address)
        if gap(k): lead.add(ins[k + 1].address)        # a block ends at a discontinuity
    succ = collections.defaultdict(list); switch = False; cur = ins[0].address
    for k, i in enumerate(ins):
        if i.address in lead: cur = i.address
        last = k + 1 == len(ins) or ins[k + 1].address in lead
        t = tgt(i)
        if i.jt: switch = True                                              # S3.11 switch test (structured operand)
        if not last or F.is_near_return(i) or F.is_trap(i) or F.is_unclassified(i): continue   # no successor (B2B-5; unclassified transfer)
        nxt = ins[k + 1].address if k + 1 < len(ins) and not gap(k) else None      # no fall-through across a gap
        if F.is_jump(i): succ[cur] += [t] if t in addrs else []
        elif F.is_cond_direct(i): succ[cur] += ([t] if t in addrs else []) + ([nxt] if nxt else [])
        elif nxt: succ[cur].append(nxt)
    root = f
    loop, color, stack = False, {}, ([(root, iter(succ[root]))] if start is not None else [])
    color[root] = 1
    while stack and not loop:
        node, it = stack[-1]
        for s in it:
            if color.get(s) == 1: loop = True; break
            if s not in color: color[s] = 1; stack.append((s, iter(succ[s]))); break
        else: color[node] = 2; stack.pop()
    n = len(lead)
    cond_jumps = sum(1 for i in ins if F.is_cond_direct(i))
    cc = 1 + cond_jumps
    kind = "switch" if switch else "loop" if loop else "branches" if cond_jumps else "straight-line"
    if start is None: kind = None
    calls_self = any(i.xc == "DIRECT_CALL" and tgt(i) == f for i in ins)
    last = ins[-1]; lt = tgt(last)
    plain = _one_range_entry_first(ctx, f, ins)
    # B2B-4: "out of the body" is the body-range test; a jmp to an undecoded address inside an own body range is
    # neither an internal successor nor an out-of-body tail jump (no fact)
    in_ranges = lt is not None and any(lo <= lt <= hi for lo, hi in ctx.get("body", {}).get(f, []))
    tail = plain and F.is_jump(last) and lt is not None and lt not in addrs and not in_ranges
    tail_kind = tail_target = tail_name = None
    if tail:
        tail_target = _hx(lt)
        if lt in entries: tail_kind, tail_name = "entry", names.get(lt)
        else: tail_kind = "non-entry"
    elif plain and F.is_jump(last) and lt is None and not last.jt:
        tail_kind = "indirect"
    seh = any("fs:[0]" in i.op_str for i in ins) or any(F.is_call(i) and tgt(i) in libsig.seh_prologs(ctx)
                                                        for i in _entry_window(ins, start))
    idioms = []
    if any(i.mnemonic.startswith("rep") and ("movs" in i.mnemonic) for i in ins): idioms.append("rep movs")
    if any(i.mnemonic.startswith("rep") and ("stos" in i.mnemonic) for i in ins): idioms.append("rep stos")
    if any(i.mnemonic.startswith("lock") for i in ins): idioms.append("lock")
    if any("xmm" in i.op_str for i in ins): idioms.append("SSE")
    if any(i.mnemonic.startswith("f") for i in ins): idioms.append("x87")
    if any(i.mnemonic in ("div", "idiv") for i in ins): idioms.append("division")
    return {"kind": kind, "blocks": n, "cyclomatic": cc, "rets": sum(1 for i in ins if F.is_near_return(i)),
            "self_recursive": calls_self, "tail_jump": tail or tail_kind == "indirect", "tail_kind": tail_kind,
            "tail_target": tail_target, "tail_name": tail_name, "exception_frame": seh, "idioms": idioms,
            **({"entry_missing": True} if start is None else {})}


def structure_addresses(ctx, f, ins):
    """Supporting addresses of the structure facts, by the same tests as structure()."""
    ins = _canon(ins)
    tgt = lambda i: int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None
    first = lambda test: next((i.address for i in ins if test(i)), None)
    start = _entry_index(f, ins)
    out = {"switch": first(lambda i: i.jt),
           "rep movs": first(lambda i: i.mnemonic.startswith("rep") and "movs" in i.mnemonic),
           "rep stos": first(lambda i: i.mnemonic.startswith("rep") and "stos" in i.mnemonic),
           "lock": first(lambda i: i.mnemonic.startswith("lock")),
           "SSE": first(lambda i: "xmm" in i.op_str),
           "x87": first(lambda i: i.mnemonic.startswith("f")),
           "division": first(lambda i: i.mnemonic in ("div", "idiv")),
           "self": first(lambda i: i.xc == "DIRECT_CALL" and tgt(i) == f),
           "seh": first(lambda i: "fs:[0]" in i.op_str) or next((i.address for i in _entry_window(ins, start) if F.is_call(i)
                                                                 and tgt(i) in libsig.seh_prologs(ctx)), None)}
    out["rets"] = [i.address for i in ins if F.is_near_return(i)]
    out["indirect_jmp"] = [i.address for i in ins if i.xc == "NEAR_INDIRECT_JUMP"]
    return out


STRUCT_LEAD = [("switch", lambda s: s["kind"] == "switch", "dispatches through a jump table"),
               ("rep movs", lambda s: "rep movs" in s["idioms"], "copies memory (rep movs)"),
               ("rep stos", lambda s: "rep stos" in s["idioms"], "fills memory (rep stos)"),
               ("lock", lambda s: "lock" in s["idioms"], "uses atomic (lock) instructions"),
               ("self", lambda s: s["self_recursive"], "calls itself"),
               ("loop", lambda s: s["kind"] == "loop", "contains a loop"),
               ("branches", lambda s: s["kind"] == "branches", "branches"),
               ("straight", lambda s: s["kind"] == "straight-line", "straight-line code")]


def _struct_fp(s):
    x = [(f"{s['kind']}, " if s["kind"] else "") + f"{s['blocks']} block" + ("" if s["blocks"] == 1 else "s") + f", cc {s['cyclomatic']}"]
    if s["idioms"]: x.append("/".join(s["idioms"]))
    if s["rets"] > 1: x.append(f"{s['rets']} returns")
    if s["exception_frame"]: x.append("exception frame")
    return ", ".join(x)


def shape(ins, f=None):
    """Trivial bodies, read from the declared entry `f` (ruling M1.4): `empty` when the instruction at the entry is a
    ret; the one- and two-instruction shapes only when the entry is the first of them."""
    ins = _canon(ins)
    m = [(i.mnemonic, i.op_str) for i in ins]
    if not m: return None
    start = _entry_index(f, ins) if f is not None else 0
    if start is None: return None
    if F.is_near_return(ins[start]): return "empty"
    if start: return None
    if len(m) == 1 and F.is_jump(ins[0]): return f"thunk to {m[0][1]}"
    # B2B-3: every required next instruction is the architectural fall-through successor in the same contiguous
    # decoded sequence; a body-range or undecoded-byte discontinuity suppresses the shape
    if len(m) == 2 and F.is_near_return(ins[1]) and ins[1].address == ins[0].address + ins[0].size:
        if m[0] == ("xor", "eax, eax"): return "returns 0"
        if m[0][0] == "mov" and re.fullmatch(r"eax, (0x[0-9a-f]+|\d+)", m[0][1]): return f"returns constant {m[0][1][5:]}"
        g = re.fullmatch(r"eax, (?:\w+ ptr )?\[ecx(?: \+ (\w+))?\]", m[0][1])
        if m[0][0] in ("mov", "movzx") and g: return f"getter: returns this->field_{g.group(1) or '0'}"
    return None


def _offsets_text(fields, who):
    """One phrase per access kind, every offset listed (the summary shortens; the facts do not)."""
    out = []
    for code in ("rw", "w", "r"):
        offs = [o for o, v in fields.items() if v == code]
        if offs: out.append((code, f"{ACCESS[code]} {who} " + ", ".join(_signed(o) for o in offs), offs))
    return out


def flow_facts(dins, ins, summ, at_entry, stack_slots):
    """Rev 1.37 DRAFT value tracker on one function: (live_in, this_fields, arg_fields, reg_access, where, losses)."""
    li = F.live_in(dins)
    init = {"ecx": "this"}
    for r, v in li.items():
        if not v["only_pushed"]: init[r] = ("in", r)
    acc = collections.defaultdict(lambda: collections.defaultdict(set))
    where = collections.defaultdict(lambda: collections.defaultdict(list)); losses = collections.defaultdict(list)
    kinds = {}                                 # (value, address) -> provenance_kind of a write through unknown ESP

    def rec(kind, *a):
        if kind == "access":
            v, off, k, at = a; acc[v][off].update(k if k != "rw" else "rw"); where[v][off].append(at)
        elif kind == "lost":
            v, cause, at = a; losses[v].append((at, cause))
        elif kind == "provenance_kind":
            v, pk, at = a; kinds[(v, at)] = pk
    nr = lambda t: (summ.get(t) or {}).get("returns") is False
    F.run(dins, "main", summ.get, init, rec, nr)
    norm = lambda s: "".join(sorted(s))
    this_f = {o: norm(s) for o, s in sorted(acc.get("this", {}).items())} if at_entry else {}
    arg_f = {k: {o: norm(s) for o, s in sorted(acc[("arg", k)].items())} for k in sorted(v[1] for v in acc if isinstance(v, tuple) and v[0] == "arg")}
    reg_a = {r: {o: norm(s) for o, s in sorted(acc[("in", r)].items())} for r in sorted(v[1] for v in acc if isinstance(v, tuple) and v[0] == "in")}
    # loss points only for values that exist: this (at entry), arguments up to the stack slots read (or accessed), live-in registers
    keep = lambda v: (v == "this" and at_entry) or (isinstance(v, tuple) and v[0] == "in") or \
        (isinstance(v, tuple) and v[0] == "arg" and ((stack_slots is not None and v[1] <= stack_slots) or v in acc))
    losses = {v: sorted(set(l)) for v, l in losses.items() if keep(v)}
    for (v, at), pk in kinds.items():          # carried with the loss points: (address, cause, provenance_kind)
        if v in losses: losses[v] = [(a, c, pk) if (a == at and c == F.DROP_D7) else (a, c) for a, c, *_ in losses[v]]
    return li, this_f, arg_f, reg_a, where, losses


def _vname(v):
    return "this" if v == "this" else f"arg{v[1]}" if v[0] == "arg" else f"{v[1]} entry"


def facts_and_unresolved(d, f, ins, ctx, cs_sites, callee_of, where, losses, entry_at, struct_at, strings_note,
                         decoded, body_bytes, uses):
    """The numbered facts (each with its kind, text and supporting addresses) and the unresolved items."""
    F_, U = [], []
    add = lambda kind, text, addrs=(), **kw: F_.append({"n": len(F_) + 1, "kind": kind, "text": text,
                                                        "addresses": [_hx(a) for a in addrs], **kw})
    if uses is not None:
        add("quarantine", f"carries the status {uses['status']} (log {uses['log']}); no single name is claimed for this "
                          "body, and each known use is listed separately", [f])
        for u in uses["uses"]:
            add("use", u, [int(x, 16) for x in re.findall(r"(?<![+\w])0x[0-9a-f]+", u) if int(x, 16) >= ctx["B"]])
    for c in d.get("class", []):
        add("class", f"occupies vtable slot {c['slot']} of RTTI class {c['class']} at object offset {c['offset']:#x}"
                     + (" (template or anonymous stand-in class)" if d.get("class_is_rtti_stand_in") else ""))
    sg = d["signature"]
    if sg["stack_arg_slots"] is not None:
        rets = ", ".join(("ret " + r) if r else "ret" for r in sg["rets"]) or "no ret instruction"
        add("signature", f"reads {sg['stack_arg_slots']} stack argument slot" + ("" if sg["stack_arg_slots"] == 1 else "s")
            + f" (Gate 1 measure); returns with {rets}", struct_at["rets"])
    else:
        U.append({"item": "signature", "text": "stack argument slots not measurable by the Gate 1 measure"})
    if sg["this_at_entry"]:
        add("signature", "reads ecx before writing it in the entry block (this at entry)", [entry_at] if entry_at else [])
    for r, v in (sg.get("live_in") or {}).items():
        if v["only_pushed"]:
            add("signature", f"reads {r} before writing it only as a push operand (only pushed: the bytes do not show "
                f"whether the push passes an argument on or reserves stack); pushes: " +
                ", ".join(_hx(p) + (f" (next call {_hx(c)})" if c else "") for p, c in v["pushes"]),
                [p for p, _ in v["pushes"]])
        else:
            add("signature", f"reads {r} (all or part) before writing it ({len(v['reads'])} qualifying read"
                + ("" if len(v["reads"]) == 1 else "s") + (", first 8 listed" if len(v["reads"]) > 8 else "") + ")",
                v["reads"][:8])
    for code, text, offs in _offsets_text(d.get("this_fields", {}), "this"):
        add("this_fields", text, sorted({a for o in offs for a in where["this"][int(o, 16)]}))
    for k, fl in d.get("arg_fields", {}).items():
        for code, text, offs in _offsets_text(fl, f"arg{k}"):
            add("arg_fields", text, sorted({a for o in offs for a in where[("arg", int(k))][int(o, 16)]}))
    for r, fl in d.get("reg_access", {}).items():
        for code in ("rw", "w", "r"):
            offs = [o for o, v in fl.items() if v == code]
            if offs:
                add("reg_access", f"{ACCESS[code]} " + ", ".join(f"[{r}+{o}]" for o in offs) + f" ({r} as on entry)",
                    sorted({a for o in offs for a in where[("in", r)][int(o, 16)]}))
    names = d["calls"]["named"]
    by_name = collections.defaultdict(list)
    for site, t in cs_sites:
        if t is not None and t in callee_of: by_name[callee_of[t]].append((site, t))
    for n in dict.fromkeys(names):
        ss = by_name.get(n, [])
        add("calls", f"calls {n} ({', '.join(_hx(t) for t in sorted({t for _, t in ss}))}) at {len(ss)} call site"
            + ("" if len(ss) == 1 else "s") + " (addresses: the call sites)", [s for s, _ in ss])
    unnamed = sorted({t for _, t in cs_sites if t is not None and t not in callee_of})
    if unnamed:
        add("calls", f"calls {len(unnamed)} unnamed direct callee" + ("" if len(unnamed) == 1 else "s")
            + " (addresses: the callees)", unnamed)
        U.append({"item": "unnamed direct callees", "count": len(unnamed), "addresses": [_hx(a) for a in unnamed]})
    ind = [s for s, t in cs_sites if t is None]
    if ind:
        add("calls", f"calls through {len(ind)} indirect call instruction" + ("" if len(ind) == 1 else "s")
            + " (addresses: the call sites)", ind)
        U.append({"item": "indirect calls", "count": len(ind), "addresses": [_hx(a) for a in ind]})
    cl = d["callers"]
    add("callers", f"{cl['count']} direct caller" + ("" if cl["count"] == 1 else "s")
        + (f"; formally named: {', '.join(cl['named'])}" if cl["named"] else "")
        + (" (vtable dispatch)" if cl["count"] == 0 and d.get("class") else "")
        + (" (addresses: the callers' entries" + (", first 50)" if cl["count"] > 50 else ")") if cl["count"] else ""),
        d["_caller_addrs"][:50])
    for s in d.get("strings", []):
        add("strings", f"references the string literal {s!r}", source="decomp_raw")
    if strings_note: U.append({"item": "strings", "text": strings_note})
    if d.get("shape"): add("shape", f"shape: {d['shape']}", [f])
    s = d.get("structure") or {}
    if s:
        if s.get("entry_missing"):
            U.append({"item": "declared entry", "text": "no instruction decodes at declared entry"})
        add("structure", f"{d['instructions']} instructions; " + (f"{s['kind']}, " if s["kind"] else "") + f"{s['blocks']} basic block"
            + ("" if s["blocks"] == 1 else "s") + f", cyclomatic complexity {s['cyclomatic']}, {s['rets']} ret instruction"
            + ("" if s["rets"] == 1 else "s"), [f])
        if s["kind"] == "switch": add("structure", "dispatches through a jump table (jmp through a scaled table)", [struct_at["switch"]])
        for idm in s["idioms"]: add("structure", f"contains the idiom {idm}", [struct_at[idm]])
        if s["self_recursive"]: add("structure", "calls itself (a direct call to its own entry)", [struct_at["self"]])
        if s.get("tail_kind"): add("structure", "ends with " + _tail_text(s), [ins[-1].address])
        if s["exception_frame"]: add("structure", "sets up an exception frame (fs:[0] access or SEH prolog call)",
                                     [struct_at["seh"]] if struct_at["seh"] else [])
    for a in struct_at["indirect_jmp"]:
        U.append({"item": "indirect jmp", "text": "block successors after this indirect jmp are not followed", "addresses": [_hx(a)]})
    for v in sorted(losses, key=lambda v: (0, 0) if v == "this" else (1, v[1]) if v[0] == "arg" else (2, v[1])):
        pts = losses[v]; c = collections.Counter(p[1] for p in pts)
        item = {"item": "value lost", "value": _vname(v),
                "text": f"the {_vname(v)} value is lost at {len(pts)} point" + ("" if len(pts) == 1 else "s") + " ("
                        + ", ".join(f"{n} {k}" for k, n in sorted(c.items())) + "); it is not followed past them",
                "count": len(pts), "addresses": [_hx(p[0]) for p in pts[:8]]}
        pk = {_hx(p[0]): p[2] for p in pts if len(p) == 3}        # every write-through-unknown-ESP point, not only 8
        if pk: item["provenance_kind"] = pk
        U.append(item)
    if decoded < body_bytes:
        U.append({"item": "disassembly", "text": f"{decoded} of {body_bytes} body bytes decode as instructions; the rest "
                                                 "is not described"})
    return F_, U


def _load_function_list(path):
    raw = open(path, "rb").read()
    fl = json.loads(raw.decode("utf-8"))
    if fl.get("exe_sha256") != S.LOCKED_SHA256:
        raise SystemExit(f"[SCHEMA_MISMATCH] function list exe SHA-256 {fl.get('exe_sha256')} != locked; stopping")
    canon = json.dumps(fl["functions"], sort_keys=True, separators=(",", ":")).encode()
    return fl, hashlib.sha256(canon).hexdigest(), hashlib.sha256(raw).hexdigest()


def _quarantined(names):
    """address -> {status, log} for folded bodies: a quarantine COMMIT log removed the formal name with a QUARANTINED_*
    plate comment (the bracketed code the committer wrote) and the function carries no formal name now."""
    out = {}
    for p in sorted(os.listdir(S.LEDGER)):
        if not re.match(r"(library|fold)_quarantine_log_\d{8}T\d{6}Z_COMMIT\.json$", p): continue
        for e in json.load(open(os.path.join(S.LEDGER, p), encoding="utf-8")).get("entries", []):
            if str(e.get("result", "")).upper() != "QUARANTINED" or not e.get("function_entry"): continue
            a = int(e["function_entry"], 16)
            if a in names: continue
            m = re.search(r"^\[([A-Z_]+)\]", e.get("after_plate_comment") or "", re.M)
            if m and m.group(1).startswith("QUARANTINED"): out[a] = {"status": f"[{m.group(1)}]", "log": p}
            else: out.pop(a, None)
    return out


def _sha(path): return hashlib.sha256(open(path, "rb").read()).hexdigest()


REVIEW_KINDS = ("role", "strings", "fields", "arg_fields", "reg_access", "structure")


def review_pick(recs, review_id, sample, barred=frozenset()):
    """The export's review sample: per lead kind, the kind's pool ordered by SHA-256 of the sample id + address, the
    first max(1, sample // 6). A barred function (r137_bar list) is in no pool (X1); a kind whose pool is smaller than
    its share keeps what it has, as for any small pool (X7)."""
    pick = []
    for kind in REVIEW_KINDS:
        pool = [r for r in recs if r.get("lead") == kind and int(r["function"], 16) not in barred]
        pool.sort(key=lambda r: hashlib.sha256((review_id + r["function"]).encode()).hexdigest())
        pick += pool[:max(1, sample // len(REVIEW_KINDS))]
    return pick


def manifest(fl, fl_sha, fl_file_sha, names_digest, options):
    import capstone
    lib = getattr(getattr(capstone, "_cs", None), "_name", None)
    logs = sorted(glob.glob(os.path.join(S.LEDGER, "*_COMMIT.json")))
    return {"modules_sha256": {m: _sha(os.path.join(GH, m)) for m in ("sop_gates.py", "libsig.py", "fold_gates.py",
                                                                      "desc_flow.py", "rtti_names.py")},
            "python": platform.python_version(), "capstone": capstone.__version__,
            "capstone_native_library": os.path.basename(lib) if lib else None,
            "capstone_native_library_sha256": _sha(lib) if lib and os.path.exists(lib) else None,
            "function_list_file_sha256": fl_file_sha, "function_list_sha256": fl_sha,
            "formal_names_sha256": names_digest,
            "commit_logs": len(logs),
            "commit_log_set_sha256": hashlib.sha256("".join(f"{os.path.basename(p)}\t{_sha(p)}\n" for p in logs).encode()).hexdigest(),
            "function_list_environment": fl.get("environment"),
            "options_sha256": hashlib.sha256(json.dumps(options, sort_keys=True).encode()).hexdigest(),
            "selection_rule": SELECTION_RULE}


def _args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--function-list", required=True, help="function_list_<UTC>.json from export_function_list.py")
    ap.add_argument("--oob-starts", required=True, help="r137_oob_starts_<UTC>.json from r137_oob_starts.py")
    ap.add_argument("--label", default="routine_export", help="export label recorded in the metadata (e.g. "
                    "routine_export_after_20261114_dispatcher_commit); every run is marked r4_check3_export false")
    ap.add_argument("--sample", type=int, default=30)
    ap.add_argument("--bar-list", required=True,
                    help="the known-input-defects appendix (Ledger\\r137_known_input_defects.json); no default (X5)")
    ap.add_argument("--bar-list-sha256", help="the bar list's SHA-256 the freeze record requires (L8); checked if given")
    ap.add_argument("--freeze-record", help="FR1 (step 7b): the freeze record of cast (c16); needs --freeze-record-sha256")
    ap.add_argument("--freeze-record-sha256", help="FR1: the freeze record's SHA-256")
    return ap.parse_args()


def summary_dump(summ, ctx):
    """All callee summaries in the layout of the game dump drivers (next_batch/step3_summ.py): `s` rows cleanup, four
    preservation, returns, reason[, unavailable callees]; `d` every other key (details, contributing reasons)."""
    out = {"desc_flow_sha256": _sha(os.path.join(GH, "desc_flow.py")), "rounds": summ.rounds,
           "proven_no_return": sorted(hex(f) for f in summ.nr), "cycle_members": len(summ.cycle),
           "cycle": sorted(hex(f) for f in summ.cycle), "catch_counts": summ.catch_counts, "oob_counts": summ.oob_counts,
           "external": {hex(f): v for f, v in sorted(summ.external.items())}, "s": {}, "d": {}}
    for f in sorted(ctx["body"]):
        s = summ.get(f)
        out["s"][hex(f)] = [s["cleanup"]] + [bool(s["pres"][r]) for r in F.SAVED] + [s["returns"], s.get("reason")] + \
            ([s.get("unavailable_callees")] if "unavailable_callees" in s else [])
        d = {k: v for k, v in s.items() if k not in ("pres", "cleanup", "returns", "reason", "unavailable_callees", "external_entrypoints")}
        if d: out["d"][hex(f)] = d
    return out


def main(a, rt):
    fl, fl_sha, fl_file_sha = _load_function_list(a.function_list)
    ctx = S.context(); rn = ctx["rn"]; names = S._formal_names(ctx); own = ctx["own"]
    idx_body = ctx["body"]                                              # the decompiled export's ranges (strings source)
    proj = {int(x["entry"], 16): x for x in fl["functions"] if not x["external"]}
    ctx["body"] = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]] for f, x in proj.items() if x["body"]}
    ud = {f for f, x in proj.items() if x["source"] == "USER_DEFINED"}
    if ud != set(names):
        raise SystemExit(f"[STOP] project USER_DEFINED ({len(ud)}) != formal names from the COMMIT logs ({len(names)}): "
                         f"{len(ud - set(names))} extra, {len(set(names) - ud)} missing; export a fresh function list")
    universe = sorted(f for f in proj if f not in names)
    # FR1 / FR2 (step 7b, cast (c22)): the freeze record, checked before the bar list is loaded; its bar-list SHA-256 is the
    # one the loader requires (L8) and its function-list file hash must be the given list's; any difference -> STOP (X6)
    frz, required = None, a.bar_list_sha256
    if getattr(a, "freeze_record", None) or getattr(a, "freeze_record_sha256", None):
        fr, frz = r137_freeze.load(a.freeze_record, a.freeze_record_sha256)
        r137_freeze.check(fr, None, fl_file_sha, a.bar_list_sha256)
        required = fr["bar_list"]["sha256"]
    # the bar list, loaded before anything is computed or written: any loader stop ends the run with no file (X6)
    bar = r137_bar.load(a.bar_list, a.function_list, names, required_sha256=required)
    entries = set(ctx["body"])
    tool_sha = _sha(os.path.abspath(__file__))
    names_digest = hashlib.sha256("\n".join(f"{k:#x}\t{v}" for k, v in sorted(names.items())).encode()).hexdigest()
    review_id = hashlib.sha256(f"{tool_sha}|{S.LOCKED_SHA256}|{fl_sha}|{names_digest}".encode()).hexdigest()[:16]
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    quar = _quarantined(names)
    if quar:
        import fold_gates
    print("callee summaries ...", flush=True)
    F.add_relocations(ctx, S.P("TheSecretWorldDX11.exe"))             # parsed catch continuations (ruling M1.3)
    F.add_oob_starts(ctx, a.oob_starts, S.LOCKED_SHA256)                # out-of-body sources (decision 2026-11-13)
    summ = CheckedSummaries(ctx, entries, progress=lambda s: print("  " + s, flush=True))
    if summ.catch_counts is None: raise SystemExit("[STOP] catch continuations were not evaluated (no relocations)")
    if summ.oob_counts is None: raise SystemExit("[STOP] out-of-body sources were not evaluated (no start list)")
    callers = collections.defaultdict(set); sites = {}
    for f in ctx["body"]:
        ss = []
        for i in S.instructions(ctx, f):
            if F.FLOW_IDS.get(i.id) == "call":                          # by the decoder's instruction id
                try: ss.append((i.address, int(i.op_str, 16)))
                except ValueError: ss.append((i.address, None))
        sites[f] = ss
        for _, t in ss:
            if t is not None: callers[t].add(f)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"); rt["stamp"] = stamp
    os.makedirs(OUT, exist_ok=True)
    recs, undesc = [], []
    print("records ...", flush=True)
    for n, f in enumerate(universe):
        if n % 10000 == 0: print(f"  {n}/{len(universe)}", flush=True)
        d = {"function": _hx(f), "exe_sha256": S.LOCKED_SHA256, "tool_sha256": tool_sha,
             "function_list_sha256": fl_sha, "generated": today, "review_sample": review_id}
        ins = sorted(S.instructions(ctx, f), key=lambda i: i.address)
        if not proj[f]["body"]:
            d["undescribable"] = "the project gives the function no body ranges"
        elif not ins:
            d["undescribable"] = "no instruction decodes at the start of the function's body"
        if "undescribable" in d:
            recs.append(d); undesc.append(d); continue
        b = sorted(set(rn.vt_slots.get(f, ())))
        if len({x[0] for x in b}) == 1 and f not in quar:
            d["class"] = [{"class": c, "offset": o, "slot": s} for c, o, s in b]
            if S._CD_PLACEHOLDER.search(b[0][0]): d["class_is_rtti_stand_in"] = True
        meas = libsig.measured(ctx, f)
        dins = F.decode(ctx, f)
        at_entry, entry_at = this_at_entry(dins)
        try:
            li, this_f, arg_f, reg_a, where, losses = flow_facts(dins, ins, summ, at_entry, meas[0] if meas else None)
        except RuntimeError as e:
            d["undescribable"] = f"value tracker: {e}"; recs.append(d); undesc.append(d); continue
        d["signature"] = {"stack_arg_slots": meas[0] if meas else None, "rets": sorted(meas[1]) if meas else None,
                          "this_at_entry": at_entry,
                          "live_in": {r: {"only_pushed": v["only_pushed"]} for r, v in li.items()}}
        if this_f: d["this_fields"] = {f"{o:#x}": v for o, v in this_f.items()}
        if arg_f: d["arg_fields"] = {str(k): {f"{o:#x}": v for o, v in fl_.items()} for k, fl_ in arg_f.items()}
        if reg_a: d["reg_access"] = {r: {f"{o:#x}": v for o, v in fl_.items()} for r, fl_ in reg_a.items()}
        cs = sites.get(f, [])
        targets = {t for _, t in cs if t is not None}
        nc = sorted(t for t in targets if t in names)
        d["calls"] = {"named": [names[t] for t in nc], "unnamed": len(targets) - len(nc), "indirect": sum(1 for _, t in cs if t is None)}
        cl = sorted(callers.get(f, set()))
        d["callers"] = {"count": len(cl), "named": sorted(names[g] for g in cl if g in names)[:10]}
        d["_caller_addrs"] = cl
        strings_note = None
        if f not in idx_body:
            strings_note = "no decompile in the decompiled export: string literals not available"
        else:
            if own.get(f): d["strings"] = [s.strip()[:120] for s in own[f][:8]]
            if sorted(idx_body[f]) != sorted(ctx["body"][f]):
                strings_note = "the decompiled export used other body ranges than the project: string literals may differ"
        sh = shape(ins, f)
        if sh: d["shape"] = sh
        d["instructions"] = len(ins); d["structure"] = structure(ctx, f, ins, entries, names)
        d["roles"] = [{"role": p, "rule": r} for r, p in roles(d)]; d["lead"] = lead(d)[0]; d["summary"] = summary(d)
        decoded = sum(i.size for i in ins); body_bytes = sum(e - s + 1 for s, e in ctx["body"][f])
        uses = None
        if f in quar:
            uses = dict(quar[f]); uses["uses"] = fold_gates.uses(ctx, f)
            d["quarantine"] = {"status": uses["status"], "log": uses["log"]}
        live_detail = {r: v for r, v in li.items()}
        d["signature"]["live_in"] = {r: {"only_pushed": v["only_pushed"]} for r, v in li.items()}
        sg_full = dict(d["signature"]); sg_full["live_in"] = live_detail
        dd = dict(d); dd["signature"] = sg_full
        d["facts"], d["unresolved"] = facts_and_unresolved(
            dd, f, ins, ctx, cs, {t: names[t] for t in nc}, where, losses, entry_at,
            structure_addresses(ctx, f, ins), strings_note, decoded, body_bytes, uses)
        del d["_caller_addrs"]
        recs.append(d)
    # review sample (Rev 1.36: identifier recorded in every record; the members are flagged); barred functions are not
    # in any kind's pool (ruling 1dcf9c71 r65 (b); Fable's CASE TABLE X1); their records stay in the export (X2)
    kinds = REVIEW_KINDS
    pick = review_pick(recs, review_id, a.sample, bar.addresses)
    members = {r["function"] for r in pick}
    # every output is written as <name>.tmp and renamed only when all are complete (QA2: no partial export)
    path = os.path.join(OUT, f"descriptions_{stamp}.jsonl")
    with open(path + ".tmp", "w", encoding="utf-8", newline="\n") as out:
        for r in recs:
            if r["function"] in members: r["review_sample_member"] = True
            out.write(json.dumps(r) + "\n")
    out_sha = _sha(path + ".tmp")
    spath_s = os.path.join(OUT, f"descriptions_{stamp}.summaries.json")
    json.dump(summary_dump(summ, ctx), open(spath_s + ".tmp", "w"))
    exe_sha = _sha(S.P("TheSecretWorldDX11.exe"))
    if exe_sha != S.LOCKED_SHA256: raise SystemExit(f"[STOP] target SHA-256 {exe_sha} != {S.LOCKED_SHA256}")
    runtime = dict(rt, exporter_sha256=tool_sha, desc_flow_sha256=_sha(os.path.join(GH, "desc_flow.py")),
                   target_sha256=exe_sha, function_list_file_sha256=fl_file_sha, function_list_sha256=fl_sha,
                   oob_starts_file_sha256=_sha(a.oob_starts), recursion_limit_in_effect=sys.getrecursionlimit())
    runtime.pop("stamp", None)
    named_recs = sum(1 for r in recs if int(r["function"], 16) in names)
    cov = {"project_functions": len(proj), "formal_names": len(names), "unnamed_functions": len(universe),
           "records": len(recs), "records_for_named_functions": named_recs, "undescribable": len(undesc),
           "undescribable_by_reason": dict(collections.Counter(r["undescribable"] for r in undesc)),
           "quarantined_bodies": len(quar), "lead": dict(collections.Counter(r.get("lead", "undescribable") for r in recs)),
           "records_with_unresolved_items": sum(1 for r in recs if r.get("unresolved")),
           "strings_not_available": sum(1 for r in recs for u in r.get("unresolved", []) if u["item"] == "strings" and "not available" in u["text"]),
           "strings_other_body_ranges": sum(1 for r in recs for u in r.get("unresolved", []) if u["item"] == "strings" and "other body" in u["text"]),
           "summaries": {"functions": len(summ.s),
                         "returns": dict(collections.Counter(str(v["returns"]) for v in summ.s.values())),
                         "cleanup_proven": sum(1 for v in summ.s.values() if v["cleanup"] is not None),
                         "preserves": {r: sum(1 for v in summ.s.values() if v["pres"][r]) for r in F.SAVED},
                         "reasons": dict(collections.Counter(str(v["reason"]) for v in summ.s.values()))}}
    options = {"sample": a.sample, "function_list": os.path.basename(a.function_list)}
    meta = {"export": os.path.basename(path), "export_sha256": out_sha, "stamp_utc": stamp, "generated": today,
            "export_label": a.label, "r4_check3_export": False,
            "summaries": os.path.basename(spath_s), "summaries_sha256": _sha(spath_s + ".tmp"), "runtime": runtime,
            "sop": "SOP-REV-001 Section 2A: Rev 1.36 with the Rev 1.37 DRAFT rules (pre-adoption validation run)",
            "tool": "tools/ghidra/describe_functions.py", "tool_sha256": tool_sha,
            "exe_sha256": S.LOCKED_SHA256, "function_list": os.path.basename(a.function_list),
            "function_list_sha256": fl_sha, "function_list_sha256_rule": "SHA-256 of the canonical JSON (sorted keys, no "
            "spaces) of the function list's 'functions' array", "formal_names_sha256": names_digest,
            "manifest": dict(manifest(fl, fl_sha, fl_file_sha, names_digest, options),
                             bar_list_file=os.path.basename(a.bar_list), bar_list_sha256=bar.sha256,
                             bar_list_module_sha256=_sha(os.path.join(GH, "r137_bar.py"))),
            "barred": bar.block(), "freeze_record": frz,                     # FR1 / FR3: {file, sha256} or null
            "review_sample": review_id, "review_sample_members": [r["function"] for r in pick],
            "coverage": cov, "undescribable": [{"function": r["function"], "reason": r["undescribable"]} for r in undesc],
            "out_of_body_starts": dict(ctx["oob_meta"], file=os.path.basename(a.oob_starts), counts=summ.oob_counts),
            "known_limits": KNOWN_LIMITS}
    mpath = os.path.join(OUT, f"descriptions_{stamp}.meta.json")
    json.dump(meta, open(mpath + ".tmp", "w", encoding="utf-8", newline="\n"), indent=1)
    md = [f"# Description review sample {review_id}", "",
          f"- Export: {os.path.basename(path)} (sha256 {out_sha})", f"- Tool sha256: {tool_sha}",
          f"- Selection: {max(1, a.sample // len(kinds))} records per lead kind ({', '.join(kinds)}), ordered by SHA-256 "
          "of the sample id + address", ""]
    for r in pick:
        md.append(f"## {r['function']} ({r['lead']})"); md.append(f"**{r['summary']}**")
        for x in r["facts"]: md.append(f"{x['n']}. [{x['kind']}] {x['text']}" + (f" @ {', '.join(x['addresses'][:8])}" if x["addresses"] else ""))
        for u in r["unresolved"]: md.append(f"- unresolved: {u['item']}: " + (u.get("text") or f"{u.get('count')}") + (f" @ {', '.join(u['addresses'][:8])}" if u.get("addresses") else ""))
        md.append("")
    spath = os.path.join(OUT, f"sample_{review_id}.md")
    open(spath + ".tmp", "w", encoding="utf-8", newline="\n").write("\n".join(md))
    for p in (path, spath_s, spath, mpath): os.replace(p + ".tmp", p)          # the metadata last
    print("coverage:", json.dumps(cov))
    print(f"review sample {review_id}: {len(pick)} records")
    print(f"{path}\nsha256 {out_sha}\n{spath_s}\n{mpath}\n{spath}")


def _fail(rt, reason, **kw):
    """Fail closed (QA2): no export; a failure record descriptions_<stamp>.FAILED.json; exit status 2."""
    stamp = rt.get("stamp") or datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for p in glob.glob(os.path.join(OUT, f"*{stamp}*.tmp")) + (glob.glob(os.path.join(OUT, "sample_*.md.tmp"))):
        os.remove(p)
    rec = dict({"status": "FAILED_INCOMPLETE", "reason": reason, "stamp_utc": stamp, "function_entry": None,
                "configured_recursion_limit": RECURSION_LIMIT, "configured_thread_stack_size": THREAD_STACK,
                "exporter_sha256": _sha(os.path.abspath(__file__)), "desc_flow_sha256": _sha(os.path.join(GH, "desc_flow.py")),
                "runtime": {k: v for k, v in rt.items() if k != "stamp"}}, **kw)
    os.makedirs(OUT, exist_ok=True)
    p = os.path.join(OUT, f"descriptions_{stamp}.FAILED.json")
    json.dump(rec, open(p, "w", encoding="utf-8", newline="\n"), indent=1)
    print(f"[STOP] {reason}: no export written; {p}", flush=True)
    sys.exit(2)


def run(a=None, limit=RECURSION_LIMIT, stack=THREAD_STACK, target=None):
    """Apply the runtime configuration, then run `target` (main) in a thread with the configured stack. No fallback to
    the default stack or limit. Returns normally only when the run completed."""
    a = a or _args(); target = target or main
    rt = {"python_version": platform.python_version(), "recursion_limit": limit, "requested_thread_stack_size": stack}
    sys.setrecursionlimit(limit)
    if sys.getrecursionlimit() != limit: _fail(rt, "EXPORT_RECURSION_LIMIT_NOT_APPLIED")
    try:
        threading.stack_size(stack)
    except (ValueError, RuntimeError) as e:
        _fail(rt, "EXPORT_THREAD_STACK_NOT_APPLIED", exception_type=type(e).__name__, exception_message=str(e))
    if threading.stack_size() != stack: _fail(rt, "EXPORT_THREAD_STACK_NOT_APPLIED", applied=threading.stack_size())
    res = {}

    def body():
        try:
            target(a, rt)
        except RecursionStop as e:
            res["fail"] = dict(reason=RECURSION_FAIL, function_entry=hex(e.f), phase="callee summaries",
                               exception_type=type(e.exc).__name__, exception_message=str(e.exc))
        except RecursionError as e:
            res["fail"] = dict(reason=RECURSION_FAIL, phase="after the callee summaries",
                               exception_type=type(e).__name__, exception_message=str(e))
        except SystemExit as e:
            res["exit"] = e.code
        except BaseException as e:
            res["fail"] = dict(reason="EXPORT_FAILED", exception_type=type(e).__name__, exception_message=str(e)[:2000])
    t = threading.Thread(target=body, name="describe_functions")
    try:
        t.start()
    except RuntimeError as e:
        rt["thread_start_result"] = f"NOT_STARTED: {e}"
        _fail(rt, "EXPORT_THREAD_NOT_STARTED", exception_type=type(e).__name__, exception_message=str(e))
    rt["thread_start_result"] = "STARTED"
    t.join()
    threading.stack_size(0)
    if "fail" in res: _fail(rt, **res["fail"])
    if res.get("exit") not in (None, 0):
        if isinstance(res["exit"], str): print(res["exit"], flush=True)
        _fail(rt, "EXPORT_STOPPED", exception_type="SystemExit", exception_message=str(res["exit"]))


if __name__ == "__main__":
    run()
