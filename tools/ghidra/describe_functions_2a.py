"""READ_ONLY: deterministic descriptions (facts, not names) for every unnamed function.

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\describe_functions_2a.py
        --function-list <function_list_<UTC>.json> [--sample 30]

"Unnamed" is: without a formal name. The function list comes from
tools/ghidra/export_function_list.py (the Ghidra project's functions and body ranges, read
only). Every function in it without a formal name gets one record (SOP-REV-001 Rev 1.36
Section 2A); a function the tool cannot describe gets a record with the reason. Functions with
a formal name get none.

Every fact is re-derivable from the exe's bytes by the rule named next to it; nothing is
inferred about intent.
  class      RTTI: the function is bound in exactly one class's vtable (class, object offset,
             slot)
  signature  stack argument slots read (libsig.measured, the Gate 1 measure) and the ret
             operand(s); this_at_entry: ecx is read before it is written in the entry block
  fields     offsets read / written / read and written through `this` (ecx at entry, registers
             copied from it, stack slots it was saved to) and through registers loaded from a
             stack argument
  calls      direct callees with a formal name; counts of unnamed direct callees and indirect
             calls
  callers    direct callers: count and those with a formal name
  strings    string literals the function itself references (from the decompiled export; game
             text: local only)
  shape      trivial bodies: empty, thunk, constant return, getter
  structure  blocks, cyclomatic complexity, kind, idioms, returns, tail jump, exception frame
             (Rev 1.22)
Rev 1.36 record fields: numbered facts with their supporting addresses, the unresolved items,
the generation date, the review-sample id; quarantined (folded) bodies list every known use
(fold_gates.uses) instead of one class.
Output (game text inside, never commit):
C:\\TSW_Analysis\\descriptions\\descriptions_<stamp>.jsonl (one record per line),
descriptions_<stamp>.meta.json (provenance, coverage, known limits) and sample_<review id>.md
(the review sample).
The same exe, names, function list and tool produce byte-identical records on the same UTC
date. It writes nothing to the Ghidra project.
"""
import argparse
import collections
import datetime
import hashlib
import json
import os
import re
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import libsig
import sop_gates as S

# describe_functions_2a.py began as the bytes of next_batch describe_functions_r136_e2fixed.py
# (SHA-256 0c83bb01...) with the fact kind "assert source-file component" (SOP-REV-001 Rev
# 1.41, Section 2A) added; it was then restyled without a change of what it writes (step R0)
# and brought to the rule of Rev 1.44.
COMPONENT_MODULE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "desc_source_component.py")
COMPONENT_MODULE_SHA256 = "e0374d2c3f6def2a853fc16149561a900319adc13c8fa5d18b1f981defd1dbfe"
SOURCE_LIMITS = [
    "The assert source-file component is withheld for a function to which a coverage hold of "
    "Section 2A applies (UNRESOLVED_BOUNDARY, WIDE_VALUE, CALL_FORM, OPERAND_FORM); such a "
    "function has no fact of the kind.",
    "The entry guard of the assert call form does not see an entry that is only computed "
    "while the program runs."]


def load_component(path):
    """Return the module made from the very bytes whose SHA-256 is the one named here, or stop.

    It is never taken through the interpreter's import, which may execute a stored copy.
    """
    with open(path, "rb") as handle:
        data = handle.read()
    found = hashlib.sha256(data).hexdigest()
    if found != COMPONENT_MODULE_SHA256:
        raise SystemExit(f"[STOP] {os.path.basename(path)}: SHA-256 {found} "
                         f"is not the one of this tool ({COMPONENT_MODULE_SHA256})")
    module = types.ModuleType("desc_source_component")
    module.__file__ = path
    exec(compile(data, path, "exec"), module.__dict__)
    return module


SC = load_component(COMPONENT_MODULE)


def read_values(data):
    """Return the string values and relocations of the program's bytes, or stop."""
    try:
        sections, relocated = SC.read_program(data)
    except SC.RelocationError as error:
        raise SystemExit(
            f"[STOP] the base relocation table cannot be read: {error}") from error
    return SC.find_values(sections, relocated)


def make_targets(bodies, take):
    """Return the direct targets of the functions of the function list, or stop.

    bodies: entry -> body ranges, of every function of the list; take(entry) gives its
    instructions. A function without a range, or whose bytes do not all decode, stops the run.
    """
    targets = set()
    for entry, ranges in bodies.items():
        ins = take(entry)
        if not ins or sum(one.size for one in ins) != sum(e - s + 1 for s, e in ranges):
            raise SystemExit(f"[STOP] {_hx(entry)}: its instructions cannot be taken, so the "
                             "direct targets of the function list are not whole")
        targets |= SC.direct_targets(ins)
    return targets


def take_result(function, result):
    """Return the module's result for a function; stop where a comparison was not made."""
    if result.state == "FAILED":
        raise SystemExit(f"[STOP] {function}: a comparison that the entry guard of the assert "
                         "call form requires was not made")
    return result


def tally(results):
    """Return the metadata entry of a run: function -> its result, None if not described."""
    given = [one for one in results.values() if one is not None]
    held = [one.holds for one in given if one.state == "WITHHELD"]
    several = collections.Counter(one for one in held if len(one) > 1)
    return {"scope": len(results),
            "eligible": sum(one.state == "FACT" for one in given),
            "determinate_no_fact": sum(one.state == "NONE" for one in given),
            "withheld": len(held),
            "not_described": len(results) - len(given),
            "reasons": {name: sum(name in one for one in held) for name in SC.HOLDS},
            "combinations": {"+".join(names): several[names] for names in sorted(several)}}


def component_metadata(results):
    """Return the fields of the metadata that the kind bears on."""
    return {"assert_source_component": tally(results),
            "known_limits": [*KNOWN_LIMITS, *SOURCE_LIMITS]}


def withheld_functions(results):
    """Return {reason: the functions it applies to}, in the order of the run."""
    return {name: [function for function, one in results.items()
                   if one is not None and name in one.holds] for name in SC.HOLDS}


def add_component(record, result):
    """Return the record with the fact as its last fact, or unchanged."""
    if result.fact is None:
        return record
    fact = {"n": len(record["facts"]) + 1, **result.fact}
    return {**record, "facts": [*record["facts"], fact]}


OUT = r"C:\TSW_Analysis\descriptions"
MEM = re.compile(r"(?:(byte|word|dword|qword) ptr )?\[(e\w\w)(?: \+ (0x[0-9a-f]+|\d+))?\]")
STORE = {"mov", "movss", "movsd", "movaps", "movups", "movapd", "movupd", "movq", "movd",
         "movdqa", "movdqu", "movlps", "movhps", "fst", "fstp", "fist", "fistp", "fisttp",
         "fnstcw", "fstcw", "fnstsw", "stosd", "stosb"}
RMW = {"add", "sub", "and", "or", "xor", "adc", "sbb", "inc", "dec", "neg", "not", "shl",
       "shr", "sar", "sal", "rol", "ror", "rcl", "rcr", "xchg", "xadd", "cmpxchg", "bts",
       "btr", "btc"}
WRITERS = ("mov", "movzx", "movsx", "lea", "add", "sub", "and", "or", "xor", "inc", "dec",
           "shl", "shr", "sar", "imul", "neg", "not", "pop")
# Rev 1.36 verbs ("updates" until Rev 1.36)
ACCESS = {"r": "reads", "w": "writes", "rw": "reads and writes"}
KNOWN_LIMITS = [
    "The this and argument trackers are linear (they do not follow the control-flow graph) "
    "and stop at writes and calls, so they under-report and do not guess; each stop is listed "
    "under the record's unresolved items (also for an argument with no field access before "
    "the stop). A stack slot holding `this` is identified by its entry-relative position; "
    "when esp changes by an amount not known, esp-relative slots are dropped. `mov r, r` and "
    "`lea r, [r]` do not end tracking.",
    "A field offset is not tied to a class layout.",
    "A structural lead says how the code is built, not what it does.",
    "Blocks are counted from the function's own instructions as the Ghidra project bounds the "
    "function.",
    "String literals come from the decompiled export (decomp_raw); a function without a "
    "decompile there has no strings fact, and a decompile of other body ranges is flagged "
    "under unresolved items.",
    "RTTI vtable slots are read by rtti_names.py; the class fact is given only when the "
    "function sits in exactly one class's vtables (quarantined bodies list every use "
    "instead).",
    "A description is never a name, a name candidate or naming evidence (SOP Rev 1.36 Section "
    "2A)."]


def _hx(a):
    return f"{a:#x}"


def _self_move(mn, op):
    """Return whether an instruction leaves its register as it is.

    mov r, r / lea r, [r] (alignment padding such as `mov edi, edi`).
    """
    m = re.fullmatch(r"(e\w\w), (?:(e\w\w)|\[(e\w\w)\])", op)
    return bool(m) and ((mn == "mov" and m.group(2) == m.group(1))
                        or (mn == "lea" and m.group(3) == m.group(1)))


def ret_pop(ctx, cache, t):
    """Return the bytes a direct callee removes from the stack on return, or None.

    They are the operand of its ret instructions; None when it has no ret or rets with
    different operands (then the caller's stack position after the call is not known).
    """
    if t not in cache:
        rs = ({i.op_str for i in S.instructions(ctx, t) if i.mnemonic == "ret"}
              if t in ctx["body"] else set())
        cache[t] = int(next(iter(rs)) or "0", 0) if len(rs) == 1 else None
    return cache[t]


def this_facts(ins, pop_of=lambda t: None):
    """Track `this` linearly, in the Rev 1.18 style.

    Returns (this_at_entry, {offset: 'r'|'w'|'rw'}, {offset: [instruction addresses]},
    entry_read_address, stop); stop = (address, 'write'|'call') where the last register or
    slot holding `this` was lost, or None. A stack slot is identified by its position:
    ebp-relative as written; esp-relative as the entry-relative position (esp changes by
    push/pop, add/sub esp with a constant, and calls by the callee's ret operand from pop_of);
    after `and esp, mask` positions are counted afresh; when esp changes by an amount not known
    (an indirect call, a callee with no single ret operand, any other write to esp) the esp
    slots are dropped.
    """
    this, slots, entry_open, at_entry, entry_at, stop = {"ecx"}, set(), True, False, None, None
    gen, delta = 0, 0
    acc = collections.defaultdict(set)
    where = collections.defaultdict(list)

    def slot(base, sign, disp):
        d = int(disp, 0) * (1 if sign == "+" else -1)
        return ("ebp", d) if base == "ebp" else (gen, delta + d)

    for i in ins:
        mn, op = i.mnemonic, i.op_str
        if entry_open:
            if mn == "push" and op == "ecx":
                pass  # MSVC reserves 4 stack bytes with push ecx: not a use of this
            elif re.search(r"\becx\b", op) and not (
                    mn in WRITERS and op.startswith("ecx,") and "ecx" not in op[4:]):
                at_entry = True
                entry_open = False
                entry_at = i.address
            elif op.startswith("ecx,") or mn == "call" or mn.startswith(("j", "ret")):
                entry_open = False
        held = bool(this or slots)
        for m in MEM.finditer(op):
            reg = m.group(2)
            if reg in this:
                off = int(m.group(3), 0) if m.group(3) else 0
                first = op.startswith(m.group(0))
                if mn == "lea":
                    continue  # address computation, no access
                if first and (mn in STORE or mn.startswith("set")):
                    acc[off].add("w")
                elif first and mn in RMW:
                    acc[off].update("rw")
                else:
                    acc[off].add("r")  # every other memory operand is read
                where[off].append(i.address)
        cause = None
        if mn == "mov":
            sm = re.match(r"^dword ptr \[(e[bs]p) ([-+]) (0x[0-9a-f]+)\], (e\w\w)$", op)
            lm = re.match(r"^(e\w\w), dword ptr \[(e[bs]p) ([-+]) (0x[0-9a-f]+)\]$", op)
            mm = re.match(r"^(e\w\w), (e\w\w)$", op)
            if sm:
                (slots.add if sm.group(4) in this else slots.discard)(slot(*sm.group(1, 2, 3)))
                cause = "write"
            elif lm:
                (this.add if slot(*lm.group(2, 3, 4)) in slots else this.discard)(lm.group(1))
                cause = "write"
            elif mm:
                (this.add if mm.group(2) in this else this.discard)(mm.group(1))
                cause = "write"
        if cause is None:
            if mn == "call":
                this -= {"ecx", "eax", "edx"}
                cause = "call"
            elif _self_move(mn, op):
                cause = "self"
            else:
                w = re.match(r"^(e\w\w)(,|$)", op)
                if w and mn in WRITERS:
                    this.discard(w.group(1))
                    cause = "write"
        # stack position after the instruction
        if mn == "push":
            delta -= 4
        elif mn == "pop":
            delta += 4
        elif mn == "call":
            t = int(op, 16) if re.fullmatch(r"0x[0-9a-f]+", op) else None
            p = pop_of(t) if t is not None else None
            if p is None:
                delta = None
            else:
                delta += p
        elif mn in ("add", "sub") and re.fullmatch(r"esp, (0x[0-9a-f]+|\d+)", op):
            delta += int(op[5:], 0) * (1 if mn == "add" else -1)
        elif mn == "and" and re.fullmatch(r"esp, 0x[0-9a-f]+", op):
            gen += 1
            delta = 0
        elif op.startswith("esp,") or mn in ("leave", "pushal", "popal", "pushfd", "popfd"):
            delta = None
        if delta is None:
            slots = {s for s in slots if s[0] == "ebp"}
            gen += 1
            delta = 0
            if cause is None:
                cause = "write"
        if held and not (this or slots) and stop is None:
            stop = (i.address, "write" if cause in (None, "self") else cause)
    return (at_entry, {o: "".join(sorted(v)) for o, v in sorted(acc.items())},
            {o: where[o] for o in sorted(acc)}, entry_at, stop)


# Closed role vocabulary: (rule id, callee-name pattern over the function's formally named
# direct callees, phrase).
CALL_ROLES = [
    ("calls:_CxxThrowException", r"^_CxxThrowException$", "throws a C++ exception"),
    ("calls:lua_*", r"^luaL?_", "uses the Lua C API"),
    ("calls:__RTDynamicCast", r"^__RTDynamicCast$", "performs a dynamic_cast"),
    ("calls:CodedInputStream", r"^google::protobuf::io::CodedInputStream::",
     "reads protobuf wire data"),
    ("calls:printf family", r"^(s|f|sn|v|vs|vsn|_sn|_vsn)?printf(_s)?$",
     "formats text (printf family)"),
    ("calls:atexit", r"^atexit$", "registers an exit handler"),
    ("calls:std::_Lockit", r"^std::_Lockit::_Lockit$", "takes the C++ library lock")]


def roles(d):
    """Return the ordered behaviour roles (verbs), each with its rule; at most three.

    RTTI placement is not a verb: it goes into the fingerprint (summary).
    """
    out = []
    sh = d.get("shape")
    if sh:
        out.append(("shape", sh))
    for rid, pat, phrase in CALL_ROLES:
        if any(re.search(pat, n) for n in d["calls"]["named"]):
            out.append((rid, phrase))
    return out[:3]


def _fields_verb(tf, who="this"):
    u = [k for k, v in tf.items() if v == "rw"]
    w = [k for k, v in tf.items() if v == "w"]
    r = [k for k, v in tf.items() if v == "r"]

    def cut(xs):
        return ", ".join("+" + x for x in xs[:4]) + (
            f" (+{len(xs) - 4} more)" if len(xs) > 4 else "")

    return "; ".join(x for x in (f"reads and writes {who} {cut(u)}" if u else "",
                                 f"writes {who} {cut(w)}" if w else "",
                                 f"reads {who} {cut(r)}" if r else "") if x)


def _args_verb(af):
    return "; ".join(_fields_verb(f, f"arg{k}") for k, f in list(af.items())[:2])


def lead(d):
    """Return (kind, text) of the summary's lead.

    Order: behaviour role > own strings > field access > structure > 'function'.
    """
    rs = [p for _, p in roles(d)]
    if rs:
        return "role", "; ".join(rs)
    if d.get("strings"):
        return "strings", "refs " + " / ".join(repr(s[:60]) for s in d["strings"][:2])
    if d.get("this_fields"):
        return "fields", _fields_verb(d["this_fields"])
    if d.get("arg_fields"):
        return "arg_fields", _args_verb(d["arg_fields"])
    s = d.get("structure")
    for _, test, phrase in STRUCT_LEAD:
        if s and test(s):
            return "structure", phrase
    return "none", "function"


def summary(d):
    """Return one line: what it does (lead), then the fingerprint."""
    kind, head = lead(d)
    sg = d["signature"]
    parts = [f"slot {c['slot']} of {c['class']}"
             + (" (stand-in)" if d.get("class_is_rtti_stand_in") else "")
             + (f" (object offset {c['offset']:#x})" if c["offset"] else "")
             for c in d.get("class", [])]
    parts.append(f"{sg['stack_arg_slots']} arg" + ("" if sg["stack_arg_slots"] == 1 else "s")
                 if sg["stack_arg_slots"] is not None else "args ?")
    if d.get("this_fields") and kind != "fields":
        parts.append(_fields_verb(d["this_fields"]))
    if d.get("arg_fields") and kind != "arg_fields":
        parts.append(_args_verb(d["arg_fields"]))
    parts.append(f"{d['instructions']} instructions")
    if d.get("structure"):
        parts.append(_struct_fp(d["structure"]))
    c = d["calls"]
    if c["named"] or c["unnamed"] or c["indirect"]:
        extra = ", ".join(x for x in (f"{c['unnamed']} unnamed" if c["unnamed"] else "",
                                      f"{c['indirect']} indirect" if c["indirect"] else "")
                          if x)
        named = ", ".join(re.sub(r"<.*>", "<>", n) for n in c["named"][:4])
        parts.append("calls " + named + (f" (+{extra})" if named and extra else extra))
    else:
        parts.append("leaf")
    n = d["callers"]["count"]
    parts.append(f"{n} direct caller" + ("" if n == 1 else "s")
                 + (" (vtable dispatch)" if n == 0 and d.get("class") else ""))
    if d.get("strings") and kind != "strings":
        parts.append("refs " + " / ".join(repr(s[:60]) for s in d["strings"][:2]))
    return head + " · " + " · ".join(parts)


def arg_facts(ins):
    """Track the registers loaded from a stack argument.

    Returns ({arg index (1-based): {offset: 'r'|'w'|'rw'}}, {arg: {offset: [addresses]}},
    {arg: (address, cause)}). An argument is [ebp + 8 + 4k] in an ebp frame (push ebp; mov
    ebp, esp), or [esp + 4 + 4k] before the stack pointer first moves. A register stays the
    argument until it is written again; a call ends edx/ecx/eax tracking (caller-saved). The
    stop is where an argument's last register was lost.
    """
    frame = (len(ins) > 1 and ins[0].mnemonic == "push" and ins[0].op_str == "ebp"
             and ins[1].op_str == "ebp, esp")
    reg, moved = {}, False
    acc = collections.defaultdict(lambda: collections.defaultdict(set))
    where = collections.defaultdict(lambda: collections.defaultdict(list))
    stops = {}

    def drop(r, at, cause):
        k = reg.pop(r, None)
        if k is not None and k not in reg.values() and k not in stops:
            stops[k] = (at, cause)

    for i in ins:
        mn, op = i.mnemonic, i.op_str
        for m in MEM.finditer(op):
            r = m.group(2)
            if r in reg and mn != "lea":
                off = int(m.group(3), 0) if m.group(3) else 0
                first = op.startswith(m.group(0))
                if first and (mn in STORE or mn.startswith("set")):
                    acc[reg[r]][off].add("w")
                elif first and mn in RMW:
                    acc[reg[r]][off].update("rw")
                else:
                    acc[reg[r]][off].add("r")
                where[reg[r]][off].append(i.address)
        ld = (re.match(r"^(e\w\w), dword ptr \[(ebp|esp) \+ (0x[0-9a-f]+|\d+)\]$", op)
              if mn == "mov" else None)
        if ld and ld.group(1) not in ("esp", "ebp"):
            base, x = ld.group(2), int(ld.group(3), 0)
            k = ((x - 8) // 4 + 1 if base == "ebp" and frame and x >= 8 and x % 4 == 0 else
                 (x - 4) // 4 + 1 if base == "esp" and not moved and x >= 4 and x % 4 == 0
                 else None)
            if k:
                old = reg.get(ld.group(1))
                reg[ld.group(1)] = k
                if (old is not None and old != k and old not in reg.values()
                        and old not in stops):
                    stops[old] = (i.address, "write")
                continue
        if mn in ("push", "pop", "call") or op.startswith("esp,"):
            moved = True
        if mn == "call":
            for r in ("eax", "ecx", "edx"):
                drop(r, i.address, "call")
            continue
        w = re.match(r"^(e\w\w)(,|$)", op)
        if w and mn in WRITERS and not _self_move(mn, op):
            drop(w.group(1), i.address, "write")
    fields = {k: {o: "".join(sorted(v)) for o, v in sorted(f.items())}
              for k, f in sorted(acc.items())}
    # every stop is listed, also for an argument with no field access before it (Rev 1.36
    # unresolved items)
    return (fields, {k: {o: where[k][o] for o in sorted(where[k])} for k in sorted(where)},
            dict(sorted(stops.items())))


def _target(i):
    """Return the address a jump or call names, or None when it names none."""
    return int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None


def structure(ctx, f, ins):
    """Return the structural facts from the instructions alone (no names, no meaning).

    blocks: leaders = entry, targets of direct jumps inside the function, instructions after a
    jump or ret. successors: conditional jump -> target (if inside) + fall-through; jmp to an
    inside target -> it; ret, jmp out, indirect jmp -> none; any other block end ->
    fall-through. cyclomatic = 1 + conditional jumps (decision points). loop: a cycle in the
    block graph (DFS back edge). switch: jmp through a scaled table [reg*4 + table].
    """
    if not ins:
        return {}
    addrs = {i.address for i in ins}
    lead = {ins[0].address}
    for k, i in enumerate(ins):
        if i.mnemonic.startswith("j") or i.mnemonic.startswith("ret"):
            t = _target(i)
            if t in addrs:
                lead.add(t)
            if k + 1 < len(ins):
                lead.add(ins[k + 1].address)
    succ = collections.defaultdict(list)
    switch = False
    cur = ins[0].address
    for k, i in enumerate(ins):
        if i.address in lead:
            cur = i.address
        last = k + 1 == len(ins) or ins[k + 1].address in lead
        mn = i.mnemonic
        t = _target(i)
        if mn == "jmp" and re.search(r"\*\s*4", i.op_str):
            switch = True
        if not last or mn.startswith("ret"):
            continue
        nxt = ins[k + 1].address if k + 1 < len(ins) else None
        if mn == "jmp":
            succ[cur] += [t] if t in addrs else []
        elif mn.startswith("j"):
            succ[cur] += ([t] if t in addrs else []) + ([nxt] if nxt else [])
        elif nxt:
            succ[cur].append(nxt)
    # loop = a cycle in the block graph (a DFS back edge); a backward jump alone is not a loop
    loop, color, stack = False, {}, [(ins[0].address, iter(succ[ins[0].address]))]
    color[ins[0].address] = 1
    while stack and not loop:
        node, it = stack[-1]
        for s in it:
            if color.get(s) == 1:
                loop = True
                break
            if s not in color:
                color[s] = 1
                stack.append((s, iter(succ[s])))
                break
        else:
            color[node] = 2
            stack.pop()
    n = len(lead)
    cond_jumps = sum(1 for i in ins if i.mnemonic.startswith("j") and i.mnemonic != "jmp")
    cc = 1 + cond_jumps  # McCabe by decision points (robust to several returns)
    cond = cond_jumps > 0
    kind = "switch" if switch else "loop" if loop else "branches" if cond else "straight-line"
    calls_self = any(i.mnemonic == "call" and _target(i) == f for i in ins)
    tail = (ins[-1].mnemonic == "jmp" and _target(ins[-1]) is not None
            and _target(ins[-1]) not in addrs)
    seh = any("fs:[0]" in i.op_str for i in ins) or any(
        i.mnemonic == "call" and _target(i) in libsig.seh_prologs(ctx) for i in ins[:4])
    idioms = []
    if any(i.mnemonic.startswith("rep") and ("movs" in i.mnemonic) for i in ins):
        idioms.append("rep movs")
    if any(i.mnemonic.startswith("rep") and ("stos" in i.mnemonic) for i in ins):
        idioms.append("rep stos")
    if any(i.mnemonic.startswith("lock") for i in ins):
        idioms.append("lock")
    if any("xmm" in i.op_str for i in ins):
        idioms.append("SSE")
    if any(i.mnemonic.startswith("f") for i in ins):
        idioms.append("x87")
    if any(i.mnemonic in ("div", "idiv") for i in ins):
        idioms.append("division")
    return {"kind": kind, "blocks": n, "cyclomatic": cc,
            "rets": sum(1 for i in ins if i.mnemonic.startswith("ret")),
            "self_recursive": calls_self, "tail_jump": tail, "exception_frame": seh,
            "idioms": idioms}


def structure_addresses(ctx, f, ins):
    """Return the supporting addresses of the structure facts, by the tests of structure()."""
    def first(test):
        return next((i.address for i in ins if test(i)), None)

    out = {"switch": first(lambda i: i.mnemonic == "jmp" and re.search(r"\*\s*4", i.op_str)),
           "rep movs": first(lambda i: i.mnemonic.startswith("rep") and "movs" in i.mnemonic),
           "rep stos": first(lambda i: i.mnemonic.startswith("rep") and "stos" in i.mnemonic),
           "lock": first(lambda i: i.mnemonic.startswith("lock")),
           "SSE": first(lambda i: "xmm" in i.op_str),
           "x87": first(lambda i: i.mnemonic.startswith("f")),
           "division": first(lambda i: i.mnemonic in ("div", "idiv")),
           "self": first(lambda i: i.mnemonic == "call" and _target(i) == f),
           "seh": first(lambda i: "fs:[0]" in i.op_str) or next(
               (i.address for i in ins[:4] if i.mnemonic == "call"
                and _target(i) in libsig.seh_prologs(ctx)), None)}
    out["rets"] = [i.address for i in ins if i.mnemonic.startswith("ret")]
    out["indirect_jmp"] = [i.address for i in ins
                           if i.mnemonic == "jmp" and _target(i) is None]
    return out


STRUCT_LEAD = [
    ("switch", lambda s: s["kind"] == "switch", "dispatches through a jump table"),
    ("rep movs", lambda s: "rep movs" in s["idioms"], "copies memory (rep movs)"),
    ("rep stos", lambda s: "rep stos" in s["idioms"], "fills memory (rep stos)"),
    ("lock", lambda s: "lock" in s["idioms"], "uses atomic (lock) instructions"),
    ("self", lambda s: s["self_recursive"], "calls itself"),
    ("loop", lambda s: s["kind"] == "loop", "contains a loop"),
    ("branches", lambda s: s["kind"] == "branches", "branches"),
    ("straight", lambda s: s["kind"] == "straight-line", "straight-line code")]


def _struct_fp(s):
    x = [f"{s['kind']}, {s['blocks']} block" + ("" if s["blocks"] == 1 else "s")
         + f", cc {s['cyclomatic']}"]
    if s["idioms"]:
        x.append("/".join(s["idioms"]))
    if s["rets"] > 1:
        x.append(f"{s['rets']} returns")
    if s["tail_jump"]:
        x.append("tail jump")
    if s["exception_frame"]:
        x.append("exception frame")
    return ", ".join(x)


def shape(ins):
    """Return the shape of a trivial body, or None."""
    m = [(i.mnemonic, i.op_str) for i in ins]
    if not m:
        return None
    if m[0][0] == "ret":
        return "empty"
    if len(m) == 1 and m[0][0] == "jmp":
        return f"thunk to {m[0][1]}"
    if len(m) == 2 and m[1][0] == "ret":
        if m[0] == ("xor", "eax, eax"):
            return "returns 0"
        if m[0][0] == "mov" and re.fullmatch(r"eax, (0x[0-9a-f]+|\d+)", m[0][1]):
            return f"returns constant {m[0][1][5:]}"
        g = re.fullmatch(r"eax, (?:\w+ ptr )?\[ecx(?: \+ (\w+))?\]", m[0][1])
        if m[0][0] in ("mov", "movzx") and g:
            return f"getter: returns this->field_{g.group(1) or '0'}"
    return None


def _offsets_text(fields, who):
    """Return one phrase per access kind, every offset listed.

    The summary shortens; the facts do not.
    """
    out = []
    for code in ("rw", "w", "r"):
        offs = [o for o, v in fields.items() if v == code]
        if offs:
            out.append((code, f"{ACCESS[code]} {who} " + ", ".join("+" + o for o in offs),
                        offs))
    return out


def facts_and_unresolved(d, f, ins, ctx, cs_sites, callee_of, this_where, entry_at, this_stop,
                         arg_where, arg_stops, struct_at, strings_note, decoded, body_bytes,
                         uses):
    """Return the Rev 1.36 numbered facts and the unresolved items.

    Each fact holds its kind, text and supporting addresses.
    """
    F, U = [], []

    def add(kind, text, addrs=(), **kw):
        F.append({"n": len(F) + 1, "kind": kind, "text": text,
                  "addresses": [_hx(a) for a in addrs], **kw})

    if uses is not None:
        add("quarantine", f"carries the status {uses['status']} (log {uses['log']}); no "
                          "single name is claimed for this body, and each known use is listed "
                          "separately", [f])
        for u in uses["uses"]:
            # addresses in the image (object offsets like +0x0 are not)
            add("use", u, [int(x, 16) for x in re.findall(r"(?<![+\w])0x[0-9a-f]+", u)
                           if int(x, 16) >= ctx["B"]])
    for c in d.get("class", []):
        add("class", f"occupies vtable slot {c['slot']} of RTTI class {c['class']} at object "
                     f"offset {c['offset']:#x}"
            + (" (template or anonymous stand-in class)" if d.get("class_is_rtti_stand_in")
               else ""))
    sg = d["signature"]
    if sg["stack_arg_slots"] is not None:
        rets = (", ".join(("ret " + r) if r else "ret" for r in sg["rets"])
                or "no ret instruction")
        add("signature", f"reads {sg['stack_arg_slots']} stack argument slot"
            + ("" if sg["stack_arg_slots"] == 1 else "s")
            + f" (Gate 1 measure); returns with {rets}", struct_at["rets"])
    else:
        U.append({"item": "signature",
                  "text": "stack argument slots not measurable by the Gate 1 measure"})
    if sg["this_at_entry"]:
        add("signature", "reads ecx before writing it in the entry block (this at entry)",
            [entry_at] if entry_at else [])
    for _, text, offs in _offsets_text(d.get("this_fields", {}), "this"):
        add("this_fields", text, sorted({a for o in offs for a in this_where[int(o, 16)]}))
    for k, fl in d.get("arg_fields", {}).items():
        for _, text, offs in _offsets_text(fl, f"arg{k}"):
            add("arg_fields", text,
                sorted({a for o in offs for a in arg_where[int(k)][int(o, 16)]}))
    names = d["calls"]["named"]
    by_name = collections.defaultdict(list)
    for site, t in cs_sites:
        if t is not None and t in callee_of:
            by_name[callee_of[t]].append((site, t))
    for n in dict.fromkeys(names):
        ss = by_name.get(n, [])
        add("calls", f"calls {n} ({', '.join(_hx(t) for t in sorted({t for _, t in ss}))}) at "
                     f"{len(ss)} call site"
            + ("" if len(ss) == 1 else "s") + " (addresses: the call sites)",
            [s for s, _ in ss])
    unnamed = sorted({t for _, t in cs_sites if t is not None and t not in callee_of})
    if unnamed:
        add("calls", f"calls {len(unnamed)} unnamed direct callee"
            + ("" if len(unnamed) == 1 else "s") + " (addresses: the callees)", unnamed)
        U.append({"item": "unnamed direct callees", "count": len(unnamed),
                  "addresses": [_hx(a) for a in unnamed]})
    ind = [s for s, t in cs_sites if t is None]
    if ind:
        add("calls", f"calls through {len(ind)} indirect call instruction"
            + ("" if len(ind) == 1 else "s") + " (addresses: the call sites)", ind)
        U.append({"item": "indirect calls", "count": len(ind),
                  "addresses": [_hx(a) for a in ind]})
    cl = d["callers"]
    add("callers", f"{cl['count']} direct caller" + ("" if cl["count"] == 1 else "s")
        + (f"; formally named: {', '.join(cl['named'])}" if cl["named"] else "")
        + (" (vtable dispatch)" if cl["count"] == 0 and d.get("class") else "")
        + (" (addresses: the callers' entries" + (", first 50)" if cl["count"] > 50 else ")")
           if cl["count"] else ""),
        d["_caller_addrs"][:50])
    for s in d.get("strings", []):
        add("strings", f"references the string literal {s!r}", source="decomp_raw")
    if strings_note:
        U.append({"item": "strings", "text": strings_note})
    if d.get("shape"):
        add("shape", f"shape: {d['shape']}", [f])
    s = d.get("structure") or {}
    if s:
        add("structure", f"{d['instructions']} instructions; {s['kind']}, {s['blocks']} basic "
                         "block"
            + ("" if s["blocks"] == 1 else "s")
            + f", cyclomatic complexity {s['cyclomatic']}, {s['rets']} ret instruction"
            + ("" if s["rets"] == 1 else "s"), [f])
        if s["kind"] == "switch":
            add("structure", "dispatches through a jump table (jmp through a scaled table)",
                [struct_at["switch"]])
        for idm in s["idioms"]:
            add("structure", f"contains the idiom {idm}", [struct_at[idm]])
        if s["self_recursive"]:
            add("structure", "calls itself (a direct call to its own entry)",
                [struct_at["self"]])
        if s["tail_jump"]:
            add("structure", "ends with a jmp out of the function (tail jump)",
                [ins[-1].address])
        if s["exception_frame"]:
            add("structure",
                "sets up an exception frame (fs:[0] access or SEH prolog call)",
                [struct_at["seh"]] if struct_at["seh"] else [])
    U.extend({"item": "indirect jmp",
              "text": "block successors after this indirect jmp are not followed",
              "addresses": [_hx(a)]} for a in struct_at["indirect_jmp"])
    if this_stop and sg["this_at_entry"]:
        U.append({"item": "this tracker stop",
                  "text": f"the this tracker stopped at a {this_stop[1]}; the tracker is "
                          "linear, so accesses at later addresses (on any path) are not "
                          "followed", "addresses": [_hx(this_stop[0])]})
    for k, (a, cause) in arg_stops.items():
        U.append({"item": "argument tracker stop",
                  "text": f"the arg{k} tracker stopped at a {cause}; the tracker is "
                          "linear, so accesses at later addresses (on any path) are not "
                          "followed", "addresses": [_hx(a)]})
    if decoded < body_bytes:
        U.append({"item": "disassembly",
                  "text": f"{decoded} of {body_bytes} body bytes decode as instructions; the "
                          "rest is not described"})
    return F, U


def _load_function_list(path):
    with open(path, encoding="utf-8") as handle:
        fl = json.load(handle)
    if fl.get("exe_sha256") != S.LOCKED_SHA256:
        raise SystemExit(f"[SCHEMA_MISMATCH] function list exe SHA-256 {fl.get('exe_sha256')} "
                         "!= locked; stopping")
    canon = json.dumps(fl["functions"], sort_keys=True, separators=(",", ":")).encode()
    return fl, hashlib.sha256(canon).hexdigest()


def _quarantined(names):
    """Return address -> {status, log} for folded bodies.

    A quarantine COMMIT log removed the formal name with a QUARANTINED_* plate comment (the
    bracketed code the committer wrote) and the function carries no formal name now.
    """
    out = {}
    for p in sorted(os.listdir(S.LEDGER)):
        if not re.match(r"(library|fold)_quarantine_log_\d{8}T\d{6}Z_COMMIT\.json$", p):
            continue
        with open(os.path.join(S.LEDGER, p), encoding="utf-8") as handle:
            log = json.load(handle)
        for e in log.get("entries", []):
            if (str(e.get("result", "")).upper() != "QUARANTINED"
                    or not e.get("function_entry")):
                continue
            a = int(e["function_entry"], 16)
            if a in names:
                continue
            m = re.search(r"^\[([A-Z_]+)\]", e.get("after_plate_comment") or "", re.MULTILINE)
            if m and m.group(1).startswith("QUARANTINED"):
                out[a] = {"status": f"[{m.group(1)}]", "log": p}
            else:
                out.pop(a, None)  # a withdrawal ([UNRESOLVED]) is not a folded body
    return out


def main():
    """Describe every function without a formal name and write the export."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--function-list", required=True,
                    help="function_list_<UTC>.json from export_function_list.py")
    ap.add_argument("--sample", type=int, default=30)
    a = ap.parse_args()
    fl, fl_sha = _load_function_list(a.function_list)
    ctx = S.context()
    rn = ctx["rn"]
    names = S._formal_names(ctx)
    own = ctx["own"]
    idx_body = ctx["body"]  # the decompiled export's ranges (strings source)
    proj = {int(x["entry"], 16): x for x in fl["functions"] if not x["external"]}
    ctx["body"] = {f: [(int(s, 16), int(e, 16)) for s, e in x["body"]]
                   for f, x in proj.items() if x["body"]}
    # fail closed: the project's USER_DEFINED names must be exactly the formal names of the
    # COMMIT logs
    ud = {f for f, x in proj.items() if x["source"] == "USER_DEFINED"}
    if ud != set(names):
        raise SystemExit(f"[STOP] project USER_DEFINED ({len(ud)}) != formal names from the "
                         f"COMMIT logs ({len(names)}): {len(ud - set(names))} extra, "
                         f"{len(set(names) - ud)} missing; export a fresh function list")
    universe = sorted(f for f in proj if f not in names)
    with open(os.path.abspath(__file__), "rb") as handle:
        tool_sha = hashlib.sha256(handle.read()).hexdigest()
    names_digest = hashlib.sha256(
        "\n".join(f"{k:#x}\t{v}" for k, v in sorted(names.items())).encode()).hexdigest()
    review_id = hashlib.sha256(
        f"{tool_sha}|{S.LOCKED_SHA256}|{fl_sha}|{names_digest}".encode()).hexdigest()[:16]
    today = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d")
    quar = _quarantined(names)
    if quar:
        import fold_gates
    # call graph over the project's bodies
    callers = collections.defaultdict(set)
    sites = {}

    def take(f):
        """Return the instructions of a function and note its calls for the call graph."""
        ins = S.instructions(ctx, f)
        ss = []
        for i in ins:
            if i.mnemonic == "call":
                try:
                    ss.append((i.address, int(i.op_str, 16)))
                except ValueError:
                    ss.append((i.address, None))
        sites[f] = ss
        for _, t in ss:
            if t is not None:
                callers[t].add(f)
        return ins

    others = make_targets({f: ctx["body"].get(f, []) for f in proj}, take)
    with open(S.P("TheSecretWorldDX11.exe"), "rb") as handle:
        values = read_values(handle.read())
    # review sample: 6 per lead kind (role, strings, this fields, argument fields, structure),
    # by SHA-256 of id + address
    stamp = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    os.makedirs(OUT, exist_ok=True)
    recs, undesc, pops = [], [], {}
    results = {}
    for f in universe:
        d = {"function": _hx(f), "exe_sha256": S.LOCKED_SHA256, "tool_sha256": tool_sha,
             "function_list_sha256": fl_sha, "generated": today, "review_sample": review_id}
        ins = sorted(S.instructions(ctx, f), key=lambda i: i.address)
        if not proj[f]["body"]:
            d["undescribable"] = "the project gives the function no body ranges"
        elif not ins:
            d["undescribable"] = "no instruction decodes at the start of the function's body"
        if "undescribable" in d:
            recs.append(d)
            undesc.append(d)
            results[d["function"]] = None
            continue
        b = sorted(set(rn.vt_slots.get(f, ())))
        if len({x[0] for x in b}) == 1 and f not in quar:
            d["class"] = [{"class": c, "offset": o, "slot": s} for c, o, s in b]
            if S._CD_PLACEHOLDER.search(b[0][0]):
                d["class_is_rtti_stand_in"] = True  # template/anonymous stand-in
        meas = libsig.measured(ctx, f)
        at_entry, fields, this_where, entry_at, this_stop = this_facts(
            ins, lambda t: ret_pop(ctx, pops, t))
        d["signature"] = {"stack_arg_slots": meas[0] if meas else None,
                          "rets": sorted(meas[1]) if meas else None,
                          "this_at_entry": at_entry}
        if at_entry and fields:
            d["this_fields"] = {f"{o:#x}": v for o, v in fields.items()}
        af, arg_where, arg_stops = arg_facts(ins)
        if af:
            d["arg_fields"] = {str(k): {f"{o:#x}": v for o, v in fl_.items()}
                               for k, fl_ in af.items()}
        cs = sites.get(f, [])
        targets = {t for _, t in cs if t is not None}
        nc = sorted(t for t in targets if t in names)
        d["calls"] = {"named": [names[t] for t in nc], "unnamed": len(targets) - len(nc),
                      "indirect": sum(1 for _, t in cs if t is None)}
        cl = sorted(callers.get(f, set()))
        d["callers"] = {"count": len(cl),
                        "named": sorted(names[g] for g in cl if g in names)[:10]}
        d["_caller_addrs"] = cl
        strings_note = None
        if f not in idx_body:
            strings_note = ("no decompile in the decompiled export: string literals not "
                            "available")
        else:
            if own.get(f):
                d["strings"] = [s.strip()[:120] for s in own[f][:8]]
            if sorted(idx_body[f]) != sorted(ctx["body"][f]):
                strings_note = ("the decompiled export used other body ranges than the "
                                "project: string literals may differ")
        sh = shape(ins)
        if sh:
            d["shape"] = sh
        d["instructions"] = len(ins)
        d["structure"] = structure(ctx, f, ins)
        d["roles"] = [{"role": p, "rule": r} for r, p in roles(d)]
        d["lead"] = lead(d)[0]
        d["summary"] = summary(d)
        decoded = sum(i.size for i in ins)
        body_bytes = sum(e - s + 1 for s, e in ctx["body"][f])
        uses = None
        if f in quar:
            uses = dict(quar[f])
            uses["uses"] = fold_gates.uses(ctx, f)
            d["quarantine"] = {"status": uses["status"], "log": uses["log"]}
        d["facts"], d["unresolved"] = facts_and_unresolved(
            d, f, ins, ctx, cs, {t: names[t] for t in nc}, this_where, entry_at, this_stop,
            arg_where, arg_stops, structure_addresses(ctx, f, ins), strings_note, decoded,
            body_bytes, uses)
        del d["_caller_addrs"]
        results[d["function"]] = take_result(
            d["function"], SC.examine(SC.Body(ins), values, S.ASSERT_HANDLER, others))
        d = add_component(d, results[d["function"]])
        recs.append(d)
    # review sample (Rev 1.36: identifier recorded in every record; the members are flagged)
    pick = []
    for kind in ("role", "strings", "fields", "arg_fields", "structure"):
        pool = [r for r in recs if r.get("lead") == kind]
        pool.sort(key=lambda r: hashlib.sha256(
            (review_id + r["function"]).encode()).hexdigest())
        pick += pool[:max(1, a.sample // 5)]
    members = {r["function"] for r in pick}
    path = os.path.join(OUT, f"descriptions_{stamp}.jsonl")
    with open(path, "w", encoding="utf-8", newline="\n") as out:
        for r in recs:
            if r["function"] in members:
                r["review_sample_member"] = True
            out.write(json.dumps(r) + "\n")
    with open(path, "rb") as handle:
        out_sha = hashlib.sha256(handle.read()).hexdigest()
    # coverage
    named_recs = sum(1 for r in recs if int(r["function"], 16) in names)
    cov = {"project_functions": len(proj), "formal_names": len(names),
           "unnamed_functions": len(universe), "records": len(recs),
           "records_for_named_functions": named_recs, "undescribable": len(undesc),
           "undescribable_by_reason": dict(
               collections.Counter(r["undescribable"] for r in undesc)),
           "quarantined_bodies": len(quar),
           "lead": dict(collections.Counter(r.get("lead", "undescribable") for r in recs)),
           "records_with_unresolved_items": sum(1 for r in recs if r.get("unresolved")),
           "strings_not_available": sum(
               1 for r in recs for u in r.get("unresolved", [])
               if u["item"] == "strings" and "not available" in u["text"]),
           "strings_other_body_ranges": sum(
               1 for r in recs for u in r.get("unresolved", [])
               if u["item"] == "strings" and "other body" in u["text"])}
    meta = {"export": os.path.basename(path), "export_sha256": out_sha, "stamp_utc": stamp,
            "generated": today, "sop": "SOP-REV-001 Rev 1.44 Section 2A",
            "tool": "tools/ghidra/describe_functions_2a.py", "tool_sha256": tool_sha,
            "exe_sha256": S.LOCKED_SHA256, "function_list": os.path.basename(a.function_list),
            "function_list_sha256": fl_sha,
            "function_list_sha256_rule": "SHA-256 of the canonical JSON (sorted keys, no "
                                         "spaces) of the function list's 'functions' array",
            "formal_names_sha256": names_digest, "review_sample": review_id,
            "review_sample_members": [r["function"] for r in pick], "coverage": cov,
            "undescribable": [{"function": r["function"], "reason": r["undescribable"]}
                              for r in undesc],
            **component_metadata(results)}
    mpath = os.path.join(OUT, f"descriptions_{stamp}.meta.json")
    with open(mpath, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(meta, handle, indent=1)
    held_path = os.path.join(
        OUT, f"descriptions_{stamp}.assert_source_component_withheld.json")
    with open(held_path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(withheld_functions(results), handle, indent=1)
    # sample file for the review (batch E2)
    md = [f"# Description review sample {review_id}", "",
          f"- Export: {os.path.basename(path)} (sha256 {out_sha})",
          f"- Tool sha256: {tool_sha}",
          f"- Selection: {max(1, a.sample // 5)} records per lead kind (role, strings, this "
          "fields, argument fields, structure), ordered by SHA-256 of the sample id + "
          "address", ""]
    for r in pick:
        md.append(f"## {r['function']} ({r['lead']})")
        md.append(f"**{r['summary']}**")
        md.extend(f"{x['n']}. [{x['kind']}] {x['text']}"
                  + (f" @ {', '.join(x['addresses'][:8])}" if x["addresses"] else "")
                  for x in r["facts"])
        md.extend(f"- unresolved: {u['item']}: " + (u.get("text") or f"{u.get('count')}")
                  + (f" @ {', '.join(u['addresses'][:8])}" if u.get("addresses") else "")
                  for u in r["unresolved"])
        md.append("")
    spath = os.path.join(OUT, f"sample_{review_id}.md")
    with open(spath, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(md))
    print("coverage:", json.dumps(cov))
    print(f"review sample {review_id}: {len(pick)} records")
    print(f"{path}\nsha256 {out_sha}\n{mpath}\n{spath}")


if __name__ == "__main__":
    main()
