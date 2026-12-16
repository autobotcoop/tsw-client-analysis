"""READ_ONLY: independent mechanical verifier of the SOP Rev 1.37 DRAFT validation draw (pre-adoption check 3, step 1).

    tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\r137_verify.py --draw <r137_validation_draw_<UTC>.json>
        --dump <r137_verify_dump_<UTC>.json> --export <descriptions_<UTC>.jsonl>

A second implementation of the Section 2A fact rules, written from the SOP text, sharing no code with the description
tool (describe_functions.py, desc_flow.py, sop_gates.py, libsig.py are not imported) and no decoder: instructions,
operands, flows and the registers each instruction reads and writes come from Ghidra (r137_verify_dump.py); string
literals and RTTI vtables are read from the exe with pefile. For every drawn record (strata + review sample) the
verifier derives the facts itself, renders them in the record format and compares them with the record:

  OK          the record's fact equals the verifier's (text and supporting addresses)
  UNDER       the record says less than the verifier finds and nothing it says is contradicted (under-reporting;
              does not fail the gate unless a rule says the fact must be found)
  MISMATCH    the record says something the verifier does not derive -- every MISMATCH is read by hand and settled as
              a tool error (fails the gate) or a verifier error (fixed here, rerun)
  MISSING     the verifier derives a fact the record does not have

Value-tracker model (Section 2A, Rev 1.37 DRAFT): forward must-dataflow over instruction-level successors (conditional
jump: inside target + fall-through; jmp inside: target; ret, jmp out, indirect jmp: none; a call falls through unless
the callee's summary has no normal-return path; everything else falls through); copies by full-width mov/push; pop ends
the register's value and consumes the slot (copies it inside callee summaries); every other register write ends the
value; calls end every register value except ebx/esi/edi/ebp kept by a proven preservation summary of a direct callee;
one map of stack slots by (epoch, position) (DRAFT v4, R3b): esp-relative accesses at the current position, ebp-relative
ones while ebp holds a proven stack position (main mode too); `mov esp, ebp`, `leave`, `lea esp, [ebp + d]` and
`mov esp, r` set an exact position; `and esp, -2^k` begins a child epoch with a delta interval (a write removes the
slots it may overlap for some delta); other esp writes, calls without a proven return summary and unequal merges are
unknown esp changes (new root epoch, only ebp-relative slots stay; writes through an unknown ESP remove those too, a
pop restores nothing). R3c: an exact restore keeps only the slots of the restored epoch's ancestry; an upward move to
an exact or bounded position drops the slots wholly below ESP (D8), an exact restore counting as upward unless proven
not above the prior position (D9); every call removes every slot and ends every incoming argument position; a
position token (`mov r, esp` at an exact entry-epoch position) survives a direct call whose callee's preservation
summary for r is PASS and ends at every other call (step 3 text amendment 10 / 11, S3.5); an identity no-op (`mov r,
r`, `lea r, [r]` without segment override) is no write; these drops are reported as `tracker dropped slot
provenance`, not as writes. Callee summaries follow the final step 3 text
(Rev1.37_step3_text_APPROVED_20261113_amendment12.txt, S3.1-S3.11; ruling step 2 of the step 6 ruling: the ruled parts
only, the drafting notes n6-n8 pending). Stack-address
escapes invalidate every slot and make later calls and memory writes through other bases
invalidate them again; merges keep a location only when every predecessor agrees. Callee summaries are computed here
with the same model (pop copies; `leave` = mov esp, ebp + pop ebp).

Writes C:\\TSW_Analysis\\Ledger\\r137_verify_<UTC>.json (verdicts per fact and per unresolved item; local only)."""
import os, re, sys, json, hashlib, argparse, datetime, collections
import pefile

sys.setrecursionlimit(100000)
PROJ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = os.path.join(PROJ, "TheSecretWorldDX11.exe")
LEDGER = r"C:\TSW_Analysis\Ledger"
GP = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")
SAVED = ("ebx", "esi", "edi", "ebp")
LIVE = ("eax", "ebx", "edx", "esi", "edi")
FAM = {}
for f in ("eax", "ebx", "ecx", "edx"):
    x = f[1]; FAM.update({f.upper(): f, (x + "X").upper(): f, (x + "L").upper(): f, (x + "H").upper(): f})
for f in ("esi", "edi", "ebp", "esp"):
    FAM.update({f.upper(): f, f[1:].upper(): f})
FULL = {"EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP"}
STRING_OPS = ("MOVS", "STOS", "LODS", "SCAS", "CMPS")
DEST_WRITE_ONLY = ("MOVMSKPS", "MOVMSKPD", "PMOVMSKB")
ACCESS = {"r": "reads", "w": "writes", "rw": "reads and writes"}


def hx(a): return f"{a:#x}"


# ------------------------------------------------------------------------------ control-transfer classification
# SOP Rev 1.37 DRAFT v4, Callee summaries, *Control-transfer classification* and *Verifier classification*
# (reviewer's rulings of 2026-11-13; completion step 2). The verifier classifies every instruction of the dump from
# (1) Ghidra's flow type, (2) the validated opcode bytes, (3) this closed mapping. Never from the mnemonic text: Ghidra
# shows `66 C3` as a plain RET, flow TERMINATOR, and only the bytes tell it from the near return.
#   Reviewer's rulings on step 2 (2026-11-13, Q1-Q4): the canonical class is determined by the validated opcode form
#   (the bytes behind the legacy prefixes), the prefix state, the ModRM extension where applicable and the required
#   explicit target. Ghidra's flow type is a compatibility / diagnostic input: it is not a pure decoder fact (the
#   analyzed game project carries flow overrides; closure dump of 2026-11-14, 644,301 instructions: E9 / EB with
#   CALL_TERMINATOR 121 times, one E8 with UNCONDITIONAL_JUMP, one FF /4 and one FF /2 with
#   COMPUTED_CALL_TERMINATOR) and never changes the class of a recognized form. Each form lists its flow types: the
#   first is the one of a project without analysis, the others are accepted analysis variants; any other flow type
#   is recorded as a diagnostic FLOW_TYPE_MISMATCH and the class of the form stays.
#   UNSUPPORTED_FORMS (Q3): known transfer forms outside the mapping, UNCLASSIFIED_CONTROL_TRANSFER whatever Ghidra's
#   flow type says (FALL_THROUGH included); with them the operand-size-prefixed near returns 66 C3 / 66 C2 iw.
#   A form outside both lists: flow type FALL_THROUGH -> NOT_A_CONTROL_TRANSFER, any other flow type ->
#   UNCLASSIFIED_CONTROL_TRANSFER. A direct form without an explicit target: UNCLASSIFIED_CONTROL_TRANSFER.
NEAR_RET, NEAR_RET_CLEANUP = "NEAR_RET", "NEAR_RET_WITH_CLEANUP"
DIRECT_JUMP, DIRECT_CALL = "DIRECT_JUMP", "DIRECT_CALL"
COND_JUMP, LOOP_JUMP, JECXZ_JUMP = "CONDITIONAL_DIRECT_JUMP", "LOOP_FAMILY_DIRECT_JUMP", "JECXZ_DIRECT_JUMP"
IND_JUMP, IND_CALL = "NEAR_INDIRECT_JUMP", "NEAR_INDIRECT_CALL"
TRAP, UNC, NOT_XFER = "TRAP", "UNCLASSIFIED_CONTROL_TRANSFER", "NOT_A_CONTROL_TRANSFER"
RETS = (NEAR_RET, NEAR_RET_CLEANUP)
COND = (COND_JUMP, LOOP_JUMP, JECXZ_JUMP)                       # conditional direct transfers: target + fall-through
CALLS = (DIRECT_CALL, IND_CALL)
JUMPS = (DIRECT_JUMP, IND_JUMP) + COND
DIRECT = (DIRECT_JUMP, DIRECT_CALL) + COND                      # carry an explicit target
BLOCK_END = JUMPS + RETS + (TRAP, UNC)
LEGACY_PREFIXES = frozenset((0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67))
_J, _C = "UNCONDITIONAL_JUMP", "UNCONDITIONAL_CALL"
XFER_FORMS = {"C3": (NEAR_RET, ("TERMINATOR",)), "C2": (NEAR_RET_CLEANUP, ("TERMINATOR",)),
              "E8": (DIRECT_CALL, (_C, "CALL_TERMINATOR", _J)),
              "E9": (DIRECT_JUMP, (_J, "CALL_TERMINATOR")), "EB": (DIRECT_JUMP, (_J, "CALL_TERMINATOR")),
              "Jcc": (COND_JUMP, ("CONDITIONAL_JUMP",)),
              "E0": (LOOP_JUMP, ("CONDITIONAL_JUMP",)), "E1": (LOOP_JUMP, ("CONDITIONAL_JUMP",)),
              "E2": (LOOP_JUMP, ("CONDITIONAL_JUMP",)), "E3": (JECXZ_JUMP, ("CONDITIONAL_JUMP",)),
              "FF/2": (IND_CALL, ("COMPUTED_CALL", "COMPUTED_CALL_TERMINATOR")),
              "FF/4": (IND_JUMP, ("COMPUTED_JUMP", "COMPUTED_CALL_TERMINATOR")),
              "CC": (TRAP, ("COMPUTED_CALL_TERMINATOR",)), "0F0B": (TRAP, ("COMPUTED_JUMP",)), "F4": (TRAP, ("TERMINATOR",))}
TRAP_FORM = {"CC": "int3", "0F0B": "ud2", "F4": "hlt"}          # the three approved trap forms (ruling B2B-5)
# retf, retf iw, iret, int n, into, jmp far ptr, call far ptr, call far m16:32, jmp far m16:32
UNSUPPORTED_FORMS = ("CB", "CA", "CF", "CD", "CE", "EA", "9A", "FF/3", "FF/5")
STATUS_WORD = {True: "MAY_RETURN", False: "PROVEN_NO_NORMAL_RETURN", None: "UNKNOWN"}


def opcode_form(b):
    """(form, prefixes, rest length) of an instruction's bytes: the opcode behind the legacy prefixes as a key of
    XFER_FORMS (70-7F and 0F 80-8F are `Jcc`; FF is `FF/<reg field>`; 0F xx is `0Fxx`), else the opcode byte in hex."""
    k = 0
    while k < len(b) and b[k] in LEGACY_PREFIXES: k += 1
    if k >= len(b): return None, b[:k], 0
    o = b[k]
    if o == 0x0F and k + 1 < len(b): form = "Jcc" if 0x80 <= b[k + 1] <= 0x8F else f"0F{b[k + 1]:02X}"
    elif 0x70 <= o <= 0x7F: form = "Jcc"
    elif o == 0xFF and k + 1 < len(b): form = f"FF/{(b[k + 1] >> 3) & 7}"
    else: form = f"{o:02X}"
    return form, b[:k], len(b) - k


# Step 3 text S3.11 (rulings 2026-11-14 on the step 3a-2 paper): stack instructions by opcode form behind the legacy
# prefixes, never by the mnemonic: push 50-57, 68, 6A, FF /6; pop 58-5F, 8F /0; leave C9; pushf / popf 9C, 9D;
# pusha / popa 60, 61; segment pushes 06 0E 16 1E 0F A0 0F A8 and pops 07 17 1F 0F A1 0F A9. The operand-size prefix
# 66 selects the move: push / pop 2 (else 4), pushf / popf 2 (else 4), pusha / popa 16 (else 32). A 16-bit leave
# (66 C9) has no modeled form (drafting note n5): it stays an unknown ESP write.
_SF1 = {**{x: "PUSH" for x in range(0x50, 0x58)}, 0x68: "PUSH", 0x6A: "PUSH", **{x: "POP" for x in range(0x58, 0x60)},
        0xC9: "LEAVE", 0x9C: "PUSHF", 0x9D: "POPF", 0x60: "PUSHA", 0x61: "POPA",
        0x06: "SEGPUSH", 0x0E: "SEGPUSH", 0x16: "SEGPUSH", 0x1E: "SEGPUSH", 0x07: "SEGPOP", 0x17: "SEGPOP", 0x1F: "SEGPOP"}
_SF0F = {0xA0: "SEGPUSH", 0xA8: "SEGPUSH", 0xA1: "SEGPOP", 0xA9: "SEGPOP"}
_SFN = {"PUSH": (4, 2), "POP": (4, 2), "PUSHF": (4, 2), "POPF": (4, 2), "PUSHA": (32, 16), "POPA": (32, 16)}


def stack_form(b):
    """(form, bytes moved) of an instruction's bytes per S3.11, else (None, None); segment forms move an unmodeled
    amount (None)."""
    k = 0
    while k < len(b) and b[k] in LEGACY_PREFIXES: k += 1
    if k >= len(b): return None, None
    o16 = 0x66 in b[:k]; x = b[k]; nx = b[k + 1] if k + 1 < len(b) else None
    if x == 0x0F: f = _SF0F.get(nx)
    elif x == 0xFF: f = "PUSH" if nx is not None and (nx >> 3) & 7 == 6 else None
    elif x == 0x8F: f = "POP" if nx is not None and (nx >> 3) & 7 == 0 else None
    else: f = _SF1.get(x)
    if f is None or (f == "LEAVE" and o16): return None, None
    n = _SFN.get(f)
    return f, (n[1] if o16 else n[0]) if n else None


def classify(ft, b, has_target):
    """(canonical class, opcode form, flow-type diagnostic) of one dumped instruction: bytes `b`, whether the
    operand text gives an explicit target, and Ghidra's flow type `ft` (diagnostic for a recognized form). Near
    returns: C3 (one byte) and C2 iw (three bytes) behind any legacy prefix but the operand-size prefix 66 (a 16-bit
    return address is not the near return of the model). Diagnostic: None (the flow type of a project without
    analysis, or not a recognized form), ACCEPTED_ANALYSIS_VARIANT, FLOW_TYPE_MISMATCH."""
    form, pre, n = opcode_form(b)
    if form in UNSUPPORTED_FORMS: return UNC, form, None
    ent = XFER_FORMS.get(form)
    if ent is None: return (NOT_XFER if ft == "FALL_THROUGH" else UNC), form, None
    cls, fts = ent
    if cls in RETS and (0x66 in pre or n != (1 if cls == NEAR_RET else 3)): return UNC, form, None
    if cls in DIRECT and not has_target: return UNC, form, None
    return cls, form, (None if ft == fts[0] else "ACCEPTED_ANALYSIS_VARIANT" if ft in fts else "FLOW_TYPE_MISMATCH")


# ---------------------------------------------------------------------------------------------------- instructions
class I:
    __slots__ = ("a", "n", "m", "base", "pre", "ops", "rt", "rd", "wr", "ft", "fl", "t", "mem", "target", "nxt",
                 "raw_in", "raw_out", "b", "cls", "form", "ftd", "sf", "sn")

    def __init__(self, d):
        self.a, self.n, self.t, self.ops, self.rt, self.ft = d["a"], d["n"], d["t"], d["ops"], d["rt"], d["ft"]
        if "b" not in d: raise SystemExit(f"[STOP] the dump holds no bytes for {d['a']:#x}: the classification needs them")
        self.b = bytes.fromhex(d["b"])
        if len(self.b) != self.n: raise SystemExit(f"[STOP] the dump's bytes of {d['a']:#x} are not the instruction's length")
        self.raw_in, self.raw_out = tuple(d["in"]), tuple(d["out"])
        self.m = d["m"]; parts = self.m.split("."); self.base = parts[0]; self.pre = parts[1:]
        if self.m.split(".")[0] in DEST_WRITE_ONLY and self.ops and self.ops[0] in FULL:
            # Ghidra's input set lists the destination of MOVMSKPS/MOVMSKPD/PMOVMSKB r32 as read; the Intel SDM
            # defines the destination as written only (mask in the low bits, upper bits zero-filled). R3a, 0xd20d24
            # `movmskps ecx, xmm0`; the only such mnemonic in the 2026-11-13 dump (scan of destination-read reports).
            self.raw_in = tuple(r for r in self.raw_in if r != self.ops[0])
        self.rd = {FAM[r] for r in self.raw_in if r in FAM}; self.wr = {FAM[r] for r in d["out"] if r in FAM}
        self.fl = d["fl"]
        self.mem = [parse_mem(o, self.base) for o in self.ops]
        t = int(self.ops[0], 16) if self.ops and re.fullmatch(r"0x[0-9a-f]+", self.ops[0]) else None
        self.cls, self.form, self.ftd = classify(self.ft, self.b, t is not None)
        self.target = t if self.cls in DIRECT else None
        self.nxt = self.a + self.n
        self.sf, self.sn = stack_form(self.b)                         # S3.11 stack opcode form and its move

    def detail(self):
        """The detail record of an unclassified control transfer (six fields and the producer; reviewer's ruling Q5
        on step 2). Ghidra has no numeric instruction id: the field is null; the name is the SLEIGH mnemonic, the
        groups hold the flow type, the rendered mnemonic is the complete instruction text (per-implementation
        fields, not cross-tool equality keys)."""
        return {"instruction_address": self.a, "instruction_bytes": self.b.hex(), "decoder_instruction_id": None,
                "decoder_instruction_name": self.m, "decoder_groups": [f"ghidra_flow_type:{self.ft}"],
                "rendered_mnemonic": self.t, "decoder_provider": "GHIDRA_SLEIGH"}


def parse_mem(o, base):
    """{'size','seg','base','index','disp'} for a memory operand text of Ghidra's listing, else None. String
    instructions' implicit operands (ES:EDI, ESI) are memory at offset 0."""
    if base in STRING_OPS and o in ("ES:EDI", "ESI", "EDI", "DS:ESI"):
        return {"size": None, "seg": o.split(":")[0] if ":" in o else None, "base": o.split(":")[-1], "index": None,
                "disp": 0, "implicit": True}
    m = re.fullmatch(r"(?:(\w+) ptr )?(?:(\w\w):)?\[(.*)\]", o)
    if not m: return None
    size, seg, inner = m.group(1), m.group(2), m.group(3)
    b = ix = None; disp = 0
    for term in inner.split(" + "):
        term = term.strip()
        if re.fullmatch(r"-?0x[0-9a-f]+|-?\d+", term):
            disp += int(term, 0)
            if disp >= 0x80000000: disp -= 0x100000000            # Ghidra prints some negative offsets unsigned
        elif "*" in term: ix = term.split("*")[0]
        elif term in FULL: b = term if b is None else b
        else: return {"size": size, "seg": seg, "base": None, "index": "?", "disp": 0, "implicit": False}
    return {"size": size, "seg": seg, "base": b, "index": ix, "disp": disp, "implicit": False}


SIZE = {"byte": 1, "word": 2, "dword": 4, "float": 4, "qword": 8, "double": 8, "tword": 10, "xmmword": 16}


class Fn:
    def __init__(self, e, d):
        self.e = e
        self.ins = sorted((I(x) for x in d["ins"]), key=lambda i: i.a)
        self.at = {i.a: k for k, i in enumerate(self.ins)}
        self.body = d["body"]


# ---------------------------------------------------------------------------------------------------- structure
def _jumpish(i):
    """A block end that makes the next decoded instruction a leader: a jump, a ret, or an approved trap form
    (ruling B2B-5: INT3, UD2, HLT; a fixed list)."""
    return i.cls in BLOCK_END                    # an unclassified control transfer included (a block end)


def structure(fn, entries, names):
    """Structure clause (Rev 1.22) as the reviewer's rulings on the declared entry and on body-range gaps read it
    (DRAFT v4, 2026-11-13). Counts (blocks, cyclomatic complexity, rets, idioms, the fs:[0] test, the switch test)
    cover every instruction of the body. Entry-rooted results (kind, the SEH-prolog window) need a decoded instruction
    at the declared entry; without one `kind` is None and no window result is given. A block has a fall-through
    successor only when the architectural fall-through address is a decoded instruction of the body; an instruction
    whose address-order predecessor does not fall onto it begins a block (the lowest instruction, the first one
    after a gap). The loop search starts at the declared-entry block. The tail-jump fact needs a body of one
    contiguous range whose first instruction is the declared entry and whose highest-addressed instruction is a jump
    out of the body."""
    ins, at = fn.ins, fn.at
    if not ins: return None
    has_entry = fn.e in at
    lead = {fn.e} if has_entry else set()
    for k, i in enumerate(ins):
        if k == 0 or ins[k - 1].nxt != i.a: lead.add(i.a)
        if _jumpish(i):
            if i.target in at: lead.add(i.target)
            if k + 1 < len(ins): lead.add(ins[k + 1].a)
    succ = collections.defaultdict(list); cur = None
    for k, i in enumerate(ins):
        if i.a in lead: cur = i.a
        if not (k + 1 == len(ins) or ins[k + 1].a in lead): continue
        fall = [i.nxt] if i.nxt in at else []
        # a ret, a trap (ruling B2B-5) and an unclassified control transfer have no successor
        if i.cls in RETS or i.cls in (TRAP, UNC): continue
        if i.cls in (DIRECT_JUMP, IND_JUMP): succ[cur] += [i.target] if i.target in at else []
        elif i.cls in COND: succ[cur] += ([i.target] if i.target in at else []) + fall
        else: succ[cur] += fall
    loop = False
    if has_entry:
        color = {fn.e: 1}; stack = [(fn.e, iter(succ[fn.e]))]
        while stack and not loop:
            node, it = stack[-1]
            for s in it:
                if color.get(s) == 1: loop = True; break
                if s not in color: color[s] = 1; stack.append((s, iter(succ[s]))); break
            else: color[node] = 2; stack.pop()
    cond = [i for i in ins if i.cls in COND]
    switch = [i for i in ins if i.cls == IND_JUMP and re.search(r"\*0x4\b", i.ops[0] if i.ops else "")]
    kind = None if not has_entry else "switch" if switch else "loop" if loop else "branches" if cond else "straight-line"
    last = ins[-1]
    tail_kind = tail_target = None
    if len(fn.body) == 1 and ins[0].a == fn.e and last.cls in (DIRECT_JUMP, IND_JUMP):
        if last.cls == DIRECT_JUMP and not in_body(fn, last.target):
            tail_target = last.target; tail_kind = "entry" if last.target in entries else "non-entry"
        elif last.cls == IND_JUMP and not switch[-1:] == [last]:
            tail_kind = "indirect"
    first = lambda test: next((i.a for i in ins if test(i)), None)
    idioms = []
    if any(i.base.startswith("MOVS") and "REP" in i.pre and not any("XMM" in o for o in i.ops) for i in ins): idioms.append("rep movs")
    if any(i.base.startswith("STOS") and "REP" in i.pre for i in ins): idioms.append("rep stos")
    if any("LOCK" in i.pre for i in ins): idioms.append("lock")
    if any(any("XMM" in o for o in i.ops) for i in ins): idioms.append("SSE")
    if any(i.base.startswith("F") for i in ins): idioms.append("x87")
    if any(i.base in ("DIV", "IDIV") for i in ins): idioms.append("division")
    at_ = {"rep movs": first(lambda i: i.base.startswith("MOVS") and "REP" in i.pre),
           "rep stos": first(lambda i: i.base.startswith("STOS") and "REP" in i.pre),
           "lock": first(lambda i: "LOCK" in i.pre), "SSE": first(lambda i: any("XMM" in o for o in i.ops)),
           "x87": first(lambda i: i.base.startswith("F")), "division": first(lambda i: i.base in ("DIV", "IDIV"))}
    seh_names = {e for e, n in names.items() if re.search(r"SEH_prolog", n)}
    seh = first(lambda i: any(re.search(r"FS:\[0x0\]", o) for o in i.ops))
    if seh is None and has_entry:
        # the instruction at the declared entry and up to the next three consecutively decoded instructions of the
        # same contiguous range; not through a gap, not through branch targets
        rng = lambda a: next((n for n, (lo, hi) in enumerate(fn.body) if lo <= a <= hi), None)
        k = at[fn.e]; window = [ins[k]]
        while len(window) < 4 and k + 1 < len(ins) and ins[k + 1].a == ins[k].nxt and rng(ins[k + 1].a) == rng(fn.e):
            k += 1; window.append(ins[k])
        seh = next((i.a for i in window if i.cls == DIRECT_CALL and i.target in seh_names), None)
    return {"kind": kind, "blocks": len(lead), "cc": 1 + len(cond), "rets": sum(1 for i in ins if i.cls in RETS),
            "self": first(lambda i: i.cls == DIRECT_CALL and i.target == fn.e), "tail_kind": tail_kind,
            "tail_target": tail_target, "seh": seh, "idioms": idioms, "idiom_at": at_,
            "switch_at": switch[0].a if switch else None, "has_entry": has_entry}


def shape(fn):
    """A shape is read from the declared entry (reviewer's ruling, 2026-11-13): `empty` when the instruction at the
    declared entry is a `ret`; thunk, returns 0, returns a constant and getter only when the body holds exactly the
    required number of instructions and the declared entry is the first instruction in address order (for the
    two-instruction shapes the second must be the first one's fall-through: no path crosses a gap). No shape without
    a decoded instruction at the declared entry."""
    ins = fn.ins
    if not ins or fn.e not in fn.at: return None
    if ins[fn.at[fn.e]].cls in RETS: return "empty"
    if ins[0].a != fn.e: return None
    if len(ins) == 1 and ins[0].cls in (DIRECT_JUMP, IND_JUMP):
        o = ins[0].ops[0] if ins[0].ops else ""
        if ins[0].target is not None: return f"thunk to {hx(ins[0].target)}"
        m = re.fullmatch(r"dword ptr \[(0x[0-9a-f]+)\]", o)
        return f"thunk to dword ptr [{hx(int(m.group(1), 16))}]" if m else f"thunk to {o.lower()}"
    if len(ins) == 2 and ins[1].cls in RETS and ins[0].nxt == ins[1].a:
        i = ins[0]
        if i.base == "XOR" and i.ops == ["EAX", "EAX"]: return "returns 0"
        if i.base == "MOV" and i.ops[0] == "EAX" and re.fullmatch(r"-?0x[0-9a-f]+", i.ops[1]):
            v = int(i.ops[1], 16) & 0xffffffff
            return f"returns constant {hx(v) if v > 9 else v}"
        mm = i.mem[1] if len(i.mem) > 1 else None
        if i.base in ("MOV", "MOVZX") and i.ops[0] == "EAX" and mm and mm["base"] == "ECX" and mm["index"] is None:
            return f"getter: returns this->field_{hx(mm['disp']) if mm['disp'] else '0'}"
    return None

# ---------------------------------------------------------------------------------------------------- successors
def successors(fn, k, no_return):
    """Instruction-level successors of ins[k] (Rev 1.22 block rules at instruction granularity)."""
    i = fn.ins[k]; at = fn.at
    nxt = [at[i.nxt]] if i.nxt in at else []
    c = i.cls
    # a ret, a trap (no architectural fall-through, b2a) and an unclassified control transfer (terminal: no
    # fall-through, no inferred target) end the path
    if c in RETS or c in (TRAP, UNC): return []
    if c in (DIRECT_JUMP, IND_JUMP): return [at[i.target]] if i.target in at else []
    if c in COND: return ([at[i.target]] if i.target in at else []) + nxt
    if c == DIRECT_CALL and no_return(i.target): return []
    return nxt


def successor_edges(fn, k, no_return=lambda t: False):
    """The successors of ins[k] as normalized edges [(successor address or None, kind)] (reviewer's ruling Q9 on
    step 2): FALL_THROUGH, DIRECT_BRANCH_TARGET, CONDITIONAL_TAKEN, CONDITIONAL_FALLTHROUGH, DIRECT_CALL_FALLTHROUGH,
    INDIRECT_CALL_FALLTHROUGH, or one (None, TERMINAL) when the instruction has no successor in the body."""
    i = fn.ins[k]; c = i.cls; succ = [fn.ins[x].a for x in successors(fn, k, no_return)]
    if not succ: return [(None, "TERMINAL")]
    if c == DIRECT_JUMP: kinds = ["DIRECT_BRANCH_TARGET"]
    elif c in COND: kinds = (["CONDITIONAL_TAKEN"] if i.target in fn.at else []) + (["CONDITIONAL_FALLTHROUGH"] if i.nxt in fn.at else [])
    elif c == DIRECT_CALL: kinds = ["DIRECT_CALL_FALLTHROUGH"]
    elif c == IND_CALL: kinds = ["INDIRECT_CALL_FALLTHROUGH"]
    else: kinds = ["FALL_THROUGH"]
    assert len(kinds) == len(succ), f"successor kinds of {hx(i.a)}"
    return list(zip(succ, kinds))


def reached(fn, no_return=lambda t: False):
    """Indices of the instructions reached from the declared entry through the instruction-level successors."""
    if fn.e not in fn.at: return []
    seen = {fn.at[fn.e]}; todo = [fn.at[fn.e]]
    while todo:
        for s in successors(fn, todo.pop(), no_return):
            if s not in seen: seen.add(s); todo.append(s)
    return sorted(seen)


def reads_for_liveness(i):
    """Register families an instruction reads for the live-on-entry classification (Rev 1.33 / 1.37 exclusions)."""
    if i.sf == "PUSH" and i.ops and i.ops[0] in ("EBX", "ESI", "EDI", "EBP"): return set()     # S3.11 opcode form
    if i.sf == "POP": return set()
    if i.base == "MOV" and i.ops == ["EDI", "EDI"]: return set()
    if i.base in ("XOR", "SUB") and len(i.ops) == 2 and i.ops[0] == i.ops[1] and i.ops[0] in FAM: return set()
    return set(i.rd)


def writes_for_liveness(i):
    if i.base == "MOV" and i.ops == ["EDI", "EDI"]: return set()
    w = set(i.wr)
    if i.cls in CALLS: w |= {"eax", "ecx", "edx"}
    return w


def live_in(fn, no_return):
    """{reg: (reads, only_pushed, pushes)} for eax/ebx/edx/esi/edi: forward 'not yet written on some path'."""
    n = len(fn.ins)
    if not n or fn.e not in fn.at: return {}
    unw = [None] * n; s0 = fn.at[fn.e]; unw[s0] = set(LIVE); work = [s0]
    succ = [successors(fn, k, no_return) for k in range(n)]
    while work:
        k = work.pop(); i = fn.ins[k]
        out = unw[k] - writes_for_liveness(i)
        for s in succ[k]:
            new = (unw[s] or set()) | out
            if unw[s] is None or new != unw[s]: unw[s] = new; work.append(s)
    res = {}
    for r in LIVE:
        reads = [i.a for k, i in enumerate(fn.ins) if unw[k] is not None and r in unw[k] and r in reads_for_liveness(i)]
        if not reads: continue
        pushes = [a for a in reads if fn.ins[fn.at[a]].sf == "PUSH" and fn.ins[fn.at[a]].ops[0] in FULL]
        only = len(pushes) == len(reads)
        nc = []
        if only:
            for a in pushes:
                k = fn.at[a]; c = None
                for j in range(k + 1, n):
                    x = fn.ins[j]
                    if fn.ins[j - 1].nxt != x.a: break                 # no path across a body-range gap
                    if x.cls in CALLS: c = x.a; break
                    if x.cls in BLOCK_END: break
                    if j + 1 < n and is_leader(fn, fn.ins[j + 1].a): break
                nc.append((a, c))
        res[r] = {"reads": reads, "only_pushed": only, "pushes": nc}
    return res


def is_leader(fn, a):
    L = getattr(fn, "_lead", None)
    if L is None:
        L = {fn.e, fn.ins[0].a}
        for k, i in enumerate(fn.ins):
            if k and fn.ins[k - 1].nxt != i.a: L.add(i.a)              # after a decoding discontinuity (B2B-1)
            if _jumpish(i):
                if i.target in fn.at: L.add(i.target)
                if k + 1 < len(fn.ins): L.add(fn.ins[k + 1].a)
        fn._lead = L
    return a in L


ECX_PART = ("CL", "CH", "CX")


def _is_jump(i):
    """A jump for the entry scan: every JMP (direct or indirect), every conditional branch, LOOP/LOOPE/LOOPNE/JECXZ."""
    return i.cls in JUMPS


def _ecx_tokens(i):
    """ECX-family register names written in the instruction's operand texts (memory operands included)."""
    return {t for o in i.ops for t in re.findall(r"[A-Z]+", o) if t in ("ECX",) + ECX_PART}


def this_at_entry(fn):
    """SOP Rev 1.37 DRAFT v4, *This at entry* (reviewer ruling D10), on Ghidra's decoding: `this at entry` only when a
    full-width ECX read occurs before any entry-scan boundary. The scan starts at the entry and walks the entry
    sequence; it stops BEFORE the earliest of (1) an instruction that is the target of a direct jump inside the function
    (unconditional or conditional relative branch with an explicit target, LOOP/LOOPE/LOOPNE/JECXZ included; when the
    entry itself is such a target the scan is empty) and (2) the first jump, call or ret (not scanned itself). `push ecx`
    is not a read. `xor ecx, ecx` / `sub ecx, ecx` are pure writes. Other forms naming full ECX: a read when Ghidra's
    input set has ECX (source, memory base/index, read-modify-write destination, `or ecx, -1`, `and ecx, 0`), else a
    write. Fail closed (not this at entry): before a qualifying read, any CL/CH/CX operand or access, or an ECX-family
    access with no ECX-family operand text (implicit use: rep string instructions, cpuid, pushad)."""
    if fn.e not in fn.at: return False, None
    targets = {i.target for i in fn.ins if _is_jump(i) and i.target in fn.at}
    k = fn.at[fn.e]
    while k < len(fn.ins):
        i = fn.ins[k]
        if i.a in targets: return False, None                    # boundary (1), the entry included
        # boundary (2), not scanned; an unclassified control transfer ends the scan the same way
        if _is_jump(i) or i.cls in CALLS or i.cls in RETS or i.cls == UNC: return False, None
        raw = set(fn_raw_regs(i))
        toks = _ecx_tokens(i)
        if i.sf == "PUSH" and i.ops == ["ECX"]: pass
        elif i.base in ("XOR", "SUB") and i.ops == ["ECX", "ECX"]: return False, None
        elif toks & set(ECX_PART) or raw & set(ECX_PART): return False, None
        elif "ECX" in toks:
            if "ECX" in i.raw_in: return True, i.a
            if "ECX" in i.raw_out: return False, None
        elif "ECX" in raw: return False, None                    # implicit ECX use, no ECX-family operand
        if i.nxt not in fn.at: return False, None
        k = fn.at[i.nxt]
    return False, None


def fn_raw_regs(i):
    return list(i.raw_in) + list(i.raw_out)


# ---------------------------------------------------------------------------------------------------- Gate 1 measure
def gate1(fn, fns):
    """The Gate 1 stack-argument measure (SOP Rev 1.12/1.13) re-implemented on Ghidra's instructions: EBP frame
    (`push ebp; mov ebp, esp`, optionally after `mov edi, edi`, or `push; push; call __SEH_prolog4`): highest
    [ebp + X >= 8] read; else frameless depth tracking with callee pops."""
    ins = fn.ins
    if not ins: return None
    rets = {(i.ops[0] if i.ops else "") for i in ins if i.base == "RET"}
    # the record writes ret operands as the description tool's disassembler prints them (decimal below 10, else hex)
    rets = {("" if r == "" else (str(int(r, 16)) if int(r, 16) < 10 else hx(int(r, 16)))) for r in rets}
    j = ins[1:] if ins[0].base == "MOV" and ins[0].ops == ["EDI", "EDI"] else ins
    seh = len(j) > 2 and j[0].base == "PUSH" and j[1].base == "PUSH" and j[2].base == "CALL" and j[2].target in SEH
    if seh or (len(j) >= 2 and j[0].base == "PUSH" and j[0].ops == ["EBP"] and j[1].base == "MOV" and j[1].ops == ["EBP", "ESP"]):
        hi = 0
        for i in ins:
            for o, mm in zip(i.ops, i.mem):
                if mm and not mm.get("implicit") and mm["base"] == "EBP" and mm["index"] is None and mm["disp"] >= 8:
                    hi = max(hi, mm["disp"] + (8 if mm["size"] in ("qword", "double") else 4))
        return ((hi - 8) // 4 if hi else 0), rets
    # frameless
    at = fn.at
    start = 0
    depth_at, todo, hi = {start: 0}, [start], -1
    while todo:
        k = todo.pop(); d = depth_at[k]
        while k < len(ins):
            i = ins[k]
            for mm in i.mem:
                if mm and not mm.get("implicit") and mm["base"] == "ESP" and mm["index"] is None and mm["seg"] is None:
                    x = mm["disp"]
                    if x - d >= 4: hi = max(hi, (x - d - 4) // 4 + (1 if mm["size"] in ("qword", "double") else 0))
            nd = d; b = i.base
            if b == "PUSH": nd = d + 4
            elif b == "POP": nd = d - 4
            elif b in ("SUB", "ADD") and i.ops and i.ops[0] == "ESP":
                if not re.fullmatch(r"-?0x[0-9a-f]+", i.ops[1]): return None
                v = int(i.ops[1], 16); nd = d + v if b == "SUB" else d - v
            elif b == "CALL":
                pops = callee_pops(i.target, fns) if i.target is not None else 0
                if i.target is not None and i.target not in fns: pops = 0
                if pops is None: return None
                nd = d - 4 * pops
            elif (i.ops and i.ops[0] == "ESP") or b in ("ENTER", "LEAVE"): return None
            if b == "RET": break
            if b == "JMP":
                if i.target in at: nxt = [at[i.target]]
                else: break
            elif i.ft == "CONDITIONAL_JUMP":
                if i.target is None: return None
                if i.target in at: nxt = [at[i.target], k + 1]
                else: return None
            else: nxt = [k + 1]
            for n2 in nxt[1:]:
                if n2 in depth_at:
                    if depth_at[n2] != nd: return None
                else: depth_at[n2] = nd; todo.append(n2)
            n2 = nxt[0]
            if n2 in depth_at:
                if depth_at[n2] != nd: return None
                break
            depth_at[n2] = nd; k, d = n2, nd
    return hi + 1, rets


SEH = set()


def callee_pops(t, fns):
    f = fns.get(t)
    if f is None: return None
    rs = {(i.ops[0] if i.ops else "") for i in f.ins if i.base == "RET"}
    if len(rs) != 1: return None
    r = next(iter(rs)); return 0 if r == "" else int(r, 16) // 4


# ---------------------------------------------------------------------------------------------------- value tracker
TRACKED = lambda v: v is not None and (v == "this" or (isinstance(v, tuple) and v[0] in ("arg", "in")))


class St:
    __slots__ = ("R", "S", "P", "X", "argok", "argkill")

    def __init__(self, R, P):
        self.R = dict(R); self.S = {}; self.P = P; self.X = False; self.argok = True; self.argkill = set()

    def copy(self):
        s = St.__new__(St); s.R = dict(self.R); s.S = dict(self.S); s.P = self.P; s.X = self.X
        s.argok = self.argok; s.argkill = set(self.argkill); return s

    def key(self):
        return (tuple(sorted(self.R.items(), key=repr)),
                tuple(sorted(self.S.items(), key=repr)), self.P, self.X, self.argok, tuple(sorted(self.argkill)))

    def values(self):
        return {v for v in self.R.values() if TRACKED(v)} | {v for v in self.S.values() if TRACKED(v)}


# esp epochs (Rev 1.37 DRAFT v4, Stack slots), R3b. The epochs form a forest. Roots: the entry epoch E0 and every epoch
# begun by an unknown esp change, ("w" | "c" | "m", address). A bounded alignment `and esp, -2^k` (k >= 1) at position P
# of epoch A begins the child ("a", address, A, P, k), whose base is A's base + P - delta for an unknown delta,
# 0 <= delta < 2^k. A slot is (epoch, position) -> value and covers 4 bytes; a register proven to hold an exact stack
# position holds ("pos", epoch, position).
E0 = "E0"
DROP_REGION = "tracker dropped slot provenance"                                 # Leaving a stack region
DROP_BELOW = "tracker dropped slot provenance: slot lies below restored ESP"    # Slots left below ESP (D8)
DROP_UNKNOWN = "tracker dropped slot provenance: untrackable ESP write"         # Loss point of an unknown ESP change
# Unknown-ESP writes (D7), generic record wording of the reviewer's ruling on the R3f1 items; the affected kind is
# stated separately as provenance_kind (ESP_SLOT, EBP_SLOT, ARGUMENT).
DROP_D7 = "tracker dropped provenance: write through unknown ESP"
# Loss point of a disagreeing merge: a block-entry event, outside the per-instruction precedence order.
DROP_MERGE = "tracker dropped provenance at block entry: disagreeing merge"
# Primary loss cause (reviewer's R3c ruling 4, list of six after the ruling on the R3f1 items): one cause per value
# and instruction, the first of CALL_SLOT_RULE, STACK_ADDRESS_ESCAPE, UNKNOWN_ESP_CHANGE, D7_UNKNOWN_ESP_WRITE,
# SLOTS_LEFT_BELOW_ESP, LEAVING_STACK_REGION; an ordinary write of the value's own location is no drop cause.
# Segment-register push, possible write (reviewer's confirmation 2026-11-13): its own record cause, ahead of the
# unknown ESP change of the same instruction for a slot that overlaps the modeled footprint.
DROP_SEGPUSH = "tracker dropped provenance: segment-register push possible write"
PRECEDENCE = ("call", "stack-address escape", DROP_SEGPUSH, DROP_UNKNOWN, DROP_D7, DROP_BELOW, DROP_REGION)
SEGREGS = {"CS", "SS", "DS", "ES", "FS", "GS"}
W16 ={"AX", "BX", "CX", "DX", "SI", "DI", "BP", "SP"}
PUSH_N = {"PUSHFD": 4, "PUSHF": 2, "PUSHAD": 32, "PUSHA": 16}
POP_N = {"POPFD": 4, "POPF": 2, "POPAD": 32, "POPA": 16}


def ep_parent(e):
    return e[2] if isinstance(e, tuple) and e[0] == "a" else None


def ep_ancestry(e):
    out = [e]
    while ep_parent(out[-1]) is not None: out.append(ep_parent(out[-1]))
    return out


def ep_root(e):
    return ep_ancestry(e)[-1]


def ep_rel(e, anc):
    """Interval (lo, hi) of the base of epoch e measured from the base of its ancestor anc (every permitted delta)."""
    lo = hi = 0
    while e != anc:
        lo += e[3] - ((1 << e[4]) - 1); hi += e[3]; e = e[2]
    return lo, hi


def may_overlap(e1, p1, n1, e2, p2, n2):
    """Whether n1 bytes at (e1, p1) may overlap n2 bytes at (e2, p2): exact in one epoch, for some delta when the
    epochs share an ancestor (measured from the deepest common one), and always when they share none."""
    if e1 == e2: return p1 < p2 + n2 and p2 < p1 + n1
    a2 = ep_ancestry(e2)
    c = next((x for x in ep_ancestry(e1) if x in a2), None)
    if c is None: return True
    lo1, hi1 = ep_rel(e1, c); lo2, hi2 = ep_rel(e2, c)
    return lo1 + p1 <= hi2 + p2 + n2 - 1 and lo2 + p2 <= hi1 + p1 + n1 - 1


class Tracker:
    def __init__(self, fn, mode, summ, init, entries):
        self.fn, self.mode, self.summ, self.entries = fn, mode, summ, entries
        self.init = init; self.dropped = {}; self.kinds = {}
        # S3.5 (rulings 2026-11-13, POSITION_MERGE_CAUSE_LOST_IN_CYCLE): the joins that received differing tracked-known
        # position descriptors in any fixed-point iteration; monotonic, never removed
        self.merged = set()

    def pos(self, st, reg):
        """The exact stack position (epoch, position) the register is proven to hold, else None."""
        v = st.R.get(FAM.get(reg)); return (v[1], v[2]) if isinstance(v, tuple) and v[0] == "pos" else None

    def unknown_esp(self, st):
        """ESP has no tracked position: the current epoch does not descend from the entry epoch (D7, D9)."""
        return ep_root(st.P[0]) != E0

    def addr(self, st, mm):
        """(epoch, position) of an esp-relative access, or of an ebp-relative one while ebp holds a proven stack
        position; None otherwise."""
        if mm is None or mm.get("implicit") or mm["index"] is not None or mm["seg"] == "FS": return None
        if mm["base"] == "ESP": return (st.P[0], st.P[1] + mm["disp"])
        if mm["base"] == "EBP":
            fr = self.pos(st, "EBP")
            if fr: return (fr[0], fr[1] + mm["disp"])
        return None

    def get(self, st, ad):
        """A read resolves to a slot only at the same epoch and position (a child position never names one parent
        slot for every delta); else the argument the location holds by position (entry epoch), when not written."""
        if ad in st.S: return st.S[ad]
        ep, p = ad
        if self.mode == "main" and st.argok and ep == E0 and p > 0 and p % 4 == 0 and (p // 4) not in st.argkill:
            return ("arg", p // 4)
        return None

    def store(self, st, ad, val, size):
        """A write of `size` bytes: removes every slot it may overlap, then stores a full-width tracked value."""
        ep, p = ad
        for k in [k for k in st.S if may_overlap(ep, p, size, k[0], k[1], 4)]: del st.S[k]
        if ep_root(ep) == E0:                               # incoming argument positions the write may overlap
            lo, hi = ep_rel(ep, E0); a, z = max(1, lo + p - 3), hi + p + size
            if z - a > 0x4000: st.argok = False
            else:
                for q in range(a, z):
                    if q % 4 == 0: st.argkill.add(q // 4)
        # Unknown-ESP epoch (reviewer ruling R3b Q1): a write there creates no tracked slot
        if size == 4 and val is not None and ep_root(ep) == E0: st.S[ad] = val

    def esp_write(self, st, untrackable=False):
        """D7: while ESP has no tracked position, an instruction that writes through ESP removes every ebp-relative
        slot (the slots of the epoch in which ebp holds an exact position) and ends the provenance of every incoming
        argument position (reviewer ruling R3b Q3). untrackable: a write through ESP whose footprint is not
        computed although ESP is not unknown (a segment-register push at a bounded position): the same loss rules
        apply to every tracked slot."""
        if self.unknown_esp(st) or untrackable:
            fr = self.pos(st, "EBP")
            # after an unknown change only slots of ebp's epoch are left: provenance_kind EBP_SLOT
            if fr: self.drop(st, [k for k in st.S if k[0] == fr[0]], DROP_D7, "EBP_SLOT")
            if untrackable: self.drop(st, list(st.S), DROP_D7, "ESP_SLOT")
            st.argok = False

    def invalidate(self, st):
        st.S = {}; st.argok = False

    def unknown(self, st, tag):
        """Unknown esp change: every esp-relative slot goes, a new root epoch begins; the ebp-relative slots (D7: the
        slots of the epoch in which ebp holds an exact position) stay. The removed slots are a provenance loss at
        this instruction (untrackable ESP write), not a memory write (reviewer's R3c ruling 3)."""
        fr = self.pos(st, "EBP")
        self.drop(st, [k for k in st.S if not (fr and k[0] == fr[0])], DROP_UNKNOWN)
        st.P = (tag, 0)

    def drop(self, st, keys, cause, kind=None):
        """A conservative loss of slot provenance (no memory write): the slots go, and the tracked values they held
        are noted with the cause for the loss wording (per value the cause first in PRECEDENCE stays); a D7 drop
        also notes the provenance_kind."""
        for k in keys:
            v = st.S.pop(k)
            if TRACKED(v) and (v not in self.dropped or PRECEDENCE.index(cause) < PRECEDENCE.index(self.dropped[v])):
                self.dropped[v] = cause
                if kind is not None: self.kinds[v] = kind

    def below(self, st):
        """Slots left below ESP (D8): ESP has moved upward to an exact or bounded position of the entry root; every
        slot whose complete byte range lies below ESP for every permitted position goes. Positions are compared from
        the deepest common ancestor epoch; a slot beginning at ESP or above stays. An unknown ESP position does not
        use this rule. Incoming argument positions are subject to the same test (reviewer's R3c ruling 2): argument
        k (bytes 4k..4k+3 of the entry epoch) loses its provenance when it lies wholly below the lowest permitted ESP."""
        ep, p = st.P
        if ep_root(ep) != E0: return
        lo = ep_rel(ep, E0)[0] + p
        if lo > 0x4000: st.argok = False
        else: st.argkill.update(range(1, lo // 4))          # 4k + 4 <= lo
        anc = ep_ancestry(ep); gone = []
        for (e, q) in st.S:
            c = next((x for x in ep_ancestry(e) if x in anc), None)
            if c is None: continue
            if ep_rel(e, c)[1] + q + 4 <= ep_rel(ep, c)[0] + p: gone.append((e, q))
        self.drop(st, gone, DROP_BELOW)

    def move(self, st, d):
        """esp moves by the constant d inside the current epoch; an upward move applies D8."""
        st.P = (st.P[0], st.P[1] + d)
        if d > 0: self.below(st)

    def set_exact(self, st, ad):
        """esp := an exact position p of epoch R (`mov esp, ebp`, `leave`, `lea esp, [ebp + d]`, `mov esp, r`).
        Leaving a stack region: only the slots whose epoch is in the ancestry of R stay. Direction (D9): the move is
        upward unless the prior position is comparable (same root, the entry root) and the new position is not above
        the lowest permitted prior position; an upward move applies D8."""
        old = st.P; anc = ep_ancestry(ad[0])
        self.drop(st, [k for k in st.S if k[0] not in anc], DROP_REGION)
        st.P = ad
        r = ep_root(old[0])
        not_above = r == E0 and ep_root(ad[0]) == r and \
            ep_rel(ad[0], r)[1] + ad[1] <= ep_rel(old[0], r)[0] + old[1]
        if not not_above: self.below(st)

    def step(self, st, i, ev):
        """Apply instruction i to st (in place); ev(kind, ...) records accesses."""
        b = i.base; ops = i.ops
        self.dropped = {}; self.kinds = {}
        # field accesses (before the update)
        if b != "LEA":
            for o, mm, rt in zip(ops, i.mem, i.rt):
                if mm is None or mm["base"] is None or mm["index"] is not None or mm["seg"] == "FS": continue
                if mm["base"] == "ESP": continue
                v = st.R.get(FAM[mm["base"]])
                if TRACKED(v):
                    k = {"READ": "r", "WRITE": "w", "READ_WRITE": "rw"}.get(rt)
                    if k: ev("access", v, mm["disp"], k, i.a, mm.get("implicit", False))
        handled_w = set()
        escaped_here = False

        def escape():
            nonlocal escaped_here
            self.invalidate(st); st.X = True; escaped_here = True

        fr = self.pos(st, "EBP")                                           # before the instruction
        posregs = {r for r in FULL if r != "ESP" and self.pos(st, r)}
        stackreg = lambda r: r == "ESP" or r in posregs
        w = lambda o, mm: 2 if (o in W16 or (mm is not None and mm["size"] == "word")) else 4

        def assign(reg, v):
            if v is None: st.R.pop(FAM[reg], None)
            else: st.R[FAM[reg]] = v

        # memory writes through other bases after an escape
        for o, mm, rt in zip(ops, i.mem, i.rt):
            if mm and rt in ("WRITE", "READ_WRITE") and self.addr(st, mm) is None and st.X and mm["seg"] != "FS":
                if mm["base"] not in ("ESP",) and not (mm["base"] == "EBP" and fr):
                    self.invalidate(st)
        if b == "MOV" and len(ops) == 2:
            d, s = ops; md, ms = i.mem
            if d in FULL and s in FULL:
                # amendment 13 (ruling 2026-11-15 on the step 3c paper, Q7): the identity no-op rule does not apply to
                # ESP as destination: mov esp, esp is a T10 form (unknown position, own origin, inherited causes
                # retained); no escape (Q6: a full-width identity mov r, r is none). Before: no write of ESP
                if d == s == "ESP": self.unknown(st, ("w", i.a))
                elif d == s: pass
                elif d == "ESP":                                           # mov esp, ebp / mov esp, r
                    ad = self.pos(st, s)
                    if ad: self.set_exact(st, ad)
                    else: self.unknown(st, ("w", i.a))
                elif s == "ESP":
                    # mov ebp, esp: ebp holds the position; mov r, esp: a stack-address escape, and a position token for
                    # a later `mov esp, r`. Both only from an exact source position (rulings R3b Q1, Q2 and the
                    # clarification): not in an unknown-ESP epoch and not in an active bounded-alignment epoch.
                    if d != "EBP": escape()
                    ok = st.P[0] == E0
                    if ok: st.R[FAM[d]] = ("pos", st.P[0], st.P[1])
                    else: st.R.pop(FAM[d], None)
                elif s in posregs:                                         # a copy of a stack address: escape
                    escape(); st.R.pop(FAM[d], None)
                else:
                    assign(d, st.R.get(FAM[s]))
                handled_w.add(FAM[d])
            elif d in FULL and ms is not None:
                ad = self.addr(st, ms)
                v = self.get(st, ad) if ad and (ms["size"] in ("dword", None)) else None
                if d == "ESP": self.unknown(st, ("w", i.a))
                else: assign(d, v)
                handled_w.add(FAM[d])
            elif md is not None:
                ad = self.addr(st, md)
                if s in FULL and stackreg(s): escape()
                if ad:
                    if md["base"] == "ESP": self.esp_write(st)
                    val = st.R.get(FAM[s]) if (s in FULL and not stackreg(s)) else None
                    self.store(st, ad, val, SIZE.get(md["size"], 4))
            elif d == "ESP":
                self.unknown(st, ("w", i.a)); handled_w.add("esp")
        elif i.sf in ("SEGPUSH", "SEGPOP"):
            # Segment-register push / pop (CS, SS, DS, ES, FS, GS, any operand-size prefix): an unsupported
            # stack-position operation; no operand-size inference; an unknown ESP change. Segment-register push
            # (reviewer's rule, 2026-11-13): pre-instruction ESP exact at P -> possible write footprint
            # [P - 4, P - 1]; every tracked slot or argument position that may overlap it goes (cause: segment-register
            # push possible write); bounded ESP -> an untrackable write through ESP, D7 loss rules; unknown ESP -> D7.
            # Then the unknown-ESP epoch. A pop models no stack write and restores no tracked value.
            if i.sf == "SEGPUSH":
                if st.P[0] == E0:
                    ad = (st.P[0], st.P[1] - 4)
                    self.drop(st, [k for k in st.S if may_overlap(ad[0], ad[1], 4, k[0], k[1], 4)], DROP_SEGPUSH)
                    self.store(st, ad, None, 4)                            # argument positions inside the footprint
                else: self.esp_write(st, untrackable=not self.unknown_esp(st))
            self.unknown(st, ("w", i.a)); handled_w.add("esp")
        elif i.sf == "PUSH":
            o = ops[0] if ops else None
            v = None; n = i.sn                                             # S3.11: 4, with 66 2
            if o in FULL:
                if stackreg(o): escape()
                else: v = st.R.get(FAM[o])
            st.P = (st.P[0], st.P[1] - n)
            self.esp_write(st); self.store(st, st.P, v if n == 4 else None, n)
            handled_w.add("esp")
        elif i.sf in ("PUSHF", "PUSHA"):                                   # pushfd / pushf / pushad / pusha
            n = i.sn
            if i.sf == "PUSHA": escape()                                   # pushes esp
            st.P = (st.P[0], st.P[1] - n)
            self.esp_write(st); self.store(st, st.P, None, n)
            handled_w.add("esp")
        elif i.sf in ("POPF", "POPA"):                                     # reads n bytes, restores nothing
            n = i.sn
            for k in [k for k in st.S if k[0] == st.P[0] and st.P[1] <= k[1] < st.P[1] + n]: del st.S[k]
            self.move(st, n)
            if i.sf == "POPA":
                for r in GP: st.R.pop(r, None)
            handled_w.add("esp")
        elif i.sf == "POP":
            o = ops[0] if ops else None
            n = i.sn                                                       # S3.11: 4, with 66 2
            # a pop copies the top slot only inside callee summaries, and never through an unknown ESP (D7)
            v = st.S.get(st.P) if (self.mode == "summary" and n == 4 and not self.unknown_esp(st)) else None
            st.S.pop(st.P, None)
            self.move(st, n)
            handled_w.add("esp")
            if o in FULL:
                if o == "ESP": self.unknown(st, ("w", i.a))
                else: assign(o, v)
                handled_w.add(FAM[o])
            elif o == "SP":
                # 66 5C, pop sp: a pop form whose destination is ESP (S3.11 Q3) makes the position unknown; row T10 by
                # drafting note n10. Found by fixture B of amendment 13 (case 34): this branch moved esp by 2 and the
                # generic esp write below was skipped (esp already handled), so the position stayed known
                self.unknown(st, ("w", i.a))
            elif i.mem and i.mem[0] is not None:
                ad2 = self.addr(st, i.mem[0])
                if ad2:
                    if i.mem[0]["base"] == "ESP": self.esp_write(st)
                    self.store(st, ad2, None, n)
        elif b == "LEA":
            d = ops[0]; mm = i.mem[1]
            stk = mm and ((mm["base"] in FULL and stackreg(mm["base"])) or (mm["index"] in FULL and stackreg(mm["index"])))
            if d == "ESP":                                                 # writes esp itself: no escape
                if mm and mm["base"] == "ESP" and mm["index"] is None:
                    self.move(st, mm["disp"])
                elif mm and mm["base"] == "EBP" and fr and mm["index"] is None:
                    self.set_exact(st, (fr[0], fr[1] + mm["disp"]))
                else: self.unknown(st, ("w", i.a))
            elif d == "SP":
                # lea sp, [...]: a 16-bit write of esp, an unknown esp change (row T10, drafting note n10). Found by
                # fixture B of amendment 13 (case 36): the branches below marked esp handled without changing the position
                self.unknown(st, ("w", i.a))
            elif identity_noop(i):
                # S3.5 (amendment 10, Q2): no write; the value, a frame position or a position token included, stays
                # (and is not copied: no stack-address escape)
                pass
            elif stk:
                escape(); st.R.pop(FAM.get(d), None)
            else:
                st.R.pop(FAM.get(d), None)
            handled_w.add(FAM.get(d))
        elif b in ("ADD", "SUB") and ops and ops[0] == "ESP":
            if len(ops) > 1 and re.fullmatch(r"-?0x[0-9a-f]+", ops[1]):
                v = int(ops[1], 16); self.move(st, v if b == "ADD" else -v)
            else: self.unknown(st, ("w", i.a))
            handled_w.add("esp")
        elif b == "AND" and ops and ops[0] == "ESP":
            # bounded alignment: esp := esp & -2^k with a constant 32-bit mask that is exactly -2^k
            m = (int(ops[1], 16) & 0xffffffff) if len(ops) > 1 and re.fullmatch(r"-?0x[0-9a-f]+", ops[1]) else None
            k = (0x100000000 - m).bit_length() - 1 if m else None
            if m == 0xffffffff: pass                                       # k = 0: no-op, the exact position stays
            elif m and (1 << k) == 0x100000000 - m and not self.unknown_esp(st):
                st.P = (("a", i.a, st.P[0], st.P[1], k), 0)                # child epoch; parent slots stay
            else: self.unknown(st, ("w", i.a))
            handled_w.add("esp")
        elif i.sf == "LEAVE":                                              # mov esp, ebp; pop ebp (C9 only, n5)
            if fr:
                self.set_exact(st, fr)
                v = st.S.get(st.P) if (self.mode == "summary" and not self.unknown_esp(st)) else None
                st.S.pop(st.P, None); self.move(st, 4)
                assign("EBP", v)
            else:
                self.unknown(st, ("w", i.a)); st.R.pop("ebp", None)
            handled_w |= {"ebp", "esp"}
        elif b == "ENTER":                                                 # not modeled: fail closed
            st.S = {}; st.R.pop("ebp", None); self.unknown(st, ("w", i.a))
            handled_w |= {"ebp", "esp"}
        elif i.cls in CALLS:                                               # S3.11: DIRECT_CALL / NEAR_INDIRECT_CALL
            # Calls and stack slots (v4): every call removes every tracked slot in every epoch and ends the provenance
            # of every incoming argument position (ruling R3b Q3); no callee stack-write summary is used
            self.invalidate(st)
            s = self.summ(i.target) if (i.cls == DIRECT_CALL and i.target in self.entries) else None
            for r in list(st.R):
                # a preservation summary keeps a tracked value, ebp's frame position, and (S3.5, ruling 2026-11-15:
                # a direct call whose preservation summary for the saved-token register is PASS keeps the token on
                # normal-return paths; every other call ends it) a saved-position token in that register, whatever
                # the callee's cleanup. Only direct calls to recognized entries have a summary (`s`).
                if r in SAVED and s and s["pres"].get(r): continue
                st.R.pop(r, None)
            # the post-call position: the proven cleanup (D8 then finds no slot left); else an unknown esp change
            if s and s["cleanup"] is not None: self.move(st, s["cleanup"])
            else: self.unknown(st, ("c", i.a))
            handled_w |= set(GP) | {"esp"}
        # esp written otherwise (or/xor/xchg/cmov..., 16-bit forms, masks on sp): unknown esp change
        if "esp" in i.wr and "esp" not in handled_w and i.cls not in RETS:
            self.unknown(st, ("w", i.a))
        # arithmetic on esp / a register holding a stack position into another register: escape
        if b not in ("MOV", "LEA") and i.sf not in ("PUSH", "POP", "LEAVE") and i.cls not in CALLS + RETS and not escaped_here:
            srcs = [o for o in ops if o in FULL and stackreg(o)]
            outs = {r for r in i.wr if r in GP and r != "esp"} - {FAM[s] for s in srcs}
            if srcs and outs: escape()
        # stores through stack addresses by other instructions (not LEA: Ghidra marks its address operand READ_WRITE,
        # but LEA computes an address and accesses no memory)
        if b not in ("MOV", "LEA") and i.sf not in ("PUSH", "POP", "PUSHF", "PUSHA", "POPF", "POPA", "SEGPUSH", "SEGPOP") \
                and i.cls not in CALLS:
            for o, mm, rt in zip(ops, i.mem, i.rt):
                if mm and rt in ("WRITE", "READ_WRITE"):
                    ad = self.addr(st, mm)
                    if ad:
                        if mm["base"] == "ESP": self.esp_write(st)
                        self.store(st, ad, None, SIZE.get(mm["size"], 4) if mm["size"] else 4)
            if b in STRING_OPS[:2] or b.startswith("MOVS") or b.startswith("STOS"):
                if st.X: self.invalidate(st)
        # every other register write ends the value (a proven stack position in ebp included)
        for r in i.wr:
            if r in GP and r not in handled_w:
                st.R.pop(r, None)
        return escaped_here

    def run(self, record=None, no_return=lambda t: False):
        fn = self.fn; n = len(fn.ins)
        if fn.e not in fn.at: return None
        # successors only of the instructions reached from the entry: an instruction in an unreachable block must
        # not ask for a callee summary (no summary dependency arises there; reviewer's text, 2026-11-13)
        s0 = fn.at[fn.e]
        succ = [[] for _ in range(n)]; reached = {s0}; todo = [s0]
        while todo:
            k = todo.pop(); succ[k] = successors(fn, k, no_return)
            for s in succ[k]:
                if s not in reached: reached.add(s); todo.append(s)
        preds = collections.defaultdict(list)
        for k in sorted(reached):
            for s in succ[k]: preds[s].append(k)
        entry = St(self.init, (E0, 0))
        # reverse post-order of the instructions reachable from the entry; whole sweeps until nothing changes (a
        # worklist lets stale states circulate in loops, and the fresh-epoch merge then never settles)
        order, seen, stack = [], {s0}, [(s0, iter(succ[s0]))]
        while stack:
            node, it = stack[-1]
            for s in it:
                if s not in seen: seen.add(s); stack.append((s, iter(succ[s]))); break
            else: order.append(node); stack.pop()
        order.reverse()
        IN = {}; OUT = {}
        for rnd in range(300):
            changed = False
            for k in order:
                ps = [OUT[p] for p in preds[k] if p in OUT]
                if k == s0: ps = [entry] + ps
                if not ps: continue
                new = meet(ps, fn.ins[k].a, self)
                if k in IN and IN[k].key() == new.key() and k in OUT: continue
                IN[k] = new; cur = new.copy(); self.step(cur, fn.ins[k], lambda *a: None); OUT[k] = cur
                changed = True
            if not changed: break
        else:
            raise RuntimeError(f"no fixed point in {hx(fn.e)} ({n} instructions)")
        if record is not None:
            for k in sorted(IN):
                i = fn.ins[k]
                ps = [p for p in preds[k] if p in OUT]
                if len(ps) + (1 if k == s0 else 0) > 1:
                    came = set().union(*[OUT[p].values() for p in ps]) | (entry.values() if k == s0 else set())
                    for v in came - IN[k].values(): record("lost", v, DROP_MERGE, i.a)
                cur = IN[k].copy(); before = cur.values(); x0 = cur.X
                esc = self.step(cur, i, record)
                gone = before - cur.values()
                cause = "call" if i.cls in CALLS else "stack-address escape" if (cur.X and not x0) else "write"
                # a value whose last copy went with a dropped slot: the drop wording, never a memory write
                # call and escape come first in PRECEDENCE; else the cause noted with the dropped slot, else a write
                for v in gone:
                    c = self.dropped.get(v, cause) if cause == "write" else cause
                    record("lost", v, c, i.a)
                    if c == DROP_D7: record("provenance_kind", v, self.kinds[v], i.a)
        return IN, OUT, succ


def meet(states, at, tr):
    a = states[0]
    if len(states) == 1: return a.copy()
    out = St({}, a.P)
    out.R = {r: v for r, v in a.R.items() if all(s.R.get(r) == v for s in states[1:])}
    agree = {k: v for k, v in a.S.items() if all(s.S.get(k, "_") == v for s in states[1:])}
    if all(s.P == a.P for s in states[1:]):
        out.P = a.P; out.S = agree
    else:
        # S3.5: differing tracked-known descriptors (exact, or an approved bounded alignment: an epoch of the entry root)
        # record the merge cause at this join, monotonically; identical descriptors never reach this branch
        if len({s.P for s in states if ep_root(s.P[0]) == E0}) >= 2: tr.merged.add(at)
        # a merge of unequal positions is an unknown esp change: only the agreed ebp-relative slots stay (D7)
        fr = tr.pos(out, "EBP")
        out.P = (("m", at), 0); out.S = {k: v for k, v in agree.items() if fr and k[0] == fr[0]}
    out.X = any(s.X for s in states); out.argok = all(s.argok for s in states)
    out.argkill = set().union(*[s.argkill for s in states])
    # a location shadowed (None) in one state and absent in another: keep the shadow (no value either way)
    return out


# ---------------------------------------------------------------------------------------------------- external entry
A_REQUIRED = ["target_function_entry", "target_instruction_address", "source_function_entry_or_none",
              "source_instruction_address", "transfer_kind", "source_inside_target_body", "target_is_declared_entry",
              "target_is_inside_target_body"]
B_REQUIRED = ["handler_address", "continuation_address", "owning_funcinfo_address", "target_function_entry_or_none",
              "target_is_inside_body", "target_is_declared_entry", "parse_status", "reason"]
PROVENANCE = ("target_sha256", "function_list_sha256", "ghidra_release", "processor_language",
              "compiler_specification", "exporter_or_parser_sha256", "schema_version")
INDEX_SCHEMAS = ("r137-index-2",)
A_KINDS = ("DIRECT_CALL", "DIRECT_JUMP", "CONDITIONAL_DIRECT_JUMP", "LOOP_FAMILY_DIRECT_JUMP", "JECXZ_DIRECT_JUMP")


def in_body(fn, a):
    return any(lo <= a <= hi for lo, hi in fn.body)


def transfer_kind(i):
    """The index kind of a direct transfer instruction of the dump, or None."""
    return i.cls if i.cls in DIRECT else None      # the five direct classes are the index kinds (A_KINDS)


def external_entrypoints(inbound, catch, fns, exe_sha256):
    """SOP Rev 1.37 DRAFT v4 (R3f1v), *External non-entry entrypoint*: {function: [records]} from the two supplemental
    inputs (global inbound direct-control index A, parsed catch-continuation index B), read by their eight required
    fields only. A record exists when a validated direct transfer whose source instruction lies outside F's recognized
    body (in another function body, or in no recognized function body), or a parsed catch continuation, targets an
    address inside F's body other than F's declared entry; reachability from the entry is irrelevant; a target at a
    declared entry and a target outside every body give nothing. The indexes are not trusted blindly: provenance and
    schema are checked against the dump, every used row is checked against the dump's body ranges, a source that the
    dump holds must be that direct transfer there, and every such transfer the dump itself shows must be in A.
    Any disagreement stops the run. Second value: counts."""
    flist = hashlib.sha256("\n".join(hx(e) for e in sorted(fns)).encode()).hexdigest()
    for name, ix, req in (("A", inbound, A_REQUIRED), ("B", catch, B_REQUIRED)):
        miss = [k for k in PROVENANCE if not ix.get(k)]
        if miss: raise SystemExit(f"[STOP] index {name} lacks provenance fields {miss}")
        if ix["schema_version"] not in INDEX_SCHEMAS: raise SystemExit(f"[STOP] index {name} schema {ix['schema_version']}")
        if ix["target_sha256"] != exe_sha256: raise SystemExit(f"[STOP] index {name} is of another target")
        if ix["function_list_sha256"] != flist: raise SystemExit(f"[STOP] index {name} is of another function list")
        if ix["fields"][:8] != req: raise SystemExit(f"[STOP] index {name}: required fields differ")
    if catch.get("scan_scope") != "FULL_IMAGE" or catch.get("comparison_scope") != "CLOSURE_RELEVANT_ROWS":
        raise SystemExit("[STOP] index B lacks its scope fields")
    out = collections.defaultdict(list); n = collections.Counter(); have = set()
    for r in inbound["rows"]:
        f, t, g, s, kind, src_in, is_entry, inside = r[:8]
        if f not in fns: raise SystemExit(f"[STOP] index A row for {hx(f)}, not a closure function")
        if kind not in A_KINDS: raise SystemExit(f"[STOP] index A transfer kind {kind}")
        fn = fns[f]
        if inside != in_body(fn, t) or is_entry != (t == f) or src_in != in_body(fn, s):
            raise SystemExit(f"[STOP] index A row {hx(s)} -> {hx(t)} disagrees with the dump's body of {hx(f)}")
        if g in fns and s in fns[g].at:
            i = fns[g].ins[fns[g].at[s]]
            if i.target != t or transfer_kind(i) != kind:
                raise SystemExit(f"[STOP] index A row {hx(s)} -> {hx(t)} is not that direct transfer in the dump")
            n["sources checked against the dump"] += 1
        have.add((f, t, s))
        if not inside or is_entry or src_in: continue
        between = min(lo for lo, hi in fn.body) < s < max(hi for lo, hi in fn.body)       # not in the body: in a gap of F
        out[f].append({"entry_kind": kind, "address": t, "source_address": s, "source_function": g,
                       "source_body_status": "IN_ANOTHER_FUNCTION_BODY" if g is not None else "OUTSIDE_ANY_FUNCTION_BODY",
                       "source_location_context": "OTHER_FUNCTION_BODY" if g is not None else
                       "BETWEEN_TARGET_FUNCTION_BODY_RANGES" if between else "OTHER_OUT_OF_BODY"})
        n["context " + out[f][-1]["source_location_context"]] += 1
        n["direct records"] += 1; n["direct records, source " + ("in another body" if g is not None else "outside any body")] += 1
    # completeness of A against the dump's own instructions: every direct transfer of a closure function into another
    # closure function's body (whatever the target address) must have its row
    ranges = sorted((lo, hi, f) for f, fn in fns.items() for lo, hi in fn.body)
    starts = [x[0] for x in ranges]
    if any(ranges[k][1] >= ranges[k + 1][0] for k in range(len(ranges) - 1)): raise SystemExit("[STOP] body ranges of the dump overlap")
    import bisect
    for g, gf in fns.items():
        for i in gf.ins:
            if transfer_kind(i) is None: continue
            k = bisect.bisect_right(starts, i.target) - 1
            if k < 0 or i.target > ranges[k][1]: continue             # (body ranges of the dump do not overlap)
            f = ranges[k][2]
            if (f, i.target, i.a) not in have:
                raise SystemExit(f"[STOP] index A lacks the dump's transfer {hx(i.a)} -> {hx(i.target)} into {hx(f)}")
            n["dump transfers found in A"] += 1
    seen = set()
    for r in catch["rows"]:
        h, c, fi, f, inside, is_entry, status, reason = r[:8]
        if c is None: continue
        if f is not None and f in fns and (inside is not True or in_body(fns[f], c) is not True or is_entry != (c == f)):
            raise SystemExit(f"[STOP] index B row {hx(c)} disagrees with the dump's body of {hx(f)}")
        if f is None or f not in fns or not inside or is_entry or (f, c, h) in seen: continue
        seen.add((f, c, h))
        out[f].append({"entry_kind": "CATCH_CONTINUATION", "address": c, "handler_address": h, "owning_funcinfo_address": fi,
                       "parse_status": status})
        n["catch records"] += 1
    n["functions"] = len(out)
    return {f: sorted(v, key=ee_order_key) for f, v in out.items()}, dict(n)


# S3.9 (amendment 14, ruling 2026-11-15 on the step 5b paper, Q2): external_entrypoints sorted by the S3.9 rule with
# the contractual field order of the record's kind; drafting note n12 (the assistant's reading): both kinds together by
# address, entry_kind, then the kind's own contractual fields; owning_funcinfo_address / parse_status are diagnostic
# and not part of the order. Before amendment 14: address, source / handler address, kind.
EE_CATCH_ORDER = ["address", "entry_kind", "handler_address"]
EE_DIRECT_ORDER = ["address", "entry_kind", "source_address", "source_function", "source_body_status",
                   "source_location_context"]      # every direct transfer class (call, jump, conditional, loop, jecxz)


def ee_order_key(r):
    order = EE_CATCH_ORDER if r["entry_kind"] == "CATCH_CONTINUATION" else EE_DIRECT_ORDER
    return tuple(s39_field_key(r.get(k)) for k in order)




# ---------------------------------------------------------------------------------------------------- summaries
# Step 3 text (Rev1.37_step3_text_APPROVED_20261113_amendment13.txt; ruling step 5 of 2026-11-15 brought the verifier
# from amendment 7 to amendment 11 in sub-steps 5a-5d, step 2 of the step 6 ruling to amendment 12's ruled parts, the
# step 3c ruling to amendment 13: mov esp, esp as T10, T6 / T7 bounded cause, xchg esp, esp / 16-bit SP forms T10,
# note n6 token merge, S3.9 list order):
# result codes of S3.3, S3.4, S3.5, S3.6
UNKNOWN_ESP = "UNKNOWN_ESP_AT_NORMAL_RETURN"; MERGE = "DISAGREEING_STACK_POSITION_MERGE"
INDIRECT_CALL = "INDIRECT_CALL_UNRESOLVED"; UNRESOLVED_DIRECT = "UNRESOLVED_DIRECT_TRANSFER"
UNAVAILABLE = "CALLEE_SUMMARY_UNAVAILABLE"; UNRESOLVED_TERMINAL = "UNRESOLVED_TERMINAL_TRANSFER"
EXACT = "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"; GAP = "UNRESOLVED_FALLTHROUGH_GAP"; PATH_END = "UNRESOLVED_PATH_END"
UNEQUAL = "UNEQUAL_RETURN_CLEANUP"; NO_RETURN_PATH = "NO_NORMAL_RETURN_PATH"; GENERIC = "NORMAL_RETURN_SUMMARY_UNPROVEN"
# S3.7: collected causes under which all four preservation summaries are NO_PASS (UNRESOLVED_DIRECT_TRANSFER only when
# it comes from S3.4 d, tracked separately)
NO_PRESERVATION = frozenset((UNRESOLVED_TERMINAL, PATH_END, GAP, UNC, EXACT))


def ebp_restore_form(i):
    """S3.5 EBP-based ESP restore forms: `leave` (C9), `mov esp, ebp`, `lea esp, [ebp + d]` with an approved constant
    displacement (base ebp, no index, no segment); else None."""
    if i.sf == "LEAVE": return "LEAVE"
    if i.base == "MOV" and i.ops == ["ESP", "EBP"]: return "MOV_ESP_EBP"
    if i.base == "LEA" and len(i.ops) == 2 and i.ops[0] == "ESP":
        mm = i.mem[1]
        if mm and mm["base"] == "EBP" and mm["index"] is None and not mm["seg"] and not mm.get("implicit"): return "LEA_ESP_EBP_DISP"
    return None


def identity_noop(i):
    """S3.5 (ruling 2026-11-15, Q2): an instruction that leaves a register's value unchanged is not a write of it:
    `lea r, [r]` (base r, no index, zero displacement, no segment override) or `mov r, r`. Full-width registers only
    (a 16-bit form stays a write: fail-closed)."""
    if len(i.ops) != 2 or i.ops[0] not in FULL: return False
    if i.base == "MOV": return i.ops[1] == i.ops[0]
    if i.base == "LEA":
        mm = i.mem[1]
        return bool(mm) and mm["base"] == i.ops[0] and mm["index"] is None and mm["disp"] == 0 and not mm["seg"] \
            and not mm.get("implicit")
    return False


ESP16 = ("ESP", "SP")


def esp_assignment_independent(i):
    """S3.5 (ruling 2026-11-14 on the step 3b readings, R1-2): an unsupported ESP write whose new value is independent of
    the prior ESP (mov esp, eax; mov esp, [mem]; pop esp; lea esp, [eax + ...]; lea esp, [ebx + ...]) replaces the prior
    ESP-position lineage; one derived from the prior ESP (an operation that uses ESP as its source or base: add, sub,
    and, lea esp, [esp + ...], and every other read-modify-write of ESP) retains it. The listed assignment kinds by
    decoded mnemonic with structured operands (S3.11): a move / exchange / far-pointer load into ESP, a pop into ESP,
    an lea into ESP whose address uses neither ESP as base nor as index, and the 16-bit leave (66 C9, sets SP from BP;
    drafting note n5). EBP-based restores are decided before this test (frame-proof provenance).
    Amendment 12 (ruling 2026-11-15 on the step 6 paper, reading 5a-4, the ESP-write form table): T1 xchg, T2 movzx /
    movsx, T3 far-pointer loads, T4 66 C9 are independent (the kinds above); T8 the constant-result writes xor esp, esp;
    sub esp, esp; and esp, 0; or esp, -1 are independent (the row governs over the R1-2 derived list); T5 cmov retains
    (the derived treatment, False).
    Amendment 13 (ruling 2026-11-15 on the step 3c paper): T6 enter and T7 segment push / pop retain (False); T9 ESP
    identity only in and esp, -1; lea esp, [esp + 0]; add esp, 0; sub esp, 0 (modeled by the tracker, no unknown root);
    mov esp, esp; xchg esp, esp; xor esp, 0; or esp, 0; or esp, esp; and esp, esp are T10, and row T10 governs for them
    over the R1-2 lists and row T1; T10 retains (False). Drafting note n10 (the assistant's reading): T10 also takes every
    ESP write no row, no R1-2 list and no modeled form names, writes of the 16-bit SP included; the lists and rows T1-T3,
    T8 name ESP itself, so a 16-bit SP destination is T10 (mov sp, ax; pop sp; xchg sp, ax; lea sp, [eax]; movzx sp, al;
    xor sp, sp); row T4 (66 C9) stays independent. Before amendment 13 an SP destination counted as ESP here (ESP16)."""
    ops = i.ops
    # T4 before the operand test: the 16-bit leave has no operands (found by the row T4 fixture of ruling-6 step 2:
    # the branch below `if not ops` was unreachable, so 66 C9 was treated as derived; 0 instances in the game)
    if i.base == "LEAVE" and i.sf is None: return True
    if not ops: return False
    if len(ops) == 2 and ops[0] == "ESP":                                                     # T8
        imm = (int(ops[1], 16) & 0xffffffff) if re.fullmatch(r"-?0x[0-9a-f]+", ops[1]) else None
        if i.base in ("XOR", "SUB") and ops[1] == "ESP": return True
        if (i.base == "AND" and imm == 0) or (i.base == "OR" and imm == 0xffffffff): return True
    if i.base == "MOV" and ops[:2] == ["ESP", "ESP"]: return False                            # T9 form -> T10
    if i.base in ("MOV", "MOVZX", "MOVSX", "LSS", "LDS", "LES", "LFS", "LGS"): return ops[0] == "ESP"
    # T1: ESP as one operand, another register (not SP) or a memory operand as the other; xchg esp, esp is T10
    if i.base == "XCHG": return ops.count("ESP") == 1 and "SP" not in ops
    if i.sf == "POP": return ops[0] == "ESP"
    if i.base == "LEA" and ops[0] == "ESP":
        mm = i.mem[1] if len(i.mem) > 1 else None
        return mm is not None and mm["base"] not in ESP16 and mm["index"] not in ESP16
    return False


def base_result(code, **detail):
    """An immediate base result of S3.3 (or the base record): return and all preservation summaries NO_PASS, status
    UNKNOWN (returns None), contributing reasons []."""
    return dict({"pres": {r: False for r in SAVED}, "cleanup": None, "returns": None, "reason": code, "contributing_reasons": []},
                **detail)


# S3.9 (amendment 13, ruling 2026-11-15 on the step 3c paper, Q5): every detail list sorted by its address field,
# numeric ascending, then by the remaining fields in the exact order S3.9 lists them; addresses numerically, codes and
# text lexically, null before any concrete value; serialized JSON text is not compared. Drafting note n11 (the
# assistant's reading): the address field is the record's address / normal_end_address / instruction_address, and
# target_entry for unavailable_callees; unclassified_transfers in the order of the classification ruling
# (instruction_address, instruction_bytes, decoder_instruction_id, decoder_groups, rendered_mnemonic), then
# decoder_instruction_name (the sixth field, follow-up ruling Q7), then decoder_provider; an absent field is null; false
# before true. external_entrypoints: amendment 14, see EE_ORDER / ee_order_key. Before amendment 13 the second
# key was the record's JSON text with sorted keys (origin before cause; addresses compared as decimal text).
S39_ORDER = {
    "unresolved_transfers": ["address", "transfer_kind", "target_address", "transfer_role", "target_not_function_entry",
                             "target_outside_function_body"],
    "exact_non_entry_ends": ["address", "normal_end_kind"],
    "fallthrough_gaps": ["address", "fallthrough_address", "next_body_instruction", "instruction_kind"],
    "path_ends": ["address", "architectural_fallthrough_address", "missing_fallthrough_kind"],
    "unclassified_transfers": ["instruction_address", "instruction_bytes", "decoder_instruction_id", "decoder_groups",
                               "rendered_mnemonic", "decoder_instruction_name", "decoder_provider"],
    "unavailable_callees": ["target_entry", "target_kind", "transfer_role", "target_summary_reason"],
    "normal_end_position_causes": ["normal_end_address", "normal_end_kind", "position_state", "root_cause",
                                   "origin_address_or_null"],
    "unequal_cleanup_ends": ["address", "normal_end_kind", "cleanup"],
    "no_normal_return_end_details": ["address", "end_kind", "target_entry_or_null", "trap_form_or_null"],
}


def s39_field_key(v):
    """Null first; false < true; integers by value; strings lexically; a list (decoder_groups) element-wise."""
    if v is None: return (0, 0)
    if v is True or v is False: return (1, 1 if v else 0)
    if isinstance(v, int): return (2, v)
    if isinstance(v, str): return (3, v)
    if isinstance(v, list): return (4, tuple(s39_field_key(x) for x in v))
    raise TypeError(f"S3.9 order: field value {v!r}")


def s39_sort(key, recs):
    """One detail list in the S3.9 order; position_merges is a list of addresses."""
    if key == "position_merges": return sorted(recs)
    order = S39_ORDER[key]
    unknown = sorted({f for r in recs for f in r if f not in order})
    assert not unknown, f"S3.9 order: {key} has fields S3.9 does not list: {unknown}"
    return sorted(recs, key=lambda r: [s39_field_key(r.get(f)) for f in order])


class Summaries:
    def __init__(self, fns, entries, external=None):
        self.fns, self.entries = fns, entries; self.memo = {}; self.busy = set()
        self.external = external or {}
        self.restores = {}            # S3.5 Q7: frame-proof provenance at every restore without a proven frame (review)
        self.token_restores = {}      # S3.5 amendment 9 Q2: token provenance at every `mov esp, r` without a token (review)
        # Summary reachability (reviewer's two-stage rule, 2026-11-13): round 0 uses the ordinary intraprocedural CFG
        # with every direct-call fall-through; when a direct callee is proven NO_NORMAL_RETURN (`returns` False) the
        # fall-through edge of its calls is removed, and reachability, dependency edges, cycle members and summaries
        # are recomputed until the proven set no longer changes. Nothing else prunes (a cycle member, a failed or
        # unavailable summary has `returns` unknown or True, never False).
        self.nr = set(); self.rounds = 0
        while True:
            self.rounds += 1; self.memo = {}
            self.cycle = self.summary_cycles()
            for f in sorted(fns): self(f)
            nr = {f for f, m in self.memo.items() if m is not None and m["returns"] is False}
            assert nr >= self.nr, "a proven NO_NORMAL_RETURN result was lost in a later round"
            if nr == self.nr: break
            self.nr = nr

    def dependencies(self, fn):
        """Summary-dependency edges of one function (reviewer's text, 2026-11-13): the targets of the direct calls and
        direct tail jumps that are reached from the function entry through the intraprocedural control-flow graph and
        that are recognized function entries. Transfers in unreachable blocks give no edge. A path is cut only after
        a call to a callee proven NO_NORMAL_RETURN in an earlier round (`self.nr`)."""
        if fn.e not in fn.at: return set()
        seen = {fn.at[fn.e]}; todo = [fn.at[fn.e]]; out = set()
        while todo:
            k = todo.pop(); i = fn.ins[k]
            if i.target is not None and i.target in self.entries and (
                    i.cls == DIRECT_CALL or (i.cls == DIRECT_JUMP and i.target not in fn.at)):
                out.add(i.target)
            for s in successors(fn, k, self.nr.__contains__):
                if s not in seen: seen.add(s); todo.append(s)
        return out

    def summary_cycles(self):
        """Members of every summary-dependency cycle: the strongly connected components with more than one member,
        and a function with an edge to itself. Computed before any summary, from the dependency edges alone, so the
        member set does not depend on the order in which summaries are asked for."""
        g = {f: sorted(t for t in self.dependencies(fn) if t in self.fns) for f, fn in self.fns.items()}
        index = {}; low = {}; on = set(); stack = []; out = set(); n = 0
        for root in sorted(g):
            if root in index: continue
            work = [(root, iter(g[root]))]; index[root] = low[root] = n; n += 1; stack.append(root); on.add(root)
            while work:
                v, it = work[-1]
                for w in it:
                    if w not in index:
                        index[w] = low[w] = n; n += 1; stack.append(w); on.add(w); work.append((w, iter(g[w]))); break
                    if w in on: low[v] = min(low[v], index[w])
                else:
                    work.pop()
                    if work: low[work[-1][0]] = min(low[work[-1][0]], low[v])
                    if low[v] == index[v]:
                        comp = []
                        while True:
                            w = stack.pop(); on.discard(w); comp.append(w)
                            if w == v: break
                        if len(comp) > 1 or v in g[v]: out.update(comp)
        return out

    def __call__(self, t):
        if t in self.memo: return self.memo[t]
        if t not in self.fns: self.memo[t] = None; return None
        if t in self.cycle:
            # S3.3 item 3: every member gets the immediate base result SUMMARY_CYCLE (status UNKNOWN)
            self.memo[t] = self._status(self._external(t, base_result("SUMMARY_CYCLE")))
            return self.memo[t]
        # outside a cycle no summary can be asked for while it is being computed: every summary the tracker asks for
        # lies on a dependency edge (it follows a subset of the paths `dependencies` follows)
        assert t not in self.busy, f"summary of {hx(t)} asked for while being computed, outside a summary cycle"
        self.busy.add(t)
        try: r = self.compute(self.fns[t])
        finally: self.busy.discard(t)
        self.memo[t] = r = self._status(self._external(t, r))
        return r

    @staticmethod
    def _status(r):
        """*Status vocabulary*: every summary carries the normal-return status as one of the three words; `returns`
        (True / False / None) stays as the internal state the pruning rule reads and is never an exported value."""
        r["normal_return_status"] = STATUS_WORD[r["returns"]]
        return r

    def _external(self, t, r):
        """S3.6 rule 1 (external non-entry entrypoint): primary EXTERNAL_NON_ENTRY_ENTRYPOINT; contributing reasons =
        the entry-rooted analysis's immediate base code or lone reason itself, the members of C for several causes
        (never the generic wrapper), [] when it has no reason; every detail list of the entry-rooted result stays
        (S3.9). S3.7: return and all four preservation summaries NO_PASS. S3.8: the status stays the entry-rooted one,
        PROVEN_NO_NORMAL_RETURN included (reading 10)."""
        recs = self.external.get(t)
        if not recs: return r
        out = dict(r, pres={x: False for x in SAVED}, cleanup=None, reason="EXTERNAL_NON_ENTRY_ENTRYPOINT",
                   external_entrypoints=recs)
        out["contributing_reasons"] = ([] if r.get("reason") is None else list(r["contributing_reasons"])
                                       if r["reason"] == GENERIC else [r["reason"]])
        return out

    def returns_false(self, t):
        s = self(t); return s is not None and s["returns"] is False

    def compute(self, fn):
        """The callee summary of one function from the step 3 text (amendment 13), S3.3-S3.10. Every reached
        instruction is examined; no cause ends the examination. Position causes (S3.5) are read from the tracker's
        epoch of the position (the epoch root names the cause), with join inheritance, the frame-proof provenance pass
        and the saved-position token provenance pass (`root_causes`, `frame_provenance`, `token_provenance`)."""
        if not fn.ins: return base_result("NO_INSTRUCTIONS")                                    # S3.3 item 1
        if fn.e not in fn.at:                                                                   # S3.3 item 2
            return base_result("MISSING_DECLARED_ENTRY_INSTRUCTION", missing_entry={
                "declared_entry": fn.e, "body_ranges": [[lo, hi] for lo, hi in sorted(fn.body)], "missing_entry_instruction": True})
        tr = Tracker(fn, "summary", self, {r: ("in", r) for r in SAVED}, self.entries)
        try:
            res = tr.run(no_return=self.returns_false)
        except RuntimeError:
            return base_result("ANALYSIS_NOT_CONVERGED")                                        # S3.3 item 4
        IN, OUT, succ = res
        frames = self.frame_provenance(fn, IN, OUT, succ)
        self.restores[fn.e] = frames
        tokens = self.token_provenance(fn, IN, OUT, succ)
        self.token_restores[fn.e] = tokens
        return self.collect(fn, IN, self.root_causes(fn, IN, OUT, succ, tr.merged, frames, tokens))

    def token_provenance(self, fn, IN, OUT, succ):
        """S3.5 saved-position token provenance (amendment 9, Q1 A / Q2 / Q3; amendment 10, Q2 / Q3; amendment 11, Q2):
        a separate forward pass over the converged tracker states, like the frame-proof pass. The token is the
        tracker's position token: r (a general register other than ESP and EBP) holds ("pos", E0, p) after a full-width
        `mov r, esp` while ESP is exact in the entry epoch; it is not copied (r-to-r, mov r, ebp, lea).
        Per register r the state abstracts the paths into a point: H = the token descriptors held on some paths,
        N = some path never held the token, L = the entries of the paths that lost it, ("LOSS", call) for a call
        carrying an S3.5 root cause and ("UNEXPLAINED",). Every rule treats the lost paths alike, so they are one union:
          a direct call whose callee's preservation summary for r is PASS        keeps the state (adds nothing)
          another call carrying an S3.5 root cause (no summary, or a summary     held paths -> lost with ("LOSS", call);
            without a usable cleanup)                                           lost paths add it (Q3); never-held: none
          another call without a root cause                                     held paths -> lost with UNEXPLAINED only
                                                                               (amendment 11, Q2); others unchanged
          a write of r (not an identity no-op, amendment 10 Q2)                 held paths -> lost with UNEXPLAINED; a
                                                                               write after the loss adds nothing (no
                                                                               call, no loss event: reading 5c-2)
          where the tracker proves r holds a token                              every path holds it (that descriptor)
        A join is the union of the incoming states; the entry is N.
        Amendment 12 (reading 5c-1, changed) and amendment 13 (note n6): a join where two or more incoming paths hold the
        token at different positions records ("MERGE", join) beside the other paths' entries; the token ends there.
        Returns, for every reached `mov esp, r` (r a non-EBP full-width general register) at which the tracker has no
        token in r, {address: (frozenset of LOSS calls and MERGE joins, mixed)}: mixed = some path never held the token or lost it
        with UNEXPLAINED (reading 5c-3: also when that path later gained a cause, as rule B2 of the frame pass)."""
        U = ("UNEXPLAINED",)
        REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi")
        tok = lambda st, r: isinstance(st.R.get(r), tuple) and st.R[r][0] == "pos" and st.R[r][1] == E0
        preds = collections.defaultdict(list)
        for k in IN:
            for s in succ[k]: preds[s].append(k)
        s0 = fn.at[fn.e]
        sites = [k for k in sorted(IN) if fn.ins[k].base == "MOV" and len(fn.ins[k].ops) == 2 and fn.ins[k].ops[0] == "ESP"
                 and fn.ins[k].ops[1] in FULL and fn.ins[k].ops[1] not in ("ESP", "EBP")
                 and not tok(IN[k], FAM[fn.ins[k].ops[1]])]
        out = {}
        for r in sorted({FAM[fn.ins[k].ops[1]] for k in sites}):
            assert r in REGS

            def transfer(k, cur):
                i = fn.ins[k]; H, N, L = cur
                if k in OUT and tok(OUT[k], r): return (frozenset([OUT[k].R[r]]), False, frozenset())
                if i.cls in CALLS:
                    s = self(i.target) if (i.cls == DIRECT_CALL and i.target in self.entries) else None
                    if r in SAVED and s is not None and s["pres"].get(r): return cur              # keeps the token
                    if s is None or s["cleanup"] is None:                                         # an S3.5 root cause
                        return (frozenset(), N, (L | {("LOSS", i.a)}) if (H or L) else L)
                    return (frozenset(), N, (L | {U}) if H else L)
                if r in i.wr and not identity_noop(i):
                    return (frozenset(), N, (L | {U}) if H else L)
                return cur

            T_in, T_out = {}, {}
            for _ in range(10000):
                changed = False
                for k in sorted(IN):
                    if tok(IN[k], r): new_in = (frozenset([IN[k].R[r]]), False, frozenset())
                    else:
                        parts = [T_out[p] for p in preds[k] if p in OUT and p in T_out]
                        new_in = (frozenset().union(*[x[0] for x in parts]),
                                  any(x[1] for x in parts) or k == s0, frozenset().union(*[x[2] for x in parts]))
                        # amendment 12 (reading 5c-1, changed): the token held at two or more different positions on
                        # the incoming paths: DISAGREEING_STACK_POSITION_MERGE at this join, the token ends here and the
                        # merge cause enters the token-loss provenance. Amendment 13 (drafting note n6 approved as
                        # drafted): also beside incoming paths that lost the token (their entries stay beside the
                        # merge) or never held it (N stays: the later restore is also its own origin). Before
                        # amendment 13 only when every incoming path held the token.
                        if len(new_in[0]) >= 2:
                            new_in = (frozenset(), new_in[1], new_in[2] | {("MERGE", fn.ins[k].a)})
                    new_out = transfer(k, new_in)
                    if T_in.get(k) != new_in or T_out.get(k) != new_out:
                        T_in[k], T_out[k] = new_in, new_out; changed = True
                if not changed: break
            else:
                raise AssertionError(f"{hx(fn.e)}: the saved-position token provenance pass reaches no fixed point")
            for k in sites:
                if FAM[fn.ins[k].ops[1]] != r: continue
                H, N, L = T_in[k]
                out[fn.ins[k].a] = (frozenset(e for e in L if e[0] in ("LOSS", "MERGE")), N or U in L)
        return out

    def frame_provenance(self, fn, IN, OUT, succ):
        """S3.5 frame-proof provenance (rulings of 2026-11-13 / 2026-11-14 on the 3a-1t, 3a-1u / 3a-1v and 3a-1x papers):
        a distinct forward may-dataflow over the converged tracker states (Q7). The proof holds where the tracker's ebp
        holds an exact stack position (`pos` of the entry epoch). Otherwise the state is a set of entries:
          ("LOSS", call)      the proof was lost, or is further lost, at a call carrying an S3.5 root cause and not
                              proven to keep ebp (Q2: every such later call adds its cause)
          ("SETUP", root)     mov ebp, esp at an unknown position: the provenance of that position (Q5)
          ("LOAD", root)      pop ebp / mov ebp, [esp + d] (base esp, no index, no segment) at an unknown position (Q2 of
                              the 3a-1x rulings)
          ("BOUNDED", align)  mov ebp, esp at an approved bounded position (Q5)
          ("UNEXPLAINED",)    no approved cause: the entry (no setup), a call with a usable cleanup that does not keep
                              ebp on a path that still holds the proof (Q6 as made exact by R4-1), any other ebp write
                              (an identity no-op is none, amendment 10 Q2)
          ("MERGE", join)     two or more differing held frame descriptors meet at that join (R3-1)
        A join is the union of the incoming sets (a path keeping the proof adds nothing). Returns, for every reached
        EBP-based restore without a proven frame, {address: frozenset of entries} (the provenance used for review)."""
        U = ("UNEXPLAINED",)
        proven = lambda st: isinstance(st.R.get("ebp"), tuple) and st.R["ebp"][0] == "pos" and st.R["ebp"][1] == E0
        preds = collections.defaultdict(list)
        for k in IN:
            for s in succ[k]: preds[s].append(k)
        s0 = fn.at[fn.e]

        def ebp_entry(k):
            """The entry an ebp write at k sets while the proof is absent after it."""
            i, st = fn.ins[k], IN[k]; root = ep_root(st.P[0])
            if i.base == "MOV" and i.ops == ["EBP", "ESP"]:
                if root != E0: return ("SETUP", root)
                if st.P[0] != E0: return ("BOUNDED", st.P[0][1])                     # bounded child epoch: its mask
                return U
            load = (i.sf == "POP" and i.ops == ["EBP"]) or (
                i.base == "MOV" and len(i.ops) == 2 and i.ops[0] == "EBP" and i.mem[1] is not None and i.mem[1]["base"] == "ESP"
                and i.mem[1]["index"] is None and not i.mem[1]["seg"] and i.mem[1]["size"] in ("dword", None))
            if load and root != E0: return ("LOAD", root)
            return U

        # The state is (entries, held): `held` = the frame descriptors (ebp's exact position) of the paths into this point
        # that still hold the exact frame proof (JOIN: such a path contributes no loss entry while it keeps the proof;
        # when it loses the proof later, the loss on that path is recorded then). Where the tracker proves the frame the
        # state is (empty, {that descriptor}). R3-1 (ruling 2026-11-14 on the step 3b readings): a join that receives two
        # or more differing held frame descriptors loses unified frame proof and records ("MERGE", join) - the merge
        # explains the absence on those paths, so no held path is left. The text names the case where all incoming
        # paths hold a proof; a join where further paths have already lost it records the merge for the held ones
        # as well (their own losses are already entries).
        def transfer(k, cur):
            i = fn.ins[k]; ents, held = cur
            if k in OUT and proven(OUT[k]): return (frozenset(), frozenset([OUT[k].R["ebp"]]))
            if i.cls in CALLS:
                s = self(i.target) if (i.cls == DIRECT_CALL and i.target in self.entries) else None
                keeps = s is not None and s["pres"].get("ebp")
                cause = s is None or s["cleanup"] is None                            # an S3.5 root cause at this call
                if keeps: return cur                                                 # Q4: adds nothing, the proof stays
                if cause: return (ents | {("LOSS", i.a)}, frozenset())               # LOSS; Q2 while absent: adds its cause
                # Q6 / R4-1: a call with a usable cleanup that does not keep ebp creates UNEXPLAINED only on a path that
                # still holds the proof at the call; when entries already explain the absence on every path, nothing
                return (ents | {U}, frozenset()) if (held or not ents) else (ents, frozenset())
            if ("ebp" in i.wr or i.sf == "LEAVE") and not identity_noop(i):        # amendment 10, Q2: no-op no write
                return (frozenset([ebp_entry(k)]), frozenset())                     # an ebp redefinition replaces the state
            return cur                                  # no call, no ebp write: a held proof stays held on its path

        F_in, F_out = {}, {}
        for _ in range(10000):
            changed = False
            for k in sorted(IN):
                if proven(IN[k]): new_in = (frozenset(), frozenset([IN[k].R["ebp"]]))
                else:
                    parts = [F_out[p] for p in preds[k] if p in OUT and p in F_out]  # a predecessor not yet visited: bottom
                    ents = frozenset().union(*[x[0] for x in parts]) | (frozenset([U]) if k == s0 else frozenset())
                    held = frozenset().union(*[x[1] for x in parts])
                    if len(held) >= 2: ents, held = ents | {("MERGE", fn.ins[k].a)}, frozenset()     # R3-1
                    new_in = (ents, held)
                new_out = transfer(k, new_in)
                if F_in.get(k) != new_in or F_out.get(k) != new_out:
                    F_in[k], F_out[k] = new_in, new_out; changed = True
            if not changed: break
        else:
            raise AssertionError(f"{hx(fn.e)}: the frame-proof provenance pass reaches no fixed point")
        out = {}
        for k in sorted(IN):
            if not ebp_restore_form(fn.ins[k]) or proven(IN[k]): continue
            ents = F_in[k][0]
            # no entry and no merge: nothing approved explains the absent proof -> UNEXPLAINED (Q10 term)
            out[fn.ins[k].a] = ents if ents else frozenset([U])
        return out

    @staticmethod
    def root_causes(fn, IN, OUT, succ, merged, frames=None, tokens=None):
        """S3.5 position-cause provenance of every unknown-position root epoch, over the converged tracker states:
        {root: set of (kind, origin)} with kind "c" (a call without a usable cleanup), "w" (an unknown ESP write), "m"
        (a recorded merge cause at a join) or "b" (a bounded position: origin the aligning mask, position_state
        BOUNDED). Edges: a join root inherits the roots of its unknown incoming positions and keeps a lone bounded
        incoming descriptor (R2-1); a call root made while the position was already unknown inherits that position's
        root (R1-1); an unknown ESP write made then inherits it when derived from the prior ESP and not when it is an
        independent assignment (R1-2). An EBP-based restore takes the frame-proof provenance (`frames`), a `mov esp, r`
        without a token the saved-position token provenance (`tokens`). Merge records are monotonic (`merged`); a cycle
        propagates them; no fallback cause."""
        preds = collections.defaultdict(list)
        for k in IN:
            for s in succ[k]: preds[s].append(k)
        s0 = fn.at[fn.e]
        inc = collections.defaultdict(set)
        jdirect = {}                    # R2-1: the bounded-position cause a join retains beside its inherited causes
        bdirect = {}                    # 5a-3: the bounded-position cause a derived unsupported ESP write retains
        for k in IN:
            i = fn.ins[k]; ep = IN[k].P[0]
            if ep == ("m", i.a):                                             # a join root created at this instruction
                incoming = [OUT[p].P for p in preds[k] if p in OUT] + ([(E0, 0)] if k == s0 else [])
                for P in incoming:
                    if ep_root(P[0]) != E0: inc[ep].add(ep_root(P[0]))
                inc[ep]                                                      # present even with only known incoming
                # R2-1 (ruling 2026-11-14 on the step 3b readings): one tracked-known incoming descriptor beside unknown
                # incoming positions: an exact one adds nothing; a bounded one is retained (UNKNOWN_ESP_AT_NORMAL_RETURN,
                # origin the aligning mask, position_state BOUNDED). Two or more differing ones: the monotonic merge
                # rule (the join is in `merged`) and no separate bounded record.
                known = {P for P in incoming if ep_root(P[0]) == E0}
                if i.a not in merged and len(known) == 1:
                    (P,) = known
                    if P[0] != E0: jdirect[ep] = {("b", P[0][1])}
            if k in OUT:
                r = ep_root(OUT[k].P[0])
                # made while already unknown: a call without a usable cleanup adds its cause to the inherited ones (R1-1);
                # an unsupported ESP write retains them when derived from the prior ESP and replaces them when it is an
                # assignment independent of it (R1-2); an EBP-based restore follows the frame-proof provenance
                if r != E0 and r[1] == i.a and r[0] in ("c", "w") and ep_root(IN[k].P[0]) != E0 and not ebp_restore_form(i) \
                        and (r[0] == "c" or not esp_assignment_independent(i)):
                    inc[r].add(ep_root(IN[k].P[0]))
                # amendment 12 (ruling 2026-11-15 on the step 6 paper, reading 5a-3, required text): an unsupported ESP
                # transformation derived from a bounded prior position retains the bounded-position cause and alignment
                # origin ("b", the aligning mask; position_state BOUNDED) beside its own origin. Not for EBP-based
                # restores or independent assignments. Amendment 13 (ruling 2026-11-15 on the step 3c paper; drafting
                # note n9, the assistant's reading): also enter and segment push / pop (T6 / T7 retain the prior causes,
                # the bounded cause and alignment origin included) and every T10 form; before amendment 13 enter and
                # segment push / pop were excluded here.
                P0 = IN[k].P[0]
                if r != E0 and r[0] == "w" and r[1] == i.a and ep_root(P0) == E0 and P0 != E0 and not ebp_restore_form(i) \
                        and not esp_assignment_independent(i):
                    inc[r]; bdirect[r] = {("b", P0[1])}
        # An EBP-based restore without a proven frame replaces ESP; its root takes the frame-proof provenance (S3.5
        # Q1-Q5, LOAD, B2): LOSS -> the call's cause, SETUP / LOAD -> that position root's causes, BOUNDED -> the
        # aligning mask (position_state BOUNDED); its own UNKNOWN_ESP origin only when UNEXPLAINED is in the set
        # (alone: no inherited cause; beside causes: rule B2)
        fdirect = {}
        for a, ents in (frames or {}).items():
            r = ("w", a); d = set()
            for e in ents:
                if e[0] == "LOSS": d.add(("c", e[1]))
                elif e[0] == "BOUNDED": d.add(("b", e[1]))
                elif e[0] == "MERGE": d.add(("m", e[1]))                     # R3-1: the frame merge at that join
                elif e[0] in ("SETUP", "LOAD"): inc[r].add(e[1])
                else: d.add(("w", a))
            inc[r]; fdirect[r] = d
        # 5c: `mov esp, r` without a token in r (S3.5, amendment 9 Q1 A): recorded token-loss causes -> inherited (the
        # LOSS calls' causes; the bounded-alignment cause is never one of them); beside a never-held or unexplained path
        # also its own UNKNOWN_ESP origin; no recorded cause -> the ordinary absolute assignment, its own origin only
        for a, (losses, mixed) in (tokens or {}).items():
            r = ("w", a)
            d = {("c" if kind == "LOSS" else "m", c) for kind, c in losses}       # MERGE: amendment 12, reading 5c-1
            if not d or mixed: d.add(("w", a))
            inc[r]; fdirect[r] = d
        direct = lambda r: fdirect[r] if r in fdirect else \
            (({("m", r[1])} if r[1] in merged else set()) | jdirect.get(r, set()) if r[0] == "m" else {(r[0], r[1])} | bdirect.get(r, set()))
        cur = {r: direct(r) for r in inc}
        changed = True
        while changed:
            changed = False
            for r, rs in inc.items():
                new = set(cur[r])
                for c in rs: new |= cur.get(c, direct(c))
                if new != cur[r]: cur[r] = new; changed = True
        for r, v in cur.items():
            assert v, f"{hx(fn.e)}: position root {r} without any root cause (no fallback, S3.5)"
        return cur

    def collect(self, fn, IN, roots=None):
        """S3.4 ends and causes, S3.5 position causes, S3.6 reasons, S3.7 summaries, S3.8 status, S3.9 details."""
        roots = roots or {}
        C = set(); D = collections.defaultdict(list); proven = []; nonret = []; candidates = 0
        direct_by_d = False; pres = {r: True for r in SAVED}

        def add(cat, key=None, rec=None):
            C.add(cat)
            if key is not None and rec not in D[key]: D[key].append(rec)

        def rng(a): return next((n for n, (lo, hi) in enumerate(fn.body) if lo <= a <= hi), None)

        def position_causes(i, kind, P):
            """S3.5 for a normal-end candidate at a bounded or unknown position: one record per root cause."""
            ep = P[0]; root = ep_root(ep)
            if root == E0:                                       # bounded: the aligning mask instruction is the origin
                found = [(UNKNOWN_ESP, ep[1], "BOUNDED")]
            else:
                found = []
                for tag, at in sorted(roots.get(root) or ({("m", root[1])} if root[0] == "m" else {root})):
                    if tag == "b":                       # S3.5 Q5: a restore behind a setup at a bounded position
                        found.append((UNKNOWN_ESP, at, "BOUNDED")); continue
                    if tag == "m":
                        cause = MERGE
                        if at not in D["position_merges"]: D["position_merges"].append(at)
                    elif tag == "c":
                        ci = fn.ins[fn.at[at]]
                        if ci.cls == IND_CALL:
                            cause = INDIRECT_CALL; D_add("unresolved_transfers", {"transfer_kind": IND_CALL, "address": at})
                        elif ci.target not in self.entries:
                            cause = UNRESOLVED_DIRECT
                            D_add("unresolved_transfers", {"transfer_kind": DIRECT_CALL, "address": at, "target_address": ci.target,
                                                           "target_not_function_entry": True})
                        else:
                            cause = UNAVAILABLE; s = self(ci.target)
                            D_add("unavailable_callees", {"target_kind": DIRECT_CALL, "transfer_role": None, "target_entry": ci.target,
                                                          "target_summary_reason": None if s is None else s.get("reason")})
                    else:
                        cause = UNKNOWN_ESP
                    found.append((cause, at, "UNKNOWN"))
            for cause, origin, state in found:
                add(cause, "normal_end_position_causes", {"normal_end_address": i.a, "normal_end_kind": kind, "position_state": state,
                                                         "root_cause": cause, "origin_address_or_null": origin})

        def D_add(key, rec):
            if rec not in D[key]: D[key].append(rec)

        for k in sorted(IN):
            i = fn.ins[k]; st = IN[k]; P = st.P
            if i.cls in RETS:                                                                   # S3.4 a
                candidates += 1
                if P == (E0, 0):
                    proven.append({"address": i.a, "normal_end_kind": "RET",
                                   "cleanup": int.from_bytes(i.b[-2:], "little") if i.cls == NEAR_RET_CLEANUP else 0})
                elif P[0] == E0: add(EXACT, "exact_non_entry_ends", {"address": i.a, "normal_end_kind": "RET"})
                else: position_causes(i, "RET", P)
                for r in SAVED:
                    if st.R.get(r) != ("in", r): pres[r] = False
            elif i.cls == DIRECT_JUMP and i.target not in fn.at:                                # S3.4 b (tail transfer)
                t = i.target
                if t not in self.entries:
                    add(UNRESOLVED_TERMINAL, "unresolved_transfers", {"transfer_kind": DIRECT_JUMP, "address": i.a, "target_address": t,
                                                                      "transfer_role": "TAIL_JUMP", "target_not_function_entry": True})
                elif self.returns_false(t):
                    nonret.append({"address": i.a, "end_kind": "DIRECT_TAIL_JUMP_TO_PROVEN_NONRETURN", "target_entry_or_null": t,
                                   "trap_form_or_null": None})
                else:
                    candidates += 1; s = self(t)
                    if s is None or s["cleanup"] is None:
                        add(UNAVAILABLE, "unavailable_callees", {"target_kind": DIRECT_JUMP, "transfer_role": "TAIL_JUMP", "target_entry": t,
                                                                 "target_summary_reason": None if s is None else s.get("reason")})
                    if P == (E0, 0):
                        if s is not None and s["returns"] is True:                              # MAY_RETURN: a proven end
                            proven.append({"address": i.a, "normal_end_kind": "TAIL_JUMP", "cleanup": s["cleanup"]})
                    elif P[0] == E0: add(EXACT, "exact_non_entry_ends", {"address": i.a, "normal_end_kind": "TAIL_JUMP"})
                    else: position_causes(i, "TAIL_JUMP", P)
                    for r in SAVED:
                        if st.R.get(r) != ("in", r) or s is None or not s["pres"][r]: pres[r] = False
            elif i.cls == DIRECT_JUMP: continue                                                 # inside the body
            elif i.cls == IND_JUMP:                                                             # S3.4 c
                add(UNRESOLVED_TERMINAL, "unresolved_transfers", {"transfer_kind": IND_JUMP, "address": i.a})
            elif i.cls == UNC: add(UNC, "unclassified_transfers", i.detail())                   # S3.4 e
            elif i.cls == TRAP:                                                                 # S3.4 f
                nonret.append({"address": i.a, "end_kind": "TRAP", "target_entry_or_null": None, "trap_form_or_null": TRAP_FORM[i.form]})
            elif i.cls == DIRECT_CALL and i.target in self.entries and self.returns_false(i.target):     # S3.4 g
                nonret.append({"address": i.a, "end_kind": "DIRECT_CALL_TO_PROVEN_NONRETURN", "target_entry_or_null": i.target,
                               "trap_form_or_null": None})
            else:
                if i.cls in COND and i.target not in fn.at:                                     # S3.4 d
                    direct_by_d = True
                    add(UNRESOLVED_DIRECT, "unresolved_transfers", {"transfer_kind": i.cls, "address": i.a, "target_address": i.target,
                                                                    "target_outside_function_body": True})
                if i.nxt not in fn.at:                                                          # S3.4 h
                    nxt = fn.ins[k + 1] if k + 1 < len(fn.ins) else None
                    if nxt is not None and rng(nxt.a) != rng(i.a):
                        add(GAP, "fallthrough_gaps", {"address": i.a, "fallthrough_address": i.nxt, "next_body_instruction": nxt.a,
                                                      "instruction_kind": i.cls})
                    else:
                        add(PATH_END, "path_ends", dict({"address": i.a, "architectural_fallthrough_address": i.nxt},
                                                        **({"missing_fallthrough_kind": "UNDECODED_BYTES_WITHIN_BODY_RANGE"} if in_body(fn, i.nxt) else {})))
        with_cleanup = [e for e in proven if e["cleanup"] is not None]
        if len({e["cleanup"] for e in with_cleanup}) > 1:                                       # S3.4, after all
            add(UNEQUAL)
            D["unequal_cleanup_ends"] = [dict(e) for e in with_cleanup]
        out = {"pres": pres, "cleanup": None, "returns": True if proven else None, "contributing_reasons": []}
        if not C:
            if proven:                                                                          # S3.6 rule 3
                out.update(reason=None, cleanup=with_cleanup[0]["cleanup"])
            else:                                                                               # S3.6 rule 4
                assert candidates == 0, f"{hx(fn.e)}: a normal-end candidate without a proven end or a cause"
                out.update(reason=NO_RETURN_PATH, returns=False,
                           no_normal_return_basis="ONLY_PROVEN_NONRETURNING_ENDS" if nonret else "NO_NORMAL_END_REACHED")
                if nonret: D["no_normal_return_end_details"] = nonret
        elif len(C) == 1: out["reason"] = next(iter(C))                                         # S3.6 rule 5
        else: out.update(reason=GENERIC, contributing_reasons=sorted(C))                        # S3.6 rule 6
        if out["reason"] == NO_RETURN_PATH or (C & NO_PRESERVATION) or direct_by_d:             # S3.7
            out["pres"] = {r: False for r in SAVED}
        for key, v in D.items():
            if not v: continue
            out[key] = s39_sort(key, v)                         # S3.9 order (amendment 13, Q5)
        return out


def export_function(fn, summ):
    """The verifier's result for one function in exported form (*Status vocabulary*, *Verifier classification*): the
    canonical control-transfer class of every instruction, the instruction-level successors, the ret count, the
    return and preservation summaries as PASS / NO_PASS, the status word, reasons and detail records. No True /
    False / None stands for a status or a summary result."""
    s = summ(fn.e); nr = summ.returns_false; live = reached(fn, nr)
    return {"function": hx(fn.e),
            "instructions": [{"address": hx(i.a), "bytes": i.b.hex(), "canonical_control_transfer_classification": i.cls,
                              "ghidra_flow_type": i.ft, "ghidra_flow_type_diagnostic": i.ftd, "ghidra_mnemonic": i.m,
                              "successors": [{"successor_instruction_address": hx(a) if a is not None else None,
                                              "successor_kind": kind} for a, kind in successor_edges(fn, k, nr)]}
                             for k, i in enumerate(fn.ins)],
            "ret_count": sum(1 for i in fn.ins if i.cls in RETS), "instructions_in_body": len(fn.ins),
            "entry_reachable_instruction_count": len(live), "entry_reachable_instructions": [hx(fn.ins[k].a) for k in live],
            # S3.2 result record: words only, no True / False / None for a status or summary result; S3.9 detail lists
            # present only when not empty, addresses as hex text in the export
            "return_summary": "NO_PASS" if s["cleanup"] is None else "PASS", "cleanup": s["cleanup"],
            "preservation": {r: "PASS" if s["pres"][r] else "NO_PASS" for r in SAVED},
            "normal_return_status": s["normal_return_status"], "primary_reason": s.get("reason"),
            "contributing_reasons": s.get("contributing_reasons", []),
            **{k: hex_detail(s[k], k) for k in DETAIL_KEYS if s.get(k)}}


DETAIL_KEYS = ("unresolved_transfers", "exact_non_entry_ends", "fallthrough_gaps", "path_ends", "unclassified_transfers",
               "unavailable_callees", "normal_end_position_causes", "unequal_cleanup_ends", "position_merges",
               "no_normal_return_end_details", "no_normal_return_basis", "missing_entry", "external_entrypoints")
ADDRESS_FIELDS = {"address", "target_address", "normal_end_address", "origin_address_or_null", "fallthrough_address",
                  "next_body_instruction", "architectural_fallthrough_address", "target_entry", "target_entry_or_null",
                  "declared_entry", "instruction_address", "source_address", "handler_address", "owning_funcinfo_address",
                  "source_function"}   # source_function: a function entry address (S3.9 header rule; added with amendment 14)


def hex_detail(v, key=None):
    """S3.9: addresses as integers in the result, as hex text in an export."""
    if isinstance(v, dict): return {k: hex_detail(x, k) for k, x in v.items()}
    if isinstance(v, list):
        if key in ("position_merges",): return [hx(x) for x in v]
        if key == "body_ranges": return [[hx(a), hx(b)] for a, b in v]
        return [hex_detail(x, key) for x in v]
    return hx(v) if key in ADDRESS_FIELDS and isinstance(v, int) else v


# ---------------------------------------------------------------------------------------------------- PE helpers
class PE:
    def __init__(self, path):
        self.pe = pefile.PE(path, fast_load=True)
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.img = self.pe.get_memory_mapped_image()
        self.secs = [(self.base + s.VirtualAddress, self.base + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
                      s.Name.rstrip(b"\0").decode(), s.Characteristics) for s in self.pe.sections]

    def sec(self, va):
        return next((s for s in self.secs if s[0] <= va < s[1]), None)

    def u32(self, va):
        o = va - self.base
        return int.from_bytes(self.img[o:o + 4], "little") if 0 <= o <= len(self.img) - 4 else None

    def cstr(self, va, n=4096):
        o = va - self.base
        if not (0 <= o < len(self.img)): return None
        e = self.img.find(b"\0", o, o + n)
        return self.img[o:e] if e >= 0 else None

    def wstr(self, va, n=4096):
        o = va - self.base; out = bytearray()
        while 0 <= o < len(self.img) - 1 and len(out) < 2 * n:
            c = self.img[o:o + 2]
            if c == b"\0\0": return out.decode("utf-16-le", "replace")
            out += c; o += 2
        return None

    def is_code(self, va):
        s = self.sec(va); return s is not None and (s[3] & 0x20000000) != 0


def rtti_slots(pe):
    """{function: [(type descriptor name, offset, slot)]} from the complete object locators (MSVC x86 RTTI)."""
    rdata = [s for s in pe.secs if s[2] == ".rdata"]
    out = collections.defaultdict(list)
    cols = {}
    for lo, hi, _, _ in rdata:
        for va in range(lo, hi - 20, 4):
            if pe.u32(va) != 0: continue
            td = pe.u32(va + 12)
            if td is None or pe.sec(td) is None: continue
            nm = pe.cstr(td + 8, 512)
            if not nm or not nm.startswith(b".?A"): continue
            chd = pe.u32(va + 16)
            if chd is None or pe.sec(chd) is None: continue
            cols[va] = (nm.decode("latin-1"), pe.u32(va + 4))
    for lo, hi, _, _ in rdata:
        for va in range(lo, hi - 4, 4):
            c = pe.u32(va)
            if c in cols:
                name, off = cols[c]; k = 0; p = va + 4
                while True:
                    f = pe.u32(p)
                    if f is None or not pe.is_code(f) or (k > 0 and pe.u32(p) in cols): break
                    if k > 0 and p in vt_starts_cache: break
                    out[f].append((name, off, k)); k += 1; p += 4
    return out


vt_starts_cache = set()


def demangle_simple(m):
    """'.?AVName@Ns@@' -> 'Ns::Name' (None for templates and anonymous namespaces)."""
    s = m[4:]
    if "?$" in s or "?A0x" in s or not s.endswith("@@"): return None
    return "::".join(reversed(s[:-2].split("@")))


def c_unescape(s):
    out = []; k = 0
    while k < len(s):
        c = s[k]
        if c == "\\" and k + 1 < len(s):
            n = s[k + 1]
            if n == "x":
                m = re.match(r"[0-9a-fA-F]{1,2}", s[k + 2:])
                if m: out.append(chr(int(m.group(0), 16))); k += 2 + len(m.group(0)); continue
            out.append({"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}.get(n, n)); k += 2; continue
        out.append(c); k += 1
    return "".join(out)


# ---------------------------------------------------------------------------------------------------- record checks
def soff(o):
    """Signed displacement key: 0x14 -> '0x14', -4 -> '-0x4'."""
    return hx(o) if o >= 0 else "-" + hx(-o)


def signed_text(o):
    """Display of a displacement key with its sign (v4: a negative one is never shown unsigned)."""
    return o if o.startswith("-") else "+" + o


def offsets_text(fields, who):
    out = []
    for code in ("rw", "w", "r"):
        offs = [o for o, v in fields.items() if v == code]
        if offs: out.append((code, f"{ACCESS[code]} {who} " + ", ".join(signed_text(o) for o in offs), offs))
    return out


def group_text(t):
    """A field fact's text up to its offset list (`reads this`, `reads arg2`, `reads`)."""
    return re.split(r" [+-]0x| \[", t)[0]


def vname(v):
    return "this" if v == "this" else f"arg{v[1]}" if v[0] == "arg" else f"{v[1]} entry"


def verify(f, rec, fn, fns, entries, names, summ, pe, rtti, callers, datarefs):
    res = {"function": hx(f), "facts": [], "unresolved": [], "notes": []}
    out = res["facts"]
    nr = summ.returns_false
    if fn is None or not fn.ins:
        res["notes"].append("no instructions in the dump"); return res
    if fn.ins[0].a != fn.e: res["notes"].append(f"entry {hx(fn.e)} is not the lowest body address {hx(fn.ins[0].a)}")
    st = structure(fn, set(entries), names)
    g1 = gate1(fn, fns)
    ate, ate_at = this_at_entry(fn)
    li = live_in(fn, nr)
    init = {"ecx": "this"}
    for r, v in li.items():
        if not v["only_pushed"]: init[r] = ("in", r)
    acc = collections.defaultdict(lambda: collections.defaultdict(set)); where = collections.defaultdict(lambda: collections.defaultdict(list))
    losses = collections.defaultdict(list); implicit = []; pkinds = collections.defaultdict(dict)

    def record(kind, *a):
        if kind == "access":
            v, off, k, at, imp = a
            acc[v][off].update(k if k != "rw" else ("r", "w")); where[v][off].append(at)
            if imp: implicit.append(at)
        elif kind == "lost":
            v, cause, at = a; losses[v].append((at, cause))
        elif kind == "provenance_kind":
            v, pk, at = a; pkinds[vname(v)][hx(at)] = pk
    tr = Tracker(fn, "main", summ, init, set(entries))
    try:
        tr.run(record=record, no_return=nr)
    except RuntimeError as e:
        res["notes"].append(f"tracker: {e}")
    norm = lambda s: "".join(sorted(s))
    fmt = soff
    # (v4) this: signed displacements, sorted by signed value; arguments and live-in registers: negative displacements
    # are not reported (DRAFT v4, Display)
    this_f = {fmt(o): norm(s) for o, s in sorted(acc.get("this", {}).items())} if ate else {}
    arg_f = {k: {fmt(o): norm(s) for o, s in sorted(acc[("arg", k)].items()) if o >= 0}
             for k in sorted(v[1] for v in acc if isinstance(v, tuple) and v[0] == "arg"
                             and any(o >= 0 for o in acc[v]))}
    reg_a = {r: {fmt(o): norm(s) for o, s in sorted(acc[("in", r)].items()) if o >= 0}
             for r in sorted(v[1] for v in acc if isinstance(v, tuple) and v[0] == "in"
                             and any(o >= 0 for o in acc[v]))}
    W = lambda v: {fmt(o): sorted(set(a)) for o, a in where[v].items()}
    mine = []                                                    # (kind, text, addresses)
    # class
    b = sorted(set(rtti.get(f, [])))
    if len({x[0] for x in b}) == 1:
        for nm, off, slot in b:
            mine.append(("class", ("CLASS", nm, off, slot), []))
    # signature
    if g1 is not None:
        rets = ", ".join(("ret " + r) if r else "ret" for r in sorted(g1[1])) or "no ret instruction"
        mine.append(("signature", f"reads {g1[0]} stack argument slot" + ("" if g1[0] == 1 else "s") + f" (Gate 1 measure); returns with {rets}",
                     [i.a for i in fn.ins if i.base == "RET"]))
    if ate: mine.append(("signature", "reads ecx before writing it in the entry block (this at entry)", [ate_at]))
    for r in sorted(li, key=lambda r: ("eax", "ebx", "edx", "esi", "edi").index(r)):
        v = li[r]
        if v["only_pushed"]:
            mine.append(("signature", f"reads {r} before writing it only as a push operand (only pushed: the bytes do not show "
                         f"whether the push passes an argument on or reserves stack); pushes: " +
                         ", ".join(hx(p) + (f" (next call {hx(c)})" if c else "") for p, c in v["pushes"]), [p for p, _ in v["pushes"]]))
        else:
            n = len(v["reads"])
            mine.append(("signature", f"reads {r} (all or part) before writing it ({n} qualifying read" + ("" if n == 1 else "s")
                         + (", first 8 listed" if n > 8 else "") + ")", v["reads"][:8]))
    for code, text, offs in offsets_text(this_f, "this"):
        mine.append(("this_fields", text, sorted({a for o in offs for a in W("this")[o]})))
    for k, fl in arg_f.items():
        for code, text, offs in offsets_text(fl, f"arg{k}"):
            mine.append(("arg_fields", text, sorted({a for o in offs for a in W(("arg", k))[o]})))
    for r, fl in reg_a.items():
        for code in ("rw", "w", "r"):
            offs = [o for o, v in fl.items() if v == code]
            if offs:
                mine.append(("reg_access", f"{ACCESS[code]} " + ", ".join(f"[{r}+{o}]" for o in offs) + f" ({r} as on entry)",
                             sorted({a for o in offs for a in W(("in", r))[o]})))
    # calls
    sites = [(i.a, i.target if i.cls == DIRECT_CALL else None) for i in fn.ins if i.cls in CALLS]
    named = {t: names[t] for _, t in sites if t is not None and t in names}
    by = collections.defaultdict(list)
    for s, t in sites:
        if t in named: by[named[t]].append((s, t))
    for nmx in sorted(set(named.values()), key=lambda n: min(t for t, x in named.items() if x == n)):
        ss = by[nmx]
        mine.append(("calls", f"calls {nmx} ({', '.join(hx(t) for t in sorted({t for _, t in ss}))}) at {len(ss)} call site"
                     + ("" if len(ss) == 1 else "s") + " (addresses: the call sites)", [s for s, _ in ss]))
    unnamed = sorted({t for _, t in sites if t is not None and t not in named})
    if unnamed: mine.append(("calls", f"calls {len(unnamed)} unnamed direct callee" + ("" if len(unnamed) == 1 else "s") + " (addresses: the callees)", unnamed))
    ind = [s for s, t in sites if t is None]
    if ind: mine.append(("calls", f"calls through {len(ind)} indirect call instruction" + ("" if len(ind) == 1 else "s") + " (addresses: the call sites)", ind))
    cl = callers
    cn = sorted(names[g] for g in cl if g in names)[:10]
    has_class = len({x[0] for x in b}) == 1
    mine.append(("callers", f"{len(cl)} direct caller" + ("" if len(cl) == 1 else "s") + (f"; formally named: {', '.join(cn)}" if cn else "")
                 + (" (vtable dispatch)" if not cl and has_class else "")
                 + (" (addresses: the callers' entries" + (", first 50)" if len(cl) > 50 else ")") if cl else ""), cl[:50]))
    sh = shape(fn)
    if sh: mine.append(("shape", f"shape: {sh}", [f]))
    if st and not st["has_entry"]:
        # *Missing entry instruction*: no entry-rooted shape, kind, loop or window result; the record must carry the
        # unresolved item. The verifier emits no structure line (the record's is then read by hand).
        res["notes"].append("no instruction decodes at declared entry")
        ok = any("no instruction decodes at declared entry" in json.dumps(u) for u in rec.get("unresolved", []))
        res["unresolved"].append({"item": "declared entry", "verdict": "OK" if ok else "MISSING",
                                  "detail": "verifier: no instruction decodes at declared entry"})
    if st and st["has_entry"]:
        mine.append(("structure", f"{len(fn.ins)} instructions; {st['kind']}, {st['blocks']} basic block" + ("" if st["blocks"] == 1 else "s")
                     + f", cyclomatic complexity {st['cc']}, {st['rets']} ret instruction" + ("" if st["rets"] == 1 else "s"), [f]))
        if st["kind"] == "switch": mine.append(("structure", "dispatches through a jump table (jmp through a scaled table)", [st["switch_at"]]))
        for idm in st["idioms"]: mine.append(("structure", f"contains the idiom {idm}", [st["idiom_at"][idm]]))
        if st["self"] is not None: mine.append(("structure", "calls itself (a direct call to its own entry)", [st["self"]]))
        if st["tail_kind"]:
            if st["tail_kind"] == "entry":
                t = st["tail_target"]; txt = f"tail jump to {names[t]}" if t in names else f"tail jump to {hx(t)}"
            elif st["tail_kind"] == "non-entry":
                txt = f"tail jump to address {hx(st['tail_target'])}; target function unresolved"
            else: txt = "indirect tail jump; target unresolved"
            mine.append(("structure", "ends with " + txt, [fn.ins[-1].a]))
        if st["seh"] is not None: mine.append(("structure", "sets up an exception frame (fs:[0] access or SEH prolog call)", [st["seh"]]))
    # ---- compare facts
    rfacts = rec.get("facts", [])
    used = set()
    for x in rfacts:
        kind, text = x["kind"], x["text"]; addrs = [int(a, 16) for a in x["addresses"]]
        v = {"n": x["n"], "kind": kind, "verdict": None, "detail": ""}
        if kind == "class":
            m = re.fullmatch(r"occupies vtable slot (\d+) of RTTI class (.+) at object offset (0x[0-9a-f]+)( \(template or anonymous stand-in class\))?", text)
            cands = [(j, y) for j, y in enumerate(mine) if y[0] == "class" and j not in used]
            ok = False
            for j, y in cands:
                _, mang, off, slot = y[1]
                dm = demangle_simple(mang)
                stand = m.group(4) is not None
                name_ok = (dm == m.group(2)) if dm else (stand and m.group(2).split("_T")[0].split("::")[-1] in mang)
                if m and int(m.group(1)) == slot and int(m.group(3), 16) == off and name_ok and stand == (dm is None):
                    used.add(j); ok = True; break
            v["verdict"] = "OK" if ok else "MISMATCH"
            if not ok: v["detail"] = f"verifier RTTI slots {[(y[1][1], y[1][2], y[1][3]) for _, y in cands] or b}"
            res["facts"].append(v); continue
        exact = next((j for j, y in enumerate(mine) if j not in used and y[0] == kind and y[1] == text and sorted(y[2]) == sorted(addrs)), None)
        if exact is not None:
            used.add(exact); v["verdict"] = "OK"; res["facts"].append(v); continue
        if kind == "strings":
            lit = re.fullmatch(r"references the string literal (.*)", text).group(1)
            try:
                import ast
                lit = ast.literal_eval(lit)
            except Exception:
                pass
            want = c_unescape(lit)
            found = []
            for ia, tgt, rt in datarefs:
                for cand in (pe.cstr(tgt), ):
                    if cand: found.append(cand.decode("latin-1"))
                w = pe.wstr(tgt)
                if w: found.append(w)
                p2 = pe.u32(tgt)
                if p2 and pe.sec(p2):
                    c2 = pe.cstr(p2)
                    if c2: found.append(c2.decode("latin-1"))
            hit = any(s.strip()[:120] == want or s.strip()[:120] == want.strip() or s.startswith(want) for s in found)
            v["verdict"] = "OK" if hit else "MISMATCH"
            if not hit: v["detail"] = "literal not found at any data reference target of the function"
            res["facts"].append(v); continue
        # same kind, near match: classify
        same = [(j, y) for j, y in enumerate(mine) if j not in used and y[0] == kind]
        if kind in ("this_fields", "arg_fields", "reg_access"):
            v.update(classify_fields(kind, text, addrs, this_f, arg_f, reg_a, where, fn, ate))
        elif kind == "signature" and "qualifying read" in text:
            r = text.split()[1]
            mr = li.get(r)
            if mr and not mr["only_pushed"]:
                claimed = set(addrs)
                n_claim = int(re.search(r"\((\d+) qualifying", text).group(1))
                if claimed <= set(mr["reads"]) and n_claim <= len(mr["reads"]):
                    v["verdict"] = "UNDER" if n_claim < len(mr["reads"]) else "OK"
                    v["detail"] = f"verifier {len(mr['reads'])} qualifying reads, record {n_claim}"
                else:
                    v["verdict"] = "MISMATCH"; v["detail"] = f"verifier reads {[hx(a) for a in mr['reads'][:12]]} ({len(mr['reads'])}), record {n_claim} {x['addresses']}"
            else:
                v["verdict"] = "MISMATCH"; v["detail"] = f"verifier: {r} " + ("only pushed" if mr else "not live on entry")
        else:
            v["verdict"] = "MISMATCH"
            v["detail"] = "verifier: " + " | ".join(f"{y[1]} @ {[hx(a) for a in y[2][:8]]}" for _, y in same[:3]) if same else "verifier has no fact of this kind"
            if same and len(same) == 1:
                j, y = same[0]
                if y[1] == text: v["detail"] = f"text equal, addresses differ: verifier {[hx(a) for a in y[2]]} record {x['addresses']}"
        if v["verdict"] in ("OK", "UNDER"):
            for j, y in same:
                if y[1].split(" (")[0] == text.split(" (")[0]: used.add(j); break
        else:
            for j, y in same:
                if y[0] == kind and kind in ("this_fields", "arg_fields", "reg_access") and group_text(y[1]) == group_text(text):
                    used.add(j); break
        res["facts"].append(v)
    for j, y in enumerate(mine):
        if j not in used and y[0] != "class":
            res["facts"].append({"n": None, "kind": y[0], "verdict": "MISSING", "detail": f"{y[1]} @ {[hx(a) for a in y[2][:8]]}"})
        elif j not in used and y[0] == "class" and not any(x["kind"] == "class" for x in rfacts):
            res["facts"].append({"n": None, "kind": "class", "verdict": "MISSING", "detail": str(y[1])})
    # ---- unresolved items
    keep = lambda v: (v == "this" and ate) or (isinstance(v, tuple) and v[0] == "in") or \
        (isinstance(v, tuple) and v[0] == "arg" and ((g1 is not None and v[1] <= g1[0]) or v in acc))
    myloss = {vname(v): sorted(set(l)) for v, l in losses.items() if keep(v)}
    for u in rec.get("unresolved", []):
        it = u["item"]; vv = {"item": it, "verdict": None, "detail": ""}
        if it == "indirect calls":
            vv["verdict"] = "OK" if u["count"] == len(ind) and [int(a, 16) for a in u["addresses"]] == ind else "MISMATCH"
        elif it == "unnamed direct callees":
            vv["verdict"] = "OK" if [int(a, 16) for a in u["addresses"]] == unnamed else "MISMATCH"
        elif it == "indirect jmp":
            ij = [i.a for i in fn.ins if i.cls == IND_JUMP]
            vv["verdict"] = "OK" if int(u["addresses"][0], 16) in ij else "MISMATCH"
        elif it == "signature":
            vv["verdict"] = "OK" if g1 is None else "MISMATCH"; vv["detail"] = f"verifier measure {g1}"
        elif it == "value lost":
            name = u["value"]; mine_l = myloss.get(name)
            if mine_l is None:
                vv["verdict"] = "MISMATCH"; vv["detail"] = "verifier: value not lost / not tracked"
            else:
                c = collections.Counter(cause for _, cause in mine_l)
                txt = f"the {name} value is lost at {len(mine_l)} point" + ("" if len(mine_l) == 1 else "s") + " (" + \
                      ", ".join(f"{n} {k}" for k, n in sorted(c.items())) + "); it is not followed past them"
                # provenance_kind of every write-through-unknown-ESP point must agree too (absent = none)
                same_pk = u.get("provenance_kind", {}) == pkinds.get(name, {})
                if txt == u["text"] and [hx(a) for a, _ in mine_l[:8]] == u["addresses"] and same_pk: vv["verdict"] = "OK"
                else:
                    vv["verdict"] = "DIFF"
                    vv["detail"] = f"verifier: {txt} @ {[hx(a) for a, _ in mine_l[:8]]} {[c for _, c in mine_l[:8]]}" + \
                        ("" if same_pk else f" provenance_kind {pkinds.get(name, {})}")
            vv["value"] = name
            myloss.pop(name, None)
        elif it == "strings":
            vv["verdict"] = "NOT_CHECKED"
        else:
            vv["verdict"] = "NOT_CHECKED"
        res["unresolved"].append(vv)
    for name, l in myloss.items():
        res["unresolved"].append({"item": "value lost", "value": name, "verdict": "MISSING", "detail": f"verifier: {len(l)} points {[(hx(a), c) for a, c in l[:8]]}"})
    if implicit: res["notes"].append(f"string-instruction implicit accesses counted by the verifier at {[hx(a) for a in implicit[:6]]}")
    return res


def classify_fields(kind, text, addrs, this_f, arg_f, reg_a, where, fn, ate):
    """A record's field fact against the verifier's: every claimed (value, offset, access kind) must be derived."""
    if kind == "this_fields":
        m = re.fullmatch(r"(reads and writes|writes|reads) this (.*)", text); who = "this"; mine = this_f
        offs = [o.strip().lstrip("+") for o in m.group(2).split(",")]; key = "this"
    elif kind == "arg_fields":
        m = re.fullmatch(r"(reads and writes|writes|reads) arg(\d+) (.*)", text); k = int(m.group(2))
        mine = arg_f.get(k, {}); offs = [o.strip().lstrip("+") for o in m.group(3).split(",")]; key = ("arg", k)
        m = re.fullmatch(r"(reads and writes|writes|reads) arg\d+ .*", text)
    else:
        m = re.fullmatch(r"(reads and writes|writes|reads) (.*) \((\w+) as on entry\)", text); r = m.group(3)
        mine = reg_a.get(r, {}); offs = re.findall(r"\[\w+\+(0x[0-9a-f]+)\]", m.group(2)); key = ("in", r)
    code = {"reads": "r", "writes": "w", "reads and writes": "rw"}[m.group(1)]
    if not ate and kind == "this_fields": return {"verdict": "MISMATCH", "detail": "verifier: this not at entry"}
    missing = [o for o in offs if o not in mine]
    wrongk = [o for o in offs if o in mine and mine[o] != code]
    myaddrs = set()
    for o in offs:
        for oo, al in where[key].items():
            if soff(oo) == o: myaddrs |= set(al)
    extra_addr = set(addrs) - myaddrs
    if missing or extra_addr:
        return {"verdict": "MISMATCH", "detail": f"offsets not derived {missing}; addresses not derived {[hx(a) for a in sorted(extra_addr)]}; "
                                                 f"verifier {kind} for this value: {mine}"}
    if wrongk:
        # kind differs: the record's kind is a subset claim only if the verifier's kind contains it
        sub = all(set(code) <= set(mine[o]) for o in wrongk)
        return {"verdict": "UNDER" if sub else "MISMATCH",
                "detail": f"access kind: record {code}, verifier {[(o, mine[o]) for o in wrongk]}"}
    under = set(myaddrs) - set(addrs)
    return {"verdict": "UNDER" if under else "OK", "detail": (f"verifier also at {[hx(a) for a in sorted(under)]}" if under else "")}


# ---------------------------------------------------------------------------------------------------- main
def bar_check(draw, dump, drawn, names, bar_path, function_list_path):
    """bar_expected.json TABLE O (check 4): V1 the bar list through the loader, its SHA-256 equal to the draw record's
    barred.sha256; V2 a drawn record (stratum or review sample) on the list stops before any comparison; V3 the check-4
    record's `barred` block: file, SHA-256, every entry with status and reason, and per entry `closure_of`, the drawn
    records whose callee closure (the dump's own links, r137_credit.links) holds it."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path: sys.path.insert(0, here)                    # -I leaves the script's folder off sys.path
    import r137_bar as BR, r137_credit as CR
    want_sha = (draw.get("barred") or {}).get("sha256")
    if not want_sha: raise SystemExit("[STOP] the draw record holds no barred block with a SHA-256 (V1)")
    bar = BR.load(bar_path, function_list_path, names, required_sha256=want_sha)
    on = sorted(drawn & bar.addresses)
    if on: raise SystemExit(f"[STOP] drawn record(s) on the bar list: {[hx(x) for x in on]} (V2)")
    adj, _ = CR.links(dump)
    closure_of = {b: [] for b in bar.addresses}
    for d in sorted(drawn):
        parent, _ = CR.paths_from(adj, d)
        for b in bar.addresses:
            if b in parent: closure_of[b].append(hx(d))
    blk = bar.block()
    for e in blk["entries"]: e["closure_of"] = closure_of[int(e["entry"], 16)]
    return bar, blk


def records_to_compare(draw):
    """V4.18a (and V4.17b): every drawn record is read and compared as any member: the selected stratum records, the
    records the draw added for sub-strata, and the review-sample members"""
    want = set()
    for d in draw["strata"].values():
        want |= {int(x["entry"], 16) for x in d["selected"]}
        for sd in d.get("sub_strata", []): want |= {int(x["entry"], 16) for x in sd.get("added", [])}
    return want | {int(x, 16) for x in draw["review_sample_members"]}


def credit_block(draw, draw_path, dump, dump_path, bar, function_list_path, export_path):
    """cast (c8), V4.20b-d': the check-4 record holds the credit block itself, made by the credit module, with the
    bindings and the binding checks (V4.20d': the verifier stops on a failed comparison as the credit script does)"""
    import r137_credit as CR
    res = CR.credit(draw, dump, bar)
    binds, checks = CR.bindings(draw, draw_path, dump, dump_path, bar, function_list_path, export_path,
                                script_path=os.path.abspath(CR.__file__))
    return {k: res[k] for k in CR.BLOCK_KEYS}, binds, checks, CR.without_all(res)


def check4_record(base, results, bar, block, binds, checks, without, barred):
    """the check-4 record (V4.20b, V5a, V5.2a-b): the credit block, the bindings, and every function-level tally of the
    run in four parts (raw, barred, barred_dependent, credited)"""
    import r137_credit as CR
    sp = CR.split_tallies(results, bar.addresses, set(without))
    tally = collections.Counter(); utally = collections.Counter()
    for r in results:
        for x in r["facts"]: tally[(x["kind"], x["verdict"])] += 1
        for x in r["unresolved"]: utally[(x["item"], x["verdict"])] += 1
    return {**base, "barred": barred, "credit": block, "bindings": binds, "binding_checks": checks,
            "tally_facts_split": sp["facts"], "tally_unresolved_split": sp["unresolved"], "records": len(results),
            "tally_facts": {f"{k[0]}|{k[1]}": v for k, v in sorted(tally.items())},
            "tally_unresolved": {f"{k[0]}|{k[1]}": v for k, v in sorted(utally.items())}, "results": results}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--draw", required=True); ap.add_argument("--dump", required=True); ap.add_argument("--export", required=True)
    ap.add_argument("--records", default=None, help="optional pre-extracted records (JSON {entry: record})")
    ap.add_argument("--inbound-index", required=True, help="r137_inbound_index_<UTC>.json (r137_verify_index.py)")
    ap.add_argument("--catch-index", required=True, help="r137_catch_index_<UTC>.json (r137_verify_index.py)")
    ap.add_argument("--only", nargs="*", default=None)
    ap.add_argument("--bar-list", required=True, help="the known-input-defects appendix (r137_bar.py); its SHA-256 must equal the draw's (V1)")
    ap.add_argument("--function-list", required=True, help="the function list the bar list is checked against (r137_bar.load)")
    a = ap.parse_args()
    draw = json.load(open(a.draw, encoding="utf-8"))
    want = records_to_compare(draw)                                   # V4.18a, V4.17b
    drawn_all = set(want)
    if a.only: want = {int(x, 16) for x in a.only}
    dump = json.load(open(a.dump, encoding="utf-8"))
    entries = {int(e, 16): v for e, v in dump["entries"].items()}
    names = {e: v["name"] for e, v in entries.items() if "name" in v}
    bar, barred = bar_check(draw, dump, drawn_all, names, a.bar_list, a.function_list)          # V1, V2, V3 (before any comparison)
    block, binds, checks, without = credit_block(draw, a.draw, dump, a.dump, bar, a.function_list, a.export)   # c8, V4.20b-d'
    for e, n in names.items():
        if re.search(r"__SEH_prolog4(_GS)?$", n): SEH.add(e)
    fns = {int(e, 16): Fn(int(e, 16), d) for e, d in dump["functions"].items()}
    recs = {}
    if a.records:
        recs = {int(k, 16): v for k, v in json.load(open(a.records, encoding="utf-8")).items() if int(k, 16) in want}
    else:
        with open(a.export, encoding="utf-8") as fh:
            for line in fh:
                i = line.index('"function": "') + 13; f = int(line[i:line.index('"', i)], 16)
                if f in want: recs[f] = json.loads(line)
    print(f"records {len(recs)}; functions in dump {len(fns)}; formal names {len(names)}", flush=True)
    pe = PE(EXE)
    print("RTTI ...", flush=True)
    rtti = rtti_slots(pe)
    inbound = json.load(open(a.inbound_index, encoding="utf-8")); catch = json.load(open(a.catch_index, encoding="utf-8"))
    external, ext_counts = external_entrypoints(inbound, catch, fns, dump["exe_sha256"])
    print("external non-entry entrypoints:", ext_counts, flush=True)
    summ = Summaries(fns, set(entries), external)
    results = []
    tally = collections.Counter(); utally = collections.Counter()
    for n, f in enumerate(sorted(recs)):
        r = verify(f, recs[f], fns.get(f), fns, entries, names, summ, pe, rtti,
                   dump["callers"].get(hx(f), []), dump["datarefs"].get(hx(f), []))
        results.append(r)
        for x in r["facts"]: tally[(x["kind"], x["verdict"])] += 1
        for x in r["unresolved"]: utally[(x["item"], x["verdict"])] += 1
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = {"check": "SOP Rev 1.37 DRAFT pre-adoption validation, check 3 step 1: independent mechanical verifier",
            "utc": stamp, "draw": os.path.basename(a.draw), "dump": os.path.basename(a.dump),
            "dump_tool_sha256": dump["tool_sha256"], "export": os.path.basename(a.export),
            "inbound_index": os.path.basename(a.inbound_index), "inbound_index_content_sha256": inbound["content_sha256"],
            "catch_index": os.path.basename(a.catch_index), "catch_index_content_sha256": catch["content_sha256"],
            "external_entrypoint_counts": ext_counts,
            "verifier_sha256": hashlib.sha256(open(os.path.abspath(__file__), "rb").read()).hexdigest()}
    out = check4_record(base, results, bar, block, binds, checks, without, barred)              # V4.20b, V5a, V5.2a-b
    import r137_credit as CR
    out.update(CR.designation(draw))                                                             # FR6 (step 7b)
    path = os.path.join(LEDGER, f"r137_verify_{stamp}.json")
    json.dump(out, open(path, "w", encoding="utf-8"), indent=1)
    for k, v in sorted(tally.items()): print(f"  fact  {k[0]:12} {k[1]:9} {v}")
    for k, v in sorted(utally.items()): print(f"  unres {k[0]:24} {k[1]:11} {v}")
    print(path)


if __name__ == "__main__":
    import threading
    threading.stack_size(256 * 1024 * 1024 - 4096)                  # deep callee-summary recursion
    failed = []                                                      # a SystemExit / exception inside the thread ended only the
    def _run():                                                      # thread (exit code 0); it now ends the process non-zero
        try: main()
        except SystemExit as e:
            if e.code not in (None, 0): failed.append(e.code)
        except BaseException as e:
            import traceback; traceback.print_exc(); failed.append(1)
    t = threading.Thread(target=_run); t.start(); t.join()
    if failed:
        print(failed[0] if isinstance(failed[0], str) else f"exit {failed[0]}", file=sys.stderr)
        sys.exit(failed[0] if isinstance(failed[0], int) else 1)
