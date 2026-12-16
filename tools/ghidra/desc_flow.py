"""READ_ONLY: SOP-REV-001 Rev 1.37 (DRAFT) dataflow for the description layer (Section 2A). Used only by
describe_functions.py; Gate 1 keeps sop_gates.live_in_registers (this module does not import or change it).

  decode(ctx, f)            lightweight instruction records with Capstone register-access sets and operands
  live_in(ins)              registers live on entry by the Rev 1.33 classification (description-only copy), the
                            only-pushed set, the qualifying read addresses
  Summaries(ctx, entries)   callee summaries: preservation of ebx/esi/edi/ebp, net stack cleanup, normal return;
                            computed bottom-up over the summary-dependency graph (reached direct calls and
                            tail jumps; cycle members get SUMMARY_CYCLE; two-stage reachability in rounds)
  track(...)                the forward must-dataflow value tracker: this / argk / live-in register values through
                            registers and stack slots; accesses, loss points
Everything is deterministic; nothing here names a function."""
import re, bisect, collections
import capstone
from capstone import x86

FAM = {}
for _f, _subs in {"eax": ("eax", "ax", "al", "ah"), "ebx": ("ebx", "bx", "bl", "bh"), "ecx": ("ecx", "cx", "cl", "ch"),
                  "edx": ("edx", "dx", "dl", "dh"), "esi": ("esi", "si", "sil"), "edi": ("edi", "di", "dil"),
                  "ebp": ("ebp", "bp", "bpl"), "esp": ("esp", "sp", "spl")}.items():
    for _s in _subs: FAM[_s] = _f
GP = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")
SAVED = ("ebx", "esi", "edi", "ebp")
LIVE_REGS = ("eax", "ebx", "ecx", "edx", "esi", "edi")           # the Rev 1.33 classification's register set
STORE = {"mov", "movss", "movsd", "movaps", "movups", "movapd", "movupd", "movq", "movd", "movdqa", "movdqu", "movlps",
         "movhps", "fst", "fstp", "fist", "fistp", "fisttp", "fnstcw", "fstcw", "fnstsw", "stosd", "stosb"}
RMW = {"add", "sub", "and", "or", "xor", "adc", "sbb", "inc", "dec", "neg", "not", "shl", "shr", "sar", "sal", "rol",
       "ror", "rcl", "rcr", "xchg", "xadd", "cmpxchg", "bts", "btr", "btc"}
TERMINAL_TRAP = {"int3", "ud2", "hlt"}
PUSH_N = {"pushfd": 4, "pushf": 2, "pushal": 32, "pushaw": 16}       # implicit stack writes without an operand
POP_N = {"popfd": 4, "popf": 2, "popal": 32, "popaw": 16}
SEGREG = ("es", "cs", "ss", "ds", "fs", "gs")

# ---- control-transfer classification (reviewer's ruling 2026-11-13, PREFIXED_NEAR_RET_CLASSIFICATION) ---------------
# A decoded control-transfer instruction is classified from this closed mapping of the decoder's instruction ids (and,
# for the near return, the validated opcode form), never from its rendered mnemonic: the mnemonic text (`repz ret`) is
# display only. The token of a classified transfer is the canonical word the rules below test (`ret`, `jmp`, `call`,
# the conditional jump's name, `loop*`, `jecxz` / `jcxz`, the three trap forms). A control-transfer instruction the
# mapping does not classify (far and interrupt returns, far jumps and calls, software interrupts, a near return with an
# operand-size prefix, ...) gets UNCLASSIFIED_TOKEN: a block end with no fall-through and no inferred target.
UNCLASSIFIED_TOKEN = "(unclassified transfer)"
FLOW_IDS = {x86.X86_INS_JMP: "jmp", x86.X86_INS_CALL: "call",
            x86.X86_INS_JAE: "jae", x86.X86_INS_JA: "ja", x86.X86_INS_JBE: "jbe", x86.X86_INS_JB: "jb",
            x86.X86_INS_JE: "je", x86.X86_INS_JGE: "jge", x86.X86_INS_JG: "jg", x86.X86_INS_JLE: "jle",
            x86.X86_INS_JL: "jl", x86.X86_INS_JNE: "jne", x86.X86_INS_JNO: "jno", x86.X86_INS_JNP: "jnp",
            x86.X86_INS_JNS: "jns", x86.X86_INS_JO: "jo", x86.X86_INS_JP: "jp", x86.X86_INS_JS: "js",
            x86.X86_INS_JCXZ: "jcxz", x86.X86_INS_JECXZ: "jecxz",
            x86.X86_INS_LOOP: "loop", x86.X86_INS_LOOPE: "loope", x86.X86_INS_LOOPNE: "loopne",
            x86.X86_INS_INT3: "int3", x86.X86_INS_UD2: "ud2", x86.X86_INS_HLT: "hlt"}
# Conditional direct transfers of the mapping (a target edge and a fall-through edge): the conditional jumps, jecxz /
# jcxz and the loop family. Reviewer's ruling 2026-11-13, TOOL_DEFECT LOOP_FAMILY_EDGE_MISSING: control-flow tests use
# this set, never a prefix of the token text ("starts with j" missed loop / loope / loopne).
COND_TOKENS = frozenset(v for v in FLOW_IDS.values() if v not in ("jmp", "call", "int3", "ud2", "hlt"))
JUMP_TOKENS = COND_TOKENS | {"jmp"}
LOOP_TOKENS = frozenset(("loop", "loope", "loopne")); JECXZ_TOKENS = frozenset(("jecxz", "jcxz"))
# The canonical control-transfer classes of the conditional direct transfers (step 3 text S3.4 d, S3.10)
COND_CLASSES = frozenset(("CONDITIONAL_DIRECT_JUMP", "LOOP_FAMILY_DIRECT_JUMP", "JECXZ_DIRECT_JUMP"))
DECODER_PROVIDER = "CAPSTONE"                 # producer field of the tool's unclassified-transfer detail records


def xclass(i):
    """The canonical control-transfer class of one `Ins` (step 3 text S3.10), from its token of the closed mapping
    by equality and set membership only (never a prefix of the token): NEAR_RET, NEAR_RET_WITH_CLEANUP, DIRECT_JUMP,
    NEAR_INDIRECT_JUMP, DIRECT_CALL, NEAR_INDIRECT_CALL, CONDITIONAL_DIRECT_JUMP, LOOP_FAMILY_DIRECT_JUMP,
    JECXZ_DIRECT_JUMP, TRAP, UNCLASSIFIED_CONTROL_TRANSFER, NOT_A_CONTROL_TRANSFER."""
    return xclass_of(i.mn, i.op, i.target)


def xclass_of(mn, op, target):
    """xclass from (token or rendered mnemonic, operand text, direct target or None)."""
    if mn == "ret": return "NEAR_RET_WITH_CLEANUP" if op else "NEAR_RET"
    if mn == "jmp": return "DIRECT_JUMP" if target is not None else "NEAR_INDIRECT_JUMP"
    if mn == "call": return "DIRECT_CALL" if target is not None else "NEAR_INDIRECT_CALL"
    if mn in LOOP_TOKENS: return "LOOP_FAMILY_DIRECT_JUMP"
    if mn in JECXZ_TOKENS: return "JECXZ_DIRECT_JUMP"
    if mn in COND_TOKENS: return "CONDITIONAL_DIRECT_JUMP"
    if mn in TERMINAL_TRAP: return "TRAP"
    if mn == UNCLASSIFIED_TOKEN: return "UNCLASSIFIED_CONTROL_TRANSFER"
    return "NOT_A_CONTROL_TRANSFER"


# ---- the semantic tests of step 3 text S3.11 ------------------------------------------------------------------------
# Every control-flow test uses the canonical class (`Ins.xc` = xclass, computed once per instruction), never the
# spelling or a prefix of a mnemonic or token. Stack instructions are recognized by opcode form (`Ins.sf`).
JUMP_CLASSES = frozenset(("DIRECT_JUMP", "NEAR_INDIRECT_JUMP"))
CALL_CLASSES = frozenset(("DIRECT_CALL", "NEAR_INDIRECT_CALL"))       # call-related value loss (S3.11)
RET_CLASSES = frozenset(("NEAR_RET", "NEAR_RET_WITH_CLEANUP"))
DIRECT_CLASSES = COND_CLASSES | {"DIRECT_CALL", "DIRECT_JUMP"}


def is_cond_direct(i): return i.xc in COND_CLASSES          # "is conditional direct transfer"
def is_jump(i): return i.xc in JUMP_CLASSES                 # "is jump" (unconditional, direct or near indirect)
def is_call(i): return i.xc in CALL_CLASSES                 # "is call"
def is_near_return(i): return i.xc in RET_CLASSES           # "is near return"
def is_trap(i): return i.xc == "TRAP"                       # "is trap"
def is_unclassified(i): return i.xc == "UNCLASSIFIED_CONTROL_TRANSFER"   # "is unclassified"


# Stack opcode forms of S3.11: push 50-57, 68, 6A, FF /6; pop 58-5F, 8F /0; leave C9; pushf / popf 9C, 9D;
# pusha / popa 60, 61; the segment pushes and pops (06 0E 16 1E 0F A0 0F A8; 07 17 1F 0F A1 0F A9).
# Rulings Q2 / Q3 of 2026-11-14 on the step 3a-2 paper (Rev1.37_reviewer_step3a2_rulings_20261114.txt): prefixes may
# precede every form; the operand-size prefix 66 selects the move: push / pop 4 -> 2 (by the decoded operand size,
# _stack_n), pushf / popf 4 -> 2, pusha / popa 32 -> 16; a segment override changes the source address only; the
# segment pushes and pops fail closed; a pop form whose destination is esp makes the position unknown (Machine.step).
# A 16-bit leave (66 C9) has no modeled form and fails closed (drafting note n5, amendment 7, for the reviewer).
STACK_PREFIXES = frozenset((0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67))   # = LEGACY_PREFIXES
_FORM1 = {**{x: "PUSH" for x in range(0x50, 0x58)}, 0x68: "PUSH", 0x6A: "PUSH",
          **{x: "POP" for x in range(0x58, 0x60)}, 0xC9: "LEAVE", 0x9C: "PUSHF", 0x9D: "POPF", 0x60: "PUSHA",
          0x61: "POPA", 0x06: "SEGPUSH", 0x0E: "SEGPUSH", 0x16: "SEGPUSH", 0x1E: "SEGPUSH", 0x07: "SEGPOP",
          0x17: "SEGPOP", 0x1F: "SEGPOP"}
_FORM0F = {0xA0: "SEGPUSH", 0xA8: "SEGPUSH", 0xA1: "SEGPOP", 0xA9: "SEGPOP"}
_IMPLICIT_N = {"PUSHF": (4, 2), "POPF": (4, 2), "PUSHA": (32, 16), "POPA": (32, 16)}   # (32-bit, with 66)
NO_FORM_WITH_66 = frozenset(("LEAVE",))


def stack_form(b):
    """(form, implicit move or None) of one instruction's bytes by opcode form (S3.11); (None, None) for anything
    else. The move is given for pushf / popf / pusha / popa only; push / pop move by their operand size."""
    k = 0
    while k < len(b) and b[k] in STACK_PREFIXES: k += 1
    o16 = 0x66 in b[:k]; o = b[k:]
    if not o: return None, None
    x = o[0]
    if x == 0x0F: f = _FORM0F.get(o[1]) if len(o) > 1 else None
    elif x == 0xFF: f = "PUSH" if len(o) > 1 and (o[1] >> 3) & 7 == 6 else None
    elif x == 0x8F: f = "POP" if len(o) > 1 and (o[1] >> 3) & 7 == 0 else None
    else: f = _FORM1.get(x)
    if f is None or (o16 and f in NO_FORM_WITH_66): return None, None
    n = _IMPLICIT_N.get(f)
    return f, (n[1] if o16 else n[0]) if n else None


TRANSFER_GROUPS = (capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL, capstone.CS_GRP_RET, capstone.CS_GRP_INT,
                   capstone.CS_GRP_IRET, capstone.CS_GRP_BRANCH_RELATIVE)
LEGACY_PREFIXES = frozenset((0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67))


def near_ret_form(b):
    """True for the opcode forms C3 (NEAR_RET) and C2 iw (NEAR_RET_WITH_CLEANUP), legacy prefixes before them allowed
    except the operand-size prefix 66 (a 16-bit return is not the near return of the model)."""
    k = 0
    while k < len(b) and b[k] in LEGACY_PREFIXES:
        if b[k] == 0x66: return False
        k += 1
    return (len(b) == k + 1 and b[k] == 0xC3) or (len(b) == k + 3 and b[k] == 0xC2)


def far_indirect_form(b):
    """True for FF /3 (call far m16:32) and FF /5 (jmp far m16:32): the decoder gives them the ids of the near
    call and jmp, but they are far transfers, outside the mapping."""
    k = 0
    while k < len(b) and b[k] in LEGACY_PREFIXES: k += 1
    return len(b) > k + 1 and b[k] == 0xFF and ((b[k + 1] >> 3) & 7) in (3, 5)


def flow_token(i):
    """(token, detail) of one Capstone instruction: token None = no control transfer; a canonical word = classified;
    UNCLASSIFIED_TOKEN with the ruling's detail record = a control transfer (by the decoder's groups) outside the
    mapping. An instruction decoded without detail is decoded again with detail to read its groups."""
    b = bytes(i.bytes)
    if i.id == x86.X86_INS_RET:
        if near_ret_form(b): return "ret", None
    elif i.id in FLOW_IDS and not far_indirect_form(b): return FLOW_IDS[i.id], None
    try: groups = list(i.groups)
    except capstone.CsError:
        d = next(_MD.disasm(b, i.address, 1), None)
        if d is None or d.size != i.size or d.id != i.id: raise RuntimeError(f"cannot re-decode the instruction at {i.address:#x}")
        i = d; groups = list(i.groups)
    if not any(g in TRANSFER_GROUPS for g in groups): return None, None
    return UNCLASSIFIED_TOKEN, {"instruction_address": i.address, "instruction_bytes": b.hex(),
                                "decoder_instruction_id": i.id, "decoder_instruction_name": i.insn_name(),
                                "decoder_groups": sorted(i.group_name(g) for g in groups), "rendered_mnemonic": i.mnemonic}


def _stack_n(ops):
    """Bytes a `push` / `pop` moves esp: the operand size (2 for a 16-bit register, memory or immediate operand,
    else 4); None for a segment register (its operand size does not give the move: fails closed)."""
    if not ops: return 4
    if ops[0][0] == "r" and ops[0][1] in SEGREG: return None
    return 2 if ops[0][3] == 2 else 4
DROP_REGION = "tracker dropped slot provenance"                                  # leaving a stack region (ruling)
DROP_BELOW = "tracker dropped slot provenance: slot lies below restored ESP"     # D8 (ruling)
DROP_UNKNOWN = "tracker dropped slot provenance: untrackable ESP write"          # unknown esp change (R3c ruling 3)
# D7 (reviewer's ruling on the R3f1 items): one generic wording for a write through already-unknown ESP, whatever it
# may overlap; the affected kind goes into the detailed record as provenance_kind (ESP_SLOT, EBP_SLOT, ARGUMENT)
DROP_D7 = "tracker dropped provenance: write through unknown ESP"
# a disagreeing merge is a block-entry event, before the join block's first instruction; not a per-instruction cause
DROP_MERGE = "tracker dropped provenance at block entry: disagreeing merge"
# Primary loss cause (R3c ruling 4): one cause per value and instruction, the first of the reviewer's order of the six
# per-instruction causes CALL_SLOT_RULE, STACK_ADDRESS_ESCAPE, UNKNOWN_ESP_CHANGE, D7_UNKNOWN_ESP_WRITE,
# SLOTS_LEFT_BELOW_ESP, LEAVING_STACK_REGION. "write" (the value's own location is written) is not in the
# reviewer's list; it ranks last.
# Segment-register push (reviewer's confirmation 2026-11-13): the possible write of the push, distinct from the
# unknown ESP change of the same instruction; it takes precedence for a slot that overlaps the modeled footprint.
DROP_SEGPUSH = "tracker dropped provenance: segment-register push possible write"
PRECEDENCE = ("call", "stack-address escape", DROP_SEGPUSH, DROP_UNKNOWN, DROP_D7, DROP_BELOW, DROP_REGION, "write")
MAX_ARGS = 64


def _pos(v):
    """A register value that is a proven stack position, not a tracked value: ebp's frame position ("frame") or the
    position token of another register ("token": a full-width `mov r, esp` at an exact position; R3b ruling)."""
    return isinstance(v, tuple) and v[0] in ("frame", "token")

_MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); _MD.detail = True


class Ins:
    __slots__ = ("a", "size", "mn", "op", "rd", "wr", "ops", "target", "text", "xfer", "xc", "sf", "sn")

    def __init__(self, i):
        # `mn` of a control transfer is its token from the closed mapping (flow_token), not the rendered mnemonic;
        # `text` keeps the rendered mnemonic for display; `xfer` is the detail record of an unclassified transfer
        tok, self.xfer = flow_token(i)
        self.a, self.size, self.mn, self.op, self.text = i.address, i.size, tok or i.mnemonic, i.op_str, i.mnemonic
        try:
            r, w = i.regs_access()
            self.rd = frozenset(FAM[i.reg_name(x)] for x in r if i.reg_name(x) in FAM)
            self.wr = frozenset(FAM[i.reg_name(x)] for x in w if i.reg_name(x) in FAM)
        except capstone.CsError:
            self.rd = self.wr = frozenset()
        ops = []
        for o in i.operands:
            if o.type == x86.X86_OP_REG:
                n = i.reg_name(o.reg); ops.append(("r", n, FAM.get(n), o.size))
            elif o.type == x86.X86_OP_IMM:
                ops.append(("i", o.imm, None, o.size))
            elif o.type == x86.X86_OP_MEM:
                b = i.reg_name(o.mem.base) if o.mem.base else None
                x = i.reg_name(o.mem.index) if o.mem.index else None
                seg = i.reg_name(o.mem.segment) if o.mem.segment else None
                ops.append(("m", (FAM.get(b) if b else None, FAM.get(x) if x else None, o.mem.disp, seg,
                                  bool(o.access & capstone.CS_AC_WRITE)), None, o.size))
        self.ops = ops
        self.target = int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None
        self.xc = xclass(self)                                      # canonical class (S3.10 / S3.11)
        self.sf, self.sn = stack_form(bytes(i.bytes))               # stack opcode form and implicit move (S3.11)


class Body(list):
    """The instructions of one function in address order. `entry` is the index of the instruction at the declared
    function entry: every analysis starts there, not at the lowest address (a body range can lie below the entry;
    reviewer's ruling M1.4, 2026-11-13). `entry_decoded` is False when no instruction starts at the entry."""
    entry = 0; entry_decoded = True


def _entry(ins): return getattr(ins, "entry", 0)


def decode(ctx, f):
    img, B = ctx["img"], ctx["B"]
    out = Body(Ins(i) for s, e in ctx["body"].get(f, []) for i in _MD.disasm(bytes(img[s - B:e - B + 1]), s))
    out.sort(key=lambda i: i.a)
    k = next((k for k, i in enumerate(out) if i.a == f), None)
    out.entry = k or 0; out.entry_decoded = k is not None or not out
    return out


def gap_after(ins, k):
    """Reviewer's ruling 2026-11-13, *Body-range gap*: True when instruction k has no decoded instruction of the body
    at its architectural fall-through address and a later body instruction follows in address order (the next
    address-ordered instruction is not a fall-through successor: no synthetic successor across the gap). Says nothing
    about whether the instruction falls through at all; the callers test that."""
    return k + 1 < len(ins) and ins[k + 1].a != ins[k].a + ins[k].size


def _same_range(ranges, a, b):
    """True when a and b lie in the same body range (ranges: [(lo, hi inclusive)])."""
    ra = next((r for r in ranges if r[0] <= a <= r[1]), None)
    return ra is not None and ra[0] <= b <= ra[1]


def _full(op):                       # a full-width 32-bit register operand -> family, else None
    return op[2] if op[0] == "r" and op[1] == op[2] else None


# ---- registers live on entry (description-only copy of the Rev 1.33 classification) ---------------------------------
def _lsucc(ins):
    at = {i.a: k for k, i in enumerate(ins)}; succ = []
    for k, i in enumerate(ins):
        nxt = [k + 1] if k + 1 < len(ins) and not gap_after(ins, k) else []
        if is_near_return(i) or is_unclassified(i): succ.append([])
        elif is_jump(i): succ.append([at[i.target]] if i.target in at else [])
        elif is_cond_direct(i): succ.append(([at[i.target]] if i.target in at else []) + nxt)
        else: succ.append(nxt)
    return succ


def _use_def(i, push_is_use=True):
    """Rev 1.33 use/def (sop_gates.live_in_registers), on families; push_is_use=False drops `push r` as a use."""
    ops = [o.strip() for o in i.op.split(",")]
    if i.sf == "PUSH" and i.op in SAVED: return set(), set()
    if i.sf == "POP" and i.op in SAVED: return set(), {i.op} & set(LIVE_REGS)
    if i.mn == "mov" and len(ops) == 2 and ops[0] == ops[1]: return set(), set()
    u = set(i.rd) & set(LIVE_REGS); d = set(i.wr) & set(LIVE_REGS)
    if i.mn in ("xor", "sub") and len(ops) == 2 and ops[0] == ops[1]: u = set()
    if is_call(i): d |= {"eax", "ecx", "edx"}
    if not push_is_use and i.sf == "PUSH" and i.op in LIVE_REGS: u = set()
    return u, d


def _liveness(ins, succ, push_is_use):
    ud = [_use_def(i, push_is_use) for i in ins]; live = [set() for _ in ins]; changed = True
    while changed:
        changed = False
        for k in range(len(ins) - 1, -1, -1):
            out = set().union(*[live[s] for s in succ[k]]) if succ[k] else set()
            new = ud[k][0] | (out - ud[k][1])
            if new != live[k]: live[k] = new; changed = True
    return live[_entry(ins)] if ins else set()


def live_in(ins):
    """{reg: {"only_pushed": bool, "reads": [addresses], "pushes": [(push address, next call address or None)]}} for
    eax, ebx, edx, esi, edi live on entry (ecx is left to the this rule)."""
    if not ins: return {}
    succ = _lsucc(ins)
    live = _liveness(ins, succ, True) - {"ecx"}
    if not live: return {}
    live_np = _liveness(ins, succ, False)
    # forward may-analysis: families not yet written on some path from the entry
    ud = [_use_def(i) for i in ins]
    undef = [None] * len(ins); undef[_entry(ins)] = set(LIVE_REGS); work = [_entry(ins)]
    preds_seen = collections.defaultdict(set)
    while work:
        k = work.pop()
        out = undef[k] - ud[k][1]
        for s in succ[k]:
            new = (undef[s] or set()) | out
            if undef[s] is None or new != undef[s]: undef[s] = new; work.append(s)
    res = {}
    for r in sorted(live):
        reads = [ins[k].a for k in range(len(ins)) if undef[k] is not None and r in undef[k] and r in ud[k][0]]
        only = r not in live_np
        pushes = []
        if only:
            for k, i in enumerate(ins):
                if i.sf == "PUSH" and i.op == r and undef[k] is not None and r in undef[k]:
                    nc = None
                    for j in ins[k + 1:]:
                        if is_call(j): nc = j.a; break
                        if is_jump(j) or is_cond_direct(j) or is_near_return(j) or is_unclassified(j): break
                    pushes.append((i.a, nc))
        res[r] = {"only_pushed": only, "reads": reads, "pushes": pushes}
    return res


# ---- block graph for the dataflow ------------------------------------------------------------------------------------
def blocks(ins, no_return=lambda t: False):
    """Rev 1.22 leaders and successors, plus: a call to a callee with no normal-return path and int3/ud2/hlt end a
    block with no successor; the instruction after a body-range gap is a leader and no fall-through edge crosses the
    gap (`gap_after`). Returns (block starts as instruction indices, {block: [succ blocks]}, {block: [preds]},
    {block: index of its last instruction})."""
    if not ins: return [], {}, {}, {}
    at = {i.a: k for k, i in enumerate(ins)}
    lead = {0, _entry(ins)}
    for k, i in enumerate(ins):
        jumps = is_jump(i) or is_cond_direct(i)
        if jumps or is_near_return(i) or is_trap(i) or is_unclassified(i) or (i.xc == "DIRECT_CALL" and no_return(i.target)):
            if i.target in at and jumps: lead.add(at[i.target])
            if k + 1 < len(ins): lead.add(k + 1)
        if gap_after(ins, k): lead.add(k + 1)
    starts = sorted(lead); bend = {}
    for n, s in enumerate(starts): bend[s] = (starts[n + 1] if n + 1 < len(starts) else len(ins)) - 1
    succ = {}
    for s in starts:
        e = bend[s]; i = ins[e]; nxt = [e + 1] if e + 1 < len(ins) and not gap_after(ins, e) else []
        if is_near_return(i) or is_trap(i) or is_unclassified(i): succ[s] = []
        elif i.xc == "DIRECT_CALL" and no_return(i.target): succ[s] = []
        elif is_jump(i): succ[s] = [at[i.target]] if i.target in at else []
        elif is_cond_direct(i): succ[s] = ([at[i.target]] if i.target in at else []) + nxt
        else: succ[s] = nxt
    preds = collections.defaultdict(list)
    for s, ss in succ.items():
        for t in ss: preds[t].append(s)
    return starts, succ, preds, bend


def _rpo(starts, succ, root=0):
    seen, order, stack = set(), [], [(root, iter(succ.get(root, [])))]
    seen.add(root)
    while stack:
        n, it = stack[-1]
        for s in it:
            if s not in seen: seen.add(s); stack.append((s, iter(succ.get(s, [])))); break
        else: order.append(n); stack.pop()
    return order[::-1], seen


# ---- epochs: stack positions relative to the entry --------------------------------------------------------------------
class Epochs:
    """Epoch "E" is the entry. `and esp, -2^k` makes a child epoch whose position 0 lies 0..2^k-1 bytes below the
    parent's base position; any other unknown esp change makes an unrelated root."""

    def __init__(self): self.info = {"E": None}; self.prior = {}; self.merged = set(); self.bounded_in = {}

    def note_prior(self, key, pos):
        """Bookkeeping for the summary reasons only (never read by the tracker): the unrelated root `key` was made
        while the position was already in another root that is not the entry epoch."""
        if pos is None: return
        r = self.interval(*pos)[0]
        if r != "E" and r != key: self.prior.setdefault(key, set()).add(r)

    def child(self, key, parent, base, shift): self.info.setdefault(key, (parent, base, shift)); return key

    def root(self, key): self.info.setdefault(key, None); return key

    def ancestry(self, e):
        """e, its parent, its parent's parent, ... up to its root (the epochs form a forest: roots are the entry
        epoch and every unrelated epoch; a bounded alignment makes a child of the epoch it starts in)."""
        out = [e]
        while self.info.get(e) is not None: e = self.info[e][0]; out.append(e)
        return out

    def interval(self, e, p):
        """(root, lo, hi) of position p of epoch e in its root epoch's terms."""
        lo = hi = p
        while self.info.get(e) is not None:
            parent, base, shift = self.info[e]
            lo, hi = base + lo - shift, base + hi; e = parent
        return e, lo, hi

    def may_overlap(self, k1, w1, k2, w2):
        if k1[0] == k2[0]: return k1[1] < k2[1] + w2 and k2[1] < k1[1] + w1
        r1, lo1, hi1 = self.interval(*k1); r2, lo2, hi2 = self.interval(*k2)
        if r1 != r2: return True
        return lo1 < hi2 + w2 and lo2 < hi1 + w1


class State:
    __slots__ = ("regs", "slots", "pos", "escaped")

    def __init__(self, regs, slots, pos, escaped):
        self.regs, self.slots, self.pos, self.escaped = regs, slots, pos, escaped

    def copy(self): return State(dict(self.regs), dict(self.slots), self.pos, self.escaped)

    def key(self): return (tuple(sorted(self.regs.items(), key=repr)), tuple(sorted(self.slots.items(), key=repr)), self.pos, self.escaped)


def keep_ebp_epoch(st):
    """Keep only the slots of the epoch in which ebp holds an exact position (v4 D7: the ebp-relative slots)."""
    fr = st.regs.get("ebp")
    keep = fr[1] if isinstance(fr, tuple) and fr[0] == "frame" else None
    for k in [k for k in st.slots if k[0] != keep]: del st.slots[k]


def _meet(states, at_block, epochs):
    a = states[0]
    regs = {r: v for r, v in a.regs.items() if all(s.regs.get(r) == v for s in states[1:])}
    slots = {k: v for k, v in a.slots.items() if all(s.slots.get(k) == v for s in states[1:])}
    out = State(regs, slots, a.pos, any(s.escaped for s in states))
    if not all(s.pos == a.pos for s in states[1:]):          # unequal positions = unknown esp change
        for s in states: epochs.note_prior(("merge", at_block), s.pos)
        # R2-1 (ruling 2026-11-14 on the step 3b readings): a bounded incoming position (a child epoch of the entry
        # epoch's tree) is recorded with its aligning instruction, so the join can retain its cause (bookkeeping only)
        for s in states:
            if s.pos is not None and s.pos[0] != "E" and epochs.interval(*s.pos)[0] == "E":
                epochs.bounded_in.setdefault(("merge", at_block), set()).add(s.pos[0])
        # Step 3 text S3.5 (rulings 2026-11-13, POSITION_MERGE_CAUSE_LOST_IN_CYCLE): a join that receives differing
        # tracked known-position descriptors records its merge cause. Tracked-known = exact, or an approved
        # bounded-alignment position: every incoming position lies in the entry epoch's tree (an exact and a bounded
        # descriptor, or two different bounded ones, disagree; identical ones never get here). The record is
        # monotonic over the fixed-point iterations (bookkeeping for the summary reasons, never read by the tracker)
        if all(s.pos is not None and epochs.interval(*s.pos)[0] == "E" for s in states): epochs.merged.add(at_block)
        keep_ebp_epoch(out); out.pos = (epochs.root(("merge", at_block)), 0)
    return out


# ---- the transfer function --------------------------------------------------------------------------------------------
class Machine:
    """One function's dataflow. mode 'main' (description tracker) or 'summary' (callee summary: pop copies the top
    slot, leave = mov esp, ebp; pop ebp)."""

    def __init__(self, ins, mode, summary_of, epochs, record=None):
        self.ins, self.mode, self.summary_of, self.E, self.record = ins, mode, summary_of, epochs, record
        self.dropped = {}          # value -> provenance-drop cause (drop_below / set_exact / new_root) since the last reset
        self.kinds = {}            # value -> provenance_kind of a D7 drop since the last reset

    def note(self, value, cause):
        """The cause of a provenance drop of `value` at this instruction; the cause first in PRECEDENCE stays."""
        if value not in self.dropped or PRECEDENCE.index(cause) < PRECEDENCE.index(self.dropped[value]):
            self.dropped[value] = cause

    # slots ---------------------------------------------------------------------------------------------------------------
    def slot_of(self, st, m):
        base, index, disp, seg, _ = m
        if seg or index: return None
        if base == "esp" and st.pos is not None: return (st.pos[0], st.pos[1] + disp)
        if base == "ebp":
            fr = st.regs.get("ebp")
            if isinstance(fr, tuple) and fr[0] == "frame": return (fr[1], fr[2] + disp)
        return None

    def is_stack_base(self, st, m):
        base = m[0]
        if base == "esp": return True
        fr = st.regs.get("ebp")
        return base == "ebp" and isinstance(fr, tuple) and fr[0] == "frame"

    def write_slot(self, st, key, width, value):
        for k in [k for k in st.slots if self.E.may_overlap(key, width, k, 4)]: del st.slots[k]
        if value is not None and width == 4: st.slots[key] = value

    def drop_below(self, st):
        """D8 (reviewer's ruling 2026-11-13), slots left below ESP: after esp moves upward to an exact or bounded
        known position, drop every slot (esp- or ebp-relative) whose complete byte range lies wholly below esp for
        every permitted position: same epoch q + 4 <= p; a related epoch (same root) khi + 4 <= lo. A slot ending
        immediately below esp is dropped; one beginning at esp or above stays. Not applied while esp is unknown."""
        if st.pos is None or self.unknown_esp(st): return
        e, p = st.pos
        r, lo, _ = self.E.interval(e, p)
        for k in list(st.slots):
            if k[0] == e: gone = k[1] + 4 <= p
            else:
                kr, _, khi = self.E.interval(*k)
                gone = kr == r and khi + 4 <= lo
            if gone: self.note(st.slots[k], DROP_BELOW); del st.slots[k]

    def invalidate_all(self, st): st.slots.clear()

    def d7(self, st):
        """D7: a write through unknown ESP may overlap every tracked location; all go, each noted with the generic
        cause and its kind: ARGUMENT for an incoming argument position still holding its argument, EBP_SLOT for a
        slot of the epoch in which ebp holds an exact position, else ESP_SLOT."""
        fr = st.regs.get("ebp"); fe = fr[1] if isinstance(fr, tuple) and fr[0] == "frame" else None
        for k, v in st.slots.items():
            self.note(v, DROP_D7)
            if self.dropped.get(v) == DROP_D7:
                kind = "ARGUMENT" if (isinstance(v, tuple) and v[0] == "arg" and k == ("E", 4 * v[1])) else \
                    "EBP_SLOT" if (fe is not None and k[0] == fe) else "ESP_SLOT"
                self.kinds.setdefault(v, kind)
        st.slots.clear()


    def escape(self, st): st.escaped = True; self.invalidate_all(st)

    def new_root(self, st, key):
        """Unknown esp change (v4): a new unrelated epoch; every esp-relative slot is invalidated. Slots of the epoch
        in which ebp holds an exact position count as ebp-relative (D7) and stay; a later write through esp in the new
        epoch may alias them and removes them (write_slot: unrelated roots always may overlap). The removed slots
        are a provenance loss at this instruction (untrackable ESP write), not a memory write (R3c ruling 3)."""
        before = dict(st.slots)
        keep_ebp_epoch(st)
        for k, v in before.items():
            if k not in st.slots: self.note(v, DROP_UNKNOWN)
        self.E.note_prior(key, st.pos)
        st.pos = (self.E.root(key), 0)

    def set_exact(self, st, epoch, p):
        """esp := an exact proven position p in epoch R (mov esp, ebp / leave / lea esp, [ebp+d]). Leaving a stack
        region (reviewer's ruling 2026-11-13): a slot (e, q) is kept only when e is in R's ancestry; slots of
        descendants of R (the region being left), of other branches of R's root and of other roots are dropped --
        a loss of tracker provenance, not a write. Then slots below the new position are dropped (drop_below)."""
        old = st.pos; old_unknown = self.unknown_esp(st)
        st.pos = (epoch, p)
        anc = set(self.E.ancestry(epoch))
        for k in [k for k in st.slots if k[0] not in anc]: self.note(st.slots.pop(k), DROP_REGION)
        # D8 only for an upward move: skipped when the new position is provably not above the old one (same root,
        # known old position); from an unknown or unrelated position the restore counts as upward to a known one
        if not old_unknown and old is not None:
            r0, lo0, _ = self.E.interval(*old); r1, _, hi1 = self.E.interval(epoch, p)
            if r0 == r1 and hi1 <= lo0: return
        self.drop_below(st)

    def unknown_esp(self, st):
        """Reviewer's D7 ruling: esp has no exact or approved bounded position (an epoch not rooted at the entry, or
        no position). While so, every write through esp may overlap every tracked slot, and a pop restores nothing.
        Ends prospectively when an exact position is restored into the entry root (set_exact)."""
        return st.pos is None or self.E.interval(*st.pos)[0] != "E"

    # one instruction -------------------------------------------------------------------------------------------------------
    def step(self, st, i):
        mn, ops = i.mn, i.ops
        rec = self.record
        # accesses through tracked values (before the instruction's effects)
        if rec is not None and mn != "lea" and mn != "nop":
            for n, o in enumerate(ops):
                if o[0] != "m": continue
                base, index, disp, seg, wr = o[1]
                if seg or index or base is None: continue
                v = st.regs.get(base)
                if v is None or _pos(v): continue
                # v4: a signed negative displacement only from the tracked entry `this` (description-only fact;
                # never for argument or live-in values; lea and nop are excluded above)
                if disp < 0 and v != "this": continue
                first = n == 0
                kind = "w" if first and (mn in STORE or mn.startswith("set")) else "rw" if first and mn in RMW else "r"
                rec("access", v, disp, kind, i.a)
        handled = set()
        # stack-address escapes: esp, or ebp holding the frame, used as a source value (materialized, copied, adjusted
        # into another location) or pushed; lea of a stack address. Not: memory bases, writes of esp itself, cmp/test,
        # `mov ebp, esp` (frame setup) and `mov esp, ebp` (epilogue).
        fr = st.regs.get("ebp"); frame = isinstance(fr, tuple) and fr[0] == "frame"
        stackreg = lambda o: o[0] == "r" and (o[2] == "esp" or (o[2] == "ebp" and frame))
        esc = False; sf = i.sf; call = is_call(i)
        if sf == "PUSH": esc = bool(ops) and stackreg(ops[0])
        # amendment 13 (ruling 2026-11-15 on the step 3c paper, Q6, required sentence): a full-width identity `mov r,r`
        # or `lea r,[r]` is not a stack-address escape, also when r holds a stack-derived address (mov ebp, ebp and
        # lea ebp, [ebp] with a held frame keep the saved ebp slots); esp included (mov esp, esp: a T10 write of esp,
        # no escape). Before amendment 13 `lea ebp, [ebp]` was an escape here (the 3c record's open point b)
        elif ops and _full(ops[0]) and keeps_register_value(i, _full(ops[0])): esc = False
        elif mn == "lea":                   # into another register only; lea into esp moves esp (transfer below)
            esc = len(ops) == 2 and ops[1][0] == "m" and self.is_stack_base(st, ops[1][1]) and _full(ops[0]) != "esp"
        elif mn in ("cmp", "test") or sf in ("POP", "SEGPOP", "LEAVE") or call or is_near_return(i): esc = False
        elif mn == "mov" and len(ops) == 2 and ops[0][0] == "r" and ops[1][0] == "r" and \
                ((ops[0][1] == "ebp" and ops[1][1] == "esp") or (ops[0][1] == "esp" and ops[1][1] == "ebp")): esc = False
        # amendment 13 (same ruling, Q8): a row T8 write (xor esp, esp; sub esp, esp; and esp, 0; or esp, -1) is no
        # stack-address escape: the source ESP address goes into no other register. The same holds for every write of
        # the esp family whose only stack-register source is the esp family and that writes no other register (the T10
        # forms xchg esp, esp; or esp, esp; and esp, esp; ...): the DRAFT defines an escape as a copy "into another
        # register" or a push (the assistant's reading for the T10 forms, beside the ruled T8 / Q6 cases). A form that
        # also writes another register (cmpxchg esp, esp writes eax) stays an escape as before.
        # amendment 14 (ruling 2026-11-15 on the step 5b paper, Q4): a T10 write whose destination is ESP, including
        # add esp, ebp; sub esp, ebp; or esp, ebp; xor esp, ebp with a held frame, writes ESP itself and is no
        # stack-address escape (before amendment 14 an ebp-frame source made it one). Drafting note n14: read for every
        # write of only the esp family (16-bit SP included); a form that also writes another register (xchg esp, r32)
        # is unchanged.
        elif ops and ops[0][0] == "r" and ops[0][2] == "esp" and i.wr <= {"esp"}: esc = False
        else: esc = any(stackreg(o) for o in ops[1:]) or (mn == "xchg" and any(stackreg(o) for o in ops))
        if esc: self.escape(st)
        # memory writes (not by push/pop/call): stack slots, or through other bases after an escape
        if sf not in ("PUSH", "POP", "SEGPUSH", "SEGPOP") and not call:
            for n, o in enumerate(ops):
                if o[0] != "m" or not o[1][4]: continue
                key = self.slot_of(st, o[1])
                if o[1][0] == "esp" and self.unknown_esp(st):
                    self.d7(st)                                     # D7 ruling: explicit esp-based write, esp unknown
                elif key is not None:
                    val = None
                    if mn == "mov" and len(ops) == 2 and n == 0 and _full(ops[1]) and o[3] == 4:
                        val = st.regs.get(_full(ops[1]))
                        if _pos(val): val = None
                    self.write_slot(st, key, o[3] or 4, val)
                elif self.is_stack_base(st, o[1]) or (o[1][0] == "esp"):
                    self.invalidate_all(st)                         # a stack write whose position is not known
                elif st.escaped:
                    self.invalidate_all(st)
        # instruction effects
        if sf in ("SEGPUSH", "SEGPOP"):
            # push / pop of a segment register (CS, SS, DS, ES, FS, GS; any operand-size prefix): a stack access of
            # a size the operand does not give: no operand-size inference, an unknown ESP change. Reviewer's rule
            # 2026-11-13 for the push: with ESP exact at P, a possible write footprint [P-4, P-1] (the conservative
            # maximum) drops every tracked location that may overlap it; with a bounded or unknown ESP no footprint
            # is computed and the D7 loss rules apply; then the unknown-ESP epoch begins. A pop writes no stack
            # memory and restores nothing.
            if sf == "SEGPUSH":
                if st.pos is not None and st.pos[0] == "E":
                    key = (st.pos[0], st.pos[1] - 4)
                    for k in [k for k in st.slots if self.E.may_overlap(key, 4, k, 4)]:
                        self.note(st.slots[k], DROP_SEGPUSH); del st.slots[k]
                else: self.d7(st)
            self.new_root(st, ("push" if sf == "SEGPUSH" else "pop", i.a)); handled.add("esp")   # root tags as before
        elif sf == "PUSH":
            val = None; n = _stack_n(ops)                       # a 16-bit push moves esp by 2 and holds no tracked value
            if ops and _full(ops[0]) and ops[0][2] not in ("esp",):
                val = st.regs.get(ops[0][2])
                if _pos(val): val = None
            if st.pos is None: self.d7(st)
            elif self.unknown_esp(st):                          # D7 ruling: the write may overlap any slot
                self.d7(st); st.pos = (st.pos[0], st.pos[1] - n)
            else:
                st.pos = (st.pos[0], st.pos[1] - n); self.write_slot(st, st.pos, n, val)
            handled.add("esp")
        elif sf in ("PUSHF", "PUSHA"):
            # pushfd / pushf / pushal / pushaw: an implicit stack write of n bytes, no tracked value
            n = i.sn
            if st.pos is None: self.d7(st)
            elif self.unknown_esp(st):
                self.d7(st); st.pos = (st.pos[0], st.pos[1] - n)
            else:
                st.pos = (st.pos[0], st.pos[1] - n); self.write_slot(st, st.pos, n, None)
            handled.add("esp")
        elif sf in ("POPF", "POPA"):
            # popfd / popf / popal / popaw: a read of n bytes; popal's register writes end values below
            if st.pos is not None:
                st.pos = (st.pos[0], st.pos[1] + i.sn); self.drop_below(st)
            handled.add("esp")
        elif mn == "enter" or (sf == "POP" and ops and ops[0][0] == "r" and ops[0][2] == "esp"):
            # enter (Capstone reports no register writes for it) writes the stack and ebp; pop esp loads esp from
            # memory: both fail closed (pop esp, 5C and 8F /0: ruling Q3 of 2026-11-14 on the step 3a-2 paper)
            if mn == "enter": self.invalidate_all(st); st.regs.pop("ebp", None); handled.add("ebp")
            self.new_root(st, ("enter" if mn == "enter" else "pop", i.a)); handled.add("esp")
        elif sf == "POP":
            dst = _full(ops[0]) if ops else None
            val = None; n = _stack_n(ops)                       # a 16-bit pop moves esp by 2 and restores nothing
            if st.pos is not None:
                # only summaries copy the popped slot, and never while esp is unknown (D7 ruling)
                if self.mode == "summary" and not self.unknown_esp(st) and n == 4: val = st.slots.get(st.pos)
                st.slots.pop(st.pos, None)
                st.pos = (st.pos[0], st.pos[1] + n); self.drop_below(st)
            if dst:
                if val is None: st.regs.pop(dst, None)
                else: st.regs[dst] = val
                handled.add(dst)
            elif ops and ops[0][0] == "m":
                self.invalidate_all(st)
            handled.add("esp")
        elif sf == "LEAVE":
            # = mov esp, ebp; pop ebp. v4: the exact restore holds in the description dataflow too; only summaries
            # copy the popped slot into ebp
            fr = st.regs.get("ebp")
            if isinstance(fr, tuple) and fr[0] == "frame":
                self.set_exact(st, fr[1], fr[2]); val = st.slots.pop(st.pos, None)
                st.pos = (st.pos[0], st.pos[1] + 4); self.drop_below(st)
                if self.mode == "summary" and val is not None: st.regs["ebp"] = val
                else: st.regs.pop("ebp", None)
            else:
                # no proven frame: an unknown esp change whose origin is this instruction (step 3 text S3.5, ruling
                # 2026-11-13 on the origins), in both modes
                self.new_root(st, ("leave", i.a)); st.regs.pop("ebp", None)
            handled |= {"esp", "ebp"}
        elif call:
            self.call(st, i); handled |= {"esp", "eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"}
        elif mn in ("add", "sub") and len(ops) == 2 and ops[0][0] == "r" and ops[0][1] == "esp" and ops[1][0] == "i":
            if st.pos is not None:
                d = ops[1][1] if mn == "add" else -ops[1][1]
                st.pos = (st.pos[0], st.pos[1] + d)
                if d > 0: self.drop_below(st)
            handled.add("esp")
        elif mn == "and" and len(ops) == 2 and ops[0][0] == "r" and ops[0][1] == "esp" and ops[1][0] == "i":
            # v4 bounded alignment: exact 32-bit esp := esp & -2^k, k = 0..31, no size cap; k = 0 (`and esp, -1`)
            # is a no-op; any other mask, or an unknown position, is an unknown esp change; a non-immediate source
            # falls to the generic esp write below (ruling Q1 of 2026-11-14 on the step 3a-2 paper).
            # Part A implementation ruling r35 (O1, batch B-5): a child epoch only from a known position in the
            # entry-rooted model (a position whose epoch is rooted at the entry epoch); a position in an unrelated root
            # is an unknown position, so the `and` there is an unknown esp change (DRAFT 0db44f26 lines 2416-2421)
            mask = ops[1][1] & 0xffffffff; shift = (~mask) & 0xffffffff
            exact = shift != 0xffffffff and (shift & (shift + 1)) == 0
            if exact and shift == 0: pass
            elif exact and st.pos is not None and self.E.interval(*st.pos)[0] == "E":
                st.pos = (self.E.child(("and", i.a), st.pos[0], st.pos[1], shift), 0)
            else:
                self.new_root(st, ("esp", i.a))
            handled.add("esp")
        elif mn == "mov" and len(ops) == 2 and ops[0][0] == "r":
            dst = _full(ops[0]); src = ops[1]
            if dst is None and ops[0][2] == "esp":
                # a 16-bit write of sp (mov sp, ax; mov sp, [m]): an unknown esp change, row T10 (amendment 13, drafting
                # note n10). Found while implementing amendment 13: this branch had no case for it, so the position
                # stayed unchanged (the generic esp-write branch below was never reached for a mov)
                self.new_root(st, ("esp", i.a)); handled.add("esp")
            elif dst == "esp":
                # v4: `mov esp, ebp` restores ebp's proven position in both modes; `mov esp, r` restores the exact
                # position recorded in r's position token (R3b ruling); anything else is an unknown esp change
                fr = st.regs.get(_full(src)) if _full(src) else None
                if _pos(fr) and fr[0] == ("frame" if _full(src) == "ebp" else "token"):
                    self.set_exact(st, fr[1], fr[2])
                else:
                    self.new_root(st, ("esp", i.a))
                handled.add("esp")
            elif dst:
                if _full(src) == "esp":
                    # only from an exact source position (R3b rulings): the entry epoch itself, not an unknown-ESP
                    # epoch and not an active bounded-alignment epoch. ebp: the frame position; another register: a
                    # position token for a later `mov esp, r` (the move stays a stack-address escape, above)
                    st.regs.pop(dst, None)
                    if st.pos is not None and st.pos[0] == "E":
                        st.regs[dst] = ("frame" if dst == "ebp" else "token", st.pos[0], st.pos[1])
                elif _full(src):
                    if _full(src) != dst:
                        v = st.regs.get(_full(src))
                        if v is None or _pos(v): st.regs.pop(dst, None)      # positions are not propagated
                        else: st.regs[dst] = v
                elif src[0] == "m" and ops[0][3] == 4 and src[3] == 4:
                    key = self.slot_of(st, src[1])
                    v = st.slots.get(key) if key is not None else None
                    if v is None: st.regs.pop(dst, None)
                    else: st.regs[dst] = v
                else:
                    st.regs.pop(dst, None)
                handled.add(dst)
        elif mn == "lea" and len(ops) == 2 and _full(ops[0]):
            dst = ops[0][2]; m = ops[1][1]
            if dst == "esp":
                # v4: lea esp, [esp+d] = add esp, d (d = 0: the alignment no-op); lea esp, [ebp+d] with a proven
                # position in ebp sets that position + d (both modes); only 32-bit, unindexed, unsegmented, constant
                # forms (the text test excludes [si]-style 16-bit addressing); any other lea into esp starts an
                # unrelated epoch
                fr = st.regs.get("ebp")
                lm = re.fullmatch(r"esp, \[(esp|ebp)(?: [+-] (?:0x[0-9a-f]+|\d+))?\]", i.op)
                if lm and lm.group(1) == "esp" and st.pos is not None:
                    st.pos = (st.pos[0], st.pos[1] + m[2])
                    if m[2] > 0: self.drop_below(st)
                elif lm and lm.group(1) == "ebp" and isinstance(fr, tuple) and fr[0] == "frame":
                    self.set_exact(st, fr[1], fr[2] + m[2])
                else:
                    self.new_root(st, ("esp", i.a))
            elif not (m[0] == dst and m[1] is None and m[2] == 0 and m[3] is None): st.regs.pop(dst, None)
            handled.add(dst)
        elif "esp" in i.wr and not is_near_return(i):
            self.new_root(st, ("esp", i.a)); handled.add("esp")
        # every other register write ends the value (explicit or implicit, any width)
        for r in i.wr:
            if r in handled or r == "esp": continue
            st.regs.pop(r, None)

    def call(self, st, i):
        t = i.target
        s = self.summary_of(t) if t is not None else None
        # registers: eax/ecx/edx always; ebx/esi/edi/ebp unless the callee's preservation summary proves them
        for r in ("eax", "ecx", "edx"): st.regs.pop(r, None)
        for r in SAVED:
            # a direct call whose callee's preservation summary for r is PASS keeps r's value, ebp's frame position and
            # (amendment 10, ruling 2026-11-15, Q1 B refined) the saved-position token of another register; a usable
            # cleanup is not required for that. Every other call ends them.
            if s is not None and s["pres"].get(r): continue
            st.regs.pop(r, None)
        # slots (v4 call rule, reviewer's decision 2026-11-13): every call removes every tracked stack slot,
        # esp- and ebp-relative, in every epoch, also when the callee has a proven return summary (no callee
        # stack-write summary in Rev 1.37; the frontier is deferred)
        self.invalidate_all(st)
        # stack position after the call: moved by the proven cleanup, then D8 on the resulting position
        if st.pos is not None and s is not None and s["cleanup"] is not None:
            st.pos = (st.pos[0], st.pos[1] + s["cleanup"])
            if s["cleanup"] > 0: self.drop_below(st)
        else:
            self.new_root(st, ("call", i.a))


def run(ins, mode, summary_of, init_regs, record=None, no_return=lambda t: False):
    """Forward must-dataflow over the blocks. Returns (in-states by block, out-states by block, blocks tuple, epochs)."""
    E = Epochs()
    starts, succ, preds, bend = blocks(ins, no_return)
    if not starts: return {}, {}, (starts, succ, preds, bend), E, set()
    entry = State(dict(init_regs), {("E", 4 * k): ("arg", k) for k in range(1, MAX_ARGS + 1)}, ("E", 0), False)
    e0 = _entry(ins)                                   # the block of the declared entry
    order, reach = _rpo(starts, succ, e0)
    m = Machine(ins, mode, summary_of, E, None)
    IN, OUT = {}, {}
    for _ in range(100):
        changed = False
        for b in order:
            ps = [OUT[p] for p in preds.get(b, []) if p in OUT]
            st = entry.copy() if b == e0 else (_meet(ps, ins[b].a, E) if ps else None)
            if b == e0 and ps: st = _meet([entry] + ps, ins[b].a, E)
            if st is None: continue
            if b in IN and IN[b].key() == st.key(): continue
            IN[b] = st; cur = st.copy()
            for k in range(b, bend[b] + 1): m.step(cur, ins[k])
            OUT[b] = cur; changed = True
        if not changed: break
    else:
        raise RuntimeError("dataflow did not converge")
    # unreached blocks (e.g. jump-table targets): nothing tracked
    for b in starts:
        if b not in IN:
            IN[b] = State({}, {}, (E.root(("unreached", ins[b].a)), 0), True)
            cur = IN[b].copy()
            for k in range(b, bend[b] + 1): m.step(cur, ins[k])
            OUT[b] = cur
    if record is not None:                     # final pass with recording on the fixed point
        m.record = record
        vals = lambda s: {v for v in list(s.regs.values()) + list(s.slots.values()) if not _pos(v)}
        for b in starts:
            cur = IN[b].copy()
            if b in reach and len(preds.get(b, [])) > 1:
                came = set().union(*[vals(OUT[p]) for p in preds[b] if p in OUT])
                for v in sorted(came - vals(IN[b]), key=repr): record("lost", v, DROP_MERGE, ins[b].a)
            for k in range(b, bend[b] + 1):
                before, esc0 = vals(cur), cur.escaped
                m.dropped = {}; m.kinds = {}
                m.step(cur, ins[k])
                gone = before - vals(cur)
                for v in sorted(gone, key=repr):
                    cause = ("call" if is_call(ins[k]) else "stack-address escape" if cur.escaped and not esc0
                             else m.dropped.get(v, "write"))
                    record("lost", v, cause, ins[k].a)
                    if cause == DROP_D7: record("provenance_kind", v, m.kinds[v], ins[k].a)
    return IN, OUT, (starts, succ, preds, bend), E, reach


# ---- frame-proof provenance (step 3 text S3.5, ruling 2026-11-13 on the batch 3a-1t paper) --------------------------
UNEXPLAINED = ("unexplained",)        # the frame proof is absent on some path without a recorded root cause
_LEA_ESP_EBP = re.compile(r"esp, \[ebp(?: [+-] (?:0x[0-9a-f]+|\d+))?\]")


def ebp_restore_form(i):
    """The EBP-based ESP restore forms of S3.5: LEAVE, MOV_ESP_EBP, LEA_ESP_EBP_DISP (32-bit, unindexed, unsegmented,
    constant displacement: the forms the tracker restores from a proven frame), else None."""
    if i.sf == "LEAVE": return "LEAVE"
    if i.mn == "mov" and len(i.ops) == 2 and i.ops[0][0] == "r" and _full(i.ops[0]) == "esp" and _full(i.ops[1]) == "ebp":
        return "MOV_ESP_EBP"
    if i.mn == "lea" and len(i.ops) == 2 and _full(i.ops[0]) and i.ops[0][2] == "esp" and _LEA_ESP_EBP.fullmatch(i.op):
        return "LEA_ESP_EBP_DISP"
    return None


def esp_assignment_absolute(i):
    """R1-2 (ruling 2026-11-14 on the step 3b readings): True for an assignment of ESP from a source independent of the
    prior ESP (mov esp, <reg other than esp> / [mem]; pop esp; lea esp, [base / index other than esp]); False for a
    transformation derived from the prior ESP (add / sub / and ... esp, ...; lea esp, [esp + ...]). EBP-based restores
    are decided by the frame-proof rule before this test.
    Amendment 12 (ruling 2026-11-15 on the step 6 paper, reading 5a-4: the ESP-write form table): "independent" for
    T1 xchg with ESP and another register or memory, T2 movzx / movsx into ESP, T3 the far-pointer loads into ESP, T4
    the 16-bit leave 66 C9 (no modeled stack form, so not an EBP-based restore), T8 the constant-result writes xor esp,
    esp / sub esp, esp / and esp, 0 / or esp, -1 (the row governs over the R1-2 derived list). T5 cmov into ESP:
    "retains" = the derived treatment (False).
    Amendment 13 (ruling 2026-11-15 on the step 3c paper): T6 enter and T7 segment push / pop retain the prior causes and
    add their own origin (their own root tags; derived, never True here); T9: ESP identity only in and esp, -1; lea esp,
    [esp + 0]; add esp, 0; sub esp, 0 (modeled, no root); mov esp, esp, xchg esp, esp, xor esp, 0, or esp, 0, or esp,
    esp, and esp, esp are T10; T10 retains (False): or / xor / adc / sbb / inc / dec / neg / not / shifts / rotates /
    imul / bswap / xadd / cmpxchg / bit test-and-modify with destination ESP, the T9 forms just named, and (drafting note
    n10, the assistant's reading) every ESP write no row, no R1-2 list and no modeled form names, writes of the 16-bit
    SP included: the R1-2 lists and rows T1-T3 / T8 name 32-bit ESP destinations, so mov sp, ax; pop sp; xchg sp, ax;
    lea sp, [eax]; movzx sp, al; xor sp, sp are T10 (row T4, 66 C9, stays independent). Before amendment 13 `pop sp`
    and `xchg sp, r` were True here (family test). All T rows have 0 or 1 instances in the game binary (measurement
    2026-11-15)."""
    ops = i.ops
    if i.mn == "mov" and len(ops) == 2 and _full(ops[0]) == "esp":
        return not (ops[1][0] == "r" and ops[1][2] == "esp")                       # mov esp, esp: T9 -> T10
    if i.sf == "POP" and ops and _full(ops[0]) == "esp": return True                # pop esp (32-bit; pop sp: T10)
    if i.mn == "lea" and len(ops) == 2 and _full(ops[0]) == "esp" and ops[1][0] == "m":
        return ops[1][1][0] != "esp" and ops[1][1][1] != "esp"
    # T1: xchg with ESP as one operand and another register or memory as the other; xchg esp, esp is T10 (T9 forms)
    if i.mn == "xchg" and len(ops) == 2 and sum(_full(o) == "esp" for o in ops) == 1 \
            and not any(o[0] == "r" and o[2] == "esp" and _full(o) != "esp" for o in ops): return True
    if i.mn in ("movzx", "movsx") and ops and _full(ops[0]) == "esp": return True                                # T2
    # T3: far-pointer loads (les / lds / lss / lfs / lgs esp, [mem]) load esp from memory (one les esp in the game)
    if i.mn in ("les", "lds", "lss", "lfs", "lgs") and ops and _full(ops[0]) == "esp": return True
    if i.mn == "leave" and i.sf is None: return True                     # T4: 66 C9 (C9 has the form LEAVE)
    if len(ops) == 2 and ops[0][0] == "r" and _full(ops[0]) == "esp":                                            # T8
        if i.mn in ("xor", "sub") and ops[1][0] == "r" and _full(ops[1]) == "esp": return True
        if ops[1][0] == "i" and ((i.mn == "and" and ops[1][1] & 0xffffffff == 0)
                                 or (i.mn == "or" and ops[1][1] & 0xffffffff == 0xffffffff)): return True
    return False


GEN_SAVED = ("eax", "ecx", "edx", "ebx", "esi", "edi")


def saved_restore_reg(i):
    """The register r of `mov esp, r` for a non-EBP general register r (the saved-position restore form of the ruling
    of 2026-11-14, Q1 A), else None."""
    if i.mn == "mov" and len(i.ops) == 2 and i.ops[0][0] == "r" and _full(i.ops[0]) == "esp" and i.ops[1][0] == "r":
        r = _full(i.ops[1])
        return r if r in GEN_SAVED else None
    return None


def keeps_register_value(i, r):
    """True for the forms after which the tracker keeps r's value although the decoder lists r as written: the padding
    no-op `lea r, [r]` (base r, no index, displacement 0, no segment) and `mov r, r` (the tracker's own rules in
    Machine.step). They are no write of r for the saved-position provenance, whether the token is held or already lost
    (found by the mechanical check of batch 3b-6: a lost path was turned into "never held" at such a no-op)."""
    if len(i.ops) != 2 or _full(i.ops[0]) != r: return False
    if i.mn == "mov": return _full(i.ops[1]) == r
    if i.mn == "lea" and i.ops[1][0] == "m":
        m = i.ops[1][1]
        return m[0] == r and m[1] is None and m[2] == 0 and m[3] is None
    return False


def saved_loss(ins, IN, blk, E, reach, summary_of):
    """Saved-position token provenance (step 3 text S3.5, amendment 9: ruling 2026-11-14 on the saved-position
    restore). A forward may-dataflow over the tracker's fixed point, analogous to frame_loss; it reads the converged
    states and never changes one. The token is the tracker's existing position token (full-width mov r, esp while ESP
    is exact in the entry epoch; Q2: not broadened). Per register r restored somewhere by `mov esp, r`, the state at a
    program point is (lost, never, held):
      lost   provenance of paths that held the token and lost it: ("loss", ("call", a)) a call carrying an S3.5 root
             cause, not proven to keep r; UNEXPLAINED a call with usable cleanup, not proven to keep r, made while a
             path held the token (R4-1 analogue); ("fmerge", join) two or more incoming paths hold the token
             at differing positions, whatever the other incoming paths hold (the R3-1 / 5a-2 analogue; amendment 13,
             note n6). While the token is lost,
             each further call carrying a root cause and not proven to keep r adds its cause (as for the frame proof).
             Amendment 10 (ruling 2026-11-15): a direct call whose callee's preservation summary for r is PASS keeps
             the token (usable cleanup not required) and adds nothing to a lost token's provenance: no event.
      never  some path never held the token (the restore is its own origin on that path). A write of r on a path that
             holds the token is a loss with UNEXPLAINED (in `lost`); a write after the loss adds nothing (step 3c,
             readings 5c-2 / 5c-3; before step 3c such writes were counted here)
      held   the token descriptors of the paths that still hold the token (they contribute no entry)
    Returns {restore address: (r, lost set, never flag)} for the restores whose state holds no token."""
    starts, succ, preds, bend = blk
    regs = sorted({saved_restore_reg(i) for i in ins} - {None})
    if not regs: return {}
    istok = lambda st, r: isinstance(st.regs.get(r), tuple) and st.regs[r][0] == "token"
    m = Machine(ins, "summary", summary_of, E)
    prog = {}; endt = {}
    for b in starts:
        if b not in reach: continue
        st = IN[b].copy(); ev = []
        for k in range(b, bend[b] + 1):
            i = ins[k]; t0 = {r: istok(st, r) for r in regs}; v0 = {r: st.regs.get(r) for r in regs}
            rr = saved_restore_reg(i)
            if rr in regs and not t0[rr]: ev.append(("restore", rr, i.a))
            m.step(st, i)
            for r in regs:
                t1 = istok(st, r)
                # the token (re)set: its descriptor, also when r already held a token at another position
                if t1 and (not t0[r] or st.regs[r] != v0[r]): ev.append(("set", r, st.regs[r]))
                elif t1: pass
                elif is_call(i):
                    s = summary_of(i.target) if i.target is not None else None
                    rooted = s is None or s["cleanup"] is None
                    keeps = r in SAVED and s is not None and bool(s["pres"].get(r))
                    if not keeps: ev.append(("call", r, ("loss", ("call", i.a)) if rooted else None))
                elif not t1 and (t0[r] or (r in i.wr and not keeps_register_value(i, r))): ev.append(("write", r))
        prog[b] = ev; endt[b] = {r: istok(st, r) for r in regs}
    # Amendment 12 (ruling 2026-11-15 on the step 6 paper, reading 5c-1, changed): tokens held at differing positions
    # give DISAGREEING_STACK_POSITION_MERGE at the join and the token ends there. Amendment 13 (ruling 2026-11-15 on the
    # step 3c paper, drafting note n6 approved as drafted): also when other incoming paths have already lost the token
    # or never held it; the causes of the lost paths stand beside the merge, a never-held or unexplained path keeps the
    # restore its own origin (mixed rule). So the held state is the set of token descriptors of the paths that still
    # hold the token (as frame_loss keeps the frame descriptors): two or more differing ones at a join add
    # ("fmerge", join) to the union of the incoming lost provenances and leave no held path; N stays as it came in.
    # Before amendment 13 the merge was recorded only when every reached predecessor ended with a token (the plain
    # case, decided from the converged tracker states).
    e0 = _entry(ins); FOUT = {}; out = {}
    rpo, rs = _rpo(starts, succ, e0)
    order = [b for b in rpo if b in reach] + [b for b in starts if b in reach and b not in rs]
    changed = True; rounds = 0
    while changed:
        changed = False; rounds += 1
        assert rounds <= 10 * len(order) + 10, f"saved_loss: no fixed point at {ins[e0].a:#x}"
        for b in order:
            parts = [FOUT[p] for p in preds.get(b, []) if p in FOUT]
            cur = {}
            for r in regs:
                L = frozenset().union(*[x[r][0] for x in parts]); N = any(x[r][1] for x in parts)
                H = frozenset().union(*[x[r][2] for x in parts])          # held token descriptors
                if b == e0: N = True
                if istok(IN[b], r): L, N, H = frozenset(), False, frozenset([IN[b].regs[r]])
                elif len(H) >= 2: L, H = L | {("fmerge", ins[b].a)}, frozenset()          # 5c-1, n6
                cur[r] = (L, N, H)
            for ev in prog[b]:
                r = ev[1]; L, N, H = cur[r]
                if ev[0] == "restore":
                    o = out.setdefault(ev[2], [r, set(), False]); o[1].update(L); o[2] = o[2] or N
                elif ev[0] == "set": cur[r] = (frozenset(), False, frozenset([ev[2]]))
                elif ev[0] == "call":
                    c = ev[2]
                    L2 = L | (frozenset([c]) if c and L else frozenset()) | ((frozenset([c or UNEXPLAINED])) if H else frozenset())
                    cur[r] = (L2, N, frozenset())
                else:
                    # a write of r (step 3c, readings 5c-2 / 5c-3 of the step 6 ruling, amendment 12 S3.5): on a path
                    # that holds the token it is a loss without an approved cause (UNEXPLAINED); after the loss it adds
                    # nothing; a never-held path stays never-held. Before step 3c a write turned every path into "never
                    # held", which dropped the causes of later root-cause calls (5c-3) and of earlier ones (5c-2).
                    cur[r] = ((L | {UNEXPLAINED}) if H else L, N, frozenset())
            if FOUT.get(b) != cur: FOUT[b] = cur; changed = True
    return {a: (v[0], frozenset(v[1]), v[2]) for a, v in out.items()}


def derived_bounded(ins, IN, blk, E, reach, summary_of):
    """Amendment 12 (ruling 2026-11-15 on the step 6 paper, reading 5a-3, required text): an unsupported ESP
    transformation derived from a bounded prior ESP position retains the bounded-position cause and alignment origin
    and adds its own unknown-position origin. Bookkeeping over the tracker's fixed point (it reads the converged states
    and never changes one, like frame_loss): {("esp", a): aligning epoch key ("and", mask address)} for every reached
    instruction a that starts the unknown-ESP root ("esp", a) while the position before it is bounded (a child epoch
    of the entry epoch's tree). Whether the write is derived is decided by root_causes (esp_assignment_absolute; an
    EBP-based restore and a saved-position restore are decided there first).
    Amendment 13 (ruling 2026-11-15 on the step 3c paper: T6 / T7 "retain prior causes and add own origin", T10
    "inherited causes are retained"; drafting note n9, the assistant's reading: the retained causes include the bounded
    cause and alignment origin, as under 5a-3): also the roots ("enter", a) of enter and ("push", a) / ("pop", a) of a
    segment push / pop (and of pop esp, which root_causes treats as independent, so the record is not used there).
    Before amendment 13 only ("esp", a) roots were recorded."""
    starts, succ, preds, bend = blk
    m = Machine(ins, "summary", summary_of, E); out = {}
    for b in starts:
        if b not in reach: continue
        st = IN[b].copy()
        for k in range(b, bend[b] + 1):
            i = ins[k]; pos0 = st.pos
            m.step(st, i)
            if st.pos is not None and st.pos[0] in (("esp", i.a), ("enter", i.a), ("push", i.a), ("pop", i.a)) \
                    and pos0 is not None and pos0[0] != "E" and E.interval(*pos0)[0] == "E":
                out[st.pos[0]] = pos0[0]
    return out


def frame_loss(ins, IN, blk, E, reach, summary_of):
    """Why EBP is not proven to hold the exact frame position, at every reached EBP-based restore. A forward
    may-dataflow over the tracker's fixed point: it reads the converged states and never changes one (bookkeeping for
    the summary reasons only). The provenance of an absent frame proof is a set of
      ("loss", ("call", a))   the proof was lost at the call a, which carries a root cause (an indirect call, a direct
                              call to no recognized entry, a direct call without a passing return summary)
      ("setup", root)         `mov ebp, esp` was executed while the position was unknown since `root`
      ("bounded", ("and", a)) `mov ebp, esp` was executed at an approved bounded position of the entry epoch's tree;
                              a is the aligning `and esp, -2^k` of that position (ruling Q5, 2026-11-14)
      ("load", root)          `pop ebp` or `mov ebp, [esp + d]` was executed while the position was unknown since
                              `root`; it inherits that position's causes (ruling Q2 of 2026-11-14 on the 3a-1x paper)
      UNEXPLAINED             no recorded cause: no frame was set up (the entry), a call with a usable cleanup that
                              does not keep ebp, any other write of ebp.
    While the proof is absent, every further call that carries a root cause and is not proven to keep ebp adds its
    cause (each is by itself a reason why ebp is not proven; the Q4 decision expects both causes of a direct and an
    indirect call before a leave). A join takes the union of the incoming provenances (a path that still holds the
    proof adds nothing).
    Returns {root key of the restore: (form, provenance set)} for the restores without a proven frame, and the list
    of all reached restores (address, form, proven) for the review records."""
    starts, succ, preds, bend = blk
    isf = lambda st: isinstance(st.regs.get("ebp"), tuple) and st.regs["ebp"][0] == "frame"
    m = Machine(ins, "summary", summary_of, E)
    prog = {}; every = []
    for b in starts:
        if b not in reach: continue
        st = IN[b].copy(); ev = []
        for k in range(b, bend[b] + 1):
            i = ins[k]; f0 = isf(st); pos0 = st.pos; ebp0 = st.regs.get("ebp")
            form = ebp_restore_form(i)
            if form:
                every.append((i.a, form, f0))
                if not f0: ev.append(("restore", ("leave" if form == "LEAVE" else "esp", i.a), form))
            m.step(st, i)
            if isf(st): ev.append(("set", frozenset(), st.regs["ebp"]))       # proof established: its descriptor
            elif is_call(i):
                s = summary_of(i.target) if i.target is not None else None
                cause = frozenset([("loss", ("call", i.a))]) if s is None or s["cleanup"] is None else None
                if f0: ev.append(("set", cause or frozenset([UNEXPLAINED]), None))
                # frame already absent in the converged state (also a call inside a loop that loses the frame itself:
                # the back edge makes the proof absent before it): a call not proven to keep ebp adds its cause (Q2);
                # a call with a usable cleanup that does not keep ebp creates UNEXPLAINED only on a path that still
                # holds the proof at it (ruling R4-1 of 2026-11-14 on the step 3b readings; "addU" below)
                elif not (s is not None and s["pres"].get("ebp")):
                    ev.append(("add", cause) if cause else ("addU",))
            elif keeps_register_value(i, "ebp") and st.regs.get("ebp") == ebp0: pass     # lea ebp, [ebp] / mov ebp, ebp: no write
            elif f0 or "ebp" in i.wr or i.sf == "LEAVE" or i.mn == "enter" or st.regs.get("ebp") != ebp0:
                setup = i.mn == "mov" and len(i.ops) == 2 and i.ops[0][0] == "r" and _full(i.ops[0]) == "ebp" \
                    and _full(i.ops[1]) == "esp"
                r = E.interval(*pos0)[0] if pos0 is not None else None
                # a modeled load of ebp through an ESP-derived stack address (pop ebp, mov ebp, [esp + d]: base esp, no
                # index, no segment) at an unknown position inherits the causes of that position (ruling Q2 of
                # 2026-11-14 on the batch 3a-1x paper); any other ebp write stays UNEXPLAINED
                load = len(i.ops) >= 1 and _full(i.ops[0]) == "ebp" and (
                    (i.sf == "POP" and len(i.ops) == 1) or
                    (i.mn == "mov" and len(i.ops) == 2 and i.ops[1][0] == "m" and i.ops[1][1][0] == "esp"
                     and i.ops[1][1][1] is None and i.ops[1][1][3] is None and i.ops[1][3] == 4))
                if setup and r not in (None, "E"): ent = ("setup", r)
                elif load and r not in (None, "E"): ent = ("load", r)
                # a setup at an approved bounded position (a child epoch of the entry epoch; ruling Q5 of 2026-11-14 on
                # the 3a-1u paper): no exact frame, but explained by the alignment, not UNEXPLAINED
                elif setup and r == "E" and isinstance(pos0[0], tuple) and pos0[0][0] == "and": ent = ("bounded", pos0[0])
                else: ent = UNEXPLAINED
                ev.append(("set", frozenset([ent]), None))
        prog[b] = ev
    # The block state is (provenance set, held): held = the frame descriptors (ebp's tracker value) of the paths into
    # this point that still hold the exact frame proof (JOIN: such a path contributes no loss entry while it keeps the
    # proof). Rulings of 2026-11-14 on the step 3b readings: R4-1 a call with usable cleanup that does not keep ebp
    # creates UNEXPLAINED only on a path that still holds the proof (TOOL_DEFECT
    # REDUNDANT_UNEXPLAINED_AFTER_EXPLAINED_FRAME_LOSS: before, it was added whenever the proof was absent); R3-1 a join
    # whose incoming paths hold proven frames at differing positions records the merge cause at the join ("fmerge"), the
    # restore behind it inherits that cause, not UNEXPLAINED. Amendment 12 (ruling 2026-11-15 on the step 6 paper,
    # reading 5a-2, required text): the merge is recorded when two or more incoming paths hold proof at differing
    # positions even if other incoming paths have already lost it; their causes are inherited beside the merge cause
    # (union). So the case is decided per path from the held descriptors, as the verifier does: the descriptors of the
    # held paths are unioned at a join; two or more differing ones add ("fmerge", join) to the union of the incoming
    # provenances and leave no held path (the merge explains the absence on those paths). Until step 2 the tool decided
    # R3-1 from the converged tracker states (every reached predecessor ends with a proven frame) to stay monotone (a
    # first version replaced the provenance by the merge and oscillated in a loop, 0x13FAF40); here the provenance is
    # only ever unioned, and the iteration cap below still fails loudly.
    e0 = _entry(ins); FOUT = {}; out = {}
    # reverse postorder from the entry: every block after the first has a computed predecessor when first visited, so
    # the "empty and not held" case of the Q6 call never sees an all-bottom input (no ghost UNEXPLAINED in a loop)
    order = [b for b in _rpo(starts, succ, e0)[0] if b in reach] + [b for b in starts if b in reach and b not in _rpo(starts, succ, e0)[1]]
    changed = True; rounds = 0
    while changed:
        changed = False; rounds += 1
        assert rounds <= 10 * len(order) + 10, f"frame_loss: no fixed point at {ins[e0].a:#x}"   # fail loudly, never hang
        for b in order:
            parts =[FOUT[p] for p in preds.get(b, []) if p in FOUT]            # a block not yet computed: bottom
            cur = frozenset().union(*[x[0] for x in parts]); held = frozenset().union(*[x[1] for x in parts])
            if b == e0: cur = cur | {UNEXPLAINED}
            if isf(IN[b]): cur, held = frozenset(), frozenset([IN[b].regs["ebp"]])
            elif len(held) >= 2: cur, held = cur | {("fmerge", ins[b].a)}, frozenset()   # R3-1, 5a-2
            for ev in prog[b]:
                if ev[0] == "restore": out.setdefault(ev[1], (ev[2], set()))[1].update(cur)
                elif ev[0] == "add": cur, held = cur | ev[1], frozenset()
                elif ev[0] == "addU":
                    if held or not cur: cur = cur | {UNEXPLAINED}
                    held = frozenset()
                else: cur, held = ev[1], (frozenset([ev[2]]) if not ev[1] else frozenset())   # "set": empty = proof
            if FOUT.get(b) != (cur, held): FOUT[b] = (cur, held); changed = True
    return out, sorted(every)


# ---- S3.9 detail-list order (amendment 13, ruling 2026-11-15 on the step 3c paper, Q5) ---------------------------------
# Every detail list is sorted by its address field, numeric ascending, then by the remaining fields in the exact order
# listed in S3.9; numeric addresses compare numerically, codes and text lexically, null before any concrete value;
# serialized JSON text is not compared. Drafting note n11 (the assistant's reading): (1) the address field is the
# record's instruction address (address / normal_end_address / instruction_address) and target_entry for
# unavailable_callees; position_merges is a list of addresses; (2) unclassified_transfers: the order of the
# classification ruling (Rev1.37_reviewer_prefixed_ret_rulings_20261113.txt Q2: instruction_address, instruction_bytes,
# decoder_instruction_id, decoder_groups, rendered_mnemonic; decoder_instruction_name as the sixth field, follow-up
# ruling Q7), then decoder_provider; (3) a field a record does not carry compares as null; false sorts before true.
# external_entrypoints: amendment 14 (ruling 2026-11-15 on the step 5b paper, Q2), see EE_FIELDS / ee_sorted below.
S39_FIELDS = {
    "unresolved_transfers": ("address", "transfer_kind", "target_address", "transfer_role", "target_not_function_entry",
                             "target_outside_function_body"),
    "exact_non_entry_ends": ("address", "normal_end_kind"),
    "fallthrough_gaps": ("address", "fallthrough_address", "next_body_instruction", "instruction_kind"),
    "path_ends": ("address", "architectural_fallthrough_address", "missing_fallthrough_kind"),
    "unclassified_transfers": ("instruction_address", "instruction_bytes", "decoder_instruction_id", "decoder_groups",
                               "rendered_mnemonic", "decoder_instruction_name", "decoder_provider"),
    "unavailable_callees": ("target_entry", "target_kind", "transfer_role", "target_summary_reason"),
    "normal_end_position_causes": ("normal_end_address", "normal_end_kind", "position_state", "root_cause",
                                   "origin_address_or_null"),
    "unequal_cleanup_ends": ("address", "normal_end_kind", "cleanup"),
    "no_normal_return_end_details": ("address", "end_kind", "target_entry_or_null", "trap_form_or_null"),
}


def _s39_value(v):
    """One field's sort key: null first, then booleans (false before true), numbers numerically, text lexically; a list
    (decoder_groups) element by element."""
    if v is None: return (0,)
    if isinstance(v, bool): return (1, int(v))
    if isinstance(v, int): return (2, v)
    if isinstance(v, str): return (3, v)
    if isinstance(v, (list, tuple)): return (4, tuple(_s39_value(x) for x in v))
    raise TypeError(f"S3.9 order: no rule for a field value of type {type(v).__name__}")


def s39_sorted(name, recs):
    """The records of the detail list `name` in the S3.9 order (amendment 13); position_merges: addresses ascending."""
    if name == "position_merges": return sorted(recs)
    fields = S39_FIELDS[name]
    extra = {k for r in recs for k in r} - set(fields)
    if extra: raise ValueError(f"S3.9 order: {name} records carry fields outside S3.9: {sorted(extra)}")
    return sorted(recs, key=lambda r: tuple(_s39_value(r.get(k)) for k in fields))


# amendment 14 (ruling 2026-11-15 on the step 5b paper, Q2): the contractual fields of an external_entrypoints record
# per kind, in canonical order. Drafting note n12 (the assistant's reading): records of both kinds in one list are
# ordered together by address, then entry_kind, then the further contractual fields of the record's own kind; the
# diagnostic fields (the tool's source_address on a catch record; the verifier's owning_funcinfo_address,
# parse_status) take no part in the order.
EE_FIELDS = {"CATCH_CONTINUATION": ("address", "entry_kind", "handler_address")}
EE_DIRECT_FIELDS = ("address", "entry_kind", "source_address", "source_function", "source_body_status",
                    "source_location_context")


def ee_sorted(recs):
    """external_entrypoints records in the S3.9 order of amendment 14."""
    return sorted(recs, key=lambda r: tuple(_s39_value(r.get(k))
                                            for k in EE_FIELDS.get(r["entry_kind"], EE_DIRECT_FIELDS)))


# ---- canonical export (Summaries.export) --------------------------------------------------------------------------------
STATUS_WORD = {True: "MAY_RETURN", False: "PROVEN_NO_NORMAL_RETURN", None: "UNKNOWN"}     # S3.8 status vocabulary
EXPORT_DETAIL_KEYS = ("unresolved_transfers", "exact_non_entry_ends", "fallthrough_gaps", "path_ends", "unclassified_transfers",
                      "unavailable_callees", "normal_end_position_causes", "unequal_cleanup_ends", "position_merges",
                      "no_normal_return_end_details", "no_normal_return_basis", "missing_entry", "external_entrypoints")
EXPORT_ADDRESS_FIELDS = {"address", "target_address", "normal_end_address", "origin_address_or_null", "fallthrough_address",
                         "next_body_instruction", "architectural_fallthrough_address", "target_entry", "target_entry_or_null",
                         "declared_entry", "instruction_address", "source_address", "handler_address", "owning_funcinfo_address",
                         "source_function"}   # a function entry address (S3.9 header rule; added with amendment 14)


def _hex_detail(v, key=None):
    """S3.9: addresses as integers in the result, as hex text in an export (position_merges: a list of addresses;
    body_ranges: address pairs)."""
    if isinstance(v, dict): return {k: _hex_detail(x, k) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        if key == "position_merges": return [f"{x:#x}" for x in v]
        if key == "body_ranges": return [[f"{a:#x}", f"{b:#x}"] for a, b in v]
        return [_hex_detail(x, key) for x in v]
    return f"{v:#x}" if key in EXPORT_ADDRESS_FIELDS and isinstance(v, int) and not isinstance(v, bool) else v


# ---- callee summaries -------------------------------------------------------------------------------------------------
FAIL = {"pres": {r: False for r in SAVED}, "cleanup": None, "returns": None, "reason": None}


def reached(ins, no_return=lambda t: False):
    """Indices of the instructions reached from the function entry through the intraprocedural control-flow graph
    (the block graph of the dataflow; a path is cut only after a call for which no_return holds)."""
    starts, succ, preds, bend = blocks(ins, no_return)
    if not starts: return []
    return [k for b in sorted(_rpo(starts, succ, _entry(ins))[1]) for k in range(b, bend[b] + 1)]


def dependencies(ins, entries, no_return=lambda t: False):
    """Summary-dependency edges of one function (reviewer's text, 2026-11-13): the targets of the direct calls and
    direct tail jumps (jmp to a function entry outside the body) that are reached from the function entry and that are
    recognized function entries. Transfers in unreachable blocks give no edge. A body without an instruction at the
    declared entry reaches nothing and gives no edge (step 3 text S3.1, S3.3: the base result
    MISSING_DECLARED_ENTRY_INSTRUCTION is tested before cycle membership)."""
    if not getattr(ins, "entry_decoded", True): return set()
    own = {i.a for i in ins}
    out = set()
    for k in reached(ins, no_return):
        i = ins[k]
        if i.target is not None and i.target in entries and (i.xc == "DIRECT_CALL" or (i.xc == "DIRECT_JUMP" and i.target not in own)):
            out.add(i.target)
    return out


# primary reasons of a return summary without a proof (reviewer's final taxonomy, 2026-11-13)
CYCLE = "SUMMARY_CYCLE"                                 # the function is a member of a summary-dependency cycle
UNAVAILABLE = "CALLEE_SUMMARY_UNAVAILABLE"              # direct call / tail jump to a recognized entry, summary unusable
UNRESOLVED_DIRECT = "UNRESOLVED_DIRECT_TRANSFER"        # direct call to an address that is no function entry
UNRESOLVED_TERMINAL = "UNRESOLVED_TERMINAL_TRANSFER"    # tail jump to a non-entry address; indirect terminal jump
INDIRECT_CALL = "INDIRECT_CALL_UNRESOLVED"              # indirect call (no callee identity)
UNKNOWN_ESP = "UNKNOWN_ESP_AT_NORMAL_RETURN"            # position at a normal end unknown or bounded for another cause
UNEQUAL = "UNEQUAL_RETURN_CLEANUP"                      # proven normal ends with different cleanup
MERGE = "DISAGREEING_STACK_POSITION_MERGE"              # a join of differing known positions made the position unknown
GENERIC = "NORMAL_RETURN_SUMMARY_UNPROVEN"              # two or more distinct contributing reasons
EXTERNAL_ENTRY = "EXTERNAL_NON_ENTRY_ENTRYPOINT"        # entered from outside at an instruction that is not the entry
GAP = "UNRESOLVED_FALLTHROUGH_GAP"                      # a reached fall-through whose address is no body instruction
UNCLASSIFIED = "UNCLASSIFIED_CONTROL_TRANSFER"          # a reached control transfer outside the closed mapping
# step 3 text (approved 2026-11-13), S3.3 immediate base results and the causes that were free text before
NO_INSTRUCTIONS = "NO_INSTRUCTIONS"                     # the body holds no decoded instruction
MISSING_ENTRY = "MISSING_DECLARED_ENTRY_INSTRUCTION"    # instructions, but none begins at the declared entry
NOT_CONVERGED = "ANALYSIS_NOT_CONVERGED"                # the tracker reaches no fixed point
EXACT = "EXACT_NON_ENTRY_POSITION_AT_NORMAL_END"        # a ret / tail jump at an exact position that is not the entry's
PATH_END = "UNRESOLVED_PATH_END"                        # a reached fall-through with no decoded instruction, no gap
NO_RETURN_PATH = "NO_NORMAL_RETURN_PATH"                # no cause and no normal-end candidate reached (S3.6 rule 4)
# S3.7: causes under which all four preservation summaries are NO_PASS (UNRESOLVED_DIRECT_TRANSFER only by S3.4 d)
NO_PRESERVATION = frozenset((UNRESOLVED_TERMINAL, PATH_END, GAP, UNCLASSIFIED, EXACT))


def _segments(body):
    """Disjoint address segments (start, end, owners) of all function bodies; owners = the entries whose body holds
    the segment (more than one where bodies overlap)."""
    ev = []
    for f, rs in body.items():
        for s, e in rs: ev.append((s, 1, f)); ev.append((e + 1, 0, f))
    ev.sort()
    segs, act, prev = [], collections.Counter(), None
    for pos, add, f in ev:
        if prev is not None and pos > prev and act: segs.append((prev, pos - 1, tuple(sorted(act))))
        if add: act[f] += 1
        else:
            act[f] -= 1
            if not act[f]: del act[f]
        prev = pos
    return segs


def _owners(body):
    segs = _segments(body); st = [s[0] for s in segs]

    def owners(a):
        k = bisect.bisect_right(st, a) - 1
        return segs[k][2] if k >= 0 and a <= segs[k][1] else ()
    return owners


def _direct_transfer(i):
    """Direct call, or direct jump in the reviewer's sense (Q2, 2026-11-13): unconditional and conditional relative
    branches with an explicit target, including loop, loope, loopne and jecxz."""
    return i.target is not None and i.xc in DIRECT_CLASSES


def add_relocations(ctx, path):
    """Puts ctx["rel"] ({site: stored value} of the HIGHLOW base relocations) and ctx["data"] (the non-executable
    sections) from the PE file at `path` into ctx, so that Summaries evaluates the parsed catch continuations."""
    import pefile
    pe = pefile.PE(path, fast_load=True); B = pe.OPTIONAL_HEADER.ImageBase
    assert B == ctx["B"], "image base differs from the context"
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    img = ctx["img"]
    ctx["rel"] = {B + e.rva: int.from_bytes(img[e.rva:e.rva + 4], "little")
                  for blk in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) for e in blk.entries if e.type == 3}
    ctx["data"] = [(B + s.VirtualAddress, B + s.VirtualAddress + s.Misc_VirtualSize) for s in pe.sections
                   if not s.Characteristics & 0x20000000]
    return ctx


OOB_SCHEMAS = ("r137-oob-starts-1",)
OOB_PROVENANCE = ("target_sha256", "function_list_sha256", "ghidra_release", "processor_language",
                  "compiler_specification", "exporter_sha256", "schema_version")


def function_list_sha256(body):
    """The hash the out-of-body-start export carries, recomputed from the tool's own function list: the lines
    `<entry>:<lo>-<hi>,<lo>-<hi>...` (0x-hex, ranges ascending, inclusive ends), ascending by entry, joined by \\n."""
    import hashlib
    return hashlib.sha256("\n".join(f"{e:#x}:" + ",".join(f"{lo:#x}-{hi:#x}" for lo, hi in sorted(r))
                                    for e, r in sorted(body.items())).encode()).hexdigest()


def add_oob_starts(ctx, path, target_sha256):
    """Puts ctx["oob"] (the start addresses of the instructions Ghidra decoded outside every recognized function
    body) into ctx, so that `external_entrypoints` evaluates out-of-body sources (reviewer's decision 2026-11-13,
    option A). The list is a neutral boundary input: only the addresses are taken. Fail closed: a missing, malformed
    or mismatched export, unsorted or duplicate starts, or a start inside a body of the function list stops the run
    (never "no external entrypoints found")."""
    import json
    try: x = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError) as e: raise SystemExit(f"[STOP] out-of-body start export unreadable: {e}")
    bad = [k for k in OOB_PROVENANCE if not isinstance(x.get(k), str) or not x[k]]
    starts = x.get("instruction_start")
    if bad or not isinstance(starts, list) or not isinstance(x.get("instruction_start_count"), int) \
            or any(type(a) is not int for a in starts):
        raise SystemExit(f"[STOP] out-of-body start export malformed (fields {bad or 'instruction_start / count'})")
    if x["schema_version"] not in OOB_SCHEMAS: raise SystemExit(f"[STOP] out-of-body start export schema {x['schema_version']}")
    if x["target_sha256"] != target_sha256: raise SystemExit("[STOP] out-of-body start export is of another target")
    if x["function_list_sha256"] != function_list_sha256(ctx["body"]):
        raise SystemExit("[STOP] out-of-body start export is of another function list")
    if x["instruction_start_count"] != len(starts): raise SystemExit("[STOP] out-of-body start export: count differs")
    if any(a >= b for a, b in zip(starts, starts[1:])): raise SystemExit("[STOP] out-of-body start export: unsorted or duplicate starts")
    owners = _owners(ctx["body"])
    if any(owners(a) for a in starts): raise SystemExit("[STOP] out-of-body start export: a start lies inside a function body")
    ctx["oob"] = starts
    ctx["oob_meta"] = {k: x[k] for k in OOB_PROVENANCE + ("instruction_start_count",)}
    ctx["oob_meta"]["content_sha256"] = x.get("content_sha256")
    return ctx


def transfer_kind(i):
    """The five kinds of the inbound direct-control index for a direct transfer instruction: its canonical class."""
    assert i.xc in DIRECT_CLASSES, (hex(i.a), i.xc)
    return i.xc


def catch_continuations(ctx, entries=()):
    """Parsed C++ catch continuations (reviewer's ruling M1.3, 2026-11-13). Needs ctx["rel"] ({relocation site: stored
    value}) and ctx["data"] ([(start, end)] of the non-executable sections). Structure only: FuncInfo record (magic
    0x19930520..22) -> try-block map -> handler array -> handler address; from the handler address the code is followed
    (direct jumps to a function entry are not followed, calls are stepped over) and every `mov eax, imm32` with a
    relocation on the immediate that is directly followed by `ret` gives one continuation address.
    Returns ({continuation address: [(handler address, address of the mov)]}, counts)."""
    img, B, rel = ctx["img"], ctx["B"], ctx["rel"]
    u = lambda va: int.from_bytes(img[va - B:va - B + 4], "little") if 0 <= va - B <= len(img) - 4 else None
    handlers = set(); nfi = 0
    for lo, hi in ctx["data"]:
        for p in range((lo + 3) & ~3, hi - 20, 4):
            if u(p) not in (0x19930520, 0x19930521, 0x19930522): continue
            mx, pu, nt, pt = u(p + 4), u(p + 8), u(p + 12), u(p + 16)
            if None in (mx, pu, nt, pt) or mx > 100000 or nt > 10000: continue
            if (mx and (p + 8) not in rel) or (nt and (p + 16) not in rel) or (not mx and pu) or (not nt and pt): continue
            nfi += 1
            for k in range(nt):
                e = pt + 20 * k; nc, ph = u(e + 12), u(e + 16)
                if nc is None or nc > 1000 or (e + 16) not in rel: continue
                for j in range(nc):
                    if (ph + 16 * j + 12) in rel: handlers.add(u(ph + 16 * j + 12))
    out = collections.defaultdict(list); none = 0; cut = 0
    for h in sorted(handlers):
        seen, work, found = set(), [h], False
        while work:
            a = work.pop()
            if a in seen or not (0 <= a - B < len(img)): continue
            if len(seen) >= 4000: cut += 1; break
            seen.add(a)
            d = next(_MD.disasm(bytes(img[a - B:a - B + 16]), a, 1), None)
            if d is None: continue
            i = Ins(d); nxt = a + i.size
            if is_near_return(i) or is_trap(i) or is_unclassified(i): continue
            if i.mn == "mov" and i.size == 5 and img[a - B] == 0xB8 and (a + 1) in rel:
                n = next(_MD.disasm(bytes(img[nxt - B:nxt - B + 16]), nxt, 1), None)
                if n is not None and is_near_return(Ins(n)): out[rel[a + 1]].append((h, a)); found = True
            if is_jump(i):
                if i.target is not None and (i.target not in entries or i.target == h): work.append(i.target)
                continue
            if is_cond_direct(i) and i.target is not None and (i.target not in entries or i.target == h):
                work.append(i.target)
            work.append(nxt)
        none += not found
    return dict(out), {"funcinfo_records": nfi, "catch_handlers": len(handlers), "handlers_without_continuation": none,
                       "handlers_cut_at_4000_instructions": cut, "continuation_addresses": len(out)}


def external_entrypoints(ctx, entries, with_oob=False):
    """Reviewer's rulings M1.2 / M1.3 and the scope rulings of 2026-11-13 (the target need not be reachable from the
    declared entry; a target at a declared entry or outside every body gives no rule), *External non-entry
    entrypoint*: {function: [records]} for every
    function with an address in its body, other than its declared entry, that is (a) the target of a direct call or
    direct jump whose instruction lies in another function's body and not in this body, or (b) a parsed catch
    continuation (only when ctx carries "rel" and "data": see catch_continuations). Every decoded instruction of every
    body counts as a source, reached or not; the target counts whether or not it is reached from the entry and whether
    or not it is a decoded instruction start. Bare stored or pushed addresses are not looked at (known limit).
    (Reviewer's ruling and decision of 2026-11-13) The source may also be a decoded instruction outside every
    recognized function body: when ctx carries "oob" (see add_oob_starts) every exported start is decoded here and
    counts as a source when this decoder finds a direct call or direct jump. Every record carries
    `source_body_status` (IN_ANOTHER_FUNCTION_BODY / OUTSIDE_ANY_FUNCTION_BODY) and `source_location_context`
    (OTHER_FUNCTION_BODY / BETWEEN_TARGET_FUNCTION_BODY_RANGES / OTHER_OUT_OF_BODY).
    Second value: the catch-parse counts, or None when the relocations were not supplied. With `with_oob` a third
    value: the out-of-body source counts, or None when the start list was not supplied (not evaluated)."""
    entries = set(entries) & set(ctx["body"]); owners = _owners({f: ctx["body"][f] for f in entries})
    out = collections.defaultdict(list)
    for g in sorted(entries):
        for i in decode(ctx, g):
            if not _direct_transfer(i): continue
            t = i.target; tos = owners(t)
            if not tos or tos == (t,): continue
            src = owners(i.a)
            kind = transfer_kind(i)
            for f in tos:
                if f != t and f not in src:
                    out[f].append({"entry_kind": kind, "address": t, "source_address": i.a, "source_function": g,
                                   "source_body_status": "IN_ANOTHER_FUNCTION_BODY",
                                   "source_location_context": "OTHER_FUNCTION_BODY"})
    oob = None
    if "oob" in ctx:
        img, B = ctx["img"], ctx["B"]; oob = collections.Counter(out_of_body_starts=len(ctx["oob"]))
        for a in ctx["oob"]:
            d = next(_MD.disasm(bytes(img[a - B:a - B + 16]), a, 1), None) if 0 <= a - B < len(img) else None
            if d is None: raise SystemExit(f"[STOP] out-of-body start {a:#x} does not decode here (decode disagreement)")
            i = Ins(d)
            if not _direct_transfer(i): continue
            oob["direct_transfers"] += 1
            t = i.target; tos = owners(t)
            if not tos: oob["target_outside_every_body"] += 1; continue
            if tos == (t,): oob["target_at_declared_entry"] += 1; continue
            for f in tos:
                if f == t: continue
                r = ctx["body"][f]
                where = "BETWEEN_TARGET_FUNCTION_BODY_RANGES" if min(x[0] for x in r) < i.a < max(x[1] for x in r) \
                    else "OTHER_OUT_OF_BODY"
                out[f].append({"entry_kind": transfer_kind(i), "address": t, "source_address": i.a, "source_function": None,
                               "source_body_status": "OUTSIDE_ANY_FUNCTION_BODY", "source_location_context": where})
                oob["into_nonentry_body"] += 1; oob["context_" + where] += 1
        oob = dict(oob)
    counts = None
    if "rel" in ctx:
        cc, counts = catch_continuations(ctx, entries)
        # R4 known-limit measurement (reviewer's ruling 2026-11-13): where the continuation addresses lie. Only a
        # continuation inside a body at a non-entry address gives the reason; no owner is attributed to the others.
        loc = collections.Counter()
        for t in sorted(cc):
            inside = [f for f in owners(t) if f != t]
            loc["into_nonentry_body" if inside else "at_function_entry" if t in entries else "outside_any_body"] += 1
            for f in inside:
                # amendment 14 (ruling 2026-11-15 on the step 5b paper, Q2): contractual address, entry_kind,
                # handler_address (formerly `handler`); source_address stays as a diagnostic field (drafting note n12)
                out[f] += [{"entry_kind": "CATCH_CONTINUATION", "address": t, "source_address": a, "handler_address": h}
                           for h, a in cc[t]]
        counts.update(catch_continuations_total=len(cc), catch_continuations_into_nonentry_body=loc["into_nonentry_body"],
                      catch_continuations_at_function_entry=loc["at_function_entry"],
                      catch_continuations_outside_any_body=loc["outside_any_body"])
    res = {f: ee_sorted(v) for f, v in out.items()}
    if oob is not None: oob["functions_with_an_out_of_body_source"] = sum(
        1 for v in res.values() if any(r.get("source_body_status") == "OUTSIDE_ANY_FUNCTION_BODY" for r in v))
    return (res, counts, oob) if with_oob else (res, counts)


class Summaries:
    """Callee summaries for every function, bottom-up over the summary-dependency graph (reached direct calls and
    tail jumps to function entries). Reviewer's rulings 2026-11-13: every member of a summary-dependency cycle
    (strongly connected component with more than one member, or a function with an edge to itself) gets no return and
    no preservation proof, reason SUMMARY_CYCLE, `returns` unknown (never "never returns"). Two-stage reachability:
    round 1 uses the ordinary control-flow graph with every direct-call fall-through; after a direct callee is proven
    to have no normal return (`returns` False) the fall-through of its calls is removed and reachability, edges,
    cycle members and summaries are recomputed until the proven set stops changing (`nr`, `rounds`). Nothing else
    prunes. A summary: pres {reg: bool}, cleanup int|None (net bytes removed besides the return address), returns
    (three-valued normal-return status: True = MAY_RETURN, at least one reached normal end is a `ret` at the exact
    entry position or a tail jump there to a function with status MAY_RETURN -- a possible normal return, not a
    passing return summary; False = PROVEN_NO_NORMAL_RETURN,
    no path reaches a `ret` or a tail jump to a function that may return; None = UNKNOWN), reason (primary reason
    why the return summary is not proven, else None). Detail, each only when not empty: `contributing_reasons`
    (every reason of an unproven normal end; the primary reason is the only one, or NORMAL_RETURN_SUMMARY_UNPROVEN
    for several), `unavailable_callees` ({target_kind, target_entry, target_summary_reason} of the recognized
    entries whose unusable summary an unproven end depends on), `position_merges` (join-block entry addresses where
    differing known positions met: DISAGREEING_STACK_POSITION_MERGE), `unresolved_transfers` ({transfer_kind, address,
    target_address, target_not_function_entry} of the direct transfers to a non-entry and the indirect calls and
    jumps an unproven end depends on), `external_entrypoints` ({entry_kind DIRECT_CALL / DIRECT_JUMP /
    CONDITIONAL_DIRECT_JUMP / LOOP_FAMILY_DIRECT_JUMP / JECXZ_DIRECT_JUMP / CATCH_CONTINUATION, address,
    source_address, source_function (None outside every body) or handler, source_body_status,
    source_location_context, target_not_instruction_start} with primary reason EXTERNAL_NON_ENTRY_ENTRYPOINT: see `_external`),
    `fallthrough_gaps` ({address, fallthrough_address, next_body_instruction, instruction_kind} of the reached
    instructions that fall through into a body-range gap: UNRESOLVED_FALLTHROUGH_GAP), `unclassified_transfers`
    (the flow_token detail records of the reached control transfers outside the closed mapping:
    UNCLASSIFIED_CONTROL_TRANSFER; return and preservation summaries no pass, never a proof of non-return).
    Preservation causes per register are not named here (loss records)."""

    def __init__(self, ctx, entries, progress=None, incremental=True):
        self.ctx, self.entries, self.s = ctx, set(entries), {}
        self.nr = set(); self.rounds = 0; self.graph = {}; self.cycle = set()
        self.restores = {}                                 # review records of the EBP-based restores (not exported)
        # External non-entry entrypoints (M1.2 / M1.3): a fact of the image and the bodies, the same in every round.
        # `catch_counts` is None when the caller supplied no relocations (catch continuations not evaluated);
        # `oob_counts` is None when the caller supplied no out-of-body start list (those sources not evaluated).
        self.external, self.catch_counts, self.oob_counts = external_entrypoints(ctx, self.entries, with_oob=True)
        calls = {}; prev_nr = set()                        # every direct call target in the body (to find stale edges)
        while True:
            self.rounds += 1
            new_nr = self.nr - prev_nr; prev_nr = set(self.nr)
            g = self.graph; stale = set()
            for n, f in enumerate(sorted(self.entries)):
                if self.rounds > 1 and incremental and not (calls[f] & new_nr): continue
                ins = decode(ctx, f)
                if self.rounds == 1: calls[f] = {i.target for i in ins if i.xc == "DIRECT_CALL"}
                d = sorted(dependencies(ins, self.entries, self.nr.__contains__))
                if g.get(f) != d: g[f] = d; stale.add(f)
                if progress and self.rounds == 1 and n % 10000 == 0: progress(f"call graph {n}/{len(self.entries)}")
            comps = self._sccs(g)                          # callees first
            cycle = set()
            for comp in comps:
                if len(comp) > 1 or comp[0] in g[comp[0]]: cycle.update(comp)
            stale |= cycle ^ self.cycle
            old, self.s, self.cycle = self.s, {}, cycle
            changed = set()                                # summaries that differ from the previous round's
            for comp in comps:
                for c in comp:
                    if c in cycle: self.s[c] = self._external(c, dict(FAIL, reason=CYCLE))
                    elif incremental and c in old and c not in stale and not (changed & set(g[c])): self.s[c] = old[c]
                    else: self.s[c] = self._external(c, self._summarize(c, decode(ctx, c)))
                    if old.get(c) != self.s[c]: changed.add(c)
                if progress and len(self.s) % 10000 < len(comp): progress(f"round {self.rounds} summaries {len(self.s)}/{len(g)}")
            nr = {f for f, s in self.s.items() if s["returns"] is False}
            assert nr >= self.nr, "a proven no-normal-return result was lost in a later round"
            if nr == self.nr: break
            self.nr = nr

    def get(self, f): return self.s.get(f)

    def export(self, f):
        """The canonical export of one function's callee summary (ruling order step 5 of the step 3c ruling; ruling Q4 of
        2026-11-13 on the control-transfer fixture step 1: the tool's exports emit the canonical control-transfer class
        and the three status words themselves, so no checker converts the tool's values). The same record shape as
        r137_verify.export_function: per instruction of the decoded body its canonical class (S3.10 / S3.11, Ins.xc)
        and its instruction-level successors from the tool's own block graph under summary reachability (kinds of the
        ruling Q9 on step 2: FALL_THROUGH, DIRECT_BRANCH_TARGET, CONDITIONAL_TAKEN, CONDITIONAL_FALLTHROUGH,
        DIRECT_CALL_FALLTHROUGH, INDIRECT_CALL_FALLTHROUGH, or one TERMINAL edge without a successor); ret count, body
        and entry-reachable instruction counts and addresses; S3.2: return_summary PASS / NO_PASS with cleanup, the
        four preservation summaries PASS / NO_PASS, normal_return_status MAY_RETURN / PROVEN_NO_NORMAL_RETURN / UNKNOWN,
        primary_reason, contributing_reasons ([] when none); every S3.9 detail list present only when not empty, in the
        S3.9 order, addresses as hex text (S3.9: integers in the result, hex text in an export). No True / False / None
        stands for a status or a summary result. The internal `returns` value is not exported."""
        s = self.s[f]; nr = self.nr.__contains__
        ins = decode(self.ctx, f)
        live = reached(ins, nr) if ins.entry_decoded and ins else []
        edges = {}
        if ins:
            starts, succ, _, bend = blocks(ins, nr)
            for b in starts:
                for k in range(b, bend[b] + 1):
                    i = ins[k]; ss = [ins[x].a for x in (succ[b] if k == bend[b] else [k + 1])]
                    if not ss: edges[k] = [(None, "TERMINAL")]; continue
                    out = []
                    for n, a in enumerate(ss):
                        if i.xc == "DIRECT_JUMP": kind = "DIRECT_BRANCH_TARGET"
                        elif i.xc in COND_CLASSES:
                            kind = "CONDITIONAL_TAKEN" if a == i.target and (n == 0 or ss[0] != a) else "CONDITIONAL_FALLTHROUGH"
                        elif i.xc == "DIRECT_CALL": kind = "DIRECT_CALL_FALLTHROUGH"
                        elif i.xc == "NEAR_INDIRECT_CALL": kind = "INDIRECT_CALL_FALLTHROUGH"
                        else: kind = "FALL_THROUGH"
                        out.append((a, kind))
                    edges[k] = out
        hx = lambda v: None if v is None else f"{v:#x}"
        rec = {"function": hx(f),
               "instructions": [{"address": hx(i.a), "bytes": bytes(self.ctx["img"][i.a - self.ctx["B"]:i.a - self.ctx["B"] + i.size]).hex(),
                                 "canonical_control_transfer_classification": i.xc, "rendered_mnemonic": i.text,
                                 "successors": [{"successor_instruction_address": hx(a), "successor_kind": kd}
                                                for a, kd in edges.get(k, [(None, "TERMINAL")])]}
                                for k, i in enumerate(ins)],
               "ret_count": sum(1 for i in ins if i.xc in RET_CLASSES), "instructions_in_body": len(ins),
               "entry_reachable_instruction_count": len(live), "entry_reachable_instructions": [hx(ins[k].a) for k in live],
               "return_summary": "NO_PASS" if s["cleanup"] is None else "PASS", "cleanup": s["cleanup"],
               "preservation": {r: "PASS" if s["pres"][r] else "NO_PASS" for r in SAVED},
               "normal_return_status": STATUS_WORD[s["returns"]], "primary_reason": s.get("reason"),
               "contributing_reasons": list(s.get("contributing_reasons") or [])}
        for k in EXPORT_DETAIL_KEYS:
            v = s.get(k)
            if not v: continue
            if k in S39_FIELDS or k == "position_merges": v = s39_sorted(k, list(v))
            rec[k] = _hex_detail(v, k)
        return rec

    def _external(self, f, s):
        """Reviewer's ruling M1.2: a function with an external non-entry entrypoint has an alternate path the
        summary does not model from the declared entry. Return summary and the four preservation summaries NO_PASS,
        primary reason EXTERNAL_NON_ENTRY_ENTRYPOINT. The normal-return status stays the one computed from the entry
        (`s["returns"]`): the condition proves nothing about returning and prunes no caller. The reasons the entry
        analysis had, if any, are kept in `contributing_reasons` next to this one."""
        ext = self.external.get(f)
        if not ext: return s
        own = {i.a for i in decode(self.ctx, f)}
        recs = [dict(r, target_not_instruction_start=True) if r["address"] not in own else r for r in ext]
        # Step 3 text S3.6 rule 1: the contributing reasons are the entry-rooted analysis's own: the code itself for
        # an immediate base result or a lone cause, the members of C for several causes (never the generic word,
        # never this reason itself), none when the entry-rooted analysis has no reason.
        under = sorted(s.get("contributing_reasons") or ([s["reason"]] if s["reason"] else []))
        out = dict(s, pres={r: False for r in SAVED}, cleanup=None, reason=EXTERNAL_ENTRY, external_entrypoints=recs)
        out.pop("contributing_reasons", None)
        if under: out["contributing_reasons"] = under
        return out

    @staticmethod
    def _sccs(g):
        index, low, onstack, stack, out, n = {}, {}, set(), [], [], 0
        for root in sorted(g):
            if root in index: continue
            index[root] = low[root] = n; n += 1; stack.append(root); onstack.add(root)
            call = [(root, iter(g[root]))]
            while call:
                v, it = call[-1]
                for w in it:
                    if w not in index:
                        index[w] = low[w] = n; n += 1; stack.append(w); onstack.add(w); call.append((w, iter(g[w]))); break
                    elif w in onstack: low[v] = min(low[v], index[w])
                else:
                    call.pop()
                    if call: low[call[-1][0]] = min(low[call[-1][0]], low[v])
                    if low[v] == index[v]:
                        comp = []
                        while True:
                            w = stack.pop(); onstack.discard(w); comp.append(w)
                            if w == v: break
                        out.append(sorted(comp))
        return out

    def _summarize(self, f, ins):
        """The callee summary of one function that is no cycle member, by the approved step 3 text (S3.3 - S3.10):
        the immediate base results; then every entry-reached block end is examined and no cause ends the
        examination; the causes are collected with their detail records; primary / contributing reason, return
        summary, preservation and normal-return status follow from the collected set."""
        if not ins: return dict(FAIL, reason=NO_INSTRUCTIONS)                               # S3.3 (1)
        if not getattr(ins, "entry_decoded", True):                                        # S3.3 (2)
            return dict(FAIL, reason=MISSING_ENTRY, missing_entry={
                "declared_entry": f, "body_ranges": [[lo, hi] for lo, hi in sorted(self.ctx["body"].get(f, ()))],
                "missing_entry_instruction": True})
        own = {i.a for i in ins}; at = {i.a: i for i in ins}
        # Only the summaries on this function's dependency edges are used (all are final here: callees first, cycle
        # members up front); a transfer in an unreachable block is never asked about, so the result does not depend
        # on the order in which the functions are summarized.
        dep = set(self.graph[f])
        sof = lambda t: self.s.get(t) if t in dep else None
        nr = lambda t: (sof(t) or {}).get("returns") is False
        init = {r: ("in", r) for r in SAVED}
        try:
            IN, OUT, (starts, succ, preds, bend), E, reach = run(ins, "summary", sof, init, None, nr)
        except RuntimeError:
            return dict(FAIL, reason=NOT_CONVERGED)                                         # S3.3 (4)
        floss, restores = frame_loss(ins, IN, (starts, succ, preds, bend), E, reach, sof)
        sloss = saved_loss(ins, IN, (starts, succ, preds, bend), E, reach, sof)
        dbound = derived_bounded(ins, IN, (starts, succ, preds, bend), E, reach, sof)
        endroots = {}                               # review record: normal end -> root of its unknown position
        ranges = self.ctx["body"].get(f, ())
        why = set()                                 # C: the collected cause categories
        cond_out = False                            # UNRESOLVED_DIRECT_TRANSFER by S3.4 d (fails preservation)
        callees = {}; transfers = {}; merges = set(); gaps = {}; xfers = {}; exact = {}; pends = {}; poscauses = {}
        nonret = {}                                 # reached non-returning ends
        proven = []                                 # proven ends: (address, normal_end_kind, cleanup or None)
        candidates = 0                              # reached normal-end candidates
        pres = {r: True for r in SAVED}

        def callee(kind, role, t):
            why.add(UNAVAILABLE)
            callees[(kind, t)] = {"target_kind": kind, "transfer_role": role, "target_entry": t,
                                  "target_summary_reason": sof(t)["reason"]}

        def root_causes(root, seen, out, inherit=True):
            """S3.5: why the position of an unrelated root is unknown: the root's own cause and the causes of the
            roots the position was in when it was made (Epochs.prior). Appends (cause, origin address or None).
            `inherit` False: the root's own cause only (a call at which the frame proof was lost: what the position
            was before that call says nothing about ebp)."""
            if root in seen: return
            seen.add(root)
            tup = isinstance(root, tuple)
            # R1-2 (ruling 2026-11-14 on the step 3b readings): an unsupported assignment of ESP from a source independent
            # of the prior ESP replaces the prior ESP-position lineage (no inheritance); a transformation derived from the
            # prior ESP keeps it (inheritance below)
            absolute = tup and root[0] in ("esp", "pop") and root[1] in at and esp_assignment_absolute(at[root[1]])
            prior = sorted(E.prior.get(root, ()), key=repr) if (inherit and not absolute) else []
            # An EBP-based restore (leave, mov esp, ebp, lea esp, [ebp+d]) without a proven frame (ruling 2026-11-13
            # on the batch 3a-1t paper): when the loss of the frame proof carries inherited root causes, the unknown
            # position inherits those and the restore adds no category of its own; the question is why ebp is not
            # proven, not whether esp was already unknown. Without such a cause the restore is the origin of
            # UNKNOWN_ESP_AT_NORMAL_RETURN.
            # Rulings of 2026-11-14 on the 3a-1u paper: the restore inherits only the frame-proof provenance, never the
            # earlier ESP-position causes (Q3/Q4: a restore replaces ESP); a setup at a bounded position carries the
            # bounded-position cause with the aligning instruction as origin (Q5); with inherited causes AND
            # UNEXPLAINED the restore is in addition the origin of UNKNOWN_ESP_AT_NORMAL_RETURN (Q1, B2).
            if root in floss:
                prov = floss[root][1]
                inh = sorted((x for x in prov if x != UNEXPLAINED), key=lambda x: (x[0] != "setup", repr(x)))
                for kind, r in inh:
                    if kind == "bounded": out.append((UNKNOWN_ESP, r[1], "BOUNDED"))
                    elif kind == "fmerge": out.append((MERGE, r)); merges.add(r)          # R3-1: the join itself
                    else: root_causes(r, seen, out, kind in ("setup", "load"))
                if not inh or UNEXPLAINED in prov: out.append((UNKNOWN_ESP, root[1]))
                return
            # Saved-position restore (amendment 9, ruling 2026-11-14, Q1 A): `mov esp, r` from a non-EBP general
            # register without the token inherits the token-loss provenance (the call causes, a merge), never the
            # earlier ESP lineage or a bounded-alignment cause; with no recorded cause, or with a path that never held
            # the token or lost it without an approved cause, the restore is (also) its own origin.
            if tup and root[0] == "esp" and root[1] in sloss:
                _, lost, never = sloss[root[1]]
                rec = sorted((x for x in lost if x != UNEXPLAINED), key=repr)
                for kind, r in rec:
                    if kind == "fmerge": out.append((MERGE, r)); merges.add(r)
                    else: root_causes(r, seen, out, False)
                if not rec or never or UNEXPLAINED in lost: out.append((UNKNOWN_ESP, root[1]))
                return
            usable = tup and root[0] == "call" and at[root[1]].target in self.entries \
                and sof(at[root[1]].target)["cleanup"] is not None
            # A call with a usable cleanup adds no cause of its own when the position that came in was already
            # unknown: the earlier roots carry the causes. A join inherits them too, but a merge cause recorded from
            # differing known positions stays attached to the join (monotonic, Epochs.merged) beside them.
            if tup and root[0] == "merge":
                if root[1] in E.merged or not (prior or E.bounded_in.get(root)): out.append((MERGE, root[1])); merges.add(root[1])
                else:
                    # R2-1: one bounded tracked-known position with unknown incoming positions: the bounded-position
                    # cause and its alignment origin are retained beside the inherited unknown causes
                    for key in sorted(E.bounded_in.get(root, ()), key=repr): out.append((UNKNOWN_ESP, key[1], "BOUNDED"))
            elif prior and usable: pass
            elif tup and root[0] == "call":
                i = at[root[1]]; t = i.target
                if t is None:
                    out.append((INDIRECT_CALL, i.a))
                    transfers[i.a] = {"transfer_kind": "NEAR_INDIRECT_CALL", "address": i.a}
                elif t not in self.entries:
                    out.append((UNRESOLVED_DIRECT, i.a))
                    transfers[i.a] = {"transfer_kind": "DIRECT_CALL", "address": i.a, "target_address": t,
                                      "target_not_function_entry": True}
                elif not usable:
                    out.append((UNAVAILABLE, i.a)); callee("DIRECT_CALL", None, t)
                else: out.append((UNKNOWN_ESP, i.a))     # not reachable: a usable call makes no root at a known position
            else:
                out.append((UNKNOWN_ESP, root[1] if tup and len(root) == 2 and type(root[1]) is int else None))
                # 5a-3 (amendment 12): a derived unsupported write at a bounded position keeps the bounded-position
                # cause, origin the aligning instruction, position_state BOUNDED, beside its own origin above
                if inherit and not absolute and root in dbound: out.append((UNKNOWN_ESP, dbound[root][1], "BOUNDED"))
            for p in prior: root_causes(p, seen, out)

        def position(a, kind, pos):
            """The position causes of a normal-end candidate at a bounded or unknown position (S3.5), one detail
            record per candidate and root cause."""
            if pos is None: found, state = [(UNKNOWN_ESP, None)], "UNKNOWN"
            elif E.interval(*pos)[0] == "E":         # a bounded position: a child epoch of the entry epoch
                found, state = [(UNKNOWN_ESP, pos[0][1] if isinstance(pos[0], tuple) else None)], "BOUNDED"
            else:
                found = []; state = "UNKNOWN"; root_causes(E.interval(*pos)[0], set(), found)
                endroots[a] = E.interval(*pos)[0]
                # No fallback (ruling 2026-11-13): every unknown position has a root cause with an origin
                assert found, f"{f:#x}: the unknown position at {a:#x} has no root cause"
            for item in found:
                cause, origin = item[0], item[1]
                why.add(cause)
                poscauses[(a, cause, -1 if origin is None else origin)] = {
                    "normal_end_address": a, "normal_end_kind": kind,
                    "position_state": item[2] if len(item) > 2 else state, "root_cause": cause,
                    "origin_address_or_null": origin}

        for b in starts:
            if b not in reach: continue                     # not on any path from the entry: causes nothing
            e = bend[b]; i = ins[e]; c = xclass(i)
            pre = IN[b].copy(); m = Machine(ins, "summary", sof, E)
            for k in range(b, e): m.step(pre, ins[k])        # state before the block's last instruction
            pos = pre.pos
            at_entry = pos == ("E", 0)
            off_entry = pos is not None and pos[0] == "E" and pos[1] != 0      # exact, not the entry position
            falls = True                                     # the instruction architecturally falls through
            if c in ("NEAR_RET", "NEAR_RET_WITH_CLEANUP"):                                   # S3.4 a
                falls = False; candidates += 1
                if at_entry: proven.append((i.a, "RET", int(i.op, 0) if i.op else 0))
                elif off_entry: why.add(EXACT); exact[i.a] = {"address": i.a, "normal_end_kind": "RET"}
                else: position(i.a, "RET", pos)
                for r in SAVED:
                    if pre.regs.get(r) != ("in", r): pres[r] = False
            elif c == "DIRECT_JUMP":
                falls = False
                if i.target in own: pass                     # an ordinary jump inside the body
                elif i.target not in self.entries:                                           # S3.4 b
                    why.add(UNRESOLVED_TERMINAL)
                    transfers[i.a] = {"transfer_kind": c, "address": i.a, "target_address": i.target,
                                      "transfer_role": "TAIL_JUMP", "target_not_function_entry": True}
                else:
                    ts = sof(i.target)
                    if ts["returns"] is False:
                        nonret[i.a] = {"address": i.a, "end_kind": "DIRECT_TAIL_JUMP_TO_PROVEN_NONRETURN",
                                       "target_entry_or_null": i.target, "trap_form_or_null": None}
                    else:
                        candidates += 1
                        if off_entry: why.add(EXACT); exact[i.a] = {"address": i.a, "normal_end_kind": "TAIL_JUMP"}
                        elif not at_entry: position(i.a, "TAIL_JUMP", pos)
                        if ts["cleanup"] is None: callee("DIRECT_JUMP", "TAIL_JUMP", i.target)
                        # a proven end for the status also when the target's return summary does not pass
                        if at_entry and ts["returns"] is True: proven.append((i.a, "TAIL_JUMP", ts["cleanup"]))
                        for r in SAVED:
                            if pre.regs.get(r) != ("in", r) or not ts["pres"][r]: pres[r] = False
            elif c == "NEAR_INDIRECT_JUMP":                                                  # S3.4 c
                falls = False; why.add(UNRESOLVED_TERMINAL)
                transfers[i.a] = {"transfer_kind": c, "address": i.a}
            elif c == "UNCLASSIFIED_CONTROL_TRANSFER":                                       # S3.4 e
                # terminal: no fall-through, no inferred target; never a proof of non-return
                falls = False; why.add(UNCLASSIFIED); xfers[i.a] = dict(i.xfer, decoder_provider=DECODER_PROVIDER)
            elif c == "TRAP":                                                                # S3.4 f
                falls = False
                nonret[i.a] = {"address": i.a, "end_kind": "TRAP", "target_entry_or_null": None, "trap_form_or_null": i.mn}
            elif c == "DIRECT_CALL" and nr(i.target):                                        # S3.4 g
                falls = False
                nonret[i.a] = {"address": i.a, "end_kind": "DIRECT_CALL_TO_PROVEN_NONRETURN",
                               "target_entry_or_null": i.target, "trap_form_or_null": None}
            elif c in COND_CLASSES and i.target not in own:                                  # S3.4 d
                why.add(UNRESOLVED_DIRECT); cond_out = True
                transfers[i.a] = {"transfer_kind": c, "address": i.a, "target_address": i.target,
                                  "target_outside_function_body": True}
            ft = i.a + i.size
            if falls and not (e + 1 < len(ins) and ins[e + 1].a == ft):                      # S3.4 h
                if e + 1 < len(ins) and not _same_range(ranges, i.a, ins[e + 1].a):
                    # a later decoded instruction in another body range: the path ends unresolved at a gap
                    why.add(GAP)
                    gaps[i.a] = {"address": i.a, "fallthrough_address": ft, "next_body_instruction": ins[e + 1].a,
                                 "instruction_kind": c}
                else:
                    # B2B-2: undecoded bytes within one body range are no body-range gap
                    why.add(PATH_END); pends[i.a] = {"address": i.a, "architectural_fallthrough_address": ft}
                    if any(lo <= ft <= hi for lo, hi in ranges):
                        pends[i.a]["missing_fallthrough_kind"] = "UNDECODED_BYTES_WITHIN_BODY_RANGE"
        cleanups = sorted({p[2] for p in proven if p[2] is not None})
        if len(cleanups) > 1: why.add(UNEQUAL)
        # Review records (not part of the summary, never exported with it): every reached EBP-based restore with its
        # frame-proof state and frame-loss provenance, and the root of each normal end at an unknown position
        key = lambda r: {"leave": "LEAVE", "esp": "ESP_WRITE"}.get(r[0], r[0].upper()) if isinstance(r, tuple) else str(r)
        self.restores[f] = {
            "restores": [{"address": a, "form": form, "frame_proven": ok,
                          "frame_loss": None if ok else sorted(
                              "UNEXPLAINED" if x == UNEXPLAINED else f"FMERGE:JOIN@{x[1]:#x}" if x[0] == "fmerge"
                              else f"{x[0].upper()}:{key(x[1])}@{x[1][1]:#x}"
                              for x in floss[("leave" if form == "LEAVE" else "esp", a)][1])}
                         for a, form, ok in restores],
            "end_roots": {a: [key(r), r[1] if isinstance(r, tuple) and len(r) == 2 and type(r[1]) is int else None]
                          for a, r in sorted(endroots.items())}}
        if not why:
            if proven:                                                                       # S3.6 rule 3
                return {"pres": pres, "cleanup": cleanups[0], "returns": True, "reason": None}
            assert candidates == 0, f"{f:#x}: a normal-end candidate without a cause and without a proof"
            out = {"pres": {r: False for r in SAVED}, "cleanup": None, "returns": False,      # S3.6 rule 4
                   "reason": NO_RETURN_PATH,
                   "no_normal_return_basis": "ONLY_PROVEN_NONRETURNING_ENDS" if nonret else "NO_NORMAL_END_REACHED"}
            if nonret: out["no_normal_return_end_details"] = s39_sorted("no_normal_return_end_details", list(nonret.values()))
            return out                                                                       # (omitted when empty)
        if cond_out or why & NO_PRESERVATION: pres = {r: False for r in SAVED}               # S3.7
        # S3.8: MAY_RETURN with a proven end whatever C holds; no cause ever proves non-return
        out = {"pres": pres, "cleanup": None, "returns": True if proven else None,
               "reason": next(iter(why)) if len(why) == 1 else GENERIC}                      # S3.6 rules 5, 6
        if len(why) > 1: out["contributing_reasons"] = sorted(why)
        # S3.9 order of every detail list (amendment 13, Q5; s39_sorted). Before amendment 13 each list was sorted by
        # its dictionary key (normal_end_position_causes: end, cause, origin with null as -1)
        for name, recs in (("unresolved_transfers", transfers), ("exact_non_entry_ends", exact), ("fallthrough_gaps", gaps),
                           ("path_ends", pends), ("unclassified_transfers", xfers), ("unavailable_callees", callees),
                           ("normal_end_position_causes", poscauses)):
            if recs: out[name] = s39_sorted(name, list(recs.values()))
        if UNEQUAL in why:
            out["unequal_cleanup_ends"] = s39_sorted("unequal_cleanup_ends", [
                {"address": a, "normal_end_kind": k, "cleanup": n} for a, k, n in proven if n is not None])
        if merges: out["position_merges"] = s39_sorted("position_merges", list(merges))
        return out
