"""READ_ONLY: SOP Rev 1.37 DRAFT pre-adoption validation, check 3 -- the independent entry scan of the D10 strata (Q7).

Written from the DRAFT rule *This at entry* (R3f1ba 0db44f26, lines 1923-1944) and the membership paragraph ("(Q7)",
"(Part 1)", lines 2428-2450; first written from R3f1ay 035bf5f3, lines 2425-2432), with Fable's readings r16..r21 of
2026-11-15 (OPEN_ITEMS.md, under (5c-1b-2); reported with the final validation) and the Part A implementation ruling
r30 (the operative condition governs; bswap / shld / shrd ecx included; qualifying_form() gives the draw record its
mnemonic / form counts and the flag for a form outside the original examples). The DRAFT: "The validation script scans the entry itself, from this text, sharing no code
with the exporter; a difference between its result and the record's `this` at entry is a blocking finding, not a
membership question."

r16  Independence: this module imports nothing from desc_flow, describe_functions, sop_gates, libsig or r137_verify.
     Instructions come from Ghidra (r137_d10_dump.py: operand texts, p-code register inputs / outputs, flow type),
     never from Capstone. No normalization: every difference from the record is returned by compare() and the driver
     stops and lists it (FWAIT and other representation differences included).
r17  An instruction that writes the full ecx without reading it ends the scan: not `this` at entry.
r18  int3 / ud2 / hlt and every unsupported transfer form (retf, int n, into, far jmp / call, iret, sysenter, syscall,
     ...) end the scan before themselves: not `this` at entry ("trap"; no D10 stratum).
r19  d10_scan_end_jump_target = the scan reached boundary (1) with no earlier decision; an instruction that is a
     direct-jump target and itself a jump / call / ret is a member (boundary (1) is tested first); the empty scan too.
r20  The disabled scan (fail-closed sentence off): partial (cl / ch / cx) and implicit ecx accesses are passed over,
     neither read nor write; an explicit full-width ecx operand on the use instruction is still judged by the rest
     of the rule (`movzx ecx, cl` = full write, ends). An implicit use is never the qualifying read.
     Ruling 2026-11-15, Q-A4 / B-r20 (reverses r20's second detail): the qualifying full-width read must be a LATER
     instruction than the use that ended the scan; a full read on the use instruction itself (`mov [ecx], cl`,
     `shl ecx, cl`) makes no member, and (P5, ruling line 90) the disabled scan stops there, so a later full read
     does not make one either.
r21  this_by_rmw_ecx = the qualifying read has ecx as an explicit register operand that the instruction both reads and
     writes as that operand (RMW_DEST / RMW_EITHER below); `mov ecx, [ecx + d]`, `lea ecx, [ecx + d]` are not members.
     `bt ecx, n` writes no operand, so it is not a member by the same condition. Application A3 (Fable, 2026-11-15):
     the condition governs both ways; "bt*" in the r21 list = bts / btr / btc; `xadd` with ecx as either operand is a
     member (the source operand is read and written too: RMW_EITHER); `cmpxchg` destination only. The literal pool (ecx in Ghidra's
     inputs and outputs of the qualifying read) is returned as the flag "_rmw_literal" so that the draw record can
     state both pool sizes.

Classification from Ghidra's data: a family token is a whole operand-text token (letters, digits, '_', '.') equal to
ECX, CX, CL or CH; Ghidra's register inputs / outputs ("in" / "out") give reads and writes. An instruction with a
flow type other than FALL_THROUGH whose mnemonic is in none of the lists below stops the run (StopList): nothing is
classified by a guess."""
import re

ECX, PART = "ECX", ("CL", "CH", "CX")
FAMILY = (ECX,) + PART
COND_J = {"JO", "JNO", "JB", "JC", "JNAE", "JNB", "JAE", "JNC", "JZ", "JE", "JNZ", "JNE", "JBE", "JNA", "JA", "JNBE",
          "JS", "JNS", "JP", "JPE", "JNP", "JPO", "JL", "JNGE", "JGE", "JNL", "JLE", "JNG", "JG", "JNLE",
          "JCXZ", "JECXZ", "LOOP", "LOOPE", "LOOPZ", "LOOPNE", "LOOPNZ"}
JUMPS = COND_J | {"JMP"}
CALLS = {"CALL"}
RETS = {"RET"}
# r18: no fall-through or unsupported transfer; the scan ends before them
# (only the forms r18 names, in Ghidra's mnemonics; any other non-FALL_THROUGH form stops the run with a list)
TRAPS = {"INT3", "UD2", "HLT", "RETF", "INT", "INTO", "JMPF", "CALLF", "IRET", "IRETD", "IRETW", "SYSENTER", "SYSCALL"}
REP_SUFFIX = re.compile(r"\.(REP|REPE|REPZ|REPNE|REPNZ)$")
RMW_DEST = {"ADD", "SUB", "ADC", "SBB", "AND", "OR", "XOR", "INC", "DEC", "NEG", "NOT", "SHL", "SHR", "SAR", "SAL",
            "ROL", "ROR", "RCL", "RCR", "BSWAP", "BTS", "BTR", "BTC", "SHLD", "SHRD", "CMPXCHG"}
RMW_EITHER = {"XCHG", "XADD"}
NAMES = ("d10_scan_end_jump_target", "d10_partial_ecx_use", "d10_implicit_ecx_use", "d10_positive_control",
         "this_by_zeroing_idiom", "this_by_rmw_ecx")
TOK = re.compile(r"[A-Za-z0-9_.]+")
HEX = re.compile(r"^0x[0-9a-fA-F]+$")
THIS_FACT = "reads ecx before writing it in the entry block (this at entry)"


class StopList(Exception):
    """The scan cannot decide from the dump (args: entry, address, why). The driver lists every one and stops."""


def tokens(ops):
    return {t.upper() for o in ops for t in TOK.findall(o)}


def base_mn(m):
    return REP_SUFFIX.sub("", m.upper()) if REP_SUFFIX.search(m.upper()) else m.upper()


def is_jump(i):
    return i["m"].upper() in JUMPS


def direct_target(x):
    """Target of a direct jump (relative branch with an explicit target, loop / jecxz included), else None.
    x: an "xfer" entry [a, m, ops, ft, fl]."""
    a, m, ops, ft, fl = x
    if m.upper() not in JUMPS or len(ops) != 1 or not HEX.match(ops[0].strip()) or len(fl) != 1: return None
    if int(ops[0], 16) != fl[0]: raise StopList(None, a, f"direct jump operand {ops[0]} differs from Ghidra flow {fl[0]:#x}")
    return fl[0]


def _rec(r):
    a, n, b, m, ops, rin, rout, ft, ff = r
    return {"a": a, "n": n, "b": b, "m": m, "ops": ops, "in": set(rin), "out": set(rout), "ft": ft, "ff": ff}


def scan(fn, disabled=False):
    """The entry scan of one dumped function. Returns {"this": bool, "at": address or None, "end": reason,
    "end_at": address or None}. Reasons: read (this at entry), jump_target, boundary (jump / call / ret), trap,
    zeroing, full_write, partial, implicit, gap, empty_body. disabled=True: the fail-closed sentence switched off
    (r20)."""
    e = fn["e"]
    body = fn["body"]
    in_body = lambda x: any(lo <= x <= hi for lo, hi in body)
    targets = set()
    for x in fn["xfer"]:
        t = direct_target(x)
        if t is not None: targets.add(t)
    run = [_rec(r) for r in fn["run"]]
    if not run:
        if fn["run_end"] in ("entry_not_decoded",): return {"this": False, "at": None, "end": "gap", "end_at": e}
        raise StopList(e, e, f"empty run with run_end {fn['run_end']}")
    if run[0]["a"] != e: raise StopList(e, run[0]["a"], "run does not start at the entry")
    k = 0
    while True:
        i = run[k]; a = i["a"]; m = i["m"].upper(); bm = base_mn(m)
        end = lambda why, this=False: {"this": this, "at": a if this else None, "end": why, "end_at": a}
        if a in targets: return end("jump_target")                         # boundary (1), the entry included (r19)
        if bm in JUMPS or bm in CALLS or bm in RETS: return end("boundary")   # boundary (2), not scanned
        if bm in TRAPS: return end("trap")                                    # r18
        if i["ft"] != "FALL_THROUGH" and bm == m:
            raise StopList(e, a, f"flow type {i['ft']} for {m}, in no list")
        toks = tokens(i["ops"]) & set(FAMILY)
        regs = (i["in"] | i["out"]) & set(FAMILY)
        if bm == "PUSH" and [o.strip().upper() for o in i["ops"]] == [ECX]:
            pass                                                           # push ecx is not a read
        elif bm in ("XOR", "SUB") and [o.strip().upper() for o in i["ops"]] == [ECX, ECX]:
            return end("zeroing")                                          # pure write
        elif not disabled and toks & set(PART):
            return end("partial")                                          # fail closed
        elif not disabled and not toks and regs:
            return end("implicit")                                         # fail closed
        elif ECX in toks:
            if ECX in i["in"]: return end("read", True)
            if ECX in i["out"]: return end("full_write")                   # r17
            # an ecx token neither read nor written (e.g. a hinting nop): no read; scanned on
        # next instruction: fall-through inside the body
        x = a + i["n"]
        if k + 1 < len(run):
            if run[k + 1]["a"] != x: raise StopList(e, a, "run not contiguous")
            k += 1; continue
        if not in_body(x): return end("gap") | {"end_at": x}
        if fn["run_end"] in ("gap", "no_instruction"): return end("gap") | {"end_at": x}
        raise StopList(e, a, f"scan passes the dumped run (run_end {fn['run_end']})")


def rmw(i):
    """r21: ecx as an explicit register operand read and written as that operand."""
    bm = base_mn(i["m"]); ops = [o.strip().upper() for o in i["ops"]]
    if not (ECX in i["in"] and ECX in i["out"]): return False
    if bm in RMW_EITHER: return ECX in ops
    if bm == "IMUL": return len(ops) == 2 and ops[0] == ECX
    return bm in RMW_DEST and ops and ops[0] == ECX


# r30 (Part A implementation ruling, DRAFT 0db44f26 lines 2440-2447): the original examples of `this_by_rmw_ecx`, by
# mnemonic ("add / sub / adc / sbb / and / or / xor; inc / dec / neg / not; shifts and rotates of ecx; xchg; xadd;
# bts / btr / btc; eligible imul; eligible cmpxchg"). A qualifying form whose mnemonic is not here is outside them.
ORIGINAL_EXAMPLES = {"ADD", "SUB", "ADC", "SBB", "AND", "OR", "XOR", "INC", "DEC", "NEG", "NOT", "SHL", "SHR", "SAR",
                     "SAL", "ROL", "ROR", "RCL", "RCR", "XCHG", "XADD", "BTS", "BTR", "BTC", "IMUL", "CMPXCHG"}


def qualifying_form(fn):
    """r30: the form of the qualifying read of a `this_by_rmw_ecx` member (the entry scan's read), else None:
    {"mnemonic", "ecx_position" (operand index of the ecx token), "operands" (count), "outside_examples"}."""
    s = scan(fn)
    if not s["this"]: return None
    i = next(_rec(x) for x in fn["run"] if x[0] == s["at"])
    if not rmw(i): return None
    bm = base_mn(i["m"]); ops = [o.strip().upper() for o in i["ops"]]
    return {"mnemonic": bm, "ecx_position": ops.index(ECX), "operands": len(ops), "outside_examples": bm not in ORIGINAL_EXAMPLES}


def record_this(r):
    """(stated bool, stated address or None) of an export record; None for an undescribable record."""
    if "undescribable" in r: return None
    st = bool(r["signature"]["this_at_entry"])
    ads = [int(ad, 16) for x in r.get("facts", []) if x["kind"] == "signature" and x["text"] == THIS_FACT
           for ad in x["addresses"]]
    return st, (ads[0] if len(ads) == 1 else (None if not ads else tuple(ads)))


def evaluate(fn, r):
    """(set of D10 names and flags, difference or None) for one dumped function and its export record.
    An undescribable record has no `this` at entry to compare and is in no stratum (as in part 1)."""
    s = scan(fn)
    rt = record_this(r)
    if rt is None: return set(), None
    diff = None
    if rt[0] != s["this"] or (s["this"] and rt[1] != s["at"]):
        diff = {"entry": fn["e"], "record": {"this": rt[0], "at": rt[1]}, "script": s}
    out = set()
    if s["end"] == "jump_target": out.add("d10_scan_end_jump_target")
    if s["end"] in ("partial", "implicit"):
        d = scan(fn, disabled=True)
        if d["this"] and d["at"] != s["end_at"]:      # ruling Q-A4: the qualifying read is a LATER instruction
            out.add("d10_partial_ecx_use" if s["end"] == "partial" else "d10_implicit_ecx_use")
    if s["end"] == "zeroing": out.add("this_by_zeroing_idiom")
    if s["this"]:
        i = next(_rec(x) for x in fn["run"] if x[0] == s["at"])
        if rmw(i): out.add("this_by_rmw_ecx")
        if ECX in i["in"] and ECX in i["out"]: out.add("_rmw_literal")
    if rt[0]: out.add("d10_positive_control")
    return out, diff
