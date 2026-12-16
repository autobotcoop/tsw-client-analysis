"""Test-side shim for the verifier suites that hand-build instruction records in the dump format WITHOUT bytes
(r3b / r3c / r3c2 / r3e2a / r3f2a4 tests, b2a / b2b / r3e2b vtests). Since completion step 2 r137_verify classifies
every instruction from its opcode bytes and stops on a record without them. These suites test the tracker, the
summaries and the structural rules, not the classification (that is the Ghidra-imported sub-suite
CHECK2_CONTROL_TRANSFER_CLASSIFICATION_CASES), so here the class of a byte-less record is supplied by the test from the
record's mnemonic and flow type -- the reading the verifier had before step 2. A record that carries bytes is left to
the verifier's own classifier. The verifier itself is not changed.
    import r137_verify as V; import vfake; vfake.install(V)"""
import re


def install(V):
    Base = V.I
    if getattr(Base, "_vfake", False): return
    TRAPF = {"INT3": "CC", "UD2": "0F0B", "HLT": "F4"}

    class FakeI(Base):
        __slots__ = ()
        _vfake = True

        def __init__(self, d):
            fake = "b" not in d
            Base.__init__(self, dict(d, b="90" * d["n"]) if fake else d)
            if not fake: return
            m, ops = self.base, self.ops
            t = int(ops[0], 16) if ops and re.fullmatch(r"0x[0-9a-f]+", ops[0]) else None
            form = None
            if m == "RET":
                cls = V.NEAR_RET_CLEANUP if ops else V.NEAR_RET
                self.b = (b"\xc2" + int(ops[0], 16).to_bytes(2, "little")) if ops else b"\xc3"
            elif m in TRAPF: cls = V.TRAP; form = TRAPF[m]
            elif m == "CALL": cls = V.DIRECT_CALL if t is not None else V.IND_CALL
            elif m == "JMP": cls = V.DIRECT_JUMP if t is not None else V.IND_JUMP
            elif m.startswith("LOOP"): cls = V.LOOP_JUMP
            elif m in ("JECXZ", "JCXZ"): cls = V.JECXZ_JUMP
            elif self.ft == "CONDITIONAL_JUMP" or m.startswith("J"): cls = V.COND_JUMP
            else: cls = V.NOT_XFER
            self.cls, self.form, self.ftd = cls, form, None
            self.target = t if cls in V.DIRECT else None
            # step 3b-1b (S3.11): the verifier recognizes stack instructions by opcode form; a byte-less record gets the
            # real opcode bytes of its stack mnemonic here (test side), so the verifier reads the form as from a dump
            self.sf, self.sn = None, None
            if cls == V.NOT_XFER:
                sb = stack_bytes(m, ops)
                if sb is not None:
                    self.b = sb; self.sf, self.sn = V.stack_form(sb)
    V.I = FakeI


R32 = {"EAX": 0, "ECX": 1, "EDX": 2, "EBX": 3, "ESP": 4, "EBP": 5, "ESI": 6, "EDI": 7}
R16 = {"AX": 0, "CX": 1, "DX": 2, "BX": 3, "SP": 4, "BP": 5, "SI": 6, "DI": 7}
SEGPUSH = {"ES": b"\x06", "CS": b"\x0e", "SS": b"\x16", "DS": b"\x1e", "FS": b"\x0f\xa0", "GS": b"\x0f\xa8"}
SEGPOP = {"ES": b"\x07", "SS": b"\x17", "DS": b"\x1f", "FS": b"\x0f\xa1", "GS": b"\x0f\xa9"}
IMPLICIT = {"PUSHFD": b"\x9c", "PUSHF": b"\x66\x9c", "POPFD": b"\x9d", "POPF": b"\x66\x9d", "PUSHAD": b"\x60",
            "PUSHA": b"\x66\x60", "POPAD": b"\x61", "POPA": b"\x66\x61", "LEAVE": b"\xc9"}


def stack_bytes(m, ops):
    """The opcode bytes of a stack mnemonic of a hand-built record (the encoding the assembler gives), else None."""
    if m in IMPLICIT: return IMPLICIT[m]
    if m not in ("PUSH", "POP") or not ops: return None
    o = ops[0]
    if m == "PUSH" and o in SEGPUSH: return SEGPUSH[o]
    if m == "POP" and o in SEGPOP: return SEGPOP[o]
    if o in R32: return bytes([(0x50 if m == "PUSH" else 0x58) + R32[o]])
    if o in R16: return bytes([0x66, (0x50 if m == "PUSH" else 0x58) + R16[o]])
    if "[" in o:
        pre = b"\x66" if o.startswith("word") else b""
        return pre + (b"\xff\x30" if m == "PUSH" else b"\x8f\x00")
    if m == "PUSH": return b"\x68\x00\x00\x00\x00"                 # push imm32
    return None
