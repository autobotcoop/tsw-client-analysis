"""R3f2a part 4a test (read-only): cause wordings, the merge event and segment-register push / pop in the description
tool (desc_flow, byte-encoded) and in the independent verifier (r137_verify, hand-built instruction records).
Every expectation is derived by hand from the DRAFT v4 text (Unknown-ESP writes D7, Segment-register push and pop,
Loss point of a disagreeing merge, cause precedence, Callee summaries), not from either implementation.
Summary result = (preserved ebx/esi/edi/ebp, cleanup).
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r3f2a4_test.py"""
import sys, re
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D
import r137_verify as V
import sys as _sys; _sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent)); import vfake; vfake.install(V)   # byte-less hand-built records (step 2)

# ---- wording constants (reviewer's rulings on the R3f1 items) -----------------------------------------------------------
D7 = "tracker dropped provenance: write through unknown ESP"
MERGE = "tracker dropped provenance at block entry: disagreeing merge"
SEG = "tracker dropped provenance: segment-register push possible write"
for M in (D, V):
    assert M.DROP_D7 == D7 and M.DROP_MERGE == MERGE, M
    assert M.DROP_SEGPUSH == SEG
    # the six per-instruction causes of the ruling, with the segment-push possible write ahead of the unknown ESP change
    assert len(M.PRECEDENCE) >= 7 and M.PRECEDENCE[:7] == ("call", "stack-address escape", SEG, M.DROP_UNKNOWN, D7, M.DROP_BELOW, M.DROP_REGION)
    assert MERGE not in M.PRECEDENCE and "merge" not in M.PRECEDENCE

# ---- tool side ------------------------------------------------------------------------------------------------------------
B, G = 0x1000, 0x1100
FRAME = "55 8b ec"; UNK = "83 e4 f3"; RESTORE = "8b e5 5d c3"


def ctx_of(hx):
    code = bytes.fromhex(hx.replace(" ", ""))
    img = bytearray(code) + bytearray(b"\xcc" * (G - B - len(code))) + bytearray(b"\xc3")
    return {"img": img, "B": B, "body": {B: [(B, B + len(code) - 1)], G: [(G, G)]}}


def t_summary(hx):
    s = D.Summaries(ctx_of(hx), [B, G]).get(B)
    return "".join("Y" if s["pres"][r] else "-" for r in D.SAVED), s["cleanup"]


def t_run(hx, init):
    ctx = ctx_of(hx); S = D.Summaries(ctx, [B, G]); got = []
    D.run(D.decode(ctx, B), "main", S.get, init, record=lambda *a: got.append(a))
    return got


def t_loss(hx, v=("in", "esi")):
    g = t_run(hx, {"ecx": "this", "esi": ("in", "esi")})
    return sorted((a[2], a[3] - B) for a in g if a[0] == "lost" and a[1] == v), \
        sorted((a[2], a[3] - B) for a in g if a[0] == "provenance_kind" and a[1] == v)


def mnem(hx): return [f"{i.mn} {i.op}".strip() for i in D.decode(ctx_of(hx), B)]


# every one-byte / two-byte segment push and pop of the 32-bit mode, plain and with the operand-size prefix
SEG_PUSH = {"es": "06", "cs": "0e", "ss": "16", "ds": "1e", "fs": "0f a0", "gs": "0f a8"}
SEG_POP = {"es": "07", "ss": "17", "ds": "1f", "fs": "0f a1", "gs": "0f a9"}            # there is no pop cs
bad = cnt = 0


def check(name, got, want):
    global bad, cnt
    ok = got == want; bad += not ok; cnt += 1
    print(("OK   " if ok else "FAIL ") + name + ("" if ok else f"   got {got} want {want}"))


for pre in ("", "66 "):
    for kind, table in (("push", SEG_PUSH), ("pop", SEG_POP)):
        for seg, enc in table.items():
            hx = pre + enc + " c3"
            # the decoder presents it as a segment-register push / pop (else the case does not test the rule)
            first = mnem(hx)[0]
            check(f"tool decode {pre}{enc}: {kind} {seg}", (first.split()[0], first.split()[-1]), (kind, seg))
            # <seg op>; ret: unknown ESP at the ret -> no return summary; no register written -> all four pass
            check(f"tool {pre.strip() or 'plain'} {kind} {seg}; ret", t_summary(hx), ("YYYY", None))
TOOL = [
    # no operand-size inference: a balancing adjustment proves nothing
    ("tool: push fs; add esp,4; ret (no size inference)", "0f a0 83 c4 04 c3", ("YYYY", None)),
    ("tool: 66 push cs; add esp,2; ret (no size inference)", "66 0e 83 c4 02 c3", ("YYYY", None)),
    ("tool: push fs; pop fs; ret", "0f a0 0f a1 c3", ("YYYY", None)),
    # a register restored through the unknown position is not proven
    ("tool: push esi; push fs; pop fs; pop esi; ret", "56 0f a0 0f a1 5e c3", ("Y-YY", None)),
    # unknown ESP change keeps ebp-relative slots: the saved ebp at [ebp] lies above the pushed bytes
    ("tool: frame; push fs; mov esp,ebp; pop ebp; ret", FRAME + "0f a0" + RESTORE, ("YYYY", 0)),
    ("tool: frame; pop fs; mov esp,ebp; pop ebp; ret", FRAME + "0f a1" + RESTORE, ("YYYY", 0)),
    ("tool: frame; push esi; push fs; pop fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     FRAME + "56 0f a0 0f a1 8d 65 fc 5e 5d c3", ("YYYY", 0)),
    # the push writes the bytes below ESP: a slot there is overwritten (4-byte and 2-byte form alike)
    ("tool: frame; mov [ebp-4],esi; push fs; mov esi,[ebp-4]; restore", FRAME + "89 75 fc 0f a0 8b 75 fc" + RESTORE, ("Y-YY", 0)),
    ("tool: frame; mov [ebp-4],esi; 66 push fs; mov esi,[ebp-4]; restore", FRAME + "89 75 fc 66 0f a0 8b 75 fc" + RESTORE, ("Y-YY", 0)),
    # a pop only reads: the slot at [ebp-4] stays
    ("tool: frame; mov [ebp-4],esi; pop fs; mov esi,[ebp-4]; restore", FRAME + "89 75 fc 0f a1 8b 75 fc" + RESTORE, ("YYYY", 0)),
    # through already-unknown ESP the segment push is a D7 write: ebp-relative slots go
    ("tool: frame; push esi; and esp,f3; push fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     FRAME + "56" + UNK + "0f a0 8d 65 fc 5e 5d c3", ("Y-Y-", 0)),
    ("tool: frame; push esi; and esp,f3; pop fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     FRAME + "56" + UNK + "0f a1 8d 65 fc 5e 5d c3", ("YYYY", 0)),
]
TOOL += [
    # reviewer's confirmation 2026-11-13: bounded pre-push ESP = untrackable write through ESP, D7 loss rules
    ("tool: frame; push esi; and esp,-16; push fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     FRAME + "56 83 e4 f0 0f a0 8d 65 fc 5e 5d c3", ("Y-Y-", 0)),
    # a pop at a bounded position writes nothing: the slots stay
    ("tool: frame; push esi; and esp,-16; pop fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     FRAME + "56 83 e4 f0 0f a1 8d 65 fc 5e 5d c3", ("YYYY", 0)),
    # a slot just below the footprint ([ebp-8] with ESP = ebp): not overlapped, kept as an ebp-relative slot
    ("tool: frame; mov [ebp-8],esi; push fs; mov esi,[ebp-8]; restore", FRAME + "89 75 f8 0f a0 8b 75 f8" + RESTORE, ("YYYY", 0)),
]
for name, hx, want in TOOL: check(name, t_summary(hx), want)
# loss wordings (esi entry value kept only in a stack slot, then esi overwritten by mov esi,eax)
TLOSS = [
    # frame; sub esp,4; mov [ebp-4],esi; mov esi,eax; and esp,f3; push eax; ret -> D7 at the push, an ebp-relative slot
    ("tool loss: D7 push, EBP_SLOT", FRAME + "83 ec 04 89 75 fc 8b f0" + UNK + "50 c3", ([(D7, 14)], [("EBP_SLOT", 14)])),
    # same with an explicit [esp] store through unknown ESP
    ("tool loss: D7 mov [esp],eax, EBP_SLOT", FRAME + "83 ec 04 89 75 fc 8b f0" + UNK + "89 04 24 c3", ([(D7, 14)], [("EBP_SLOT", 14)])),
    # same with pushfd
    ("tool loss: D7 pushfd, EBP_SLOT", FRAME + "83 ec 04 89 75 fc 8b f0" + UNK + "9c c3", ([(D7, 14)], [("EBP_SLOT", 14)])),
    # a segment push through unknown ESP: D7 as well (the later unknown change finds the slot already gone)
    ("tool loss: D7 push fs through unknown ESP", FRAME + "83 ec 04 89 75 fc 8b f0" + UNK + "0f a0 c3", ([(D7, 14)], [("EBP_SLOT", 14)])),
    # push esi; mov esi,eax; push fs; ret: the esp-relative slot goes with the unknown ESP change (primary cause 3)
    ("tool loss: segment push = untrackable ESP write", "56 8b f0 0f a0 c3", ([(D.DROP_UNKNOWN, 3)], [])),
    ("tool loss: segment pop = untrackable ESP write", "56 8b f0 0f a1 c3", ([(D.DROP_UNKNOWN, 3)], [])),
    # an ordinary overwrite stays a write and carries no provenance_kind
    ("tool loss: ordinary write", "8b f0 c3", ([("write", 0)], [])),
]
TLOSS += [
    # frame; mov [ebp-4],esi; mov esi,eax; push fs; ret: the slot [ebp-4] lies in the footprint [P-4, P-1], P = ebp
    ("tool loss: segment push possible write", FRAME + "89 75 fc 8b f0 0f a0 c3", ([(SEG, 8)], [])),
    ("tool loss: 66 segment push possible write", FRAME + "89 75 fc 8b f0 66 0f a0 c3", ([(SEG, 8)], [])),
    # bounded pre-push ESP: D7 wording and kind
    ("tool loss: segment push at a bounded position = D7", FRAME + "83 ec 04 89 75 fc 8b f0 83 e4 f0 0f a0 c3", ([(D7, 14)], [("EBP_SLOT", 14)])),
]
for name, hx, want in TLOSS: check(name, t_loss(hx), want)
# ARGUMENT: frame; and esp,f3; push eax; ret -- arg1 (kept ebp-relative across the unknown change) ends at the D7 push
check("tool loss: D7 push ends arg1, ARGUMENT", t_loss(FRAME + UNK + "50 c3", ("arg", 1)), ([(D7, 6)], [("ARGUMENT", 6)]))
# merge: test eax,eax; jz L; mov esi,eax; L: ret -- the value is lost on the fall-through path at the write (offset 4)
# and, coming over the jz edge, at the entry of the join block L (offset 6): both points are listed ("lost on some path")
check("tool loss: disagreeing merge at the join address", t_loss("85 c0 74 02 8b f0 c3"), ([(MERGE, 6), ("write", 4)], []))
# merge precedes the join instruction's own cause: L is `mov esi, ecx` (a write); the value is already gone at entry
check("tool loss: merge reported, not the join instruction's write", t_loss("85 c0 74 02 8b f0 8b f1 c3"), ([(MERGE, 6), ("write", 4)], []))     # no write point at the join instruction (6)

# ---- verifier side ------------------------------------------------------------------------------------------------------
REG = {"EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP", "SP"}


def rec(a, text, ft=None, fl=()):
    m, _, rest = text.partition(" ")
    ops = [o.strip() for o in rest.split(",")] if rest else []
    regs = lambda o: [r for r in re.findall(r"[A-Z]{2,3}", o) if r in REG]
    rin, rout, rt = [], [], []
    for o in ops:
        if "[" in o: rin += regs(o)
    if m in ("PUSH", "POP", "PUSHFD", "POPFD", "RET", "LEAVE"): rin.append("ESP"); rout.append("ESP")
    if m == "PUSH": rin += [o for o in ops if o in REG]; rt = ["READ"]
    elif m == "POP": rout += [o for o in ops if o in REG]; rt = ["WRITE"]
    elif m == "MOV":
        rt = ["WRITE", "READ"]
        if ops[0] in REG: rout.append(ops[0])
        if ops[1] in REG: rin.append(ops[1])
    elif m == "LEA": rt = ["READ_WRITE", "READ_WRITE"]; rout.append(ops[0])
    elif m in ("ADD", "SUB", "AND"): rt = ["READ_WRITE", "DATA"]; rin.append(ops[0]); rout.append(ops[0])
    elif m == "TEST": rt = ["READ", "READ"]; rin += [o for o in ops if o in REG]
    elif m == "LEAVE": rin.append("EBP"); rout.append("EBP")
    return {"a": a, "n": 1, "m": m, "t": text, "ops": ops, "rt": rt, "in": rin, "out": ["ESP" if r == "SP" else r for r in rout],
            "ft": ft or ("TERMINATOR" if m == "RET" else "FALL_THROUGH"), "fl": list(fl)}


def v_fn(lines):
    ins = []
    for k, t in enumerate(lines):
        if isinstance(t, tuple): ins.append(rec(0x1000 + k, t[0], t[1], t[2]))
        else: ins.append(rec(0x1000 + k, t))
    return V.Fn(0x1000, {"ins": ins, "body": [[0x1000, 0x1000 + len(ins) - 1]]})


def v_summary(lines):
    fn = v_fn(lines); s = V.Summaries({0x1000: fn}, {0x1000})(0x1000)
    return "".join("Y" if s["pres"][r] else "-" for r in V.SAVED), s["cleanup"]


def v_loss(lines, v=("in", "esi")):
    fn = v_fn(lines); S = V.Summaries({0x1000: fn}, {0x1000}); got = []
    V.Tracker(fn, "main", S, {"ecx": "this", "esi": ("in", "esi")}, {0x1000}).run(record=lambda *a: got.append(a), no_return=S.returns_false)
    return sorted((g[2], g[3] - 0x1000) for g in got if g[0] == "lost" and g[1] == v), \
        sorted((g[2], g[3] - 0x1000) for g in got if g[0] == "provenance_kind" and g[1] == v)


VFRAME = ["PUSH EBP", "MOV EBP,ESP"]; VREST = ["MOV ESP,EBP", "POP EBP", "RET"]
for seg in ("ES", "CS", "SS", "DS", "FS", "GS"):
    check(f"verifier push {seg}; ret", v_summary([f"PUSH {seg}", "RET"]), ("YYYY", None))
    if seg != "CS": check(f"verifier pop {seg}; ret", v_summary([f"POP {seg}", "RET"]), ("YYYY", None))
VER = [
    ("verifier: push fs; add esp,4; ret (no size inference)", ["PUSH FS", "ADD ESP,0x4", "RET"], ("YYYY", None)),
    ("verifier: push fs; pop fs; ret", ["PUSH FS", "POP FS", "RET"], ("YYYY", None)),
    ("verifier: push esi; push fs; pop fs; pop esi; ret", ["PUSH ESI", "PUSH FS", "POP FS", "POP ESI", "RET"], ("Y-YY", None)),
    ("verifier: frame; push fs; restore", VFRAME + ["PUSH FS"] + VREST, ("YYYY", 0)),
    ("verifier: frame; pop fs; restore", VFRAME + ["POP FS"] + VREST, ("YYYY", 0)),
    ("verifier: frame; push esi; push fs; pop fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     VFRAME + ["PUSH ESI", "PUSH FS", "POP FS", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
    ("verifier: frame; mov [ebp-4],esi; push fs; mov esi,[ebp-4]; restore",
     VFRAME + ["MOV dword ptr [EBP + -0x4],ESI", "PUSH FS", "MOV ESI,dword ptr [EBP + -0x4]"] + VREST, ("Y-YY", 0)),
    ("verifier: frame; mov [ebp-4],esi; pop fs; mov esi,[ebp-4]; restore",
     VFRAME + ["MOV dword ptr [EBP + -0x4],ESI", "POP FS", "MOV ESI,dword ptr [EBP + -0x4]"] + VREST, ("YYYY", 0)),
    ("verifier: frame; push esi; and esp,f3; push fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     VFRAME + ["PUSH ESI", "AND ESP,0xfffffff3", "PUSH FS", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("Y-Y-", 0)),
    ("verifier: frame; push esi; and esp,f3; pop fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     VFRAME + ["PUSH ESI", "AND ESP,0xfffffff3", "POP FS", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
]
VER += [
    ("verifier: frame; push esi; and esp,-16; push fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     VFRAME + ["PUSH ESI", "AND ESP,0xfffffff0", "PUSH FS", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("Y-Y-", 0)),
    ("verifier: frame; push esi; and esp,-16; pop fs; lea esp,[ebp-4]; pop esi; pop ebp; ret",
     VFRAME + ["PUSH ESI", "AND ESP,0xfffffff0", "POP FS", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
    ("verifier: frame; mov [ebp-8],esi; push fs; mov esi,[ebp-8]; restore",
     VFRAME + ["MOV dword ptr [EBP + -0x8],ESI", "PUSH FS", "MOV ESI,dword ptr [EBP + -0x8]"] + VREST, ("YYYY", 0)),
]
for name, lines, want in VER: check(name, v_summary(lines), want)
PRE = VFRAME + ["SUB ESP,0x4", "MOV dword ptr [EBP + -0x4],ESI", "MOV ESI,EAX", "AND ESP,0xfffffff3"]      # 6 instructions
VLOSS = [
    ("verifier loss: D7 push, EBP_SLOT", PRE + ["PUSH EAX", "RET"], ([(D7, 6)], [("EBP_SLOT", 6)])),
    ("verifier loss: D7 mov [esp],eax, EBP_SLOT", PRE + ["MOV dword ptr [ESP],EAX", "RET"], ([(D7, 6)], [("EBP_SLOT", 6)])),
    ("verifier loss: D7 pushfd, EBP_SLOT", PRE + ["PUSHFD", "RET"], ([(D7, 6)], [("EBP_SLOT", 6)])),
    ("verifier loss: D7 push fs through unknown ESP", PRE + ["PUSH FS", "RET"], ([(D7, 6)], [("EBP_SLOT", 6)])),
    ("verifier loss: segment push = untrackable ESP write", ["PUSH ESI", "MOV ESI,EAX", "PUSH FS", "RET"], ([(V.DROP_UNKNOWN, 2)], [])),
    ("verifier loss: segment pop = untrackable ESP write", ["PUSH ESI", "MOV ESI,EAX", "POP FS", "RET"], ([(V.DROP_UNKNOWN, 2)], [])),
    ("verifier loss: ordinary write", ["MOV ESI,EAX", "RET"], ([("write", 0)], [])),
]
VLOSS += [
    ("verifier loss: segment push possible write", VFRAME + ["MOV dword ptr [EBP + -0x4],ESI", "MOV ESI,EAX", "PUSH FS", "RET"], ([(SEG, 4)], [])),
    ("verifier loss: segment push at a bounded position = D7",
     VFRAME + ["SUB ESP,0x4", "MOV dword ptr [EBP + -0x4],ESI", "MOV ESI,EAX", "AND ESP,0xfffffff0", "PUSH FS", "RET"], ([(D7, 6)], [("EBP_SLOT", 6)])),
]
for name, lines, want in VLOSS: check(name, v_loss(lines), want)
JZ = lambda tgt: ("JZ " + hex(tgt), "CONDITIONAL_JUMP", [tgt])
check("verifier loss: disagreeing merge at the join address",
      v_loss(["TEST EAX,EAX", JZ(0x1003), "MOV ESI,EAX", "RET"]), ([(MERGE, 3), ("write", 2)], []))
check("verifier loss: merge reported, not the join instruction's write",
      v_loss(["TEST EAX,EAX", JZ(0x1003), "MOV ESI,EAX", "MOV ESI,ECX", "RET"]), ([(MERGE, 3), ("write", 2)], []))
print(f"{cnt - bad}/{cnt} OK")
sys.exit(1 if bad else 0)
