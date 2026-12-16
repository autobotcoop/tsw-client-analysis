"""R3b test (read-only): the verifier's stack-position rules (r137_verify.Tracker, written from the Rev 1.37 DRAFT v4
text) on hand-built instruction records in the dump format. Expected results are derived by hand from the v4 text
(Stack slots, Bounded alignment, Unknown esp change, D7), not from the description tool. Summary mode: one function
each, result = (preserved ebx/esi/edi/ebp, cleanup). The call rule, D8 and D9 are R3c and not exercised here.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r3b_test.py"""
import sys, re
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import r137_verify as V
import sys as _sys; _sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent)); import vfake; vfake.install(V)   # byte-less hand-built records (step 2)

REG = {"EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "ESP", "SP"}


def rec(a, text):
    m, _, rest = text.partition(" ")
    ops = [o.strip() for o in rest.split(",")] if rest else []
    regs = lambda o: [r for r in re.findall(r"[A-Z]{2,3}", o) if r in REG]
    rin, rout, rt = [], [], []
    mem = [("[" in o) for o in ops]
    for k, o in enumerate(ops):
        if mem[k]: rin += regs(o)
    if m in ("PUSH", "POP", "PUSHFD", "POPFD", "RET", "LEAVE"): rin.append("ESP"); rout.append("ESP")
    if m == "PUSH": rin += [o for o in ops if o in REG]; rt = ["READ"]
    elif m == "POP": rout += [o for o in ops if o in REG]; rt = ["WRITE"]
    elif m == "MOV":
        rt = ["WRITE", "READ"]
        if ops[0] in REG: rout.append(ops[0])
        if ops[1] in REG: rin.append(ops[1])
    elif m == "LEA": rt = ["READ_WRITE", "READ_WRITE"]; rout.append(ops[0])
    elif m in ("ADD", "SUB", "AND"): rt = ["READ_WRITE", "DATA"]; rin.append(ops[0]); rout.append(ops[0])
    elif m == "LEAVE": rin.append("EBP"); rout.append("EBP")
    out = ["ESP" if r == "SP" else r for r in rout]
    return {"a": a, "n": 1, "m": m, "t": text, "ops": ops, "rt": rt, "in": rin, "out": out,
            "ft": "TERMINATOR" if m == "RET" else "FALL_THROUGH", "fl": []}


def summary(lines):
    ins = [rec(0x1000 + k, t) for k, t in enumerate(lines)]
    fn = V.Fn(0x1000, {"ins": ins, "body": [[0x1000, 0x1000 + len(ins) - 1]]})
    s = V.Summaries({0x1000: fn}, {0x1000})(0x1000)
    return "".join("Y" if s["pres"][r] else "-" for r in V.SAVED), s["cleanup"]


FRAME = ["PUSH EBP", "MOV EBP,ESP"]
CASES = [
    # bounded alignment: child epoch, parent slots stay, exact restore through ebp
    ("align -16, child push/pop", FRAME + ["AND ESP,0xfffffff0", "PUSH ESI", "POP ESI", "MOV ESP,EBP", "POP EBP", "RET"], ("YYYY", 0)),
    ("align -0x2000 (no cap)", FRAME + ["AND ESP,0xffffe000", "PUSH ESI", "POP ESI", "MOV ESP,EBP", "POP EBP", "RET"], ("YYYY", 0)),
    ("align -2^31", FRAME + ["AND ESP,0x80000000", "MOV ESP,EBP", "POP EBP", "RET"], ("YYYY", 0)),
    ("and esp,-1 is a no-op", ["PUSH ESI", "AND ESP,0xffffffff", "POP ESI", "RET"], ("YYYY", 0)),
    ("frameless align: position at ret not proven", ["AND ESP,0xfffffff8", "RET"], ("YYYY", None)),
    ("leave after align", FRAME + ["AND ESP,0xfffffff8", "SUB ESP,0x20", "LEAVE", "RET"], ("YYYY", 0)),
    # a child write removes a parent slot it may overlap for some delta
    ("child write at [esp] may overlap the slot just above", FRAME + ["PUSH ESI", "AND ESP,0xfffffff8", "MOV dword ptr [ESP],EAX",
        "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("Y-YY", 0)),
    ("child push lies below every parent slot", FRAME + ["PUSH ESI", "AND ESP,0xfffffff8", "PUSH EAX",
        "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
    ("child write at [esp+8] (align -8) may overlap ebp's slot too", FRAME + ["PUSH ESI", "AND ESP,0xfffffff8",
        "MOV dword ptr [ESP + 0x8],EAX", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("Y-Y-", 0)),
    # a child read never resolves to a parent slot
    ("child read of [esp] is not the parent slot", FRAME + ["PUSH ESI", "AND ESP,0xfffffff8", "MOV ESI,dword ptr [ESP]",
        "MOV ESP,EBP", "POP EBP", "RET"], ("Y-YY", 0)),
    # unknown esp change: ebp-relative slots stay; D7: a write through unknown ESP removes them; a pop restores nothing
    ("mask not -2^k: ebp slots stay", FRAME + ["PUSH ESI", "AND ESP,0xfffffff3", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
    ("mask 0: unknown", FRAME + ["PUSH ESI", "AND ESP,0x0", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
    ("D7 push through unknown ESP", FRAME + ["PUSH ESI", "AND ESP,0xfffffff3", "PUSH EAX", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("Y-Y-", 0)),
    ("D7 pushfd through unknown ESP", FRAME + ["PUSH ESI", "AND ESP,0xfffffff3", "PUSHFD", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("Y-Y-", 0)),
    ("D7 explicit [esp] write through unknown ESP", FRAME + ["PUSH ESI", "AND ESP,0xfffffff3", "MOV dword ptr [ESP + 0x4],EAX",
        "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("Y-Y-", 0)),
    ("D7 pop through unknown ESP reads only", FRAME + ["PUSH ESI", "AND ESP,0xfffffff3", "POP EAX", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
    ("pop through unknown ESP restores nothing", FRAME + ["AND ESP,0xfffffff3", "PUSH ESI", "POP ESI", "MOV ESP,EBP", "POP EBP", "RET"], ("Y-Y-", 0)),
    ("bounded alignment is not unknown ESP (push keeps ebp slots)", FRAME + ["PUSH ESI", "AND ESP,0xfffffff0", "PUSH EAX", "PUSHFD",
        "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
    ("16-bit and sp: unknown", ["AND SP,0xfff0", "RET"], ("YYYY", None)),
    ("16-bit and sp with frame", FRAME + ["AND SP,0xfff0", "MOV ESP,EBP", "POP EBP", "RET"], ("YYYY", 0)),
    ("mov esp,ebp without a proven ebp", ["MOV ESP,EBP", "RET"], ("YYYY", None)),
    ("leave without a proven ebp", ["LEAVE", "RET"], ("YYY-", None)),
    ("ebp written before mov esp,ebp", FRAME + ["MOV EBP,EAX", "MOV ESP,EBP", "POP EBP", "RET"], ("YYY-", None)),
    # lea esp forms
    ("lea esp,[esp+4]", ["PUSH ESI", "PUSH EAX", "LEA ESP,[ESP + 0x4]", "POP ESI", "RET"], ("YYYY", 0)),
    ("lea esp,[esp-0x20] then +0x20", ["PUSH ESI", "LEA ESP,[ESP + -0x20]", "LEA ESP,[ESP + 0x20]", "POP ESI", "RET"], ("YYYY", 0)),
    ("lea esp,[esp]", ["PUSH ESI", "LEA ESP,[ESP]", "POP ESI", "RET"], ("YYYY", 0)),
    ("lea esp,[ebp]", FRAME + ["SUB ESP,0x10", "LEA ESP,[EBP]", "POP EBP", "RET"], ("YYYY", 0)),
    ("lea esp, indexed: unknown", ["LEA ESP,[ESP + EAX*0x1]", "RET"], ("YYYY", None)),
    ("lea esp, unknown base: unknown", ["LEA ESP,[EAX + 0x4]", "RET"], ("YYYY", None)),
    ("lea eax,[esp] is an escape (slots gone)", ["PUSH ESI", "LEA EAX,[ESP]", "POP ESI", "RET"], ("Y-YY", 0)),
    # mov esp, r with r proven to hold an exact position (mov r, esp is an escape: slots gone, position proven)
    ("mov ebx,esp ... mov esp,ebx", ["PUSH EBX", "MOV EBX,ESP", "SUB ESP,0x8", "AND ESP,0xfffffff0", "MOV ESP,EBX", "POP EBX", "RET"], ("-YYY", 0)),
    ("mov esp,eax without a proven position", ["MOV ESP,EAX", "RET"], ("YYYY", None)),
    ("token: mov ebx,ebp gives none", FRAME + ["MOV EBX,EBP", "MOV ESP,EBX", "POP EBP", "RET"], ("-YY-", None)),
    ("token: not copied by mov edi,ebx", ["MOV EBX,ESP", "MOV EDI,EBX", "MOV ESP,EDI", "RET"], ("-Y-Y", None)),
    ("token: lea ebx,[esp] gives none", ["LEA EBX,[ESP]", "MOV ESP,EBX", "RET"], ("-YYY", None)),
    ("token: ended by a write of the register", ["MOV EBX,ESP", "ADD EBX,0x4", "MOV ESP,EBX", "RET"], ("-YYY", None)),
    ("token: exact source before alignment", ["MOV EBX,ESP", "AND ESP,0xfffffff0", "SUB ESP,0x10", "MOV ESP,EBX", "RET"], ("-YYY", 0)),
    ("token: bounded source after alignment gives none", FRAME + ["AND ESP,0xfffffff0", "MOV EBX,ESP", "SUB ESP,0x10", "MOV ESP,EBX",
        "MOV ESP,EBP", "POP EBP", "RET"], ("-YY-", 0)),      # the escape also removes the saved-ebp slot
    ("token: bounded source, no later exact restore", ["AND ESP,0xfffffff0", "MOV EBX,ESP", "MOV ESP,EBX", "RET"], ("-YYY", None)),
    ("mov ebp,esp from a bounded position gives no frame", ["AND ESP,0xfffffff0", "MOV EBP,ESP", "MOV ESP,EBP", "RET"], ("YYY-", None)),
    # unknown-ESP epoch (ruling R3b Q1): no slots, no ebp position
    ("unknown epoch: push r; mov r,[esp] recovers nothing", FRAME + ["AND ESP,0xfffffff3", "PUSH ESI", "MOV ESI,dword ptr [ESP]",
        "MOV ESP,EBP", "POP EBP", "RET"], ("Y-Y-", 0)),
    ("unknown epoch: mov [esp],r; mov r,[esp] recovers nothing", FRAME + ["AND ESP,0xfffffff3", "MOV dword ptr [ESP],ESI",
        "MOV ESI,dword ptr [ESP]", "MOV ESP,EBP", "POP EBP", "RET"], ("Y-Y-", 0)),
    ("unknown epoch: mov ebp,esp gives no position", ["AND ESP,0xfffffff3", "MOV EBP,ESP", "MOV ESP,EBP", "RET"], ("YYY-", None)),
    ("unknown epoch: mov ebx,esp gives no token", ["AND ESP,0xfffffff3", "MOV EBX,ESP", "MOV ESP,EBX", "RET"], ("-YYY", None)),
    # pushfd / popfd move the position by 4
    ("pushfd/popfd", ["PUSH ESI", "PUSHFD", "POPFD", "POP ESI", "RET"], ("YYYY", 0)),
    ("pushfd then pop esi takes the flags, not esi", ["PUSH ESI", "PUSHFD", "POP ESI", "ADD ESP,0x4", "RET"], ("Y-YY", 0)),
    # one slot map: an ebp-relative byte write removes the slot an earlier push made
    ("byte write through ebp hits the pushed slot", FRAME + ["PUSH ESI", "MOV byte ptr [EBP + -0x4],AL", "POP ESI", "POP EBP", "RET"], ("Y-YY", 0)),
    ("ebp-relative store read back through esp", FRAME + ["SUB ESP,0x4", "MOV dword ptr [EBP + -0x4],ESI", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
]

bad = 0
for name, lines, want in CASES:
    got = summary(lines)
    ok = got == want; bad += not ok
    print(("OK   " if ok else "FAIL ") + name + ("" if ok else f"   got {got} want {want}"))
# epoch helpers
A = ("a", 1, V.E0, -4, 3)
assert V.ep_rel(A, V.E0) == (-11, -4) and V.ep_root(A) == V.E0 and V.ep_ancestry(A) == [A, V.E0]
assert V.may_overlap(A, 0, 4, V.E0, -8, 4) and V.may_overlap(A, -4, 4, V.E0, -8, 4) and not V.may_overlap(A, -4, 4, V.E0, -4, 4)
assert V.may_overlap(("w", 5), 0, 4, V.E0, -8, 4)
print(f"{len(CASES) - bad}/{len(CASES)} OK; epoch helpers OK")
sys.exit(1 if bad else 0)
