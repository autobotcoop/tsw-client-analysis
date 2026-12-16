"""R3c test (read-only): the verifier's R3c rules (r137_verify.Tracker, written from the Rev 1.37 DRAFT v4 text) on
hand-built instruction records in the dump format. Expected results are derived by hand from the v4 text (Leaving a
stack region, Slots left below ESP = D8, Direction of an exact ESP restoration = D9, Calls and stack slots, Position
token, Incoming argument positions), not from the description tool.
  summary cases: (preserved ebx/esi/edi/ebp, cleanup) of the function at 0x1000; callees 0x2000 `ret`, 0x2100 `ret 4`
  main cases:    the (value, displacement, kind) accesses, or the (value, cause, address) losses of esi's entry value
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r3c_test.py"""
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
    if m in ("PUSH", "POP", "PUSHFD", "POPFD", "RET", "LEAVE", "CALL"): rin.append("ESP"); rout.append("ESP")
    if m == "PUSH": rin += [o for o in ops if o in REG]; rt = ["READ"]
    elif m == "POP": rout += [o for o in ops if o in REG]; rt = ["WRITE"]
    elif m == "MOV":
        rt = ["WRITE", "READ"]
        if ops[0] in REG: rout.append(ops[0])
        if ops[1] in REG: rin.append(ops[1])
    elif m == "LEA": rt = ["READ_WRITE", "READ_WRITE"]; rout.append(ops[0])
    elif m in ("ADD", "SUB", "AND"): rt = ["READ_WRITE", "DATA"]; rin.append(ops[0]); rout.append(ops[0])
    elif m == "LEAVE": rin.append("EBP"); rout.append("EBP")
    elif m == "CALL": rt = ["READ"]; rin += [o for o in ops if o in REG]; rout += ["EAX", "ECX", "EDX"]
    out = ["ESP" if r == "SP" else r for r in rout]
    return {"a": a, "n": 1, "m": m, "t": text, "ops": ops, "rt": rt, "in": rin, "out": out,
            "ft": "TERMINATOR" if m == "RET" else "FALL_THROUGH", "fl": []}


def build(lines):
    def fn(e, ls):
        ins = [rec(e + k, t) for k, t in enumerate(ls)]
        return V.Fn(e, {"ins": ins, "body": [[e, e + len(ins) - 1]]})
    fns = {0x1000: fn(0x1000, lines), 0x2000: fn(0x2000, ["RET"]), 0x2100: fn(0x2100, ["RET 0x4"])}
    return fns, V.Summaries(fns, set(fns))


def summary(lines):
    fns, S = build(lines)
    s = S(0x1000)
    return "".join("Y" if s["pres"][r] else "-" for r in V.SAVED), s["cleanup"]


def main_run(lines):
    fns, S = build(lines)
    got = []
    V.Tracker(fns[0x1000], "main", S, {"ecx": "this", "esi": ("in", "esi")}, set(fns)).run(
        record=lambda *a: got.append(a), no_return=S.returns_false)
    return got


def accesses(lines):
    return sorted((v, d, k) for kind, v, d, k, *_ in [g for g in main_run(lines) if g[0] == "access"] if v != "this")


def losses(lines):
    return sorted((c, a) for kind, v, c, a in [g for g in main_run(lines) if g[0] == "lost"] if v == ("in", "esi"))


FRAME = ["PUSH EBP", "MOV EBP,ESP"]
A1 = ("arg", 1)
USE = lambda r, d: [f"MOV EDX,dword ptr [{r} + {d:#x}]"]
SUMMARY = [
    # Calls and stack slots: every call removes every slot; the proven cleanup moves the position
    ("call: slot saved before a call is not restored", ["PUSH ESI", "CALL 0x2000", "POP ESI", "RET"], ("Y-YY", 0)),
    ("call: saved ebp slot removed, frame position kept", FRAME + ["CALL 0x2000", "POP EBP", "RET"], ("YYY-", 0)),
    ("call: mov esp,ebp after a proven call", FRAME + ["SUB ESP,0x8", "CALL 0x2000", "MOV ESP,EBP", "POP EBP", "RET"], ("YYY-", 0)),
    ("call: ret 4 moves the position by 4", ["PUSH EAX", "CALL 0x2100", "RET"], ("YYYY", 0)),
    ("call: ret leaves the pushed argument", ["PUSH EAX", "CALL 0x2000", "RET"], ("----", None)),
    ("call: indirect = unknown esp change", ["CALL EAX", "RET"], ("----", None)),
    ("call: not an entry = unknown esp change", ["CALL 0x9999", "RET"], ("----", None)),
    ("call: indirect ends ebp's frame position", FRAME + ["CALL EAX", "MOV ESP,EBP", "POP EBP", "RET"], ("----", None)),
    ("no call: the slot is restored", ["PUSH ESI", "POP ESI", "RET"], ("YYYY", 0)),
    # Position token. Step 3 text amendment 10 / 11 (S3.5, rulings 2026-11-15): a direct call whose preservation summary
    # for the token register is PASS keeps the token; every other call ends it. (Until step 5b the second case read
    # "token: ended by a proven call", expected ("-YYY", None), by the older R3b rule "ends at every call".)
    ("token: kept without a call", ["MOV EBX,ESP", "MOV ESP,EBX", "RET"], ("-YYY", 0)),
    ("token: kept across a direct call whose callee keeps ebx", ["MOV EBX,ESP", "CALL 0x2000", "MOV ESP,EBX", "RET"], ("-YYY", 0)),
    ("token: ended by an indirect call", ["MOV EBX,ESP", "CALL EAX", "MOV ESP,EBX", "RET"], ("----", None)),
    ("token: in esi, kept across a direct call whose callee keeps esi", ["MOV ESI,ESP", "CALL 0x2000", "MOV ESP,ESI", "RET"], ("Y-YY", 0)),
    ("token: in eax (no preservation summary), ended by a direct call", ["MOV EAX,ESP", "CALL 0x2000", "MOV ESP,EAX", "RET"], ("YYYY", None)),
    # D8: an upward move to an exact position drops the slots wholly below ESP
    ("D8: add esp drops the slot below", ["PUSH ESI", "ADD ESP,0x4", "SUB ESP,0x4", "POP ESI", "RET"], ("Y-YY", 0)),
    ("D8: lea esp,[esp+4] drops the slot below", ["PUSH ESI", "LEA ESP,[ESP + 0x4]", "LEA ESP,[ESP + -0x4]", "POP ESI", "RET"], ("Y-YY", 0)),
    ("D8: a slot beginning at ESP stays", ["PUSH ESI", "PUSH EAX", "ADD ESP,0x4", "POP ESI", "RET"], ("YYYY", 0)),
    ("D8: pop drops a slot below the popped one", ["PUSH EAX", "MOV dword ptr [ESP + -0x4],ESI", "POP EAX", "SUB ESP,0x8",
        "POP ESI", "ADD ESP,0x4", "RET"], ("Y-YY", 0)),
    ("D8 control: a downward move drops nothing", ["MOV dword ptr [ESP + -0x4],ESI", "SUB ESP,0x4", "POP ESI", "RET"], ("YYYY", 0)),
    ("D8: ebp-relative local dropped at mov esp,ebp", FRAME + ["SUB ESP,0x4", "MOV dword ptr [EBP + -0x4],ESI", "MOV ESP,EBP",
        "SUB ESP,0x4", "POP ESI", "POP EBP", "RET"], ("Y-YY", 0)),
    ("D8: leave drops the local, keeps the saved ebp", FRAME + ["SUB ESP,0x4", "MOV dword ptr [EBP + -0x4],ESI", "LEAVE",
        "SUB ESP,0x8", "POP ESI", "ADD ESP,0x4", "RET"], ("Y-YY", 0)),
    # D9: direction of an exact restoration
    ("D9: equal restoration drops nothing", FRAME + ["MOV dword ptr [EBP + -0x4],ESI", "MOV ESP,EBP", "SUB ESP,0x4", "POP ESI",
        "POP EBP", "RET"], ("YYYY", 0)),
    ("D9: exact downward move drops nothing", FRAME + ["MOV dword ptr [EBP + -0xc],ESI", "LEA ESP,[EBP + -0x8]", "SUB ESP,0x4",
        "POP ESI", "ADD ESP,0x8", "POP EBP", "RET"], ("YYYY", 0)),
    ("D9: unknown prior position = upward", FRAME + ["MOV dword ptr [EBP + -0xc],ESI", "AND ESP,0xfffffff3", "LEA ESP,[EBP + -0x8]",
        "SUB ESP,0x4", "POP ESI", "ADD ESP,0x8", "POP EBP", "RET"], ("Y-YY", 0)),
    ("D9: bounded prior, new may be above = upward", FRAME + ["MOV dword ptr [EBP + -0xc],ESI", "AND ESP,0xfffffff0",
        "LEA ESP,[EBP + -0x8]", "SUB ESP,0x4", "POP ESI", "ADD ESP,0x8", "POP EBP", "RET"], ("Y-YY", 0)),
    ("D9: bounded prior, new <= P_low = not above", FRAME + ["MOV dword ptr [EBP + -0x2c],ESI", "AND ESP,0xfffffff0",
        "LEA ESP,[EBP + -0x28]", "SUB ESP,0x4", "POP ESI", "ADD ESP,0x28", "POP EBP", "RET"], ("YYYY", 0)),
    # D8 at a bounded position: only when below for every permitted position
    ("D8 bounded: parent slots not below for every delta stay", FRAME + ["PUSH ESI", "AND ESP,0xfffffff0", "SUB ESP,0x20",
        "ADD ESP,0x20", "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("YYYY", 0)),
    ("D8 bounded: parent slots below for every delta go", FRAME + ["PUSH ESI", "AND ESP,0xfffffff0", "ADD ESP,0x40",
        "LEA ESP,[EBP + -0x4]", "POP ESI", "POP EBP", "RET"], ("Y-Y-", 0)),
]
ARGS = [
    ("arg: esp-relative load", ["MOV EAX,dword ptr [ESP + 0x4]"] + USE("EAX", 8) + ["RET"], [(A1, 8, "r")]),
    ("arg: esp-relative load after sub esp", ["SUB ESP,0x8", "MOV EAX,dword ptr [ESP + 0xc]"] + USE("EAX", 8) + ["ADD ESP,0x8", "RET"], [(A1, 8, "r")]),
    ("arg: esp-relative load after a proven call gives none", ["CALL 0x2000", "MOV EAX,dword ptr [ESP + 0x4]"] + USE("EAX", 8) + ["RET"], []),
    ("arg: loaded before a call, kept in a preserved register", ["MOV EDI,dword ptr [ESP + 0x4]", "CALL 0x2000"] + USE("EDI", 8) + ["RET"], [(A1, 8, "r")]),
    ("arg: ebp-relative load", FRAME + ["MOV EAX,dword ptr [EBP + 0x8]"] + USE("EAX", 0xc) + ["POP EBP", "RET"], [(A1, 0xc, "r")]),
    ("arg: ebp-relative load after a proven call gives none", FRAME + ["CALL 0x2000", "MOV EAX,dword ptr [EBP + 0x8]"] + USE("EAX", 0xc) + ["POP EBP", "RET"], []),
    ("arg: ebp-relative load after an indirect call gives none", FRAME + ["CALL EAX", "MOV EAX,dword ptr [EBP + 0x8]"] + USE("EAX", 0xc) + ["POP EBP", "RET"], []),
    ("arg: unknown esp change alone keeps ebp-relative arguments", FRAME + ["AND ESP,0xfffffff3", "MOV EAX,dword ptr [EBP + 0x8]"] + USE("EAX", 8) + ["RET"], [(A1, 8, "r")]),
    ("arg: D7 push through unknown ESP ends them", FRAME + ["AND ESP,0xfffffff3", "PUSH EAX", "MOV EAX,dword ptr [EBP + 0x8]"] + USE("EAX", 8) + ["RET"], []),
    ("arg: before and after a ret-4 call", ["MOV EAX,dword ptr [ESP + 0x4]"] + USE("EAX", 4) + ["PUSH EAX", "CALL 0x2100",
        "MOV EAX,dword ptr [ESP + 0x8]"] + USE("EAX", 0x10) + ["RET"], [(A1, 4, "r")]),
]
LOSS = [
    ("loss: D8 wording", ["PUSH ESI", "MOV ESI,EAX", "ADD ESP,0x4", "RET"], [(V.DROP_BELOW, 0x1002)]),
    ("loss: leaving a region wording", FRAME + ["AND ESP,0xfffffff0", "PUSH ESI", "MOV ESI,EAX", "MOV ESP,EBP", "POP EBP", "RET"],
        [(V.DROP_REGION, 0x1005)]),
    ("loss: at a call the cause is the call", ["PUSH ESI", "MOV ESI,EAX", "CALL 0x2000", "ADD ESP,0x4", "RET"], [("call", 0x1002)]),
    ("loss: a pop consuming the slot stays a write", ["PUSH ESI", "MOV ESI,EAX", "POP EAX", "RET"], [("write", 0x1002)]),
]

bad = n = 0
for cases, f in ((SUMMARY, summary), (ARGS, accesses), (LOSS, losses)):
    for name, lines, want in cases:
        got = f(lines); ok = got == want; bad += not ok; n += 1
        print(("OK   " if ok else "FAIL ") + name + ("" if ok else f"   got {got} want {want}"))
assert V.DROP_REGION == "tracker dropped slot provenance"
assert V.DROP_BELOW == "tracker dropped slot provenance: slot lies below restored ESP"
print(f"{n - bad}/{n} OK")
sys.exit(1 if bad else 0)
