"""R2e part 1 test (read-only): desc_flow against the three R3b rulings and the exact-only clarification of the
Rev 1.37 DRAFT v4 text (Unknown-ESP epoch, Position token, Incoming argument positions). Expected results are derived
by hand from the text. Byte-encoded functions; callee G = `ret` (preserves everything, cleanup 0).
  summary cases: (preserved ebx/esi/edi/ebp, cleanup) of the function at B
  main cases:    whether a read of +0x8 through the reloaded value is recorded (ecx = this at entry, arg1 at [esp+4])
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r2e_test.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D

B, G = 0x1000, 0x1100
FRAME = "55 8b ec"                # push ebp; mov ebp, esp
UNK = "83 e4 f3"                  # and esp, 0xfffffff3: unknown esp change
AL16 = "83 e4 f0"                 # and esp, -16: bounded alignment
RESTORE = "8b e5 5d c3"           # mov esp, ebp; pop ebp; ret


def call(at):                     # e8 rel32 to G, placed at offset `at`
    return "e8 " + (G - (B + at + 5)).to_bytes(4, "little", signed=True).hex(" ")


def ctx_of(hx):
    code = bytes.fromhex(hx.replace(" ", ""))
    img = bytearray(code) + bytearray(b"\xcc" * (G - B - len(code))) + bytearray(b"\xc3")
    return {"img": img, "B": B, "body": {B: [(B, B + len(code) - 1)], G: [(G, G)]}}


def summary(hx):
    s = D.Summaries(ctx_of(hx), [B, G]).get(B)
    return "".join("Y" if s["pres"][r] else "-" for r in D.SAVED), s["cleanup"]


def reads8(hx):
    ctx = ctx_of(hx); S = D.Summaries(ctx, [B, G]); acc = []
    D.run(D.decode(ctx, B), "main", S.get, {"ecx": "this"}, record=lambda k, *a: acc.append(a) if k == "access" else None)
    return sorted({a[0] for a in acc if a[1] == 8}, key=repr)


def n(hx): return len(bytes.fromhex(hx.replace(" ", "")))


SUMMARY = [
    # Unknown-ESP epoch: no slot is created or resolved, push creates none, pop restores none, mov ebp,esp gives none
    ("unknown epoch: push esi; mov esi,[esp] recovers nothing", FRAME + UNK + "56 8b 34 24" + RESTORE, ("Y-Y-", 0)),
    ("unknown epoch: push esi; pop esi restores nothing", FRAME + UNK + "56 5e" + RESTORE, ("Y-Y-", 0)),
    ("unknown epoch: mov [esp],esi; mov esi,[esp] recovers nothing", FRAME + UNK + "89 34 24 8b 34 24" + RESTORE, ("Y-Y-", 0)),
    ("unknown epoch: mov ebp,esp gives no position", UNK + "8b ec 8b e5 c3", ("YYY-", None)),
    ("unknown epoch: [ebp-4] store after mov ebp,esp is no slot", UNK + "8b ec 89 75 fc 8b 75 fc 8b e5 c3", ("Y-Y-", None)),
    # Position token
    ("token: mov ebx,esp; mov esp,ebx", "53 8b dc 83 ec 08 8b e3 5b c3", ("-YYY", 0)),
    ("token: positive, taken before the alignment", "8b dc 83 e4 f0 83 ec 10 8b e3 c3", ("-YYY", 0)),
    ("token: mov ebx,ebp gives none", FRAME + "8b dd 8b e3 5d c3", ("-YY-", None)),
    ("token: not copied by mov edi,ebx", "8b dc 8b fb 8b e7 c3", ("-Y-Y", None)),
    ("token: lea ebx,[esp] gives none", "8d 1c 24 8b e3 c3", ("-YYY", None)),
    ("token: ended by a write of the register", "8b dc 83 c3 04 8b e3 c3", ("-YYY", None)),
    # amendment 10 (ruling 2026-11-15, Q1 B refined): a direct call whose callee keeps ebx keeps the token (until then
    # this case read "token: ended by a call that preserves ebx", expected ("-YYY", None), by the R3b text)
    ("token: kept across a direct call that preserves ebx (amendment 10)", "8b dc " + call(2) + " 8b e3 c3", ("-YYY", 0)),
    ("token: ended by an indirect call", "8b dc ff d0 8b e3 c3", ("----", None)),
    ("token: none in an unknown-ESP epoch", UNK + "8b dc 8b e3 c3", ("-YYY", None)),
    # exact-only: a bounded position gives neither a token nor a frame position
    ("bounded: and esp,-16; mov ebx,esp; mov esp,ebx", AL16 + "8b dc 8b e3 c3", ("-YYY", None)),
    ("bounded: and esp,-16; mov ebp,esp; mov esp,ebp", AL16 + "8b ec 8b e5 c3", ("YYY-", None)),
    ("bounded: token inside a frame, exact restore through ebp", FRAME + AL16 + "8b dc 83 ec 10 8b e3" + RESTORE, ("-YY-", 0)),
]
A_ESP = "8b 44 24 04 8b 50 08"    # mov eax,[esp+4]; mov edx,[eax+8]
A_EBP = "8b 45 08 8b 50 08"       # mov eax,[ebp+8]; mov edx,[eax+8]
A1 = [("arg", 1)]
ARGS = [
    ("arg: esp-relative load", A_ESP + "c3", A1),
    ("arg: esp-relative load after a call gives none", call(0) + A_ESP + "c3", []),
    ("arg: loaded before a call, kept in a preserved register", "8b 7c 24 04" + call(4) + "8b 57 08 c3", A1),
    ("arg: ebp-relative load", FRAME + A_EBP + "5d c3", A1),
    ("arg: ebp-relative load after a call gives none", FRAME + call(3) + A_EBP + "5d c3", []),
    ("arg: ebp-relative load after an indirect call gives none", FRAME + "ff d0" + A_EBP + "5d c3", []),
    ("arg: unknown esp change alone keeps ebp-relative arguments", FRAME + UNK + A_EBP + RESTORE, A1),
    ("arg: D7 push through unknown ESP ends them", FRAME + UNK + "50" + A_EBP + RESTORE, []),
    ("arg: D7 call through unknown ESP ends them", FRAME + UNK + call(6) + A_EBP + RESTORE, []),
    ("arg: escape ends them", "8d 04 24" + A_ESP + "c3", []),
]

bad = cnt = 0
for cases, f in ((SUMMARY, summary), (ARGS, reads8)):
    for name, hx, want in cases:
        got = f(hx); ok = got == want; bad += not ok; cnt += 1
        print(("OK   " if ok else "FAIL ") + name + ("" if ok else f"   got {got} want {want}"))
print(f"{cnt - bad}/{cnt} OK")
sys.exit(1 if bad else 0)
