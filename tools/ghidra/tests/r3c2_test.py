"""R3c2 test (read-only): the verifier against the reviewer's rulings on the four R3c readings (2026-11-13): D8 at
every exact upward move, D8 on incoming argument positions, the unknown-ESP-change loss point, the primary-cause
precedence. Expected results derived by hand from the amended DRAFT v4 text. Helpers come from r3c_test.py.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r3c2_test.py"""
import sys
src = open(str(__import__("pathlib").Path(__file__).resolve().parent / "r3c_test.py"), encoding="utf-8").read()
exec(src.split("\nSUMMARY = [")[0])
A2 = ("arg", 2)
L = lambda r, d: "MOV EAX,dword ptr [" + r + (f" + {d}" if d else "") + "]"
ARGS = [
    # entry: esp = 0, argument k at bytes 4k..4k+3
    ("D8 arg: two pops leave arg1 wholly below ESP", ["POP ECX", "POP EDX", L("ESP", "-0x4")] + USE("EAX", 8) + ["RET"], []),
    ("D8 arg: arg1 beginning at ESP is retained", ["ADD ESP,0x4", L("ESP", "")] + USE("EAX", 8) + ["RET"], [(A1, 8, "r")]),
    ("D8 arg: arg1 dropped, arg2 at ESP retained", ["ADD ESP,0x8", L("ESP", "")] + USE("EAX", 8) + ["RET"], [(A2, 8, "r")]),
    ("D8 arg: moving back down does not re-establish arg1", ["ADD ESP,0x8", "SUB ESP,0x8", L("ESP", "0x4")] + USE("EAX", 8) + ["RET"], []),
    ("D8 arg: sub esp,-8 is an upward move too", ["SUB ESP,-0x8", "SUB ESP,0x8", L("ESP", "0x4")] + USE("EAX", 8) + ["RET"], []),
    ("D8 arg: lea esp,[esp+8] is an upward move too", ["LEA ESP,[ESP + 0x8]", "SUB ESP,0x8", L("ESP", "0x4")] + USE("EAX", 8) + ["RET"], []),
    ("D8 arg: [ebp+8] survives mov esp,ebp (byte-range test)", FRAME + ["SUB ESP,0x8", "MOV ESP,EBP", L("EBP", "0x8")] + USE("EAX", 8) + ["POP EBP", "RET"], [(A1, 8, "r")]),
    ("D8 arg: lea esp,[ebp+0xc] leaves arg1 below ESP", FRAME + ["LEA ESP,[EBP + 0xc]", L("EBP", "0x8")] + USE("EAX", 8) + ["RET"], []),
]
LOSS = [
    ("loss: unknown ESP change = untrackable ESP write, at its instruction", ["PUSH ESI", "MOV ESI,EAX", "AND ESP,0xfffffff3", "RET"], [(V.DROP_UNKNOWN, 0x1002)]),
    ("loss: unknown ESP change keeps the ebp-relative slot; the D7 push is a write", FRAME + ["SUB ESP,0x4", "MOV dword ptr [EBP + -0x4],ESI",
        "MOV ESI,EAX", "AND ESP,0xfffffff3", "PUSH EAX", "RET"], [(V.DROP_D7, 0x1006)]),      # R3f1 ruling 4: generic D7 wording
    ("precedence: a call that also moves ESP above the slot reports the call", ["PUSH ESI", "MOV ESI,EAX", "CALL 0x2100", "RET"], [("call", 0x1002)]),
    ("precedence: an escape reports the escape", ["PUSH ESI", "MOV ESI,EAX", "MOV EBX,ESP", "RET"], [("stack-address escape", 0x1002)]),
    ("precedence: below-ESP before region (slot of the entry epoch, left below at a restore)", FRAME + ["PUSH ESI", "MOV ESI,EAX", "AND ESP,0xfffffff0",
        "MOV ESP,EBP", "POP EBP", "RET"], [(V.DROP_BELOW, 0x1005)]),
]
bad = n = 0
for cases, f in ((ARGS, accesses), (LOSS, losses)):
    for name, lines, want in cases:
        got = f(lines); ok = got == want; bad += not ok; n += 1
        print(("OK   " if ok else "FAIL ") + name + ("" if ok else f"   got {got} want {want}"))
assert V.DROP_UNKNOWN == "tracker dropped slot provenance: untrackable ESP write"
assert V.PRECEDENCE == ("call", "stack-address escape", V.DROP_SEGPUSH, V.DROP_UNKNOWN, V.DROP_D7, V.DROP_BELOW, V.DROP_REGION)   # six causes, merge outside (R3f1 ruling 1)
print(f"{n - bad}/{n} OK")
sys.exit(1 if bad else 0)
