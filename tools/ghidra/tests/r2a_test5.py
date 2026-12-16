"""D9 direction of an exact ESP restoration (reviewer's confirmation 2026-11-13): the seven required controls.
Frame: push ebp; mov ebp,esp; sub esp,8 -> ebp = E-4, esp = E-12. Each case leaves `this` only in one stack slot
(ecx zeroed), restores esp exactly, then reads the slot back. Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r2a_test5.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D

B = 0x1000
PRO = "55 8b ec 83 ec 08"
Z = "33 c9"                              # xor ecx, ecx
EPI = "8b e5 5d c3"
CASES = [
    # name, bytes, slot read back (True) or dropped by D8 (False)
    ("1 exact upward (E-12 -> E-4): [ebp-8] dropped",
     PRO + f" 89 4d f8 {Z} 8b e5 8b 45 f8 8b 50 08 5d c3", False),
    ("2 exact equal (E-12 -> lea esp,[ebp-8] = E-12): [esp-4] kept",
     PRO + f" 89 4c 24 fc {Z} 8d 65 f8 8b 44 24 fc 8b 50 08 " + EPI, True),
    ("3 exact downward (E-12 -> lea esp,[ebp-0xc] = E-16): [E-20] kept",
     PRO + f" 89 4c 24 f8 {Z} 8d 65 f4 8b 44 24 fc 8b 50 08 " + EPI, True),
    ("4 bounded prior [E-27,E-12], P_new = E-32 <= P_low: [ebp-0x24] kept",
     PRO + f" 83 e4 f0 89 4d dc {Z} 8d 65 e4 8b 45 dc 8b 50 08 " + EPI, True),
    ("5 bounded prior [E-27,E-12], P_new = E-24 > P_low: upward, [ebp-0x24] dropped",
     PRO + f" 83 e4 f0 89 4d dc {Z} 8d 65 ec 8b 45 dc 8b 50 08 " + EPI, False),
    ("6 unknown prior (mov esp,eax) then mov esp,ebp: upward, [ebp-8] dropped",
     PRO + f" 89 4d f8 {Z} 8b e0 8b e5 8b 45 f8 8b 50 08 5d c3", False),
    ("7 non-comparable prior (merge of unequal positions) then mov esp,ebp: upward, [ebp-8] dropped",
     PRO + f" 89 4d f8 {Z} 85 c0 74 02 6a 00 8b e5 8b 45 f8 8b 50 08 5d c3", False),
    # controls without the restore: the slot is still there (shows the drop comes from the restore)
    ("6' unknown prior, no restore: [ebp-8] kept (D2)",
     PRO + f" 89 4d f8 {Z} 8b e0 8b 45 f8 8b 50 08 " + EPI, True),
    ("7' merge of unequal positions, no restore: [ebp-8] kept",
     PRO + f" 89 4d f8 {Z} 85 c0 74 02 6a 00 8b 45 f8 8b 50 08 " + EPI, True),
]
bad = 0
for name, hx, want in CASES:
    code = bytes.fromhex(hx.replace(" ", ""))
    ctx = {"img": bytearray(code), "B": B, "body": {B: [(B, B + len(code) - 1)]}}
    acc, lost = [], []
    def rec(kind, *a):
        if kind == "access": acc.append(a)
        elif kind == "lost": lost.append(a)
    D.run(D.decode(ctx, B), "main", lambda t: None, {"ecx": ("this",)}, record=rec)
    got = any(a[0] == ("this",) and a[1] == 8 for a in acc)
    ok = got == want
    if not want: ok = ok and any(v == ("this",) and c == D.DROP_BELOW for v, c, _ in lost)
    bad += not ok
    print(f"{'OK ' if ok else 'BAD'} {name}: read={got} lost={[(c[-24:], hex(at)) for v, c, at in lost if v == ('this',)]}")
print("BAD:", bad)
