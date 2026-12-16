"""D8 slots left below ESP (reviewer's ruling 2026-11-13): the six required cases.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r2a_test4.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D

B = 0x1000
BELOW = D.DROP_BELOW
PRO = "55 8b ec 83 ec 08"                 # push ebp; mov ebp,esp; sub esp,8
CASES = [
    # name, bytes, expected read value (None = no read of +8), expected D8 loss of this value (or None)
    ("1 [ebp-4] local dropped after mov esp,ebp (D8 wording)",
     PRO + " 89 4d fc 33 c9 8b e5 8b 45 fc 8b 50 08 5d c3", None, ("this",)),
    ("3 arg1 [ebp+8] retained after mov esp,ebp",
     PRO + " 8b e5 8b 45 08 8b 50 08 5d c3", ("arg", 1), None),
    ("4 esp temp dropped after add esp,4 (D8 wording)",
     "51 33 c9 83 c4 04 8b 44 24 fc 8b 50 08 c3", None, ("this",)),
    ("5 negative: slot below esp kept across a downward move (sub esp,4)",
     "89 4c 24 f8 33 c9 83 ec 04 8b 44 24 fc 8b 50 08 83 c4 04 c3", ("this",), None),
    ("6a bounded: parent slot below every permitted esp -> dropped",
     "55 8b ec 83 ec 20 89 4d e4 33 c9 83 e4 f0 83 ec 10 83 c4 30 8b 45 e4 8b 50 08 8b e5 5d c3", None, ("this",)),
    ("6b bounded: parent slot not below every permitted esp -> kept",
     "55 8b ec 83 ec 20 89 4d e4 33 c9 83 e4 f0 83 ec 10 83 c4 14 8b 45 e4 8b 50 08 8b e5 5d c3", ("this",), None),
]
bad = 0
for name, hx, want_read, want_drop in CASES:
    code = bytes.fromhex(hx.replace(" ", ""))
    ctx = {"img": bytearray(code), "B": B, "body": {B: [(B, B + len(code) - 1)]}}
    acc, lost = [], []
    def rec(kind, *a):
        if kind == "access": acc.append(a)
        elif kind == "lost": lost.append(a)
    D.run(D.decode(ctx, B), "main", lambda t: None, {"ecx": ("this",)}, record=rec)
    read = [a[0] for a in acc if a[1] == 8]
    ok = (want_read in read) if want_read else not read
    if want_drop: ok = ok and any(v == want_drop and c == BELOW for v, c, _ in lost)
    bad += not ok
    print(f"{'OK ' if ok else 'BAD'} {name}: reads={read} lost={[(v, c[-20:], hex(at)) for v, c, at in lost]}")
# case 2: saved ebp at [ebp] retained after mov esp,ebp and consumed by pop ebp (callee summary: ebp preserved)
code = bytes.fromhex("558bec83ec088975fc8be55dc3")   # push ebp; mov ebp,esp; sub esp,8; mov [ebp-4],esi; mov esp,ebp; pop ebp; ret
ctx = {"img": bytearray(code), "B": B, "body": {B: [(B, B + len(code) - 1)]}}
s = D.Summaries(ctx, [B]).get(B); ok = s["pres"]["ebp"] and s["cleanup"] == 0
bad += not ok
print(f"{'OK ' if ok else 'BAD'} 2 saved ebp [ebp] retained, consumed by pop ebp: pres ebp={s['pres']['ebp']} cleanup={s['cleanup']}")
print("BAD:", bad)
