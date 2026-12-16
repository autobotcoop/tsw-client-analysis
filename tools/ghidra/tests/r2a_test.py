"""R2a synthetic checks of desc_flow position rules (summary path). Each case: hex bytes -> expected (cleanup, pres)."""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D

B = 0x1000
P = "55 8b ec"            # push ebp; mov ebp, esp
E = "8b e5 5d c3"         # mov esp, ebp; pop ebp; ret
L = "c9 c3"               # leave; ret
CASES = [
    # name, bytes, expected ebp preserved, expected cleanup
    ("and -16 + mov esp,ebp", P + " 83 e4 f0 56 5e" + " " + E, True, 0),
    ("and -16 + leave", P + " 83 e4 f0 56 5e " + L, True, 0),
    ("and -0x2000 (> 0x1000, no cap)", P + " 81 e4 00 e0 ff ff 56 5e " + E, True, 0),
    ("and -1 no-op, esi kept", "56 83 e4 ff 5e c3", None, 0),
    ("lea esp,[esp] no-op", "56 8d 24 24 5e c3", None, 0),
    ("lea esp,[esp+4] after push", "50 8d 64 24 04 c3", None, 0),
    ("lea esp,[esp-0x20]; add esp,0x20", "56 8d 64 24 e0 83 c4 20 5e c3", None, 0),
    ("lea esp,[ebp] epilogue", P + " 83 ec 10 8d 65 00 5d c3", True, 0),
    ("lea esp,[ebp-4] + pop esi", "55 8b ec 56 83 ec 10 8d 65 fc 5e 5d c3", True, 0),
    ("lea esp,[esp+eax] -> fail", P + " 8d 24 04 " + E, True, 0),           # mov esp,ebp restores anyway
    ("lea esp,[esp+eax] no frame -> fail", "56 8d 24 04 5e c3", None, None),
    ("and 0xfffffff3 (not -2^k) no frame", "56 83 e4 f3 5e c3", None, None),
    ("ebp changed before mov esp,ebp", P + " 83 e4 f0 8b e9 " + E, False, None),
    ("and sp,-16 (16-bit) no frame", "56 66 83 e4 f0 5e c3", None, None),
]

for name, hx, want_ebp, want_cl in CASES:
    code = bytes.fromhex(hx.replace(" ", ""))
    ctx = {"img": bytearray(code), "B": B, "body": {B: [(B, B + len(code) - 1)]}}
    s = D.Summaries(ctx, [B]).get(B)
    pres_esi = s["pres"]["esi"]; pres_ebp = s["pres"]["ebp"]
    ok = s["cleanup"] == want_cl and (want_ebp is None or pres_ebp == want_ebp)
    if want_ebp is None and want_cl is not None: ok = ok and pres_esi
    print(f"{'OK ' if ok else 'BAD'} {name:40s} cleanup={s['cleanup']} ebp={pres_ebp} esi={pres_esi} reason={s['reason']}")
