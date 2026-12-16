"""R3c2 tool test (read-only): desc_flow against the reviewer's rulings on the four R3c readings (2026-11-13).
Expected results derived by hand from the amended DRAFT v4 text. Byte-encoded; callee G = `ret`.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r3c2_tool_test.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D
B, G = 0x1000, 0x1100
FRAME = "55 8b ec"
USE = "8b 50 08"                   # mov edx, [eax+8]


def call(at): return "e8 " + (G - (B + at + 5)).to_bytes(4, "little", signed=True).hex(" ")


def ctx_of(hx):
    code = bytes.fromhex(hx.replace(" ", ""))
    img = bytearray(code) + bytearray(b"\xcc" * (G - B - len(code))) + bytearray(b"\xc3")
    return {"img": img, "B": B, "body": {B: [(B, B + len(code) - 1)], G: [(G, G)]}}


def run(hx):
    ctx = ctx_of(hx); S = D.Summaries(ctx, [B, G]); got = []
    D.run(D.decode(ctx, B), "main", S.get, {"ecx": "this", "esi": ("in", "esi")}, record=lambda *a: got.append(a))
    return got


def reads8(hx): return sorted({a[1] for a in run(hx) if a[0] == "access" and a[2] == 8 and a[1] != "this"}, key=repr)
def losses(hx): return sorted((a[2], a[3] - B) for a in run(hx) if a[0] == "lost" and a[1] == ("in", "esi"))
def summary(hx):
    s = D.Summaries(ctx_of(hx), [B, G]).get(B)
    return "".join("Y" if s["pres"][r] else "-" for r in D.SAVED), s["cleanup"]


A1, A2 = [("arg", 1)], [("arg", 2)]
ARGS = [
    ("D8 arg: two pops leave arg1 wholly below ESP", "59 5a 8b 44 24 fc" + USE + "c3", []),
    ("D8 arg: arg1 beginning at ESP is retained", "83 c4 04 8b 04 24" + USE + "c3", A1),
    ("D8 arg: arg1 dropped, arg2 at ESP retained", "83 c4 08 8b 04 24" + USE + "c3", A2),
    ("D8 arg: moving back down does not re-establish arg1", "83 c4 08 83 ec 08 8b 44 24 04" + USE + "c3", []),
    ("D8 arg: sub esp,-8 is an upward move too", "83 ec f8 83 ec 08 8b 44 24 04" + USE + "c3", []),
    ("D8 arg: lea esp,[esp+8] is an upward move too", "8d 64 24 08 83 ec 08 8b 44 24 04" + USE + "c3", []),
    ("D8 arg: popfd is an upward move too", "9d 9d 83 ec 08 8b 44 24 04" + USE + "c3", []),
    ("D8 arg: [ebp+8] survives mov esp,ebp (byte-range test)", FRAME + "83 ec 08 8b e5 8b 45 08" + USE + "5d c3", A1),
    ("D8 arg: lea esp,[ebp+0xc] leaves arg1 below ESP", FRAME + "8d 65 0c 8b 45 08" + USE + "c3", []),
]
LOSS = [
    ("loss: unknown ESP change = untrackable ESP write, at its instruction", "56 8b f0 83 e4 f3 c3", [(D.DROP_UNKNOWN, 3)]),
    ("loss: unknown ESP change keeps the ebp-relative slot; the D7 push is a write through unknown ESP (R3f1 ruling 4)", FRAME + "83 ec 04 89 75 fc 8b f0 83 e4 f3 50 c3", [(D.DROP_D7, 14)]),
    ("precedence: a call reports the call", "56 8b f0" + call(3) + "c3", [("call", 3)]),
    ("precedence: an escape reports the escape", "56 8b f0 8b dc c3", [("stack-address escape", 3)]),
    ("precedence: below-ESP at a restore (slot of the entry epoch)", FRAME + "56 8b f0 83 e4 f0 8b e5 5d c3", [(D.DROP_BELOW, 9)]),
    ("loss: leaving a region", FRAME + "83 e4 f0 56 8b f0 8b e5 5d c3", [(D.DROP_REGION, 9)]),
]
SUMMARY = [
    ("16-bit push then add esp,4 is not balanced (push ax moves 2)", "66 50 83 c4 04 c3", ("----", None)),
    ("16-bit push / pop pair", "66 50 66 58 c3", ("YYYY", 0)),
    ("16-bit push then add esp,2", "66 50 83 c4 02 c3", ("YYYY", 0)),
]
bad = n = 0
for cases, f in ((ARGS, reads8), (LOSS, losses), (SUMMARY, summary)):
    for name, hx, want in cases:
        got = f(hx); ok = got == want; bad += not ok; n += 1
        print(("OK   " if ok else "FAIL ") + name + ("" if ok else f"   got {got} want {want}"))
print(f"{n - bad}/{n} OK")
sys.exit(1 if bad else 0)
