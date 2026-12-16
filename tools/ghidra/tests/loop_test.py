"""Tool-side cases for the loop-family finding (2026-11-13): the summary block graph must give `loop` / `loope` /
`loopne` their target edge (LOOP_FAMILY_DIRECT_JUMP of the adopted mapping). Raw bytes, expectations derived by hand.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\loop_test.py [desc_flow file]"""
import sys, importlib.util
GH = str(__import__("pathlib").Path(__file__).resolve().parents[1]); sys.path.insert(0, GH)
mod = sys.argv[1] if len(sys.argv) > 1 else GH + r"\desc_flow.py"
sp = importlib.util.spec_from_file_location("desc_flow_under_test", mod); F = importlib.util.module_from_spec(sp); sp.loader.exec_module(F)
BASE = 0x400000; E = BASE + 0x1000


def summ(code):
    img = bytearray(0x10000); img[E - BASE:E - BASE + len(code)] = code
    ctx = {"img": img, "B": BASE, "body": {E: [(E, E + len(code) - 1)]}}
    return F.Summaries(ctx, {E}).get(E), ctx


CASES = [
    # name, bytes, expected (cleanup, pres ebx esi edi ebp, returns), expected entry-reachable instruction count
    ("loop to a block that clears ebx: ebx not preserved", bytes.fromhex("e201c3" "31db" "c3"), (0, "-YYY", True), 4),
    ("loope to a block that clears esi", bytes.fromhex("e101c3" "31f6" "c3"), (0, "YY-Y"[:1] + "-YY", True), 4),
    ("loopne to a ret 8: cleanups disagree", bytes.fromhex("e001c3" "c20800"), (None, "YYYY", True), 3),
    ("loop back edge with a push in the loop body: no proven position", bytes.fromhex("50" "e2fd" "c3"), (None, None, None), 3),
    ("control: jecxz to a block that clears ebx (already handled)", bytes.fromhex("e301c3" "31db" "c3"), (0, "-YYY", True), 4),
    ("control: loop whose target is its own fall-through", bytes.fromhex("e200c3"), (0, "YYYY", True), 2),
]
ok_all = True
for name, code, (cl, pres, ret), n in CASES:
    s, ctx = summ(code)
    got = (s["cleanup"], "".join("Y" if s["pres"][r] else "-" for r in F.SAVED), s["returns"])
    reach = len(F.reached(F.decode(ctx, E)))
    ok = got[0] == cl and (pres is None or got[1] == pres) and (ret is None or got[2] == ret or name.startswith("loop back")) and reach == n
    if name.startswith("loop back"): ok = got[0] is None and reach == n
    ok_all &= ok
    print(("OK  " if ok else "FAIL"), name, "| got", got, "reason", s["reason"], "reached", reach, "| expected", (cl, pres, ret), n)
print("ALL OK" if ok_all else "FAILURES")
sys.exit(0 if ok_all else 1)
