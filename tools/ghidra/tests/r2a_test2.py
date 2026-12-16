"""R2a description-mode checks (desc_flow): a tracked value in an ebp-relative slot, read back through ebp after
esp changes; includes the reviewer's D7 controls 1-4 (2026-11-13). PASS = the read of +0x8 through the reloaded
value is (or is not) recorded as expected. Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r2a_test2.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D

B = 0x1000
HEAD = "55 8b ec 83 ec 08 89 4d fc"      # push ebp; mov ebp,esp; sub esp,8; mov [ebp-4],ecx   (this at [ebp-4])
READ = "8b 45 fc 8b 50 08"               # mov eax,[ebp-4]; mov edx,[eax+8]
AREAD = "8b 45 08 8b 50 08"              # mov eax,[ebp+8]; mov edx,[eax+8]                      (arg1 at [ebp+8])
TAIL = "8b e5 5d c3"
UNK = "8b e0"                            # mov esp, eax: untrackable esp write
CALL = "e8 00 00 00 00"                  # direct call to a callee with a proven summary (PROVEN below)
PROVEN = {"pres": {r: True for r in D.SAVED}, "cleanup": 0, "returns": True, "reason": None}
CASES = [
    # ---- R2a cases
    ("unknown esp change (and 0xfffffff3): ebp slot kept", HEAD + " 83 e4 f3 " + READ + " " + TAIL, True),
    ("bounded and -16 then push 0: child write cannot overlap [ebp-4]", HEAD + " 83 e4 f0 6a 00 " + READ + " " + TAIL, True),
    ("lea esp,[esp+eax] then read", HEAD + " 8d 24 04 " + READ + " " + TAIL, True),
    ("ebp overwritten: no read", HEAD + " 83 e4 f3 8b e9 " + READ + " " + TAIL, False),
    ("mov esp,ebp: [ebp-4] below esp, dropped", HEAD + " 8b e5 " + READ + " 5d c3", False),
    # ---- reviewer's D7 controls
    ("C1 this@[ebp-4] -> mov esp,eax -> push: dropped", HEAD + f" {UNK} 6a 00 " + READ + " " + TAIL, False),
    ("C1 arg1@[ebp+8] -> mov esp,eax -> push: dropped", HEAD + f" {UNK} 6a 00 " + AREAD + " " + TAIL, False),
    ("C1 pushfd variant: dropped", HEAD + f" {UNK} 9c " + READ + " " + TAIL, False),
    ("C1 pushal variant: dropped", HEAD + f" {UNK} 60 " + READ + " " + TAIL, False),
    ("C1 explicit [esp] write: dropped", HEAD + f" {UNK} c7 04 24 00 00 00 00 " + READ + " " + TAIL, False),
    ("C1 pop only (reads): kept", HEAD + f" {UNK} 59 " + READ + " " + TAIL, True),
    ("C2 this@[ebp-4] -> mov esp,eax -> call: dropped", HEAD + f" {UNK} {CALL} " + READ + " " + TAIL, False),
    ("C2 arg1@[ebp+8] -> mov esp,eax -> call: dropped", HEAD + f" {UNK} {CALL} " + AREAD + " " + TAIL, False),
    ("C3 lea esp,[ebp-0x10] restore -> push: kept", HEAD + f" {UNK} 8d 65 f0 6a 00 " + READ + " " + TAIL, True),
    ("C3 mov esp,ebp restore -> push: arg1 kept", HEAD + f" {UNK} 8b e5 6a 00 " + AREAD + " " + TAIL, True),
    ("C3 lea esp,[ebp-0x10] restore -> call: removed by the call rule", HEAD + f" {UNK} 8d 65 f0 {CALL} " + READ + " " + TAIL, False, "call"),
    ("C3 mov esp,ebp restore -> call: arg1 removed by the call rule", HEAD + f" {UNK} 8b e5 {CALL} " + AREAD + " " + TAIL, False, "call"),
    ("C3 restore does not revive: push, restore, read", HEAD + f" {UNK} 6a 00 8b e5 " + AREAD + " " + TAIL, False),
    ("C4 bounded -16 -> push: kept (range rule)", HEAD + " 83 e4 f0 6a 00 " + READ + " " + TAIL, True),
    ("C4 bounded -16 -> call: removed by the call rule", HEAD + f" 83 e4 f0 {CALL} " + READ + " " + TAIL, False, "call"),
    ("call rule, entry epoch, proven callee: ebp slot removed", HEAD + f" {CALL} " + READ + " " + TAIL, False, "call"),
    ("call rule, entry epoch, proven callee: arg1 [ebp+8] removed", HEAD + f" {CALL} " + AREAD + " " + TAIL, False, "call"),
    ("call rule, entry epoch: esp-relative slot removed", "51 33 c9 " + CALL + " 8b 04 24 8b 50 08 59 c3", False, "call"),
    ("C4 bounded -16 -> write [esp+0x20]: wholly above, kept", HEAD + " 83 e4 f0 c7 44 24 20 00 00 00 00 " + READ + " " + TAIL, True),
    ("C4 bounded -16 -> write [esp+0xc]: may overlap, dropped", HEAD + " 83 e4 f0 c7 44 24 0c 00 00 00 00 " + READ + " " + TAIL, False),
]
bad = 0
for name, hx, want, *cause in CASES:
    code = bytes.fromhex(hx.replace(" ", ""))
    ctx = {"img": bytearray(code), "B": B, "body": {B: [(B, B + len(code) - 1)]}}
    ins = D.decode(ctx, B)
    acc, lost = [], []
    rec = lambda kind, *a: (acc if kind == "access" else lost).append((kind,) + a)
    D.run(ins, "main", lambda t: PROVEN, {"ecx": ("this",)}, record=rec)
    got = any(a[2] == 8 for a in acc)
    ok = got == want and (not cause or any(x[0] == "lost" and x[2] == cause[0] for x in lost))
    bad += not ok
    print(f"{'OK ' if ok else 'BAD'} {name}: {[(a[1], a[2]) for a in acc]} lost={dict(__import__('collections').Counter(x[2] for x in lost))}")
# summary: a register saved on the stack across a call is not proven preserved (v4 call rule)
# f at B: push esi; call g; pop esi; ret   g at B+0x10: ret (proven: preserves everything, cleanup 0)
code = bytes.fromhex("56e80a0000005ec3" + "cc" * 8 + "c3")
ctx = {"img": bytearray(code), "B": B, "body": {B: [(B, B + 7)], B + 0x10: [(B + 0x10, B + 0x10)]}}
S = D.Summaries(ctx, [B, B + 0x10]); s, g = S.get(B), S.get(B + 0x10)
ok = g["cleanup"] == 0 and all(g["pres"].values()) and s["pres"]["esi"] is False and s["cleanup"] == 0; bad += not ok
print(f"{'OK ' if ok else 'BAD'} summary: esi saved across a call to a proven callee not proven preserved: "
      f"callee pres={g['pres']} caller pres esi={s['pres']['esi']} cleanup={s['cleanup']}")
print("BAD:", bad)
