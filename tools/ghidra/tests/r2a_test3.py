"""Leaving a stack region (reviewer's ruling 2026-11-13): bounded alignment, a temporary slot in the aligned area,
exact restore, a slot kept in the restored region, a slot dropped from the exited region (loss wording), an
ebp-relative value kept. Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r2a_test3.py"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import desc_flow as D

B = 0x1000
PRO = "55 8b ec 83 ec 10"                 # push ebp; mov ebp,esp; sub esp,0x10        (esp = E-20)
SAVE = "89 4d f4"                         # mov [ebp-0xc], ecx   this in the restored region (E-16)
ALIGN = "83 e4 f0"                        # and esp, -16          child epoch
TMP = "51"                                # push ecx              this in a temporary slot of the aligned area
KILL = "33 c9"                            # xor ecx, ecx          ecx no longer holds this
RESTORE_LEA = "8d 65 f0"                  # lea esp, [ebp-0x10]   exact restore to E-20
RESTORE_MOV = "8b e5"                     # mov esp, ebp          exact restore to E-4
RD_THIS = "8b 45 f4 8b 50 08"             # mov eax,[ebp-0xc]; mov edx,[eax+8]
RD_ARG = "8b 45 08 8b 50 08"              # mov eax,[ebp+8];   mov edx,[eax+8]
EPI = "8b e5 5d c3"
CASES = [
    # name, bytes, value expected to be read at +8 (or None), value expected lost with the provenance wording
    ("only copy in aligned area -> lea restore: this dropped (provenance)",
     PRO + f" {ALIGN} {TMP} {KILL} {RESTORE_LEA} " + EPI, None, ("this",)),
    ("slot in restored region kept across align + temp + lea restore",
     PRO + f" {SAVE} {ALIGN} {TMP} {KILL} {RESTORE_LEA} {RD_THIS} " + EPI, ("this",), None),
    ("ebp-relative arg1 kept across align + temp + mov esp,ebp restore",
     PRO + f" {ALIGN} {TMP} {RESTORE_MOV} {RD_ARG} 5d c3", ("arg", 1), None),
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
    if want_drop:
        ok = ok and any(v == want_drop and c == "tracker dropped slot provenance" for v, c, _ in lost)
        ok = ok and not any(v == want_drop and c == "write" and at == B + len(code) - 0 for v, c, at in lost)
    bad += not ok
    print(f"{'OK ' if ok else 'BAD'} {name}: reads={read} lost={[(v, c, hex(at)) for v, c, at in lost]}")
print("BAD:", bad)
