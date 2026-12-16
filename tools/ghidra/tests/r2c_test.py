"""R2c: this-at-entry v4 clarification (zeroing idiom = write, read-modify-write = read) and negative `this`
displacements (description-only; never lea, never arg/live-in; only while the base holds the entry this).
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\r2c_test.py   (from C:\\TSW_Analysis\\ghidra_work)"""
import sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[1]))
import capstone
import desc_flow as D
import describe_functions as DF

B = 0x1000
bad = 0


def track(hx):
    code = bytes.fromhex(hx.replace(" ", ""))
    ctx = {"img": bytearray(code), "B": B, "body": {B: [(B, B + len(code) - 1)]}}
    acc = []
    D.run(D.decode(ctx, B), "main", lambda t: None, {"ecx": "this", "edi": ("in", "edi")},
          record=lambda kind, *a: acc.append(a[:3]) if kind == "access" else None)
    return acc


def check(name, ok, got):
    global bad
    bad += not ok
    print(f"{'OK ' if ok else 'BAD'} {name}: {got}")


# ---- negative this displacements (tracker) -------------------------------------------------------------------------
TR = [
    ("direct [ecx-4] read", "8b 41 fc c3", [("this", -4, "r")]),
    ("direct [ecx-0x10] write", "89 41 f0 c3", [("this", -0x10, "w")]),
    ("direct [ecx-8] read-modify-write", "01 41 f8 c3", [("this", -8, "rw")]),
    ("copied this (mov esi, ecx) [esi-4]", "8b f1 8b 46 fc c3", [("this", -4, "r")]),
    ("positive control [ecx+0x14]", "8b 41 14 c3", [("this", 0x14, "r")]),
    ("NEG lea eax, [ecx-4]: no access", "8d 41 fc c3", []),
    ("NEG ecx clobbered (xor ecx, ecx)", "33 c9 8b 41 fc c3", []),
    ("NEG ecx adjusted (sub ecx, 8)", "83 e9 08 8b 41 fc c3", []),
    ("NEG ecx after a call without summary", "e8 00 00 00 00 8b 41 fc c3", []),
    ("NEG arg1 negative [eax-4]: not reported", "8b 44 24 04 8b 50 fc c3", []),
    ("NEG live-in edi [edi-4]: not reported", "8b 47 fc c3", []),
    ("live-in control [edi+4]", "8b 47 04 c3", [(("in", "edi"), 4, "r")]),
]
for name, hx, want in TR:
    got = track(hx)
    check(name, got == want, got)

# ---- this at entry (v4) ---------------------------------------------------------------------------------------------
TE = [
    ("movmskps ecx, xmm0 = write", "0f 50 c8 8b 01 c3", False),
    ("cvttss2si ecx, xmm1 = write", "f3 0f 2c c9 8b 01 c3", False),
    ("bsr ecx, eax = write", "0f bd c8 8b 01 c3", False),
    # D10 (reviewer ruling 2026-11-13): the scan stops BEFORE the boundary instruction
    ("D10 call ecx at the boundary: not scanned", "ff d1 c3", False),
    ("D10 jmp ecx at the boundary: not scanned", "ff e1", False),
    ("D10 jmp [ecx*4+table] at the boundary: not scanned", "ff 24 8d 00 20 00 00", False),
    ("D10 call [ecx+8] at the boundary: not scanned", "ff 51 08 c3", False),
    ("D10 read before the call qualifies", "8b 01 ff d0 c3", True),
    ("entry block ends at a loop head before the read", "90 8b 01 4a 75 fb c3", False),
    ("D10 entry itself is a jump target: empty scan", "8b 01 4a 75 fb c3", False),
    ("D10 loop target is a boundary", "90 8b 01 e2 fc c3", False),
    ("D10 jmp at the entry is a boundary", "eb 01 90 8b 01 c3", False),
    ("D10 positive control: read before the loop head", "90 8b 01 4a 75 fd c3", True),
    ("fail-closed: shl eax, cl then [ecx]", "d3 e0 8b 01 c3", False),
    ("fail-closed: rep movsd (implicit) then [ecx]", "f3 a5 8b 01 c3", False),
    ("fail-closed: test cl, cl then [ecx]", "84 c9 8b 01 c3", False),
    ("fail-closed: mov cl, [esp+0xc]; movzx ecx, cl (0x15e5640 shape)", "8a 4c 24 0c 0f b6 c9 8b 01 c3", False),
    ("fail-closed: cpuid then [ecx]", "0f a2 8b 01 c3", False),
    ("fail-closed: pushal then [ecx]", "60 8b 01 c3", False),
    ("control: mov eax, [ecx] then shl eax, cl", "8b 01 d3 e0 c3", True),
    ("xor ecx, ecx = write", "33 c9 8b 01 c3", False),
    ("sub ecx, ecx = write", "2b c9 8b 01 c3", False),
    ("sub ecx, 8 = read", "83 e9 08 c3", True),
    ("and ecx, 0xf = read", "83 e1 0f c3", True),
    ("or ecx, -1 = read", "83 c9 ff c3", True),
    ("inc ecx = read", "41 c3", True),
    ("lea ecx, [ecx+4] = read", "8d 49 04 c3", True),
    ("imul ecx, eax = read", "0f af c8 c3", True),
    ("imul ecx, eax, 5 = write", "6b c8 05 8b 01 c3", False),
    ("mov ecx, [esp+4] = write", "8b 4c 24 04 8b 01 c3", False),
    ("pop ecx = write", "59 8b 01 c3", False),
    ("mov eax, [ecx] = read", "8b 01 c3", True),
    ("push ecx skipped, then mov eax, ecx = read", "51 8b c1 c3", True),
    ("push ecx skipped, then xor ecx, ecx = write", "51 33 c9 c3", False),
]
for name, hx, want in TE:
    code = bytes.fromhex(hx.replace(" ", ""))
    ctx = {"img": bytearray(code), "B": B, "body": {B: [(B, B + len(code) - 1)]}}
    got = DF.this_at_entry(D.decode(ctx, B))[0]
    check(name, got == want, got)

# ---- rendering --------------------------------------------------------------------------------------------------------
r = DF._fields_verb({"-0x10": "w", "-0x4": "r", "0x14": "r"})
check("summary verb", r == "writes this -0x10; reads this -0x4, +0x14", r)
o = [t for _, t, _ in DF._offsets_text({"-0x8": "rw", "0x8": "rw"}, "this")]
check("fact text", o == ["reads and writes this -0x8, +0x8"], o)
print("BAD:", bad)
