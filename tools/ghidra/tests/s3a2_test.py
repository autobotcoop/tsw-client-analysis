"""Tool-side cases for completion step 3a-2 (2026-11-14): the rulings of 2026-11-14 on the step 3a-2 paper
(SOP\\Rev1.37_reviewer_step3a2_rulings_20261114.txt) in S3.11 of amendment 7: the recognized `and esp, -2^k`, the
prefixes and 66 widths of the stack forms, pop esp fail-closed, switch detection by class and structured operand.
Raw bytes; every expectation is derived by hand from the text, not from the tool.
Run: tools\\.venv\\Scripts\\python.exe -I tools\\ghidra\\tests\\s3a2_test.py [desc_flow file]"""
import sys, importlib.util
GH = str(__import__("pathlib").Path(__file__).resolve().parents[1]); sys.path.insert(0, GH)
mod = sys.argv[1] if len(sys.argv) > 1 else GH + r"\desc_flow.py"
sp = importlib.util.spec_from_file_location("desc_flow_under_test", mod); F = importlib.util.module_from_spec(sp); sp.loader.exec_module(F)
BASE = 0x400000; E = 0x401000
CORE = ("pres", "cleanup", "returns", "reason")
h = bytes.fromhex


def summ(funcs):
    img = bytearray(0x10000); body = {}
    for a, code in funcs.items():
        img[a - BASE:a - BASE + len(code)] = code; body[a] = [(a, a + len(code) - 1)]
    return F.Summaries({"img": img, "B": BASE, "body": body}, set(body))


def pres(s): return "".join("Y" if s["pres"][r] else "-" for r in F.SAVED)


PASS = lambda p="YYYY": dict(reason=None, returns=True, cleanup=0, pres=p, det={})


def unknown_at(end, origin, state="UNKNOWN", p="YYYY"):
    """A ret at a bounded or unknown position whose only root is the ESP write at `origin` (S3.5)."""
    return dict(reason="UNKNOWN_ESP_AT_NORMAL_RETURN", returns=None, cleanup=None, pres=p,
                det={"normal_end_position_causes": [{"normal_end_address": end, "normal_end_kind": "RET", "position_state": state,
                                                     "root_cause": "UNKNOWN_ESP_AT_NORMAL_RETURN", "origin_address_or_null": origin}]})


CASES = [
    # Q1: `and` only for and esp, -2^k with an immediate source; -1 keeps the exact position
    ("Q1 and esp, -8: bounded alignment", h("83e4f8" "c3"), unknown_at(E + 3, E, "BOUNDED")),
    ("Q1 and esp, -1: exact no-op, ret at the entry position passes", h("83e4ff" "c3"), PASS()),
    ("Q1 and esp, -1 between push and pop: still exact", h("50" "83e4ff" "58" "c3"), PASS()),
    ("Q1 and esp, 0xfffffff3 (no -2^k mask): unknown ESP write", h("83e4f3" "c3"), unknown_at(E + 3, E)),
    ("Q1 and esp, eax (no immediate source): unknown ESP write", h("21c4" "c3"), unknown_at(E + 2, E)),
    # Q2: prefixes allowed; 66 selects the move (push / pop 2, pushf / popf 2, pusha / popa 16)
    ("Q2 66 pushf twice + popfd: -2 -2 +4 = entry position", h("669c" "669c" "9d" "c3"), PASS()),
    ("Q2 pushfd + 66 popf twice: -4 +2 +2 = entry position", h("9c" "669d" "669d" "c3"), PASS()),
    # popal / popaw write ebx, esi, edi, ebp (popaw their low halves): no preservation
    ("Q2 66 pushaw twice + popal: -16 -16 +32 = entry position", h("6660" "6660" "61" "c3"), PASS("----")),
    ("Q2 pushal + 66 popaw twice: -32 +16 +16 = entry position", h("60" "6661" "6661" "c3"), PASS("----")),
    ("Q2 66 push ax twice + pop eax: -2 -2 +4", h("6650" "6650" "58" "c3"), PASS()),
    ("Q2 push eax + 66 pop ax twice: -4 +2 +2", h("50" "6658" "6658" "c3"), PASS()),
    ("Q2 66 push imm8 twice + pop eax: -2 -2 +4", h("666a01" "666a01" "58" "c3"), PASS()),
    ("Q2 push dword ptr fs:[0] (segment override) + add esp, 4", h("64ff3500000000" "83c404" "c3"), PASS()),
    ("Q2 push eax + pop dword ptr fs:[0] (segment override)", h("50" "648f0500000000" "c3"), PASS()),
    # Q3: any pop form whose destination is esp makes the position unknown (origin the pop)
    ("Q3 pop esp (5C): unknown", h("5c" "c3"), unknown_at(E + 1, E)),
    ("Q3 pop esp (8F /0, modrm C4): unknown", h("8fc4" "c3"), unknown_at(E + 2, E)),
    ("Q3 control, operand-size prefix: pop sp (66 5C): unknown", h("665c" "c3"), unknown_at(E + 2, E)),
]
ok_all = 0
for name, code, x in CASES:
    try:
        s = summ({E: code}).get(E); err = None
    except Exception as ex:
        s = None; err = f"{type(ex).__name__}: {ex}"
    bad = []
    if s is None: bad.append(err)
    else:
        got = {"reason": s["reason"], "returns": s["returns"], "cleanup": s["cleanup"], "pres": pres(s)}
        for k, v in got.items():
            if v != x[k] or type(v) is not type(x[k]): bad.append(f"{k} {v!r} != {x[k]!r}")
        if (s.get("contributing_reasons") or None) != x.get("contrib"): bad.append(f"contributing {s.get('contributing_reasons')}")
        det = {k: v for k, v in s.items() if k not in CORE and k != "contributing_reasons"}
        if set(det) != set(x["det"]): bad.append(f"detail keys {sorted(det)} != {sorted(x['det'])}")
        for k, v in x["det"].items():
            if det.get(k) != v: bad.append(f"{k} {det.get(k)} != {v}")
    ok_all += not bad
    print("OK  " if not bad else "FAIL", name, "" if not bad else "| " + "; ".join(map(str, bad)))

# Q4: switch detection = NEAR_INDIRECT_JUMP with a memory operand that has an index register with scale 4
import describe_functions as DF
DF.F = F
SW = [("jmp [eax*4 + 0x401000]", "ff248500104000", True), ("jmp [ecx*4 + 0x401000]", "ff248d00104000", True),
      ("jmp [ecx + eax*4 + 4]", "ff648104", True), ("jmp [eax*2 + 0x401000] (scale 2)", "ff244500104000", False),
      ("jmp [eax*8 + 0x401000] (scale 8)", "ff24c500104000", False), ("jmp [esp] (no index)", "ff2424", False),
      ("jmp eax (register)", "ffe0", False), ("call [eax*4 + 0x401000] (a call)", "ff148500104000", False),
      ("jmp 0x401010 (direct)", "eb0e", False), ("jmp far [eax*4 + 0x401000] (FF /5, unclassified)", "ff2c8500104000", False)]
md = DF.capstone.Cs(DF.capstone.CS_ARCH_X86, DF.capstone.CS_MODE_32)          # no detail: the re-decode path
nsw = 0
for name, hx, want in SW:
    i = next(md.disasm(h(hx), E, 1)); got = DF._CI(i).jt
    nsw += got == want
    print("OK  " if got == want else "FAIL", "Q4 switch test:", name, "" if got == want else f"| {got} != {want}")
n = len(CASES) + len(SW); ok = ok_all + nsw
print(f"{ok}/{n} OK")
sys.exit(0 if ok == n else 1)
